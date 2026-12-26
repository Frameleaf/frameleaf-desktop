//! A Frameleaf Cloud account on this computer (docs/native-apps.md, FC-85/FC-86 with the
//! `frameleaf-desktop` client): an authorization-code + PKCE sign-in through the system browser
//! and a loopback redirect, the account's servers, and a server session minted by RFC 8693 token
//! exchange instead of a second password.

use crate::connection::{normalize_server, ConnectionView, SavedConnection};
use crate::{credentials, transport};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::{Manager, State, WebviewWindow};
use url::Url;
use zeroize::{ZeroizeOnDrop, Zeroizing};

#[path = "cloud_email.rs"]
pub(crate) mod email;

pub(crate) const CLIENT_ID: &str = "frameleaf-desktop";
pub(crate) const SCOPE: &str = "openid email profile offline_access account";
const CLOUD_ORIGIN: &str = "https://api.frameleaf.cloud";
const CREDENTIAL: &str = "cloud-account";
const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
/// How long the browser may take to come back to the loopback listener.
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);
/// How long one candidate address may take to answer the ping.
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
/// An access token this close to expiry is refreshed first.
const REFRESH_MARGIN: u64 = 60;
const CLOUD_LIMIT: usize = 256 * 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CloudCredential {
    pub cloud_url: String,
    pub issuer: String,
    pub api: String,
    pub refresh_token: String,
    pub access_token: String,
    /// Unix seconds.
    pub expires_at: u64,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub(crate) struct CloudAccount {
    pub email: String,
    pub name: String,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub(crate) struct CloudConnection {
    pub kind: String,
    pub uri: String,
    pub verified: bool,
}

#[derive(Clone, Serialize, Debug, PartialEq)]
pub(crate) struct CloudServer {
    pub instance_id: String,
    pub name: String,
    pub version: String,
    pub status: String,
    pub role: String,
    pub presence: String,
    pub last_seen_at: Option<String>,
    pub connections: Vec<CloudConnection>,
    pub remote_entitled: bool,
}

/// One entry of the cloud's `Connection` contract, the fields this app reads.
#[derive(Clone, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Candidate {
    pub kind: String,
    pub uri: String,
    #[serde(default)]
    pub custom: bool,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceSummary {
    instance_id: String,
    name: String,
    #[serde(default)]
    version: String,
    status: String,
    role: String,
    #[serde(default)]
    presence: Option<String>,
    #[serde(default)]
    last_seen_at: Option<String>,
    #[serde(default)]
    connections: Vec<Candidate>,
    #[serde(default)]
    remote_access: Option<RemoteEntitlement>,
}
#[derive(Deserialize)]
struct RemoteEntitlement {
    #[serde(default)]
    entitled: bool,
}

/// The cloud's two origins: the identity provider (sign-in, tokens, the account's servers) and the
/// API (the `resource` of the app token, discovery).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CloudHosts {
    pub issuer: Url,
    pub api: Url,
}

fn origin(url: &Url) -> Url {
    let mut origin = url.clone();
    origin.set_path("/");
    origin.set_query(None);
    origin.set_fragment(None);
    origin
}

/// Cloud discovery requires a bare HTTPS origin, except for local development servers.
pub(crate) fn parse_cloud_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value.trim()).map_err(|_| "cloud_address_invalid")?;
    let host = url.host_str().ok_or("cloud_address_invalid")?;
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    if !(url.scheme() == "https" || (url.scheme() == "http" && local))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err("cloud_address_invalid".into());
    }
    Ok(origin(&url))
}

/// The hosts derived from the cloud address alone: `api.frameleaf.cloud` has its issuer on
/// `id.frameleaf.cloud`; any other cloud serves both from the one address.
pub(crate) fn derive_hosts(cloud: &Url) -> CloudHosts {
    let host = cloud.host_str().unwrap_or_default().to_ascii_lowercase();
    let issuer = host
        .strip_prefix("api.")
        .filter(|rest| *rest == "frameleaf.cloud" || rest.ends_with(".frameleaf.cloud"))
        .and_then(|rest| {
            let mut issuer = cloud.clone();
            issuer.set_host(Some(&format!("id.{rest}"))).ok()?;
            Some(issuer)
        })
        .unwrap_or_else(|| cloud.clone());
    CloudHosts {
        issuer: origin(&issuer),
        api: origin(cloud),
    }
}

/// The server's own rule for an address the cloud hands over (`cloudAddressProblem`): the
/// configured host or a subdomain of it, or (on `frameleaf.cloud` only) a sibling under that
/// domain, the same scheme rule and port, no credentials.
pub(crate) fn cloud_address_allowed(configured: &Url, candidate: &Url) -> bool {
    let (Some(host), Some(other)) = (configured.host_str(), candidate.host_str()) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let other = other.to_ascii_lowercase();
    if candidate.scheme() != "https"
        && !(configured.scheme() == "http" && candidate.scheme() == "http")
    {
        return false;
    }
    let domain = host
        .strip_suffix(".frameleaf.cloud")
        .map(|_| "frameleaf.cloud");
    let on_cloud = other == host
        || other.ends_with(&format!(".{host}"))
        || domain.is_some_and(|domain| other == domain || other.ends_with(&format!(".{domain}")));
    on_cloud
        && candidate.port_or_known_default() == configured.port_or_known_default()
        && candidate.username().is_empty()
        && candidate.password().is_none()
}

/// The hosts, with the cloud's own services document applied when it names acceptable ones.
pub(crate) fn hosts_from_discovery(cloud: &Url, document: Option<&Value>) -> CloudHosts {
    let mut hosts = derive_hosts(cloud);
    let Some(document) = document else {
        return hosts;
    };
    let named = |key: &str| {
        document
            .get(key)?
            .as_str()
            .and_then(|value| Url::parse(value).ok())
            .filter(|url| cloud_address_allowed(cloud, url))
            .map(|url| origin(&url))
    };
    if let Some(issuer) = named("issuer") {
        hosts.issuer = issuer;
    }
    if let Some(api) = named("api") {
        hosts.api = api;
    }
    hosts
}

async fn discover_hosts(client: &Client, cloud: &Url) -> CloudHosts {
    let document = match cloud.join(".well-known/frameleaf-services") {
        Ok(url) => match client.get(url).send().await {
            Ok(response) => transport::json_limit::<Value>(response, CLOUD_LIMIT)
                .await
                .ok(),
            Err(_) => None,
        },
        Err(_) => None,
    };
    hosts_from_discovery(cloud, document.as_ref())
}

pub(crate) fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    URL_SAFE_NO_PAD.encode(buffer)
}

/// PKCE (RFC 7636): the verifier stays here, S256 of it goes to the browser.
pub(crate) fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(crate) fn authorize_url(
    hosts: &CloudHosts,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> Result<Url, String> {
    let mut url = hosts
        .issuer
        .join("authorize")
        .map_err(|_| "cloud_address_invalid")?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", SCOPE)
        .append_pair("resource", hosts.api.as_str().trim_end_matches('/'))
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("prompt", "consent");
    Ok(url)
}

/// What one request to the loopback listener means.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Callback {
    /// Not the redirect (a favicon, a stray tab): answer and keep waiting.
    Ignored,
    /// The redirect, with the authorization code.
    Code(String),
    /// The redirect refusing the sign-in, or one that does not belong to this attempt.
    Refused(String),
}

pub(crate) fn parse_callback(target: &str, expected_state: &str) -> Callback {
    let Ok(url) = Url::parse("http://127.0.0.1").and_then(|base| base.join(target)) else {
        return Callback::Ignored;
    };
    if url.host_str() != Some("127.0.0.1") || url.path() != "/callback" {
        return Callback::Ignored;
    }
    let mut code = None;
    let mut error = None;
    let mut state = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(value.into_owned()),
            "error" => error = Some(value.into_owned()),
            "state" => state = Some(value.into_owned()),
            _ => {}
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Callback::Refused("cloud_sign_in_state_mismatch".into());
    }
    if let Some(error) = error {
        let safe: String = error
            .chars()
            .take(40)
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        return Callback::Refused(format!("cloud_sign_in_{safe}"));
    }
    match code {
        Some(code) if !code.is_empty() && code.len() <= 2048 => Callback::Code(code),
        _ => Callback::Refused("cloud_sign_in_invalid".into()),
    }
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn page(title: &str, text: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title><style>body{{font:15px -apple-system,\"Segoe UI\",system-ui,sans-serif;background:#101416;color:#e5e7eb;display:grid;place-items:center;height:100vh;margin:0}}main{{text-align:center;max-width:28em;padding:24px}}h1{{font-size:18px;margin:0 0 8px}}p{{color:#a1adb8;margin:0}}</style></head><body><main><h1>{title}</h1><p>{text}</p></main></body></html>"
    )
}

/// One request's target (`GET /callback?… HTTP/1.1`), read with a bound and a read timeout.
fn request_target(stream: &mut TcpStream) -> Option<String> {
    // One deadline for the whole request: a per-read timeout alone lets a slow sender hold the
    // single callback loop for minutes, past the sign-in's own deadline.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return None;
        }
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                request.extend_from_slice(&buf[..n]);
                if request.len() > 8192 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let line = request.split(|b| *b == b'\n').next()?;
    let line = String::from_utf8_lossy(line);
    let mut parts = line.split_whitespace();
    if parts.next()? != "GET" {
        return None;
    }
    parts.next().map(str::to_owned)
}

/// Waits for the browser to come back with the code, answering what else arrives on the port.
fn wait_for_callback(
    listener: TcpListener,
    expected_state: &str,
    deadline: Instant,
) -> Result<String, String> {
    listener
        .set_nonblocking(true)
        .map_err(|_| "cloud_sign_in_listener_unavailable")?;
    loop {
        if Instant::now() >= deadline {
            return Err("cloud_sign_in_timed_out".into());
        }
        let (mut stream, peer) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(_) => return Err("cloud_sign_in_listener_unavailable".into()),
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let _ = stream.set_nonblocking(false);
        let Some(target) = request_target(&mut stream) else {
            respond(
                &mut stream,
                "400 Bad Request",
                &page("Frameleaf", "That request was not understood."),
            );
            continue;
        };
        match parse_callback(&target, expected_state) {
            Callback::Ignored => respond(
                &mut stream,
                "404 Not Found",
                &page("Frameleaf", "Nothing here."),
            ),
            Callback::Code(code) => {
                respond(
                    &mut stream,
                    "200 OK",
                    &page(
                        "Signed in to Frameleaf",
                        "You can close this window and go back to Frameleaf Desktop.",
                    ),
                );
                return Ok(code);
            }
            Callback::Refused(reason) => {
                respond(
                    &mut stream,
                    "400 Bad Request",
                    &page(
                        "Sign-in not completed",
                        "Go back to Frameleaf Desktop and try again.",
                    ),
                );
                if reason != "cloud_sign_in_state_mismatch" {
                    return Err(reason);
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}
#[derive(Deserialize)]
struct TokenError {
    error: String,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `POST {issuer}/token`; a refusal names the OAuth error (`cloud_token_invalid_grant`).
async fn token_request(
    client: &Client,
    issuer: &Url,
    form: &[(&str, &str)],
) -> Result<TokenResponse, String> {
    let url = issuer.join("token").map_err(|_| "cloud_address_invalid")?;
    let response = client
        .post(url)
        .form(form)
        .send()
        .await
        .map_err(|_| "cloud_unreachable")?;
    let status = response.status();
    if status.is_success() {
        return transport::json_limit(response, CLOUD_LIMIT).await;
    }
    let mut response = response;
    let mut body = Vec::new();
    let mut oversized = false;
    while let Ok(Some(chunk)) = response.chunk().await {
        if body.len() + chunk.len() > 65_536 {
            oversized = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    let error = (!oversized)
        .then(|| serde_json::from_slice::<TokenError>(&body).ok())
        .flatten()
        .map(|e| e.error)
        .filter(|e| {
            !e.is_empty()
                && e.len() <= 64
                && e.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    Err(match error {
        Some(error) => format!("cloud_token_{error}"),
        None => format!("cloud_http_{}", status.as_u16()),
    })
}

static WRITE_GENERATION: AtomicU64 = AtomicU64::new(0);

fn store(credential: &CloudCredential) -> Result<u64, String> {
    credentials::save(CREDENTIAL, credential)?;
    Ok(WRITE_GENERATION.fetch_add(1, Ordering::AcqRel) + 1)
}

fn clear_stored_credential() -> Result<(), String> {
    WRITE_GENERATION.fetch_add(1, Ordering::AcqRel);
    credentials::delete(CREDENTIAL)
}

/// A usable app access token, refreshed (and the rotated refresh token saved) when it is about to
/// expire. A refresh the cloud refuses ends the sign-in here.
async fn access_token(client: &Client, credential: &mut CloudCredential) -> Result<String, String> {
    if credential.expires_at > now() + REFRESH_MARGIN && !credential.access_token.is_empty() {
        return Ok(credential.access_token.clone());
    }
    let issuer = Url::parse(&credential.issuer).map_err(|_| "cloud_address_invalid")?;
    let refreshed = token_request(
        client,
        &issuer,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", credential.refresh_token.as_str()),
            ("client_id", CLIENT_ID),
        ],
    )
    .await;
    let token = match refreshed {
        Ok(token) => token,
        Err(code) if code == "cloud_token_invalid_grant" => {
            let _ = clear_stored_credential();
            return Err("cloud_sign_in_required".into());
        }
        Err(code) => return Err(code),
    };
    credential.access_token = token.access_token.clone();
    credential.expires_at = now() + token.expires_in.unwrap_or(600);
    if let Some(refresh) = token.refresh_token {
        credential.refresh_token = refresh;
    }
    store(credential)?;
    Ok(token.access_token)
}

async fn cloud_get(client: &Client, base: &Url, path: &str, token: &str) -> Result<Value, String> {
    let url = base.join(path).map_err(|_| "cloud_address_invalid")?;
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| "cloud_unreachable")?;
    match response.status().as_u16() {
        401 => Err("cloud_sign_in_required".into()),
        _ => transport::json_limit(response, CLOUD_LIMIT).await,
    }
}

async fn profile(
    client: &Client,
    credential: &CloudCredential,
    token: &str,
) -> Result<CloudAccount, String> {
    let issuer = Url::parse(&credential.issuer).map_err(|_| "cloud_address_invalid")?;
    let value = cloud_get(client, &issuer, "v1/account/app-profile", token).await?;
    let email = value
        .get("email")
        .and_then(Value::as_str)
        .ok_or("cloud_response_invalid")?
        .to_string();
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| email.clone());
    Ok(CloudAccount { email, name })
}

/// Held from loading the credential through its refresh and save, and through sign-out's delete,
/// so a refresh in flight can never write back a credential sign-out removed (nor two refreshes
/// spend the same rotating refresh token).
static LIFECYCLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The stored credential with a usable access token, or `None` when signed out.
async fn current(
    client: &Client,
    prompt: Option<(&WebviewWindow, bool)>,
) -> Result<Option<(CloudCredential, String)>, String> {
    let _held = LIFECYCLE.lock().await;
    let credential = if let Some((window, retry)) = prompt {
        credentials::load_interactive(CREDENTIAL, window, retry)?
    } else {
        load()?
    };
    let Some(mut credential) = credential else {
        return Ok(None);
    };
    let token = access_token(client, &mut credential).await?;
    Ok(Some((credential, token)))
}

fn load() -> Result<Option<CloudCredential>, String> {
    credentials::load::<CloudCredential>(CREDENTIAL)
}

#[tauri::command]
pub(crate) async fn cloud_sign_in(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<CloudAccount, String> {
    use tauri_plugin_opener::OpenerExt;
    crate::require_local(&window)?;
    let cloud = parse_cloud_url(CLOUD_ORIGIN)?;
    // The credential store must work before the browser opens; nothing to keep is worth a round trip.
    if load()?.is_some() {
        return Err("cloud_sign_out_before_switching_accounts".into());
    }
    let client = transport::client()?;
    let hosts = discover_hosts(&client, &cloud).await;
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|_| "cloud_sign_in_listener_unavailable")?;
    let port = listener
        .local_addr()
        .map_err(|_| "cloud_sign_in_listener_unavailable")?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let verifier = random_token(48);
    let state = random_token(24);
    let url = authorize_url(&hosts, &redirect_uri, &state, &pkce_challenge(&verifier))?;
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|_| "external_open_failed")?;
    let expected = state.clone();
    let code = tauri::async_runtime::spawn_blocking(move || {
        wait_for_callback(listener, &expected, Instant::now() + CALLBACK_TIMEOUT)
    })
    .await
    .map_err(|_| "cloud_sign_in_failed")??;
    let token = token_request(
        &client,
        &hosts.issuer,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("client_id", CLIENT_ID),
            ("code_verifier", verifier.as_str()),
        ],
    )
    .await?;
    keep_sign_in(&client, &window, &cloud, &hosts, token).await
}

/// Saves a new sign-in's tokens and reads the account; a sign-in that can't be kept is revoked.
async fn keep_sign_in(
    client: &Client,
    window: &WebviewWindow,
    cloud: &Url,
    hosts: &CloudHosts,
    token: TokenResponse,
) -> Result<CloudAccount, String> {
    let refresh_token = token
        .refresh_token
        .ok_or("cloud_sign_in_no_refresh_token")?;
    let credential = CloudCredential {
        cloud_url: cloud.to_string(),
        issuer: hosts.issuer.to_string(),
        api: hosts.api.to_string(),
        refresh_token,
        access_token: token.access_token.clone(),
        expires_at: now() + token.expires_in.unwrap_or(600),
    };
    let generation = {
        // Two sign-ins finishing at once (browser and email code) must not overwrite each other:
        // the check and the save happen under the same lock sign-out and refresh use.
        let kept = {
            let _held = LIFECYCLE.lock().await;
            match load() {
                Ok(Some(_)) => Err("cloud_sign_out_before_switching_accounts".into()),
                Ok(None) => store(&credential),
                Err(error) => Err(error),
            }
        };
        // A new sign-in that can't be kept is revoked once, after the lock is released.
        match kept {
            Ok(generation) => generation,
            Err(error) => {
                let _ = revoke(client, &credential).await;
                return Err(error);
            }
        }
    };
    if let Err(error) = credentials::confirm_new_sign_in(CREDENTIAL, &credential, window) {
        if error != "credential_confirmation_changed" {
            let _held = LIFECYCLE.lock().await;
            let still_ours = match load() {
                Ok(Some(saved)) => saved == credential,
                Ok(None) => false,
                Err(_) => WRITE_GENERATION.load(Ordering::Acquire) == generation,
            };
            if still_ours {
                let _ = clear_stored_credential();
            }
        }
        let _ = revoke(client, &credential).await;
        return Err(error);
    }
    match profile(client, &credential, &token.access_token).await {
        Ok(account) => Ok(account),
        Err(error) => {
            let _ = revoke(client, &credential).await;
            let _held = LIFECYCLE.lock().await;
            let still_ours = match load() {
                Ok(Some(saved)) => saved == credential,
                Ok(None) => false,
                Err(_) => WRITE_GENERATION.load(Ordering::Acquire) == generation,
            };
            if still_ours {
                let _ = clear_stored_credential();
            }
            Err(error)
        }
    }
}

#[tauri::command]
pub(crate) async fn cloud_account(
    window: WebviewWindow,
    retry: Option<bool>,
) -> Result<Option<CloudAccount>, String> {
    crate::require_local(&window)?;
    let client = transport::client()?;
    let (credential, token) = match current(&client, Some((&window, retry.unwrap_or(false)))).await
    {
        Ok(Some(found)) => found,
        Ok(None) => return Ok(None),
        Err(code) if code == "cloud_sign_in_required" => return Ok(None),
        Err(code) => return Err(code),
    };
    match profile(&client, &credential, &token).await {
        Ok(account) => Ok(Some(account)),
        Err(code) if code == "cloud_sign_in_required" => {
            let _held = LIFECYCLE.lock().await;
            if load()
                .ok()
                .flatten()
                .is_some_and(|stored| stored.refresh_token == credential.refresh_token)
            {
                clear_stored_credential()?;
            }
            Ok(None)
        }
        Err(code) => Err(code),
    }
}

async fn revoke(client: &Client, credential: &CloudCredential) -> Result<(), String> {
    let issuer = Url::parse(&credential.issuer).map_err(|_| "cloud_address_invalid")?;
    let url = issuer
        .join("token/revocation")
        .map_err(|_| "cloud_address_invalid")?;
    client
        .post(url)
        .form(&[
            ("token", credential.refresh_token.as_str()),
            ("token_type_hint", "refresh_token"),
            ("client_id", CLIENT_ID),
        ])
        .send()
        .await
        .map_err(|_| "cloud_unreachable")?;
    Ok(())
}

#[tauri::command]
pub(crate) async fn cloud_sign_out(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    let credential = {
        let _held = LIFECYCLE.lock().await;
        let credential = match credentials::load_interactive(CREDENTIAL, &window, true) {
            Ok(Some(credential)) => credential,
            Ok(None) => return Ok(()),
            Err(code) if code == "credential_record_invalid" => return clear_stored_credential(),
            Err(code) => return Err(code),
        };
        // Local authority ends first; the cloud is told best-effort.
        clear_stored_credential()?;
        credential
    };
    if let Ok(client) = transport::client() {
        let _ = revoke(&client, &credential).await;
    }
    Ok(())
}

fn to_server(summary: InstanceSummary) -> CloudServer {
    CloudServer {
        instance_id: summary.instance_id,
        name: summary.name,
        version: summary.version,
        status: summary.status,
        role: summary.role,
        presence: summary.presence.unwrap_or_else(|| "offline".into()),
        last_seen_at: summary.last_seen_at,
        connections: summary
            .connections
            .into_iter()
            .map(|c| CloudConnection {
                kind: c.kind,
                uri: c.uri,
                verified: c.verified,
            })
            .collect(),
        remote_entitled: summary.remote_access.is_some_and(|r| r.entitled),
    }
}

/// `GET /v1/instances` answers a list; a wrapping object is read the same way.
pub(crate) fn parse_instances(value: Value) -> Result<Vec<CloudServer>, String> {
    let items = match value {
        Value::Array(items) => items,
        Value::Object(mut object) => match object.remove("instances") {
            Some(Value::Array(items)) => items,
            _ => return Err("cloud_response_invalid".into()),
        },
        _ => return Err("cloud_response_invalid".into()),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<InstanceSummary>(item).ok())
        .map(to_server)
        .collect())
}

async fn signed_in(client: &Client) -> Result<(CloudCredential, String), String> {
    current(client, None)
        .await?
        .ok_or_else(|| "cloud_sign_in_required".into())
}

#[tauri::command]
pub(crate) async fn cloud_servers(window: WebviewWindow) -> Result<Vec<CloudServer>, String> {
    crate::require_local(&window)?;
    let client = transport::client()?;
    let (credential, token) = signed_in(&client).await?;
    let issuer = Url::parse(&credential.issuer).map_err(|_| "cloud_address_invalid")?;
    parse_instances(cloud_get(&client, &issuer, "v1/instances", &token).await?)
}

fn rank(candidate: &Candidate) -> u8 {
    match (candidate.kind.as_str(), candidate.custom) {
        ("local", _) => 0,
        ("wan", false) => 1,
        ("ipv6", _) => 2,
        ("wan", true) => 3,
        ("relay", _) => 4,
        _ => 5,
    }
}

/// The candidates this app can use (https, or http on the local network), in the order to prefer them: local, wan,
/// ipv6, custom hostname, relay; the cloud's own order within a kind.
pub(crate) fn order_candidates(candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut usable: Vec<Candidate> = Vec::new();
    for candidate in candidates {
        // Checked without taking the address into use: an entry this app can't use must not
        // change how its name is connected to. Plain HTTP only to what is local by its shape;
        // a listed name is reached over HTTPS.
        let Ok(base) = crate::connection::server_origin(&candidate.uri) else {
            continue;
        };
        if base.scheme() == "http" && !base.host().is_some_and(crate::connection::is_local_network)
        {
            continue;
        }
        let candidate = Candidate {
            uri: base.to_string(),
            ..candidate
        };
        if !usable.iter().any(|known| known.uri == candidate.uri) {
            usable.push(candidate);
        }
    }
    usable.sort_by_key(|candidate| (rank(candidate), !candidate.uri.starts_with("https://")));
    usable
}

/// The first candidate, in preference order, whose probe answered for this server.
pub(crate) fn select_candidate<'a>(
    ordered: &'a [Candidate],
    results: &[(String, Result<String, String>)],
    instance_id: &str,
) -> Option<&'a Candidate> {
    ordered.iter().find(|candidate| {
        results
            .iter()
            .any(|(uri, result)| uri == &candidate.uri && result.as_deref() == Ok(instance_id))
    })
}

#[derive(Deserialize)]
struct Ping {
    id: String,
}

/// `GET /api/server/ping` on one candidate: the id it answers with.
pub(crate) async fn probe(client: Client, base: Url) -> Result<String, String> {
    let url = base
        .join("api/server/ping")
        .map_err(|_| "server_address_invalid")?;
    let ping: Ping = tokio::time::timeout(PROBE_TIMEOUT, async {
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|_| "server_unreachable_or_certificate_invalid")?;
        transport::json(response).await
    })
    .await
    .map_err(|_| "server_unreachable_or_certificate_invalid")??;
    Ok(ping.id)
}

/// A Sign in with Frameleaf the server answered with a step (its local Password or authenticator):
/// the verified address that asked, kept here until the proof arrives. The window never chooses
/// where a Password is sent.
#[derive(Default)]
pub(crate) struct ServerStep(std::sync::Mutex<Option<(Url, Zeroizing<String>)>>);

impl ServerStep {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<(Url, Zeroizing<String>)>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// Remembers the step and hands it to the window.
    fn open(&self, base: Url, pending: crate::server_steps::Pending) -> crate::SignInOutcome {
        let outcome = crate::SignInOutcome::Next {
            transaction: pending.transaction.as_str().to_owned(),
            methods: pending.methods,
            sent_to: None,
            server: Some(base.to_string()),
        };
        *self.slot() = Some((base, pending.transaction));
        outcome
    }
    /// The server the step with this transaction belongs to.
    fn server_for(&self, transaction: &str) -> Option<Url> {
        self.slot()
            .as_ref()
            .filter(|(_, open)| open.as_str() == transaction)
            .map(|(base, _)| base.clone())
    }
    fn close(&self) {
        *self.slot() = None;
    }
}

/// Nothing may be signed in (except from Add library, which parks it), and the local server may
/// not be running, before a new sign-in.
fn ready_to_sign_in(
    app: &tauri::AppHandle,
    current: &Option<SavedConnection>,
    add_library: bool,
) -> Result<(), String> {
    if app
        .state::<crate::host_setup::HostSetup>()
        .background_active()
    {
        return Err("local_host_active".into());
    }
    if !add_library
        && (current.is_some() || credentials::load::<SavedConnection>("connection")?.is_some())
    {
        return Err("sign_out_before_switching_servers".into());
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn connect_cloud_server(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, crate::DesktopState>,
    instance_id: String,
    device_name: String,
    server: Option<String>,
    // Add library: the session becomes another approved library, not a first sign-in.
    add_library: Option<bool>,
) -> Result<crate::SignInOutcome, String> {
    let add_library = add_library.unwrap_or(false);
    crate::require_local(&window)?;
    let requested = server
        .as_deref()
        .map(crate::connection::server_origin)
        .transpose()?;
    let instance = uuid::Uuid::parse_str(instance_id.trim())
        .map_err(|_| "cloud_server_invalid")?
        .to_string();
    let mut current = state.0.lock().await;
    ready_to_sign_in(&app, &current, add_library)?;
    // Check secure persistence and the device identity before any token is minted.
    let identity = credentials::foreground_identity(&window)?;
    identity.enrollment("validation", "validation", &device_name, "client-worker")?;
    let client = transport::client()?;
    let (credential, app_token) = signed_in(&client).await?;
    let issuer = Url::parse(&credential.issuer).map_err(|_| "cloud_address_invalid")?;

    // 1. Where the server answers.
    let listed = || async {
        let listed = cloud_get(
            &client,
            &issuer,
            &format!("v1/instances/{instance}/connections"),
            &app_token,
        )
        .await?;
        let candidates: Vec<Candidate> = listed
            .get("connections")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or("cloud_response_invalid")?;
        Ok::<_, String>(order_candidates(candidates))
    };
    let (base, verify_identity) = match requested {
        // A server found on this network or typed in: an address on this network or one the account
        // lists for this instance, answering as that instance.
        Some(raw_base) => {
            let home_check = raw_base.clone();
            let is_home = tauri::async_runtime::spawn_blocking(move || {
                crate::connection::is_home_server(&home_check)
            })
            .await
            .unwrap_or(false);
            if !is_home && !address_listed(&listed().await?, &raw_base) {
                return Err("cloud_server_address_unlisted".into());
            }
            let base = normalize_server(raw_base.as_str())?;
            match probe(client.clone(), base.clone()).await {
                Ok(id) if id == instance => (base, true),
                Ok(_) => return Err("server_identity_changed".into()),
                // Not reached there: the addresses the account lists may still work.
                Err(code) if code == "server_unreachable_or_certificate_invalid" => {
                    let listed = no_less_secure(listed().await?, &raw_base);
                    let other = choose_listed(&client, listed, &instance).await;
                    (other.map_err(|_| code)?, false)
                }
                Err(code) => return Err(code),
            }
        }
        None => (
            choose_listed(&client, listed().await?, &instance).await?,
            false,
        ),
    };
    // FL-430: before a server token goes to an address the account didn't hand us, or over plain
    // http, the address proves it holds the server's pinned identity key.
    let verify_identity = verify_identity || base.scheme() == "http";
    let base = crate::server_login::prefer_secure(&client, base, &instance).await;
    if verify_identity {
        // The keys this account's instance list pins for the server: only a listed server can prove
        // who it is, and an unlisted one could not take the account's token anyway.
        let instances = cloud_get(&client, &issuer, "v1/instances", &app_token).await?;
        let keys = crate::server_identity::pinned_keys(&instances, &instance)
            .ok_or("cloud_server_not_on_account")?;
        if keys.is_empty() {
            return Err("server_identity_keys_unavailable".into());
        }
        crate::server_identity::verify(&client, &base, &instance, &keys).await?;
    }
    let outcome = connect_with_token(
        &app,
        &window,
        &mut current,
        &client,
        &issuer,
        &app_token,
        &instance,
        base,
        device_name,
        add_library,
    )
    .await;
    drop(current);
    if matches!(outcome, Ok(crate::SignInOutcome::Done { .. })) {
        crate::tray::refresh(&app).await;
    }
    outcome
}

/// The step `connect_cloud_server` returned: the server's local Password when it listed
/// `password`, and one authenticator proof (`totp` or `recovery_code`) when it listed those.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_cloud_server_step(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, crate::DesktopState>,
    step: State<'_, ServerStep>,
    transaction: String,
    method: Option<String>,
    proof: Option<String>,
    password: Option<String>,
    device_name: String,
    add_library: Option<bool>,
) -> Result<crate::SignInOutcome, String> {
    let add_library = add_library.unwrap_or(false);
    crate::require_local(&window)?;
    let transaction = Zeroizing::new(transaction);
    let proof = proof.map(Zeroizing::new);
    let password = password.map(Zeroizing::new);
    let mut current = state.0.lock().await;
    ready_to_sign_in(&app, &current, add_library)?;
    let identity = credentials::foreground_identity(&window)?;
    identity.enrollment("validation", "validation", &device_name, "client-worker")?;
    // Only the address this app verified for the step ever receives the proof.
    let base = step
        .server_for(&transaction)
        .ok_or("frameleaf_step_expired")?;
    let proof = match (method.as_deref(), proof.as_ref()) {
        (Some(method), Some(proof)) => Some((method, proof.as_str())),
        (None, None) => None,
        _ => return Err("sign_in_code_invalid".into()),
    };
    let client = transport::client()?;
    let answer = crate::server_steps::frameleaf_step_up(
        &client,
        &base,
        &transaction,
        password.as_ref().map(|password| password.as_str()),
        proof,
    )
    .await?;
    let outcome = match answer {
        crate::server_steps::Step::Done(login) => {
            step.close();
            keep_server_login(
                &app,
                &window,
                &mut current,
                &client,
                &base,
                login,
                &device_name,
                add_library,
            )
            .await
            .map(|connection| crate::SignInOutcome::Done { connection })
        }
        crate::server_steps::Step::Next(pending) => Ok(step.open(base, pending)),
    };
    drop(current);
    if matches!(outcome, Ok(crate::SignInOutcome::Done { .. })) {
        crate::tray::refresh(&app).await;
    }
    outcome
}

/// The listed addresses that may stand in for `asked`: never plain HTTP for an HTTPS one.
fn no_less_secure(mut listed: Vec<Candidate>, asked: &Url) -> Vec<Candidate> {
    listed.retain(|candidate| asked.scheme() == "http" || candidate.uri.starts_with("https://"));
    listed
}

/// Whether the account's addresses for an instance include `base`'s origin.
fn address_listed(ordered: &[Candidate], base: &Url) -> bool {
    ordered.iter().any(|candidate| {
        Url::parse(&candidate.uri).is_ok_and(|listed| listed.origin() == base.origin())
    })
}

/// Every address the account lists is asked at once; the best one answering as `instance` wins.
async fn choose_listed(
    client: &Client,
    ordered: Vec<Candidate>,
    instance: &str,
) -> Result<Url, String> {
    if ordered.is_empty() {
        return Err("cloud_server_has_no_https_address".into());
    }
    let probes: Vec<_> = ordered
        .iter()
        .map(|candidate| {
            let uri = candidate.uri.clone();
            let base = normalize_server(&uri);
            let client = client.clone();
            tauri::async_runtime::spawn(async move {
                let result = match base {
                    Ok(base) => probe(client, base).await,
                    Err(error) => Err(error),
                };
                (uri, result)
            })
        })
        .collect();
    let mut results = Vec::new();
    for handle in probes {
        if let Ok(result) = handle.await {
            results.push(result);
        }
    }
    let chosen =
        select_candidate(&ordered, &results, instance).ok_or("cloud_server_unreachable")?;
    normalize_server(&chosen.uri)
}

/// The error for a refused server token: Cloud's own reason (`TokenExchangeError`), so the window
/// can say what to do. `cloud_exchange_interaction_required`: this account has not yet approved
/// sharing its profile with that server, which only the server's own sign-in in the browser asks.
fn exchange_refusal(code: String) -> String {
    code.replacen("cloud_token_", "cloud_exchange_", 1)
}

/// Steps 2 and 3 of a Frameleaf connection, once `base` is known to answer as `instance`.
#[allow(clippy::too_many_arguments)]
async fn connect_with_token(
    app: &tauri::AppHandle,
    window: &WebviewWindow,
    current: &mut Option<SavedConnection>,
    client: &Client,
    issuer: &Url,
    app_token: &str,
    instance: &str,
    base: Url,
    device_name: String,
    add_library: bool,
) -> Result<crate::SignInOutcome, String> {
    // 2. A 120-second server-audience token, minted only now that the server is known to answer.
    let exchange = token_request(
        client,
        issuer,
        &[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("client_id", CLIENT_ID),
            ("subject_token", app_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("audience", instance),
            ("requested_token_type", ID_TOKEN_TYPE),
        ],
    )
    .await
    .map_err(exchange_refusal)?;

    // 3. The server turns it into a session of its own, or asks for a local proof first.
    match crate::server_steps::frameleaf_exchange(client, &base, &exchange.access_token).await? {
        crate::server_steps::Step::Done(login) => {
            let kept = keep_server_login(
                app,
                window,
                current,
                client,
                &base,
                login,
                &device_name,
                add_library,
            );
            kept.await
                .map(|connection| crate::SignInOutcome::Done { connection })
        }
        crate::server_steps::Step::Next(pending) => {
            Ok(app.state::<ServerStep>().open(base, pending))
        }
    }
}

/// A session from Sign in with Frameleaf becomes this computer's saved connection.
#[allow(clippy::too_many_arguments)]
async fn keep_server_login(
    app: &tauri::AppHandle,
    window: &WebviewWindow,
    current: &mut Option<SavedConnection>,
    client: &Client,
    base: &Url,
    mut login: crate::LoginResponse,
    device_name: &str,
    add_library: bool,
) -> Result<ConnectionView, String> {
    if login.name.trim().is_empty() {
        #[derive(Deserialize)]
        struct User {
            name: String,
        }
        let me = client
            .get(base.join("api/users/me").unwrap())
            .bearer_auth(&login.access_token)
            .send()
            .await
            .map_err(|_| "server_unreachable_or_certificate_invalid")?;
        login.name = transport::json::<User>(me).await?.name;
    }
    let kept = crate::keep_or_add(
        app,
        window,
        current,
        client,
        base,
        login,
        device_name,
        add_library,
    );
    kept.await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn candidate(kind: &str, uri: &str, custom: bool) -> Candidate {
        Candidate {
            kind: kind.into(),
            uri: uri.into(),
            custom,
            verified: true,
        }
    }

    #[test]
    fn an_https_address_is_never_replaced_by_a_plain_one() {
        let kept = |asked: &str| {
            let listed = vec![
                candidate("local", "http://192.168.1.20:2283/", false),
                candidate("relay", "https://r.abcd.frameleaf.net/", false),
            ];
            no_less_secure(listed, &Url::parse(asked).unwrap()).len()
        };
        assert_eq!(kept("https://nas.local:2443"), 1);
        assert_eq!(kept("http://nas.local:2283"), 2);
    }

    #[test]
    fn cloud_addresses_are_origins_and_the_production_api_has_its_issuer_on_id() {
        let cloud = parse_cloud_url(" https://api.frameleaf.cloud ").unwrap();
        assert_eq!(cloud.as_str(), "https://api.frameleaf.cloud/");
        let hosts = derive_hosts(&cloud);
        assert_eq!(hosts.issuer.as_str(), "https://id.frameleaf.cloud/");
        assert_eq!(hosts.api.as_str(), "https://api.frameleaf.cloud/");

        let staging =
            derive_hosts(&parse_cloud_url("https://api.staging.frameleaf.cloud").unwrap());
        assert_eq!(
            staging.issuer.as_str(),
            "https://id.staging.frameleaf.cloud/"
        );

        let other = derive_hosts(&parse_cloud_url("https://api.cloud.example:8443/").unwrap());
        assert_eq!(other.issuer.as_str(), "https://api.cloud.example:8443/");
        assert_eq!(other.api.as_str(), "https://api.cloud.example:8443/");

        assert_eq!(
            parse_cloud_url("http://localhost:3000").unwrap().as_str(),
            "http://localhost:3000/"
        );
        for invalid in [
            "http://api.frameleaf.cloud",
            "https://api.frameleaf.cloud/path",
            "https://api.frameleaf.cloud/?x=1",
            "https://user:pw@api.frameleaf.cloud",
            "api.frameleaf.cloud",
            "",
        ] {
            assert_eq!(
                parse_cloud_url(invalid).unwrap_err(),
                "cloud_address_invalid",
                "{invalid}"
            );
        }
    }

    #[test]
    fn discovery_may_move_the_hosts_only_within_the_cloud_domain() {
        let cloud = parse_cloud_url("https://api.frameleaf.cloud").unwrap();
        let moved = hosts_from_discovery(
            &cloud,
            Some(
                &json!({"issuer": "https://login.frameleaf.cloud/", "api": "https://api2.frameleaf.cloud"}),
            ),
        );
        assert_eq!(moved.issuer.as_str(), "https://login.frameleaf.cloud/");
        assert_eq!(moved.api.as_str(), "https://api2.frameleaf.cloud/");
        let refused = hosts_from_discovery(
            &cloud,
            Some(
                &json!({"issuer": "https://evil.example/", "api": "http://api.frameleaf.cloud", "ml": {}}),
            ),
        );
        assert_eq!(refused, derive_hosts(&cloud));
        assert_eq!(hosts_from_discovery(&cloud, None), derive_hosts(&cloud));

        let dev = parse_cloud_url("https://cloud.example:8443").unwrap();
        assert!(cloud_address_allowed(
            &dev,
            &Url::parse("https://id.cloud.example:8443/").unwrap()
        ));
        assert!(!cloud_address_allowed(
            &dev,
            &Url::parse("https://id.cloud.example/").unwrap()
        ));
        assert!(!cloud_address_allowed(
            &dev,
            &Url::parse("https://id.example:8443/").unwrap()
        ));
        assert!(!cloud_address_allowed(
            &cloud,
            &Url::parse("https://frameleaf.cloud.evil.example/").unwrap()
        ));
        assert!(cloud_address_allowed(
            &cloud,
            &Url::parse("https://frameleaf.cloud/").unwrap()
        ));
    }

    #[test]
    fn authorization_request_carries_pkce_the_resource_and_the_loopback_redirect() {
        let hosts = derive_hosts(&parse_cloud_url("https://api.frameleaf.cloud").unwrap());
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_challenge(verifier);
        // RFC 7636 appendix B.
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let url = authorize_url(
            &hosts,
            "http://127.0.0.1:4921/callback",
            "st4te",
            &challenge,
        )
        .unwrap();
        assert_eq!(
            url.origin().unicode_serialization(),
            "https://id.frameleaf.cloud"
        );
        assert_eq!(url.path(), "/authorize");
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("response_type"), Some("code"));
        assert_eq!(get("client_id"), Some("frameleaf-desktop"));
        assert_eq!(get("redirect_uri"), Some("http://127.0.0.1:4921/callback"));
        assert_eq!(
            get("scope"),
            Some("openid email profile offline_access account")
        );
        assert_eq!(get("resource"), Some("https://api.frameleaf.cloud"));
        assert_eq!(get("code_challenge"), Some(challenge.as_str()));
        assert_eq!(get("code_challenge_method"), Some("S256"));
        assert_eq!(get("state"), Some("st4te"));
        assert_eq!(get("prompt"), Some("consent"));
    }

    #[test]
    fn loopback_requests_are_read_as_the_code_a_refusal_or_noise() {
        assert_eq!(
            parse_callback("/callback?code=abc&state=xyz", "xyz"),
            Callback::Code("abc".into())
        );
        assert_eq!(
            parse_callback(
                "/callback?state=xyz&error=access_denied&error_description=no",
                "xyz"
            ),
            Callback::Refused("cloud_sign_in_access_denied".into())
        );
        assert_eq!(
            parse_callback("/callback?code=abc&state=other", "xyz"),
            Callback::Refused("cloud_sign_in_state_mismatch".into())
        );
        assert_eq!(
            parse_callback("/callback?code=abc", "xyz"),
            Callback::Refused("cloud_sign_in_state_mismatch".into())
        );
        assert_eq!(
            parse_callback("/callback?state=xyz", "xyz"),
            Callback::Refused("cloud_sign_in_invalid".into())
        );
        assert_eq!(parse_callback("/favicon.ico", "xyz"), Callback::Ignored);
        assert_eq!(parse_callback("/", "xyz"), Callback::Ignored);
        assert_eq!(
            parse_callback("http://evil.example/callback?code=a&state=xyz", "xyz"),
            Callback::Ignored
        );
    }

    #[test]
    fn loopback_listener_answers_the_browser_and_hands_back_the_code() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let browser = std::thread::spawn(move || {
            let mut replies = Vec::new();
            for target in ["/favicon.ico", "/callback?code=c0de&state=s"] {
                let mut stream = loop {
                    if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
                        break stream;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };
                stream
                    .write_all(
                        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
                    )
                    .unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).unwrap();
                replies.push(reply);
            }
            replies
        });
        let code =
            wait_for_callback(listener, "s", Instant::now() + Duration::from_secs(10)).unwrap();
        assert_eq!(code, "c0de");
        let replies = browser.join().unwrap();
        assert!(replies[0].starts_with("HTTP/1.1 404"));
        assert!(replies[1].starts_with("HTTP/1.1 200"));
        assert!(replies[1].contains("Signed in to Frameleaf"));
    }

    #[test]
    fn loopback_listener_gives_up_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert_eq!(
            wait_for_callback(listener, "s", Instant::now() + Duration::from_millis(120))
                .unwrap_err(),
            "cloud_sign_in_timed_out"
        );
    }

    #[test]
    fn candidates_are_ordered_local_wan_ipv6_custom_relay_https_first() {
        let ordered = order_candidates(vec![
            candidate("relay", "https://r.abc.frameleaf.net/", false),
            candidate("wan", "https://photos.example.com/", true),
            candidate("ipv6", "https://[2001:db8::1]:2283/", false),
            candidate("wan", "https://abc.frameleaf.net:44443/", false),
            candidate("local", "http://192.168.1.20:2283/", false),
            candidate(
                "local",
                "https://192-168-1-20.abc.frameleaf.net:2283",
                false,
            ),
            candidate(
                "local",
                "https://192-168-1-20.abc.frameleaf.net:2283/",
                false,
            ),
            candidate("wan", "https://user:pw@abc.frameleaf.net/", false),
        ]);
        let uris: Vec<&str> = ordered.iter().map(|c| c.uri.as_str()).collect();
        assert_eq!(
            uris,
            [
                "https://192-168-1-20.abc.frameleaf.net:2283/",
                "http://192.168.1.20:2283/",
                "https://abc.frameleaf.net:44443/",
                "https://[2001:db8::1]:2283/",
                "https://photos.example.com/",
                "https://r.abc.frameleaf.net/",
            ]
        );
    }

    #[test]
    fn the_best_candidate_that_answered_for_this_server_is_chosen() {
        let ordered = order_candidates(vec![
            candidate("local", "https://home.abc.frameleaf.net:2283/", false),
            candidate("wan", "https://abc.frameleaf.net:44443/", false),
            candidate("relay", "https://r.abc.frameleaf.net/", false),
        ]);
        let id = "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f";
        let results = vec![
            (
                "https://home.abc.frameleaf.net:2283/".to_string(),
                Err("server_unreachable_or_certificate_invalid".to_string()),
            ),
            (
                "https://abc.frameleaf.net:44443/".to_string(),
                Ok("another-server".to_string()),
            ),
            (
                "https://r.abc.frameleaf.net/".to_string(),
                Ok(id.to_string()),
            ),
        ];
        assert_eq!(
            select_candidate(&ordered, &results, id).unwrap().kind,
            "relay"
        );
        let results = vec![
            (
                "https://r.abc.frameleaf.net/".to_string(),
                Ok(id.to_string()),
            ),
            (
                "https://home.abc.frameleaf.net:2283/".to_string(),
                Ok(id.to_string()),
            ),
        ];
        assert_eq!(
            select_candidate(&ordered, &results, id).unwrap().kind,
            "local"
        );
        assert!(select_candidate(&ordered, &[], id).is_none());
    }

    #[test]
    fn instance_summaries_map_to_the_server_list_shape() {
        let servers = parse_instances(json!([{
            "instanceId": "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f",
            "id": "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f",
            "name": "Family photos",
            "version": "3.2.0",
            "status": "linked",
            "role": "owner",
            "lastSeenAt": "2026-11-03T10:00:00.000Z",
            "presence": "online",
            "region": "eu",
            "services": {"relay": "active", "backup": "none", "ml": "none"},
            "connections": [{"kind": "relay", "uri": "https://r.abc.frameleaf.net", "protocol": "https", "address": "r.abc.frameleaf.net", "port": 443, "local": false, "relay": true, "ipv6": false, "custom": false, "dnsRebindingProtection": true, "httpsRequired": true, "verified": true}],
            "identityKeys": [],
            "remoteAccess": {"entitled": true},
            "remoteEnabled": true
        }, {"not": "a server"}]))
        .unwrap();
        assert_eq!(servers.len(), 1);
        let server = &servers[0];
        assert_eq!(server.instance_id, "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f");
        assert_eq!(server.presence, "online");
        assert_eq!(
            server.last_seen_at.as_deref(),
            Some("2026-11-03T10:00:00.000Z")
        );
        assert!(server.remote_entitled);
        assert_eq!(
            server.connections,
            [CloudConnection {
                kind: "relay".into(),
                uri: "https://r.abc.frameleaf.net".into(),
                verified: true
            }]
        );
        assert_eq!(
            serde_json::to_value(server).unwrap()["last_seen_at"],
            json!("2026-11-03T10:00:00.000Z")
        );
        assert_eq!(
            parse_instances(json!({"instances": []})).unwrap(),
            Vec::<CloudServer>::new()
        );
        assert_eq!(
            parse_instances(json!("x")).unwrap_err(),
            "cloud_response_invalid"
        );
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn a_refused_server_token_keeps_clouds_reason() {
        assert_eq!(
            exchange_refusal("cloud_token_interaction_required".into()),
            "cloud_exchange_interaction_required"
        );
        assert_eq!(exchange_refusal("cloud_http_502".into()), "cloud_http_502");
    }

    #[test]
    fn a_typed_address_must_be_one_the_account_lists() {
        let listed = order_candidates(vec![Candidate {
            kind: "wan".into(),
            uri: "https://photos.example.com".into(),
            custom: true,
            verified: true,
        }]);
        let ok = |uri: &str| address_listed(&listed, &Url::parse(uri).unwrap());
        assert!(ok("https://photos.example.com/"));
        assert!(ok("https://PHOTOS.example.com"));
        assert!(!ok("https://photos.example.com:8443/"));
        assert!(!ok("https://evil.example.com/"));
        assert!(!ok("http://photos.example.com/"));
    }
}

#[cfg(test)]
mod server_step_tests {
    use super::*;

    #[test]
    fn a_step_goes_only_to_the_server_that_asked_for_it() {
        let step = ServerStep::default();
        assert!(step.server_for("txn").is_none());
        let base = Url::parse("http://192.168.1.20:2283/").unwrap();
        let pending = crate::server_steps::Pending {
            transaction: Zeroizing::new("txn".into()),
            methods: vec!["frameleaf".into(), "password".into(), "totp".into()],
            sent_to: None,
        };
        let outcome = serde_json::to_value(step.open(base.clone(), pending)).unwrap();
        assert_eq!(
            outcome,
            serde_json::json!({
                "status": "next", "transaction": "txn", "sentTo": null,
                "methods": ["frameleaf", "password", "totp"],
                "server": "http://192.168.1.20:2283/",
            })
        );
        assert_eq!(step.server_for("txn"), Some(base));
        // Another transaction, or a step that was finished, has no server to send a Password to.
        assert!(step.server_for("other").is_none());
        step.close();
        assert!(step.server_for("txn").is_none());
    }
}

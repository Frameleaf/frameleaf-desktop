use crate::{connection::SavedConnection, transport};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Client, Response, StatusCode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    error::Error as _,
    future::Future,
    io::{self, ErrorKind},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const MAX_ITEMS: usize = 1_000;
pub(super) const CHUNK: usize = 1024 * 1024;
const GRANT_PREFIX: &str = "flo_";
const GRANT_TOKEN_LEN: usize = GRANT_PREFIX.len() + 43;
const GRANT_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);
const GRANT_MIN_TTL: Duration = Duration::from_secs(60);
const GRANT_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone)]
struct CachedGrant {
    token: Zeroizing<String>,
    expires_at: Instant,
}

struct GrantCache {
    epoch: u64,
    entries: Option<HashMap<String, CachedGrant>>,
}

static GRANTS: Mutex<GrantCache> = Mutex::new(GrantCache {
    epoch: 0,
    entries: None,
});

fn grant_scope(saved: &SavedConnection) -> String {
    let mut scope = Sha256::new();
    for field in [
        &saved.server,
        &saved.server_id,
        &saved.account_id,
        &saved.token,
    ] {
        scope.update((field.len() as u64).to_be_bytes());
        scope.update(field.as_bytes());
    }
    format!("{:x}", scope.finalize())
}

fn grant_epoch() -> u64 {
    GRANTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .epoch
}

fn cached_grant(scope: &str) -> Option<Zeroizing<String>> {
    let mut guard = GRANTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let map = guard.entries.as_mut()?;
    let now = Instant::now();
    if let Some(entry) = map.get(scope) {
        if entry.expires_at > now + GRANT_REFRESH_MARGIN {
            return Some(entry.token.clone());
        }
    }
    map.remove(scope);
    None
}

/// Stores a newly acquired grant only if no `clear_all_grants()` ran since `expected_epoch`.
fn store_grant(
    expected_epoch: u64,
    scope: String,
    token: Zeroizing<String>,
    ttl: Duration,
) -> bool {
    let mut guard = GRANTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.epoch != expected_epoch {
        return false;
    }
    let map = guard.entries.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    map.retain(|_, grant| grant.expires_at > now);
    map.insert(
        scope,
        CachedGrant {
            token,
            expires_at: now + ttl,
        },
    );
    true
}

fn forget_grant(scope: &str) {
    let mut guard = GRANTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(map) = guard.entries.as_mut() {
        map.remove(scope);
    }
}

/// Discards all cached non-elevatable offline read grants and invalidates any in-flight grant
/// acquisition (e.g. on sign-out or library switch).
pub(crate) fn clear_all_grants() {
    let mut guard = GRANTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.epoch = guard.epoch.wrapping_add(1);
    if let Some(map) = guard.entries.as_mut() {
        map.clear();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantReply {
    token: String,
    expires_at: String,
    server_id: String,
    user_id: String,
}

#[derive(Debug)]
pub(crate) enum Access {
    Offline,
    Denied,
    Invalid,
    /// Older server without a non-elevatable offline grant whose shared session is PIN-unlocked.
    Elevated,
}
impl From<Access> for String {
    fn from(value: Access) -> Self {
        match value {
            Access::Offline => "offline_library_unreachable",
            Access::Denied => "offline_album_access_changed",
            Access::Invalid => "offline_album_response_invalid",
            Access::Elevated => "offline_album_session_elevated",
        }
        .into()
    }
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Media {
    pub id: Uuid,
    pub name: String,
    pub mime: String,
    pub checksum: String,
}

#[derive(Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Plan {
    pub id: Uuid,
    pub name: String,
    pub items: Vec<Media>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Album {
    id: Uuid,
    album_name: String,
    kind: String,
    is_locked: Option<bool>,
    album_users: Vec<Member>,
}
#[derive(Deserialize)]
struct Member {
    user: User,
    role: String,
}
#[derive(Deserialize)]
struct User {
    id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    items: Vec<Item>,
    next_cursor: Option<Cursor>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Item {
    Asset { asset: Asset },
    Bookmark,
}
#[derive(Deserialize)]
struct Cursor {
    kind: String,
    id: Uuid,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    id: Uuid,
    owner_id: Option<String>,
    original_file_name: Option<String>,
    original_mime_type: Option<String>,
    checksum: Option<String>,
    visibility: Option<String>,
    is_trashed: Option<bool>,
    #[serde(rename = "type")]
    kind: String,
}

fn shared_client() -> Result<Client, Access> {
    #[cfg(not(test))]
    {
        static SHARED: std::sync::Mutex<Option<(std::time::Instant, Client)>> =
            std::sync::Mutex::new(None);
        let mut shared = SHARED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((_, client)) = shared
            .as_ref()
            .filter(|(built, _)| built.elapsed() < Duration::from_secs(60))
        {
            return Ok(client.clone());
        }
        let client = transport::streaming_client_builder()
            .dns_resolver(Arc::new(OfflineDns))
            .connect_timeout(Duration::from_secs(3))
            .pool_idle_timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| Access::Invalid)?;
        *shared = Some((std::time::Instant::now(), client.clone()));
        Ok(client)
    }
    #[cfg(test)]
    transport::streaming_client_builder()
        .dns_resolver(Arc::new(OfflineDns))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(|_| Access::Invalid)
}

async fn acquire_grant(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
) -> Result<Option<(Zeroizing<String>, Duration)>, Access> {
    let url = base
        .join("api/desktop/offline-grant")
        .map_err(|_| Access::Invalid)?;
    let timeout = Duration::from_secs(8);
    let response = tokio::time::timeout(timeout, client.post(url).bearer_auth(&saved.token).send())
        .await
        .map_err(|_| Access::Offline)?
        .map_err(|error| classify_connection(&error))?;
    if matches!(
        response.status(),
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
    ) {
        return Ok(None);
    }
    classify_status(response.status())?;
    let reply: GrantReply =
        tokio::time::timeout(timeout, transport::json_limit(response, 64 * 1024))
            .await
            .map_err(|_| Access::Offline)?
            .map_err(|_| Access::Invalid)?;
    if reply.server_id != saved.server_id || reply.user_id != saved.account_id {
        return Err(Access::Denied);
    }
    if !reply.token.starts_with(GRANT_PREFIX)
        || reply.token.len() != GRANT_TOKEN_LEN
        || !reply.token[GRANT_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(Access::Invalid);
    }
    let parsed_expiry =
        OffsetDateTime::parse(&reply.expires_at, &Rfc3339).map_err(|_| Access::Invalid)?;
    let remaining = parsed_expiry - OffsetDateTime::now_utc();
    if remaining.is_negative() || remaining.is_zero() {
        return Err(Access::Invalid);
    }
    let ttl = Duration::from_secs(remaining.whole_seconds().max(0) as u64)
        .clamp(GRANT_MIN_TTL, GRANT_MAX_TTL);
    Ok(Some((Zeroizing::new(reply.token), ttl)))
}

/// Explicitly distinguishes grant-authenticated libraries from older servers so a failed grant
/// refresh can NEVER fall back to sending the interactive (potentially PIN-elevated) session token.
enum AuthMode {
    Grant(Mutex<Option<Zeroizing<String>>>),
    LegacySession,
}

pub(crate) struct Library<'a> {
    client: Client,
    base: Url,
    saved: &'a SavedConnection,
    scope: String,
    auth: AuthMode,
}
impl<'a> Library<'a> {
    pub(crate) async fn connect(saved: &'a SavedConnection) -> Result<Self, Access> {
        if saved.server_id.is_empty() || saved.account_id.is_empty() {
            return Err(Access::Denied);
        }
        let client = shared_client()?;
        let base =
            crate::connection::normalize_server(&saved.server).map_err(|_| Access::Denied)?;
        let scope = grant_scope(saved);
        let started_epoch = grant_epoch();
        let auth = match cached_grant(&scope) {
            Some(token) => AuthMode::Grant(Mutex::new(Some(token))),
            None => match acquire_grant(&client, &base, saved).await? {
                Some((token, ttl)) => {
                    if !store_grant(started_epoch, scope.clone(), token.clone(), ttl) {
                        return Err(Access::Denied);
                    }
                    AuthMode::Grant(Mutex::new(Some(token)))
                }
                None => AuthMode::LegacySession,
            },
        };
        let library = Self {
            client,
            base,
            saved,
            scope,
            auth,
        };
        let caps: crate::connection::Capabilities = library
            .json("api/desktop/capabilities", &[])
            .await
            .map_err(|access| match access {
                Access::Denied => Access::Invalid,
                other => other,
            })?;
        if caps.protocol_version != 1 || caps.server_id != saved.server_id {
            return Err(Access::Denied);
        }
        let owner: User = library.json("api/users/me", &[]).await?;
        if owner.id != saved.account_id {
            return Err(Access::Denied);
        }
        Ok(library)
    }

    /// True when authenticated with the server's non-elevatable offline read grant.
    pub(crate) fn using_grant(&self) -> bool {
        matches!(self.auth, AuthMode::Grant(_))
    }

    fn bearer(&self) -> Result<Zeroizing<String>, Access> {
        match &self.auth {
            AuthMode::Grant(slot) => slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
                .ok_or(Access::Denied),
            AuthMode::LegacySession => Ok(Zeroizing::new(self.saved.token.clone())),
        }
    }

    async fn refresh_grant(&self) -> Result<(), Access> {
        let AuthMode::Grant(slot) = &self.auth else {
            return Err(Access::Denied);
        };
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        forget_grant(&self.scope);
        let started_epoch = grant_epoch();
        match acquire_grant(&self.client, &self.base, self.saved).await {
            Ok(Some((token, ttl))) => {
                if !store_grant(started_epoch, self.scope.clone(), token.clone(), ttl) {
                    return Err(Access::Denied);
                }
                *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(token);
                Ok(())
            }
            Ok(None) => Err(Access::Denied),
            Err(access) => Err(access),
        }
    }

    async fn request(
        &self,
        path: &str,
        query: &[(&str, &str)],
        header_timeout: Duration,
    ) -> Result<Response, Access> {
        let url = self.base.join(path).map_err(|_| Access::Invalid)?;
        let response = self
            .send(
                || Ok(self.client.get(url.clone()).query(query)),
                header_timeout,
            )
            .await?;
        classify_status(response.status())?;
        Ok(response)
    }

    async fn send(
        &self,
        build: impl Fn() -> Result<reqwest::RequestBuilder, Access>,
        header_timeout: Duration,
    ) -> Result<Response, Access> {
        let used_grant = self.using_grant();
        let token = self.bearer()?;
        let response = tokio::time::timeout(header_timeout, build()?.bearer_auth(&*token).send())
            .await
            .map_err(|_| Access::Offline)?
            .map_err(|error| classify_connection(&error))?;
        if used_grant && response.status() == StatusCode::UNAUTHORIZED {
            self.refresh_grant().await?;
            let refreshed = self.bearer()?;
            return tokio::time::timeout(header_timeout, build()?.bearer_auth(&*refreshed).send())
                .await
                .map_err(|_| Access::Offline)?
                .map_err(|error| classify_connection(&error));
        }
        Ok(response)
    }

    /// The account this library was checked against.
    pub(crate) fn account(&self) -> &str {
        &self.saved.account_id
    }

    /// Whether the shared desktop session is PIN-unlocked on an older server without a grant.
    pub(crate) async fn is_elevated(&self) -> Result<bool, Access> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct AuthStatus {
            is_elevated: bool,
        }
        Ok(self
            .fetch::<AuthStatus>("api/auth/status", None)
            .await?
            .is_elevated)
    }

    /// FL-868: a list or a search (with `body`), whose reply can be far larger than an album page.
    pub(crate) async fn fetch<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<T, Access> {
        let url = self.base.join(path).map_err(|_| Access::Invalid)?;
        let timeout = Duration::from_secs(30);
        let response = self
            .send(
                || {
                    Ok(match body {
                        Some(body) => self.client.post(url.clone()).json(body),
                        None => self.client.get(url.clone()),
                    })
                },
                timeout,
            )
            .await?;
        classify_status(response.status())?;
        tokio::time::timeout(timeout, transport::json_limit(response, 16 * 1024 * 1024))
            .await
            .map_err(|_| Access::Offline)?
            .map_err(|_| Access::Invalid)
    }

    /// FL-868: what the server says of one thing: its status, and its JSON when it is there.
    pub(crate) async fn look(
        &self,
        path: &str,
    ) -> Result<(StatusCode, Option<serde_json::Value>), Access> {
        let url = self.base.join(path).map_err(|_| Access::Invalid)?;
        let timeout = Duration::from_secs(30);
        let response = self
            .send(|| Ok(self.client.get(url.clone())), timeout)
            .await?;
        let status = response.status();
        if status != StatusCode::OK {
            return Ok((status, None));
        }
        let value: Option<serde_json::Value> =
            tokio::time::timeout(timeout, transport::json_limit(response, 1024 * 1024))
                .await
                .map_err(|_| Access::Offline)?
                .ok();
        Ok((status, value))
    }

    /// FL-868: a file from byte `from` on, and only if it is still the version `if_range` names
    /// when one is given. A server may answer with the whole file (200), the rest of it (206) or
    /// that there is no such range (416); the caller tells them apart.
    pub(crate) async fn ranged(
        &self,
        path: &str,
        query: &[(&str, &str)],
        from: u64,
        if_range: Option<&str>,
    ) -> Result<Response, Access> {
        let url = self.base.join(path).map_err(|_| Access::Invalid)?;
        let response = self
            .send(
                || {
                    let mut request = self.client.get(url.clone()).query(query);
                    if from > 0 {
                        request = request.header(reqwest::header::RANGE, format!("bytes={from}-"));
                        if let Some(version) = if_range {
                            request = request.header(reqwest::header::IF_RANGE, version);
                        }
                    }
                    Ok(request)
                },
                Duration::from_secs(30),
            )
            .await?;
        if !matches!(
            response.status(),
            StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE
        ) {
            classify_status(response.status())?;
        }
        Ok(response)
    }

    async fn json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, Access> {
        let timeout = Duration::from_secs(8);
        let response = self.request(path, query, timeout).await?;
        tokio::time::timeout(timeout, transport::json_limit(response, 1024 * 1024))
            .await
            .map_err(|_| Access::Offline)?
            .map_err(|_| Access::Invalid)
    }

    pub async fn plan(&self, id: Uuid) -> Result<Plan, Access> {
        // Older servers without a non-elevatable offline grant must not plan while PIN-unlocked.
        if !self.using_grant() && self.is_elevated().await? {
            return Err(Access::Elevated);
        }
        let album: Album = self.json(&format!("api/albums/{id}"), &[]).await?;
        if album.id != id
            || album.kind != "album"
            || album.is_locked != Some(false)
            || !album
                .album_users
                .iter()
                .any(|member| member.role == "owner" && member.user.id == self.saved.account_id)
        {
            return Err(Access::Denied);
        }
        let mut items = BTreeMap::new();
        let mut previous = None;
        let path = format!("api/albums/{id}/items");
        for _ in 0..=MAX_ITEMS / 100 {
            let after = previous.map(|id: Uuid| id.to_string());
            let query = after.as_ref().map_or_else(
                || vec![("limit", "100")],
                |id| {
                    vec![
                        ("limit", "100"),
                        ("afterKind", "asset"),
                        ("afterId", id.as_str()),
                    ]
                },
            );
            let page: Page = self.json(&path, &query).await?;
            for entry in page.items {
                if let Item::Asset { asset } = entry {
                    let Some(item) = asset.eligible(&self.saved.account_id)? else {
                        continue;
                    };
                    if items.insert(item.id, item).is_some() || items.len() > MAX_ITEMS {
                        return Err(Access::Invalid);
                    }
                }
            }
            match page.next_cursor {
                Some(cursor)
                    if cursor.kind == "asset" && previous.is_none_or(|id| cursor.id > id) =>
                {
                    previous = Some(cursor.id);
                }
                Some(cursor) if cursor.kind != "bookmark" => return Err(Access::Invalid),
                _ => {
                    if !self.using_grant() && self.is_elevated().await? {
                        return Err(Access::Elevated);
                    }
                    return Ok(Plan {
                        id,
                        name: album
                            .album_name
                            .chars()
                            .filter(|char| !char.is_control())
                            .take(256)
                            .collect(),
                        items: items.into_values().collect(),
                    });
                }
            }
        }
        Err(Access::Invalid)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn original(
        &self,
        item: &Media,
        limit: u64,
        mut write: impl FnMut(u64, Vec<u8>) -> Result<(), String>,
    ) -> Result<u64, String> {
        self.original_async(item, limit, |block, plaintext| {
            let result = write(block, plaintext);
            async move { result }
        })
        .await
    }

    pub async fn original_async<F, Fut>(
        &self,
        item: &Media,
        limit: u64,
        mut write: F,
    ) -> Result<u64, String>
    where
        F: FnMut(u64, Vec<u8>) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let mut response = self
            .request(
                &format!("api/assets/{}/original", item.id),
                &[("edited", "false")],
                Duration::from_secs(30),
            )
            .await?;
        let expected = response.content_length();
        if expected.is_some_and(|bytes| bytes > limit) {
            return Err("offline_album_storage_limit".into());
        }
        let mut bytes = 0u64;
        let mut index = 0u64;
        let mut pending = Vec::with_capacity(CHUNK);
        let mut checksum = Checksum::new(&item.checksum).ok_or("offline_album_original_changed")?;
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(30), response.chunk())
            .await
            .map_err(|_| "offline_album_interrupted")?
            .map_err(|_| "offline_album_interrupted")?
        {
            bytes = bytes
                .checked_add(chunk.len() as u64)
                .filter(|bytes| *bytes <= limit)
                .ok_or("offline_album_storage_limit")?;
            checksum.update(&chunk);
            let mut input = chunk.as_ref();
            while !input.is_empty() {
                let (head, tail) = input.split_at(input.len().min(CHUNK - pending.len()));
                pending.extend_from_slice(head);
                input = tail;
                if pending.len() == CHUNK {
                    write(
                        index,
                        std::mem::replace(&mut pending, Vec::with_capacity(CHUNK)),
                    )
                    .await?;
                    index += 1;
                }
            }
        }
        if bytes == 0 || expected.is_some_and(|expected| expected != bytes) || !checksum.valid() {
            return Err("offline_album_original_changed".into());
        }
        if !pending.is_empty() {
            write(index, pending).await?;
        }
        Ok(bytes)
    }
}

impl Asset {
    fn eligible(self, owner: &str) -> Result<Option<Media>, Access> {
        if self.owner_id.as_deref() != Some(owner)
            || self.is_trashed != Some(false)
            || !matches!(self.visibility.as_deref(), Some("timeline" | "archive"))
            || !matches!(self.kind.as_str(), "IMAGE" | "VIDEO")
        {
            return Ok(None);
        }
        let checksum = self.checksum.ok_or(Access::Invalid)?;
        if !STANDARD
            .decode(&checksum)
            .is_ok_and(|bytes| matches!(bytes.len(), 20 | 32))
        {
            return Err(Access::Invalid);
        }
        let name: String = self
            .original_file_name
            .ok_or(Access::Invalid)?
            .chars()
            .filter(|char| !char.is_control() && !matches!(char, '/' | '\\'))
            .take(256)
            .collect();
        let mime = self
            .original_mime_type
            .as_deref()
            .filter(|value| {
                matches!(
                    *value,
                    "image/jpeg"
                        | "image/png"
                        | "image/gif"
                        | "image/webp"
                        | "image/avif"
                        | "image/heic"
                        | "image/heif"
                        | "video/mp4"
                        | "video/webm"
                        | "video/quicktime"
                )
            })
            .unwrap_or("application/octet-stream")
            .into();
        Ok(Some(Media {
            id: self.id,
            name,
            mime,
            checksum,
        }))
    }
}

pub(crate) enum Checksum {
    Sha1(sha1::Sha1, Vec<u8>),
    Sha256(Sha256, Vec<u8>),
}
impl Checksum {
    pub(crate) fn new(value: &str) -> Option<Self> {
        let expected = STANDARD.decode(value).ok()?;
        match expected.len() {
            20 => Some(Self::Sha1(sha1::Sha1::new(), expected)),
            32 => Some(Self::Sha256(Sha256::new(), expected)),
            _ => None,
        }
    }
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hash, _) => hash.update(bytes),
            Self::Sha256(hash, _) => hash.update(bytes),
        }
    }
    pub(crate) fn valid(self) -> bool {
        match self {
            Self::Sha1(hash, expected) => hash.finalize()[..] == expected,
            Self::Sha256(hash, expected) => hash.finalize()[..] == expected,
        }
    }
}

struct OfflineDns;
impl Resolve for OfflineDns {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map_err(dns_unreachable)?
                .collect();
            // A name reached over plain HTTP connects only to home-network addresses.
            let addresses = crate::connection::home_addresses(name.as_str(), addresses)
                .map_err(|_| io::Error::from(ErrorKind::HostUnreachable))?;
            if addresses.is_empty() {
                return Err(io::Error::from(ErrorKind::HostUnreachable).into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn dns_unreachable(error: io::Error) -> io::Error {
    io::Error::new(ErrorKind::HostUnreachable, error)
}

fn classify_status(status: StatusCode) -> Result<(), Access> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            Err(Access::Offline)
        }
        StatusCode::UNAUTHORIZED
        | StatusCode::FORBIDDEN
        | StatusCode::NOT_FOUND
        | StatusCode::GONE => Err(Access::Denied),
        _ => Err(Access::Invalid),
    }
}

fn classify_connection(error: &reqwest::Error) -> Access {
    if error.is_timeout() && error.is_connect() {
        return Access::Offline;
    }
    let mut cause = error.source();
    while let Some(value) = cause {
        if let Some(io) = value.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::AddrNotAvailable
                    | ErrorKind::NotConnected
            ) {
                return Access::Offline;
            }
        }
        cause = value.source();
    }
    Access::Invalid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches_checksum(bytes: &[u8], value: &str) -> bool {
        let mut checksum = Checksum::new(value).unwrap();
        checksum.update(bytes);
        checksum.valid()
    }

    #[test]
    fn transient_gateway_statuses_allow_the_bounded_offline_path() {
        for status in [502, 503, 504] {
            assert!(matches!(
                classify_status(StatusCode::from_u16(status).unwrap()),
                Err(Access::Offline)
            ));
        }
        assert!(matches!(
            classify_status(StatusCode::UNAUTHORIZED),
            Err(Access::Denied)
        ));
        assert!(matches!(
            classify_status(StatusCode::INTERNAL_SERVER_ERROR),
            Err(Access::Invalid)
        ));
    }

    #[tokio::test]
    async fn a_dns_failure_allows_the_bounded_offline_path() {
        struct FailedDns;
        impl Resolve for FailedDns {
            fn resolve(&self, _: Name) -> Resolving {
                Box::pin(async {
                    Err(dns_unreachable(io::Error::other("synthetic unavailable DNS")).into())
                })
            }
        }
        let client = transport::client_builder()
            .no_proxy()
            .dns_resolver(Arc::new(FailedDns))
            .build()
            .unwrap();
        let error = client
            .get("https://fixture.invalid/")
            .send()
            .await
            .unwrap_err();
        assert!(matches!(classify_connection(&error), Access::Offline));
    }

    #[test]
    fn only_owned_visible_originals_with_real_checksums_are_eligible() {
        let owner = Uuid::new_v4().to_string();
        let checksum = STANDARD.encode(Sha256::digest(b"original"));
        for (visibility, claimed, eligible) in [
            ("timeline", owner.as_str(), true),
            ("locked", owner.as_str(), false),
            ("hidden", owner.as_str(), false),
            ("archive", "other", false),
        ] {
            let asset = Asset {
                id: Uuid::new_v4(),
                owner_id: Some(claimed.into()),
                original_file_name: Some("original.jpg".into()),
                original_mime_type: Some("image/jpeg".into()),
                checksum: Some(checksum.clone()),
                visibility: Some(visibility.into()),
                is_trashed: Some(false),
                kind: "IMAGE".into(),
            };
            assert_eq!(asset.eligible(&owner).ok().flatten().is_some(), eligible);
        }
        assert!(matches_checksum(b"original", &checksum));
        assert!(matches_checksum(
            b"original",
            &STANDARD.encode(sha1::Sha1::digest(b"original"))
        ));
        assert!(!matches_checksum(b"altered!", &checksum));
    }

    #[tokio::test]
    async fn library_acquires_non_elevatable_grant_and_refreshes_on_401() {
        use crate::copy_upload::tests::{protocol, Server};
        use serde_json::json;

        let owner = Uuid::new_v4().to_string();
        let album_id = Uuid::new_v4();
        let item_id = Uuid::new_v4();
        let checksum = STANDARD.encode(Sha256::digest(b"original"));
        let grant_one = format!("flo_{}", "C".repeat(43));
        let grant_two = format!("flo_{}", "D".repeat(43));
        let issued = Arc::new(Mutex::new(0usize));
        let issued_srv = issued.clone();
        let owner_srv = owner.clone();
        let g1 = grant_one.clone();
        let g2 = grant_two.clone();

        let server = Server::handle(move |headers, _| {
            let json = "Content-Type: application/json\r\n";
            let has_bearer = |token: &str| {
                headers.contains(&format!("\r\nauthorization: Bearer {token}\r\n"))
                    || headers.contains(&format!("\r\nAuthorization: Bearer {token}\r\n"))
            };
            if headers.starts_with("POST /api/desktop/offline-grant ") {
                assert!(has_bearer("session-token"), "{headers}");
                let mut count = issued_srv.lock().unwrap();
                *count += 1;
                let token = if *count == 1 {
                    g1.as_str()
                } else {
                    g2.as_str()
                };
                return protocol(
                    200,
                    json,
                    &json!({
                        "token": token,
                        "expiresAt": "2099-01-01T00:00:00.000Z",
                        "serverId": "nas-grant",
                        "userId": owner_srv,
                    })
                    .to_string(),
                );
            }
            assert!(!headers.starts_with("GET /api/auth/status "), "{headers}");
            assert!(!has_bearer("session-token"), "{headers}");
            if headers.starts_with("GET /api/desktop/capabilities ") {
                protocol(
                    200,
                    json,
                    r#"{"protocolVersion":1,"serverId":"nas-grant","features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}}"#,
                )
            } else if headers.starts_with("GET /api/users/me ") {
                protocol(200, json, &json!({ "id": owner_srv }).to_string())
            } else if headers.starts_with(&format!("GET /api/albums/{album_id} ")) {
                if has_bearer(&g1) {
                    return protocol(401, json, r#"{"message":"expired"}"#);
                }
                assert!(has_bearer(&g2), "{headers}");
                protocol(
                    200,
                    json,
                    &json!({
                        "id": album_id,
                        "albumName": "Trip",
                        "kind": "album",
                        "isLocked": false,
                        "albumUsers": [{ "user": { "id": owner_srv }, "role": "owner" }],
                    })
                    .to_string(),
                )
            } else if headers.starts_with(&format!("GET /api/albums/{album_id}/items")) {
                assert!(has_bearer(&g2), "{headers}");
                protocol(
                    200,
                    json,
                    &json!({
                        "items": [{
                            "kind": "asset",
                            "asset": {
                                "id": item_id,
                                "ownerId": owner_srv,
                                "type": "IMAGE",
                                "originalFileName": "photo.jpg",
                                "originalMimeType": "image/jpeg",
                                "visibility": "timeline",
                                "isTrashed": false,
                                "checksum": checksum,
                            }
                        }],
                        "nextCursor": null,
                    })
                    .to_string(),
                )
            } else {
                panic!("unexpected request: {headers}");
            }
        });

        let saved = SavedConnection {
            server: server.base.to_string(),
            server_id: "nas-grant".into(),
            account_id: owner,
            name: "Grant Fixture".into(),
            token: "session-token".into(),
            device_name: "Fixture".into(),
            mode: "client-worker".into(),
            device_id: None,
            network: None,
            signed_in_at: None,
        };
        let library = Library::connect(&saved).await.ok().unwrap();
        assert!(library.using_grant());
        let plan = library.plan(album_id).await.ok().unwrap();
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].id, item_id);
        assert_eq!(*issued.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn older_server_fallback_refuses_offline_album_plan_while_elevated() {
        use crate::copy_upload::tests::{protocol, Server};
        use serde_json::json;

        for (grant_status, elevated_at) in [(404u16, 0usize), (405u16, 1usize)] {
            let owner = Uuid::new_v4().to_string();
            let album_id = Uuid::new_v4();
            let owner_srv = owner.clone();
            let asked = Arc::new(Mutex::new(0usize));
            let asked_srv = asked.clone();

            let server = Server::handle(move |headers, _| {
                let json = "Content-Type: application/json\r\n";
                if headers.starts_with("POST /api/desktop/offline-grant ") {
                    protocol(grant_status, json, r#"{"message":"not supported"}"#)
                } else if headers.starts_with("GET /api/desktop/capabilities ") {
                    protocol(
                        200,
                        json,
                        r#"{"protocolVersion":1,"serverId":"nas-old","features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}}"#,
                    )
                } else if headers.starts_with("GET /api/users/me ") {
                    protocol(200, json, &json!({ "id": owner_srv }).to_string())
                } else if headers.starts_with("GET /api/auth/status ") {
                    let mut count = asked_srv.lock().unwrap();
                    *count += 1;
                    let elevated = *count > elevated_at;
                    protocol(200, json, &json!({ "isElevated": elevated }).to_string())
                } else if headers.starts_with(&format!("GET /api/albums/{album_id} ")) {
                    protocol(
                        200,
                        json,
                        &json!({
                            "id": album_id,
                            "albumName": "Trip",
                            "kind": "album",
                            "isLocked": false,
                            "albumUsers": [{ "user": { "id": owner_srv }, "role": "owner" }],
                        })
                        .to_string(),
                    )
                } else if headers.starts_with(&format!("GET /api/albums/{album_id}/items")) {
                    protocol(200, json, r#"{"items":[],"nextCursor":null}"#)
                } else {
                    panic!("unexpected request: {headers}");
                }
            });

            let saved = SavedConnection {
                server: server.base.to_string(),
                server_id: "nas-old".into(),
                account_id: owner,
                name: "Old Fixture".into(),
                token: "session-token".into(),
                device_name: "Fixture".into(),
                mode: "client-worker".into(),
                device_id: None,
                network: None,
                signed_in_at: None,
            };
            let library = Library::connect(&saved).await.ok().unwrap();
            assert!(!library.using_grant());
            assert!(matches!(
                library.plan(album_id).await,
                Err(Access::Elevated)
            ));
            assert_eq!(*asked.lock().unwrap(), elevated_at + 1);
        }
    }

    #[tokio::test]
    async fn failed_grant_refresh_fails_closed_and_never_falls_back_to_session_token() {
        use crate::copy_upload::tests::{protocol, Server};
        use serde_json::json;

        for refresh_status in [500u16, 404u16] {
            let owner = Uuid::new_v4().to_string();
            let album_id = Uuid::new_v4();
            let grant_one = format!("flo_{}", "E".repeat(43));
            let issued = Arc::new(Mutex::new(0usize));
            let issued_srv = issued.clone();
            let album_requests = Arc::new(Mutex::new(0usize));
            let album_requests_srv = album_requests.clone();
            let owner_srv = owner.clone();
            let g1 = grant_one.clone();

            let server = Server::handle(move |headers, _| {
                let json = "Content-Type: application/json\r\n";
                let has_bearer = |token: &str| {
                    headers.contains(&format!("\r\nauthorization: Bearer {token}\r\n"))
                        || headers.contains(&format!("\r\nAuthorization: Bearer {token}\r\n"))
                };
                if headers.starts_with("POST /api/desktop/offline-grant ") {
                    let mut count = issued_srv.lock().unwrap();
                    *count += 1;
                    if *count == 1 {
                        return protocol(
                            200,
                            json,
                            &json!({
                                "token": g1,
                                "expiresAt": "2099-01-01T00:00:00.000Z",
                                "serverId": "nas-failclosed",
                                "userId": owner_srv,
                            })
                            .to_string(),
                        );
                    }
                    return protocol(refresh_status, json, r#"{"message":"refresh failed"}"#);
                }
                assert!(
                    !has_bearer("session-token"),
                    "grant-mode Library must NEVER downgrade to raw session token: {headers}"
                );
                if headers.starts_with("GET /api/desktop/capabilities ") {
                    protocol(
                        200,
                        json,
                        r#"{"protocolVersion":1,"serverId":"nas-failclosed","features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}}"#,
                    )
                } else if headers.starts_with("GET /api/users/me ") {
                    protocol(200, json, &json!({ "id": owner_srv }).to_string())
                } else if headers.starts_with(&format!("GET /api/albums/{album_id} ")) {
                    *album_requests_srv.lock().unwrap() += 1;
                    protocol(401, json, r#"{"message":"revoked"}"#)
                } else {
                    panic!("unexpected request: {headers}");
                }
            });

            let saved = SavedConnection {
                server: server.base.to_string(),
                server_id: "nas-failclosed".into(),
                account_id: owner,
                name: "Fail-Closed Fixture".into(),
                token: "session-token".into(),
                device_name: "Fixture".into(),
                mode: "client-worker".into(),
                device_id: None,
                network: None,
                signed_in_at: None,
            };
            let library = Library::connect(&saved).await.ok().unwrap();
            assert!(library.using_grant());
            // First plan triggers 401 -> refresh fails -> error.
            assert!(library.plan(album_id).await.is_err());
            assert_eq!(*album_requests.lock().unwrap(), 1);
            // Reusing the same Library instance fails closed immediately without hitting the server
            // with `saved.token`.
            assert!(matches!(library.plan(album_id).await, Err(Access::Denied)));
            assert_eq!(*album_requests.lock().unwrap(), 1);
            assert!(library.using_grant());
        }
    }

    #[test]
    fn clear_all_grants_epoch_prevents_stale_grant_from_repopulating_cache() {
        let scope = format!("epoch-test-{}", Uuid::new_v4());
        let started_epoch = grant_epoch();
        clear_all_grants();
        let stale_stored = store_grant(
            started_epoch,
            scope.clone(),
            Zeroizing::new(format!("flo_{}", "Z".repeat(43))),
            Duration::from_secs(3600),
        );
        assert!(
            !stale_stored,
            "stale in-flight grant must not repopulate cache after clear"
        );
        assert!(cached_grant(&scope).is_none());

        let current_epoch = grant_epoch();
        assert!(store_grant(
            current_epoch,
            scope.clone(),
            Zeroizing::new(format!("flo_{}", "Y".repeat(43))),
            Duration::from_secs(3600),
        ));
        assert!(cached_grant(&scope).is_some());
        forget_grant(&scope);
    }
}

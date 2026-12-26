//! Finding Frameleaf servers on the local network (DNS-SD `_frameleaf._tcp`), the record the
//! server advertises in `server/src/services/lan-discovery.service.ts`: TXT keys `id`, `name`,
//! `scheme`, `setup`, `linked` and `cloud`; the port lives in the SRV record only.

use crate::connection::{may_move, SavedConnection};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};
use tauri::WebviewWindow;
use url::Url;

pub(crate) const SERVICE_TYPE: &str = "_frameleaf._tcp.local.";
/// How long one browse listens before answering; a record usually arrives well within a second.
const BROWSE_FOR: Duration = Duration::from_millis(2500);
/// How long an advertised address may take to answer for its server before the name is kept.
const ANSWER_WITHIN: Duration = Duration::from_secs(2);
/// A TXT value longer than this is not one of ours.
const MAX_VALUE: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DiscoveredServer {
    pub name: String,
    pub id: String,
    /// `scheme://host:port`, the address to type in or to connect to.
    pub url: String,
    pub host: String,
    pub port: u16,
    pub addresses: Vec<String>,
    /// `needed` while the server has no administrator, else `complete`.
    pub setup: String,
    pub linked: bool,
    /// `available` when the server can link to Frameleaf Cloud, else `unavailable`.
    pub cloud: String,
}

/// The TXT record and SRV details of one resolved instance, as one record.
pub(crate) fn parse_record(
    txt: &BTreeMap<String, String>,
    hostname: &str,
    port: u16,
    addresses: &[IpAddr],
) -> Option<DiscoveredServer> {
    let value = |key: &str| {
        txt.get(key)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty() && value.len() <= MAX_VALUE)
    };
    let id = value("id")?;
    let name = value("name")?;
    if port == 0 {
        return None;
    }
    let scheme = match value("scheme") {
        // FL-435: the server only ever listens on plain HTTP unless something in front of it says otherwise.
        None => "http",
        Some(scheme @ ("http" | "https")) => scheme,
        Some(_) => return None,
    };
    let setup = match value("setup") {
        Some("needed") => "needed",
        _ => "complete",
    };
    let linked = value("linked") == Some("true");
    let cloud = match value("cloud") {
        Some("available") => "available",
        _ => "unavailable",
    };
    let mut sorted: Vec<&IpAddr> = addresses.iter().collect();
    sorted.sort_by_key(|address| (address.is_ipv6(), address.to_string()));
    sorted.dedup();
    let addresses: Vec<String> = sorted.iter().map(|address| address.to_string()).collect();
    let host = hostname.trim().trim_end_matches('.').to_string();
    let host = if host.is_empty() {
        match sorted.first() {
            Some(IpAddr::V4(v4)) => v4.to_string(),
            Some(IpAddr::V6(v6)) => format!("[{v6}]"),
            None => return None,
        }
    } else {
        host
    };
    Some(DiscoveredServer {
        name: name.to_string(),
        id: id.to_string(),
        url: format!("{scheme}://{host}:{port}"),
        host,
        port,
        addresses,
        setup: setup.into(),
        linked,
        cloud: cloud.into(),
    })
}

fn from_info(info: &ServiceInfo) -> Option<DiscoveredServer> {
    let mut txt = BTreeMap::new();
    for key in ["id", "name", "scheme", "setup", "linked", "cloud"] {
        if let Some(value) = info.get_property_val_str(key) {
            txt.insert(key.to_string(), value.to_string());
        }
    }
    let addresses: Vec<IpAddr> = info.get_addresses().iter().copied().collect();
    parse_record(&txt, info.get_hostname(), info.get_port(), &addresses)
}

/// The same server answers once per interface; one entry keeps every address it was seen on.
pub(crate) fn merge(found: &mut Vec<DiscoveredServer>, server: DiscoveredServer) {
    if let Some(existing) = found.iter_mut().find(|item| item.id == server.id) {
        for address in server.addresses {
            if !existing.addresses.contains(&address) {
                existing.addresses.push(address);
            }
        }
        return;
    }
    found.push(server);
}

fn browse() -> Result<Vec<DiscoveredServer>, String> {
    struct DaemonGuard(ServiceDaemon);
    impl Drop for DaemonGuard {
        fn drop(&mut self) {
            let _ = self.0.stop_browse(SERVICE_TYPE);
            let _ = self.0.shutdown();
        }
    }
    let daemon = DaemonGuard(ServiceDaemon::new().map_err(|_| "discovery_unavailable")?);
    let receiver = daemon
        .0
        .browse(SERVICE_TYPE)
        .map_err(|_| "discovery_unavailable")?;
    let deadline = Instant::now() + BROWSE_FOR;
    let mut found = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match receiver.recv_timeout(remaining) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                if let Some(server) = from_info(&info) {
                    merge(&mut found, server);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    drop(daemon);
    found.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    Ok(found)
}

/// The address to connect to: the first advertised one that answers as this server. The
/// advertised name (`frameleaf-<id>.local`) exists only in multicast DNS, which many computers
/// look up slowly or not at all, while the record already carries the addresses. An address is
/// asked first because a host also lists ones that lead nowhere from here (Docker bridges).
/// HTTPS keeps the name its certificate is for, and so does a server no address answered for.
async fn with_answering_address(mut server: DiscoveredServer) -> DiscoveredServer {
    if !server.url.starts_with("http://") {
        return server;
    }
    let Ok(client) = crate::transport::client() else {
        return server;
    };
    let asked: Vec<_> = server
        .addresses
        .iter()
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .filter_map(|ip| {
            let origin = std::net::SocketAddr::new(ip, server.port);
            url::Url::parse(&format!("http://{origin}")).ok()
        })
        .filter(|base| base.host().is_some_and(crate::connection::is_local_network))
        .map(|base| {
            let answer = tokio::time::timeout(
                ANSWER_WITHIN,
                crate::cloud_account::probe(client.clone(), base.clone()),
            );
            (base, tauri::async_runtime::spawn(answer))
        })
        .collect();
    for (base, answer) in asked {
        if matches!(answer.await, Ok(Ok(Ok(id))) if id == server.id) {
            server.url = base.origin().ascii_serialization();
            break;
        }
    }
    server
}

/// The saved sign-in at the address its server has now, when the one it was saved with no longer
/// answers: a home router hands out addresses anew. Only for a server saved by address. The session
/// is sent to the new address only once it has shown to be that server: over HTTPS by a certificate
/// for the same name, over plain HTTP by signing with a key kept from when it was signed in to.
pub(crate) async fn follow(saved: &SavedConnection) -> Option<SavedConnection> {
    let base = crate::connection::server_origin(&saved.server).ok()?;
    if saved.network.is_none() || saved.server_id.is_empty() || !may_move(&base) {
        return None;
    }
    let found = tauri::async_runtime::spawn_blocking(browse)
        .await
        .ok()?
        .ok()?;
    follow_among(found, &base, saved).await
}

async fn follow_among(
    found: Vec<DiscoveredServer>,
    base: &Url,
    saved: &SavedConnection,
) -> Option<SavedConnection> {
    let network = saved.network.as_ref()?;
    let server = found
        .into_iter()
        .find(|server| server.id == network.instance_id)?;
    let client = crate::transport::client().ok()?;
    let address = if base.scheme() == "https" {
        let mut answering = None;
        for ip in server.addresses.iter().filter_map(|ip| ip.parse().ok()) {
            let Some(secure) = crate::connection::secure_home_at(base, ip) else {
                continue;
            };
            let id = crate::cloud_account::probe(client.clone(), secure.clone()).await;
            if id.is_ok_and(|id| id == server.id) {
                answering = Some(secure);
                break;
            }
        }
        answering?
    } else {
        let url = Url::parse(&with_answering_address(server).await.url).ok()?;
        // Still its name: no address of it answered.
        (url.scheme() == "http" && !matches!(url.host()?, url::Host::Domain(_))).then_some(url)?
    };
    if address.origin() == base.origin() {
        return None;
    }
    if address.scheme() == "http" {
        let id = &network.instance_id;
        crate::server_identity::verify(&client, &address, id, &network.keys)
            .await
            .ok()?;
    }
    let moved = saved.moved_to(&address);
    // Reads which server this is and compares it with the one signed in to.
    let known = crate::transport::capabilities(&client, &moved).await;
    matches!(known, Ok(Some(_))).then_some(moved)
}

#[tauri::command]
pub(crate) async fn discover_servers(
    window: WebviewWindow,
) -> Result<Vec<DiscoveredServer>, String> {
    crate::require_local(&window)?;
    let found = tauri::async_runtime::spawn_blocking(browse)
        .await
        .map_err(|_| "discovery_failed")??;
    let asked: Vec<_> = found
        .into_iter()
        .map(|server| tauri::async_runtime::spawn(with_answering_address(server)))
        .collect();
    let mut servers = Vec::with_capacity(asked.len());
    for server in asked {
        servers.push(server.await.map_err(|_| "discovery_failed")?);
    }
    Ok(servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txt(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }
    fn addresses() -> Vec<IpAddr> {
        vec![
            "fe80::1".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
        ]
    }

    #[test]
    fn reads_every_txt_key_and_builds_the_address_from_scheme_host_and_port() {
        let server = parse_record(
            &txt(&[
                ("id", "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f"),
                ("name", "Family photos"),
                ("scheme", "https"),
                ("setup", "needed"),
                ("linked", "true"),
                ("cloud", "available"),
            ]),
            "nas.local.",
            2283,
            &addresses(),
        )
        .unwrap();
        assert_eq!(server.url, "https://nas.local:2283");
        assert_eq!(server.host, "nas.local");
        assert_eq!(server.port, 2283);
        assert_eq!(server.name, "Family photos");
        assert_eq!(server.id, "018f5e7a-6b1e-7f6e-9c2e-1a2b3c4d5e6f");
        assert_eq!(server.setup, "needed");
        assert!(server.linked);
        assert_eq!(server.cloud, "available");
        assert_eq!(server.addresses, ["10.0.0.5", "192.168.1.20", "fe80::1"]);
    }

    #[test]
    fn missing_scheme_means_plain_http_and_missing_state_keys_take_their_defaults() {
        let server = parse_record(
            &txt(&[("id", "local-1"), ("name", "Frameleaf server")]),
            "nas.local",
            2283,
            &addresses(),
        )
        .unwrap();
        assert_eq!(server.url, "http://nas.local:2283");
        assert_eq!(server.setup, "complete");
        assert!(!server.linked);
        assert_eq!(server.cloud, "unavailable");
    }

    #[test]
    fn refuses_records_without_identity_or_with_an_unknown_scheme_or_port() {
        assert!(parse_record(&txt(&[("name", "x")]), "h", 1, &addresses()).is_none());
        assert!(parse_record(&txt(&[("id", "x")]), "h", 1, &addresses()).is_none());
        assert!(parse_record(&txt(&[("id", " "), ("name", "x")]), "h", 1, &addresses()).is_none());
        assert!(parse_record(
            &txt(&[("id", "x"), ("name", "x"), ("scheme", "ftp")]),
            "h",
            1,
            &addresses()
        )
        .is_none());
        assert!(parse_record(&txt(&[("id", "x"), ("name", "x")]), "h", 0, &addresses()).is_none());
        assert!(parse_record(
            &txt(&[("id", "x"), ("name", &"n".repeat(256))]),
            "h",
            1,
            &addresses()
        )
        .is_none());
    }

    #[test]
    fn falls_back_to_the_first_address_without_a_hostname_and_brackets_ipv6() {
        let v4 = parse_record(&txt(&[("id", "x"), ("name", "x")]), "", 80, &addresses()).unwrap();
        assert_eq!(v4.url, "http://10.0.0.5:80");
        assert_eq!(v4.host, "10.0.0.5");
        let only_v6: Vec<IpAddr> = vec!["fd00::7".parse().unwrap()];
        let v6 = parse_record(&txt(&[("id", "x"), ("name", "x")]), ".", 80, &only_v6).unwrap();
        assert_eq!(v6.url, "http://[fd00::7]:80");
        assert!(parse_record(&txt(&[("id", "x"), ("name", "x")]), "", 80, &[]).is_none());
    }

    #[tokio::test]
    async fn a_found_server_is_reached_at_the_address_that_answers_as_it_not_at_its_mdns_name() {
        let (base, _) = crate::server_steps::fixture::server(|_| {
            (200, serde_json::json!({"res": "pong", "id": "mine"}))
        });
        let port = base.port().unwrap();
        let found = |id: &str, scheme: &str| {
            parse_record(
                &txt(&[("id", id), ("name", "Home"), ("scheme", scheme)]),
                "frameleaf-unresolvable.local.",
                port,
                &["127.0.0.1".parse().unwrap()],
            )
            .unwrap()
        };
        let mut mine = found("mine", "http");
        // The first one leads nowhere, like a Docker bridge address.
        mine.addresses.insert(0, "::1".into());
        let reached = with_answering_address(mine).await;
        assert_eq!(reached.url, format!("http://127.0.0.1:{port}"));
        assert_eq!(reached.host, "frameleaf-unresolvable.local");
        // Another server at the address, or a certificate made for the name: the name stands.
        for (id, scheme) in [("other", "http"), ("mine", "https")] {
            assert_eq!(
                with_answering_address(found(id, scheme)).await.url,
                format!("{scheme}://frameleaf-unresolvable.local:{port}")
            );
        }
    }

    #[tokio::test]
    async fn a_saved_sign_in_follows_its_server_to_a_new_address_and_keeps_its_scope() {
        use crate::server_identity::{learn, tests as signed};
        // Linked to Frameleaf Cloud: the id on the network is not the one signed in to.
        let origin = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
        let own = origin.clone();
        let (at, seen) = crate::server_steps::fixture::server(move |request| {
            match request.path.as_str() {
                "/api/server/ping" => (200, serde_json::json!({"res": "pong", "id": "instance"})),
                "/api/server/identity" => (200, signed::identity("instance")),
                "/api/server/identity/challenge" => (
                    200,
                    signed::challenge("instance", &request.body, own.get().unwrap()),
                ),
                _ => (
                    200,
                    serde_json::json!({
                        "protocolVersion": 1, "serverId": "server",
                        "features": {"enrollment": true, "worker": false, "sources": false, "nativeHost": false}
                    }),
                ),
            }
        });
        origin.set(at.origin().ascii_serialization()).unwrap();
        let port = at.port().unwrap();
        let client = crate::server_steps::fixture::client();
        let network = learn(&client, &at, None).await.unwrap();
        assert_eq!(network.instance_id, "instance");
        // Read again: the server proves the kept key, so what it says now is kept.
        assert!(learn(&client, &at, Some(&network)).await.is_some());
        let found = |id: &str| {
            vec![parse_record(
                &txt(&[("id", id), ("name", "Home")]),
                "frameleaf-x.local.",
                port,
                &["127.0.0.1".parse().unwrap()],
            )
            .unwrap()]
        };
        let base = Url::parse("http://192.168.1.20:2283/").unwrap();
        let saved = |server_id: &str| SavedConnection {
            server: base.to_string(),
            server_id: server_id.into(),
            account_id: "account".into(),
            name: "Home".into(),
            token: "session".into(),
            device_name: "Mac".into(),
            mode: "client-worker".into(),
            device_id: None,
            network: Some(network.clone()),
            signed_in_at: None,
        };
        let session_sent = || {
            let seen = seen.lock().unwrap();
            seen.iter().any(|request| request.bearer.is_some())
        };
        let before = saved("server");
        assert!(follow_among(found("other"), &base, &before).await.is_none());
        // A device that copied the id but not the key is never sent the session.
        let mut stranger = before.clone();
        let mut other = serde_json::to_value(&network).unwrap();
        // The base point of the curve: a valid public key, and not the server's.
        other["identityKeys"][0]["jwk"]["x"] = "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY".into();
        let other: crate::connection::NetworkIdentity = serde_json::from_value(other).unwrap();
        stranger.network = Some(other.clone());
        assert!(follow_among(found("instance"), &base, &stranger)
            .await
            .is_none());
        assert!(!session_sent());
        // Nor do its keys take the place of the kept ones.
        assert!(learn(&client, &at, Some(&other)).await.is_none());
        // The right key, but not the server that issued the session.
        assert!(follow_among(found("instance"), &base, &saved("another"))
            .await
            .is_none());
        let moved = follow_among(found("instance"), &base, &before)
            .await
            .unwrap();
        assert_eq!(moved.server, format!("http://127.0.0.1:{port}/"));
        let scope = crate::connection::photo_session_scope;
        assert_eq!(scope(&moved), scope(&before));
        // It moves again: still the scope of the address signed in at.
        let again = moved.moved_to(&Url::parse("http://192.168.1.40:2283/").unwrap());
        assert_eq!(scope(&again), scope(&before));
        let kept: SavedConnection =
            serde_json::from_str(&serde_json::to_string(&again).unwrap()).unwrap();
        assert_eq!(scope(&kept), scope(&before));
        assert_eq!(kept.network.as_ref().unwrap().instance_id, "instance");
    }

    #[test]
    fn merging_keeps_one_entry_per_server_id_with_every_address() {
        let a = parse_record(
            &txt(&[("id", "same"), ("name", "A")]),
            "a.local",
            1,
            &["10.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let b = parse_record(
            &txt(&[("id", "same"), ("name", "A")]),
            "a.local",
            1,
            &["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
        )
        .unwrap();
        let c = parse_record(
            &txt(&[("id", "other"), ("name", "B")]),
            "b.local",
            1,
            &["10.0.0.3".parse().unwrap()],
        )
        .unwrap();
        let mut found = Vec::new();
        merge(&mut found, a);
        merge(&mut found, b);
        merge(&mut found, c);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].addresses, ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(found[1].id, "other");
    }
}

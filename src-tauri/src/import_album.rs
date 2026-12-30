//! Album destinations use the signed-in Library's ordinary album endpoints.
use crate::{connection::SavedConnection, copy_upload, transport, DesktopState};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;
use tauri::{State, WebviewWindow};
use url::Url;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Destination {
    pub id: String,
    pub name: String,
    pub shared: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Album {
    id: String,
    album_name: String,
    kind: String,
    shared: bool,
    album_users: Vec<Member>,
    #[serde(default)]
    is_smart: bool,
    #[serde(default)]
    is_locked: bool,
    #[serde(default)]
    smart_rule_id: Option<String>,
    #[serde(default)]
    smart_kind: Option<String>,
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

fn uuid_v4(id: &str) -> bool {
    uuid::Uuid::parse_str(id)
        .is_ok_and(|uuid| uuid.get_version_num() == 4 && uuid.to_string() == id)
}

impl Album {
    fn destination(self, account: &str) -> Option<Destination> {
        if !uuid_v4(&self.id)
            || self.album_name.trim().is_empty()
            || self.album_name.len() > 512
            || self.album_name.chars().any(char::is_control)
            || self.kind != "album"
            || self.is_smart
            || self.is_locked
            || self.smart_rule_id.is_some()
            || self.smart_kind.is_some()
            || !self.album_users.iter().any(|member| {
                member.user.id == account && matches!(member.role.as_str(), "owner" | "editor")
            })
        {
            return None;
        }
        Some(Destination {
            id: self.id,
            name: self.album_name,
            shared: self.shared,
        })
    }
}

fn request_error(error: String) -> String {
    match error.as_str() {
        "server_http_401" | "server_http_403" => "source_album_permission_required".into(),
        "server_http_404" => "source_album_missing".into(),
        "server_response_invalid" | "server_response_too_large" => {
            "source_album_response_invalid".into()
        }
        _ => error,
    }
}

fn destination_error(error: String) -> String {
    if error == "server_http_400" {
        // Library's resource-level ACL uses the same response for missing and inaccessible albums.
        "source_album_unavailable_for_write".into()
    } else {
        request_error(error)
    }
}

async fn get(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    id: &str,
    cancel: &AtomicBool,
) -> Result<Destination, String> {
    if !uuid_v4(id) {
        return Err("source_album_selection_invalid".into());
    }
    let response = copy_upload::send(
        client
            .get(base.join(&format!("api/albums/{id}")).unwrap())
            .bearer_auth(&saved.token),
        cancel,
    )
    .await?;
    let album: Album = transport::json(response).await.map_err(destination_error)?;
    if album.id != id {
        return Err("source_album_response_invalid".into());
    }
    album
        .destination(&saved.account_id)
        .ok_or_else(|| "source_album_permission_required".into())
}

/// Check the displayed choice against current album metadata before persisting approval.
pub(crate) async fn approve(
    saved: &SavedConnection,
    choice: Option<Destination>,
) -> Result<Option<Destination>, String> {
    let Some(choice) = choice else {
        return Ok(None);
    };
    let client = transport::client()?;
    transport::capabilities(&client, saved)
        .await?
        .ok_or("source_server_update_required")?;
    let base = crate::connection::normalize_server(&saved.server)?;
    let current = get(&client, &base, saved, &choice.id, &AtomicBool::new(false)).await?;
    if current != choice {
        return Err("source_album_selection_changed".into());
    }
    Ok(Some(current))
}

pub(crate) async fn require_writable(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    destination: &Destination,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let current = get(client, base, saved, &destination.id, cancel).await?;
    if current.shared != destination.shared {
        return Err("source_album_selection_changed".into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct Attachment {
    id: String,
    success: bool,
    error: Option<String>,
}

fn attachments_result(items: Vec<Attachment>, expected: &[&str]) -> Result<(), String> {
    if items.len() != expected.len() {
        return Err("source_album_response_invalid".into());
    }
    let mut seen = std::collections::HashSet::with_capacity(expected.len());
    for item in items {
        if !expected.contains(&item.id.as_str()) || !seen.insert(item.id) {
            return Err("source_album_response_invalid".into());
        }
        match (item.success, item.error.as_deref()) {
            (true, None) | (false, Some("duplicate")) => {}
            (false, Some("no_permission")) => return Err("source_album_permission_required".into()),
            (false, Some("not_found")) => return Err("source_album_asset_missing".into()),
            (false, _) => return Err("source_album_attachment_failed".into()),
            _ => return Err("source_album_response_invalid".into()),
        }
    }
    Ok(())
}

#[cfg(test)]
fn attachment_result(items: Vec<Attachment>, asset: &str) -> Result<(), String> {
    attachments_result(items, &[asset])
}

#[allow(dead_code)]
pub(crate) async fn attach_many(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    destination: &Destination,
    assets: &[&str],
    cancel: &AtomicBool,
) -> Result<(), String> {
    if assets.is_empty() {
        return Ok(());
    }
    if !uuid_v4(&destination.id) {
        return Err("source_album_selection_invalid".into());
    }
    for asset in assets {
        if !uuid_v4(asset) {
            return Err("source_receipt_invalid".into());
        }
    }
    for chunk in assets.chunks(100) {
        let response = copy_upload::send(
            client
                .put(
                    base.join(&format!("api/albums/{}/assets", destination.id))
                        .unwrap(),
                )
                .bearer_auth(&saved.token)
                .json(&serde_json::json!({ "ids": chunk })),
            cancel,
        )
        .await?;
        attachments_result(
            transport::json(response).await.map_err(destination_error)?,
            chunk,
        )?;
    }
    Ok(())
}

pub(crate) async fn attach(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    destination: &Destination,
    asset: &str,
    cancel: &AtomicBool,
) -> Result<(), String> {
    attach_many(client, base, saved, destination, &[asset], cancel).await
}

fn create_error(error: String) -> String {
    match error.as_str() {
        "server_http_401" | "server_http_403" => "source_album_create_permission_required".into(),
        "server_http_400" => "source_album_name_invalid".into(),
        "server_response_invalid" | "server_response_too_large" => {
            "source_album_response_invalid".into()
        }
        _ => error,
    }
}

fn validate_album_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("source_album_name_empty".into());
    }
    if trimmed.len() > 512 || trimmed.chars().count() > 200 || trimmed.chars().any(char::is_control)
    {
        return Err("source_album_name_invalid".into());
    }
    Ok(trimmed.to_owned())
}

async fn create(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    name: &str,
) -> Result<Destination, String> {
    let name = validate_album_name(name)?;
    let response = client
        .post(base.join("api/albums").unwrap())
        .bearer_auth(&saved.token)
        .json(&serde_json::json!({ "albumName": name }))
        .send()
        .await
        .map_err(|_| "source_album_create_unavailable")?;
    let album: Album = transport::json(response).await.map_err(create_error)?;
    album
        .destination(&saved.account_id)
        .ok_or_else(|| "source_album_response_invalid".into())
}

#[tauri::command]
pub(crate) async fn create_photo_import_album(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    name: String,
) -> Result<Destination, String> {
    crate::require_local(&window)?;
    let name = validate_album_name(&name)?;
    let current = state.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let client = transport::client()?;
    transport::capabilities(&client, saved)
        .await?
        .ok_or("source_server_update_required")?;
    let base = crate::connection::normalize_server(&saved.server)?;
    create(&client, &base, saved, &name).await
}

#[tauri::command]
pub(crate) async fn list_photo_import_albums(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    search: Option<String>,
) -> Result<Vec<Destination>, String> {
    crate::require_local(&window)?;
    let current = state.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let search = search.as_deref().unwrap_or("").trim();
    if search.chars().count() > 100 || search.chars().any(char::is_control) {
        return Err("source_album_search_invalid".into());
    }
    let client = transport::client()?;
    transport::capabilities(&client, saved)
        .await?
        .ok_or("source_server_update_required")?;
    let base = crate::connection::normalize_server(&saved.server)?;
    let mut request = client
        .get(base.join("api/albums").unwrap())
        .bearer_auth(&saved.token)
        .query(&[("take", "100")]);
    if !search.is_empty() {
        request = request.query(&[("search", search)]);
    }
    let response = request
        .send()
        .await
        .map_err(|_| "source_album_list_unavailable")?;
    let albums: Vec<Album> = transport::json_limit(response, 4 * 1024 * 1024)
        .await
        .map_err(request_error)?;
    if albums.len() > 100 {
        return Err("source_album_response_invalid".into());
    }
    let mut albums: Vec<_> = albums
        .into_iter()
        .filter_map(|album| album.destination(&saved.account_id))
        .collect();
    albums.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    Ok(albums)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writable_albums_exclude_viewers_and_automatic_or_locked_destinations() {
        let album = |role: &str, kind: &str, smart: bool, locked: bool| {
            serde_json::from_value::<Album>(serde_json::json!({
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "albumName": "Vacation", "kind": kind, "shared": true,
                "albumUsers": [{ "user": { "id": "me" }, "role": role }],
                "isSmart": smart, "isLocked": locked
            }))
            .unwrap()
        };
        assert!(
            album("editor", "album", false, false)
                .destination("me")
                .unwrap()
                .shared
        );
        assert!(album("owner", "album", false, false)
            .destination("other")
            .is_none());
        assert!(album("viewer", "album", false, false)
            .destination("me")
            .is_none());
        assert!(album("owner", "collection", false, false)
            .destination("me")
            .is_none());
        assert!(album("owner", "album", true, false)
            .destination("me")
            .is_none());
        assert!(album("owner", "album", false, true)
            .destination("me")
            .is_none());
    }

    #[test]
    fn attachment_requires_an_exact_result_and_accepts_only_the_matching_duplicate() {
        let result = |id: &str, error: &str| {
            vec![Attachment {
                id: id.into(),
                success: false,
                error: Some(error.into()),
            }]
        };
        assert!(attachment_result(result("asset", "duplicate"), "asset").is_ok());
        assert_eq!(
            attachment_result(result("other", "duplicate"), "asset").unwrap_err(),
            "source_album_response_invalid"
        );
        assert_eq!(
            attachment_result(result("asset", "no_permission"), "asset").unwrap_err(),
            "source_album_permission_required"
        );
        assert_eq!(
            attachment_result(result("asset", "not_found"), "asset").unwrap_err(),
            "source_album_asset_missing"
        );
    }

    fn saved() -> SavedConnection {
        SavedConnection {
            server: "https://nas.test/".into(),
            server_id: "nas".into(),
            account_id: "me".into(),
            name: "Owner".into(),
            token: "synthetic-token".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: Some("desktop".into()),
            network: None,
            signed_in_at: None,
        }
    }

    #[test]
    fn album_name_validation_trims_and_rejects_blank_control_or_overlong_names() {
        assert_eq!(
            validate_album_name("  Summer 2026  ").unwrap(),
            "Summer 2026"
        );
        assert_eq!(
            validate_album_name("   ").unwrap_err(),
            "source_album_name_empty"
        );
        assert_eq!(
            validate_album_name("").unwrap_err(),
            "source_album_name_empty"
        );
        assert_eq!(
            validate_album_name("Bad\nName").unwrap_err(),
            "source_album_name_invalid"
        );
        assert_eq!(
            validate_album_name(&"a".repeat(201)).unwrap_err(),
            "source_album_name_invalid"
        );
        assert!(validate_album_name(&"界".repeat(170)).is_ok());
        assert_eq!(
            validate_album_name(&"界".repeat(171)).unwrap_err(),
            "source_album_name_invalid"
        );
    }

    #[tokio::test]
    async fn create_album_posts_to_api_albums_and_maps_errors_cleanly() {
        use crate::copy_upload::tests::{protocol, Server};
        let created_body = serde_json::json!({
            "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "albumName": "Summer 2026",
            "kind": "album",
            "shared": false,
            "albumUsers": [{ "user": { "id": "me" }, "role": "owner" }],
            "isLocked": false
        })
        .to_string();
        let wrong_owner_body = serde_json::json!({
            "id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            "albumName": "Not Mine",
            "kind": "album",
            "shared": false,
            "albumUsers": [{ "user": { "id": "other" }, "role": "owner" }]
        })
        .to_string();
        let server = Server::new(vec![
            protocol(201, "", &created_body),
            protocol(403, "", r#"{"message":"Forbidden"}"#),
            protocol(401, "", r#"{"message":"Unauthorized"}"#),
            protocol(400, "", r#"{"message":"Bad Request"}"#),
            protocol(503, "", r#"{"message":"Service Unavailable"}"#),
            protocol(201, "", &wrong_owner_body),
        ]);
        let client = Client::new();
        let saved = saved();

        let dest = create(&client, &server.base, &saved, "  Summer 2026  ")
            .await
            .unwrap();
        assert_eq!(
            dest,
            Destination {
                id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
                name: "Summer 2026".into(),
                shared: false,
            }
        );

        assert_eq!(
            create(&client, &server.base, &saved, "Denied")
                .await
                .unwrap_err(),
            "source_album_create_permission_required"
        );
        assert_eq!(
            create(&client, &server.base, &saved, "Expired")
                .await
                .unwrap_err(),
            "source_album_create_permission_required"
        );
        assert_eq!(
            create(&client, &server.base, &saved, "Bad")
                .await
                .unwrap_err(),
            "source_album_name_invalid"
        );
        assert_eq!(
            create(&client, &server.base, &saved, "Down")
                .await
                .unwrap_err(),
            "server_http_503"
        );
        assert_eq!(
            create(&client, &server.base, &saved, "Wrong Owner")
                .await
                .unwrap_err(),
            "source_album_response_invalid"
        );

        // Verify the HTTP method, path, auth header, and JSON payload on the first request.
        let requests = server.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 6);
        let (head, body) = &requests[0];
        assert!(head.starts_with("POST /api/albums "), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("authorization: bearer synthetic-token"),
            "{head}"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(body).unwrap(),
            serde_json::json!({ "albumName": "Summer 2026" })
        );

        // Blank name never touches the network; unreachable server maps to create_unavailable.
        let base = server.base.clone();
        drop(server);
        assert_eq!(
            create(&client, &base, &saved, "   ").await.unwrap_err(),
            "source_album_name_empty"
        );
        assert_eq!(
            create(&client, &base, &saved, "Offline").await.unwrap_err(),
            "source_album_create_unavailable"
        );
    }
}

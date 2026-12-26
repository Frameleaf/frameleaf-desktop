//! Picker-issued, photo-session-bound folder permission, stored only in the OS credential store.
use crate::{
    camera_identity::MediaIdentity,
    connection::{normalize_server, DeviceIdentity, SavedConnection},
    copy_source::CopyApproval,
    import_album::Destination,
    photo_sources::{self, FolderInventory},
    transport,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Mutex};

pub const CREDENTIAL: &str = "photo-source-copy";
#[derive(Default)]
pub struct SourceConsent {
    pending: Mutex<Pending>,
}
#[derive(Default)]
struct Pending {
    generation: u64,
    selected: Option<Selection>,
}
struct Selection {
    id: String,
    path: PathBuf,
    root: Option<String>,
    media: Option<MediaIdentity>,
    /// FL-1039: a Photos library's `originals` folder, chosen for its catalog.
    library: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedFolder {
    pub selection_id: String,
    #[serde(flatten)]
    pub inventory: FolderInventory,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Consent {
    approval: CopyApproval,
    session_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) destination: Option<Destination>,
    name: String,
    allow_download: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    camera: bool,
    pub registered: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) watch: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) watch_paused: bool,
    /// FL-1038: the photo catalog this folder is backed up for, told to the server on registering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) catalog: Option<CatalogMarker>,
}
/// FL-1038: a photo catalog as the server knows it (`PhotoSourceCatalog`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CatalogMarker {
    /// `lightroom-classic`
    pub app: String,
    pub catalog_id: String,
    pub name: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentView {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) path: String,
    allow_download: bool,
    camera: bool,
    can_reconnect: bool,
    pub(crate) registered: bool,
    watch: bool,
    pub(crate) destination: Option<Destination>,
}
fn is_false(value: &bool) -> bool {
    !value
}
impl SourceConsent {
    pub fn generation(&self) -> Result<u64, String> {
        Ok(self
            .pending
            .lock()
            .map_err(|_| "source_selection_unavailable")?
            .generation)
    }
    pub fn clear(&self) -> Result<(), String> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| "source_selection_unavailable")?;
        pending.generation = pending
            .generation
            .checked_add(1)
            .ok_or("source_selection_unavailable")?;
        pending.selected = None;
        Ok(())
    }
    pub fn select(&self, generation: u64, path: PathBuf) -> Result<SelectedFolder, String> {
        let inventory = photo_sources::inventory(&path, photo_sources::MAX_ENTRIES)?;
        self.remember(generation, path, inventory, false)
    }
    pub fn select_camera(&self, generation: u64, path: PathBuf) -> Result<SelectedFolder, String> {
        let inventory = photo_sources::camera_inventory(&path, photo_sources::MAX_ENTRIES)?;
        self.remember(generation, path, inventory, false)
    }
    /// FL-1039: a Photos library's `originals` folder, for the library's catalog.
    pub(crate) fn select_library(
        &self,
        generation: u64,
        path: PathBuf,
    ) -> Result<SelectedFolder, String> {
        let inventory = photo_sources::library_inventory(&path, photo_sources::MAX_ENTRIES)?;
        self.remember(generation, path, inventory, true)
    }
    fn remember(
        &self,
        generation: u64,
        path: PathBuf,
        mut inventory: FolderInventory,
        library: bool,
    ) -> Result<SelectedFolder, String> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| "source_selection_unavailable")?;
        if generation != pending.generation {
            return Err("source_selection_changed".into());
        }
        let selection_id = uuid::Uuid::new_v4().to_string();
        pending.selected = Some(Selection {
            id: selection_id.clone(),
            path,
            root: inventory.root_identity.take(),
            media: inventory.media_identity.take(),
            library,
        });
        Ok(SelectedFolder {
            selection_id,
            inventory,
        })
    }
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        selection: &str,
        allow_download: bool,
        watch: bool,
        destination: Option<Destination>,
        persist: impl FnOnce(&Consent) -> Result<(), String>,
    ) -> Result<Consent, String> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| "source_selection_unavailable")?;
        let selection = pending
            .selected
            .as_ref()
            .filter(|pending| pending.id == selection)
            .ok_or("source_selection_changed")?;
        let path = &selection.path;
        let preview_identity = selection.root.as_deref();
        if watch
            && (preview_identity.is_some()
                || !allow_download
                || !watch_folder(path)
                || !crate::host_storage::is_local(&crate::host_storage::directory(path)?)?)
        {
            return Err("source_watch_local_required".into());
        }
        let approval = if let Some(expected) = preview_identity {
            CopyApproval::approve_camera(
                saved,
                identity,
                path,
                allow_download,
                expected,
                selection.media.clone(),
            )
            .map_err(|code| {
                if code == "source_root_changed" {
                    "source_camera_changed".into()
                } else {
                    code
                }
            })?
        } else {
            CopyApproval::approve_folder(
                saved,
                identity,
                path,
                // FL-1268: no per-file ceiling; staging space and the server's limit decide.
                crate::copy_source::UNLIMITED_ITEM_BYTES,
                allow_download,
                selection.library,
            )?
        };
        let name = source_label(
            path.file_name()
                .and_then(|name| name.to_str())
                .ok_or("source_folder_name_invalid")?,
        );
        let consent = Consent {
            session_signature: session_signature(saved, identity, &approval, destination.as_ref()),
            approval,
            destination,
            name,
            allow_download,
            camera: preview_identity.is_some(),
            registered: false,
            watch,
            watch_paused: false,
            catalog: None,
        };
        persist(&consent)?;
        pending.selected = None;
        Ok(consent)
    }
}
fn watch_folder(path: &std::path::Path) -> bool {
    #[cfg(windows)]
    if !matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(prefix))
            if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_))
    ) {
        return false;
    }
    !path.components().any(|part| {
        let name = part.as_os_str().to_string_lossy().to_ascii_lowercase();
        matches!(
            name.as_str(),
            "cloudstorage" | "mobile documents" | "onedrive"
        ) || name.starts_with("onedrive - ")
            || name.starts_with("onedrive-")
    })
}
// Match the server's trimmed, control-free 128 UTF-16-unit label without changing the root path.
fn source_label(raw: &str) -> String {
    let mut units = 0;
    let name: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take_while(|c| {
            units += c.len_utf16();
            units <= 128
        })
        .collect();
    let name = name.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if name.is_empty() {
        "Photo folder".into()
    } else {
        name.into()
    }
}
fn session_signature(
    saved: &SavedConnection,
    identity: &DeviceIdentity,
    approval: &CopyApproval,
    destination: Option<&Destination>,
) -> String {
    match destination {
        Some(destination) => identity.sign(&format!(
            "frameleaf-desktop/photo-source-album/v1\n{}\n{}\n{}\n{}\n{}",
            saved.token,
            approval.fingerprint(),
            destination.id,
            destination.shared,
            destination.name
        )),
        None => identity.sign(&format!(
            "frameleaf-desktop/photo-source-session/v1\n{}",
            saved.token
        )),
    }
}
impl Consent {
    pub(crate) fn dropped(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &std::path::Path,
        root_identity: &str,
        name: &str,
        destination: Option<Destination>,
    ) -> Result<Self, String> {
        let approval = CopyApproval::approve_drop(saved, identity, root, root_identity)?;
        Ok(Self {
            session_signature: session_signature(saved, identity, &approval, destination.as_ref()),
            approval,
            destination,
            name: source_label(name),
            allow_download: true,
            camera: false,
            registered: false,
            watch: false,
            watch_paused: false,
            catalog: None,
        })
    }

    pub(crate) fn approved_scope(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<&CopyApproval, String> {
        self.require(saved, identity)?;
        if !self.allow_download {
            return Err("source_approval_required".into());
        }
        Ok(&self.approval)
    }

    pub(crate) fn approval(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<&CopyApproval, String> {
        if !self.registered {
            return Err("source_approval_required".into());
        }
        self.approved_scope(saved, identity)
    }
    pub(crate) fn camera(&self) -> bool {
        self.camera
    }
    pub(crate) fn source_id(&self) -> &str {
        self.approval.source_id()
    }
    pub fn require(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        self.approval.validate_current(saved, identity)?;
        if self.session_signature
            != session_signature(saved, identity, &self.approval, self.destination.as_ref())
        {
            return Err("source_photo_session_changed".into());
        }
        Ok(())
    }
    pub fn view(&self) -> ConsentView {
        ConsentView {
            id: self.approval.source_id().into(),
            name: self.name.clone(),
            path: self.approval.root().to_string_lossy().into(),
            allow_download: self.allow_download,
            camera: self.camera,
            can_reconnect: self.approval.media().is_some(),
            registered: self.registered,
            watch: self.watch,
            destination: self.destination.clone(),
        }
    }
    fn request(&self, saved: &SavedConnection) -> Value {
        let mut request = json!({"id":self.approval.source_id(),"deviceId":saved.device_id,"kind":"folder","mode":"copy","name":source_label(&self.name),"scopeFingerprint":self.approval.fingerprint()});
        if let Some(catalog) = &self.catalog {
            request["catalog"] = json!(catalog);
        }
        request
    }
    fn accept(&self, saved: &SavedConnection, ack: &Value) -> Result<(), String> {
        let request = self.request(saved);
        if request
            .as_object()
            .unwrap()
            .iter()
            .any(|(key, value)| ack.get(key) != Some(value))
            || ack.get("revokedAt") != Some(&Value::Null)
        {
            return Err("source_registration_response_invalid".into());
        }
        Ok(())
    }
    /// FL-1645: whether the server still knows this folder but no longer accepts it, which is what
    /// removing it there (or from another device) leaves. Asked only after a run was answered
    /// "not found". Registering is idempotent: a server that has the folder answers with it, and
    /// one that removed it says its identity changed. `None` when the server gave no clear answer.
    pub(crate) async fn removed_on_server(
        &self,
        client: &reqwest::Client,
        base: &url::Url,
        saved: &SavedConnection,
    ) -> Option<bool> {
        let url = base.join("api/photo-sources").ok()?;
        let request = client
            .post(url)
            .bearer_auth(&saved.token)
            .timeout(std::time::Duration::from_secs(30))
            .json(&self.request(saved));
        // No answer (the server could not be reached) is not a "no".
        let response = request.send().await.ok()?;
        // Only the server taking the registration is a "no"; an error page, a restart behind a
        // proxy or an expired sign-in says nothing about the folder.
        if response.status().is_success() {
            return Some(false);
        }
        (transport::refused(response).await == (409, "photo_source_identity_changed".to_owned()))
            .then_some(true)
    }
    pub async fn register(
        &mut self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        self.require(saved, identity)?;
        let client = transport::client()?;
        transport::capabilities(&client, saved)
            .await?
            .ok_or("source_server_update_required")?;
        let base = normalize_server(&saved.server)?;
        let response = client
            .post(base.join("api/photo-sources").unwrap())
            .bearer_auth(&saved.token)
            .json(&self.request(saved))
            .send()
            .await
            .map_err(|_| "source_registration_unavailable")?;
        let ack: Value = transport::json(response).await?;
        self.accept(saved, &ack)?;
        self.name = source_label(&self.name);
        self.registered = true;
        Ok(())
    }
    pub async fn revoke(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        self.require(saved, identity)?;
        let client = transport::client()?;
        transport::capabilities(&client, saved)
            .await?
            .ok_or("source_server_update_required")?;
        let response = client
            .delete(
                normalize_server(&saved.server)?
                    .join(&format!("api/photo-sources/{}", self.approval.source_id()))
                    .unwrap(),
            )
            .bearer_auth(&saved.token)
            .send()
            .await
            .map_err(|_| "source_revocation_unavailable")?;
        if response.status().as_u16() != 204 {
            return Err("source_revocation_unavailable".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    fn saved() -> SavedConnection {
        SavedConnection {
            server: "https://nas.test/".into(),
            server_id: "nas".into(),
            account_id: "owner".into(),
            name: "Fixture".into(),
            token: "synthetic-photo-session".into(),
            device_name: "Fixture".into(),
            mode: "client-worker".into(),
            device_id: Some("device".into()),
            network_id: None,
            signed_in_at: None,
        }
    }
    #[test]
    fn album_consent_cannot_change_destination_or_fall_back_to_library() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-consent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let state = SourceConsent::default();
        let identity = DeviceIdentity::generate();
        let selected = state
            .select(state.generation().unwrap(), root.clone())
            .unwrap();
        let destination = Destination {
            id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            name: "Vacation".into(),
            shared: false,
        };
        let consent = state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                Some(destination),
                |_| Ok(()),
            )
            .unwrap();
        let serialized = serde_json::to_value(&consent).unwrap();
        let mut decoded: Consent = serde_json::from_value(serialized.clone()).unwrap();
        decoded.require(&saved(), &identity).unwrap();
        decoded.destination.as_mut().unwrap().id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into();
        assert!(decoded.require(&saved(), &identity).is_err());
        let mut decoded: Consent = serde_json::from_value(serialized).unwrap();
        decoded.destination = None;
        assert!(decoded.require(&saved(), &identity).is_err());
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn picker_handles_expire_on_signout_and_failed_secure_persistence_keeps_the_selection_retryable(
    ) {
        let root = std::env::temp_dir().join(format!("frameleaf-consent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let state = SourceConsent::default();
        let identity = DeviceIdentity::generate();
        let generation = state.generation().unwrap();
        let selected = state.select(generation, root.clone()).unwrap();
        let called = AtomicBool::new(false);
        assert_eq!(
            state
                .approve(&saved(), &identity, "forged", true, false, None, |_| {
                    called.store(true, Ordering::Release);
                    Ok(())
                })
                .err()
                .as_deref(),
            Some("source_selection_changed")
        );
        assert!(!called.load(Ordering::Acquire));
        assert!(state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                None,
                |_| Err("credential_store_locked_or_unavailable".into())
            )
            .is_err());
        let consent = state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                None,
                |_| Ok(()),
            )
            .unwrap();
        consent.require(&saved(), &identity).unwrap();
        assert!(state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                None,
                |_| Ok(())
            )
            .is_err());
        let mut replaced = saved();
        replaced.token = "new-session".into();
        assert!(consent.require(&replaced, &identity).is_err());
        replaced = saved();
        replaced.account_id = "other-owner".into();
        assert!(consent.require(&replaced, &identity).is_err());
        state.clear().unwrap();
        assert!(state.select(generation, root.clone()).is_err());
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn replacing_a_previewed_camera_folder_requires_a_fresh_selection() {
        let base = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("frameleaf-camera-{}", uuid::Uuid::new_v4()));
        let root = base.join("DCIM");
        std::fs::create_dir_all(&root).unwrap();
        let state = SourceConsent::default();
        let generation = state.generation().unwrap();
        let selection = state.select_camera(generation, root.clone()).unwrap();
        std::fs::rename(&root, base.join("previous-card")).unwrap();
        std::fs::create_dir(&root).unwrap();
        let identity = DeviceIdentity::generate();
        assert_eq!(
            state
                .approve(
                    &saved(),
                    &identity,
                    &selection.selection_id,
                    true,
                    false,
                    None,
                    |_| { panic!("replacement folder must not gain consent") }
                )
                .err()
                .as_deref(),
            Some("source_camera_changed"),
        );
        let selection = state.select_camera(generation, root).unwrap();
        let consent = state
            .approve(
                &saved(),
                &identity,
                &selection.selection_id,
                true,
                false,
                None,
                |_| Ok(()),
            )
            .unwrap();
        assert!(consent.view().camera);
        std::fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn registration_requires_an_exact_source_echo_and_never_discloses_the_local_root() {
        let root = std::env::temp_dir().join(format!("frameleaf-consent-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let identity = DeviceIdentity::generate();
        let state = SourceConsent::default();
        let selected = state
            .select(state.generation().unwrap(), root.clone())
            .unwrap();
        let consent = state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                None,
                |_| Ok(()),
            )
            .unwrap();
        let request = consent.request(&saved());
        assert!(!request.to_string().contains(root.to_str().unwrap()));
        let mut ack = request.clone();
        ack["revokedAt"] = serde_json::Value::Null;
        assert!(consent.accept(&saved(), &ack).is_ok());
        for field in ["id", "deviceId", "kind", "mode", "name", "scopeFingerprint"] {
            let mut altered = ack.clone();
            altered[field] = serde_json::json!("changed");
            assert!(consent.accept(&saved(), &altered).is_err());
        }
        ack["revokedAt"] = serde_json::json!("2026-10-16T00:00:00Z");
        assert!(consent.accept(&saved(), &ack).is_err());
        // FL-1038: a folder backed up for a catalog names the catalog, and the server must echo it.
        let mut consent = consent;
        consent.catalog = Some(CatalogMarker {
            app: "lightroom-classic".into(),
            catalog_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into(),
            name: "Taylor Photos.lrcat".into(),
        });
        let request = consent.request(&saved());
        assert_eq!(
            request["catalog"],
            serde_json::json!({"app":"lightroom-classic","catalogId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","name":"Taylor Photos.lrcat"})
        );
        let mut ack = request.clone();
        ack["revokedAt"] = serde_json::Value::Null;
        assert!(consent.accept(&saved(), &ack).is_ok());
        ack.as_object_mut().unwrap().remove("catalog");
        assert!(consent.accept(&saved(), &ack).is_err());
        let stored: Consent =
            serde_json::from_value(serde_json::to_value(&consent).unwrap()).unwrap();
        assert_eq!(stored.catalog, consent.catalog);
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    fn folder_labels_match_the_servers_trimmed_bounded_name_contract() {
        let base = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("frameleaf-label-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&base).unwrap();
        std::fs::create_dir(base.join(" Photos ")).unwrap();
        let root = std::fs::canonicalize(base.join(" Photos ")).unwrap();
        let identity = DeviceIdentity::generate();
        let state = SourceConsent::default();
        let selected = state.select(state.generation().unwrap(), root).unwrap();
        let consent = state
            .approve(
                &saved(),
                &identity,
                &selected.selection_id,
                true,
                false,
                None,
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(consent.request(&saved())["name"], "Photos");
        assert_eq!(source_label("\u{0001} Photos \n"), "Photos");
        assert_eq!(source_label(&"📷".repeat(100)).encode_utf16().count(), 128);
        assert_eq!(source_label("   "), "Photo folder");
        let mut legacy = consent;
        legacy.name = " Photos ".into();
        assert_eq!(legacy.request(&saved())["name"], "Photos");
        std::fs::remove_dir_all(base).unwrap();
    }
}

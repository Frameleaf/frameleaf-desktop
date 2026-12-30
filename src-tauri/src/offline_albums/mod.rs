mod cache;
mod playback;
pub(crate) use playback::serve;
pub(crate) mod remote;

use crate::{connection::SavedConnection, credentials, DesktopState};
pub(crate) use cache::CleanupScope;
use cache::{AlbumView, Cache};
use playback::Playback;
use serde::Serialize;
use std::{
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons};
use tokio::sync::{watch, Mutex as AsyncMutex};
use url::Url;
use uuid::Uuid;

const PATH: &str = "/offline-photos.html";
const INTENT: &str = "/__frameleaf_desktop__/offline-albums/";
const BUSY: &str = "offline_album_busy";
/// Offline copies a sign-out still owes a clear, one non-secret cleanup scope per file.
const OWED: &str = "offline-cleanup-owed";

fn owe_cleanup(base: &std::path::Path, scope: &CleanupScope) {
    if !crate::native_runtime::digest_valid(scope.id(), 64) {
        return;
    }
    let directory = base.join(OWED);
    let _ = std::fs::create_dir_all(&directory);
    if let Ok(bytes) = serde_json::to_vec(scope) {
        let _ = std::fs::write(directory.join(format!("{}.json", scope.id())), bytes);
    }
}

fn forget_owed(base: &std::path::Path, id: &str) {
    if crate::native_runtime::digest_valid(id, 64) {
        let _ = std::fs::remove_file(base.join(OWED).join(format!("{id}.json")));
    }
}

pub(crate) struct OfflineAlbums {
    operation: AsyncMutex<()>,
    session: Mutex<Option<SavedConnection>>,
    progress: Mutex<Option<Progress>>,
    playback: Mutex<Option<Playback>>,
    cancelled: watch::Sender<()>,
}

impl Default for OfflineAlbums {
    fn default() -> Self {
        Self {
            operation: AsyncMutex::default(),
            session: Mutex::default(),
            progress: Mutex::default(),
            playback: Mutex::default(),
            cancelled: watch::channel(()).0,
        }
    }
}

#[derive(Clone, Serialize)]
struct Progress {
    done: usize,
    total: usize,
    error: Option<String>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Status {
    busy: bool,
    albums: Vec<AlbumView>,
    progress: Option<Progress>,
}

impl OfflineAlbums {
    pub async fn deactivate(&self) {
        self.cancelled.send_replace(());
        remote::clear_all_grants();
        self.clear_playback();
        if let Ok(mut session) = self.session.lock() {
            *session = None;
        }
        let _permit = self.operation.lock().await;
        remote::clear_all_grants();
        self.clear_playback();
        if let Ok(mut session) = self.session.lock() {
            *session = None;
        }
        self.set_progress(None);
    }

    pub async fn purge(&self, app: &AppHandle, saved: &SavedConnection) -> Result<(), String> {
        let _permit = self.operation.lock().await;
        Cache::purge(&crate::import_base(app)?, saved)
    }

    pub async fn purge_scope(&self, app: &AppHandle, scope: &CleanupScope) -> Result<(), String> {
        let _permit = self.operation.lock().await;
        Cache::purge_scope(&crate::import_base(app)?, scope)
    }

    /// Sign-out clears the signed-in library's offline copies. The debt is written down first,
    /// so a failed or interrupted clear is made good by `settle_owed` without the saved sign-in.
    pub async fn purge_or_owe(&self, app: &AppHandle, saved: &SavedConnection) -> bool {
        let Ok(scope) = CleanupScope::from_saved(saved) else {
            return false;
        };
        let base = crate::import_base(app).ok();
        if let Some(base) = base.as_deref() {
            owe_cleanup(base, &scope);
        }
        let _permit = self.operation.lock().await;
        let Some(base) = base else {
            return false;
        };
        let cleared = Cache::purge_scope(&base, &scope).is_ok();
        if cleared {
            forget_owed(&base, scope.id());
        }
        cleared
    }

    /// Clears the offline copies an earlier sign-out could not. True when none are still owed.
    pub async fn settle_owed(&self, app: &AppHandle) -> bool {
        let Ok(base) = crate::import_base(app) else {
            return false;
        };
        let _permit = self.operation.lock().await;
        tauri::async_runtime::spawn_blocking(move || {
            let directory = base.join(OWED);
            let entries = match std::fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
            };
            let mut settled = true;
            for entry in entries.flatten() {
                let bytes = match std::fs::read(entry.path()) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        settled = false;
                        continue;
                    }
                };
                match serde_json::from_slice::<CleanupScope>(&bytes).ok() {
                    Some(scope) if Cache::purge_scope(&base, &scope).is_ok() => {
                        forget_owed(&base, scope.id());
                    }
                    _ => settled = false,
                }
            }
            settled
        })
        .await
        .unwrap_or(false)
    }

    fn clear_playback(&self) {
        if let Ok(mut playback) = self.playback.lock() {
            *playback = None;
        }
    }

    fn get_playback(&self, id: Uuid) -> Result<Playback, String> {
        self.playback
            .lock()
            .map_err(|_| BUSY)?
            .as_ref()
            .filter(|playback| {
                playback.id == id && playback.touched.elapsed() < Duration::from_secs(120)
            })
            .cloned()
            .ok_or_else(|| "native_access_denied".into())
    }

    fn renew_playback(&self, next: Playback) -> Result<(), String> {
        let mut active = self.playback.lock().map_err(|_| BUSY)?;
        if active
            .as_ref()
            .is_none_or(|playback| playback.id != next.id)
        {
            return Err("native_access_denied".into());
        }
        *active = Some(next);
        Ok(())
    }

    fn touch_playback(&self, id: Uuid) -> Result<(), String> {
        let mut active = self.playback.lock().map_err(|_| BUSY)?;
        let Some(playback) = active.as_mut().filter(|playback| playback.id == id) else {
            return Err("native_access_denied".into());
        };
        playback.touched = Instant::now();
        Ok(())
    }

    fn set_progress(&self, progress: Option<Progress>) {
        if let Ok(mut current) = self.progress.lock() {
            *current = progress;
        }
    }

    fn set_session(&self, saved: SavedConnection) -> Result<(), String> {
        *self.session.lock().map_err(|_| BUSY)? = Some(saved);
        Ok(())
    }

    fn saved(&self) -> Result<SavedConnection, String> {
        self.session
            .lock()
            .map_err(|_| BUSY)?
            .clone()
            .ok_or_else(|| "sign_in_required".into())
    }
}

pub(crate) fn local_url(url: &Url) -> bool {
    url.path() == PATH
        && url.query().is_none()
        && url.fragment().is_none()
        && crate::connection::native_origin_allowed("main", url, cfg!(debug_assertions))
}

fn require_local_photos(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "photos" || !window.url().is_ok_and(|url| local_url(&url)) {
        return Err("native_access_denied".into());
    }
    Ok(())
}

fn intent(url: &Url) -> Option<Uuid> {
    if url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    let id = url.path().strip_prefix(INTENT)?;
    let value = Uuid::parse_str(id).ok()?;
    (id == value.to_string()).then_some(value)
}

pub(crate) fn intercept(app: &AppHandle, url: &Url, expected_scope: &str) -> bool {
    if !url.path().starts_with(INTENT) {
        return false;
    }
    if let Some(id) = intent(url) {
        let app = app.clone();
        let origin = url.origin();
        let expected_scope = expected_scope.to_owned();
        tauri::async_runtime::spawn(async move {
            let Some(window) = app.get_webview_window("photos") else {
                return;
            };
            let result = request(&app, &window, origin, &expected_scope, id).await;
            if let Err(error) = result {
                if window.url().is_ok_and(|url| !local_url(&url)) {
                    app.dialog()
                        .message(message(&error))
                        .title("Offline album")
                        .parent(&window)
                        .show(|_| {});
                }
            }
        });
    }
    true
}

fn show(app: &AppHandle, saved: &SavedConnection) -> Result<(), String> {
    let main = app
        .get_webview_window("main")
        .ok_or("photo_window_unavailable")?;
    let url = main
        .url()
        .map_err(|_| "photo_window_unavailable")?
        .join(PATH)
        .map_err(|_| "photo_window_unavailable")?;
    if !local_url(&url) {
        return Err("photo_window_unavailable".into());
    }
    let base = crate::connection::normalize_server(&saved.server)?;
    let expected = crate::connection::photo_session_scope(saved);
    let state = app.state::<DesktopState>();
    let mut scope = state.1.lock().map_err(|_| "photo_window_unavailable")?;
    let photos = match app.get_webview_window("photos") {
        Some(window) if scope.as_ref() == Some(&expected) => window,
        Some(_) => return Err("library_photos_clear_failed".into()),
        None => crate::photo_window(app, &base, url.clone(), expected.clone())?,
    };
    *scope = Some(expected);
    if !photos.url().is_ok_and(|url| local_url(&url)) {
        photos
            .navigate(url)
            .map_err(|_| "photo_window_unavailable")?;
    }
    photos.show().map_err(|_| "photo_window_unavailable")?;
    photos
        .set_focus()
        .map_err(|_| "photo_window_unavailable".into())
}

async fn request(
    app: &AppHandle,
    window: &WebviewWindow,
    origin: url::Origin,
    expected_scope: &str,
    id: Uuid,
) -> Result<(), String> {
    let native = app.state::<OfflineAlbums>();
    let mut cancelled = native.cancelled.subscribe();
    let saved = app
        .state::<DesktopState>()
        .0
        .lock()
        .await
        .clone()
        .ok_or("sign_in_required")?;
    if crate::connection::photo_session_scope(&saved) != expected_scope
        || crate::connection::normalize_server(&saved.server)?.origin() != origin
        || !window.url().is_ok_and(|url| url.origin() == origin)
    {
        return Err("native_access_denied".into());
    }
    let _permit = native.operation.try_lock().map_err(|_| BUSY)?;
    let task = async {
        let library = remote::Library::connect(&saved).await?;
        let plan = library.plan(id).await?;
        if plan.items.is_empty() {
            return Err("offline_album_no_originals".into());
        }
        let count = plan.items.len();
        let title = if plan.name.is_empty() {
            "this album"
        } else {
            &plan.name
        };
        let copy = format!(
            "Keep {count} original photos or videos from “{title}” on this computer? Offline access lasts up to 24 hours after the last Library check. Offline copies across all approved libraries share 2 GiB on this computer."
        );
        let (send, receive) = tokio::sync::oneshot::channel();
        app.dialog()
            .message(copy)
            .title("Keep album offline")
            .parent(window)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Keep Offline".into(),
                "Cancel".into(),
            ))
            .show(move |approved| {
                let _ = send.send(approved);
            });
        if !receive.await.unwrap_or(false) {
            return Ok(());
        }
        let base = crate::import_base(app)?;
        let cache = Cache::open(&base, &saved, true)?.ok_or("offline_album_storage_unavailable")?;
        native.set_session(saved.clone())?;
        let initial = Progress {
            done: 0,
            total: count,
            error: None,
        };
        native.set_progress(Some(initial.clone()));
        show(app, &saved)?;
        let _ = app.emit_to(
            "photos",
            "offline-album-status",
            Status {
                busy: true,
                albums: Vec::new(),
                progress: Some(initial),
            },
        );
        let mut last_emit = Instant::now();
        cache
            .download(&library, plan, |done, total| {
                let current = Progress {
                    done,
                    total,
                    error: None,
                };
                native.set_progress(Some(current.clone()));
                if done == total || last_emit.elapsed() >= Duration::from_millis(150) {
                    last_emit = Instant::now();
                    let _ = app.emit_to(
                        "photos",
                        "offline-album-status",
                        Status {
                            busy: true,
                            albums: Vec::new(),
                            progress: Some(current),
                        },
                    );
                }
            })
            .await
    };
    let result = tokio::select! {
        biased;
        _ = cancelled.changed() => Err("offline_album_cancelled".into()),
        result = task => result,
    };
    let visible = window.url().is_ok_and(|url| local_url(&url));
    let final_progress = if visible {
        result.as_ref().err().map(|error| Progress {
            done: 0,
            total: 0,
            error: Some(error.clone()),
        })
    } else {
        None
    };
    native.set_progress(final_progress.clone());
    if visible {
        let _ = app.emit_to(
            "photos",
            "offline-album-status",
            Status {
                busy: false,
                albums: Vec::new(),
                progress: final_progress,
            },
        );
    }
    result
}

#[tauri::command]
pub(crate) async fn open_offline_photos(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let current = state.0.lock().await;
    let saved = match current.as_ref() {
        Some(saved) => saved.clone(),
        None => credentials::load_interactive::<SavedConnection>("connection", &window, false)?
            .ok_or("sign_in_required")?,
    };
    let native = app.state::<OfflineAlbums>();
    let _permit = native.operation.try_lock().map_err(|_| BUSY)?;
    native.set_session(saved.clone())?;
    show(&app, &saved)
}

#[tauri::command]
pub(crate) async fn offline_album_status(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<Status, String> {
    require_local_photos(&window)?;
    let native = app.state::<OfflineAlbums>();
    let mut cancelled = native.cancelled.subscribe();
    let progress = native.progress.lock().map_err(|_| BUSY)?.clone();
    let Ok(_permit) = native.operation.try_lock() else {
        return Ok(Status {
            busy: true,
            albums: Vec::new(),
            progress,
        });
    };
    let saved = native.saved()?;
    let base = crate::import_base(&app)?;
    let albums = match Cache::open(&base, &saved, false)? {
        Some(cache) => tokio::select! {
            biased;
            _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
            albums = cache.list(&saved) => albums?,
        },
        None => Vec::new(),
    };
    require_local_photos(&window)?;
    let progress = native.progress.lock().map_err(|_| BUSY)?.take();
    Ok(Status {
        busy: false,
        albums,
        progress,
    })
}

#[tauri::command]
pub(crate) async fn offline_album_original(
    window: WebviewWindow,
    app: AppHandle,
    album: Uuid,
    item: Uuid,
) -> Result<String, String> {
    require_local_photos(&window)?;
    let native = app.state::<OfflineAlbums>();
    let mut cancelled = native.cancelled.subscribe();
    let _permit = native.operation.try_lock().map_err(|_| BUSY)?;
    native.clear_playback();
    let saved = native.saved()?;
    let base = crate::import_base(&app)?;
    let cache = Arc::new(Cache::open(&base, &saved, false)?.ok_or("offline_album_none")?);
    let access = tokio::select! {
        biased;
        _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
        access = cache.authorize(&saved, album, item) => access?,
    };
    require_local_photos(&window)?;
    if cancelled.has_changed().unwrap_or(true) {
        return Err("offline_album_cancelled".into());
    }
    let id = Uuid::new_v4();
    let checked = Instant::now();
    *native.playback.lock().map_err(|_| BUSY)? = Some(Playback {
        id,
        album,
        item,
        access,
        cache,
        checked,
        touched: checked,
        refreshing: Arc::new(AtomicBool::new(false)),
    });
    #[cfg(windows)]
    let origin = "http://offline-media.localhost";
    #[cfg(not(windows))]
    let origin = "offline-media://localhost";
    Ok(format!("{origin}/{id}"))
}

#[tauri::command]
pub(crate) async fn offline_album_save_original(
    window: WebviewWindow,
    app: AppHandle,
    album: Uuid,
    item: Uuid,
) -> Result<(), String> {
    require_local_photos(&window)?;
    let native = app.state::<OfflineAlbums>();
    let mut cancelled = native.cancelled.subscribe();
    let saved = native.saved()?;
    let base = crate::import_base(&app)?;
    let suggested_name = {
        let _permit = native.operation.try_lock().map_err(|_| BUSY)?;
        let cache = Cache::open(&base, &saved, false)?.ok_or("offline_album_none")?;
        let access = tokio::select! {
            biased;
            _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
            result = cache.authorize(&saved, album, item) => result?,
        };
        if access.name.is_empty() {
            "original".to_string()
        } else {
            access.name
        }
    };
    // Release `native.operation` while the interactive Save dialog is open so media playback
    // and status checks are never starved.
    let (send, receive) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("Save original")
        .set_file_name(&suggested_name)
        .set_parent(&window)
        .save_file(move |path| {
            let _ = send.send(path);
        });
    let picked = tokio::select! {
        biased;
        _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
        picked = receive => picked.ok().flatten(),
    };
    let Some(path) = picked else {
        return Ok(());
    };
    require_local_photos(&window)?;
    let path = path.into_path().map_err(|_| "offline_album_save_failed")?;
    let _permit = tokio::select! {
        biased;
        _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
        permit = native.operation.lock() => permit,
    };
    let saved = native.saved()?;
    let cache = Cache::open(&base, &saved, false)?.ok_or("offline_album_none")?;
    let access = tokio::select! {
        biased;
        _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
        result = cache.authorize(&saved, album, item) => result?,
    };
    // Keep the native operation lock until the writer has published or cleaned up.
    tauri::async_runtime::spawn_blocking(move || {
        cache.save(album, item, &access, &path, || {
            cancelled.has_changed().unwrap_or(true)
        })
    })
    .await
    .map_err(|_| "offline_album_save_failed")?
}

#[tauri::command]
pub(crate) fn offline_album_close_media(
    window: WebviewWindow,
    app: AppHandle,
    grant: Uuid,
) -> Result<(), String> {
    require_local_photos(&window)?;
    let native = app.state::<OfflineAlbums>();
    let mut playback = native.playback.lock().map_err(|_| BUSY)?;
    if playback.as_ref().is_some_and(|active| active.id == grant) {
        *playback = None;
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn offline_album_remove(
    window: WebviewWindow,
    app: AppHandle,
    album: Option<Uuid>,
) -> Result<(), String> {
    require_local_photos(&window)?;
    let native = app.state::<OfflineAlbums>();
    let _permit = native.operation.try_lock().map_err(|_| BUSY)?;
    native.clear_playback();
    let saved = native.saved()?;
    let base = crate::import_base(&app)?;
    match album {
        Some(id) => {
            if let Some(cache) = Cache::open(&base, &saved, false)? {
                cache.remove(id)?;
            }
        }
        None => Cache::purge(&base, &saved)?,
    }
    native.set_progress(None);
    Ok(())
}

#[tauri::command]
pub(crate) async fn offline_album_browse_library(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let _active = state.0.lock().await;
    require_local_photos(&window)?;
    let saved = app.state::<OfflineAlbums>().saved()?;
    crate::open_photos_checked(&app, &saved).await
}

#[tauri::command]
pub(crate) fn offline_album_cancel(window: WebviewWindow, app: AppHandle) -> Result<(), String> {
    require_local_photos(&window)?;
    app.state::<OfflineAlbums>().cancelled.send_replace(());
    Ok(())
}

fn message(code: &str) -> &'static str {
    match code {
        "offline_album_busy" => "Another offline album operation is in progress.",
        "offline_album_access_changed" => {
            "Only albums you own with unlocked originals can be kept offline."
        }
        "offline_album_no_originals" => "This album has no eligible originals to keep offline.",
        "offline_library_unreachable" => "Connect to your Library before keeping an album offline.",
        "offline_album_session_elevated" => {
            "Lock your Photos window before keeping an album offline on this older server."
        }
        _ => "Frameleaf could not keep this album offline.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bridge_accepts_only_the_uuid_action() {
        let id = Uuid::new_v4();
        let url = Url::parse(&format!("https://library.example{INTENT}{id}")).unwrap();
        assert_eq!(intent(&url), Some(id));
        assert_eq!(
            intent(
                &url.join(&format!("{INTENT}{id}?url=file:///private"))
                    .unwrap()
            ),
            None
        );
        assert_eq!(
            intent(&url.join(&format!("{INTENT}{id}/other")).unwrap()),
            None
        );
        assert!(!local_url(
            &Url::parse("https://library.example/offline-photos.html").unwrap()
        ));
    }
}

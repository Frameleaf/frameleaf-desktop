use super::{
    cache::{Authorized, Cache, MAX_RANGE},
    require_local_photos, OfflineAlbums,
};
use crate::connection::SavedConnection;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tauri::{
    http::{self, header},
    AppHandle, Manager, UriSchemeContext, UriSchemeResponder,
};
use uuid::Uuid;

const INLINE_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub(super) struct Playback {
    pub id: Uuid,
    pub album: Uuid,
    pub item: Uuid,
    pub access: Authorized,
    pub cache: Arc<Cache>,
    pub checked: Instant,
    pub touched: Instant,
    pub refreshing: Arc<AtomicBool>,
}

struct RefreshGuard(Arc<AtomicBool>);
impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn playback_matches(native: &OfflineAlbums, id: Uuid, album: Uuid, item: Uuid) -> bool {
    native.playback.lock().ok().is_some_and(|slot| {
        slot.as_ref()
            .is_some_and(|p| p.id == id && p.album == album && p.item == item)
    })
}

fn clear_matching_playback(native: &OfflineAlbums, id: Uuid, album: Uuid, item: Uuid) {
    if let Ok(mut slot) = native.playback.lock() {
        if slot
            .as_ref()
            .is_some_and(|p| p.id == id && p.album == album && p.item == item)
        {
            *slot = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_background_refresh(
    native: &OfflineAlbums,
    cache: Arc<Cache>,
    saved: SavedConnection,
    id: Uuid,
    album: Uuid,
    item: Uuid,
    mut cancelled: tokio::sync::watch::Receiver<()>,
    _guard: RefreshGuard,
) {
    // Briefly hold `operation` only to check the active grant and cached manifest before
    // performing network I/O, so stalled headers cannot block range requests or opening items.
    {
        let _permit = tokio::select! {
            biased;
            _ = cancelled.changed() => return,
            permit = native.operation.lock() => permit,
        };
        if cancelled.has_changed().unwrap_or(true) || !playback_matches(native, id, album, item) {
            return;
        }
        if !cache.has_manifest(album) {
            if !cancelled.has_changed().unwrap_or(true) {
                clear_matching_playback(native, id, album, item);
            }
            return;
        }
    }

    let check = tokio::select! {
        biased;
        _ = cancelled.changed() => return,
        check = Cache::check_remote(&saved, album) => check,
    };
    if cancelled.has_changed().unwrap_or(true) {
        return;
    }

    // Re-acquire `operation` briefly to serialize cache mutation and playback state updates.
    let _permit = tokio::select! {
        biased;
        _ = cancelled.changed() => return,
        permit = native.operation.lock() => permit,
    };
    if cancelled.has_changed().unwrap_or(true) || !playback_matches(native, id, album, item) {
        return;
    }
    let verified = cache.apply_authorization(album, item, check).await;
    if cancelled.has_changed().unwrap_or(true) {
        return;
    }
    if let Ok(mut slot) = native.playback.lock() {
        match verified {
            Ok(access) => {
                if let Some(active) = slot
                    .as_mut()
                    .filter(|p| p.id == id && p.album == album && p.item == item)
                {
                    active.access = access;
                    active.checked = Instant::now();
                }
            }
            Err(_) => {
                if slot
                    .as_ref()
                    .is_some_and(|p| p.id == id && p.album == album && p.item == item)
                {
                    *slot = None;
                }
            }
        }
    }
    drop(_permit);
}

pub(crate) fn serve(
    context: UriSchemeContext<'_, tauri::Wry>,
    request: http::Request<Vec<u8>>,
    responder: UriSchemeResponder,
) {
    if context.webview_label() != "photos" {
        responder.respond(empty(403));
        return;
    }
    let app = context.app_handle().clone();
    tauri::async_runtime::spawn(async move {
        let response = match load(&app, request).await {
            Ok(response) => response,
            Err(_) => empty(403),
        };
        responder.respond(response);
    });
}

async fn load(
    app: &AppHandle,
    request: http::Request<Vec<u8>>,
) -> Result<http::Response<Vec<u8>>, String> {
    let window = app
        .get_webview_window("photos")
        .ok_or("native_access_denied")?;
    require_local_photos(&window)?;
    let id = request
        .uri()
        .path()
        .strip_prefix('/')
        .and_then(|id| Uuid::parse_str(id).ok())
        .filter(|_| request.uri().query().is_none())
        .ok_or("native_access_denied")?;
    if !matches!(*request.method(), http::Method::GET | http::Method::HEAD) {
        return Ok(empty(405));
    }
    let native = app.state::<OfflineAlbums>();
    let mut cancelled = native.cancelled.subscribe();
    let _permit = native.operation.lock().await;
    let saved = native.saved()?;
    let mut playback = native.get_playback(id)?;
    let mut auth_updated = false;
    if !playback.access.current() {
        let verified = tokio::select! {
            biased;
            _ = cancelled.changed() => return Err("offline_album_cancelled".into()),
            verified = playback.cache.authorize(&saved, playback.album, playback.item) => verified,
        };
        match verified {
            Ok(access) => playback.access = access,
            Err(error) => {
                native.clear_playback();
                return Err(error);
            }
        }
        playback.checked = Instant::now();
        auth_updated = true;
    } else if playback.checked.elapsed() >= Duration::from_secs(15)
        && playback
            .refreshing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        let refresh_app = app.clone();
        let refresh_cache = playback.cache.clone();
        let refresh_saved = saved.clone();
        let refresh_id = playback.id;
        let refresh_album = playback.album;
        let refresh_item = playback.item;
        let refresh_cancelled = cancelled.clone();
        let refresh_guard = RefreshGuard(playback.refreshing.clone());
        tauri::async_runtime::spawn(async move {
            let native = refresh_app.state::<OfflineAlbums>();
            run_background_refresh(
                &native,
                refresh_cache,
                refresh_saved,
                refresh_id,
                refresh_album,
                refresh_item,
                refresh_cancelled,
                refresh_guard,
            )
            .await;
        });
    }
    let access = &playback.access;
    let length = access.size;
    let mut response = http::Response::builder()
        .header(header::CONTENT_TYPE, &access.mime)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::ACCEPT_RANGES, "bytes")
        .header("X-Content-Type-Options", "nosniff");
    if request.method() == http::Method::HEAD {
        require_local_photos(&window)?;
        if cancelled.has_changed().unwrap_or(true) {
            return Err("offline_album_cancelled".into());
        }
        if auth_updated {
            playback.touched = Instant::now();
            native.renew_playback(playback)?;
        } else {
            native.touch_playback(id)?;
        }
        return response
            .header(header::CONTENT_LENGTH, length)
            .body(Vec::new())
            .map_err(|_| "offline_album_response_invalid".into());
    }
    let header_value = request.headers().get(header::RANGE);
    let (start, end, partial) = match header_value {
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|value| byte_range(value, length))
        {
            Some((start, end)) => (start, end, true),
            None => {
                return response
                    .status(416)
                    .header(header::CONTENT_RANGE, format!("bytes */{length}"))
                    .body(Vec::new())
                    .map_err(|_| "offline_album_response_invalid".into());
            }
        },
        None if access.mime.starts_with("video/") && length > MAX_RANGE => (0, MAX_RANGE, true),
        None if length <= INLINE_LIMIT => (0, length, false),
        None => return Ok(empty(413)),
    };
    let read_cache = playback.cache.clone();
    let album = playback.album;
    let item = playback.item;
    let bytes =
        tokio::task::spawn_blocking(move || read_cache.read_span(album, item, length, start, end))
            .await
            .map_err(|_| "offline_album_storage_unavailable".to_string())??;
    if partial {
        response = response.status(206).header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{length}", end - 1),
        );
    }
    require_local_photos(&window)?;
    if cancelled.has_changed().unwrap_or(true) {
        return Err("offline_album_cancelled".into());
    }
    if auth_updated {
        playback.touched = Instant::now();
        native.renew_playback(playback)?;
    } else {
        native.touch_playback(id)?;
    }
    response
        .header(header::CONTENT_LENGTH, end - start)
        .body(bytes)
        .map_err(|_| "offline_album_response_invalid".into())
}

fn empty(status: u16) -> http::Response<Vec<u8>> {
    http::Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Vec::new())
        .unwrap()
}

fn byte_range(value: &str, size: u64) -> Option<(u64, u64)> {
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = if start.is_empty() {
        let suffix = end.parse::<u64>().ok()?.min(size).min(MAX_RANGE);
        (size - suffix, size)
    } else {
        let start = start.parse::<u64>().ok()?;
        let end = if end.is_empty() {
            size
        } else {
            end.parse::<u64>().ok()?.saturating_add(1).min(size)
        };
        (start, end.min(start.saturating_add(MAX_RANGE)))
    };
    (start < end).then_some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline_albums::remote::Library;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::atomic::AtomicU8,
    };

    #[test]
    fn video_byte_ranges_are_bounded_and_support_seeking_near_the_end() {
        let large = 180 * 1024 * 1024;
        assert_eq!(byte_range("bytes=0-", large), Some((0, MAX_RANGE)));
        assert_eq!(byte_range("bytes=100-199", large), Some((100, 200)));
        assert_eq!(byte_range("bytes=-64", large), Some((large - 64, large)));
        assert_eq!(
            byte_range(&format!("bytes={}-", large - 16), large),
            Some((large - 16, large))
        );
        assert_eq!(byte_range("bytes=0-2,4-6", large), None);
        assert_eq!(byte_range(&format!("bytes={large}-"), large), None);
    }

    struct StallingServer {
        saved: SavedConnection,
        album: Uuid,
        item: Uuid,
        mode: Arc<AtomicU8>,
        entered_stall: tokio::sync::mpsc::UnboundedReceiver<()>,
        release_stall: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl StallingServer {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let saved = SavedConnection {
                server: format!("http://{}/", listener.local_addr().unwrap()),
                server_id: "fixture-library".into(),
                account_id: Uuid::new_v4().to_string(),
                name: "Fixture".into(),
                token: "synthetic".into(),
                device_name: "Fixture".into(),
                mode: "client-worker".into(),
                device_id: None,
                network: None,
                signed_in_at: None,
            };
            let album = Uuid::new_v4();
            let item = Uuid::new_v4();
            let owner = saved.account_id.clone();
            // 0 = normal, 1 = stall capabilities until released then ok, 2 = stall then locked, 255 = stop
            let mode = Arc::new(AtomicU8::new(0));
            let server_mode = mode.clone();
            let (entered_tx, entered_rx) = tokio::sync::mpsc::unbounded_channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            listener.set_nonblocking(true).unwrap();
            let thread = std::thread::spawn(move || {
                while server_mode.load(Ordering::SeqCst) != 255 {
                    let (mut socket, _) = match listener.accept() {
                        Ok(value) => value,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("{error}"),
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut req = [0u8; 4096];
                    let mut size = 0;
                    while size < req.len() && !req[..size].ends_with(b"\r\n\r\n") {
                        let Ok(bytes) = socket.read(&mut req[size..]) else {
                            break;
                        };
                        if bytes == 0 {
                            break;
                        }
                        size += bytes;
                    }
                    if size == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&req[..size]);
                    let path = req.split_whitespace().nth(1).unwrap();
                    let state = server_mode.load(Ordering::SeqCst);
                    if path == "/api/desktop/capabilities" && matches!(state, 1 | 2) {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        if server_mode.load(Ordering::SeqCst) == 255 {
                            return;
                        }
                    }
                    let locked = server_mode.load(Ordering::SeqCst) == 2;
                    let mut status = 200;
                    let body = match path {
                        "/api/desktop/offline-grant" => {
                            status = 404;
                            Vec::new()
                        }
                        "/api/auth/status" => serde_json::json!({"isElevated": false})
                            .to_string()
                            .into_bytes(),
                        "/api/desktop/capabilities" => serde_json::json!({
                            "protocolVersion": 1,
                            "serverId": "fixture-library",
                            "features": {"enrollment": false, "worker": false, "sources": false, "nativeHost": false}
                        })
                        .to_string()
                        .into_bytes(),
                        "/api/users/me" => serde_json::json!({"id": owner}).to_string().into_bytes(),
                        path if path == format!("/api/albums/{album}") => serde_json::json!({
                            "id": album,
                            "albumName": "Trip",
                            "kind": "album",
                            "isLocked": locked,
                            "albumUsers": [{"user": {"id": owner}, "role": "owner"}]
                        })
                        .to_string()
                        .into_bytes(),
                        path if path.starts_with(&format!("/api/albums/{album}/items")) => serde_json::json!({
                            "items": [{"kind": "asset", "asset": {
                                "id": item,
                                "ownerId": owner,
                                "type": "VIDEO",
                                "originalFileName": "clip.mp4",
                                "originalMimeType": "video/mp4",
                                "visibility": "timeline",
                                "isTrashed": false,
                                "checksum": STANDARD.encode(Sha256::digest(b"original"))
                            }}],
                            "nextCursor": null
                        })
                        .to_string()
                        .into_bytes(),
                        path if path == format!("/api/assets/{item}/original?edited=false") => {
                            b"original".to_vec()
                        }
                        _ => Vec::new(),
                    };
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket
                        .write_all(response.as_bytes())
                        .and_then(|_| socket.write_all(&body));
                }
            });
            Self {
                saved,
                album,
                item,
                mode,
                entered_stall: entered_rx,
                release_stall: Some(release_tx),
                thread: Some(thread),
            }
        }
    }

    impl Drop for StallingServer {
        fn drop(&mut self) {
            self.mode.store(255, Ordering::SeqCst);
            if let Some(tx) = self.release_stall.take() {
                let _ = tx.send(());
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    #[tokio::test]
    async fn background_refresh_does_not_hold_operation_lock_during_stalled_network_call() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-playback-{}", Uuid::new_v4()));
        crate::runtime_store::create_private_directory(&base).unwrap();
        let mut server = StallingServer::new();
        let cache = Arc::new(Cache::new_for_test(&base, &server.saved));
        let library = Library::connect(&server.saved).await.ok().unwrap();
        let plan = library.plan(server.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        let access = cache
            .authorize(&server.saved, server.album, server.item)
            .await
            .unwrap();

        let native = Arc::new(OfflineAlbums::default());
        let grant_id = Uuid::new_v4();
        let refreshing = Arc::new(AtomicBool::new(true));
        let initial_checked = Instant::now() - Duration::from_secs(20);
        *native.playback.lock().unwrap() = Some(Playback {
            id: grant_id,
            album: server.album,
            item: server.item,
            access: access.clone(),
            cache: cache.clone(),
            checked: initial_checked,
            touched: Instant::now(),
            refreshing: refreshing.clone(),
        });

        // Stall the Library right after accepting headers so `check_remote` blocks on the network.
        server.mode.store(1, Ordering::SeqCst);
        let task_native = native.clone();
        let task_cache = cache.clone();
        let task_saved = server.saved.clone();
        let task_cancelled = native.cancelled.subscribe();
        let task_guard = RefreshGuard(refreshing.clone());
        let handle = tokio::spawn(async move {
            run_background_refresh(
                &task_native,
                task_cache,
                task_saved,
                grant_id,
                server.album,
                server.item,
                task_cancelled,
                task_guard,
            )
            .await;
        });

        tokio::time::timeout(Duration::from_secs(3), server.entered_stall.recv())
            .await
            .expect("background refresh reached remote server")
            .unwrap();

        // While the Library is stalled, `native.operation` must NOT be held: range reads and
        // opening another item (`try_lock`) proceed immediately.
        let permit = native
            .operation
            .try_lock()
            .expect("operation lock must not be held during remote check");
        assert_eq!(
            cache
                .read_span(server.album, server.item, access.size, 0, access.size)
                .unwrap(),
            b"original"
        );
        drop(permit);

        // Unblock the server and confirm the refresh updates `checked` and clears `refreshing`.
        server.release_stall.as_ref().unwrap().send(()).unwrap();
        handle.await.unwrap();
        assert!(!refreshing.load(Ordering::Acquire));
        let updated = native.playback.lock().unwrap().clone().unwrap();
        assert_eq!(updated.id, grant_id);
        assert!(updated.checked > initial_checked);

        // If another grant supersedes playback while a refresh is stalled (and returns locked),
        // the stale refresh must not touch the new grant or remove the album.
        server.mode.store(2, Ordering::SeqCst);
        refreshing.store(true, Ordering::Release);
        let task_native = native.clone();
        let task_cache = cache.clone();
        let task_saved = server.saved.clone();
        let task_cancelled = native.cancelled.subscribe();
        let task_guard = RefreshGuard(refreshing.clone());
        let handle = tokio::spawn(async move {
            run_background_refresh(
                &task_native,
                task_cache,
                task_saved,
                grant_id,
                server.album,
                server.item,
                task_cancelled,
                task_guard,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(3), server.entered_stall.recv())
            .await
            .expect("second refresh reached remote server")
            .unwrap();
        let new_grant = Uuid::new_v4();
        {
            let _permit = native.operation.try_lock().unwrap();
            *native.playback.lock().unwrap() = Some(Playback {
                id: new_grant,
                album: server.album,
                item: server.item,
                access: access.clone(),
                cache: cache.clone(),
                checked: Instant::now(),
                touched: Instant::now(),
                refreshing: Arc::new(AtomicBool::new(false)),
            });
        }
        server.release_stall.as_ref().unwrap().send(()).unwrap();
        handle.await.unwrap();
        assert_eq!(
            native.playback.lock().unwrap().as_ref().unwrap().id,
            new_grant
        );
        assert_eq!(cache.cached_album_ids(), vec![server.album]);

        // When the matching grant is still active and the album is locked, refresh revokes both
        // the playback grant and cached album.
        server.mode.store(2, Ordering::SeqCst);
        let refreshing2 = Arc::new(AtomicBool::new(true));
        let task_native = native.clone();
        let task_cache = cache.clone();
        let task_saved = server.saved.clone();
        let task_cancelled = native.cancelled.subscribe();
        let task_guard = RefreshGuard(refreshing2.clone());
        let handle = tokio::spawn(async move {
            run_background_refresh(
                &task_native,
                task_cache,
                task_saved,
                new_grant,
                server.album,
                server.item,
                task_cancelled,
                task_guard,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(3), server.entered_stall.recv())
            .await
            .expect("revocation refresh reached remote server")
            .unwrap();
        server.release_stall.as_ref().unwrap().send(()).unwrap();
        handle.await.unwrap();
        assert!(!refreshing2.load(Ordering::Acquire));
        assert!(native.playback.lock().unwrap().is_none());
        assert!(cache.cached_album_ids().is_empty());

        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn background_refresh_invalidates_matching_grant_when_manifest_is_unreadable_or_missing()
    {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-playback-missing-{}", Uuid::new_v4()));
        crate::runtime_store::create_private_directory(&base).unwrap();
        let server = StallingServer::new();
        let cache = Arc::new(Cache::new_for_test(&base, &server.saved));
        let library = Library::connect(&server.saved).await.ok().unwrap();
        let plan = library.plan(server.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        let access = cache
            .authorize(&server.saved, server.album, server.item)
            .await
            .unwrap();

        // Corrupt the cached manifest so `has_manifest` fails without touching the network.
        let manifest_path = base
            .join("offline-albums-by-session")
            .join(crate::connection::photo_session_scope(&server.saved))
            .join(server.album.to_string())
            .join("album");
        assert!(manifest_path.is_file());
        std::fs::write(&manifest_path, b"corrupted").unwrap();
        assert!(!cache.has_manifest(server.album));

        // 1. Matching active grant is invalidated when the manifest cannot be read.
        let native = Arc::new(OfflineAlbums::default());
        let grant_id = Uuid::new_v4();
        let refreshing = Arc::new(AtomicBool::new(true));
        *native.playback.lock().unwrap() = Some(Playback {
            id: grant_id,
            album: server.album,
            item: server.item,
            access: access.clone(),
            cache: cache.clone(),
            checked: Instant::now() - Duration::from_secs(20),
            touched: Instant::now(),
            refreshing: refreshing.clone(),
        });
        run_background_refresh(
            &native,
            cache.clone(),
            server.saved.clone(),
            grant_id,
            server.album,
            server.item,
            native.cancelled.subscribe(),
            RefreshGuard(refreshing.clone()),
        )
        .await;
        assert!(!refreshing.load(Ordering::Acquire));
        assert!(native.playback.lock().unwrap().is_none());

        // 2. Replaced grant is left untouched when a stale refresh sees a missing/unreadable manifest.
        let replaced_grant = Uuid::new_v4();
        let stale_grant = Uuid::new_v4();
        *native.playback.lock().unwrap() = Some(Playback {
            id: replaced_grant,
            album: server.album,
            item: server.item,
            access: access.clone(),
            cache: cache.clone(),
            checked: Instant::now(),
            touched: Instant::now(),
            refreshing: Arc::new(AtomicBool::new(false)),
        });
        let stale_refreshing = Arc::new(AtomicBool::new(true));
        run_background_refresh(
            &native,
            cache.clone(),
            server.saved.clone(),
            stale_grant,
            server.album,
            server.item,
            native.cancelled.subscribe(),
            RefreshGuard(stale_refreshing.clone()),
        )
        .await;
        assert!(!stale_refreshing.load(Ordering::Acquire));
        assert_eq!(
            native.playback.lock().unwrap().as_ref().unwrap().id,
            replaced_grant
        );

        // 3. Cancelled refresh leaves the grant untouched even if the manifest is missing.
        let missing_album = Uuid::new_v4();
        *native.playback.lock().unwrap() = Some(Playback {
            id: replaced_grant,
            album: missing_album,
            item: server.item,
            access,
            cache: cache.clone(),
            checked: Instant::now(),
            touched: Instant::now(),
            refreshing: Arc::new(AtomicBool::new(false)),
        });
        let cancelled = native.cancelled.subscribe();
        native.cancelled.send_replace(());
        let cancelled_refreshing = Arc::new(AtomicBool::new(true));
        run_background_refresh(
            &native,
            cache,
            server.saved.clone(),
            replaced_grant,
            missing_album,
            server.item,
            cancelled,
            RefreshGuard(cancelled_refreshing.clone()),
        )
        .await;
        assert!(!cancelled_refreshing.load(Ordering::Acquire));
        assert_eq!(
            native.playback.lock().unwrap().as_ref().unwrap().id,
            replaced_grant
        );

        let _ = std::fs::remove_dir_all(base);
    }
}

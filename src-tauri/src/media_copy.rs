//! Owner-scoped preservation copies. Archive paths are used only to verify ZIP entries.
mod archive;
mod destination;
pub(crate) use destination::start_export;

use crate::{connection::SavedConnection, require_local, transport, DesktopState};
use serde::{Deserialize, Serialize};
use std::{
    io::{BufWriter, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use uuid::Uuid;

const TRANSFER: &str = "media_copy_download_failed";
const CANCELLED: &str = "media_copy_cancelled";
const SPACE_RESERVE: u64 = 64 * 1024 * 1024;
const PROGRESS_EVENT: &str = "media-copy-progress";
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressEvent {
    package_id: String,
    phase: &'static str,
    bytes: u64,
    total_bytes: u64,
}

#[derive(Default)]
pub(crate) struct MediaCopy {
    active: Arc<tokio::sync::Mutex<()>>,
    cancelled: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
    epoch: AtomicU64,
}

impl MediaCopy {
    pub(crate) fn is_active(&self) -> bool {
        self.active.try_lock().is_err()
    }

    pub(crate) fn lock_for_update(&self) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
        self.active
            .clone()
            .try_lock_owned()
            .map_err(|_| "update_media_copy_active".into())
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.wake.notify_waiters();
    }

    // The caller holds DesktopState. Never wait for the copy guard here: publication also needs DesktopState.
    pub(crate) fn fence_session(&self) {
        self.cancel();
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn request_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn require_epoch(&self, requested: u64) -> Result<(), String> {
        if self.request_epoch() != requested {
            return Err("media_copy_session_changed".into());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Package {
    id: Uuid,
    name: String,
    created_at: String,
    origin: String,
    status: String,
    downloadable: bool,
    locked_content: bool,
    manifest: Option<PackageManifest>,
    verification: Option<PackageVerification>,
}

#[derive(Deserialize, Serialize)]
struct PackageManifest {
    complete: bool,
    exported: usize,
}

#[derive(Deserialize, Serialize)]
struct PackageVerification {
    status: String,
}

impl Package {
    fn eligible(&self) -> bool {
        self.id.get_version_num() == 7
            && self.name.len() <= 1024
            && self.created_at.len() <= 64
            && self.origin == "export"
            && self.status == "ready"
            && self.downloadable
            && !self.locked_content
            && self
                .manifest
                .as_ref()
                .is_some_and(|manifest| manifest.complete && manifest.exported > 0)
            && self
                .verification
                .as_ref()
                .is_some_and(|verification| verification.status == "verified")
    }
}

fn same_session(current: Option<&SavedConnection>, saved: &SavedConnection) -> bool {
    current.is_some_and(|current| {
        current.server == saved.server
            && current.server_id == saved.server_id
            && current.account_id == saved.account_id
            && current.token == saved.token
    })
}

async fn client(saved: &SavedConnection) -> Result<(reqwest::Client, url::Url), String> {
    let client = transport::client()?;
    let origin = crate::normalize_server(&saved.server)?;
    if saved.server_id.is_empty() || transport::capabilities(&client, saved).await?.is_none() {
        return Err("media_copy_server_unavailable".into());
    }
    Ok((client, origin))
}

#[derive(Serialize)]
pub(crate) struct PackageList {
    epoch: u64,
    packages: Vec<Package>,
}

#[tauri::command]
pub(crate) async fn preservation_copy_packages(
    window: WebviewWindow,
    state: State<'_, DesktopState>,
    job: State<'_, MediaCopy>,
) -> Result<PackageList, String> {
    require_local(&window)?;
    let epoch = job.request_epoch();
    let saved = {
        let current = state.0.lock().await;
        job.require_epoch(epoch)?;
        current.clone().ok_or("sign_in_required")?
    };
    let (client, origin) = client(&saved).await?;
    let response = client
        .get(origin.join("api/preservation/packages").unwrap())
        .bearer_auth(&saved.token)
        .send()
        .await
        .map_err(|_| TRANSFER)?;
    let mut packages: Vec<Package> = transport::json_limit(response, 4 * 1024 * 1024).await?;
    let current = state.0.lock().await;
    job.require_epoch(epoch)?;
    if !same_session(current.as_ref(), &saved) {
        return Err("media_copy_session_changed".into());
    }
    packages.retain(Package::eligible);
    Ok(PackageList { epoch, packages })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SavedCopy {
    path: String,
    originals: usize,
    bytes: u64,
}

#[tauri::command]
pub(crate) async fn save_preservation_copy(
    app: AppHandle,
    window: WebviewWindow,
    package_id: String,
    epoch: u64,
    state: State<'_, DesktopState>,
    job: State<'_, MediaCopy>,
) -> Result<Option<SavedCopy>, String> {
    require_local(&window)?;
    let package = Uuid::parse_str(&package_id)
        .ok()
        .filter(|id| id.get_version_num() == 7 && id.to_string() == package_id)
        .ok_or("media_copy_package_unavailable")?;
    let (saved, active) = {
        let state = state.0.lock().await;
        job.require_epoch(epoch)?;
        let saved = state.as_ref().ok_or("sign_in_required")?.clone();
        let active = job
            .active
            .clone()
            .try_lock_owned()
            .map_err(|_| "media_copy_busy")?;
        job.cancelled.store(false, Ordering::Release);
        (saved, active)
    };
    let _active = active;
    let cancelled = job.cancelled.clone();
    let wake = job.wake.clone();
    if cancelled.load(Ordering::Acquire) {
        return Err(CANCELLED.into());
    }
    let app_dialog = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app_dialog
            .dialog()
            .file()
            .set_parent(&window)
            .set_title("Choose a folder for the verified media copy")
            .blocking_pick_folder()
    })
    .await
    .map_err(|_| TRANSFER)?;
    let Some(path) = picked else {
        return Ok(None);
    };
    let path = path
        .into_path()
        .map_err(|_| "media_copy_destination_invalid")?;
    copy(&app, &saved, package, path, &cancelled, &wake)
        .await
        .map(Some)
}

#[tauri::command]
pub(crate) async fn cancel_preservation_copy(
    window: WebviewWindow,
    epoch: u64,
    state: State<'_, DesktopState>,
    job: State<'_, MediaCopy>,
) -> Result<(), String> {
    require_local(&window)?;
    let _current = state.0.lock().await;
    job.require_epoch(epoch)?;
    job.cancel();
    Ok(())
}

async fn chunk(
    response: &mut reqwest::Response,
    cancelled: &AtomicBool,
    wake: &tokio::sync::Notify,
) -> Result<Option<impl AsRef<[u8]>>, &'static str> {
    tokio::select! {
        biased;
        _ = wait_for_cancel(cancelled, wake) => Err(CANCELLED),
        value = response.chunk() => value.map_err(|_| TRANSFER),
    }
}

async fn wait_for_cancel(cancelled: &AtomicBool, wake: &tokio::sync::Notify) {
    loop {
        let notified = wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if cancelled.load(Ordering::Acquire) {
            break;
        }
        notified.await;
        if cancelled.load(Ordering::Acquire) {
            break;
        }
    }
}

async fn send(
    request: reqwest::RequestBuilder,
    cancelled: &AtomicBool,
    wake: &tokio::sync::Notify,
) -> Result<reqwest::Response, &'static str> {
    crate::copy_upload::send_notified(request, cancelled, Some(wake))
        .await
        .map_err(|error| {
            if error == "source_copy_cancelled" {
                CANCELLED
            } else {
                TRANSFER
            }
        })
}

async fn copy(
    app: &AppHandle,
    saved: &SavedConnection,
    package: Uuid,
    path: PathBuf,
    cancelled: &Arc<AtomicBool>,
    wake: &tokio::sync::Notify,
) -> Result<SavedCopy, String> {
    let check = || {
        if cancelled.load(Ordering::Acquire) {
            Err(CANCELLED)
        } else {
            Ok(())
        }
    };
    check()?;
    let destination =
        tauri::async_runtime::spawn_blocking(move || destination::Destination::open(path))
            .await
            .map_err(|_| TRANSFER)??;
    let (client, origin) = tokio::select! {
        biased;
        _ = wait_for_cancel(cancelled, wake) => return Err(CANCELLED.into()),
        result = client(saved) => result?,
    };
    let request = |suffix: &str| {
        client
            .get(
                origin
                    .join(&format!("api/preservation/packages/{package}{suffix}"))
                    .unwrap(),
            )
            .bearer_auth(&saved.token)
    };
    let entry: Package = tokio::select! {
        biased;
        _ = wait_for_cancel(cancelled, wake) => return Err(CANCELLED.into()),
        result = async { transport::json(send(request(""), cancelled, wake).await?).await } => result?,
    };
    if entry.id != package || !entry.eligible() {
        return Err("media_copy_package_unavailable".into());
    }
    let mut response = send(request("/manifest"), cancelled, wake).await?;
    if !response.status().is_success() {
        return Err(TRANSFER.into());
    }
    let mut authoritative = Vec::new();
    while let Some(chunk) = chunk(&mut response, cancelled, wake).await? {
        check()?;
        let chunk = chunk.as_ref();
        if authoritative.len() + chunk.len() > archive::MAX_MANIFEST {
            return Err("media_copy_archive_invalid".into());
        }
        authoritative.extend_from_slice(chunk);
    }
    let manifest = archive::Manifest::parse(&authoritative, package)?;
    let limit = manifest.download_limit(authoritative.len())?;
    let mut partial = tauri::async_runtime::spawn_blocking(move || {
        destination.space(limit + SPACE_RESERVE)?;
        destination.start(package)
    })
    .await
    .map_err(|_| TRANSFER)??;
    let mut response = send(
        request("/download").timeout(Duration::from_secs(24 * 60 * 60)),
        cancelled,
        wake,
    )
    .await?;
    if !response.status().is_success() || response.content_length().is_some_and(|size| size > limit)
    {
        return Err(TRANSFER.into());
    }
    let total_download = response.content_length().unwrap_or(limit);
    let package_text = package.to_string();
    let _ = app.emit(
        PROGRESS_EVENT,
        ProgressEvent {
            package_id: package_text.clone(),
            phase: "downloading",
            bytes: 0,
            total_bytes: total_download,
        },
    );
    let file = partial.file.take().ok_or(TRANSFER)?;
    let (write_tx, mut write_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let writer_task = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        while let Some(chunk) = write_rx.blocking_recv() {
            writer
                .write_all(&chunk)
                .map_err(|_| "media_copy_write_failed")?;
        }
        Ok(writer)
    });
    let mut received = 0_u64;
    let mut next_space_check = SPACE_RESERVE;
    let mut last_emit = Instant::now();
    let stream_result: Result<(), String> = async {
        while let Some(chunk) = chunk(&mut response, cancelled, wake).await? {
            check()?;
            let bytes = chunk.as_ref();
            let length = bytes.len() as u64;
            if received + length > limit {
                return Err("media_copy_archive_invalid".into());
            }
            if received >= next_space_check {
                partial.space(limit - received + SPACE_RESERVE)?;
                next_space_check = received + SPACE_RESERVE;
            }
            write_tx
                .send(bytes.to_vec())
                .await
                .map_err(|_| "media_copy_write_failed")?;
            received += length;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                last_emit = Instant::now();
                let _ = app.emit(
                    PROGRESS_EVENT,
                    ProgressEvent {
                        package_id: package_text.clone(),
                        phase: "downloading",
                        bytes: received,
                        total_bytes: total_download.max(received),
                    },
                );
            }
        }
        Ok(())
    }
    .await;
    drop(write_tx);
    let writer_res = writer_task
        .await
        .map_err(|_| "media_copy_write_failed".to_string())?;
    stream_result?;
    let mut writer = writer_res?;
    let _ = app.emit(
        PROGRESS_EVENT,
        ProgressEvent {
            package_id: package_text.clone(),
            phase: "downloading",
            bytes: received,
            total_bytes: total_download.max(received),
        },
    );
    let (file, stamp, originals) = {
        let app_verify = app.clone();
        let package_verify = package_text.clone();
        let cancelled_verify = cancelled.clone();
        let total_verify = received;
        tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            writer.flush().map_err(|_| "media_copy_write_failed")?;
            let file = writer.into_inner().map_err(|_| "media_copy_write_failed")?;
            file.sync_all().map_err(|_| "media_copy_write_failed")?;
            let stamp = crate::copy_source::opened_stamp(&file)?;
            let _ = app_verify.emit(
                PROGRESS_EVENT,
                ProgressEvent {
                    package_id: package_verify.clone(),
                    phase: "verifying",
                    bytes: 0,
                    total_bytes: total_verify,
                },
            );
            let mut verified = 0_u64;
            let mut last_verify_emit = Instant::now();
            archive::verify_with_progress(
                file.try_clone().map_err(|_| TRANSFER)?,
                &manifest,
                &authoritative,
                || {
                    if cancelled_verify.load(Ordering::Acquire) {
                        Err(CANCELLED)
                    } else {
                        Ok(())
                    }
                },
                |delta| {
                    verified = verified.saturating_add(delta);
                    if last_verify_emit.elapsed() >= PROGRESS_INTERVAL {
                        last_verify_emit = Instant::now();
                        let _ = app_verify.emit(
                            PROGRESS_EVENT,
                            ProgressEvent {
                                package_id: package_verify.clone(),
                                phase: "verifying",
                                bytes: verified.min(total_verify),
                                total_bytes: total_verify,
                            },
                        );
                    }
                },
            )?;
            let _ = app_verify.emit(
                PROGRESS_EVENT,
                ProgressEvent {
                    package_id: package_verify,
                    phase: "verifying",
                    bytes: total_verify,
                    total_bytes: total_verify,
                },
            );
            if crate::copy_source::opened_stamp(&file)? != stamp {
                return Err("media_copy_archive_invalid".into());
            }
            Ok((file, stamp, manifest.item_count()))
        })
        .await
        .map_err(|_| TRANSFER)??
    };
    partial.file = Some(file);
    let state = app.state::<DesktopState>();
    let current = state.0.lock().await;
    check()?;
    if !same_session(current.as_ref(), saved) {
        return Err("media_copy_session_changed".into());
    }
    let path = tauri::async_runtime::spawn_blocking(move || partial.publish(&stamp))
        .await
        .map_err(|_| TRANSFER)??;
    Ok(SavedCopy {
        path,
        originals,
        bytes: received,
    })
}

#[cfg(test)]
mod lifecycle_tests {
    use super::MediaCopy;

    #[test]
    fn session_fence_cancels_the_running_copy_and_refuses_queued_requests() {
        let copy = MediaCopy::default();
        let before = copy.request_epoch();
        let active = copy.active.try_lock().unwrap();
        copy.fence_session();
        assert!(copy.cancelled.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(
            copy.require_epoch(before).unwrap_err(),
            "media_copy_session_changed"
        );
        assert!(copy.active.try_lock().is_err());
        drop(active);
        assert!(copy.require_epoch(copy.request_epoch()).is_ok());
        assert!(copy.active.try_lock().is_ok());
    }

    #[test]
    fn update_and_media_copy_cannot_run_together() {
        let copy = MediaCopy::default();
        let active = copy.active.try_lock().unwrap();
        assert_eq!(
            copy.lock_for_update().err().as_deref(),
            Some("update_media_copy_active")
        );
        drop(active);

        let update = copy.lock_for_update().unwrap();
        assert!(copy.active.try_lock().is_err());
        drop(update);
        assert!(copy.active.try_lock().is_ok());
    }
}

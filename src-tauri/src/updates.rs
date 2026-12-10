use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
use tauri_plugin_updater::{Error, Update, UpdaterExt};

use crate::{host_setup::HostSetup, require_local, runtime_store};

const PENDING: &str = "pending.json";
const RECEIPT: &str = "last-verified-restart.json";
const MAX_RESTART_DELAY: u64 = 60 * 60;
/// The stable channel: GitHub's Latest release, never a prerelease. Also in `tauri.conf.json`.
const STABLE_FEED: &str =
    "https://github.com/Frameleaf/frameleaf-desktop/releases/latest/download/latest.json";
/// The beta channel: the newest published release, prerelease or not, kept by `update-feed.yml`.
const BETA_FEED: &str =
    "https://github.com/Frameleaf/frameleaf-desktop/releases/download/beta/latest.json";

/// Where a channel looks for updates, in order. The updater moves to the next feed only when one
/// cannot be read, so a missing beta feed still offers stable releases.
fn feeds(beta: bool) -> Vec<url::Url> {
    let feeds: &[&str] = if beta {
        &[BETA_FEED, STABLE_FEED]
    } else {
        &[STABLE_FEED]
    };
    feeds.iter().map(|feed| feed.parse().unwrap()).collect()
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingRestart {
    previous_version: String,
    expected_version: String,
    executable_location_sha256: String,
    initiating_pid: u32,
    prepared_at: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestartReceipt<'a> {
    previous_version: &'a str,
    installed_version: &'a str,
    verified_at: u64,
}

fn unix_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| "update_restart_clock_unavailable".into())
}

fn executable_id(app: &AppHandle) -> Result<String, String> {
    // Tauri resolves AppImage relaunches to the installed image, not its transient mount.
    let path = tauri::process::current_binary(&app.env())
        .map_err(|_| "update_restart_executable_unavailable")?;
    if !path.is_absolute() {
        return Err("update_restart_executable_unavailable".into());
    }
    Ok(format!(
        "{:x}",
        Sha256::digest(path.as_os_str().as_encoded_bytes())
    ))
}

fn diagnostics_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|path| path.join("update-diagnostics"))
        .map_err(|_| "update_restart_diagnostics_unavailable".into())
}

fn write_record(directory: &Path, name: &str, record: &impl Serialize) -> Result<(), String> {
    let bytes = serde_json::to_vec(record).map_err(|_| "update_restart_record_invalid")?;
    let temporary = directory.join(format!(".update-{}.json", uuid::Uuid::new_v4()));
    let result = runtime_store::write_new(&temporary, &bytes).and_then(|()| {
        fs::rename(&temporary, directory.join(name))
            .map_err(|_| "update_restart_record_unavailable".into())
    });
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn prepare_restart(app: &AppHandle, update: &Update) -> Result<PathBuf, String> {
    let previous_version = app.package_info().version.to_string();
    if update.current_version != previous_version || update.version == previous_version {
        return Err("update_restart_version_invalid".into());
    }
    let directory = diagnostics_path(app)?;
    let parent = directory
        .parent()
        .ok_or("update_restart_diagnostics_unavailable")?;
    if !parent.exists() {
        runtime_store::private_directory(parent)?;
    }
    runtime_store::private_directory(&directory)?;
    write_record(
        &directory,
        PENDING,
        &PendingRestart {
            previous_version,
            expected_version: update.version.clone(),
            executable_location_sha256: executable_id(app)?,
            initiating_pid: std::process::id(),
            prepared_at: unix_seconds()?,
        },
    )?;
    Ok(directory.join(PENDING))
}

fn confirm_restart(
    directory: &Path,
    installed_version: &str,
    executable: &str,
    pid: u32,
    now: u64,
) -> Result<bool, String> {
    let path = directory.join(PENDING);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("update_restart_record_unavailable".into()),
        Ok(_) => {}
    }
    runtime_store::private_directory(directory)?;
    let raw = runtime_store::read_bounded(&path, 2048);
    // Consume the attempt even if startup is stale, incomplete or cannot be attributed.
    fs::remove_file(&path).map_err(|_| "update_restart_record_unavailable")?;
    let record: PendingRestart =
        serde_json::from_slice(&raw?).map_err(|_| "update_restart_record_invalid")?;
    if record.expected_version != installed_version
        || record.previous_version == installed_version
        || record.executable_location_sha256 != executable
        || record.initiating_pid == pid
        || now
            .checked_sub(record.prepared_at)
            .is_none_or(|age| age > MAX_RESTART_DELAY)
    {
        return Ok(false);
    }
    write_record(
        directory,
        RECEIPT,
        &RestartReceipt {
            previous_version: &record.previous_version,
            installed_version,
            verified_at: now,
        },
    )?;
    Ok(true)
}

pub(crate) fn observe_restart(app: &AppHandle) {
    if cfg!(debug_assertions) || tauri::utils::platform::bundle_type().is_none() {
        return;
    }
    let outcome = (|| {
        let directory = diagnostics_path(app)?;
        if !directory
            .join(PENDING)
            .try_exists()
            .map_err(|_| "update_restart_record_unavailable")?
        {
            return Ok(false);
        }
        confirm_restart(
            &directory,
            &app.package_info().version.to_string(),
            &executable_id(app)?,
            std::process::id(),
            unix_seconds()?,
        )
    })();
    match outcome {
        Ok(true) => eprintln!(
            "Desktop update restart verified: {}",
            app.package_info().version
        ),
        Ok(false) => {}
        Err(_) => eprintln!("Desktop update restart receipt unavailable"),
    }
}

async fn latest(app: &AppHandle, beta: bool) -> Result<Option<Update>, String> {
    if cfg!(debug_assertions) || tauri::utils::platform::bundle_type().is_none() {
        return Ok(None);
    }
    let updater = app
        .updater_builder()
        .endpoints(feeds(beta))
        .map_err(|_| "update_check_failed")?
        .timeout(Duration::from_secs(15))
        // Downloads have no total deadline; only a stalled connection fails.
        .configure_client(|client| {
            client
                .connect_timeout(Duration::from_secs(15))
                .read_timeout(Duration::from_secs(60))
        })
        .build()
        .map_err(|_| "update_check_failed")?;
    match updater.check().await {
        Ok(update) => Ok(update),
        Err(Error::ReleaseNotFound | Error::TargetsNotFound(_)) => Ok(None),
        Err(error) => {
            eprintln!("Desktop update check failed: {error}");
            Err("update_check_failed".into())
        }
    }
}

#[tauri::command]
pub(crate) async fn check_desktop_update(
    window: WebviewWindow,
    app: AppHandle,
    beta: Option<bool>,
) -> Result<Option<String>, String> {
    require_local(&window)?;
    Ok(latest(&app, beta.unwrap_or(false))
        .await?
        .map(|update| update.version))
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DownloadProgress {
    version: String,
    downloaded: u64,
    total: Option<u64>,
    finished: bool,
}

#[tauri::command]
pub(crate) async fn install_desktop_update(
    window: WebviewWindow,
    app: AppHandle,
    version: String,
    beta: Option<bool>,
) -> Result<(), String> {
    require_local(&window)?;
    let copies = app.state::<crate::media_copy::MediaCopy>();
    // Fail fast, but hold neither lock while downloading: that can take a long time.
    // Windows stops the library itself, below, once the update is downloaded. Everywhere else
    // pre-check that the library is idle off the async thread, then re-verify before install().
    #[cfg(not(windows))]
    {
        let check_app = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            check_app.state::<HostSetup>().lock_for_update().map(|_| ())
        })
        .await
        .map_err(|_| "update_install_failed")??;
    }
    drop(copies.lock_for_update()?);
    if crate::computer_backup_commands::restore_running() {
        return Err("update_computer_backup_restore_active".into());
    }
    let mut update = latest(&app, beta.unwrap_or(false))
        .await?
        .filter(|update| update.version == version)
        .ok_or("update_changed")?;
    let url = &update.download_url;
    if url.scheme() != "https"
        || url.host_str() != Some("github.com")
        || url.port().is_some()
        || !url
            .path()
            .starts_with("/Frameleaf/frameleaf-desktop/releases/download/")
    {
        return Err("update_install_failed".into());
    }
    // Drop the inherited 15s check deadline; the client's read_timeout catches stalls.
    update.timeout = None;
    let progress_state = Arc::new(Mutex::new((0u64, None::<u64>, None::<Instant>)));
    let chunk_state = progress_state.clone();
    let chunk_app = app.clone();
    let chunk_version = version.clone();
    let finish_state = progress_state;
    let finish_app = app.clone();
    let finish_version = version;
    // ponytail: the plugin buffers the package in memory; install() needs the bytes anyway.
    let bytes = update
        .download(
            move |chunk_length, content_length| {
                let Ok(mut state) = chunk_state.lock() else {
                    return;
                };
                state.0 = state.0.saturating_add(chunk_length as u64);
                if content_length.is_some() {
                    state.1 = content_length;
                }
                if state
                    .2
                    .is_none_or(|last| last.elapsed() >= Duration::from_millis(150))
                {
                    state.2 = Some(Instant::now());
                    let _ = chunk_app.emit_to(
                        "main",
                        "desktop-update-progress",
                        DownloadProgress {
                            version: chunk_version.clone(),
                            downloaded: state.0,
                            total: state.1,
                            finished: false,
                        },
                    );
                }
            },
            move || {
                let (downloaded, total) = finish_state
                    .lock()
                    .map(|state| (state.0, state.1))
                    .unwrap_or((0, None));
                let _ = finish_app.emit_to(
                    "main",
                    "desktop-update-progress",
                    DownloadProgress {
                        version: finish_version,
                        downloaded,
                        total,
                        finished: true,
                    },
                );
            },
        )
        .await
        .map_err(|error| {
            eprintln!("Desktop update download failed: {error}");
            "update_install_failed"
        })?;
    let media_copy = copies.lock_for_update()?;
    if crate::computer_backup_commands::restore_running() {
        return Err("update_computer_backup_restore_active".into());
    }
    // Installing ends this app and, on Windows, everything in Manager's job. The photo server
    // and database are closed in order first; without the journal's proof that they are,
    // nothing is installed and the reason is returned. The gate is then taken inside
    // spawn_blocking (on all platforms) and held until exit.
    #[cfg(windows)]
    app.state::<HostSetup>()
        .stop_for_update()
        .await
        .map_err(stop_refused)?;
    let restart = app.clone();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let _media_copy = media_copy;
        if crate::computer_backup_commands::restore_running() {
            return Err("update_computer_backup_restore_active".into());
        }
        let host = restart.state::<HostSetup>();
        let _owner = host.lock_for_update()?;
        // Download verifies the signed version. Prepare the one-shot handoff before
        // installation because the Windows updater exits after launching its installer.
        let pending = prepare_restart(&restart, &update).ok();
        if pending.is_none() {
            eprintln!("Desktop update restart handoff unavailable");
        }
        update.install(bytes).map_err(|error| {
            if let Some(path) = pending {
                let _ = fs::remove_file(path);
            }
            eprintln!("Desktop update installation failed: {error}");
            "update_install_failed"
        })?;
        // Keep the local host locked until the app has exited.
        restart.restart();
    })
    .await
    .map_err(|_| "update_install_failed")?
}

/// The update was not installed because the library on this computer could not be stopped
/// first; `code` is why, and the interface says both.
#[cfg(any(windows, test))]
fn stop_refused(code: String) -> String {
    format!("update_library_stop_{code}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> runtime_store::Staging {
        runtime_store::Staging::create(
            std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("frameleaf-update-restart-{}", uuid::Uuid::new_v4())),
        )
        .unwrap()
    }

    fn pending(directory: &Path) {
        write_record(
            directory,
            PENDING,
            &PendingRestart {
                previous_version: "1.0.0".into(),
                expected_version: "1.0.1".into(),
                executable_location_sha256: "installed-location".into(),
                initiating_pid: 41,
                prepared_at: 100,
            },
        )
        .unwrap();
    }

    #[test]
    fn verified_new_process_replaces_the_local_receipt_only_once() {
        let root = fixture();
        let directory = root.path();
        pending(directory);
        assert!(!directory.join(RECEIPT).exists());
        assert!(confirm_restart(directory, "1.0.1", "installed-location", 42, 103).unwrap());
        let expected = serde_json::json!({
            "previousVersion": "1.0.0", "installedVersion": "1.0.1", "verifiedAt": 103
        });
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &fs::read(directory.join(RECEIPT)).unwrap()
            )
            .unwrap(),
            expected
        );
        assert!(!confirm_restart(directory, "1.0.1", "installed-location", 43, 104).unwrap());
    }

    #[test]
    fn old_wrong_same_process_and_expired_launches_do_not_confirm() {
        let root = fixture();
        let directory = root.path();
        for (version, path, pid, now) in [
            ("1.0.0", "installed-location", 42, 103),
            ("1.0.2", "installed-location", 42, 103),
            ("1.0.1", "other-location", 42, 103),
            ("1.0.1", "installed-location", 41, 103),
            ("1.0.1", "installed-location", 42, 99),
            ("1.0.1", "installed-location", 42, 101 + MAX_RESTART_DELAY),
        ] {
            pending(directory);
            assert!(!confirm_restart(directory, version, path, pid, now).unwrap());
            assert!(!directory.join(PENDING).exists());
            assert!(!directory.join(RECEIPT).exists());
        }
    }

    #[test]
    fn stable_reads_latest_and_beta_falls_back_to_it() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(
            config["plugins"]["updater"]["endpoints"],
            serde_json::json!([STABLE_FEED])
        );
        let stable: Vec<String> = feeds(false).iter().map(|url| url.to_string()).collect();
        assert_eq!(stable, [STABLE_FEED]);
        let beta: Vec<String> = feeds(true).iter().map(|url| url.to_string()).collect();
        assert_eq!(beta, [BETA_FEED, STABLE_FEED]);
        // Both channels are unversioned and on the host install_desktop_update accepts.
        for feed in feeds(true) {
            assert_eq!(feed.scheme(), "https");
            assert_eq!(feed.host_str(), Some("github.com"));
            assert!(feed
                .path()
                .starts_with("/Frameleaf/frameleaf-desktop/releases/"));
            assert!(!feed.path().contains("/v"));
        }
    }

    #[test]
    fn a_refused_library_stop_keeps_its_reason() {
        assert_eq!(
            super::stop_refused("manager_pairing_required".into()),
            "update_library_stop_manager_pairing_required"
        );
    }
}

//! FD-77: the Computer backup page's commands. Each answers quickly: Cloud and the engine run on a
//! blocking thread, and backups themselves run in the agent process (see `computer_backup`).

use crate::computer_backup::{self as backup, Browser, Folder, Item, RunRecord, Schedule, Sizes};
use crate::computer_backup_cloud::{self as cloud, Cloud, DeviceStart, Poll};
use crate::computer_backup_platform as platform;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

const STATUS_EVENT: &str = "computer-backup-status";

pub(crate) fn emit_status(window: &WebviewWindow) {
    let _ = tauri::Manager::app_handle(window).emit(STATUS_EVENT, ());
}

#[derive(Default)]
pub struct ComputerBackup {
    pending: Mutex<Option<Pending>>,
    pub(crate) browser: Arc<Mutex<Option<Browser>>>,
    /// Where the person put folders of another computer that have no place on this one.
    pub(crate) picked: Mutex<HashMap<String, std::path::PathBuf>>,
    measured: Mutex<HashMap<String, Option<Sizes>>>,
}

struct Pending {
    start: DeviceStart,
    key: ed25519_dalek::SigningKey,
    instance_id: String,
    cloud: url::Url,
    issuer: url::Url,
    api: url::Url,
    asked: std::time::Instant,
    /// To bring another computer's backups here.
    restore: bool,
}

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|_| "computer_backup_failed".to_string())?
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, String> {
    mutex.lock().map_err(|_| "computer_backup_failed".into())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderView {
    #[serde(flatten)]
    folder: Folder,
    size: Option<u64>,
    files: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    os: &'static str,
    computer: String,
    connected: bool,
    connecting: Option<String>,
    /// It is being connected to bring another computer's backups here.
    connecting_restore: bool,
    plan: Option<bool>,
    enabled: bool,
    folders: Vec<FolderView>,
    schedule: Schedule,
    running: Option<backup::Running>,
    runs: Vec<RunRecord>,
    last_success: Option<i64>,
    problem: Option<String>,
    partial: Vec<backup::PartialFolder>,
    last_attempt: Option<i64>,
    retry_at: Option<i64>,
    offline: bool,
    skipped: u64,
    usage: Option<(u64, u64, u64)>,
    full_disk_access: bool,
    key_saved_at: Option<String>,
    locked_copy: bool,
    purge: Option<String>,
    restoring: Option<backup::Restoring>,
}

/// Bounded single-worker queue for measuring folder sizes before the first backup, preventing
/// unbounded thread spawning and disk thrashing when multiple folders are listed at once.
fn measure_queue() -> &'static mpsc::Sender<(String, tauri::AppHandle)> {
    static QUEUE: OnceLock<mpsc::Sender<(String, tauri::AppHandle)>> = OnceLock::new();
    QUEUE.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<(String, tauri::AppHandle)>();
        let _ = std::thread::Builder::new()
            .name("computer-backup-measure".into())
            .spawn(move || {
                while let Ok((path, app)) = rx.recv() {
                    let raw = frameleaf_backup_core::fs_source(path.clone());
                    let source = frameleaf_backup_core::filter_source(&raw, backup::skipped);
                    let (files, bytes) = frameleaf_backup_core::measure_source(&source, &[]);
                    if let Ok(mut done) = MEASURED.lock() {
                        done.push((path, Sizes { files, bytes }));
                    }
                    let _ = app.emit(STATUS_EVENT, ());
                }
            });
        tx
    })
}

/// Sizes come from the newest backup; before the first one, each folder is measured once in the background.
fn sizes(
    state: &ComputerBackup,
    app: &tauri::AppHandle,
    folder: &Folder,
    from_backup: &std::collections::BTreeMap<String, Sizes>,
) -> (Option<u64>, Option<u64>) {
    if let Some(sizes) = from_backup.get(&folder.name) {
        return (Some(sizes.bytes), Some(sizes.files));
    }
    let Ok(mut measured) = state.measured.lock() else {
        return (None, None);
    };
    match measured.get(&folder.path) {
        Some(Some(sizes)) => (Some(sizes.bytes), Some(sizes.files)),
        Some(None) => (None, None),
        None => {
            measured.insert(folder.path.clone(), None);
            let _ = measure_queue().send((folder.path.clone(), app.clone()));
            (None, None)
        }
    }
}

static MEASURED: Mutex<Vec<(String, Sizes)>> = Mutex::new(Vec::new());

fn view(state: &ComputerBackup, app: &tauri::AppHandle) -> Result<View, String> {
    if let (Ok(mut done), Ok(mut measured)) = (MEASURED.lock(), state.measured.lock()) {
        for (path, sizes) in done.drain(..) {
            measured.insert(path, Some(sizes));
        }
    }
    let settings = backup::load_settings();
    let current = backup::load_state();
    let connected = backup::link()?.is_some();
    let (connecting, connecting_restore) = lock(&state.pending)?
        .as_ref()
        .map_or((None, false), |pending| {
            (Some(pending.start.user_code.clone()), pending.restore)
        });
    let folders = settings
        .folders
        .iter()
        .map(|folder| {
            let (size, files) = sizes(state, app, folder, &current.sizes);
            FolderView {
                folder: folder.clone(),
                size,
                files,
            }
        })
        .collect();
    Ok(View {
        os: platform::os(),
        computer: platform::computer_name(),
        connected,
        connecting,
        connecting_restore,
        plan: settings.plan,
        enabled: settings.enabled,
        folders,
        schedule: settings.schedule,
        running: current
            .running
            .clone()
            .filter(|_| backup::is_running(&current)),
        runs: current.runs,
        last_success: current.last_success,
        problem: current.problem,
        partial: current.partial,
        last_attempt: current.last_attempt,
        retry_at: current.retry_at,
        offline: current.offline,
        skipped: current.skipped,
        usage: current.usage,
        full_disk_access: platform::full_disk_access(),
        key_saved_at: settings.key_saved_at,
        locked_copy: settings.locked_copy,
        purge: current.purge,
        restoring: settings.restoring,
    })
}

#[tauri::command]
pub async fn computer_backup_status(window: WebviewWindow, app: AppHandle) -> Result<View, String> {
    crate::require_local(&window)?;
    blocking(move || {
        let state = app.state::<ComputerBackup>();
        view(&state, &app)
    })
    .await
}

/// Usage, plan storage and any deletion hold, asked of Cloud when the page opens.
#[tauri::command]
pub async fn computer_backup_refresh(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    blocking(|| {
        if let Some(link) = backup::link()? {
            backup::refresh_cloud(&Cloud::try_new(link)?);
        }
        Ok(())
    })
    .await?;
    emit_status(&window);
    Ok(())
}

pub(crate) fn open(app: &tauri::AppHandle, url: &str) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|_| "computer_backup_browser_unavailable".into())
}

/// Set-up step 1: asks Cloud for a device code and opens the approval page in the browser.
#[tauri::command]
pub async fn computer_backup_connect(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, ComputerBackup>,
    restore: Option<bool>,
) -> Result<String, String> {
    crate::require_local(&window)?;
    let restore = restore == Some(true);
    let pending = blocking(move || {
        let cloud = cloud::cloud_url()?;
        let (issuer, api) = cloud::discover(&cloud);
        let key = cloud::new_key();
        let start = cloud::device_start(
            &issuer,
            &platform::computer_name(),
            &key,
            &platform::platform(),
        )
        .map_err(|r| r.code())?;
        Ok(Pending {
            start,
            key,
            instance_id: uuid::Uuid::now_v7().to_string(),
            cloud,
            issuer,
            api,
            asked: std::time::Instant::now(),
            restore,
        })
    })
    .await?;
    let code = pending.start.user_code.clone();
    open(&app, &pending.start.verification_uri_complete)?;
    *lock(&state.pending)? = Some(pending);
    emit_status(&window);
    Ok(code)
}

#[tauri::command]
pub async fn computer_backup_connect_again(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, ComputerBackup>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let url = lock(&state.pending)?
        .as_ref()
        .map(|p| p.start.verification_uri_complete.clone())
        .ok_or("computer_backup_not_connecting")?;
    open(&app, &url)
}

#[tauri::command]
pub async fn computer_backup_cancel_connect(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    *lock(&state.pending)? = None;
    emit_status(&window);
    Ok(())
}

/// Asks once whether the person approved in the browser (the page polls at Cloud's interval). Once they
/// have, links the computer and learns whether the account has a Cloud plan.
#[tauri::command]
pub async fn computer_backup_connect_poll(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
) -> Result<String, String> {
    crate::require_local(&window)?;
    let (issuer, api, cloud_url, code, key, instance_id, expired, restore) = {
        let pending = lock(&state.pending)?;
        let p = pending.as_ref().ok_or("computer_backup_not_connecting")?;
        (
            p.issuer.clone(),
            p.api.clone(),
            p.cloud.clone(),
            p.start.device_code.clone(),
            p.key.clone(),
            p.instance_id.clone(),
            p.asked.elapsed().as_secs() > p.start.expires_in,
            p.restore,
        )
    };
    if expired {
        *lock(&state.pending)? = None;
        emit_status(&window);
        return Err("expired_token".into());
    }
    let outcome = blocking(move || {
        match cloud::device_poll(&issuer, &code).map_err(|r| r.code())? {
            Poll::Pending | Poll::SlowDown => Ok(None),
            Poll::Approved(token) => {
                let link = cloud::register(
                    &issuer,
                    &api,
                    &cloud_url,
                    &token,
                    &key,
                    &instance_id,
                    &platform::computer_name(),
                    &platform::platform(),
                )?;
                if restore {
                    crate::computer_backup_takeover::linked(link)?;
                    return Ok(Some("linked"));
                }
                crate::credentials::save(backup::LINK_CREDENTIAL, &link)?;
                // A restore grant provisions the bucket, and says whether the plan covers backups.
                let plan = match Cloud::try_new(link)?.grant("restore", None) {
                    Ok(_) => Some(true),
                    Err(refusal) if refusal.code == "entitlement-missing" => Some(false),
                    Err(_) => None,
                };
                backup::update_settings(|settings| {
                    settings.plan = plan;
                })?;
                Ok(Some(if plan == Some(false) {
                    "noplan"
                } else {
                    "linked"
                }))
            }
        }
    })
    .await;
    match outcome {
        Ok(None) => Ok("pending".into()),
        Ok(Some(done)) => {
            *lock(&state.pending)? = None;
            emit_status(&window);
            Ok(done.into())
        }
        Err(code) => {
            if code != cloud::UNREACHABLE {
                *lock(&state.pending)? = None;
                emit_status(&window);
            }
            Err(code)
        }
    }
}

#[derive(Deserialize)]
pub struct Choice {
    id: String,
    on: bool,
}

#[tauri::command]
pub async fn computer_backup_set_folders(
    window: WebviewWindow,
    app: tauri::AppHandle,
    folders: Vec<Choice>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let settings = backup::try_update_settings(|settings| {
        for folder in &mut settings.folders {
            if let Some(choice) = folders.iter().find(|choice| choice.id == folder.id) {
                if choice.on
                    && crate::keep_offline::overlaps_configured_target(
                        &app,
                        std::path::Path::new(&folder.path),
                    )
                {
                    return Err("computer_backup_contains_keep_offline".into());
                }
                folder.on = choice.on;
            }
        }
        Ok(())
    })?;
    backup::update_state(|state| backup::forget_mounts(state, &settings));
    emit_status(&window);
    Ok(())
}

/// Another folder, chosen in the system's folder picker.
#[tauri::command]
pub async fn computer_backup_add_folder(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::require_local(&window)?;
    let added = blocking(move || {
        let Some(folder) = app
            .dialog()
            .file()
            .set_title("Choose a folder to back up")
            .blocking_pick_folder()
        else {
            return Ok(false);
        };
        let path = folder
            .into_path()
            .map_err(|_| "computer_backup_folder_invalid")?;
        if crate::keep_offline::overlaps_configured_target(&app, &path) {
            return Err("computer_backup_contains_keep_offline".into());
        }
        backup::try_update_settings(|settings| backup::add_folder(settings, &path)).map(|_| true)
    })
    .await?;
    if added {
        emit_status(&window);
    }
    Ok(added)
}

/// The recovery key, shown openly only during set-up, before the person confirms saving it.
#[tauri::command]
pub async fn computer_backup_setup_key(window: WebviewWindow) -> Result<String, String> {
    crate::require_local(&window)?;
    if backup::load_settings().key_saved_at.is_some() {
        return Err("computer_backup_confirm_required".into());
    }
    blocking(backup::ensure_recovery_key).await
}

#[tauri::command]
pub async fn computer_backup_key_saved(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    backup::update_settings(|settings| {
        settings.key_saved_at.get_or_insert_with(|| {
            time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        });
    })?;
    emit_status(&window);
    Ok(())
}

fn confirmed_key() -> Result<String, String> {
    if backup::load_settings().key_saved_at.is_some()
        && !platform::confirm_owner("show your Computer backup recovery key")
    {
        return Err("computer_backup_not_confirmed".into());
    }
    backup::ensure_recovery_key()
}

/// After set-up: Touch ID or Windows Hello first.
#[tauri::command]
pub async fn computer_backup_show_key(window: WebviewWindow) -> Result<String, String> {
    crate::require_local(&window)?;
    blocking(confirmed_key).await
}

/// A printable page with the key and how to restore.
pub(crate) fn recovery_kit(code: &str, computer: &str) -> String {
    let escape = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    format!(
        "<!doctype html><meta charset=utf-8><title>Frameleaf recovery kit</title>\
<style>body{{font:15px/1.5 -apple-system,Segoe UI,sans-serif;max-width:640px;margin:48px auto;color:#111}}code{{font:600 20px ui-monospace,monospace;word-break:break-all}}</style>\
<h1>Frameleaf Computer backup: recovery kit</h1>\
<p>Computer: <b>{}</b></p><p>Recovery key:</p><p><code>{}</code></p>\
<h2>To restore on another computer</h2><ol><li>Install Frameleaf.</li><li>Choose Computer backup › Restore from a backup you already have.</li>\
<li>Sign in to your Frameleaf account and enter this recovery key.</li></ol>\
<p>Keep this page away from the computer it protects: printed, or in a password manager. Without the key nobody, including Frameleaf, can open these backups.</p>",
        escape(computer),
        escape(code)
    )
}

#[tauri::command]
pub async fn computer_backup_download_kit(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::require_local(&window)?;
    blocking(move || {
        let code = confirmed_key()?;
        let Some(file) = app
            .dialog()
            .file()
            .set_title("Save your recovery kit")
            .set_file_name("Frameleaf recovery kit.html")
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = file
            .into_path()
            .map_err(|_| "computer_backup_folder_invalid")?;
        let content = recovery_kit(&code, &platform::computer_name());
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut file = opts
                .open(&path)
                .map_err(|_| "computer_backup_storage_failed")?;
            file.write_all(content.as_bytes())
                .map_err(|_| "computer_backup_storage_failed")?;
        }
        Ok(true)
    })
    .await
}

#[tauri::command]
pub async fn computer_backup_set_schedule(
    window: WebviewWindow,
    schedule: Schedule,
) -> Result<(), String> {
    crate::require_local(&window)?;
    if !matches!(schedule.every.as_str(), "hour" | "day")
        || schedule.at >= 1440
        || schedule.stop_by.is_some_and(|m| m >= 1440)
        || !matches!(
            schedule.keep.as_str(),
            "recommended" | "30d" | "1y" | "forever"
        )
        || schedule.limit_mbps.is_some_and(|m| m == 0 || m > 10_000)
    {
        return Err("computer_backup_schedule_invalid".into());
    }
    backup::update_settings(|settings| {
        settings.schedule = schedule;
    })?;
    emit_status(&window);
    Ok(())
}

/// The end of set-up: backups on, the agent installed, and the first backup started.
#[tauri::command]
pub async fn computer_backup_finish(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    crate::require_local(&window)?;
    no_restore()?;
    blocking(move || {
        if backup::link()?.is_none() || backup::recovery_key()?.is_none() {
            return Err("computer_backup_not_connected".into());
        }
        backup::try_update_settings(|settings| {
            if settings.restoring.as_ref().is_some_and(|r| r.locked()) {
                return Err("computer_backup_key_missing".into());
            }
            if settings.folders.iter().any(|folder| {
                folder.on
                    && crate::keep_offline::overlaps_configured_target(
                        &app,
                        std::path::Path::new(&folder.path),
                    )
            }) {
                return Err("computer_backup_contains_keep_offline".into());
            }
            settings.restoring = None;
            settings.enabled = true;
            Ok(())
        })?;
        platform::install_agent()?;
        platform::start_agent_now()
    })
    .await?;
    emit_status(&window);
    Ok(())
}

#[tauri::command]
pub async fn computer_backup_run_now(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    platform::start_agent_now()?;
    emit_status(&window);
    Ok(())
}

#[tauri::command]
pub async fn computer_backup_stop(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    backup::ask_stop();
    emit_status(&window);
    Ok(())
}

#[tauri::command]
pub async fn computer_backup_open_full_disk_access(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    platform::open_full_disk_access_settings()
}

#[tauri::command]
pub async fn computer_backup_open_plans(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    crate::require_local(&window)?;
    open(&app, "https://frameleaf.cloud/store")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupDate {
    key: String,
    time: String,
    files: u64,
    bytes: u64,
}

/// Every backup, newest first. Opens the repository with restore credentials and keeps it for browsing.
#[tauri::command]
pub async fn computer_backup_backups(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
) -> Result<Vec<BackupDate>, String> {
    crate::require_local(&window)?;
    no_restore()?;
    let browser = blocking(backup::open_browser).await?;
    let dates = dates(&browser);
    *lock(&state.browser)? = Some(browser);
    Ok(dates)
}

pub(crate) fn dates(browser: &Browser) -> Vec<BackupDate> {
    browser
        .snapshots
        .iter()
        .map(|(key, snapshot)| BackupDate {
            key: key.clone(),
            time: snapshot.time.clone(),
            files: snapshot.stats.files,
            bytes: snapshot.stats.bytes,
        })
        .collect()
}

struct RestoreGate {
    restoring: bool,
    updating: bool,
}

static RESTORE_GATE: Mutex<RestoreGate> = Mutex::new(RestoreGate {
    restoring: false,
    updating: false,
});

/// Reserves restore exclusion while a desktop update installs so a restore cannot start in the gap
/// before installer launch / process exit. Released automatically if installation fails.
pub(crate) struct UpdateRestoreGuard;
impl Drop for UpdateRestoreGuard {
    fn drop(&mut self) {
        let mut gate = RESTORE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        gate.updating = false;
    }
}

pub(crate) fn lock_for_update() -> Result<UpdateRestoreGuard, String> {
    let mut gate = RESTORE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if gate.restoring {
        return Err("update_computer_backup_restore_active".into());
    }
    gate.updating = true;
    Ok(UpdateRestoreGuard)
}

/// Nothing else may use the opened backups, or end what opened them, while files are put back.
pub(crate) fn no_restore() -> Result<(), String> {
    if restore_running() {
        return Err("computer_backup_restore_running".into());
    }
    Ok(())
}

/// Files are being put back: quitting would end it half way.
pub(crate) fn restore_running() -> bool {
    RESTORE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .restoring
}

/// Runs a restore on its own thread, and notes it.
pub(crate) async fn run_restore(
    browser: Arc<Mutex<Option<Browser>>>,
    backup: String,
    original: bool,
    work: impl FnOnce(&Browser, &str) -> Result<frameleaf_backup_core::RestoreResult, String>
        + Send
        + 'static,
) -> Result<Restored, String> {
    struct Running;
    impl Drop for Running {
        fn drop(&mut self) {
            let mut gate = RESTORE_GATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            gate.restoring = false;
        }
    }
    {
        let mut gate = RESTORE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if gate.restoring {
            return Err("computer_backup_restore_running".into());
        }
        if gate.updating {
            return Err("media_copy_busy".into());
        }
        gate.restoring = true;
    }
    let running = Running;
    blocking(move || {
        let _running = running;
        let started = backup::now_ms();
        let browser = lock(&browser)?;
        let browser = browser.as_ref().ok_or("computer_backup_not_open")?;
        let time = browser
            .snapshots
            .iter()
            .find(|(key, _)| key == &backup)
            .map(|(_, snapshot)| snapshot.time.clone());
        let result = work(browser, &backup)?;
        backup::update_state(|current| {
            backup::record(
                current,
                RunRecord {
                    at: backup::now_ms(),
                    kind: "restore".into(),
                    ok: result.failed.is_empty(),
                    files: result.files,
                    bytes: result.bytes,
                    took_ms: backup::now_ms() - started,
                    problem: None,
                    from: time,
                    original: Some(original),
                },
            )
        });
        Ok(Restored {
            files: result.files,
            bytes: result.bytes,
            renamed: result.moved_aside.len(),
            links: result.links.len(),
            failed: result.failed.len(),
        })
    })
    .await
}

#[tauri::command]
pub async fn computer_backup_browse(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
    backup: String,
    path: Vec<String>,
) -> Result<Vec<Item>, String> {
    crate::require_local(&window)?;
    no_restore()?;
    let browser = state.browser.clone();
    blocking(move || {
        lock(&browser)?
            .as_ref()
            .ok_or("computer_backup_not_open")?
            .list(&backup, &path)
    })
    .await
}

#[tauri::command]
pub async fn computer_backup_choose_target(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::require_local(&window)?;
    blocking(move || {
        Ok(app
            .dialog()
            .file()
            .set_title("Restore into this folder")
            .blocking_pick_folder()
            .and_then(|folder| folder.into_path().ok())
            .map(|path| path.to_string_lossy().into_owned()))
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    files: u64,
    bytes: u64,
    renamed: usize,
    /// Links that could not be made on this computer.
    links: usize,
    /// Anything else that could not be put back.
    failed: usize,
}

#[tauri::command]
pub async fn computer_backup_restore(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
    backup: String,
    items: Vec<Vec<String>>,
    target: Option<String>,
) -> Result<Restored, String> {
    crate::require_local(&window)?;
    let settings = backup::load_settings();
    let (folders, places) = settings.homes();
    let original = target.is_none();
    let restored = run_restore(
        state.browser.clone(),
        backup,
        original,
        move |browser, backup| {
            let target = target.as_deref().map(std::path::Path::new);
            browser.restore(backup, &items, target, &places, &folders, false)
        },
    )
    .await?;
    emit_status(&window);
    Ok(restored)
}

/// A copy of the recovery key in Cloud, locked with a passphrase first (or removed, with None).
#[tauri::command]
pub async fn computer_backup_locked_copy(
    window: WebviewWindow,
    passphrase: Option<String>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let on = passphrase.is_some();
    blocking(move || {
        let cloud = Cloud::try_new(backup::link()?.ok_or("computer_backup_not_connected")?)?;
        match passphrase {
            Some(passphrase) => {
                if frameleaf_backup_core::escrow::escrow_passphrase_problem(&passphrase).is_some() {
                    return Err("computer_backup_passphrase_short".into());
                }
                let key = backup::recovery_key()?.ok_or("computer_backup_key_missing")?;
                let blob = frameleaf_backup_core::escrow::wrap_bucket_key(&key, &passphrase, None)
                    .map_err(|_| "computer_backup_failed")?;
                cloud
                    .call(
                        reqwest::Method::PUT,
                        "/v1/backup/escrow",
                        Some(serde_json::to_value(blob).expect("JSON")),
                    )
                    .map_err(|r| r.code())?;
            }
            None => {
                if let Err(refusal) = cloud.call(reqwest::Method::DELETE, "/v1/backup/escrow", None)
                {
                    if refusal.status != 404 {
                        return Err(refusal.code());
                    }
                }
            }
        }
        Ok(())
    })
    .await?;
    backup::update_settings(|settings| {
        settings.locked_copy = on;
    })?;
    emit_status(&window);
    Ok(())
}

/// Stops backups and removes this computer from the account; Cloud keeps what's stored, read-only, for 30 days.
/// Returns `"local_only"` when the local backup key was damaged so only local state could be cleared,
/// or `"disconnected"` when remote removal succeeded (or was not required).
#[tauri::command]
pub async fn computer_backup_disconnect(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
) -> Result<&'static str, String> {
    crate::require_local(&window)?;
    no_restore()?;
    lock(&state.picked)?.clear();
    let outcome = blocking(|| {
        // The takeover's steps save the older link and `taken` together under this lock.
        let _step = crate::computer_backup_takeover::one_at_a_time();
        // Taken over but not yet opened: the link is the older computer's, and removing it would
        // start the clock on the very backups this person came to restore. Only forget it here.
        let locked = backup::load_settings()
            .restoring
            .is_some_and(|restoring| restoring.locked());
        let mut outcome = "disconnected";
        if let Some(link) = backup::link()?.filter(|_| !locked) {
            match Cloud::try_new(link) {
                Ok(cloud) => match cloud.call(reqwest::Method::DELETE, "/v1/instance", None) {
                    Ok(_) => {}
                    Err(refusal) if refusal.status == 401 || refusal.status == 404 => {}
                    Err(refusal) => return Err(refusal.code()),
                },
                Err(code) if code == "computer_backup_key_damaged" => {
                    outcome = "local_only";
                }
                Err(code) => return Err(code),
            }
        }
        backup::ask_stop();
        platform::remove_agent();
        crate::credentials::delete(backup::LINK_CREDENTIAL)?;
        backup::update_settings(|settings| {
            settings.enabled = false;
            settings.plan = None;
            settings.restoring = None;
            settings.writes_from = None;
            settings.took_over = false;
        })?;
        backup::update_state(|current| *current = backup::State::default());
        backup::forget_lost();
        Ok(outcome)
    })
    .await?;
    *lock(&state.browser)? = None;
    emit_status(&window);
    Ok(outcome)
}

/// Deletes this computer's backups after the 30-day hold, once the owner confirms it's them.
#[tauri::command]
pub async fn computer_backup_delete(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    blocking(|| {
        if !platform::confirm_owner("delete this computer’s backups") {
            return Err("computer_backup_not_confirmed".into());
        }
        let cloud = Cloud::try_new(backup::link()?.ok_or("computer_backup_not_connected")?)?;
        cloud
            .post("/v1/backup/purge", json!({}))
            .map_err(|r| r.code())?;
        backup::ask_stop();
        backup::update_settings(|settings| {
            settings.enabled = false;
        })?;
        backup::refresh_cloud(&cloud);
        Ok(())
    })
    .await?;
    emit_status(&window);
    Ok(())
}

/// Keep My Backups: calls off a held deletion and turns backups back on.
#[tauri::command]
pub async fn computer_backup_keep(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    crate::require_local(&window)?;
    if backup::load_settings()
        .folders
        .iter()
        .filter(|folder| folder.on)
        .any(|folder| {
            crate::keep_offline::overlaps_configured_target(
                &app,
                std::path::Path::new(&folder.path),
            )
        })
    {
        return Err("computer_backup_contains_keep_offline".into());
    }
    blocking(|| {
        let cloud = Cloud::try_new(backup::link()?.ok_or("computer_backup_not_connected")?)?;
        cloud
            .call(reqwest::Method::DELETE, "/v1/backup/purge", None)
            .map_err(|r| r.code())?;
        backup::update_settings(|settings| {
            settings.enabled = true;
        })?;
        backup::refresh_cloud(&cloud);
        Ok(())
    })
    .await?;
    emit_status(&window);
    Ok(())
}

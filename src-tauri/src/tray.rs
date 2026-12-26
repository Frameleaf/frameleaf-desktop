//! Background activity and controls in the menu bar or system tray.

use crate::connection::{normalize_server, SavedConnection};
use crate::folder_watch::{Summary, Tone};
use crate::source_import::ImportView;
use crate::worker_control::{self, Preference, WorkerControl};
use crate::worker_setup::SetupStatus;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Duration,
};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, WebviewWindow, Wry,
};
use tauri_plugin_notification::NotificationExt;

const NOT_CONNECTED: &str = "Not connected";

struct Items {
    menu: Menu<Wry>,
    /// FL-1926: Folders to back up, at the top of the menu.
    folders: FolderItems,
    server: MenuItem<Wry>,
    worker: MenuItem<Wry>,
    import: MenuItem<Wry>,
    last_import: Option<ImportView>,
    last_drop: Option<ImportView>,
    photos: MenuItem<Wry>,
    toggle: MenuItem<Wry>,
    pause_hour: MenuItem<Wry>,
    stop: MenuItem<Wry>,
}

struct FolderItems {
    title: MenuItem<Wry>,
    sub: MenuItem<Wry>,
    lines: Vec<MenuItem<Wry>>,
    needs_you: MenuItem<Wry>,
    needs_shown: bool,
    pause: MenuItem<Wry>,
    tone: Option<Tone>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum FolderAction {
    #[default]
    Add,
    PauseHour,
    Resume,
}
impl FolderAction {
    fn of(summary: &Summary) -> Self {
        if summary.empty {
            Self::Add
        } else if summary.all_paused {
            Self::Resume
        } else {
            Self::PauseHour
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Add => "Add a Folder to Back Up…",
            Self::PauseHour => "Pause for 1 Hour",
            Self::Resume => "Resume Backing Up",
        }
    }
}

/// The status dot's colour: none when up to date.
fn dot(tone: Tone) -> Option<[u8; 3]> {
    match tone {
        Tone::Clear => None,
        Tone::Busy => Some([0xF5, 0xA5, 0x24]),
        Tone::Quiet => Some([0x8E, 0x8E, 0x93]),
        Tone::Bad => Some([0xFF, 0x45, 0x3A]),
    }
}

/// The app icon with a status dot in its lower right corner.
fn with_dot(rgba: &[u8], width: u32, height: u32, color: [u8; 3]) -> Vec<u8> {
    let mut out = rgba.to_vec();
    let radius = width.min(height) as f32 * 0.2;
    let (cx, cy) = (width as f32 - radius - 1.0, height as f32 - radius - 1.0);
    for y in 0..height {
        for x in 0..width {
            let distance = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
            if distance <= radius {
                let at = ((y * width + x) * 4) as usize;
                out[at..at + 4].copy_from_slice(&[color[0], color[1], color[2], 0xFF]);
            }
        }
    }
    out
}

/// The folder section of the menu, and the dot on the icon, from the folders' summary.
pub(crate) fn set_folders(app: &AppHandle, summary: &Summary) {
    let Some(state) = app.try_state::<TrayState>() else {
        return;
    };
    let Ok(mut slot) = state.items.lock() else {
        return;
    };
    let Some(items) = slot.as_mut() else {
        return;
    };
    let menu = &items.menu;
    let folders = &mut items.folders;
    let _ = folders.title.set_text(&summary.title);
    let _ = folders.sub.set_text(&summary.sub);
    if folders.lines.len() != summary.lines.len() {
        if folders.needs_shown {
            let _ = menu.remove(&folders.needs_you);
            folders.needs_shown = false;
        }
        for line in folders.lines.drain(..) {
            let _ = menu.remove(&line);
        }
        for (index, text) in summary.lines.iter().enumerate() {
            if let Ok(line) = MenuItem::new(app, text, false, None::<&str>) {
                if menu.insert(&line, 2 + index).is_ok() {
                    folders.lines.push(line);
                }
            }
        }
    } else {
        for (line, text) in folders.lines.iter().zip(&summary.lines) {
            let _ = line.set_text(text);
        }
    }
    if summary.needs_you != folders.needs_shown {
        let placed = if summary.needs_you {
            menu.insert(&folders.needs_you, 2 + folders.lines.len())
        } else {
            menu.remove(&folders.needs_you)
        };
        if placed.is_ok() {
            folders.needs_shown = summary.needs_you;
        }
    }
    let action = FolderAction::of(summary);
    let _ = folders.pause.set_text(action.label());
    if folders.tone != Some(summary.tone) {
        folders.tone = Some(summary.tone);
        if let (Some(tray), Some(icon)) = (app.tray_by_id("frameleaf"), app.default_window_icon()) {
            let image = match dot(summary.tone) {
                Some(color) => Image::new_owned(
                    with_dot(icon.rgba(), icon.width(), icon.height(), color),
                    icon.width(),
                    icon.height(),
                ),
                None => icon.clone().to_owned(),
            };
            let _ = tray.set_icon(Some(image));
        }
    }
    drop(slot);
    if let Ok(mut current) = state.folder_action.lock() {
        *current = action;
    };
}

#[derive(Default)]
pub(crate) struct TrayState {
    items: Mutex<Option<Items>>,
    /// What the folder item does now. Apart from `items`, so the menu handler on the main thread
    /// never waits on a lock held while a menu change waits for the main thread.
    folder_action: Mutex<FolderAction>,
    resume: Mutex<Option<(String, u64)>>,
    resume_notify: tokio::sync::Notify,
    connected: AtomicBool,
}

/// What the tray shows for one setup status.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Labels {
    pub worker: String,
    pub toggle: String,
    pub can_toggle: bool,
    pub can_pause_hour: bool,
    pub can_stop: bool,
}

pub(crate) fn server_label(saved: Option<&SavedConnection>) -> String {
    saved
        .and_then(|saved| normalize_server(&saved.server).ok())
        .and_then(|base| base.host_str().map(str::to_owned))
        .unwrap_or_else(|| NOT_CONNECTED.into())
}

pub(crate) fn labels(status: &SetupStatus, connected: bool) -> Labels {
    let state = if !connected {
        "AI processing: not connected".to_string()
    } else {
        let word = match status.state.as_str() {
            "working" => "working",
            "waiting-for-work" => "waiting for work",
            "reconnecting" => "reconnecting",
            "downloading-models" | "preparing-runtime" | "preparing-models" | "qualifying"
            | "qualified" | "starting-worker" => "getting ready",
            "pausing" => "pausing",
            "paused" if status.control == WorkerControl::Paused => "paused",
            "paused" => match status.code.as_deref() {
                Some("on_battery") => "waiting for power",
                Some("power_unknown") => "checking power",
                Some("metered_network") => "waiting for unmetered network",
                Some("network_unknown") => "checking network",
                Some("memory_low") => "waiting for memory",
                Some("studio_export_running") => "waiting for a Studio export",
                Some("memory_unknown") => "checking memory",
                Some("system_resumed") => "rechecking after sleep",
                Some("worker_policy_required") => "turned off on your server",
                Some("worker_lan_required") => "away from the home network",
                Some("clock_invalid") => "check the date and time",
                _ => "paused",
            },
            "stopped" => "stopped",
            "no-eligible-work" if status.code.as_deref() == Some("server_update_required") => {
                "server needs an update"
            }
            "no-eligible-work" => "no work assigned",
            "model-download-required" => "models need downloading",
            "" => "not set up",
            _ => stopped_for(status.code.as_deref().unwrap_or_default()),
        };
        // The graphics card's work is on the processor after its runtime kept stopping.
        let resting = matches!(status.state.as_str(), "working" | "waiting-for-work")
            && status.providers.iter().any(|chosen| {
                chosen
                    .fallback
                    .as_deref()
                    .is_some_and(crate::provider_selection::crashed)
            });
        match resting {
            true => format!(
                "AI processing: {word} on the processor (acceleration stopped, retried later)"
            ),
            false => format!("AI processing: {word}"),
        }
    };
    let paused = status.control != WorkerControl::Running;
    Labels {
        worker: state,
        toggle: if paused {
            "Resume AI processing".into()
        } else {
            "Pause AI processing".into()
        },
        can_toggle: connected,
        can_pause_hour: connected && !paused,
        can_stop: connected && status.control != WorkerControl::Stopped,
    }
}

/// Why AI processing stopped and waits for the person, in a few words for the menu. The AI
/// processing page says the rest.
fn stopped_for(code: &str) -> &'static str {
    match code {
        "runtime_crash_loop" => "AI runtime keeps stopping",
        "runtime_out_of_memory" => "not enough memory",
        "runtime_output_mismatch" => "model check failed",
        "runtime_model_missing" => "model files missing",
        "runtime_qualification_timeout" => "model check took too long",
        "runtime_os_unsupported" | "runtime_os_unknown" => "macOS too old",
        "runtime_pack_unavailable" => "not in this version",
        "runtime_signature_invalid" | "worker_runtime_unsigned" => "reinstall Frameleaf",
        "worker_qualification_report_refused" | "worker_challenge_rejected" => "update Frameleaf",
        "worker_device_refused" => "computer not approved",
        "worker_sign_in_required" => "sign in again",
        "clock_invalid" => "check the date and time",
        "model_disk_space_insufficient" => "disk is full",
        "model_download_invalid" | "model_download_hash_mismatch" => "model download failed",
        "runtime_store_busy" | "runtime_store_lock_failed" => "another Frameleaf is open",
        "server_http_401" | "server_http_403" => "server refused this computer",
        "server_http_404"
        | "desktop_protocol_unsupported"
        | "desktop_worker_session_unavailable" => "server needs an update",
        _ if code.starts_with("credential_") => "unlock your credential store",
        _ if code.starts_with("runtime_process_")
            || matches!(code, "runtime_start_failed" | "runtime_not_ready") =>
        {
            "AI runtime could not start"
        }
        _ if code.starts_with("model_file_") || code.starts_with("runtime_store_") => {
            "could not save AI files"
        }
        _ => "needs attention",
    }
}

fn import_label(status: Option<&ImportView>) -> String {
    let Some(status) = status else {
        return "Photo imports: no active copy".into();
    };
    let label = match (status.state.as_str(), status.code.as_deref()) {
        ("copying", _) => "copying",
        ("queued", _) => "waiting for the other import",
        ("complete", _) => "finished",
        ("cancelled", _) => "cancelled",
        ("needs-attention" | "watching", Some("metered_network")) => {
            "waiting for unmetered network"
        }
        ("needs-attention" | "watching", Some("network_unknown")) => "checking network",
        ("needs-attention" | "watching", Some("source_server_processing")) => {
            "waiting for the server"
        }
        ("watching", _) => "watching for new photos",
        ("paused" | "watch-paused", _) => "paused",
        (
            "needs-attention",
            Some("source_upload_budget_exhausted" | "source_upload_budget_required"),
        ) => "needs upload approval",
        ("needs-attention", _) => "needs attention",
        _ => "ready",
    };
    if status.total == 0 {
        format!("Photo imports: {label}")
    } else {
        format!(
            "Photo imports: {label} · {} of {} verified",
            status.completed, status.total
        )
    }
}

fn import_notice(
    previous: Option<&(String, String)>,
    status: &ImportView,
) -> Option<(&'static str, String)> {
    let (source, state) = previous?;
    if source != &status.source_id {
        return None;
    }
    match status.state.as_str() {
        "complete" if state == "copying" && status.completed > 0 => Some((
            "Photo import finished",
            format!("{} files verified in your library.", status.completed),
        )),
        "needs-attention" if matches!(state.as_str(), "copying" | "watching") => Some((
            "Photo import needs attention",
            "Open Photo Sources in Frameleaf for details.".into(),
        )),
        _ => None,
    }
}

/// Prefer the transfer that owns the shared upload slot, then show the pending drop.
fn visible_import<'a>(
    folder: Option<&'a ImportView>,
    drop: Option<&'a ImportView>,
) -> Option<&'a ImportView> {
    drop.filter(|status| status.state == "copying")
        .or_else(|| folder.filter(|status| status.state == "copying"))
        .or(drop)
        .or(folder)
}

/// Reflect import progress when the window is hidden and notify on terminal changes.
pub(crate) fn set_import_status(app: &AppHandle, status: Option<&ImportView>) {
    set_photo_status(app, status, false);
}

pub(crate) fn set_drop_status(app: &AppHandle, status: Option<&ImportView>) {
    set_photo_status(app, status, true);
}

fn set_photo_status(app: &AppHandle, status: Option<&ImportView>, dropped: bool) {
    let Some(state) = app.try_state::<TrayState>() else {
        return;
    };
    let notice = {
        let Ok(mut slot) = state.items.lock() else {
            return;
        };
        let Some(items) = slot.as_mut() else {
            return;
        };
        let previous = if dropped {
            &mut items.last_drop
        } else {
            &mut items.last_import
        };
        let binding = previous
            .as_ref()
            .map(|value| (value.source_id.clone(), value.state.clone()));
        let notice = status.and_then(|status| import_notice(binding.as_ref(), status));
        *previous = status.cloned();
        let _ = items.import.set_text(import_label(visible_import(
            items.last_import.as_ref(),
            items.last_drop.as_ref(),
        )));
        notice
    };
    if let Some((title, body)) = notice {
        let body = if dropped && title == "Photo import needs attention" {
            "Open Frameleaf Desktop to check the dropped import.".into()
        } else {
            body
        };
        let _ = app.notification().builder().title(title).body(body).show();
    }
}

pub(crate) fn build(app: &AppHandle) -> tauri::Result<()> {
    let server = MenuItem::with_id(app, "server", NOT_CONNECTED, false, None::<&str>)?;
    let worker = MenuItem::with_id(
        app,
        "worker",
        "AI processing: not connected",
        false,
        None::<&str>,
    )?;
    let import = MenuItem::with_id(
        app,
        "photo-imports",
        import_label(None),
        false,
        None::<&str>,
    )?;
    let photos = MenuItem::with_id(app, "open-photos", "Open Photos", false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open-desktop", "Open Frameleaf", true, None::<&str>)?;
    let toggle = MenuItem::with_id(
        app,
        "toggle-worker",
        "Pause AI processing",
        false,
        None::<&str>,
    )?;
    let pause_hour = MenuItem::with_id(
        app,
        "pause-worker-hour",
        "Pause AI processing for one hour",
        false,
        None::<&str>,
    )?;
    let stop = MenuItem::with_id(
        app,
        "stop-worker",
        "Stop AI processing now",
        false,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(app, "quit", "Quit Frameleaf", true, None::<&str>)?;
    let folder_title = MenuItem::new(app, "No folders yet", false, None::<&str>)?;
    let folder_sub = MenuItem::new(app, "", false, None::<&str>)?;
    let needs_you = MenuItem::with_id(
        app,
        "folder-needs-you",
        "Show What Needs You…",
        true,
        None::<&str>,
    )?;
    let folder_pause = MenuItem::with_id(
        app,
        "folder-pause",
        FolderAction::Add.label(),
        true,
        None::<&str>,
    )?;
    let menu = Menu::with_items(
        app,
        &[
            &folder_title,
            &folder_sub,
            &folder_pause,
            &PredefinedMenuItem::separator(app)?,
            &server,
            &worker,
            &import,
            &PredefinedMenuItem::separator(app)?,
            &photos,
            &open,
            &PredefinedMenuItem::separator(app)?,
            &toggle,
            &pause_hour,
            &stop,
            &PredefinedMenuItem::separator(app)?,
            &quit,
        ],
    )?;
    let mut builder = TrayIconBuilder::with_id("frameleaf")
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "linux"))
        .tooltip("Frameleaf")
        .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            #[cfg(not(target_os = "linux"))]
            if let tauri::tray::TrayIconEvent::Click {
                button: tauri::tray::MouseButton::Left,
                button_state: tauri::tray::MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                #[cfg(target_os = "macos")]
                let macos_scale = {
                    let monitors = tray.app_handle().available_monitors().unwrap_or_default();
                    let raw_pos = match rect.position {
                        tauri::Position::Physical(pos) => Some((pos.x as f64, pos.y as f64)),
                        tauri::Position::Logical(_) => None,
                    };
                    let matched = raw_pos.and_then(|(px, py)| {
                        monitors.iter().find(|m| {
                            let s = m.scale_factor();
                            if !s.is_finite() || s <= 0.0 {
                                return false;
                            }
                            let mp = m.position();
                            let ms = m.size();
                            let lx = px / s;
                            let ly = py / s;
                            let mx = mp.x as f64 / s;
                            let my = mp.y as f64 / s;
                            let mw = ms.width as f64 / s;
                            let mh = ms.height as f64 / s;
                            lx >= mx - 4.0
                                && lx <= mx + mw + 4.0
                                && ly >= my - 4.0
                                && ly <= my + mh + 4.0
                        })
                    });
                    matched
                        .map(|m| m.scale_factor())
                        .or_else(|| {
                            tray.app_handle()
                                .primary_monitor()
                                .ok()
                                .flatten()
                                .map(|m| m.scale_factor())
                        })
                        .filter(|s| s.is_finite() && *s > 0.0)
                        .unwrap_or(1.0)
                };
                let (x, y) = match rect.position {
                    tauri::Position::Physical(pos) => {
                        #[cfg(target_os = "macos")]
                        {
                            (pos.x as f64 / macos_scale, pos.y as f64 / macos_scale)
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            (pos.x as f64, pos.y as f64)
                        }
                    }
                    tauri::Position::Logical(pos) => (pos.x, pos.y),
                };
                let (w, h) = match rect.size {
                    tauri::Size::Physical(sz) => {
                        #[cfg(target_os = "macos")]
                        {
                            (
                                sz.width as f64 / macos_scale,
                                sz.height as f64 / macos_scale,
                            )
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            (sz.width as f64, sz.height as f64)
                        }
                    }
                    tauri::Size::Logical(sz) => (sz.width, sz.height),
                };
                crate::native_chrome::toggle_tray_popover(
                    tray.app_handle(),
                    Some((x + w / 2.0, y + h)),
                );
            }
            #[cfg(target_os = "linux")]
            let _ = (tray, event);
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    builder.build(app)?;
    if let Ok(mut slot) = app.state::<TrayState>().items.lock() {
        *slot = Some(Items {
            menu,
            folders: FolderItems {
                title: folder_title,
                sub: folder_sub,
                lines: Vec::new(),
                needs_you,
                needs_shown: false,
                pause: folder_pause,
                tone: None,
            },
            server,
            worker,
            import,
            last_import: None,
            last_drop: None,
            photos,
            toggle,
            pause_hour,
            stop,
        });
    }
    Ok(())
}

fn show_main(app: &AppHandle) {
    crate::native_chrome::open_main_for_page(app, None);
}

/// Opens the window on Folders to back up.
fn show_folders(app: &AppHandle) {
    crate::native_chrome::open_main_for_page(app, Some("folders".into()));
}

fn on_menu(app: &AppHandle, id: &str) {
    match id {
        "open-desktop" => show_main(app),
        "folder-needs-you" => show_folders(app),
        "folder-pause" => {
            let action = app
                .state::<TrayState>()
                .folder_action
                .lock()
                .map(|action| *action)
                .ok();
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let result = match action {
                    Some(FolderAction::PauseHour) => {
                        crate::folder_watch::pause_all(&app, true).await
                    }
                    Some(FolderAction::Resume) => {
                        crate::folder_watch::resume_all_folders(&app).await
                    }
                    _ => {
                        show_folders(&app);
                        Ok(())
                    }
                };
                if let Err(code) = result {
                    crate::native_chrome::deliver_tray_action_failed(&app, code);
                }
            });
        }
        "quit" => app.exit(0),
        "open-photos" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app.state::<crate::DesktopState>();
                let current = state.0.lock().await;
                let opened = match current.as_ref() {
                    Some(saved) => crate::open_photos_checked(&app, saved).await,
                    None => Ok(()),
                };
                if let Err(code) = opened {
                    crate::native_chrome::deliver_tray_action_failed(&app, code);
                }
            });
        }
        "pause-worker-hour" => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Err(code) = pause_worker_for_hour(&app).await {
                    crate::native_chrome::deliver_tray_action_failed(&app, code);
                }
            });
        }
        "toggle-worker" | "stop-worker" => {
            let app = app.clone();
            let control = if id == "stop-worker" {
                WorkerControl::Stopped
            } else if app
                .state::<crate::worker_setup::WorkerSetup>()
                .status()
                .control
                != WorkerControl::Running
            {
                WorkerControl::Running
            } else {
                WorkerControl::Paused
            };
            tauri::async_runtime::spawn(async move {
                match crate::apply_worker_control(&app, control).await {
                    Ok(status) => {
                        crate::publish_worker_status(&app, status);
                    }
                    Err(code) => {
                        crate::native_chrome::deliver_tray_action_failed(&app, code);
                    }
                }
                refresh(&app).await;
            });
        }
        _ => {}
    }
}

async fn pause_worker_for_hour(app: &AppHandle) -> Result<(), String> {
    let desktop = app.state::<crate::DesktopState>();
    let current = desktop.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let now = worker_control::now();
    if worker_control::load(saved)?.effective(now) != WorkerControl::Running {
        return Ok(());
    }
    let scope = worker_control::key(saved)?;
    let until = now.saturating_add(3_600_000);
    worker_control::save_preference(saved, Preference::Timed { until })?;
    let status = app.state::<crate::worker_setup::WorkerSetup>().pause();
    crate::publish_worker_status(app, status);
    schedule_worker_resume(app, scope, until);
    Ok(())
}

/// Only the same connection and still-current preference can resume automatically.
pub(crate) fn schedule_worker_resume(app: &AppHandle, scope: String, until: u64) {
    let Some(tray) = app.try_state::<TrayState>() else {
        return;
    };
    let identity = (scope, until);
    {
        let Ok(mut scheduled) = tray.resume.lock() else {
            return;
        };
        if scheduled.as_ref() == Some(&identity) {
            return;
        }
        *scheduled = Some(identity.clone());
    }
    tray.resume_notify.notify_waiters();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let sleep_while_current = |duration: Duration| {
            let app = app.clone();
            let identity = identity.clone();
            async move {
                let tray = app.state::<TrayState>();
                let notified = tray.resume_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !tray
                    .resume
                    .lock()
                    .is_ok_and(|scheduled| scheduled.as_ref() == Some(&identity))
                {
                    return false;
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(duration) => {}
                }
                tray.resume
                    .lock()
                    .is_ok_and(|scheduled| scheduled.as_ref() == Some(&identity))
            }
        };
        loop {
            let remaining = until.saturating_sub(worker_control::now());
            if remaining == 0 {
                break;
            }
            // Recheck wall time after sleep, and drop timers superseded by another pause.
            if !sleep_while_current(Duration::from_millis(remaining.min(60_000))).await {
                return;
            }
        }
        loop {
            let desktop = app.state::<crate::DesktopState>();
            let mut current = desktop.0.lock().await;
            let Some(saved) = current.as_mut() else {
                return;
            };
            if worker_control::key(saved).as_ref() != Ok(&identity.0)
                || !worker_control::load(saved)
                    .is_ok_and(|preference| preference.resume_due(until, worker_control::now()))
            {
                return;
            }
            match crate::apply_connected_worker_control(&app, saved, WorkerControl::Running).await {
                Ok(status) => {
                    crate::publish_worker_status(&app, status);
                    return;
                }
                Err(code)
                    if matches!(
                        code.as_str(),
                        "server_unreachable_or_certificate_invalid"
                            | "server_response_interrupted"
                            | "worker_resume_offline"
                    ) =>
                {
                    drop(current);
                    if !sleep_while_current(Duration::from_secs(60)).await {
                        return;
                    }
                }
                Err(code) => {
                    let mut status = app.state::<crate::worker_setup::WorkerSetup>().status();
                    status.state = "failed".into();
                    status.code = Some(code.clone());
                    crate::publish_worker_status(&app, status);
                    let _ = app.emit_to("main", "tray-action-failed", code);
                    return;
                }
            }
        }
    });
}

fn apply(items: &Items, server: &str, labels: &Labels, connected: bool) {
    let _ = items.server.set_text(server);
    let _ = items.worker.set_text(&labels.worker);
    let _ = items.toggle.set_text(&labels.toggle);
    let _ = items.toggle.set_enabled(labels.can_toggle);
    let _ = items.pause_hour.set_enabled(labels.can_pause_hour);
    let _ = items.stop.set_enabled(labels.can_stop);
    let _ = items.photos.set_enabled(connected);
}

/// The worker line only: called wherever a `worker-setup` status leaves for the window, so the
/// tray never lags behind it.
pub(crate) fn set_worker_status(app: &AppHandle, status: &SetupStatus) {
    let Some(state) = app.try_state::<TrayState>() else {
        return;
    };
    let connected = state.connected.load(Ordering::Acquire);
    let Ok(slot) = state.items.lock() else {
        return;
    };
    if let Some(items) = slot.as_ref() {
        let labels = labels(status, connected);
        let _ = items.worker.set_text(&labels.worker);
        let _ = items.toggle.set_text(&labels.toggle);
        let _ = items.toggle.set_enabled(labels.can_toggle);
        let _ = items.pause_hour.set_enabled(labels.can_pause_hour);
        let _ = items.stop.set_enabled(labels.can_stop);
    }
}

/// Every line, from the signed-in connection and the worker status.
pub(crate) async fn refresh(app: &AppHandle) {
    let Some(state) = app.try_state::<TrayState>() else {
        return;
    };
    let desktop = app.state::<crate::DesktopState>();
    let current = desktop.0.lock().await;
    let (server, connected) = (server_label(current.as_ref()), current.is_some());
    state.connected.store(connected, Ordering::Release);
    if !connected {
        if let Ok(mut scheduled) = state.resume.lock() {
            if scheduled.take().is_some() {
                state.resume_notify.notify_waiters();
            }
        }
        set_import_status(app, None);
        set_drop_status(app, None);
    } else if state.items.lock().is_ok_and(|slot| {
        slot.as_ref()
            .is_some_and(|items| items.last_import.is_none())
    }) {
        if let Some(import) = current.as_ref().and_then(|saved| {
            let base = app.path().app_local_data_dir().ok()?;
            app.state::<crate::source_import::SourceJobs>()
                .status(&base, saved)
                .ok()?
        }) {
            let _ = state.items.lock().map(|mut slot| {
                if let Some(items) = slot.as_mut().filter(|items| items.last_import.is_none()) {
                    items.last_import = Some(import);
                    let _ = items.import.set_text(import_label(visible_import(
                        items.last_import.as_ref(),
                        items.last_drop.as_ref(),
                    )));
                }
            });
        }
    }
    let status = app.state::<crate::worker_setup::WorkerSetup>().status();
    let labels = labels(&status, connected);
    let slot = state.items.lock();
    if let Ok(slot) = slot {
        if let Some(items) = slot.as_ref() {
            apply(items, &server, &labels, connected);
        }
    }
}

#[tauri::command]
pub(crate) async fn tray_refresh(window: WebviewWindow, app: AppHandle) -> Result<(), String> {
    crate::require_local(&window)?;
    refresh(&app).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_item_adds_pauses_for_an_hour_or_resumes_and_the_dot_follows_the_tone() {
        let summary = |empty, all_paused| Summary {
            tone: Tone::Clear,
            title: String::new(),
            sub: String::new(),
            lines: Vec::new(),
            needs_you: false,
            all_paused,
            empty,
        };
        assert_eq!(
            FolderAction::of(&summary(true, false)).label(),
            "Add a Folder to Back Up…"
        );
        assert_eq!(
            FolderAction::of(&summary(false, false)).label(),
            "Pause for 1 Hour"
        );
        assert_eq!(
            FolderAction::of(&summary(false, true)).label(),
            "Resume Backing Up"
        );
        assert_eq!(dot(Tone::Clear), None);
        assert_eq!(dot(Tone::Bad), Some([0xFF, 0x45, 0x3A]));
        // The dot sits in the lower right corner and leaves the rest of the icon alone.
        let icon = vec![0u8; 10 * 10 * 4];
        let marked = with_dot(&icon, 10, 10, [1, 2, 3]);
        assert_eq!(
            &marked[(8 * 10 + 7) * 4..(8 * 10 + 7) * 4 + 4],
            &[1, 2, 3, 0xFF]
        );
        assert_eq!(&marked[..4], &[0, 0, 0, 0]);
    }

    fn status(state: &str, control: WorkerControl, code: Option<&str>) -> SetupStatus {
        SetupStatus {
            state: state.into(),
            code: code.map(Into::into),
            control,
            ..SetupStatus::default()
        }
    }

    #[test]
    fn the_menu_says_when_the_graphics_card_rests_after_its_runtime_kept_stopping() {
        let provider = |fallback: Option<&str>| crate::provider_selection::WorkloadProvider {
            workload: "clip".into(),
            provider: "cpu".into(),
            fallback: fallback.map(Into::into),
        };
        let mut working = status("working", WorkerControl::Running, None);
        working.providers = vec![provider(Some("runtime_process_stopped"))];
        assert_eq!(
            labels(&working, true).worker,
            "AI processing: working on the processor (acceleration stopped, retried later)"
        );
        // Another reason for the processor is the AI page's to explain, as before.
        working.providers = vec![provider(Some("provider_slower")), provider(None)];
        assert_eq!(labels(&working, true).worker, "AI processing: working");
    }

    #[test]
    fn server_line_is_the_host_of_the_signed_in_server_or_not_connected() {
        assert_eq!(server_label(None), "Not connected");
        let saved = SavedConnection {
            server: "https://nas.home.arpa:2283/".into(),
            server_id: "s".into(),
            account_id: "a".into(),
            name: "Ada".into(),
            token: "t".into(),
            device_name: "Laptop".into(),
            mode: "client-worker".into(),
            device_id: None,
            network_id: None,
            signed_in_at: None,
        };
        assert_eq!(server_label(Some(&saved)), "nas.home.arpa");
    }

    #[test]
    fn tray_keeps_active_folder_progress_when_a_drop_is_queued() {
        let mut folder = ImportView {
            state: "copying".into(),
            ..ImportView::default()
        };
        let drop = ImportView {
            state: "queued".into(),
            ..ImportView::default()
        };
        assert_eq!(
            visible_import(Some(&folder), Some(&drop)).unwrap().state,
            "copying"
        );
        folder.state = "watching".into();
        assert_eq!(
            visible_import(Some(&folder), Some(&drop)).unwrap().state,
            "queued"
        );
        assert_eq!(
            visible_import(Some(&folder), None).unwrap().state,
            "watching"
        );
    }

    #[test]
    fn import_line_shows_progress_and_notifies_only_on_matching_state_changes() {
        let copying = ImportView {
            source_id: "current".into(),
            state: "copying".into(),
            total: 12,
            completed: 8,
            ..ImportView::default()
        };
        assert_eq!(
            import_label(Some(&copying)),
            "Photo imports: copying · 8 of 12 verified"
        );
        let needs_attention = ImportView {
            state: "needs-attention".into(),
            code: Some("metered_network".into()),
            ..copying.clone()
        };
        assert_eq!(
            import_label(Some(&needs_attention)),
            "Photo imports: waiting for unmetered network · 8 of 12 verified"
        );
        assert_eq!(
            import_notice(
                Some(&("current".into(), "copying".into())),
                &needs_attention
            )
            .map(|notice| notice.0),
            Some("Photo import needs attention")
        );
        assert!(import_notice(
            Some(&("current".into(), "watching".into())),
            &needs_attention
        )
        .is_some());
        assert!(import_notice(Some(&("old".into(), "copying".into())), &needs_attention).is_none());
        assert!(import_notice(
            Some(&("current".into(), "needs-attention".into())),
            &needs_attention
        )
        .is_none());
        let complete = ImportView {
            state: "complete".into(),
            completed: 12,
            ..copying
        };
        assert_eq!(
            import_notice(Some(&("current".into(), "copying".into())), &complete),
            Some((
                "Photo import finished",
                "12 files verified in your library.".into()
            ))
        );
        let empty = ImportView {
            completed: 0,
            ..complete
        };
        assert!(import_notice(Some(&("current".into(), "copying".into())), &empty).is_none());
    }

    #[test]
    fn worker_line_and_toggle_follow_the_setup_status() {
        let running = labels(&status("working", WorkerControl::Running, None), true);
        assert_eq!(running.worker, "AI processing: working");
        assert_eq!(running.toggle, "Pause AI processing");
        assert!(running.can_toggle && running.can_stop && running.can_pause_hour);

        let paused = labels(
            &status("paused", WorkerControl::Paused, Some("user_paused")),
            true,
        );
        assert_eq!(paused.worker, "AI processing: paused");
        assert_eq!(paused.toggle, "Resume AI processing");
        assert!(paused.can_stop && !paused.can_pause_hour);
        let battery = labels(
            &status("paused", WorkerControl::Running, Some("on_battery")),
            true,
        );
        assert_eq!(battery.worker, "AI processing: waiting for power");
        assert!(battery.can_pause_hour);

        let stopped = labels(&status("stopped", WorkerControl::Stopped, None), true);
        assert_eq!(stopped.worker, "AI processing: stopped");
        assert_eq!(stopped.toggle, "Resume AI processing");
        assert!(stopped.can_toggle && !stopped.can_stop);

        let failed = labels(
            &status(
                "failed",
                WorkerControl::Running,
                Some("worker_runtime_unavailable"),
            ),
            true,
        );
        assert_eq!(failed.worker, "AI processing: needs attention");
        // Each reason it stopped for is named; only one this app has no words for is general.
        let mut said = std::collections::BTreeSet::new();
        for (code, words) in [
            ("runtime_crash_loop", "AI runtime keeps stopping"),
            ("runtime_out_of_memory", "not enough memory"),
            ("runtime_output_mismatch", "model check failed"),
            ("model_disk_space_insufficient", "disk is full"),
            ("worker_runtime_unsigned", "reinstall Frameleaf"),
            ("worker_device_refused", "computer not approved"),
            ("worker_sign_in_required", "sign in again"),
            ("clock_invalid", "check the date and time"),
            (
                "credential_store_unavailable",
                "unlock your credential store",
            ),
            ("runtime_start_failed", "AI runtime could not start"),
        ] {
            let label = labels(
                &status("setup-needs-attention", WorkerControl::Running, Some(code)),
                true,
            );
            assert_eq!(label.worker, format!("AI processing: {words}"), "{code}");
            assert!(said.insert(label.worker), "{code}");
        }
        for (state, code, words) in [
            (
                "paused",
                "worker_policy_required",
                "turned off on your server",
            ),
            (
                "paused",
                "worker_lan_required",
                "away from the home network",
            ),
            (
                "no-eligible-work",
                "server_update_required",
                "server needs an update",
            ),
            (
                "no-eligible-work",
                "worker_no_eligible_workloads",
                "no work assigned",
            ),
            (
                "model-download-required",
                "model_download_permission_required",
                "models need downloading",
            ),
        ] {
            let label = labels(&status(state, WorkerControl::Running, Some(code)), true);
            assert_eq!(label.worker, format!("AI processing: {words}"), "{code}");
        }
        assert_eq!(
            labels(&status("qualifying", WorkerControl::Running, None), true).worker,
            "AI processing: getting ready"
        );
        assert_eq!(
            labels(&SetupStatus::default(), true).worker,
            "AI processing: not set up"
        );

        let offline = labels(&status("working", WorkerControl::Running, None), false);
        assert_eq!(offline.worker, "AI processing: not connected");
        assert!(!offline.can_toggle && !offline.can_stop && !offline.can_pause_hour);
    }
}

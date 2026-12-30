//! Native desktop shell upgrades: OS window materials (macOS Liquid Glass / vibrancy,
//! Windows 11 Mica/Tabbed, clean opaque Linux), native app & context menus, menubar/tray
//! companion popover, desktop preferences, live activity log ring buffer, and telemetry.

use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "macos")]
use tauri::menu::SubmenuBuilder;
#[cfg(target_os = "macos")]
use tauri::LogicalPosition;
#[cfg(target_os = "windows")]
use tauri::PhysicalPosition;
use tauri::{
    menu::{MenuBuilder, MenuItem, PredefinedMenuItem},
    AppHandle, Emitter, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
};

const MAX_ACTIVITY_LOGS: usize = 200;
const MAX_TELEMETRY_POINTS: usize = 24;
const PREFS_FILE: &str = "desktop-preferences-v1.json";
const POPOVER_LOGICAL_WIDTH: f64 = 352.0;
const POPOVER_LOGICAL_HEIGHT: f64 = 488.0;
const POPOVER_BLUR_DEBOUNCE: Duration = Duration::from_millis(250);
const SPLASH_LOGICAL_WIDTH: f64 = 680.0;
const SPLASH_LOGICAL_HEIGHT: f64 = 420.0;
const SPLASH_DISPLAY_DURATION: Duration = Duration::from_millis(1050);

static CREATING_MAIN: AtomicBool = AtomicBool::new(false);
static CREATING_POPOVER: AtomicBool = AtomicBool::new(false);
static STARTUP_REVEAL_PENDING: AtomicBool = AtomicBool::new(false);
static LAST_POPOVER_BLUR: Mutex<Option<Instant>> = Mutex::new(None);

struct CreationGuard(&'static AtomicBool);
impl Drop for CreationGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) fn record_popover_blur() {
    if let Ok(mut guard) = LAST_POPOVER_BLUR.lock() {
        *guard = Some(Instant::now());
    }
}

fn popover_just_blurred() -> bool {
    if let Ok(mut guard) = LAST_POPOVER_BLUR.lock() {
        if let Some(at) = guard.take() {
            if at.elapsed() <= POPOVER_BLUR_DEBOUNCE {
                return true;
            }
        }
    }
    false
}

/// Menu IDs routed to the frontend or exit guard on macOS.
#[cfg(target_os = "macos")]
pub(crate) const MENU_QUIT: &str = "app-quit";
#[cfg(target_os = "macos")]
const MENU_PREFERENCES: &str = "app-preferences";
#[cfg(target_os = "macos")]
const MENU_OPEN_PHOTOS: &str = "file-open-photos";
#[cfg(target_os = "macos")]
const MENU_OFFLINE_ALBUMS: &str = "file-offline-albums";
#[cfg(target_os = "macos")]
const MENU_COMMAND_PALETTE: &str = "view-command-palette";
#[cfg(target_os = "macos")]
const MENU_TOGGLE_INSPECTOR: &str = "view-toggle-inspector";
#[cfg(target_os = "macos")]
const MENU_TOGGLE_ACTIVITY: &str = "view-toggle-activity";
#[cfg(target_os = "macos")]
const MENU_REFRESH: &str = "view-refresh";
#[cfg(target_os = "macos")]
const MENU_OPEN_POPOVER: &str = "view-open-popover";

#[cfg(target_os = "macos")]
extern "C" {
    fn frameleaf_apply_macos_vibrancy(
        ns_window_ptr: *mut std::ffi::c_void,
        theme_mode: i32,
        is_popover: bool,
    );
    fn frameleaf_configure_popover_panel(ns_window_ptr: *mut std::ffi::c_void);
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DesktopPreferences {
    /// "system" | "dark" | "light"
    #[serde(default = "default_theme")]
    pub theme: String,
    /// Tear down the main Studio WebView when closed to tray to keep idle RAM ~25-45 MB.
    #[serde(default = "default_true")]
    pub teardown_on_close: bool,
    /// Whether the right contextual Inspector pane starts open.
    #[serde(default = "default_true")]
    pub inspector_open: bool,
    /// Show OS notifications when imports finish.
    #[serde(default = "default_true")]
    pub notify_imports: bool,
}

fn default_theme() -> String {
    "system".into()
}

fn default_true() -> bool {
    true
}

impl Default for DesktopPreferences {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            teardown_on_close: true,
            inspector_open: true,
            notify_imports: true,
        }
    }
}

#[derive(Default)]
pub(crate) struct PreferencesStore(Mutex<Option<DesktopPreferences>>);

impl PreferencesStore {
    fn path(app: &AppHandle) -> Option<PathBuf> {
        app.path()
            .app_local_data_dir()
            .ok()
            .map(|dir| dir.join(PREFS_FILE))
    }

    pub(crate) fn get(&self, app: &AppHandle) -> DesktopPreferences {
        if let Ok(mut guard) = self.0.lock() {
            if let Some(prefs) = guard.as_ref() {
                return prefs.clone();
            }
            let loaded = Self::path(app)
                .and_then(|p| std::fs::read_to_string(p).ok())
                .and_then(|raw| serde_json::from_str::<DesktopPreferences>(&raw).ok())
                .unwrap_or_default();
            *guard = Some(loaded.clone());
            return loaded;
        }
        DesktopPreferences::default()
    }

    pub(crate) fn set(
        &self,
        app: &AppHandle,
        mut next: DesktopPreferences,
    ) -> Result<DesktopPreferences, String> {
        if !matches!(next.theme.as_str(), "system" | "dark" | "light") {
            next.theme = "system".into();
        }
        let path = Self::path(app).ok_or_else(|| "preferences_save_failed".to_string())?;
        let bytes =
            serde_json::to_vec_pretty(&next).map_err(|_| "preferences_save_failed".to_string())?;
        {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| "preferences_save_failed".to_string())?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|_| "preferences_save_failed".to_string())?;
            }
            let tmp = path.with_extension(format!("json.tmp.{}", uuid::Uuid::new_v4()));
            std::fs::write(&tmp, &bytes).map_err(|_| "preferences_save_failed".to_string())?;
            if std::fs::rename(&tmp, &path).is_err() {
                let _ = std::fs::remove_file(&tmp);
                std::fs::write(&path, &bytes).map_err(|_| "preferences_save_failed".to_string())?;
            }
            *guard = Some(next.clone());
        }
        if let Some(window) = app.get_webview_window("main") {
            apply_window_material(&window, &next.theme, false);
        }
        if let Some(popover) = app.get_webview_window("popover") {
            apply_window_material(&popover, &next.theme, true);
        }
        let _ = app.emit_to("main", "desktop-preferences-changed", &next);
        let _ = app.emit_to("popover", "desktop-preferences-changed", &next);
        Ok(next)
    }
}

#[derive(Clone, Debug)]
enum PendingMainEvent {
    TrayActionFailed(String),
    NativeHostExitBlocked,
    #[cfg(target_os = "macos")]
    MenuAction(String),
}

/// Retains a requested target page and buffered main-window events across main-window
/// teardown/recreation until Studio has mounted its listeners and restored its connection.
#[derive(Default)]
pub(crate) struct PendingNavigation {
    page: Mutex<Option<String>>,
    events: Mutex<Vec<PendingMainEvent>>,
}

impl PendingNavigation {
    pub(crate) fn set(&self, page: String) {
        if let Ok(mut guard) = self.page.lock() {
            *guard = Some(page);
        }
    }

    pub(crate) fn take(&self) -> Option<String> {
        self.page.lock().ok().and_then(|mut guard| guard.take())
    }

    fn push_event(&self, event: PendingMainEvent) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() < 16 {
                guard.push(event);
            }
        }
    }

    fn flush_early(&self, window: &WebviewWindow) {
        let mut immediate = Vec::new();
        if let Ok(mut guard) = self.events.lock() {
            #[cfg(target_os = "macos")]
            {
                let mut keep = Vec::new();
                for item in guard.drain(..) {
                    match item {
                        PendingMainEvent::MenuAction(_) => keep.push(item),
                        other => immediate.push(other),
                    }
                }
                *guard = keep;
            }
            #[cfg(not(target_os = "macos"))]
            {
                immediate.extend(guard.drain(..));
            }
        }
        for item in immediate {
            emit_pending_event(window, item);
        }
    }

    fn flush_menu(&self, window: &WebviewWindow) {
        #[cfg(target_os = "macos")]
        {
            let mut menu_actions = Vec::new();
            if let Ok(mut guard) = self.events.lock() {
                let mut keep = Vec::new();
                for item in guard.drain(..) {
                    match item {
                        PendingMainEvent::MenuAction(_) => menu_actions.push(item),
                        other => keep.push(other),
                    }
                }
                *guard = keep;
            }
            for item in menu_actions {
                emit_pending_event(window, item);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = window;
    }
}

fn emit_pending_event(window: &WebviewWindow, event: PendingMainEvent) {
    match event {
        PendingMainEvent::TrayActionFailed(code) => {
            let _ = window.emit("tray-action-failed", code);
        }
        PendingMainEvent::NativeHostExitBlocked => {
            let _ = window.emit("native-host-exit-blocked", ());
        }
        #[cfg(target_os = "macos")]
        PendingMainEvent::MenuAction(action) => {
            let _ = window.emit("menu-action", action);
        }
    }
}

pub(crate) fn deliver_tray_action_failed(app: &AppHandle, code: impl Into<String>) {
    let code = code.into();
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.emit("tray-action-failed", &code);
        return;
    }
    app.state::<PendingNavigation>()
        .push_event(PendingMainEvent::TrayActionFailed(code));
    spawn_open_or_focus_main(app, |_| {});
}

pub(crate) fn deliver_native_host_exit_blocked(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.emit("native-host-exit-blocked", ());
        return;
    }
    app.state::<PendingNavigation>()
        .push_event(PendingMainEvent::NativeHostExitBlocked);
    spawn_open_or_focus_main(app, |_| {});
}

#[cfg(target_os = "macos")]
fn deliver_menu_action(app: &AppHandle, action: String) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.emit("menu-action", &action);
        return;
    }
    app.state::<PendingNavigation>()
        .push_event(PendingMainEvent::MenuAction(action));
    spawn_open_or_focus_main(app, |_| {});
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActivityEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    /// "ai" | "import" | "backup" | "server" | "app"
    pub category: String,
    /// "info" | "ok" | "warn" | "error"
    pub level: String,
    pub message: String,
}

#[derive(Default)]
pub(crate) struct ActivityLog {
    inner: Mutex<(u64, VecDeque<ActivityEntry>)>,
}

impl ActivityLog {
    pub(crate) fn push(
        &self,
        app: &AppHandle,
        category: &str,
        level: &str,
        message: impl Into<String>,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let entry = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            guard.0 += 1;
            let entry = ActivityEntry {
                id: guard.0,
                timestamp_ms: now,
                category: category.into(),
                level: level.into(),
                message: message.into(),
            };
            guard.1.push_front(entry.clone());
            while guard.1.len() > MAX_ACTIVITY_LOGS {
                guard.1.pop_back();
            }
            entry
        };
        let _ = app.emit_to("main", "activity-log-entry", &entry);
    }

    pub(crate) fn recent(&self) -> Vec<ActivityEntry> {
        self.inner
            .lock()
            .map(|guard| guard.1.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TelemetrySnapshot {
    pub ai_items_per_min: Vec<f64>,
    pub transfer_mb_per_sec: Vec<f64>,
    pub active_workloads: usize,
    pub worker_state: String,
    pub import_active: bool,
    pub backup_active: bool,
}

pub(crate) struct TelemetryStore {
    inner: Mutex<TelemetrySeries>,
}

struct TelemetrySeries {
    ai: VecDeque<f64>,
    transfer: VecDeque<f64>,
    last_completed_tasks: u64,
    last_transfer_source: Option<(String, u64)>,
    last_sample_ms: u64,
}

impl Default for TelemetryStore {
    fn default() -> Self {
        Self {
            inner: Mutex::new(TelemetrySeries {
                ai: VecDeque::from(vec![0.0; 12]),
                transfer: VecDeque::from(vec![0.0; 12]),
                last_completed_tasks: 0,
                last_transfer_source: None,
                last_sample_ms: 0,
            }),
        }
    }
}

impl TelemetryStore {
    pub(crate) fn snapshot(&self, app: &AppHandle) -> TelemetrySnapshot {
        let setup = app.state::<crate::worker_setup::WorkerSetup>().status();
        let activity = crate::window_close::activity(app);
        let completed_tasks = setup.completed_tasks;
        let live_candidates = [
            app.state::<crate::source_import::SourceJobs>().live(),
            app.state::<crate::drop_import::DropImport>().jobs.live(),
            app.state::<crate::folder_watch::FolderWatches>().live(),
        ];
        let current_transfer = live_candidates.into_iter().flatten().find_map(|view| {
            view.upload_remaining
                .map(|remaining| (view.source_id, remaining))
        });
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let (ai_series, transfer_series) = if let Ok(mut s) = self.inner.lock() {
            let elapsed_ms = if s.last_sample_ms > 0 && now_ms > s.last_sample_ms {
                now_ms - s.last_sample_ms
            } else {
                0
            };
            let ai_rate = if let Some(pace) = setup.pace {
                if pace.seconds > 0 {
                    (f64::from(pace.tasks) * 60.0 / f64::from(pace.seconds)).min(600.0)
                } else {
                    0.0
                }
            } else if setup.state == "working" {
                let elapsed_min = elapsed_ms as f64 / 60_000.0;
                if elapsed_min > 0.01 && completed_tasks > s.last_completed_tasks {
                    ((completed_tasks - s.last_completed_tasks) as f64 / elapsed_min).min(600.0)
                } else {
                    s.ai.back().copied().unwrap_or(0.0)
                }
            } else {
                0.0
            };
            // Measure actual transfer throughput from observed uploaded bytes / elapsed time.
            // Never report hardcoded constants when byte measurements are unavailable.
            let transfer_rate: f64 = match (&s.last_transfer_source, &current_transfer) {
                (Some((prev_id, prev_rem)), Some((curr_id, curr_rem)))
                    if prev_id == curr_id && *prev_rem > *curr_rem && elapsed_ms >= 250 =>
                {
                    let delta_bytes = (*prev_rem - *curr_rem) as f64;
                    let elapsed_secs = elapsed_ms as f64 / 1000.0;
                    (delta_bytes / elapsed_secs / 1_048_576.0).min(10_000.0)
                }
                _ => 0.0,
            };
            if now_ms.saturating_sub(s.last_sample_ms) >= 900 || s.last_sample_ms == 0 {
                s.last_sample_ms = now_ms;
                s.last_completed_tasks = completed_tasks;
                s.last_transfer_source = current_transfer;
                s.ai.push_back((ai_rate * 10.0).round() / 10.0);
                while s.ai.len() > MAX_TELEMETRY_POINTS {
                    s.ai.pop_front();
                }
                s.transfer.push_back((transfer_rate * 10.0).round() / 10.0);
                while s.transfer.len() > MAX_TELEMETRY_POINTS {
                    s.transfer.pop_front();
                }
            }
            (
                s.ai.iter().copied().collect(),
                s.transfer.iter().copied().collect(),
            )
        } else {
            (vec![0.0; 12], vec![0.0; 12])
        };

        let active_workloads = setup
            .workloads
            .iter()
            .filter(|w| w.state == "ready")
            .count();

        TelemetrySnapshot {
            ai_items_per_min: ai_series,
            transfer_mb_per_sec: transfer_series,
            active_workloads,
            worker_state: setup.state,
            import_active: activity.import,
            backup_active: activity.restore || activity.media_copy,
        }
    }
}

/// Apply OS-native backdrop material to a window (macOS Liquid Glass / Sidebar vibrancy,
/// Windows 11 Mica/Tabbed with synced theme, clean opaque window on Linux).
pub(crate) fn apply_window_material(window: &WebviewWindow, theme: &str, is_popover: bool) {
    let tauri_theme = match theme {
        "dark" => Some(tauri::Theme::Dark),
        "light" => Some(tauri::Theme::Light),
        _ => None,
    };
    let _ = window.set_theme(tauri_theme);

    #[cfg(target_os = "macos")]
    {
        let theme_mode = match theme {
            "dark" => 1,
            "light" => 2,
            _ => 0,
        };
        let win = window.clone();
        let _ = window.run_on_main_thread(move || {
            if let Ok(ns_window) = win.ns_window() {
                unsafe {
                    frameleaf_apply_macos_vibrancy(ns_window, theme_mode, is_popover);
                    if is_popover {
                        frameleaf_configure_popover_panel(ns_window);
                    }
                }
            }
        });
    }

    #[cfg(target_os = "windows")]
    {
        use tauri::window::{Effect, EffectsBuilder};
        let build = windows_build_number();
        let effect = if is_popover {
            Effect::Acrylic
        } else if build >= 22621 {
            match theme {
                "dark" => Effect::TabbedDark,
                "light" => Effect::TabbedLight,
                _ => Effect::Tabbed,
            }
        } else if build >= 22000 {
            match theme {
                "dark" => Effect::MicaDark,
                "light" => Effect::MicaLight,
                _ => Effect::Mica,
            }
        } else {
            return;
        };
        let _ = window.set_effects(EffectsBuilder::new().effect(effect).build());
    }

    #[cfg(target_os = "linux")]
    {
        // Linux WebKitGTK 2.54+ suffers from partial damage-tracking artifacts on transparent
        // windows; intentionally stay cleanly opaque.
        let _ = (window, is_popover);
    }
}

/// Builds the `"main"` Studio window. Must only be called from an async command or dedicated
/// thread (never directly inside a synchronous command or UI/tray/menu event handler, where
/// Windows WebView2 window creation can deadlock).
fn build_main_window_off_handler(app: &AppHandle) -> Option<WebviewWindow> {
    if let Some(window) = app.get_webview_window("main") {
        cancel_startup_reveal(app);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return Some(window);
    }

    let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Frameleaf")
        .visible(false)
        .inner_size(1280.0, 860.0)
        .min_inner_size(900.0, 640.0);

    #[cfg(target_os = "macos")]
    let builder = builder
        .title_bar_style(tauri::TitleBarStyle::Overlay)
        .hidden_title(true)
        .transparent(true);

    let Ok(window) = builder.build() else {
        return None;
    };

    let placement = app.state::<crate::window_placement::WindowPlacement>();
    placement.restore(&window);
    let prefs = app.state::<PreferencesStore>().get(app);
    apply_window_material(&window, &prefs.theme, false);
    let _ = window.show();
    let _ = window.set_focus();
    cancel_startup_reveal(app);
    placement.remember(&window);
    app.state::<ActivityLog>()
        .push(app, "app", "info", "Opened Frameleaf Desktop Studio");
    Some(window)
}

/// Focuses the existing `"main"` Studio window immediately, or recreates it on a separate thread
/// so synchronous event handlers never block on WebView creation (avoiding Windows WebView2 deadlocks).
pub(crate) fn spawn_open_or_focus_main<F>(app: &AppHandle, on_ready: F)
where
    F: FnOnce(WebviewWindow) + Send + 'static,
{
    if let Some(window) = app.get_webview_window("main") {
        cancel_startup_reveal(app);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        on_ready(window);
        return;
    }

    if CREATING_MAIN.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let _guard = CreationGuard(&CREATING_MAIN);
        let created = build_main_window_off_handler(&app);
        drop(_guard);
        if let Some(window) = created {
            on_ready(window);
        }
    });
}

/// Opens or focuses Studio and optionally navigates to `page`. When Studio had been torn down
/// (or has not finished restoring its connection), `PendingNavigation` retains `page` so startup
/// navigates to it after connection restoration.
pub(crate) fn open_main_for_page(app: &AppHandle, page: Option<String>) {
    hide_tray_popover(app);
    if let Some(target) = page {
        app.state::<PendingNavigation>().set(target.clone());
        spawn_open_or_focus_main(app, move |window| {
            let _ = window.emit("tray-open-page", &target);
        });
    } else {
        spawn_open_or_focus_main(app, |_| {});
    }
}

/// Cancels any pending startup splash reveal and destroys the splash window if still open.
pub(crate) fn cancel_startup_reveal(app: &AppHandle) {
    STARTUP_REVEAL_PENDING.store(false, Ordering::Release);
    destroy_splash(app);
}

/// Destroys the startup splash window if it is still present.
pub(crate) fn destroy_splash(app: &AppHandle) {
    if let Some(splash) = app.get_webview_window("splash") {
        let _ = splash.destroy();
    }
}

/// Shows the borderless photography startup splash briefly while `main` finishes initializing,
/// then reveals and focuses `main` and destroys the splash window. Falls back immediately to
/// showing `main` if the splash window cannot be created.
pub(crate) fn show_startup_splash_and_main(app: &AppHandle) {
    let builder = WebviewWindowBuilder::new(app, "splash", WebviewUrl::App("splash.html".into()))
        .title("Frameleaf")
        .visible(false)
        .decorations(false)
        .resizable(false)
        .center()
        .skip_taskbar(true)
        .always_on_top(true)
        .inner_size(SPLASH_LOGICAL_WIDTH, SPLASH_LOGICAL_HEIGHT);

    #[cfg(not(target_os = "linux"))]
    let builder = builder.transparent(true);

    let Ok(splash) = builder.build() else {
        STARTUP_REVEAL_PENDING.store(false, Ordering::Release);
        reveal_main_and_remember(app);
        return;
    };

    STARTUP_REVEAL_PENDING.store(true, Ordering::Release);
    let _ = splash.show();

    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(SPLASH_DISPLAY_DURATION);
        if STARTUP_REVEAL_PENDING.swap(false, Ordering::AcqRel) {
            reveal_main_and_remember(&handle);
        }
        destroy_splash(&handle);
    });
}

fn reveal_main_and_remember(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
        app.state::<crate::window_placement::WindowPlacement>()
            .remember(&window);
    }
}

/// Hides the floating menubar/tray popover if open.
pub(crate) fn hide_tray_popover(app: &AppHandle) {
    if let Some(popover) = app.get_webview_window("popover") {
        let _ = popover.hide();
    }
}

/// Destroys the hidden utility popover so an idle close of Studio can exit cleanly.
pub(crate) fn destroy_tray_popover(app: &AppHandle) {
    if let Some(popover) = app.get_webview_window("popover") {
        let _ = popover.destroy();
    }
}

/// Toggles the floating vibrant Menubar / Tray Companion Popover anchored near `anchor`.
/// When creating the popover for the first time, builds the WebView on a dedicated thread
/// so tray click handlers and synchronous callbacks never deadlock on Windows WebView2.
pub(crate) fn toggle_tray_popover(app: &AppHandle, anchor: Option<(f64, f64)>) {
    if let Some(existing) = app.get_webview_window("popover") {
        if existing.is_visible().unwrap_or(false) {
            let _ = existing.hide();
            return;
        }
        if anchor.is_some() && popover_just_blurred() {
            return;
        }
        position_popover(&existing, anchor);
        let prefs = app.state::<PreferencesStore>().get(app);
        apply_window_material(&existing, &prefs.theme, true);
        let _ = existing.show();
        let _ = existing.set_focus();
        let _ = app.emit_to("popover", "popover-refresh", ());
        return;
    }

    if CREATING_POPOVER.swap(true, Ordering::AcqRel) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let _guard = CreationGuard(&CREATING_POPOVER);
        let builder =
            WebviewWindowBuilder::new(&app, "popover", WebviewUrl::App("popover.html".into()))
                .title("Frameleaf")
                .visible(false)
                .decorations(false)
                .resizable(false)
                .skip_taskbar(true)
                .always_on_top(true)
                .inner_size(POPOVER_LOGICAL_WIDTH, POPOVER_LOGICAL_HEIGHT);

        #[cfg(not(target_os = "linux"))]
        let builder = builder.transparent(true);

        let built = builder.build();
        drop(_guard);

        let Ok(popover) = built else {
            spawn_open_or_focus_main(&app, |_| {});
            return;
        };

        position_popover(&popover, anchor);
        let prefs = app.state::<PreferencesStore>().get(&app);
        apply_window_material(&popover, &prefs.theme, true);
        let _ = popover.show();
        let _ = popover.set_focus();
    });
}

/// Clamps the floating popover's top-left physical position inside the anchor monitor's work area,
/// preserving negative origins on displays positioned left/above the primary display.
#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn clamp_popover_position(
    anchor: (f64, f64),
    work_origin: (i32, i32),
    work_size: (u32, u32),
    scale: f64,
    below_anchor: bool,
) -> (i32, i32) {
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    let margin = 8.0 * scale;
    let width_px = POPOVER_LOGICAL_WIDTH * scale;
    let height_px = POPOVER_LOGICAL_HEIGHT * scale;
    let work_left = f64::from(work_origin.0);
    let work_top = f64::from(work_origin.1);
    let work_right = work_left + f64::from(work_size.0);
    let work_bottom = work_top + f64::from(work_size.1);

    let min_x = work_left + margin;
    let max_x = (work_right - width_px - margin).max(min_x);
    let pos_x = (anchor.0 - width_px / 2.0).clamp(min_x, max_x).round() as i32;

    let min_y = work_top + margin;
    let max_y = (work_bottom - height_px - margin).max(min_y);
    let raw_y = if below_anchor {
        anchor.1 + 6.0 * scale
    } else {
        anchor.1 - height_px - 8.0 * scale
    };
    let pos_y = raw_y.clamp(min_y, max_y).round() as i32;
    (pos_x, pos_y)
}

#[cfg(target_os = "windows")]
fn windows_build_number() -> u32 {
    use std::sync::OnceLock;
    static BUILD: OnceLock<u32> = OnceLock::new();
    *BUILD.get_or_init(|| {
        // Read CurrentBuildNumber from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            REG_SZ,
        };
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\0"
            .encode_utf16()
            .collect();
        let value_name: Vec<u16> = "CurrentBuildNumber\0".encode_utf16().collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let open =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open != 0 {
            return 0;
        }
        let mut kind = 0u32;
        let mut buf = [0u16; 32];
        let mut len = std::mem::size_of_val(&buf) as u32;
        let queried = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut len,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if queried != 0 || kind != REG_SZ {
            return 0;
        }
        let units = (len as usize) / 2;
        let end = buf[..units.min(buf.len())]
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(units.min(buf.len()));
        String::from_utf16_lossy(&buf[..end])
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
    })
}

fn position_popover(window: &WebviewWindow, anchor: Option<(f64, f64)>) {
    #[cfg(target_os = "macos")]
    if let Some((x, y)) = anchor {
        // On macOS, tray rect coordinates are in logical points relative to the unified desktop,
        // and tao's PhysicalPosition converts using the popover's current display scale factor.
        // Always hit-test, clamp, and position in logical points so mixed-DPI monitors stay exact.
        let monitors = window.available_monitors().ok().unwrap_or_default();
        let to_logical = |m: &tauri::Monitor| {
            let scale = m.scale_factor().max(1.0);
            let pos = m.position();
            let size = m.size();
            let work = m.work_area();
            (
                f64::from(pos.x) / scale,
                f64::from(pos.y) / scale,
                f64::from(size.width) / scale,
                f64::from(size.height) / scale,
                (f64::from(work.position.x) / scale).round() as i32,
                (f64::from(work.position.y) / scale).round() as i32,
                (f64::from(work.size.width) / scale).round().max(1.0) as u32,
                (f64::from(work.size.height) / scale).round().max(1.0) as u32,
            )
        };
        let monitor = monitors
            .iter()
            .find(|m| {
                let (left, top, w, h, ..) = to_logical(m);
                x >= left && x < left + w && y >= top && y < top + h
            })
            .cloned()
            .or_else(|| window.current_monitor().ok().flatten())
            .or_else(|| window.primary_monitor().ok().flatten());

        let (pos_x, pos_y) = if let Some(monitor) = monitor {
            let (_, _, _, _, wx, wy, ww, wh) = to_logical(&monitor);
            clamp_popover_position((x, y), (wx, wy), (ww, wh), 1.0, true)
        } else {
            (
                (x - POPOVER_LOGICAL_WIDTH / 2.0).round() as i32,
                (y + 6.0).round() as i32,
            )
        };
        let _ = window.set_position(LogicalPosition::new(f64::from(pos_x), f64::from(pos_y)));
        return;
    }
    #[cfg(target_os = "windows")]
    if let Some((x, y)) = anchor {
        let monitor = window
            .available_monitors()
            .ok()
            .and_then(|monitors| {
                monitors.into_iter().find(|m| {
                    let pos = m.position();
                    let size = m.size();
                    let left = f64::from(pos.x);
                    let top = f64::from(pos.y);
                    let right = left + f64::from(size.width);
                    let bottom = top + f64::from(size.height);
                    x >= left && x < right && y >= top && y < bottom
                })
            })
            .or_else(|| window.current_monitor().ok().flatten())
            .or_else(|| window.primary_monitor().ok().flatten());

        let (pos_x, pos_y) = if let Some(monitor) = monitor {
            let work = monitor.work_area();
            clamp_popover_position(
                (x, y),
                (work.position.x, work.position.y),
                (work.size.width, work.size.height),
                monitor.scale_factor(),
                false,
            )
        } else {
            let scale = window.scale_factor().unwrap_or(1.0);
            let width_px = POPOVER_LOGICAL_WIDTH * scale;
            let height_px = POPOVER_LOGICAL_HEIGHT * scale;
            let pos_x = (x - width_px / 2.0).round() as i32;
            let pos_y = (y - height_px - 8.0 * scale).round() as i32;
            (pos_x, pos_y)
        };
        let _ = window.set_position(PhysicalPosition::new(pos_x, pos_y));
        return;
    }
    #[cfg(target_os = "linux")]
    let _ = anchor;
    let _ = window.center();
}

/// Builds the full native application menu bar on macOS (preserving the Cmd+Q exit guard).
#[cfg(target_os = "macos")]
pub(crate) fn install_app_menu(app: &AppHandle) -> tauri::Result<()> {
    let app_name = app.package_info().name.clone();
    let app_sub = SubmenuBuilder::new(app, &app_name)
        .about(None)
        .separator()
        .item(&MenuItem::with_id(
            app,
            MENU_PREFERENCES,
            "Preferences…",
            true,
            Some("CmdOrCtrl+,"),
        )?)
        .separator()
        .services()
        .separator()
        .hide()
        .hide_others()
        .show_all()
        .separator()
        .item(&MenuItem::with_id(
            app,
            MENU_QUIT,
            format!("Quit {app_name}"),
            true,
            Some("Cmd+Q"),
        )?)
        .build()?;

    let file_sub = SubmenuBuilder::new(app, "File")
        .item(&MenuItem::with_id(
            app,
            MENU_OPEN_PHOTOS,
            "Open Photos",
            true,
            Some("CmdOrCtrl+O"),
        )?)
        .item(&MenuItem::with_id(
            app,
            MENU_OFFLINE_ALBUMS,
            "Offline Albums",
            true,
            None::<&str>,
        )?)
        .separator()
        .close_window()
        .build()?;

    let edit_sub = SubmenuBuilder::new(app, "Edit")
        .undo()
        .redo()
        .separator()
        .cut()
        .copy()
        .paste()
        .select_all()
        .build()?;

    let view_sub = SubmenuBuilder::new(app, "View")
        .item(&MenuItem::with_id(
            app,
            MENU_COMMAND_PALETTE,
            "Command Palette…",
            true,
            Some("CmdOrCtrl+K"),
        )?)
        .separator()
        .item(&MenuItem::with_id(
            app,
            MENU_TOGGLE_INSPECTOR,
            "Toggle Inspector",
            true,
            Some("CmdOrCtrl+I"),
        )?)
        .item(&MenuItem::with_id(
            app,
            MENU_TOGGLE_ACTIVITY,
            "Toggle Live Activity",
            true,
            Some("CmdOrCtrl+J"),
        )?)
        .item(&MenuItem::with_id(
            app,
            MENU_OPEN_POPOVER,
            "Show Menubar Popover",
            true,
            None::<&str>,
        )?)
        .separator()
        .item(&MenuItem::with_id(
            app,
            MENU_REFRESH,
            "Refresh",
            true,
            Some("CmdOrCtrl+R"),
        )?)
        .build()?;

    let window_sub = SubmenuBuilder::new(app, "Window")
        .minimize()
        .maximize()
        .separator()
        .close_window()
        .build()?;

    let menu = MenuBuilder::new(app)
        .items(&[&app_sub, &file_sub, &edit_sub, &view_sub, &window_sub])
        .build()?;

    app.on_menu_event(|app, event| {
        let id = event.id().as_ref();
        match id {
            MENU_QUIT => app.exit(0),
            MENU_OPEN_POPOVER => toggle_tray_popover(app, None),
            MENU_PREFERENCES => open_main_for_page(app, Some("preferences".into())),
            MENU_OPEN_PHOTOS
            | MENU_OFFLINE_ALBUMS
            | MENU_COMMAND_PALETTE
            | MENU_TOGGLE_INSPECTOR
            | MENU_TOGGLE_ACTIVITY
            | MENU_REFRESH => {
                deliver_menu_action(app, id.to_string());
            }
            _ if id.starts_with("ctx:") => {
                let _ = app.emit_to("main", "context-menu-action", &id[4..]);
            }
            _ => {}
        }
    });

    app.set_menu(menu)?;
    Ok(())
}

/// Wire context-menu click forwarding on non-macOS platforms (where no global app menu is set).
#[cfg(not(target_os = "macos"))]
pub(crate) fn install_context_menu_handler(app: &AppHandle) {
    app.on_menu_event(|app, event| {
        let id = event.id().as_ref();
        if let Some(action) = id.strip_prefix("ctx:") {
            let _ = app.emit_to("main", "context-menu-action", action);
        }
    });
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContextMenuItem {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub separator: bool,
}

#[tauri::command]
pub(crate) fn desktop_preferences_get(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<DesktopPreferences, String> {
    crate::require_local(&window)?;
    Ok(app.state::<PreferencesStore>().get(&app))
}

#[tauri::command]
pub(crate) fn desktop_preferences_set(
    app: AppHandle,
    window: WebviewWindow,
    value: DesktopPreferences,
) -> Result<DesktopPreferences, String> {
    crate::require_local(&window)?;
    let saved = app.state::<PreferencesStore>().set(&app, value)?;
    app.state::<ActivityLog>()
        .push(&app, "app", "info", "Updated desktop preferences");
    Ok(saved)
}

#[tauri::command]
pub(crate) fn activity_log_recent(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<Vec<ActivityEntry>, String> {
    crate::require_local(&window)?;
    if window.label() == "main" {
        app.state::<PendingNavigation>().flush_early(&window);
    }
    Ok(app.state::<ActivityLog>().recent())
}

#[tauri::command]
pub(crate) fn diagnostic_bundle_text(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<String, String> {
    crate::require_local(&window)?;
    let version = &app.package_info().version;
    let setup = app.state::<crate::worker_setup::WorkerSetup>().status();
    let logs = app.state::<ActivityLog>().recent();
    let mut out = format!(
        "Frameleaf Desktop v{version}\nOS: {} ({})\nWorker state: {} (control: {:?})\nRecent activity ({} entries):\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        setup.state,
        setup.control,
        logs.len()
    );
    for entry in logs.iter().take(40) {
        out.push_str(&format!(
            "- [{}] [{}] {}: {}\n",
            entry.timestamp_ms, entry.category, entry.level, entry.message
        ));
    }
    Ok(out)
}

#[tauri::command]
pub(crate) fn telemetry_snapshot(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<TelemetrySnapshot, String> {
    crate::require_local(&window)?;
    Ok(app.state::<TelemetryStore>().snapshot(&app))
}

#[tauri::command]
pub(crate) fn show_context_menu(
    app: AppHandle,
    window: WebviewWindow,
    items: Vec<ContextMenuItem>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let mut builder = MenuBuilder::new(&app);
    for item in items {
        if item.separator {
            let Ok(sep) = PredefinedMenuItem::separator(&app) else {
                return Ok(());
            };
            builder = builder.item(&sep);
        } else {
            let Ok(entry) = MenuItem::with_id(
                &app,
                format!("ctx:{}", item.id),
                item.label,
                item.enabled.unwrap_or(true),
                None::<&str>,
            ) else {
                return Ok(());
            };
            builder = builder.item(&entry);
        }
    }
    if let Ok(menu) = builder.build() {
        let _ = window.popup_menu(&menu);
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn open_studio_window(
    app: AppHandle,
    window: WebviewWindow,
    page: Option<String>,
) -> Result<(), String> {
    crate::require_local(&window)?;
    open_main_for_page(&app, page);
    Ok(())
}

#[tauri::command]
pub(crate) fn take_pending_page(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<Option<String>, String> {
    crate::require_local(&window)?;
    let pending = app.state::<PendingNavigation>();
    let page = pending.take();
    if window.label() == "main" {
        pending.flush_early(&window);
        pending.flush_menu(&window);
    }
    Ok(page)
}

#[tauri::command]
pub(crate) async fn open_popover_preview(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<(), String> {
    crate::require_local(&window)?;
    toggle_tray_popover(&app, None);
    Ok(())
}

#[tauri::command]
pub(crate) fn quit_desktop_app(app: AppHandle, window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    hide_tray_popover(&app);
    app.exit(0);
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PopoverOverview {
    pub connected: bool,
    pub server_host: String,
    pub server_url: String,
    pub account_name: String,
    pub worker_state: String,
    pub worker_control: String,
    pub completed_tasks: u64,
    pub import_active: bool,
    pub main_window_open: bool,
    pub folders: crate::folder_watch::PopoverFolders,
}

#[tauri::command]
pub(crate) async fn popover_overview(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<PopoverOverview, String> {
    crate::require_local(&window)?;
    let saved = app.state::<crate::DesktopState>().0.lock().await.clone();
    let setup = app.state::<crate::worker_setup::WorkerSetup>().status();
    let activity = crate::window_close::activity(&app);
    let folders = crate::folder_watch::popover_overview_folders(&app);
    let main_window_open = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    let (connected, server_host, server_url, account_name) = match saved {
        Some(conn) => (
            true,
            crate::tray::server_label(Some(&conn)),
            conn.server.clone(),
            conn.name.clone(),
        ),
        None => (false, "Not connected".into(), String::new(), String::new()),
    };
    let worker_control = match setup.control {
        crate::worker_control::WorkerControl::Running => "running",
        crate::worker_control::WorkerControl::Paused => "paused",
        crate::worker_control::WorkerControl::Stopped => "stopped",
    }
    .into();
    Ok(PopoverOverview {
        connected,
        server_host,
        server_url,
        account_name,
        worker_state: setup.state,
        worker_control,
        completed_tasks: setup.completed_tasks,
        import_active: activity.import,
        main_window_open,
        folders,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popover_position_preserves_negative_left_monitor_origins() {
        // Secondary display positioned to the left of the primary monitor: [-1920..0) x [0..1080)
        let (x, y) = clamp_popover_position((-500.0, 28.0), (-1920, 25), (1920, 1055), 1.0, true);
        assert_eq!(x, -676);
        assert_eq!(y, 34);
    }

    #[test]
    fn popover_position_clamps_right_and_left_edges_to_work_area() {
        // Near right edge of a 1920px wide display
        let (x_right, _) = clamp_popover_position((1910.0, 28.0), (0, 25), (1920, 1055), 1.0, true);
        assert_eq!(x_right, 1920 - 352 - 8);
        // Near left edge of a negative-origin display
        let (x_left, _) =
            clamp_popover_position((-1915.0, 28.0), (-1920, 25), (1920, 1055), 1.0, true);
        assert_eq!(x_left, -1920 + 8);
    }

    #[test]
    fn pending_navigation_consumes_once() {
        let pending = PendingNavigation::default();
        assert_eq!(pending.take(), None);
        pending.set("folders".into());
        assert_eq!(pending.take().as_deref(), Some("folders"));
        assert_eq!(pending.take(), None);
    }
}

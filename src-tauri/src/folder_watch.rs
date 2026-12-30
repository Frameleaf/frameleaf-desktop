//! FL-1926: Folders to back up. Several watched folders at once, each with its own approval and
//! job; they take turns on the one upload lane (`ImportTransfer`). The first folder keeps the
//! approval FL-855 stored (`source_consent::CREDENTIAL`), so a folder watched before this carries
//! on. Watching only ever adds: a file deleted or moved on this computer changes nothing in the
//! library.

use crate::{
    connection::SavedConnection,
    credentials, import_album,
    source_consent::{self, Consent},
    source_import::{self, ImportView, SourceJobs},
    DesktopState,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

/// Prefix for watched-folder approval slots (`photo-folder-watch-2`, `-3`, ...).
pub(crate) const WATCH_SLOT_PREFIX: &str = "photo-folder-watch-";
/// Legacy watched-folder approval slots kept for backwards compatibility with existing installs.
/// New folders beyond these allocate `photo-folder-watch-9`, `-10`, ... tracked in the slot index.
pub(crate) const SLOTS: [&str; 7] = [
    "photo-folder-watch-2",
    "photo-folder-watch-3",
    "photo-folder-watch-4",
    "photo-folder-watch-5",
    "photo-folder-watch-6",
    "photo-folder-watch-7",
    "photo-folder-watch-8",
];
const OPTIONS: &str = "folder-options.json";
const TIMED_PAUSE_PREFIX: &str = "folder-timed-pause-";
const TIMED_PAUSE_SUFFIX: &str = ".json";
const HOUR_SECS: u64 = 3_600;

/// Extracts the numeric suffix (`>= 2`) of a canonical watched-folder slot name.
pub(crate) fn slot_number(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix(WATCH_SLOT_PREFIX)?;
    let number: u32 = suffix.parse().ok()?;
    (number >= 2 && format!("{WATCH_SLOT_PREFIX}{number}") == name).then_some(number)
}

pub(crate) fn is_watch_slot(name: &str) -> bool {
    slot_number(name).is_some()
}

fn is_valid_folder_slot(name: &str) -> bool {
    name == source_consent::CREDENTIAL || is_watch_slot(name)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Durable record of "Pause for 1 Hour", persisted atomically so restarts keep the schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TimedPause {
    /// Unix timestamp in seconds when the paused folders should resume.
    pub resume_at: u64,
    /// Library scope (`connection::photo_session_scope(saved)`) this pause belongs to.
    pub scope: String,
    /// Watched-folder slots paused by this timed pause.
    pub slots: Vec<String>,
}

#[derive(Default)]
struct TimedState {
    seq: u64,
    active: Option<(u64, TimedPause)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProgressUnit {
    Bytes,
    Items,
}

#[derive(Clone, Debug)]
struct EtaTracker {
    unit: ProgressUnit,
    total: u64,
    started_ms: u64,
    start_done: u64,
    last_sample_ms: u64,
    last_done: u64,
    ema_rate: Option<f64>,
}

const ETA_MIN_ELAPSED_SECS: f64 = 3.0;
const ETA_MIN_ITEMS_PROGRESSED: u64 = 2;
const ETA_MIN_BYTES_PROGRESSED: u64 = 256 * 1024;
const ETA_MIN_SAMPLE_DT_SECS: f64 = 0.5;
const ETA_MAX_SECS: u64 = 7 * 86_400;
const ETA_STALL_TIMEOUT_MS: u64 = 120_000;
const ETA_EMA_ALPHA: f64 = 0.3;

impl EtaTracker {
    fn new(unit: ProgressUnit, done: u64, total: u64, now_ms: u64) -> Self {
        Self {
            unit,
            total,
            started_ms: now_ms,
            start_done: done,
            last_sample_ms: now_ms,
            last_done: done,
            ema_rate: None,
        }
    }

    /// Updates smoothed throughput and returns estimated seconds remaining once enough data exists.
    fn update(&mut self, unit: ProgressUnit, done: u64, total: u64, now_ms: u64) -> Option<u64> {
        if total == 0 || done >= total {
            *self = Self::new(unit, done, total, now_ms);
            return None;
        }
        if unit != self.unit
            || total != self.total
            || done < self.last_done
            || now_ms < self.started_ms
        {
            *self = Self::new(unit, done, total, now_ms);
            return None;
        }
        if done > self.last_done {
            let dt = now_ms.saturating_sub(self.last_sample_ms) as f64 / 1000.0;
            if dt >= ETA_MIN_SAMPLE_DT_SECS {
                let inst_rate = (done - self.last_done) as f64 / dt;
                if inst_rate.is_finite() && inst_rate > 0.0 {
                    self.ema_rate = Some(match self.ema_rate {
                        Some(prev) => ETA_EMA_ALPHA * inst_rate + (1.0 - ETA_EMA_ALPHA) * prev,
                        None => inst_rate,
                    });
                    self.last_sample_ms = now_ms;
                    self.last_done = done;
                }
            }
        }
        if now_ms.saturating_sub(self.last_sample_ms) > ETA_STALL_TIMEOUT_MS {
            return None;
        }
        let elapsed = now_ms.saturating_sub(self.started_ms) as f64 / 1000.0;
        let progressed = done.saturating_sub(self.start_done);
        let enough = match unit {
            ProgressUnit::Items => {
                progressed >= ETA_MIN_ITEMS_PROGRESSED
                    || (progressed >= 1 && elapsed >= 5.0 && total.saturating_sub(done) <= 5)
            }
            ProgressUnit::Bytes => {
                progressed >= ETA_MIN_BYTES_PROGRESSED || (progressed > 0 && elapsed >= 5.0)
            }
        };
        if elapsed < ETA_MIN_ELAPSED_SECS || !enough {
            return None;
        }
        let avg_rate = progressed as f64 / elapsed;
        let rate = match self.ema_rate {
            Some(ema) if ema.is_finite() && ema > 0.0 => 0.5 * ema + 0.5 * avg_rate,
            _ => avg_rate,
        };
        if !rate.is_finite() || rate <= 0.0 {
            return None;
        }
        let remaining = total.saturating_sub(done);
        let eta = (remaining as f64 / rate).round();
        if !eta.is_finite() || eta > ETA_MAX_SECS as f64 {
            return None;
        }
        Some((eta as u64).max(1))
    }
}

fn eta_progress(view: &ImportView) -> Option<(ProgressUnit, u64, u64)> {
    if let Some(overall) = &view.overall {
        if overall.total_bytes > 0 {
            return Some((
                ProgressUnit::Bytes,
                overall.completed_bytes,
                overall.total_bytes.max(overall.completed_bytes),
            ));
        }
        if overall.total > 0 {
            return Some((
                ProgressUnit::Items,
                overall.completed,
                overall.total.max(overall.completed),
            ));
        }
    }
    if view.logical_bytes > 0 && (view.completed == 0 || view.completed_bytes > 0) {
        return Some((
            ProgressUnit::Bytes,
            view.completed_bytes,
            view.logical_bytes.max(view.completed_bytes),
        ));
    }
    if view.total > 0 {
        return Some((
            ProgressUnit::Items,
            view.completed as u64,
            view.total as u64,
        ));
    }
    None
}

/// Formats an estimated time left for uploading folder rows and the popover.
pub(crate) fn format_eta(seconds: u64) -> String {
    if seconds < 60 {
        return "< 1 min left".into();
    }
    let total_minutes = (seconds + 30) / 60;
    if total_minutes < 60 {
        return format!("~{total_minutes} min left");
    }
    if total_minutes < 24 * 60 {
        let hours = total_minutes / 60;
        let minutes = total_minutes % 60;
        let unit = if hours == 1 { "hr" } else { "hrs" };
        return if minutes == 0 {
            format!("~{hours} {unit} left")
        } else {
            format!("~{hours} {unit} {minutes} min left")
        };
    }
    let days = (seconds + 43_200) / 86_400;
    if days <= 1 {
        "~1 day left".into()
    } else {
        format!("~{days} days left")
    }
}

/// Formats remaining time on a timed "Pause for 1 Hour".
pub(crate) fn format_pause_remaining(seconds: u64) -> String {
    if seconds < 60 {
        return "< 1 min".into();
    }
    let minutes = (seconds + 30) / 60;
    if minutes < 60 {
        return format!("{minutes} min");
    }
    let hours = minutes / 60;
    let rem = minutes % 60;
    let unit = if hours == 1 { "hr" } else { "hrs" };
    if rem == 0 {
        format!("{hours} {unit}")
    } else {
        format!("{hours} {unit} {rem} min")
    }
}

pub(crate) struct FolderWatches {
    jobs: Mutex<BTreeMap<String, SourceJobs>>,
    /// What each watched folder is, so progress updates never read the credential store.
    known: Mutex<Vec<Known>>,
    /// Folders "Pause for 1 Hour" paused, the library scope they belong to, and when they resume.
    timed: Mutex<TimedState>,
    /// Wakes sleeping timed-pause tasks whenever the timer is replaced or cleared.
    timed_notify: tokio::sync::Notify,
    /// Per-source upload throughput trackers for smoothed time-left estimates.
    etas: Mutex<BTreeMap<String, EtaTracker>>,
}
impl FolderWatches {
    fn jobs_snapshot(&self) -> Vec<SourceJobs> {
        let mut entries: Vec<(u32, SourceJobs)> = self
            .jobs
            .lock()
            .map(|jobs| {
                jobs.iter()
                    .map(|(slot, job)| (slot_number(slot).unwrap_or(u32::MAX), job.clone()))
                    .collect()
            })
            .unwrap_or_default();
        entries.sort_by_key(|(number, _)| *number);
        entries.into_iter().map(|(_, job)| job).collect()
    }

    fn ensure_job(&self, slot: &str) -> Result<SourceJobs, String> {
        if !is_watch_slot(slot) {
            return Err("source_control_invalid".into());
        }
        let mut jobs = self
            .jobs
            .lock()
            .map_err(|_| "source_status_unavailable".to_string())?;
        Ok(jobs
            .entry(slot.to_owned())
            .or_insert_with(|| SourceJobs::with_credential(slot.to_owned()))
            .clone())
    }

    fn remove_job(&self, slot: &str) {
        if SLOTS.contains(&slot) {
            return;
        }
        if let Ok(mut jobs) = self.jobs.lock() {
            jobs.remove(slot);
        }
    }

    pub(crate) fn live(&self) -> Option<ImportView> {
        let mut fallback = None;
        for job in self.jobs_snapshot() {
            if let Some(view) = job.live() {
                if view.upload_remaining.is_some() {
                    return Some(view);
                }
                if fallback.is_none() {
                    fallback = Some(view);
                }
            }
        }
        fallback
    }
}
impl Default for FolderWatches {
    fn default() -> Self {
        let jobs = SLOTS
            .iter()
            .map(|slot| ((*slot).to_owned(), SourceJobs::with_credential(*slot)))
            .collect();
        Self {
            jobs: Mutex::new(jobs),
            known: Default::default(),
            timed: Default::default(),
            timed_notify: tokio::sync::Notify::new(),
            etas: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Known {
    slot: String,
    id: String,
    name: String,
    path: String,
    album: Option<String>,
    paused: bool,
    registered: bool,
    files: Option<u64>,
}

/// One line on the page and in the menu: the mock's five states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Status {
    Watching,
    Uploading,
    Waiting,
    NeedsYou,
    Paused,
}
/// Why a folder waits or needs the person; the page picks the sentence and the one fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Reason {
    Server,
    Metered,
    Battery,
    Drive,
    Access,
    Unregistered,
    /// FL-1645: removed from Frameleaf on the server. Nothing to fix here but removing the row.
    Revoked,
    Other,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WatchedFolder {
    slot: String,
    id: String,
    name: String,
    path: String,
    album: Option<String>,
    status: Status,
    reason: Option<Reason>,
    /// The drive's name when the folder is on a drive that isn't connected.
    drive: Option<String>,
    /// Files the server has verified, when known.
    files: Option<u64>,
    /// The upload in progress, or the last status.
    view: Option<ImportView>,
    /// Estimated seconds remaining for an uploading folder once enough progress is measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    eta_seconds: Option<u64>,
    /// Formatted time-left string (e.g. `~2 min left`, `< 1 min left`).
    #[serde(skip_serializing_if = "Option::is_none")]
    eta_text: Option<String>,
    /// Unix timestamp in seconds when a timed pause on this folder will resume.
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_until: Option<u64>,
}

/// Active watched-folder row rendered in the menu-bar / tray companion popover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PopoverFolderRow {
    pub slot: String,
    pub name: String,
    pub status: Status,
    pub reason: Option<Reason>,
    pub completed: u64,
    pub total: u64,
    pub completed_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub eta_seconds: Option<u64>,
    pub eta_text: Option<String>,
}

/// Watched-folder summary embedded in `popover_overview`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PopoverFolders {
    pub title: String,
    pub sub: String,
    pub tone: String,
    pub total_count: usize,
    pub uploading_count: usize,
    pub needs_you_count: usize,
    pub all_paused: bool,
    pub timed_pause_remaining_secs: Option<u64>,
    pub rows: Vec<PopoverFolderRow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Options {
    /// Upload on a metered connection. Off: a hotspot or capped Wi-Fi waits.
    pub metered: bool,
    /// Hide Frameleaf from the menu bar or system tray.
    pub hide_status_icon: bool,
    /// Upload on battery until the charge drops below 20%. Off: wait for mains power.
    pub battery: bool,
    /// Open Frameleaf when the person signs in to this computer, while a folder is watched.
    pub open_at_login: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            metered: false,
            hide_status_icon: false,
            battery: true,
            open_at_login: true,
        }
    }
}

/// Watched folders stop uploading on battery when the person said so, and below 20% either way.
pub(crate) fn battery_admission(charge: Option<u8>, allowed: bool) -> Result<(), String> {
    match charge {
        Some(_) if !allowed => Err("source_on_battery".into()),
        Some(charge) if charge < 20 => Err("source_battery_low".into()),
        _ => Ok(()),
    }
}

pub(crate) fn options(base: &Path) -> Options {
    std::fs::read(base.join(OPTIONS))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn waiting_for_server(code: &str) -> bool {
    matches!(
        code,
        "server_unreachable_or_certificate_invalid"
            | "server_response_interrupted"
            | "source_upload_interrupted"
            | "source_server_processing"
            | "source_registration_unavailable"
            | "server_http_408"
            | "server_http_429"
    ) || code.starts_with("server_http_5")
}

/// The folder or its drive could not be opened; the watcher keeps trying on its own.
fn unreadable(code: &str) -> bool {
    matches!(
        code,
        "source_root_unavailable" | "source_folder_unavailable" | "source_inventory_unreadable"
    )
}

/// One folder's state. `exists` says whether the folder's path is still there, which tells a
/// drive that is gone from access that was taken away.
fn classify(known: &Known, view: Option<&ImportView>, exists: bool) -> (Status, Option<Reason>) {
    if known.paused {
        return (Status::Paused, None);
    }
    if !known.registered {
        return (Status::NeedsYou, Some(Reason::Unregistered));
    }
    let Some(view) = view else {
        return (Status::Watching, None);
    };
    if view.state == "copying" {
        return (Status::Uploading, None);
    }
    let code = view.code.as_deref().unwrap_or_default();
    if waiting_for_server(code) {
        return (Status::Waiting, Some(Reason::Server));
    }
    if matches!(code, "metered_network" | "network_unknown") {
        return (Status::Waiting, Some(Reason::Metered));
    }
    if matches!(code, "source_on_battery" | "source_battery_low") {
        return (Status::Waiting, Some(Reason::Battery));
    }
    if unreadable(code) {
        let reason = if exists {
            Reason::Access
        } else {
            Reason::Drive
        };
        return (Status::NeedsYou, Some(reason));
    }
    if code == "source_revoked" {
        return (Status::NeedsYou, Some(Reason::Revoked));
    }
    if view.state == "needs-attention" {
        return (Status::NeedsYou, Some(Reason::Other));
    }
    (Status::Watching, None)
}

/// The drive a folder is on, by the name people see, when it is not the startup disk.
pub(crate) fn drive_name(path: &str) -> Option<String> {
    if let Some(rest) = path.strip_prefix("/Volumes/") {
        return rest.split('/').next().map(str::to_owned);
    }
    for prefix in ["/media/", "/run/media/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            // /media/<user>/<drive>
            return rest.split('/').nth(1).map(str::to_owned);
        }
    }
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && bytes[1] == b':' && !path[..1].eq_ignore_ascii_case("c"))
        .then(|| path[..2].to_uppercase())
}

/// Each folder's status. One server serves every folder, so when one can't reach it, the
/// others that are only watching are waiting for it too.
fn folders(known: &[Known], live: impl Fn(&Known) -> Option<ImportView>) -> Vec<WatchedFolder> {
    let mut list: Vec<WatchedFolder> = known
        .iter()
        .map(|known| {
            let view = live(known);
            let needs_exists = view
                .as_ref()
                .and_then(|view| view.code.as_deref())
                .is_some_and(unreadable);
            let exists = if needs_exists {
                Path::new(&known.path).exists()
            } else {
                true
            };
            let (status, reason) = classify(known, view.as_ref(), exists);
            WatchedFolder {
                slot: known.slot.clone(),
                id: known.id.clone(),
                name: known.name.clone(),
                path: known.path.clone(),
                album: known.album.clone(),
                status,
                reason,
                drive: (reason == Some(Reason::Drive))
                    .then(|| drive_name(&known.path))
                    .flatten(),
                files: known.files,
                view,
                eta_seconds: None,
                eta_text: None,
                paused_until: None,
            }
        })
        .collect();
    if list
        .iter()
        .any(|folder| folder.reason == Some(Reason::Server))
    {
        for folder in list
            .iter_mut()
            .filter(|folder| folder.status == Status::Watching)
        {
            folder.status = Status::Waiting;
            folder.reason = Some(Reason::Server);
        }
    }
    list
}

/// The menu-bar or tray summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tone {
    /// Up to date: no dot.
    Clear,
    /// Uploading: amber.
    Busy,
    /// Waiting or paused: grey.
    Quiet,
    /// Needs you: red.
    Bad,
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary {
    pub tone: Tone,
    pub title: String,
    pub sub: String,
    pub lines: Vec<String>,
    pub needs_you: bool,
    pub all_paused: bool,
    pub empty: bool,
}

fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn pill(folder: &WatchedFolder) -> &'static str {
    match folder.status {
        Status::Watching => "Watching",
        Status::Uploading => "Uploading",
        Status::Waiting if folder.reason == Some(Reason::Server) => "Waiting for server",
        Status::Waiting => "Waiting",
        Status::NeedsYou => "Needs you",
        Status::Paused => "Paused",
    }
}

/// What needs the person, in a few words for the menu. The page says the rest.
fn problem(folder: &WatchedFolder) -> String {
    match (folder.reason, folder.drive.as_deref()) {
        (Some(Reason::Drive), Some(drive)) => format!("The drive “{drive}” isn’t connected"),
        (Some(Reason::Drive), None) => format!("“{}” can’t be found", folder.name),
        (Some(Reason::Access), _) => format!("Frameleaf can’t open “{}”", folder.name),
        (Some(Reason::Unregistered), _) => {
            format!("“{}” isn’t set up with your server yet", folder.name)
        }
        (Some(Reason::Revoked), _) => {
            format!("“{}” was removed on your server", folder.name)
        }
        _ => format!("“{}” needs a look", folder.name),
    }
}

/// Files done and in all for an upload, across batches when there are several.
fn progress(view: &ImportView) -> (u64, u64) {
    match &view.overall {
        Some(overall) if overall.total > 0 => {
            (overall.completed, overall.total.max(overall.completed))
        }
        _ => (view.completed as u64, view.total as u64),
    }
}

/// Bytes done and in all for an upload, when known.
fn progress_bytes(view: &ImportView) -> (u64, u64) {
    match &view.overall {
        Some(overall) if overall.total_bytes > 0 => (
            overall.completed_bytes,
            overall.total_bytes.max(overall.completed_bytes),
        ),
        _ if view.logical_bytes > 0 => (
            view.completed_bytes,
            view.logical_bytes.max(view.completed_bytes),
        ),
        _ => (0, 0),
    }
}

#[cfg(test)]
pub(crate) fn summary(folders: &[WatchedFolder]) -> Summary {
    summary_with_pause(folders, None)
}

pub(crate) fn summary_with_pause(
    folders: &[WatchedFolder],
    timed_pause_remaining_secs: Option<u64>,
) -> Summary {
    let lines = folders
        .iter()
        .map(|folder| format!("{} — {}", folder.name, pill(folder)))
        .collect();
    let count = |status| {
        folders
            .iter()
            .filter(|folder| folder.status == status)
            .count()
    };
    let needs = count(Status::NeedsYou);
    let all_paused = !folders.is_empty() && count(Status::Paused) == folders.len();
    let (tone, title, sub) = if folders.is_empty() {
        (
            Tone::Quiet,
            "No folders yet".to_string(),
            "Choose a folder and its photos and videos are backed up".to_string(),
        )
    } else if needs > 0 {
        let first = folders
            .iter()
            .find(|folder| folder.status == Status::NeedsYou)
            .unwrap();
        let title = match needs {
            1 => "1 folder needs you".to_string(),
            n => format!("{n} folders need you"),
        };
        (Tone::Bad, title, problem(first))
    } else if let Some(folder) = folders
        .iter()
        .find(|folder| folder.status == Status::Uploading)
    {
        let (done, total) = folder.view.as_ref().map(progress).unwrap_or_default();
        let percent = (done * 100).checked_div(total).unwrap_or(0);
        let sub = match folder.eta_text.as_deref() {
            Some(eta) => format!("{} · {percent}% done · {eta}", folder.name),
            None => format!("{} · {percent}% done", folder.name),
        };
        (
            Tone::Busy,
            format!("Uploading {} of {}", thousands(done), thousands(total)),
            sub,
        )
    } else if folders
        .iter()
        .any(|folder| folder.reason == Some(Reason::Server))
    {
        (
            Tone::Quiet,
            "Waiting for your server".to_string(),
            "New photos are noted and upload when it’s back".to_string(),
        )
    } else if folders
        .iter()
        .any(|folder| folder.reason == Some(Reason::Metered))
    {
        (
            Tone::Quiet,
            "Waiting for a regular connection".to_string(),
            "New photos are noted and upload off a metered connection".to_string(),
        )
    } else if folders
        .iter()
        .any(|folder| folder.reason == Some(Reason::Battery))
    {
        (
            Tone::Quiet,
            "Waiting for power".to_string(),
            "New photos are noted and upload when this computer is plugged in".to_string(),
        )
    } else if all_paused {
        let sub = match timed_pause_remaining_secs.filter(|&secs| secs > 0) {
            Some(secs) => format!("Resumes in {}", format_pause_remaining(secs)),
            None => "New photos are noted and wait until you resume".to_string(),
        };
        (Tone::Quiet, "Backing up is paused".to_string(), sub)
    } else {
        let watched = folders.len() - count(Status::Paused);
        let sub = match watched {
            1 => "1 folder watched".to_string(),
            n => format!("{n} folders watched"),
        };
        (Tone::Clear, "Up to date".to_string(), sub)
    };
    Summary {
        tone,
        title,
        sub,
        lines,
        needs_you: needs > 0,
        all_paused,
        empty: folders.is_empty(),
    }
}

pub(crate) fn build_popover_folders(
    list: &[WatchedFolder],
    timed_pause_remaining_secs: Option<u64>,
) -> PopoverFolders {
    let sum = summary_with_pause(list, timed_pause_remaining_secs);
    let tone = match sum.tone {
        Tone::Clear => "clear",
        Tone::Busy => "busy",
        Tone::Quiet => "quiet",
        Tone::Bad => "bad",
    }
    .to_owned();
    let uploading_count = list
        .iter()
        .filter(|folder| folder.status == Status::Uploading)
        .count();
    let needs_you_count = list
        .iter()
        .filter(|folder| folder.status == Status::NeedsYou)
        .count();
    let rows = list
        .iter()
        .map(|folder| {
            let (completed, total) = folder.view.as_ref().map(progress).unwrap_or_default();
            let (completed_bytes, total_bytes) =
                folder.view.as_ref().map(progress_bytes).unwrap_or_default();
            let percent = (completed * 100).checked_div(total).unwrap_or(0).min(100) as u8;
            PopoverFolderRow {
                slot: folder.slot.clone(),
                name: folder.name.clone(),
                status: folder.status,
                reason: folder.reason,
                completed,
                total,
                completed_bytes,
                total_bytes,
                percent,
                eta_seconds: folder.eta_seconds,
                eta_text: folder.eta_text.clone(),
            }
        })
        .collect();
    PopoverFolders {
        title: sum.title,
        sub: sum.sub,
        tone,
        total_count: list.len(),
        uploading_count,
        needs_you_count,
        all_paused: sum.all_paused,
        timed_pause_remaining_secs: timed_pause_remaining_secs.filter(|&secs| secs > 0),
        rows,
    }
}

pub(crate) fn popover_overview_folders(app: &AppHandle) -> PopoverFolders {
    let list = current(app);
    build_popover_folders(&list, timed_pause_remaining_secs(app))
}

// ------------------------------------------------------------------------------- timed pause

fn timed_pause_path(base: &Path, scope: &str) -> PathBuf {
    let key = if crate::native_runtime::digest_valid(scope, 64) {
        scope.to_owned()
    } else {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(scope.as_bytes()))
    };
    base.join(format!("{TIMED_PAUSE_PREFIX}{key}{TIMED_PAUSE_SUFFIX}"))
}

fn save_timed_pause(base: &Path, record: &TimedPause) -> Result<(), String> {
    use std::io::Write;
    std::fs::create_dir_all(base).map_err(|_| "folder_timed_pause_save_failed")?;
    let bytes = serde_json::to_vec(record).map_err(|_| "folder_timed_pause_save_failed")?;
    let path = timed_pause_path(base, &record.scope);
    let tmp = base.join(format!(
        ".{TIMED_PAUSE_PREFIX}tmp.{}{TIMED_PAUSE_SUFFIX}",
        uuid::Uuid::new_v4()
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| "folder_timed_pause_save_failed")?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "folder_timed_pause_save_failed")?;
        std::fs::rename(&tmp, &path).map_err(|_| "folder_timed_pause_save_failed")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn load_timed_pause(base: &Path, scope: &str) -> Option<TimedPause> {
    let bytes = std::fs::read(timed_pause_path(base, scope)).ok()?;
    let mut record: TimedPause = serde_json::from_slice(&bytes).ok()?;
    if record.scope != scope
        || record.scope.is_empty()
        || record.slots.is_empty()
        || !record.slots.iter().all(|slot| is_valid_folder_slot(slot))
    {
        return None;
    }
    let mut unique = Vec::with_capacity(record.slots.len());
    for slot in record.slots {
        if !unique.contains(&slot) {
            unique.push(slot);
        }
    }
    record.slots = unique;
    Some(record)
}

fn clear_timed_pause(base: &Path, scope: &str) -> Result<(), String> {
    match std::fs::remove_file(timed_pause_path(base, scope)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("folder_timed_pause_save_failed".into()),
    }
}

fn clear_all_timed_pauses(base: &Path) -> Result<(), String> {
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("folder_timed_pause_save_failed".into()),
    };
    let mut first_err = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with(TIMED_PAUSE_PREFIX) && name.ends_with(TIMED_PAUSE_SUFFIX) {
            if let Err(error) = std::fs::remove_file(entry.path()) {
                if error.kind() != std::io::ErrorKind::NotFound && first_err.is_none() {
                    first_err = Some("folder_timed_pause_save_failed".to_string());
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn clear_timed_pause_matching(base: &Path, scope: Option<&str>) -> Result<(), String> {
    match scope {
        Some(scope) => clear_timed_pause(base, scope),
        None => clear_all_timed_pauses(base),
    }
}

/// Whether a slot's persisted `watch_paused` flag was cleared after a `resume()` attempt.
/// A `start()` failure after `watch_paused = false` was already saved still counts as cleared;
/// a credential-store failure or a still-paused flag keeps the slot retryable.
fn slot_pause_cleared(
    resume_ok: bool,
    read_paused: impl FnOnce() -> Result<Option<bool>, String>,
) -> bool {
    if resume_ok {
        return true;
    }
    matches!(read_paused(), Ok(None | Some(false)))
}

#[derive(Debug, PartialEq, Eq)]
enum TimedPauseAction {
    None,
    ResumeNow(TimedPause),
    ClearStale,
    Schedule {
        record: TimedPause,
        remaining_secs: u64,
    },
}

fn evaluate_timed_pause(
    record: Option<TimedPause>,
    scope: &str,
    paused_slots: &[String],
    now: u64,
) -> TimedPauseAction {
    let Some(mut record) = record else {
        return TimedPauseAction::None;
    };
    if record.scope != scope {
        return TimedPauseAction::None;
    }
    record.slots.retain(|slot| paused_slots.contains(slot));
    if record.slots.is_empty() {
        return TimedPauseAction::ClearStale;
    }
    if now >= record.resume_at {
        TimedPauseAction::ResumeNow(record)
    } else {
        let remaining_secs = record.resume_at - now;
        TimedPauseAction::Schedule {
            record,
            remaining_secs,
        }
    }
}

fn active_timed_pause(app: &AppHandle) -> Option<TimedPause> {
    let now = now_secs();
    app.state::<FolderWatches>()
        .timed
        .lock()
        .ok()
        .and_then(|state| state.active.as_ref().map(|(_, record)| record.clone()))
        .filter(|record| !record.slots.is_empty() && record.resume_at > now)
}

pub(crate) fn timed_pause_remaining_secs(app: &AppHandle) -> Option<u64> {
    let now = now_secs();
    active_timed_pause(app).map(|record| record.resume_at.saturating_sub(now))
}

fn clear_in_memory_timed_pause(app: &AppHandle, scope: Option<&str>) {
    let watches = app.state::<FolderWatches>();
    if let Ok(mut state) = watches.timed.lock() {
        let should_clear = match (scope, state.active.as_ref()) {
            (None, Some(_)) => true,
            (Some(expected), Some((_, record))) => record.scope == expected,
            _ => false,
        };
        if should_clear {
            state.active = None;
            watches.timed_notify.notify_waiters();
        }
    };
}

/// Clears any in-memory and persisted timed pause matching `scope` (or all scopes when `None`).
pub(crate) fn clear_timed_pause_for_scope(app: &AppHandle, scope: Option<&str>) {
    clear_in_memory_timed_pause(app, scope);
    if let Ok(base) = crate::import_base(app) {
        let _ = clear_timed_pause_matching(&base, scope);
    }
}

/// Attempts to resume each slot in `record.slots` and persists any slots whose `watch_paused`
/// flag could not be confirmed cleared so later reconciliation can retry them.
async fn resume_timed_slots(
    app: &AppHandle,
    base: &Path,
    saved: &SavedConnection,
    record: &TimedPause,
) -> Vec<String> {
    let mut still_paused = Vec::new();
    for slot in &record.slots {
        let result = resume(app, saved, slot).await;
        let cleared = slot_pause_cleared(result.is_ok(), || {
            credentials::load_source::<Consent>(slot, saved)
                .map(|consent| consent.map(|consent| consent.watch_paused))
        });
        if !cleared {
            still_paused.push(slot.clone());
        }
    }
    if still_paused.is_empty() {
        let _ = clear_timed_pause(base, &record.scope);
    } else {
        let retry = TimedPause {
            resume_at: record.resume_at,
            scope: record.scope.clone(),
            slots: still_paused.clone(),
        };
        let _ = save_timed_pause(base, &retry);
    }
    still_paused
}

fn schedule_timed_resume(app: &AppHandle, mut record: TimedPause) {
    let watches = app.state::<FolderWatches>();
    let seq = {
        let Ok(mut state) = watches.timed.lock() else {
            return;
        };
        if state
            .active
            .as_ref()
            .is_some_and(|(_, existing)| existing == &record)
        {
            return;
        }
        state.seq = state.seq.wrapping_add(1);
        let seq = state.seq;
        state.active = Some((seq, record.clone()));
        seq
    };
    watches.timed_notify.notify_waiters();

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let sleep_while_current = |wait: Duration| {
            let app = app.clone();
            async move {
                let watches = app.state::<FolderWatches>();
                let notified = watches.timed_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if !watches
                    .timed
                    .lock()
                    .is_ok_and(|state| state.active.as_ref().is_some_and(|(id, _)| *id == seq))
                {
                    return false;
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(wait) => {}
                }
                watches
                    .timed
                    .lock()
                    .is_ok_and(|state| state.active.as_ref().is_some_and(|(id, _)| *id == seq))
            }
        };
        loop {
            let remaining = record.resume_at.saturating_sub(now_secs());
            if remaining == 0 {
                break;
            }
            if !sleep_while_current(Duration::from_secs(remaining.min(60))).await {
                return;
            }
        }
        loop {
            let active = {
                let watches = app.state::<FolderWatches>();
                watches.timed.lock().ok().and_then(|state| {
                    state
                        .active
                        .as_ref()
                        .filter(|(id, _)| *id == seq)
                        .map(|(_, current)| current.clone())
                })
            };
            let Some(current_record) = active else {
                return;
            };
            record = current_record;
            let desktop = app.state::<DesktopState>();
            let current = desktop.0.lock().await;
            let still_paused = if let Some(saved) = current.as_ref() {
                if crate::connection::photo_session_scope(saved) == record.scope {
                    let retry = match crate::import_base(&app) {
                        Ok(base) => resume_timed_slots(&app, &base, saved, &record).await,
                        Err(_) => record.slots.clone(),
                    };
                    let _ = reload(&app, saved);
                    Some(retry)
                } else {
                    None
                }
            } else {
                None
            };
            drop(current);
            changed(&app);
            match still_paused {
                None => {
                    let watches = app.state::<FolderWatches>();
                    if let Ok(mut state) = watches.timed.lock() {
                        if state.active.as_ref().is_some_and(|(id, _)| *id == seq) {
                            state.active = None;
                        }
                    }
                    return;
                }
                Some(retry) if retry.is_empty() => {
                    let watches = app.state::<FolderWatches>();
                    if let Ok(mut state) = watches.timed.lock() {
                        if state.active.as_ref().is_some_and(|(id, _)| *id == seq) {
                            state.active = None;
                        }
                    }
                    return;
                }
                Some(retry) => {
                    record.slots = retry.clone();
                    let watches = app.state::<FolderWatches>();
                    let still_current = watches
                        .timed
                        .lock()
                        .map(|mut state| {
                            if let Some((id, active)) = state.active.as_mut() {
                                if *id == seq {
                                    active.slots = retry;
                                    return true;
                                }
                            }
                            false
                        })
                        .unwrap_or(false);
                    if !still_current || !sleep_while_current(Duration::from_secs(60)).await {
                        return;
                    }
                }
            }
        }
    });
}

// ------------------------------------------------------------------------------- jobs

/// Every folder job: the first (which may also be a one-time copy) and the watched folders.
pub(crate) fn all(app: &AppHandle) -> Vec<SourceJobs> {
    let watches = app.state::<FolderWatches>();
    if let Ok(slots) = credentials::watch_slots() {
        for slot in slots {
            let _ = watches.ensure_job(&slot);
        }
    }
    let mut all = vec![app.state::<SourceJobs>().inner().clone()];
    all.extend(watches.jobs_snapshot());
    all
}

fn job(app: &AppHandle, slot: &str) -> Result<SourceJobs, String> {
    if slot == source_consent::CREDENTIAL {
        return Ok(app.state::<SourceJobs>().inner().clone());
    }
    app.state::<FolderWatches>().ensure_job(slot)
}

/// Stops the watched folders after the first (the first is stopped where it always was).
/// `keep_pause`: Pause for 1 Hour goes on in memory, for the same sign-in at another address.
/// The persisted timed pause file on disk is kept across stops/restarts and cleared only on
/// explicit Resume All, Pause All (indefinite), sign-out, or scope removal.
pub(crate) async fn stop_watches(app: &AppHandle, keep_pause: bool) {
    let watches = app.state::<FolderWatches>();
    if !keep_pause {
        if let Ok(mut state) = watches.timed.lock() {
            if state.active.take().is_some() {
                watches.timed_notify.notify_waiters();
            }
        }
    }
    if let Ok(mut etas) = watches.etas.lock() {
        etas.clear();
    }
    for job in watches.jobs_snapshot() {
        job.stop().await;
    }
}
pub(crate) async fn park_watches(app: &AppHandle) {
    // Keep `timed` intact across `park_watches`: it is already bound to `photo_session_scope`
    // so it cannot resume a different library, while preserving "Pause for 1 Hour" if library
    // activation fails and rolls back.
    let watches = app.state::<FolderWatches>();
    for job in watches.jobs_snapshot() {
        job.park().await;
    }
    if let Ok(mut known) = watches.known.lock() {
        known.clear();
    }
    if let Ok(mut etas) = watches.etas.lock() {
        etas.clear();
    }
    changed(app);
}
/// A watched folder after the first is watching or uploading.
pub(crate) fn watches_active(app: &AppHandle) -> (bool, bool) {
    let jobs = app.state::<FolderWatches>().jobs_snapshot();
    (
        jobs.iter().any(SourceJobs::watching),
        jobs.iter().any(SourceJobs::copying),
    )
}

fn load(slot: &str) -> Result<Option<Consent>, String> {
    credentials::load::<Consent>(slot)
}

fn allocate_watch_slot_with<T>(
    existing_slots: &[String],
    mut load_slot: impl FnMut(&str) -> Result<Option<T>, String>,
) -> Result<String, String> {
    const MAX_UNREADABLE_PROBES: u32 = 32;
    // A corrupted record (`credential_record_invalid`) is never overwritten; reuse freed slots
    // before growing. Any store-wide failure (locked/unavailable) aborts immediately.
    for slot in existing_slots {
        match load_slot(slot) {
            Ok(None) => return Ok(slot.clone()),
            Ok(Some(_)) => {}
            Err(code) if code == "credential_record_invalid" => {}
            Err(code) => return Err(code),
        }
    }
    let mut next = existing_slots
        .iter()
        .filter_map(|slot| slot_number(slot))
        .max()
        .unwrap_or(8)
        .max(8);
    let mut unreadable = 0u32;
    loop {
        next = next.checked_add(1).ok_or("credential_store_unavailable")?;
        let candidate = format!("{WATCH_SLOT_PREFIX}{next}");
        match load_slot(&candidate) {
            Ok(None) => return Ok(candidate),
            Ok(Some(_)) => {}
            Err(code) if code == "credential_record_invalid" => {
                unreadable += 1;
                if unreadable >= MAX_UNREADABLE_PROBES {
                    return Err(code);
                }
            }
            Err(code) => return Err(code),
        }
    }
}

/// Reads every watched folder's approval once and keeps what the page and menu show.
fn reload(app: &AppHandle, saved: &SavedConnection) -> Vec<Known> {
    let known = read_known(app, saved);
    let watches = app.state::<FolderWatches>();
    for folder in &known {
        if folder.slot != source_consent::CREDENTIAL {
            let _ = watches.ensure_job(&folder.slot);
        }
    }
    if let Ok(mut slot) = watches.known.lock() {
        *slot = known.clone();
    }
    known
}
/// Every watched folder's approval, without changing what the page and menu show.
fn read_known(app: &AppHandle, saved: &SavedConnection) -> Vec<Known> {
    let identity = credentials::identity().ok();
    let base = crate::import_base(app).ok();
    let watch_slots = credentials::watch_slots_for(saved)
        .unwrap_or_else(|_| SLOTS.into_iter().map(str::to_owned).collect());
    std::iter::once(source_consent::CREDENTIAL.to_owned())
        .chain(watch_slots)
        .filter_map(|slot| {
            let consent = credentials::load_source::<Consent>(&slot, saved).ok()??;
            if !consent.watch || consent.require(saved, identity.as_ref()?).is_err() {
                return None;
            }
            let view = consent.view();
            Some(Known {
                slot,
                files: base
                    .as_deref()
                    .and_then(|base| SourceJobs::verified_count(base, &consent)),
                id: view.id,
                name: view.name,
                path: view.path,
                album: view.destination.map(|album| album.name),
                paused: consent.watch_paused,
                registered: view.registered,
            })
        })
        .collect()
}

fn current(app: &AppHandle) -> Vec<WatchedFolder> {
    let watches = app.state::<FolderWatches>();
    let known = watches
        .known
        .lock()
        .map(|known| known.clone())
        .unwrap_or_default();
    let mut list = folders(&known, |known| {
        job(app, &known.slot)
            .ok()?
            .live()
            .filter(|view| view.source_id == known.id)
    });
    let now_ms = crate::worker_control::now();
    if let Ok(mut etas) = watches.etas.lock() {
        let uploading_ids: std::collections::HashSet<&str> = list
            .iter()
            .filter(|folder| folder.status == Status::Uploading)
            .map(|folder| folder.id.as_str())
            .collect();
        etas.retain(|id, _| uploading_ids.contains(id.as_str()));
        for folder in list
            .iter_mut()
            .filter(|folder| folder.status == Status::Uploading)
        {
            if let Some((unit, done, total)) = folder.view.as_ref().and_then(eta_progress) {
                let tracker = etas
                    .entry(folder.id.clone())
                    .or_insert_with(|| EtaTracker::new(unit, done, total, now_ms));
                if let Some(secs) = tracker.update(unit, done, total, now_ms) {
                    folder.eta_seconds = Some(secs);
                    folder.eta_text = Some(format_eta(secs));
                }
            }
        }
    }
    if let Some(timed) = active_timed_pause(app) {
        for folder in list
            .iter_mut()
            .filter(|folder| folder.status == Status::Paused && timed.slots.contains(&folder.slot))
        {
            folder.paused_until = Some(timed.resume_at);
        }
    }
    list
}

/// A folder's job published progress, or a folder changed: refresh the menu and the page.
pub(crate) fn changed(app: &AppHandle) {
    // One at a time from reading the list to sending it, so lists arrive in the order they
    // were read and an older one never lands last.
    static SENDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _sending = SENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let list = current(app);
    let remaining = timed_pause_remaining_secs(app);
    crate::tray::set_folders(app, &summary_with_pause(&list, remaining));
    let _ = app.emit_to("main", "folder-watch", &list);
    if app
        .get_webview_window("popover")
        .is_some_and(|window| window.is_visible().unwrap_or(false))
    {
        let _ = app.emit_to("popover", "folder-watch", ());
    }
}

/// At sign-in, launch, or library switch: reconcile any persisted "Pause for 1 Hour" for this
/// library and start every watched folder that isn't paused.
pub(crate) async fn resume_all(app: &AppHandle, saved: &SavedConnection, checking: bool) {
    let mut known = reload(app, saved);
    let Ok(base) = crate::import_base(app) else {
        return;
    };
    let scope = crate::connection::photo_session_scope(saved);
    // Clear any in-memory timer belonging to a previously active library without touching its
    // per-library file on disk.
    {
        let watches = app.state::<FolderWatches>();
        if let Ok(mut state) = watches.timed.lock() {
            if state
                .active
                .as_ref()
                .is_some_and(|(_, record)| record.scope != scope)
            {
                state.active = None;
                watches.timed_notify.notify_waiters();
            }
        };
    }
    let paused_slots: Vec<String> = known
        .iter()
        .filter(|folder| folder.paused)
        .map(|folder| folder.slot.clone())
        .collect();
    match evaluate_timed_pause(
        load_timed_pause(&base, &scope),
        &scope,
        &paused_slots,
        now_secs(),
    ) {
        TimedPauseAction::None => {}
        TimedPauseAction::ClearStale => {
            clear_timed_pause_for_scope(app, Some(&scope));
        }
        TimedPauseAction::ResumeNow(record) => {
            clear_in_memory_timed_pause(app, Some(&scope));
            let still_paused = resume_timed_slots(app, &base, saved, &record).await;
            known = reload(app, saved);
            if !still_paused.is_empty() {
                schedule_timed_resume(
                    app,
                    TimedPause {
                        resume_at: record.resume_at,
                        scope: record.scope,
                        slots: still_paused,
                    },
                );
            }
        }
        TimedPauseAction::Schedule { record, .. } => {
            let _ = save_timed_pause(&base, &record);
            schedule_timed_resume(app, record);
        }
    }
    for folder in known
        .iter()
        .filter(|folder| folder.registered && !folder.paused)
    {
        let Ok(job) = job(app, &folder.slot) else {
            continue;
        };
        if checking && (job.watching() || job.copying()) {
            continue;
        }
        let _ = job.start(app.clone(), base.clone(), saved.clone()).await;
    }
    sync_open_at_login(app, !known.is_empty());
    changed(app);
}

// --------------------------------------------------------------------------- commands

async fn with_saved<T>(
    window: &WebviewWindow,
    state: &State<'_, DesktopState>,
    work: impl AsyncFnOnce(&SavedConnection) -> Result<T, String>,
) -> Result<T, String> {
    crate::require_local(window)?;
    let current = state.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    work(saved).await
}

fn listed(app: &AppHandle, saved: &SavedConnection) -> Vec<WatchedFolder> {
    let known = reload(app, saved);
    sync_open_at_login(app, !known.is_empty());
    changed(app);
    current(app)
}

#[tauri::command]
pub(crate) async fn watched_folders(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<WatchedFolder>, String> {
    with_saved(&window, &state, async |saved| Ok(listed(&app, saved))).await
}

/// Backs up the folder chosen with `choose_photo_folder`: everything in it now, then each new
/// photo or video as it arrives.
#[tauri::command]
pub(crate) async fn add_watched_folder(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    selection_id: String,
    album: Option<import_album::Destination>,
) -> Result<Vec<WatchedFolder>, String> {
    with_saved(&window, &state, async |saved| {
        // A folder its server didn't take is kept, and says so on the page.
        let _ = add(&app, saved, &selection_id, album, None).await?;
        Ok(listed(&app, saved))
    })
    .await
}

/// Watches the chosen folder. Returns its source id and whether the server took it: one that
/// didn't is kept, and says so on the page.
async fn add(
    app: &AppHandle,
    saved: &SavedConnection,
    selection_id: &str,
    album: Option<import_album::Destination>,
    catalog: Option<source_consent::CatalogMarker>,
) -> Result<(String, Result<(), String>), String> {
    let identity = credentials::identity()?;
    let existing_slots = credentials::watch_slots_for(saved)?;
    // A record that can't be read is never overwritten; reuse freed slots before growing.
    let slot = allocate_watch_slot_with(&existing_slots, |candidate| {
        credentials::load_source::<Consent>(candidate, saved)
    })?;
    let destination = import_album::approve(saved, album).await?;
    let existing_paths: Vec<String> = std::iter::once(source_consent::CREDENTIAL.to_owned())
        .chain(existing_slots)
        .filter_map(|s| {
            credentials::load_source::<Consent>(&s, saved)
                .ok()
                .flatten()
        })
        .filter(|consent| consent.watch && consent.require(saved, &identity).is_ok())
        .map(|consent| consent.view().path)
        .collect();
    let mut consent = app.state::<source_consent::SourceConsent>().approve(
        saved,
        &identity,
        selection_id,
        true,
        true,
        destination,
        |value| {
            let candidate = value.view().path;
            if existing_paths.iter().any(|path| path == &candidate) {
                return Err("folder_already_watched".into());
            }
            if crate::keep_offline::overlaps_configured_target(app, Path::new(&candidate)) {
                return Err("folder_contains_keep_offline".into());
            }
            credentials::register_watch_slot(&slot)?;
            credentials::save(&slot, value)
        },
    )?;
    consent.catalog = catalog;
    // Saved before registering: a server that can't be reached leaves a folder that says so.
    let registered = consent.register(saved, &identity).await;
    credentials::save(&slot, &consent)?;
    if registered.is_ok() {
        job(app, &slot)?
            .start(app.clone(), crate::import_base(app)?, saved.clone())
            .await?;
    }
    Ok((consent.source_id().to_string(), registered))
}

/// FL-1038: picks a catalog's folder to back up, as Choose Folder does: the folder is looked
/// through here, without holding the library.
pub(crate) async fn select_for_catalog(
    app: &AppHandle,
    path: &Path,
    catalog: &source_consent::CatalogMarker,
) -> Result<String, String> {
    let generation = app.state::<source_consent::SourceConsent>().generation()?;
    let (picked, path) = (app.clone(), path.to_path_buf());
    let library = catalog.app == crate::catalog_read::App::Photos.server_id();
    let selected = tauri::async_runtime::spawn_blocking(move || {
        let consent = picked.state::<source_consent::SourceConsent>();
        if library {
            consent.select_library(generation, path)
        } else {
            consent.select(generation, path)
        }
    })
    .await
    .map_err(|_| "source_inventory_failed")??;
    Ok(selected.selection_id)
}

/// FL-1038: backs up one of a catalog's folders like any folder added here (`selection`, from
/// `select_for_catalog`). A folder already backed up is used as it is, and registered now if
/// its server never took it. Returns its source id and whether the server took it, as `add`
/// does. The caller holds the library (`DesktopState`).
pub(crate) async fn add_for_catalog(
    app: &AppHandle,
    saved: &SavedConnection,
    path: &Path,
    selection: &str,
    catalog: source_consent::CatalogMarker,
) -> Result<(String, Result<(), String>), String> {
    if let Some(known) = find(app, saved, path) {
        let mut registered = Ok(());
        if !known.registered {
            let mut consent = load(&known.slot)?.ok_or("source_approval_required")?;
            registered = consent.register(saved, &credentials::identity()?).await;
            if registered.is_ok() {
                credentials::save(&known.slot, &consent)?;
                if !known.paused {
                    job(app, &known.slot)?
                        .start(app.clone(), crate::import_base(app)?, saved.clone())
                        .await?;
                }
                listed(app, saved);
            }
        }
        return Ok((known.id, registered));
    }
    let added = add(app, saved, selection, None, Some(catalog)).await;
    listed(app, saved);
    added
}

fn find(app: &AppHandle, saved: &SavedConnection, path: &Path) -> Option<Known> {
    let wanted = std::fs::canonicalize(path).ok()?;
    read_known(app, saved)
        .into_iter()
        .find(|known| std::fs::canonicalize(&known.path).is_ok_and(|known| known == wanted))
}

/// FL-1038: a watched folder as a catalog read sees it.
pub(crate) struct Watched {
    pub(crate) id: String,
    pub(crate) path: Option<PathBuf>,
    /// Files the server has verified.
    pub(crate) files: u64,
}
/// FL-2038: every watched folder path configured across ALL approved libraries on this computer,
/// covering legacy slots (`SLOTS`) and dynamic slots (> 8) via `credentials::watch_slots_for` /
/// `watch_slots_for_scope` / `watch_slots`, falling back cleanly to `SLOTS` if any index read fails.
pub(crate) fn all_configured_paths(saved: &SavedConnection) -> Vec<PathBuf> {
    use std::collections::HashSet;

    let legacy_slots = || -> Vec<String> { SLOTS.into_iter().map(str::to_owned).collect() };
    let mut paths = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let mut seen_scopes: HashSet<Option<String>> = HashSet::new();

    let mut push_consent = |consent: Option<Consent>| {
        if let Some(consent) = consent.filter(|consent| consent.watch) {
            let path = PathBuf::from(consent.view().path);
            if seen_paths.insert(path.clone()) {
                paths.push(path);
            }
        }
    };

    // 1. Active library (`saved`), including dynamic slots > 8 (falling back to legacy `SLOTS`).
    let active_scope =
        (!saved.server_id.is_empty()).then(|| crate::connection::photo_session_scope(saved));
    seen_scopes.insert(active_scope.clone());
    let active_slots = credentials::watch_slots_for(saved).unwrap_or_else(|_| legacy_slots());
    for slot in std::iter::once(source_consent::CREDENTIAL.to_owned()).chain(active_slots) {
        push_consent(
            credentials::load_source::<Consent>(&slot, saved)
                .ok()
                .flatten(),
        );
    }

    // 2. All other approved libraries recorded in the local approved-libraries index (without
    //    opening user-presence credentials).
    for scope in crate::library_switch::approved_source_scopes() {
        if !seen_scopes.insert(Some(scope.clone())) {
            continue;
        }
        let slots =
            credentials::watch_slots_for_scope(Some(&scope)).unwrap_or_else(|_| legacy_slots());
        for slot in std::iter::once(source_consent::CREDENTIAL.to_owned()).chain(slots) {
            push_consent(
                credentials::load_source_for_scope::<Consent>(&slot, Some(&scope))
                    .ok()
                    .flatten(),
            );
        }
    }

    // 3. Any legacy unscoped watched-folder approvals (pre-multi-library installs).
    if seen_scopes.insert(None) {
        let slots = credentials::watch_slots_for_scope(None).unwrap_or_else(|_| legacy_slots());
        for slot in std::iter::once(source_consent::CREDENTIAL.to_owned()).chain(slots) {
            push_consent(
                credentials::load_source_for_scope::<Consent>(&slot, None)
                    .ok()
                    .flatten(),
            );
        }
    }

    // 4. Active session dynamic slots via `credentials::watch_slots()` in case the active
    //    `"connection"` record differs from `saved`.
    if let Ok(slots) = credentials::watch_slots() {
        for slot in std::iter::once(source_consent::CREDENTIAL.to_owned()).chain(slots) {
            push_consent(load(&slot).ok().flatten());
        }
    }

    paths
}

/// FL-1038: every watched folder, read once, without changing what the page shows (a read can
/// outlast a switch to another library).
pub(crate) fn watched(app: &AppHandle, saved: &SavedConnection) -> Vec<Watched> {
    read_known(app, saved)
        .into_iter()
        .map(|known| Watched {
            path: std::fs::canonicalize(&known.path).ok(),
            id: known.id,
            files: known.files.unwrap_or(0),
        })
        .collect()
}
/// FL-1038: the watched folder at `path`, if there is one.
pub(crate) fn watched_at<'a>(list: &'a [Watched], path: &Path) -> Option<&'a Watched> {
    let wanted = std::fs::canonicalize(path).ok()?;
    list.iter()
        .find(|folder| folder.path.as_ref() == Some(&wanted))
}

/// FL-1038: whether any of these watched folders is uploading now.
pub(crate) fn uploading(app: &AppHandle, sources: &[String]) -> bool {
    current(app)
        .iter()
        .any(|folder| folder.status == Status::Uploading && sources.contains(&folder.id))
}

async fn resume(app: &AppHandle, saved: &SavedConnection, slot: &str) -> Result<(), String> {
    let mut consent = load(slot)?.ok_or("source_approval_required")?;
    if !consent.registered {
        consent.register(saved, &credentials::identity()?).await?;
        credentials::save(slot, &consent)?;
    }
    job(app, slot)?
        .resume_watch(app.clone(), crate::import_base(app)?, saved.clone())
        .await
        .map(drop)
}

async fn pause(app: &AppHandle, saved: &SavedConnection, slot: &str) -> Result<(), String> {
    job(app, slot)?
        .pause_watch(&crate::import_base(app)?, saved)
        .await
        .map(drop)
}

fn forget_timed_slot(app: &AppHandle, slot: &str) {
    let watches = app.state::<FolderWatches>();
    let updated = {
        let Ok(mut state) = watches.timed.lock() else {
            return;
        };
        let Some((_, record)) = state.active.as_mut() else {
            return;
        };
        let before = record.slots.len();
        record.slots.retain(|entry| entry != slot);
        if record.slots.len() == before {
            return;
        }
        if record.slots.is_empty() {
            let scope = record.scope.clone();
            state.active = None;
            watches.timed_notify.notify_waiters();
            Err(scope)
        } else {
            Ok(record.clone())
        }
    };
    if let Ok(base) = crate::import_base(app) {
        match updated {
            Ok(record) => {
                let _ = save_timed_pause(&base, &record);
            }
            Err(scope) => {
                let _ = clear_timed_pause(&base, &scope);
            }
        }
    }
}

/// Pause, Resume or Try Again for one folder.
#[tauri::command]
pub(crate) async fn control_watched_folder(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    slot: String,
    action: String,
) -> Result<Vec<WatchedFolder>, String> {
    with_saved(&window, &state, async |saved| {
        match action.as_str() {
            "pause" => pause(&app, saved, &slot).await?,
            "resume" => resume(&app, saved, &slot).await?,
            _ => return Err("source_control_invalid".into()),
        }
        forget_timed_slot(&app, &slot);
        Ok(listed(&app, saved))
    })
    .await
}

/// Stops watching a folder. Nothing in the library changes. Returns whether the server confirmed.
#[tauri::command]
pub(crate) async fn remove_watched_folder(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    slot: String,
) -> Result<bool, String> {
    with_saved(&window, &state, async |saved| {
        forget_timed_slot(&app, &slot);
        let jobs = job(&app, &slot)?;
        jobs.stop().await;
        let consent = load(&slot);
        if let Ok(base) = crate::import_base(&app) {
            source_import::history::retire(&base, saved, &jobs);
        }
        credentials::delete(&slot)?;
        let _ = credentials::unregister_watch_slot(&slot);
        app.state::<FolderWatches>().remove_job(&slot);
        if slot == source_consent::CREDENTIAL {
            crate::tray::set_import_status(&app, None);
        }
        listed(&app, saved);
        let _ = app.emit_to("main", "photo-import-history", ());
        Ok(match consent {
            Ok(Some(consent)) => match credentials::identity() {
                Ok(identity) => consent.revoke(saved, &identity).await.is_ok(),
                Err(_) => false,
            },
            Ok(None) => true,
            Err(_) => false,
        })
    })
    .await
}

/// The nearest place on this computer that still exists, for a folder whose drive is gone.
fn nearest(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|ancestor| ancestor.is_dir())
        .map(Path::to_path_buf)
}

/// The one fix for a folder that can't be opened: show where it was, or where to give access.
#[tauri::command]
pub(crate) async fn show_watched_folder(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    slot: String,
    access: bool,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    with_saved(&window, &state, async |saved| {
        let known = reload(&app, saved);
        let folder = known
            .iter()
            .find(|folder| folder.slot == slot)
            .ok_or("source_control_invalid")?;
        if access && cfg!(target_os = "macos") {
            return app
                .opener()
                .open_url(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders",
                    None::<&str>,
                )
                .map_err(|_| "source_folder_unavailable".into());
        }
        let place = nearest(Path::new(&folder.path)).ok_or("source_folder_unavailable")?;
        app.opener()
            .open_path(place.to_string_lossy(), None::<&str>)
            .map_err(|_| "source_folder_unavailable".into())
    })
    .await
}

async fn pause_every(app: &AppHandle, saved: &SavedConnection) -> Vec<String> {
    let mut paused = Vec::new();
    for folder in reload(app, saved)
        .into_iter()
        .filter(|folder| !folder.paused)
    {
        if pause(app, saved, &folder.slot).await.is_ok() {
            paused.push(folder.slot);
        }
    }
    paused
}

/// Resumes every paused folder, or only those a timed pause paused.
async fn resume_every(app: &AppHandle, saved: &SavedConnection, only: Option<&[String]>) {
    for folder in reload(app, saved)
        .into_iter()
        .filter(|folder| folder.paused)
    {
        if only.is_none_or(|only| only.iter().any(|slot| slot == &folder.slot)) {
            let _ = resume(app, saved, &folder.slot).await;
        }
    }
}

/// Pause All on the page, and Pause for 1 Hour in the menu / popover (`hour`).
pub(crate) async fn pause_all(app: &AppHandle, hour: bool) -> Result<(), String> {
    let desktop = app.state::<DesktopState>();
    let current = desktop.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let scope = crate::connection::photo_session_scope(saved);
    let base = crate::import_base(app)?;
    if !hour {
        // Clear any persisted 1-hour deadline before pausing folders so a removal failure cannot
        // leave a stale deadline that would later undo the user's indefinite pause.
        clear_timed_pause(&base, &scope)?;
        clear_in_memory_timed_pause(app, Some(&scope));
        let _ = pause_every(app, saved).await;
    } else {
        let newly_paused = pause_every(app, saved).await;
        let mut slots = newly_paused.clone();
        let prior = active_timed_pause(app)
            .filter(|record| record.scope == scope)
            .or_else(|| load_timed_pause(&base, &scope));
        if let Some(existing) = prior.as_ref() {
            for slot in &existing.slots {
                if !slots.contains(slot) {
                    slots.push(slot.clone());
                }
            }
        }
        if slots.is_empty() {
            clear_timed_pause(&base, &scope)?;
            clear_in_memory_timed_pause(app, Some(&scope));
        } else {
            let record = TimedPause {
                resume_at: now_secs().saturating_add(HOUR_SECS),
                scope: scope.clone(),
                slots,
            };
            if let Err(err) = save_timed_pause(&base, &record) {
                // Roll back the slots paused by this call so a failed persistence never silently
                // strands folders paused across a restart. If any rollback fails, keep an in-memory
                // timer so same-session resume still runs, while surfacing the error either way.
                if !newly_paused.is_empty() {
                    resume_every(app, saved, Some(&newly_paused)).await;
                }
                let known = reload(app, saved);
                let stuck: Vec<String> = newly_paused
                    .into_iter()
                    .filter(|slot| {
                        !known
                            .iter()
                            .any(|folder| folder.slot == *slot && !folder.paused)
                    })
                    .collect();
                if !stuck.is_empty() {
                    let mut fallback_slots = stuck;
                    if let Some(existing) = prior {
                        for slot in existing.slots {
                            if !fallback_slots.contains(&slot) {
                                fallback_slots.push(slot);
                            }
                        }
                    }
                    schedule_timed_resume(
                        app,
                        TimedPause {
                            resume_at: record.resume_at,
                            scope: scope.clone(),
                            slots: fallback_slots,
                        },
                    );
                }
                drop(current);
                changed(app);
                return Err(err);
            }
            schedule_timed_resume(app, record);
        }
    }
    let _ = reload(app, saved);
    drop(current);
    changed(app);
    Ok(())
}

pub(crate) async fn resume_all_folders(app: &AppHandle) -> Result<(), String> {
    let desktop = app.state::<DesktopState>();
    let current = desktop.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let scope = crate::connection::photo_session_scope(saved);
    clear_timed_pause_for_scope(app, Some(&scope));
    resume_every(app, saved, None).await;
    let _ = reload(app, saved);
    drop(current);
    changed(app);
    Ok(())
}

/// Pause All, Pause for 1 Hour, Resume All, and Try Now (start every folder that isn't paused again, now).
#[tauri::command]
pub(crate) async fn control_all_folders(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    action: String,
) -> Result<Vec<WatchedFolder>, String> {
    crate::require_local(&window)?;
    match action.as_str() {
        "pause" => pause_all(&app, false).await?,
        "pause-hour" => pause_all(&app, true).await?,
        "resume" => resume_all_folders(&app).await?,
        "try" => {
            let current = state.0.lock().await;
            let saved = current.as_ref().ok_or("sign_in_required")?;
            resume_all(&app, saved, false).await;
        }
        _ => return Err("source_control_invalid".into()),
    }
    with_saved(&window, &state, async |saved| Ok(listed(&app, saved))).await
}

#[tauri::command]
pub(crate) async fn folder_options(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<Options, String> {
    crate::require_local(&window)?;
    Ok(options(&crate::import_base(&app)?))
}

#[tauri::command]
pub(crate) async fn set_folder_options(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    value: Options,
) -> Result<Options, String> {
    crate::require_local(&window)?;
    let base = crate::import_base(&app)?;
    let before = options(&base);
    std::fs::write(
        base.join(OPTIONS),
        serde_json::to_vec(&value).map_err(|_| "folder_options_unavailable")?,
    )
    .map_err(|_| "folder_options_unavailable")?;
    apply_status_icon(&app, value);
    sync_open_at_login(&app, !current(&app).is_empty());
    if before.metered != value.metered || before.battery != value.battery {
        // Each watcher reads the setting when it starts.
        let current = state.0.lock().await;
        if let Some(saved) = current.as_ref() {
            resume_all(&app, saved, false).await;
        }
    }
    Ok(value)
}

/// FL-1926: Frameleaf opens when the person signs in to this computer while the option is on and
/// a folder is watched, so watching carries on after a restart. Written again only when it changes,
/// so an app that moved is found at its new place.
pub(crate) fn sync_open_at_login(app: &AppHandle, watched: bool) {
    let Ok(base) = crate::import_base(app) else {
        return;
    };
    let on = options(&base).open_at_login && watched;
    if let Err(error) = open_at_login(on) {
        eprintln!("Frameleaf couldn't change opening at sign-in: {error}");
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_or_remove(path: &Path, content: Option<String>) -> std::io::Result<()> {
    match content {
        Some(content) => {
            if std::fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
                return Ok(());
            }
            std::fs::create_dir_all(path.parent().unwrap_or(path))?;
            std::fs::write(path, content)
        }
        None => match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

#[cfg(target_os = "macos")]
fn open_at_login(on: bool) -> std::io::Result<()> {
    let path = crate::computer_backup::home()
        .join("Library/LaunchAgents/app.frameleaf.desktop.open-at-login.plist");
    let content = if on {
        let exe = std::env::current_exe()?;
        // Opened through Launch Services, as a click in the Finder would, when the app is bundled.
        let bundle = exe
            .ancestors()
            .find(|path| path.extension().is_some_and(|extension| extension == "app"));
        Some(login_plist(&match bundle {
            Some(bundle) => vec![
                "/usr/bin/open".into(),
                "-a".into(),
                bundle.to_string_lossy().into_owned(),
            ],
            None => vec![exe.to_string_lossy().into_owned()],
        }))
    } else {
        None
    };
    write_or_remove(&path, content)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn login_plist(arguments: &[String]) -> String {
    let escape = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let arguments: String = arguments
        .iter()
        .map(|argument| format!("<string>{}</string>", escape(argument)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>app.frameleaf.desktop.open-at-login</string>
  <key>ProgramArguments</key>
  <array>{arguments}</array>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
"#
    )
}

#[cfg(target_os = "windows")]
fn open_at_login(on: bool) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ,
    };
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() };
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = wide("Frameleaf");
    let status = if on {
        let value = wide(&format!("\"{}\"", std::env::current_exe()?.display()));
        // SAFETY: every string is NUL-terminated and outlives the call; the size is the value's,
        // in bytes, terminator included.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
            )
        }
    } else {
        // SAFETY: both names are NUL-terminated and outlive the call.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) } {
            2 => 0, // ERROR_FILE_NOT_FOUND: it was never there.
            status => status,
        }
    };
    match status {
        0 => Ok(()),
        status => Err(std::io::Error::from_raw_os_error(status as i32)),
    }
}

#[cfg(target_os = "linux")]
fn open_at_login(on: bool) -> std::io::Result<()> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| crate::computer_backup::home().join(".config"));
    let content = if on {
        // An AppImage runs from a mount that is gone after a restart; it names its own file.
        let exe = std::env::var_os("APPIMAGE")
            .map(std::path::PathBuf::from)
            .map_or_else(std::env::current_exe, Ok)?;
        let exe = exe
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        Some(format!(
            "[Desktop Entry]\nType=Application\nName=Frameleaf\nExec=\"{exe}\"\nX-GNOME-Autostart-enabled=true\n"
        ))
    } else {
        None
    };
    write_or_remove(
        &config.join("autostart/app.frameleaf.desktop.desktop"),
        content,
    )
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
fn open_at_login(_on: bool) -> std::io::Result<()> {
    Ok(())
}

static STATUS_ICON_HIDDEN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn status_icon_hidden() -> bool {
    STATUS_ICON_HIDDEN.load(std::sync::atomic::Ordering::Acquire)
}

/// Shows or hides the menu-bar or tray item, as the person chose.
pub(crate) fn apply_status_icon(app: &AppHandle, value: Options) {
    STATUS_ICON_HIDDEN.store(value.hide_status_icon, std::sync::atomic::Ordering::Release);
    if let Some(tray) = app.tray_by_id("frameleaf") {
        let _ = tray.set_visible(!value.hide_status_icon);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(name: &str) -> Known {
        Known {
            slot: SLOTS[0].into(),
            id: format!("{name}-id"),
            name: name.into(),
            path: format!("/nowhere/{name}"),
            album: None,
            paused: false,
            registered: true,
            files: Some(10),
        }
    }
    fn view(state: &str, code: Option<&str>) -> ImportView {
        ImportView {
            state: state.into(),
            code: code.map(Into::into),
            ..ImportView::default()
        }
    }

    #[test]
    fn each_folder_takes_one_of_the_five_states() {
        let folder = known("Pictures");
        assert_eq!(classify(&folder, None, true), (Status::Watching, None));
        assert_eq!(
            classify(&folder, Some(&view("watching", None)), true),
            (Status::Watching, None)
        );
        assert_eq!(
            classify(&folder, Some(&view("copying", None)), true),
            (Status::Uploading, None)
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("watching", Some("source_upload_interrupted"))),
                true
            ),
            (Status::Waiting, Some(Reason::Server))
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("watching", Some("server_http_503"))),
                true
            ),
            (Status::Waiting, Some(Reason::Server))
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("watching", Some("metered_network"))),
                true
            ),
            (Status::Waiting, Some(Reason::Metered))
        );
        // A drive that is gone, and a folder that is there but can't be opened.
        assert_eq!(
            classify(
                &folder,
                Some(&view("watching", Some("source_root_unavailable"))),
                false
            ),
            (Status::NeedsYou, Some(Reason::Drive))
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("watching", Some("source_root_unavailable"))),
                true
            ),
            (Status::NeedsYou, Some(Reason::Access))
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("needs-attention", Some("source_root_changed"))),
                true
            ),
            (Status::NeedsYou, Some(Reason::Other))
        );
        assert_eq!(
            classify(
                &folder,
                Some(&view("needs-attention", Some("source_revoked"))),
                true
            ),
            (Status::NeedsYou, Some(Reason::Revoked))
        );
        let paused = Known {
            paused: true,
            ..folder.clone()
        };
        assert_eq!(
            classify(&paused, Some(&view("copying", None)), true),
            (Status::Paused, None)
        );
        let unregistered = Known {
            registered: false,
            ..folder
        };
        assert_eq!(
            classify(&unregistered, None, true),
            (Status::NeedsYou, Some(Reason::Unregistered))
        );
    }

    #[test]
    fn a_disconnected_drive_needs_you_while_the_other_folders_keep_watching() {
        let mut drive = known("Camera dumps");
        drive.path = "/Volumes/Archive SSD/Camera dumps".into();
        let list = folders(
            &[known("Pictures"), drive, known("Phone exports")],
            |folder| {
                (folder.name == "Camera dumps")
                    .then(|| view("watching", Some("source_root_unavailable")))
            },
        );
        let states: Vec<_> = list.iter().map(|folder| folder.status).collect();
        assert_eq!(
            states,
            [Status::Watching, Status::NeedsYou, Status::Watching]
        );
        assert_eq!(list[1].drive.as_deref(), Some("Archive SSD"));
        let tray = summary(&list);
        assert_eq!(tray.tone, Tone::Bad);
        assert_eq!(tray.title, "1 folder needs you");
        assert_eq!(tray.sub, "The drive “Archive SSD” isn’t connected");
        assert!(tray.needs_you);
        assert_eq!(
            tray.lines,
            [
                "Pictures — Watching",
                "Camera dumps — Needs you",
                "Phone exports — Watching"
            ]
        );
    }

    #[test]
    fn a_server_that_cant_be_reached_puts_every_watching_folder_in_waiting() {
        let mut paused = known("Phone exports");
        paused.paused = true;
        let list = folders(
            &[known("Pictures"), known("Camera dumps"), paused],
            |folder| {
                (folder.name == "Pictures")
                    .then(|| view("watching", Some("source_upload_interrupted")))
            },
        );
        let states: Vec<_> = list.iter().map(|folder| folder.status).collect();
        assert_eq!(states, [Status::Waiting, Status::Waiting, Status::Paused]);
        let tray = summary(&list);
        assert_eq!(tray.tone, Tone::Quiet);
        assert_eq!(tray.title, "Waiting for your server");
        assert!(!tray.all_paused);
    }

    #[test]
    fn the_menu_summary_covers_every_state() {
        assert_eq!(summary(&[]).title, "No folders yet");
        assert!(summary(&[]).empty);

        let watching = folders(&[known("Pictures"), known("Camera dumps")], |_| None);
        let tray = summary(&watching);
        assert_eq!(
            (tray.tone, tray.title.as_str()),
            (Tone::Clear, "Up to date")
        );
        assert_eq!(tray.sub, "2 folders watched");

        let uploading = folders(&[known("Pictures")], |_| {
            Some(ImportView {
                completed: 340,
                total: 1_212,
                ..view("copying", None)
            })
        });
        let tray = summary(&uploading);
        assert_eq!(tray.tone, Tone::Busy);
        assert_eq!(tray.title, "Uploading 340 of 1,212");
        assert_eq!(tray.sub, "Pictures · 28% done");

        let mut all = [known("Pictures"), known("Camera dumps")];
        for folder in &mut all {
            folder.paused = true;
        }
        let tray = summary(&folders(&all, |_| None));
        assert_eq!(
            (tray.tone, tray.title.as_str()),
            (Tone::Quiet, "Backing up is paused")
        );
        assert!(tray.all_paused);
    }

    #[test]
    fn drive_names_are_the_ones_people_see() {
        assert_eq!(
            drive_name("/Volumes/Archive SSD/Camera dumps").as_deref(),
            Some("Archive SSD")
        );
        assert_eq!(
            drive_name("/media/taylor/CARD/DCIM").as_deref(),
            Some("CARD")
        );
        assert_eq!(drive_name("E:\\Camera dumps").as_deref(), Some("E:"));
        assert_eq!(drive_name("C:\\Users\\Taylor\\Pictures"), None);
        assert_eq!(drive_name("/Users/taylor/Pictures"), None);
        assert_eq!(thousands(1_212), "1,212");
        assert_eq!(thousands(18_402_000), "18,402,000");
        assert_eq!(thousands(12), "12");
    }

    #[test]
    fn options_default_to_waiting_on_metered_connections_and_showing_the_icon() {
        let base = std::env::temp_dir().join(format!("folder-options-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(options(&base), Options::default());
        assert!(!options(&base).metered && !options(&base).hide_status_icon);
        assert!(options(&base).battery && options(&base).open_at_login);
        // A file saved before the battery and sign-in options keeps their defaults.
        std::fs::write(base.join(OPTIONS), br#"{"metered":true}"#).unwrap();
        assert!(options(&base).metered && options(&base).battery && options(&base).open_at_login);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn on_battery_a_watched_folder_waits_below_20_percent_or_when_the_person_said_so() {
        assert_eq!(battery_admission(None, false), Ok(()));
        assert_eq!(battery_admission(Some(20), true), Ok(()));
        assert_eq!(
            battery_admission(Some(19), true).unwrap_err(),
            "source_battery_low"
        );
        assert_eq!(
            battery_admission(Some(90), false).unwrap_err(),
            "source_on_battery"
        );
        for code in ["source_battery_low", "source_on_battery"] {
            assert_eq!(
                classify(
                    &known("Pictures"),
                    Some(&view("watching", Some(code))),
                    true
                ),
                (Status::Waiting, Some(Reason::Battery))
            );
        }
    }

    #[test]
    fn the_sign_in_agent_opens_the_bundle_and_escapes_its_path() {
        let plist = login_plist(&["/usr/bin/open".into(), "-a".into(), "/Apps/A&B.app".into()]);
        assert!(plist.contains(
            "<string>/usr/bin/open</string><string>-a</string><string>/Apps/A&amp;B.app</string>"
        ));
        assert!(plist.contains("<key>RunAtLoad</key><true/>"));
    }

    #[test]
    fn timed_pause_persists_per_library_handles_errors_and_keeps_failed_resumes_retryable() {
        let base =
            std::env::temp_dir().join(format!("folder-timed-pause-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        assert_eq!(load_timed_pause(&base, "scope-library-a"), None);

        let record_a = TimedPause {
            resume_at: 2_000,
            scope: "scope-library-a".into(),
            slots: vec!["photo-folder-watch-2".into(), "photo-folder-watch-9".into()],
        };
        let record_b = TimedPause {
            resume_at: 5_000,
            scope: "scope-library-b".into(),
            slots: vec!["photo-folder-watch-3".into()],
        };
        save_timed_pause(&base, &record_a).unwrap();
        save_timed_pause(&base, &record_b).unwrap();

        // Pausing library B never overwrites library A's schedule, and clearing B preserves A.
        assert_eq!(
            load_timed_pause(&base, "scope-library-a"),
            Some(record_a.clone())
        );
        assert_eq!(
            load_timed_pause(&base, "scope-library-b"),
            Some(record_b.clone())
        );
        clear_timed_pause(&base, "scope-library-b").unwrap();
        assert_eq!(load_timed_pause(&base, "scope-library-b"), None);
        assert_eq!(
            load_timed_pause(&base, "scope-library-a"),
            Some(record_a.clone())
        );

        // Clearing a non-existent record ignores NotFound and succeeds.
        clear_timed_pause(&base, "scope-library-b").unwrap();

        // Clearing an unremovable path (e.g. directory where file expected) surfaces an error.
        let blocked_path = timed_pause_path(&base, "scope-blocked");
        std::fs::create_dir_all(&blocked_path).unwrap();
        assert_eq!(
            clear_timed_pause(&base, "scope-blocked").unwrap_err(),
            "folder_timed_pause_save_failed"
        );
        std::fs::remove_dir_all(&blocked_path).unwrap();

        // Saving into a file-as-directory path surfaces an error instead of succeeding silently.
        let not_a_dir = base.join("not-a-dir");
        std::fs::write(&not_a_dir, b"x").unwrap();
        assert_eq!(
            save_timed_pause(&not_a_dir, &record_a).unwrap_err(),
            "folder_timed_pause_save_failed"
        );

        // Future resume: reschedule for the exact remaining time and drop manually resumed slots.
        let paused_only_first = vec!["photo-folder-watch-2".to_string()];
        assert_eq!(
            evaluate_timed_pause(
                load_timed_pause(&base, "scope-library-a"),
                "scope-library-a",
                &paused_only_first,
                1_400,
            ),
            TimedPauseAction::Schedule {
                record: TimedPause {
                    resume_at: 2_000,
                    scope: "scope-library-a".into(),
                    slots: vec!["photo-folder-watch-2".into()],
                },
                remaining_secs: 600,
            }
        );

        // Expired while closed: automatically resume only affected paused slots.
        let paused_both = vec![
            "photo-folder-watch-2".to_string(),
            "photo-folder-watch-9".to_string(),
            "photo-folder-watch-3".to_string(), // manually paused separately
        ];
        assert_eq!(
            evaluate_timed_pause(
                load_timed_pause(&base, "scope-library-a"),
                "scope-library-a",
                &paused_both,
                2_000,
            ),
            TimedPauseAction::ResumeNow(TimedPause {
                resume_at: 2_000,
                scope: "scope-library-a".into(),
                slots: vec!["photo-folder-watch-2".into(), "photo-folder-watch-9".into()],
            })
        );

        // Failed resume keeps slot retryable when watch_paused stays true or store fails,
        // but drops it once watch_paused is confirmed false (e.g. only start() failed) or gone.
        assert!(slot_pause_cleared(true, || Err("unused".into())));
        assert!(slot_pause_cleared(false, || Ok(Some(false))));
        assert!(slot_pause_cleared(false, || Ok(None)));
        assert!(!slot_pause_cleared(false, || Ok(Some(true))));
        assert!(!slot_pause_cleared(false, || Err(
            "credential_store_locked_or_unavailable".into()
        )));

        // All affected slots manually resumed already: mark stale so the record gets cleared.
        assert_eq!(
            evaluate_timed_pause(
                load_timed_pause(&base, "scope-library-a"),
                "scope-library-a",
                &[],
                1_500,
            ),
            TimedPauseAction::ClearStale
        );

        // Clearing matching scope removes the persisted record cleanly.
        clear_timed_pause_matching(&base, Some("scope-library-a")).unwrap();
        assert_eq!(load_timed_pause(&base, "scope-library-a"), None);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn eta_tracker_waits_for_enough_data_smooths_rate_and_formats_cleanly() {
        let mut tracker = EtaTracker::new(ProgressUnit::Bytes, 0, 100_000_000, 1_000);
        // Too early (only 1s elapsed): omitted.
        assert_eq!(
            tracker.update(ProgressUnit::Bytes, 5_000_000, 100_000_000, 2_000),
            None
        );
        // After 5s total with 25 MB uploaded (5 MB/s): remaining 75 MB -> ~15s.
        let eta = tracker
            .update(ProgressUnit::Bytes, 25_000_000, 100_000_000, 6_000)
            .unwrap();
        assert!((14..=16).contains(&eta), "unexpected eta: {eta}");

        // A brief spike shouldn't make ETA jump wildly due to EMA + run-average smoothing.
        let eta_after_spike = tracker
            .update(ProgressUnit::Bytes, 26_000_000, 100_000_000, 7_000)
            .unwrap();
        assert!(
            (15..=25).contains(&eta_after_spike),
            "smoothed eta should resist wild jitter: {eta_after_spike}"
        );

        // Resumed upload starting mid-way at 50/100 items doesn't count pre-existing 50 items.
        let mut resumed = EtaTracker::new(ProgressUnit::Items, 50, 100, 10_000);
        assert_eq!(resumed.update(ProgressUnit::Items, 51, 100, 12_000), None);
        // 1 item in first 2s (0.5/s), then 4 items in next 3s (1.33/s); smoothed rate ~0.875/s -> ~51s.
        let resumed_eta = resumed
            .update(ProgressUnit::Items, 55, 100, 15_000)
            .unwrap();
        assert!(
            (45..=55).contains(&resumed_eta),
            "resumed eta: {resumed_eta}"
        );

        // Formatting covers sub-minute, minutes, hours, and days.
        assert_eq!(format_eta(12), "< 1 min left");
        assert_eq!(format_eta(59), "< 1 min left");
        assert_eq!(format_eta(60), "~1 min left");
        assert_eq!(format_eta(125), "~2 min left");
        assert_eq!(format_eta(3_600), "~1 hr left");
        assert_eq!(format_eta(5_100), "~1 hr 25 min left");
        assert_eq!(format_eta(7_200), "~2 hrs left");
        assert_eq!(format_eta(90_000), "~1 day left");
        assert_eq!(format_pause_remaining(30), "< 1 min");
        assert_eq!(format_pause_remaining(2_520), "42 min");
        assert_eq!(format_pause_remaining(3_600), "1 hr");
    }

    #[test]
    fn dynamic_slots_lift_the_eight_folder_cap_and_reuse_freed_slots() {
        assert!(is_watch_slot("photo-folder-watch-2"));
        assert!(is_watch_slot("photo-folder-watch-8"));
        assert!(is_watch_slot("photo-folder-watch-9"));
        assert!(is_watch_slot("photo-folder-watch-42"));
        assert!(!is_watch_slot("photo-folder-watch-0"));
        assert!(!is_watch_slot("photo-folder-watch-1"));
        assert!(!is_watch_slot("photo-folder-watch-09"));
        assert!(!is_watch_slot("photo-source-copy"));

        let legacy: Vec<String> = SLOTS.into_iter().map(str::to_owned).collect();
        // When all 7 legacy slots are occupied (or one is corrupted), allocate photo-folder-watch-9.
        let ninth = allocate_watch_slot_with(&legacy, |slot| {
            if slot == "photo-folder-watch-3" {
                Err("credential_record_invalid".into())
            } else if legacy.iter().any(|existing| existing == slot) {
                Ok(Some(()))
            } else {
                Ok(None)
            }
        })
        .unwrap();
        assert_eq!(ninth, "photo-folder-watch-9");

        // Growing past 9 allocates 10, 11, ...
        let mut ten_slots = legacy.clone();
        ten_slots.push("photo-folder-watch-9".into());
        let tenth = allocate_watch_slot_with(&ten_slots, |slot| {
            if ten_slots.iter().any(|existing| existing == slot) {
                Ok(Some(()))
            } else {
                Ok(None)
            }
        })
        .unwrap();
        assert_eq!(tenth, "photo-folder-watch-10");

        // Removing an earlier slot reuses it before allocating a higher number.
        let reused = allocate_watch_slot_with(&ten_slots, |slot| {
            if slot == "photo-folder-watch-4" {
                Ok(None)
            } else if ten_slots.iter().any(|existing| existing == slot) {
                Ok(Some(()))
            } else {
                Ok(None)
            }
        })
        .unwrap();
        assert_eq!(reused, "photo-folder-watch-4");

        // A locked credential store aborts immediately instead of probing forever.
        let locked = allocate_watch_slot_with::<()>(&legacy, |_| {
            Err("credential_store_locked_or_unavailable".into())
        });
        assert_eq!(
            locked.unwrap_err(),
            "credential_store_locked_or_unavailable"
        );

        // Even unbounded corrupted records stop cleanly after the probe limit.
        let corrupt =
            allocate_watch_slot_with::<()>(&legacy, |_| Err("credential_record_invalid".into()));
        assert_eq!(corrupt.unwrap_err(), "credential_record_invalid");
    }

    #[test]
    fn popover_folders_reports_progress_eta_and_timed_pause() {
        let mut list = folders(&[known("Pictures"), known("Archive")], |folder| {
            (folder.name == "Pictures").then(|| ImportView {
                completed: 340,
                total: 1_212,
                logical_bytes: 1_000_000,
                completed_bytes: 280_000,
                ..view("copying", None)
            })
        });
        list[0].eta_seconds = Some(125);
        list[0].eta_text = Some(format_eta(125));
        let pop = build_popover_folders(&list, None);
        assert_eq!(pop.tone, "busy");
        assert_eq!(pop.title, "Uploading 340 of 1,212");
        assert_eq!(pop.sub, "Pictures · 28% done · ~2 min left");
        assert_eq!(pop.total_count, 2);
        assert_eq!(pop.uploading_count, 1);
        assert!(!pop.all_paused);
        assert_eq!(pop.rows[0].percent, 28);
        assert_eq!(pop.rows[0].completed_bytes, 280_000);
        assert_eq!(pop.rows[0].total_bytes, 1_000_000);
        assert_eq!(pop.rows[0].eta_text.as_deref(), Some("~2 min left"));

        let mut paused = [known("Pictures")];
        paused[0].paused = true;
        let pop_paused = build_popover_folders(&folders(&paused, |_| None), Some(2_520));
        assert!(pop_paused.all_paused);
        assert_eq!(pop_paused.timed_pause_remaining_secs, Some(2_520));
        assert_eq!(pop_paused.sub, "Resumes in 42 min");
    }
}

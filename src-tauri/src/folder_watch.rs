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
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

/// Approvals for the watched folders after the first.
/// ponytail: eight folders in all under fixed credential names; add names if people need more.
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
const HOUR_MS: u64 = 3_600_000;

pub(crate) struct FolderWatches {
    jobs: Vec<SourceJobs>,
    /// What each watched folder is, so progress updates never read the credential store.
    known: Mutex<Vec<Known>>,
    /// Folders "Pause for 1 Hour" paused, the library scope they belong to, and when they resume.
    timed: Mutex<Option<(u64, String, Vec<&'static str>)>>,
}
impl FolderWatches {
    pub(crate) fn live(&self) -> Option<ImportView> {
        let mut fallback = None;
        for job in &self.jobs {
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
        Self {
            jobs: SLOTS
                .iter()
                .map(|slot| SourceJobs::with_credential(slot))
                .collect(),
            known: Default::default(),
            timed: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Known {
    slot: &'static str,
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
    slot: &'static str,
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
                slot: known.slot,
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

pub(crate) fn summary(folders: &[WatchedFolder]) -> Summary {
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
        (
            Tone::Busy,
            format!("Uploading {} of {}", thousands(done), thousands(total)),
            format!("{} · {percent}% done", folder.name),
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
        (
            Tone::Quiet,
            "Backing up is paused".to_string(),
            "New photos are noted and wait until you resume".to_string(),
        )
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

// ------------------------------------------------------------------------------- jobs

/// Every folder job: the first (which may also be a one-time copy) and the watched folders.
pub(crate) fn all(app: &AppHandle) -> Vec<&SourceJobs> {
    let mut all = vec![app.state::<SourceJobs>().inner()];
    all.extend(app.state::<FolderWatches>().inner().jobs.iter());
    all
}

fn job<'a>(app: &'a AppHandle, slot: &str) -> Result<&'a SourceJobs, String> {
    all(app)
        .into_iter()
        .find(|job| job.credential() == slot)
        .ok_or_else(|| "source_control_invalid".into())
}

/// Stops the watched folders after the first (the first is stopped where it always was).
/// `keep_pause`: Pause for 1 Hour goes on, for the same sign-in at another address.
pub(crate) async fn stop_watches(app: &AppHandle, keep_pause: bool) {
    if !keep_pause {
        if let Ok(mut timed) = app.state::<FolderWatches>().timed.lock() {
            *timed = None;
        }
    }
    for job in &app.state::<FolderWatches>().jobs {
        job.stop().await;
    }
}
pub(crate) async fn park_watches(app: &AppHandle) {
    // Keep `timed` intact across `park_watches`: it is already bound to `photo_session_scope`
    // so it cannot resume a different library, while preserving "Pause for 1 Hour" if library
    // activation fails and rolls back.
    for job in &app.state::<FolderWatches>().jobs {
        job.park().await;
    }
    if let Ok(mut known) = app.state::<FolderWatches>().known.lock() {
        known.clear();
    }
    changed(app);
}
/// A watched folder after the first is watching or uploading.
pub(crate) fn watches_active(app: &AppHandle) -> (bool, bool) {
    let jobs = &app.state::<FolderWatches>().jobs;
    (
        jobs.iter().any(SourceJobs::watching),
        jobs.iter().any(SourceJobs::copying),
    )
}

fn load(slot: &str) -> Result<Option<Consent>, String> {
    credentials::load::<Consent>(slot)
}

/// Reads every watched folder's approval once and keeps what the page and menu show.
fn reload(app: &AppHandle, saved: &SavedConnection) -> Vec<Known> {
    let known = read_known(app, saved);
    if let Ok(mut slot) = app.state::<FolderWatches>().known.lock() {
        *slot = known.clone();
    }
    known
}
/// Every watched folder's approval, without changing what the page and menu show.
fn read_known(app: &AppHandle, saved: &SavedConnection) -> Vec<Known> {
    let identity = credentials::identity().ok();
    let base = crate::import_base(app).ok();
    let known: Vec<Known> = std::iter::once(source_consent::CREDENTIAL)
        .chain(SLOTS)
        .filter_map(|slot| {
            let consent = load(slot).ok()??;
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
        .collect();
    known
}

fn current(app: &AppHandle) -> Vec<WatchedFolder> {
    let known = app
        .state::<FolderWatches>()
        .known
        .lock()
        .map(|known| known.clone())
        .unwrap_or_default();
    folders(&known, |known| {
        job(app, known.slot)
            .ok()?
            .live()
            .filter(|view| view.source_id == known.id)
    })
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
    crate::tray::set_folders(app, &summary(&list));
    let _ = app.emit_to("main", "folder-watch", &list);
}

/// At sign-in and launch: start every watched folder that isn't paused.
pub(crate) async fn resume_all(app: &AppHandle, saved: &SavedConnection, checking: bool) {
    let known = reload(app, saved);
    let Ok(base) = crate::import_base(app) else {
        return;
    };
    for folder in known
        .iter()
        .filter(|folder| folder.registered && !folder.paused)
    {
        let Ok(job) = job(app, folder.slot) else {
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
    // A record that can't be read is never overwritten.
    let slot = SLOTS
        .into_iter()
        .find(|slot| matches!(load(slot), Ok(None)))
        .ok_or("folder_watch_limit")?;
    let destination = import_album::approve(saved, album).await?;
    let existing_paths: Vec<String> = std::iter::once(source_consent::CREDENTIAL)
        .chain(SLOTS)
        .filter_map(|s| load(s).ok().flatten())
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
            credentials::save(slot, value)
        },
    )?;
    consent.catalog = catalog;
    // Saved before registering: a server that can't be reached leaves a folder that says so.
    let registered = consent.register(saved, &identity).await;
    credentials::save(slot, &consent)?;
    if registered.is_ok() {
        job(app, slot)?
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
            let mut consent = load(known.slot)?.ok_or("source_approval_required")?;
            registered = consent.register(saved, &credentials::identity()?).await;
            if registered.is_ok() {
                credentials::save(known.slot, &consent)?;
                if !known.paused {
                    job(app, known.slot)?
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
    if let Ok(mut timed) = app.state::<FolderWatches>().timed.lock() {
        if let Some((_, _, slots)) = timed.as_mut() {
            slots.retain(|entry| *entry != slot);
            if slots.is_empty() {
                *timed = None;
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
            source_import::history::retire(&base, saved, jobs);
        }
        credentials::delete(&slot)?;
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

async fn pause_every(app: &AppHandle, saved: &SavedConnection) -> Vec<&'static str> {
    let mut paused = Vec::new();
    for folder in reload(app, saved)
        .into_iter()
        .filter(|folder| !folder.paused)
    {
        if pause(app, saved, folder.slot).await.is_ok() {
            paused.push(folder.slot);
        }
    }
    paused
}

/// Resumes every paused folder, or only those a timed pause paused.
async fn resume_every(app: &AppHandle, saved: &SavedConnection, only: Option<&[&str]>) {
    for folder in reload(app, saved)
        .into_iter()
        .filter(|folder| folder.paused)
    {
        if only.is_none_or(|only| only.contains(&folder.slot)) {
            let _ = resume(app, saved, folder.slot).await;
        }
    }
}

/// Pause All on the page, and Pause for 1 Hour in the menu (`hour`).
pub(crate) async fn pause_all(app: &AppHandle, hour: bool) -> Result<(), String> {
    let desktop = app.state::<DesktopState>();
    let current = desktop.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    let scope = crate::connection::photo_session_scope(saved);
    let paused = pause_every(app, saved).await;
    let watches = app.state::<FolderWatches>();
    let until = crate::worker_control::now().saturating_add(HOUR_MS);
    if let Ok(mut timed) = watches.timed.lock() {
        *timed = hour.then_some((until, scope.clone(), paused));
    }
    drop(current);
    changed(app);
    if hour {
        // ponytail: the timer lives in memory; after a restart the folders stay paused until
        // Resume. Persist `until` if that turns out to surprise people.
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(HOUR_MS)).await;
            let (expected_scope, slots) = {
                let watches = app.state::<FolderWatches>();
                let Ok(mut timed) = watches.timed.lock() else {
                    return;
                };
                match timed.take() {
                    Some((due, saved_scope, slots)) if due == until => (saved_scope, slots),
                    other => {
                        *timed = other;
                        return;
                    }
                }
            };
            let desktop = app.state::<DesktopState>();
            let current = desktop.0.lock().await;
            if let Some(saved) = current.as_ref() {
                if crate::connection::photo_session_scope(saved) == expected_scope {
                    resume_every(&app, saved, Some(&slots)).await;
                }
            }
            drop(current);
            changed(&app);
        });
    }
    Ok(())
}

pub(crate) async fn resume_all_folders(app: &AppHandle) -> Result<(), String> {
    let desktop = app.state::<DesktopState>();
    let current = desktop.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    if let Ok(mut timed) = app.state::<FolderWatches>().timed.lock() {
        *timed = None;
    }
    resume_every(app, saved, None).await;
    drop(current);
    changed(app);
    Ok(())
}

/// Pause All, Resume All, and Try Now (start every folder that isn't paused again, now).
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
            slot: SLOTS[0],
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
}

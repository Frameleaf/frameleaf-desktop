//! FD-77: Computer backup. This computer's own folders (Documents, Desktop and Downloads by default; the
//! photo library is left out because Cloud Backup already has it) go to Frameleaf Cloud through the backup
//! engine (`frameleaf-backup-core`, FD-75) as a `frameleaf-repository/1` repository in the computer's own
//! bucket (FC-288). The repository key is the recovery key: made here, kept in the OS credential store,
//! never sent to Cloud (except locked with a passphrase, when the person asks).
//!
//! Every backup runs in the background agent (`frameleaf-desktop --computer-backup`), which the OS starts
//! every 15 minutes whether or not the app is open; Back Up Now starts the same agent at once. The agent
//! writes its progress to `state.json` and stops when `stop` appears, so the window only reads and asks.

use crate::computer_backup_cloud::{self as cloud, Cloud, Grant, Link, Refusal};
use frameleaf_backup_core::{
    self as engine,
    s3::{S3Credentials, S3Options, S3Store},
    snapshot_record::{
        public_jwk, sign_snapshot_descriptor, snapshot_signature_holds, Manifest,
        SnapshotDescriptor, SnapshotSignature,
    },
    BackupOptions, Repository, RetentionPolicy, Source, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const LINK_CREDENTIAL: &str = "computer-backup-link";
pub(crate) const KEY_CREDENTIAL: &str = "computer-backup-key";
pub const AGENT_FLAG: &str = "--computer-backup";

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn iso_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

// ---------------------------------------------------------------- where things are kept

/// `<app local data>/computer-backup`, found without Tauri so the agent can use it. A development build
/// may put it elsewhere (`FRAMELEAF_COMPUTER_BACKUP_DIR`), as the end-to-end test does.
pub(crate) fn data_dir() -> PathBuf {
    if let Some(dir) =
        std::env::var_os("FRAMELEAF_COMPUTER_BACKUP_DIR").filter(|_| cfg!(debug_assertions))
    {
        return PathBuf::from(dir);
    }
    let base = if cfg!(target_os = "macos") {
        home().join("Library/Application Support")
    } else if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(home)
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".local/share"))
    };
    base.join("app.frameleaf.desktop").join("computer-backup")
}

pub(crate) fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default()
}

fn read_json<T: for<'a> Deserialize<'a> + Default>(path: &Path) -> T {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Written whole to a temporary file first, so a reader never sees half of it.
fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    fs::create_dir_all(path.parent().unwrap_or(Path::new(".")))
        .map_err(|_| "computer_backup_storage_failed")?;
    // The window and the backup agent both write these files: a temporary file of this
    // process's own, so neither can publish half of the other's.
    static WRITES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let temporary = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let written = fs::File::create(&temporary)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(&serde_json::to_vec_pretty(value).expect("JSON"))?;
            file.sync_all()
        })
        .and_then(|_| fs::rename(&temporary, path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.map_err(|_| "computer_backup_storage_failed".into())
}

// ---------------------------------------------------------------- settings (the person's choices)

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Folder {
    pub id: String,
    /// The folder's name at the top of every backup. Unique.
    pub name: String,
    pub path: String,
    pub on: bool,
    #[serde(default)]
    pub photos: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Schedule {
    /// `hour` or `day`.
    pub every: String,
    /// Minutes after local midnight, for `day`.
    pub at: u32,
    /// Minutes after local midnight a running backup stops by, or None.
    pub stop_by: Option<u32>,
    /// Mbit/s, or None for no limit.
    pub limit_mbps: Option<u32>,
    pub wait_on_battery: bool,
    /// `recommended`, `30d`, `1y` or `forever`.
    pub keep: String,
}

impl Default for Schedule {
    fn default() -> Self {
        Schedule {
            every: "day".into(),
            at: 120,
            stop_by: Some(420),
            limit_mbps: None,
            wait_on_battery: true,
            keep: "recommended".into(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Settings {
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub schedule: Schedule,
    /// Set-up finished and backups are on.
    #[serde(default)]
    pub enabled: bool,
    pub key_saved_at: Option<String>,
    #[serde(default)]
    pub locked_copy: bool,
    /// Whether the account has a Cloud plan, once Cloud said so.
    pub plan: Option<bool>,
    /// Every name a backup ever used, and where it came from, so a restore can put it back.
    #[serde(default)]
    pub places: Vec<(String, String)>,
    /// Another computer's backups being brought here.
    #[serde(default)]
    pub restoring: Option<Restoring>,
    /// Cloud takes no backup before this (milliseconds): it ends the older computer's access first.
    #[serde(default)]
    pub writes_from: Option<i64>,
    /// These backups were begun on another computer.
    #[serde(default)]
    pub took_over: bool,
}

impl Settings {
    /// Where restored folders go back to. What another computer's backups call a photo library is never
    /// this one's.
    pub(crate) fn homes(&self) -> (Vec<Folder>, Vec<(String, String)>) {
        let (mut folders, mut places) = (self.folders.clone(), self.places.clone());
        if self.took_over {
            let photos = |path: &str| folders.iter().any(|f| f.photos && f.path == path);
            places.retain(|(_, path)| !photos(path));
            folders.retain(|folder| !folder.photos);
        }
        (folders, places)
    }
}

/// How far bringing another computer's backups here has got (`computer_backup_takeover`).
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Restoring {
    /// The computer asked for, until the owner answers.
    pub asked: Option<Asked>,
    /// How the last request ended, if not with an approval: `denied`, `expired` or `cancelled`.
    pub ended: Option<String>,
    /// The older computer's name, once its backups are this computer's.
    pub taken: Option<String>,
    /// Its recovery key opened them.
    pub opened: bool,
}

impl Restoring {
    /// The backups are here and locked: only the older computer's key belongs to them.
    pub(crate) fn locked(&self) -> bool {
        self.taken.is_some() && !self.opened
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Asked {
    pub instance_id: String,
    pub name: String,
    pub takeover_id: Option<String>,
}

pub(crate) fn settings_path() -> PathBuf {
    data_dir().join("settings.json")
}

static SETTINGS_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn load_settings() -> Settings {
    let mut settings: Settings = read_json(&settings_path());
    if settings.folders.is_empty() {
        settings.folders = default_folders();
    }
    settings
}

#[cfg(test)]
pub(crate) fn save_settings(settings: &Settings) -> Result<(), String> {
    let _guard = SETTINGS_LOCK.lock();
    let _ = fs::create_dir_all(data_dir());
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(settings_path().with_extension("lock"))
        .ok();
    let _held = lock.as_ref().map(|file| file.lock());
    write_json(&settings_path(), settings)
}

pub(crate) fn update_settings(change: impl FnOnce(&mut Settings)) -> Result<Settings, String> {
    try_update_settings(|settings| {
        change(settings);
        Ok(())
    })
}

pub(crate) fn try_update_settings(
    change: impl FnOnce(&mut Settings) -> Result<(), String>,
) -> Result<Settings, String> {
    let _guard = SETTINGS_LOCK.lock();
    let _ = fs::create_dir_all(data_dir());
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(settings_path().with_extension("lock"))
        .ok();
    let _held = lock.as_ref().map(|file| file.lock());
    let mut settings = load_settings();
    change(&mut settings)?;
    write_json(&settings_path(), &settings)?;
    Ok(settings)
}

/// Documents, Desktop and Downloads on; the photo library found and left out.
pub(crate) fn default_folders() -> Vec<Folder> {
    let home = home();
    let mut folders: Vec<Folder> = ["Documents", "Desktop", "Downloads"]
        .into_iter()
        .map(|name| Folder {
            id: name.to_lowercase(),
            name: name.into(),
            path: home.join(name).to_string_lossy().into_owned(),
            on: true,
            photos: false,
        })
        .collect();
    let (name, photos) = if cfg!(target_os = "macos") {
        (
            "Photos Library",
            home.join("Pictures/Photos Library.photoslibrary"),
        )
    } else {
        ("Pictures", home.join("Pictures"))
    };
    if photos.exists() {
        folders.push(Folder {
            id: "pictures".into(),
            name: name.into(),
            path: photos.to_string_lossy().into_owned(),
            on: false,
            photos: true,
        });
    }
    folders
}

/// Another folder the person chose. Its name is unique among the folders backed up.
pub(crate) fn add_folder(settings: &mut Settings, path: &Path) -> Result<(), String> {
    let base = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "Folder".into());
    let path_text = path.to_string_lossy().into_owned();
    if let Some(existing) = settings
        .folders
        .iter_mut()
        .find(|folder| folder.path == path_text)
    {
        existing.on = true;
        return Ok(());
    }
    let mut name = base.clone();
    let mut n = 2;
    while settings.folders.iter().any(|folder| folder.name == name) {
        name = format!("{base} {n}");
        n += 1;
    }
    settings.folders.push(Folder {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        path: path_text,
        on: true,
        photos: false,
    });
    Ok(())
}

// ---------------------------------------------------------------- state (what the agent did)

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Running {
    pub started_at: i64,
    pub files: u64,
    pub bytes: u64,
    pub total_files: u64,
    pub total_bytes: u64,
    pub stored_bytes: u64,
    pub heartbeat: i64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunRecord {
    pub at: i64,
    /// `backup`, `restore` or `failed`.
    pub kind: String,
    pub ok: bool,
    pub files: u64,
    pub bytes: u64,
    pub took_ms: i64,
    pub problem: Option<String>,
    /// For a restore: the backup's time, and whether it went back where it was.
    pub from: Option<String>,
    pub original: Option<bool>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Sizes {
    pub files: u64,
    pub bytes: u64,
}

/// A chosen folder that the last backup does not hold as it is now.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PartialFolder {
    pub name: String,
    /// `missing` (not there) or `unread`: its last copy was kept. `lost`: some of it is only in earlier backups.
    /// `never`: it could not be read and this backup has no copy of it.
    pub why: String,
}

type Mounts = std::collections::BTreeMap<String, PathBuf>;

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct State {
    pub running: Option<Running>,
    #[serde(default)]
    pub runs: Vec<RunRecord>,
    pub last_attempt: Option<i64>,
    /// When a run that failed is tried again, without waiting for the schedule's next time. Set when a run
    /// starts, for one that never gets to say how it ended.
    pub retry_at: Option<i64>,
    /// Runs since the last scheduled one that have not ended well, the one going now among them.
    #[serde(default)]
    pub failures: u32,
    pub last_success: Option<i64>,
    pub last_prune: Option<i64>,
    pub problem: Option<String>,
    /// What `computer_backup_partial` is about.
    #[serde(default)]
    pub partial: Vec<PartialFolder>,
    #[serde(default)]
    pub offline: bool,
    /// Bytes: this computer's bucket, the account's total and the plan's allowance.
    pub usage: Option<(u64, u64, u64)>,
    /// `holdUntil` of a held purge.
    pub purge: Option<String>,
    /// By folder name, from the newest backup.
    #[serde(default)]
    pub sizes: std::collections::BTreeMap<String, Sizes>,
    /// The run lease of a run that stopped without giving it back, resumed by the next run.
    pub lease: Option<String>,
    #[serde(default)]
    pub skipped: u64,
    /// The chosen folders that were where a disk is mounted when they were last backed up, and where that
    /// really was.
    #[serde(default)]
    pub mounted: Mounts,
}

pub(crate) fn state_path() -> PathBuf {
    data_dir().join("state.json")
}

static STATE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn load_state() -> State {
    read_json(&state_path())
}

pub(crate) fn update_state(change: impl FnOnce(&mut State)) -> State {
    let _guard = STATE_LOCK.lock();
    let _ = fs::create_dir_all(data_dir());
    // The backup agent is another process writing the same file: one read-change-write at a
    // time across both. The system frees the lock if its holder dies; without one, carry on.
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state_path().with_extension("lock"))
        .ok();
    let _held = lock.as_ref().map(|file| file.lock());
    let mut state = load_state();
    change(&mut state);
    let _ = write_json(&state_path(), &state);
    state
}

pub(crate) fn record(state: &mut State, run: RunRecord) {
    state.runs.insert(0, run);
    state.runs.truncate(20);
}

/// A folder that was turned off starts over when it is turned on: what is there then is what it is.
pub(crate) fn forget_mounts(state: &mut State, settings: &Settings) {
    state.mounted.retain(|path, _| {
        let mut folders = settings.folders.iter();
        folders.any(|folder| folder.on && &folder.path == path)
    });
}

/// A run that failed as the one before it did takes that one's place, so trying again does not push the
/// backups out of the list.
fn record_failure(state: &mut State, run: RunRecord) {
    if state.runs.first().is_some_and(|last| {
        last.kind == run.kind
            && !last.ok
            && last.problem == run.problem
            && (last.files, last.bytes) == (0, 0)
    }) {
        state.runs.remove(0);
    }
    record(state, run);
}

// ---------------------------------------------------------------- what is only in earlier backups

/// Paths that earlier backups hold and the newest does not, from the top of the backup. Kept apart from
/// `state.json`, which the window writes too.
type Lost = BTreeSet<Vec<String>>;

fn lost_path() -> PathBuf {
    data_dir().join("lost.json")
}

pub(crate) fn forget_lost() {
    let _ = fs::remove_file(lost_path());
}

/// What is noted in `file`, or None when it can't be read.
fn noted(file: &Path) -> Option<Lost> {
    match fs::read(file) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(Lost::new()),
        noted => serde_json::from_slice(&noted.ok()?).ok(),
    }
}

/// A note that can't be read may have named anything that is backed up.
fn read_lost(file: &Path, settings: &Settings) -> Lost {
    noted(file).unwrap_or_else(|| {
        let on = settings.folders.iter().filter(|folder| folder.on);
        on.map(|folder| vec![folder.name.clone()]).collect()
    })
}

/// On the disk itself before it returns, so nothing that happens next can forget it. Where there is no room
/// to write, a note that can't be read is left, which needs none.
fn note_lost(file: &Path, lost: &Lost) -> io::Result<()> {
    // Very many are noted as the chosen folders they are in.
    let lost: Lost = if lost.len() > 500 {
        lost.iter()
            .map(|path| path.iter().take(1).cloned().collect())
            .collect()
    } else {
        lost.clone()
    };
    if noted(file).as_ref() == Some(&lost) {
        return Ok(());
    }
    let write = || -> io::Result<()> {
        let temporary = file.with_extension("tmp");
        let mut writing = fs::File::create(&temporary)?;
        io::Write::write_all(&mut writing, &serde_json::to_vec(&lost)?)?;
        writing.sync_all()?;
        drop(writing);
        fs::rename(&temporary, file)?;
        #[cfg(unix)]
        fs::File::open(file.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(())
    };
    write().or_else(|_| fs::File::create(file)?.sync_all())
}

/// Notes `lost` for a run, unless the computer was disconnected meanwhile: those backups are no longer its own.
fn note_while_linked(file: &Path, lost: &Lost, linked: impl Fn() -> bool) -> engine::Result<()> {
    note_lost(file, lost)?;
    if linked() {
        return Ok(());
    }
    let _ = fs::remove_file(file);
    Err(engine::Error::Stopped)
}

/// Of `lost`, what is not backed up again. While its folder, or one above it, is not read (`chosen`: the
/// folders that were looked at) nothing is known. Otherwise what was not read and is not `stored` is still
/// lost, at that path or below it; the rest is backed up again, or was deleted. A folder that was turned off
/// is no longer waited for.
fn still_lost(
    lost: Lost,
    settings: &Settings,
    chosen: &[&Folder],
    problems: &[engine::BackupProblem],
    stored: impl Fn(&[String]) -> bool,
) -> Lost {
    let unread = || problems.iter().filter(|problem| problem.unread);
    let mut still = Lost::new();
    for path in lost {
        let Some(top) = path.first() else { continue };
        let mut folders = settings.folders.iter();
        if !folders.any(|folder| folder.on && &folder.name == top) {
            continue;
        }
        if chosen.iter().all(|folder| &folder.name != top)
            || unread().any(|problem| path.starts_with(&problem.path))
        {
            still.insert(path);
            continue;
        }
        let below = unread().filter(|problem| problem.path.starts_with(&path));
        still.extend(
            below
                .filter(|problem| !stored(&problem.path))
                .map(|problem| problem.path.clone()),
        );
    }
    still
}

fn stop_path() -> PathBuf {
    data_dir().join("stop")
}

pub(crate) fn ask_stop() {
    let _ = fs::create_dir_all(data_dir());
    let _ = fs::write(stop_path(), b"");
}

/// A run is going if its heartbeat is under two minutes old (a crashed agent's is not).
pub(crate) fn is_running(state: &State) -> bool {
    state
        .running
        .as_ref()
        .is_some_and(|run| now_ms() - run.heartbeat < 120_000)
}

// ---------------------------------------------------------------- keys

#[derive(Serialize, Deserialize)]
pub(crate) struct SavedKey {
    pub code: String,
}

pub(crate) fn recovery_key() -> Result<Option<[u8; 32]>, String> {
    Ok(crate::credentials::load::<SavedKey>(KEY_CREDENTIAL)?
        .and_then(|saved| engine::parse_recovery_code(&saved.code)))
}

/// The recovery key, made the first time it is asked for.
pub(crate) fn ensure_recovery_key() -> Result<String, String> {
    if load_settings().restoring.is_some_and(|r| r.locked()) {
        return Err("computer_backup_key_missing".into());
    }
    if let Some(saved) = crate::credentials::load::<SavedKey>(KEY_CREDENTIAL)? {
        return Ok(saved.code);
    }
    let mut key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
    let code = engine::recovery_code(&key);
    crate::credentials::save(KEY_CREDENTIAL, &SavedKey { code: code.clone() })?;
    Ok(code)
}

pub(crate) fn link() -> Result<Option<Link>, String> {
    crate::credentials::load::<Link>(LINK_CREDENTIAL)
}

// ---------------------------------------------------------------- storage through Cloud

/// Where this computer's repository lives in its bucket: its vault is its instance id.
pub(crate) fn prefix(link: &Link) -> String {
    format!("r/v1/{}/", link.instance_id)
}

/// A store whose credentials come from Cloud and are renewed before `refreshAfterSec`, or when the
/// provider says they expired.
pub(crate) fn store(
    cloud: Arc<Cloud>,
    operation: &'static str,
    lease: Option<String>,
    limit: Option<u64>,
) -> Result<(S3Store, bool), Refusal> {
    store_cancelable(cloud, operation, lease, limit, None)
}

pub(crate) fn store_cancelable(
    cloud: Arc<Cloud>,
    operation: &'static str,
    lease: Option<String>,
    limit: Option<u64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(S3Store, bool), Refusal> {
    let first = cloud.grant(operation, lease.as_deref())?;
    let at = prefix(&cloud.link);
    let read_only = first.read_only;
    let held: Arc<Mutex<(Grant, Instant)>> = Arc::new(Mutex::new((first.clone(), Instant::now())));
    let credentials = Box::new(move |expired: bool| {
        let mut held = held
            .lock()
            .map_err(|_| engine::Error::Invalid("lock".into()))?;
        if expired || held.1.elapsed() >= held.0.refresh_after {
            let next = cloud
                .rotate(operation, lease.as_deref())
                .map_err(credentials_refused)?;
            *held = (next, Instant::now());
        }
        Ok(S3Credentials {
            access_key_id: held.0.access_key_id.clone(),
            secret_access_key: held.0.secret_access_key.clone(),
            session_token: Some(held.0.session_token.clone()),
        })
    });
    let mut options = S3Options::new(&first.endpoint, &first.region, &first.bucket, credentials);
    options.prefix = at;
    options.cancel = cancel;
    if let Some(limit) = limit {
        options.upload_limit = Some(Arc::new(move || Some(limit)));
    }
    let store = S3Store::new(options).map_err(|_| Refusal {
        status: 0,
        code: "computer_backup_storage_failed".into(),
    })?;
    Ok((store, read_only))
}

/// Cloud gave no credentials. No status means it didn't answer, as it does for storage.
fn credentials_refused(refusal: Refusal) -> engine::Error {
    engine::Error::S3 {
        message: refusal.code(),
        status: (refusal.status != 0).then_some(refusal.status),
        code: Some(refusal.code()),
    }
}

fn engine_code(error: &engine::Error) -> String {
    match error {
        engine::Error::Stopped => "computer_backup_stopped".into(),
        engine::Error::Unseal => "computer_backup_key_wrong".into(),
        engine::Error::S3 {
            code: Some(code), ..
        } if code.starts_with("computer_backup") || code.contains('-') => code.clone(),
        engine::Error::S3 { status: None, .. } => cloud::UNREACHABLE.into(),
        engine::Error::S3 { .. } => "computer_backup_storage_failed".into(),
        _ => "computer_backup_failed".into(),
    }
}

pub(crate) fn open_repository(
    store: impl Store + 'static,
    key: &[u8; 32],
    create: bool,
) -> Result<Repository, String> {
    let store: Arc<dyn Store> = Arc::new(store);
    let empty = store
        .list("config")
        .map_err(|e| engine_code(&e))?
        .is_empty();
    if empty && create {
        Repository::init(store, key, Some("1"), None).map_err(|e| engine_code(&e))
    } else if empty {
        Err("computer_backup_nothing_yet".into())
    } else {
        Repository::open(store, key).map_err(|e| engine_code(&e))
    }
}

// ---------------------------------------------------------------- when to run

/// Whether a scheduled backup is due at `now_local` (minutes after local midnight, and the local day number).
pub(crate) fn due(
    schedule: &Schedule,
    last_attempt_ms: Option<i64>,
    now_ms: i64,
    offset_ms: i64,
) -> bool {
    let Some(last) = last_attempt_ms else {
        return true;
    };
    if schedule.every == "hour" {
        return now_ms - last >= 3_600_000;
    }
    let local = now_ms + offset_ms;
    let today_at = local - local.rem_euclid(86_400_000) + i64::from(schedule.at) * 60_000;
    let slot = if local >= today_at {
        today_at
    } else {
        today_at - 86_400_000
    };
    last + offset_ms < slot
}

/// The agent's next check.
const CHECK: i64 = 15 * 60_000;

const RETRY_AFTER: [i64; 2] = [3_600_000, 4 * 3_600_000];

/// Failures that stay until the person, or Cloud, changes something: the schedule's next time is soon enough.
const LASTING: [&str; 14] = [
    "entitlement-missing",
    "grant-revoked",
    "backup-read-only",
    "backup-protocol-required",
    "instance_revoked",
    "key_retired",
    "clone_suspected",
    "computer_backup_read_only",
    "computer_backup_not_connected",
    "computer_backup_key_missing",
    "computer_backup_key_wrong",
    "computer_backup_key_damaged",
    "computer_backup_cloud_too_old",
    "computer_backup_storage_unsafe",
];

fn retry_at(failures: u32, now_ms: i64) -> Option<i64> {
    let after = RETRY_AFTER.get((failures as usize).checked_sub(1)?)?;
    Some(now_ms + after)
}

/// Whether a failed run's time to be tried again has come. One further off than any wait is from a clock
/// that was wrong.
fn retry_due(state: &State, now_ms: i64) -> bool {
    state
        .retry_at
        .is_some_and(|at| now_ms >= at || at - now_ms > RETRY_AFTER[1])
}

/// A run starts. Should it never say how it ended (a crash, a power cut, a shutdown), it is tried again.
fn begin(state: &mut State, retry: bool, started: i64) {
    state.last_attempt = Some(started);
    state.failures = if retry { state.failures + 1 } else { 1 };
    state.retry_at = retry_at(state.failures, started);
    state.running = Some(Running {
        started_at: started,
        heartbeat: started,
        ..Default::default()
    });
}

/// A run ended. One that finished or was stopped waits for the schedule, as does a failure that lasts. While
/// the computer is offline, or no chosen folder is there, it looks again at every check for as long as it takes.
fn settle(state: &mut State, failure: Option<&str>, now_ms: i64) {
    state.running = None;
    match failure {
        Some(cloud::UNREACHABLE | "computer_backup_no_folders") => {
            state.failures = state.failures.saturating_sub(1);
            state.retry_at = Some(now_ms + CHECK);
        }
        Some(code) if code != "computer_backup_stopped" && !LASTING.contains(&code) => {
            state.retry_at = retry_at(state.failures, now_ms);
        }
        _ => {
            state.failures = 0;
            state.retry_at = None;
        }
    }
}

/// Whether the daily clean-up may run. Never while something is only in earlier backups: those it would
/// remove may hold the only copy.
fn clean_up_due(lost: bool, last_prune_ms: Option<i64>, now_ms: i64) -> bool {
    !lost && last_prune_ms.is_none_or(|last| now_ms - last > 86_400_000)
}

/// Whether `stop_by` has come for a run that started at `started_ms`.
pub(crate) fn past_stop_by(
    schedule: &Schedule,
    started_ms: i64,
    now_ms: i64,
    offset_ms: i64,
) -> bool {
    let Some(stop) = schedule.stop_by else {
        return false;
    };
    let started = started_ms + offset_ms;
    let mut stop_at = started - started.rem_euclid(86_400_000) + i64::from(stop) * 60_000;
    if stop_at <= started {
        stop_at += 86_400_000;
    }
    now_ms + offset_ms >= stop_at
}

fn retention(keep: &str) -> Option<RetentionPolicy> {
    match keep {
        "forever" => None,
        "30d" => Some(RetentionPolicy {
            keep_last: 3,
            keep_days: 30,
            keep_monthly: 0,
        }),
        "1y" => Some(RetentionPolicy {
            keep_last: 3,
            keep_days: 365,
            keep_monthly: 0,
        }),
        _ => Some(engine::maintenance::DEFAULT_RETENTION),
    }
}

const SKIPPED_FOLDERS: [&str; 3] = ["Caches", "node_modules", ".cache"];

/// Names never worth keeping: caches, the trash and system clutter.
pub(crate) fn skipped(path: &[String], entry: &engine::SourceEntry) -> bool {
    let _ = path;
    let name = entry.name.as_str();
    // What a restore that was cut short left beside a file.
    if name.starts_with(engine::RESTORING) {
        return true;
    }
    matches!(
        name,
        ".DS_Store"
            | ".Trash"
            | ".Trashes"
            | "Thumbs.db"
            | "desktop.ini"
            | "$RECYCLE.BIN"
            | ".fseventsd"
            | ".Spotlight-V100"
    ) || (entry.kind == engine::EntryType::Dir && SKIPPED_FOLDERS.contains(&name))
}

/// A chosen folder. One that is missing can't be listed, so the engine keeps what it held; so does one whose
/// disk is no longer mounted there, whatever the folder left in its place holds.
struct ChosenFolder<'a> {
    disk: Box<dyn Source>,
    path: &'a Path,
    /// Where its disk was mounted.
    mounted: Option<&'a PathBuf>,
}

impl Source for ChosenFolder<'_> {
    fn list(&self, path: &[String]) -> io::Result<Vec<engine::SourceEntry>> {
        let entries = engine::filter_source(self.disk.as_ref(), skipped).list(path)?;
        // A folder that is somewhere else now (a link that was changed) is what is there.
        let moved = |at: &PathBuf| fs::canonicalize(self.path).is_ok_and(|here| here != *at);
        if self.mounted.is_some_and(|at| {
            !moved(at) && crate::computer_backup_platform::mount_point(self.path).is_none()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "The disk this folder is on is not mounted",
            ));
        }
        Ok(entries)
    }

    fn read<'a>(&'a self, path: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
        self.disk.read(path)
    }
}

/// What to back up, and what of it is somewhere else today.
struct Chosen<'a> {
    folders: Vec<&'a Folder>,
    /// Folders that were backed up once, are not there now, and the last backup does not hold to keep.
    lost: Lost,
}

fn any_there(settings: &Settings) -> Result<(), String> {
    let mut folders = settings.folders.iter();
    folders
        .any(|folder| folder.on && Path::new(&folder.path).is_dir())
        .then_some(())
        .ok_or_else(|| "computer_backup_no_folders".into())
}

/// The folders that are on and there, and those the last backup can keep (`held`, None when that can't be
/// known: then one that is not there may have been in it). One that is not there and
/// never was backed up is left out. Only when none is there is there nothing to back up.
fn chosen_folders<'a>(
    settings: &'a Settings,
    held: Option<&BTreeSet<String>>,
) -> Result<Chosen<'a>, String> {
    any_there(settings)?;
    let there = |folder: &Folder| Path::new(&folder.path).is_dir();
    let on = || settings.folders.iter().filter(|folder| folder.on);
    let (folders, away): (Vec<&Folder>, Vec<&Folder>) = on()
        .partition(|folder| there(folder) || held.is_some_and(|held| held.contains(&folder.name)));
    let lost = away
        .iter()
        .filter(|folder| {
            let place = (folder.name.clone(), folder.path.clone());
            held.is_none() || settings.places.contains(&place)
        })
        .map(|folder| vec![folder.name.clone()])
        .collect();
    Ok(Chosen { folders, lost })
}

/// The names at the top of the last backup, or None when it is damaged.
fn last_held(repository: &mut Repository) -> engine::Result<Option<BTreeSet<String>>> {
    let Some((key, _)) = repository.list_snapshots()?.pop() else {
        return Ok(Some(BTreeSet::new()));
    };
    repository.load_index()?;
    let snapshot = match repository.read_snapshot(&key) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            repository.assert_damage(error)?;
            return Ok(None);
        }
    };
    match engine::list_folder(repository, &snapshot, &[]) {
        Ok(top) => Ok(Some(top.into_iter().map(|entry| entry.name).collect())),
        Err(error) if error.is_damage() => Ok(None),
        Err(error) => Err(error),
    }
}

/// The chosen folders where a disk is mounted now, and where that really is.
fn mounted(chosen: &[&Folder]) -> Mounts {
    chosen
        .iter()
        .filter_map(|folder| {
            let at = crate::computer_backup_platform::mount_point(Path::new(&folder.path))?;
            Some((folder.path.clone(), at))
        })
        .collect()
}

/// Each chosen folder as a source, in order. `mounted` is where disks were mounted.
fn sources<'a>(
    chosen: &[&'a Folder],
    mounted: &'a Mounts,
    read_path: impl Fn(&Path) -> PathBuf,
) -> Vec<ChosenFolder<'a>> {
    chosen
        .iter()
        .map(|folder| ChosenFolder {
            disk: Box::new(engine::fs_source(read_path(Path::new(&folder.path)))),
            path: Path::new(&folder.path),
            mounted: mounted.get(&folder.path),
        })
        .collect()
}

/// The names of the chosen folders that could not be read at all.
fn unread_folders(problems: &[engine::BackupProblem]) -> BTreeSet<&str> {
    problems
        .iter()
        .filter(|problem| problem.path.len() == 1)
        .map(|problem| problem.path[0].as_str())
        .collect()
}

/// The chosen folders a backup does not hold as they are, and why (`held`: the backup has a copy of the folder;
/// `gone`: the folder is not there).
fn partial_folders(
    unread: &BTreeSet<&str>,
    lost: &Lost,
    held: impl Fn(&str) -> bool,
    gone: impl Fn(&str) -> bool,
) -> Vec<PartialFolder> {
    let lost: BTreeSet<&str> = lost
        .iter()
        .filter_map(|path| path.first())
        .map(String::as_str)
        .collect();
    unread
        .union(&lost)
        .map(|name| PartialFolder {
            name: (*name).into(),
            why: if lost.contains(name) {
                "lost"
            } else if !held(name) {
                "never"
            } else if gone(name) {
                "missing"
            } else {
                "unread"
            }
            .into(),
        })
        .collect()
}

// ---------------------------------------------------------------- one backup

pub(crate) struct RunOptions {
    /// Back Up Now: run even when not due or on battery.
    pub now: bool,
    pub offset_ms: i64,
}

/// Whether Cloud still keeps backups waiting after a takeover. A time further off than it ever waits is
/// from a clock that was wrong.
fn held_back(settings: &Settings, now_ms: i64) -> bool {
    settings
        .writes_from
        .is_some_and(|from| now_ms < from && from - now_ms <= 3_600_000)
}

/// Runs one backup if one is due. Returns false when nothing was due.
pub(crate) fn run(options: &RunOptions) -> Result<bool, String> {
    let settings = load_settings();
    if !settings.enabled || held_back(&settings, now_ms()) {
        return Ok(false);
    }
    let state = load_state();
    if is_running(&state) {
        return Ok(false);
    }
    let retry = !options.now
        && !due(
            &settings.schedule,
            state.last_attempt,
            now_ms(),
            options.offset_ms,
        );
    if !options.now {
        if retry && !retry_due(&state, now_ms()) {
            return Ok(false);
        }
        if settings.schedule.wait_on_battery && crate::computer_backup_platform::on_battery() {
            return Ok(false);
        }
    }
    let _ = fs::remove_file(stop_path());
    let started = now_ms();
    update_state(|state| begin(state, retry, started));
    let outcome = backup_once(&settings, options, started);
    let took = now_ms() - started;
    if !matches!(link(), Ok(None)) {
        update_state(|state| {
            settle(state, outcome.as_ref().err().map(String::as_str), now_ms());
            match &outcome {
                Ok(finished) => {
                    // What it could was kept, but this backup is not all of it.
                    let problem = finished
                        .partial()
                        .then(|| "computer_backup_partial".to_string());
                    state.last_success = Some(now_ms());
                    state.offline = false;
                    state.problem = problem.clone();
                    state.partial = finished.folders.clone();
                    state.skipped = finished.problems;
                    record(
                        state,
                        RunRecord {
                            at: now_ms(),
                            kind: "backup".into(),
                            ok: problem.is_none(),
                            files: finished.stats.files,
                            bytes: finished.stats.stored_bytes,
                            took_ms: took,
                            problem,
                            from: None,
                            original: None,
                        },
                    );
                }
                Err(code) => {
                    state.offline = code == cloud::UNREACHABLE;
                    state.problem = Some(code.clone());
                    state.partial.clear();
                    record_failure(
                        state,
                        RunRecord {
                            at: now_ms(),
                            kind: "backup".into(),
                            ok: false,
                            files: 0,
                            bytes: 0,
                            took_ms: took,
                            problem: Some(code.clone()),
                            from: None,
                            original: None,
                        },
                    );
                }
            }
        });
    }
    let _ = fs::remove_file(stop_path());
    outcome.map(|_| true)
}

/// A backup that was written, and what it could not read.
struct Finished {
    stats: engine::Stats,
    manifest: String,
    problems: u64,
    /// Something is only in earlier backups.
    lost: bool,
    /// The chosen folders it does not hold as they are.
    folders: Vec<PartialFolder>,
}

impl Finished {
    fn partial(&self) -> bool {
        self.lost || !self.folders.is_empty()
    }
}

/// How a run ended: stopping it is also how it ends when Cloud gave its lease away, unless the person asked.
fn ended<T>(result: Result<T, String>, lease_lost: bool, asked: bool) -> Result<T, String> {
    result.map_err(|code| {
        if code == "computer_backup_stopped" && lease_lost && !asked {
            "lease-lost".into()
        } else {
            code
        }
    })
}

fn backup_once(
    settings: &Settings,
    options: &RunOptions,
    started: i64,
) -> Result<Finished, String> {
    let link = link()?.ok_or("computer_backup_not_connected")?;
    let key = recovery_key()?.ok_or("computer_backup_key_missing")?;
    any_there(settings)?;
    let cloud = Arc::new(Cloud::try_new(link.clone())?);
    let lease = load_state()
        .lease
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    cloud.take_lease(&lease, "backup").map_err(|r| r.code())?;
    update_state(|state| state.lease = Some(lease.clone()));
    let run_id = uuid::Uuid::now_v7().to_string();
    let report = |status: &str, finished: Option<&Finished>, error: Option<&str>| {
        let stats = finished.map(|f| &f.stats);
        let _ = cloud.post("/v1/backup/runs", json!({
            "runId": run_id, "status": status,
            "startedAt": time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(started) * 1_000_000).ok()
                .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
            "finishedAt": (status != "running").then(iso_now),
            "bytesUploaded": stats.map_or(0, |s| s.stored_bytes), "objectsUploaded": stats.map_or(0, |s| s.files),
            "objectsSkipped": finished.map_or(0, |f| f.problems), "manifestKey": finished.map(|f| &f.manifest), "errorCode": error,
        }));
    };
    report("running", None, None);

    // The lease is renewed every minute, and the run stops when asked, or at the schedule's stop-by time.
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let lease_lost = Arc::new(AtomicBool::new(false));
    let keeper = {
        let (cloud, lease, stop, done) = (cloud.clone(), lease.clone(), stop.clone(), done.clone());
        let lost = lease_lost.clone();
        let (schedule, offset, now) = (settings.schedule.clone(), options.offset_ms, options.now);
        std::thread::spawn(move || {
            let mut renewed = Instant::now();
            let mut last_heartbeat = Instant::now();
            while !done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                if stop_path().exists()
                    || (!now && past_stop_by(&schedule, started, now_ms(), offset))
                {
                    stop.store(true, Ordering::SeqCst);
                }
                if renewed.elapsed() >= Duration::from_secs(60) {
                    renewed = Instant::now();
                    if let Err(refusal) = cloud.renew_lease(&lease) {
                        if refusal.code == "lease-lost" {
                            lost.store(true, Ordering::SeqCst);
                            stop.store(true, Ordering::SeqCst);
                        }
                    }
                }
                if last_heartbeat.elapsed() >= Duration::from_secs(15) {
                    last_heartbeat = Instant::now();
                    update_state(|state| {
                        if let Some(running) = state.running.as_mut() {
                            running.heartbeat = now_ms();
                        }
                    });
                }
            }
        })
    };
    let result = backup_with_lease(settings, &cloud, &lease, &key, &stop);
    done.store(true, Ordering::SeqCst);
    let _ = keeper.join();
    let result = ended(
        result,
        lease_lost.load(Ordering::SeqCst),
        stop_path().exists(),
    );
    match &result {
        Ok(finished) => report(
            if finished.partial() {
                "partial"
            } else {
                "succeeded"
            },
            Some(finished),
            None,
        ),
        Err(code) => report(
            if code == "computer_backup_stopped" {
                "cancelled"
            } else {
                "failed"
            },
            None,
            Some(
                &code
                    .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_")
                    .chars()
                    .take(64)
                    .collect::<String>(),
            ),
        ),
    }
    if cloud.release_lease(&lease) {
        update_state(|state| state.lease = None);
    }
    let _ = cloud.call(
        reqwest::Method::PUT,
        "/v1/backup/settings",
        Some(json!({"keyMode": "server", "scheduleEnabled": settings.enabled})),
    );
    let finished = result?;
    // At most one clean-up a day, after a backup that finished, while earlier ones hold nothing more.
    let prune_due = clean_up_due(finished.lost, load_state().last_prune, now_ms());
    if let Some(policy) = retention(&settings.schedule.keep).filter(|_| prune_due) {
        if prune(&cloud, &key, policy).is_ok() {
            update_state(|state| state.last_prune = Some(now_ms()));
        }
    }
    refresh_cloud(&cloud);
    Ok(finished)
}

struct VerifiedHead {
    sequence: u64,
    digest: String,
    object_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotRecordEnvelope {
    descriptor: SnapshotDescriptor,
    signature: String,
    digest: String,
    signer_jwk: engine::snapshot_record::Ed25519Jwk,
}

/// Fetches the latest signed snapshot receipt from Cloud and verifies its Ed25519 signature,
/// digest, sequence, and vault binding before chaining a new backup or opening restore.
fn verified_head(cloud: &Cloud, vault: &str) -> Result<Option<VerifiedHead>, String> {
    let history = cloud
        .get(&format!("/v2/backup/snapshots?vaultId={vault}&limit=1"))
        .map_err(|r| r.code())?;
    let Some(head) = history["head"].as_object() else {
        return Ok(None);
    };
    let head_seq = head
        .get("sequence")
        .and_then(|v| v.as_u64())
        .filter(|&seq| seq >= 1)
        .ok_or("computer_backup_history_invalid")?;
    let head_digest = head
        .get("digest")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("computer_backup_history_invalid")?;

    let from_initial = history["snapshots"]
        .as_array()
        .and_then(|arr| arr.last())
        .and_then(|item| serde_json::from_value::<SnapshotRecordEnvelope>(item.clone()).ok())
        .filter(|record| record.descriptor.sequence == head_seq);

    let record = match from_initial {
        Some(record) => record,
        None => {
            let after = head_seq - 1;
            let page = cloud
                .get(&format!(
                    "/v2/backup/snapshots?vaultId={vault}&afterSequence={after}&limit=1"
                ))
                .map_err(|r| r.code())?;
            let item = page["snapshots"]
                .as_array()
                .and_then(|arr| arr.first())
                .ok_or("computer_backup_history_invalid")?;
            serde_json::from_value::<SnapshotRecordEnvelope>(item.clone())
                .map_err(|_| "computer_backup_history_invalid".to_string())?
        }
    };

    if record.descriptor.vault_id != vault
        || record.descriptor.sequence != head_seq
        || record.digest != head_digest
    {
        return Err("computer_backup_history_invalid".into());
    }
    let our_jwk = public_jwk(&cloud.signing_key().verifying_key());
    let sig = SnapshotSignature {
        signature: record.signature,
        digest: record.digest.clone(),
        signer_jwk: record.signer_jwk,
    };
    // Records claiming our current signing key id must verify under our pinned key; records from
    // an older taken-over computer still verify self-consistently under their own JWK thumbprint.
    let pinned = if record.descriptor.signer_kid == our_jwk.kid {
        &our_jwk
    } else {
        &sig.signer_jwk
    };
    if !snapshot_signature_holds(&record.descriptor, &sig, Some(pinned)) {
        return Err("computer_backup_history_invalid".into());
    }
    Ok(Some(VerifiedHead {
        sequence: head_seq,
        digest: record.digest,
        object_key: record.descriptor.manifest.object_key,
    }))
}

fn backup_with_lease(
    settings: &Settings,
    cloud: &Arc<Cloud>,
    lease: &str,
    key: &[u8; 32],
    stop: &Arc<AtomicBool>,
) -> Result<Finished, String> {
    let limit = settings
        .schedule
        .limit_mbps
        .map(|mbps| u64::from(mbps) * 125_000);
    let (store, read_only) = store_cancelable(
        cloud.clone(),
        "upload",
        Some(lease.to_string()),
        limit,
        Some(stop.clone()),
    )
    .map_err(|r| r.code())?;
    if read_only {
        return Err("computer_backup_read_only".into());
    }
    let mut repository = open_repository(store, key, true)?;

    // The signed history Cloud keeps decides the number of this backup.
    let vault = cloud.link.instance_id.clone();
    let (sequence, previous) = match verified_head(cloud, &vault)? {
        Some(head) => (head.sequence + 1, Some(head.digest)),
        None => (1, None),
    };
    let snapshot_id = uuid::Uuid::now_v7();

    let all_there = settings
        .folders
        .iter()
        .all(|folder| !folder.on || Path::new(&folder.path).is_dir());
    let held = if all_there {
        Some(BTreeSet::new())
    } else {
        last_held(&mut repository).map_err(|e| engine_code(&e))?
    };
    let Chosen {
        folders: chosen,
        mut lost,
    } = chosen_folders(settings, held.as_ref())?;
    lost.extend(read_lost(&lost_path(), settings));
    let snapshot = crate::computer_backup_platform::OpenFiles::take(
        chosen
            .iter()
            .map(|folder| PathBuf::from(&folder.path))
            .filter(|path| path.is_dir())
            .collect(),
    );
    let mounted_now = mounted(&chosen);
    let known = update_state(|state| state.mounted.extend(mounted_now.clone())).mounted;
    let folders = sources(&chosen, &known, |path| snapshot.read_path(path));
    let mounts = chosen
        .iter()
        .zip(&folders)
        .map(|(folder, source)| (vec![folder.name.clone()], source as &dyn Source))
        .collect();
    let source = engine::mount_source(mounts).map_err(|e| engine_code(&e))?;
    // Reuse previous snapshot folder sizes when every chosen folder is already known, avoiding a
    // full double filesystem walk on incremental backups.
    let prior_sizes = load_state().sizes;
    let (total_files, total_bytes) = if chosen
        .iter()
        .all(|folder| prior_sizes.contains_key(&folder.name))
    {
        chosen.iter().fold((0u64, 0u64), |(files, bytes), folder| {
            let s = &prior_sizes[&folder.name];
            (files + s.files, bytes + s.bytes)
        })
    } else {
        engine::measure_source(&source, &[])
    };
    update_state(|state| {
        if let Some(running) = state.running.as_mut() {
            running.total_files = total_files;
            running.total_bytes = total_bytes;
        }
    });
    let last_write: Mutex<Option<Instant>> = Mutex::new(None);
    let progress = |progress: engine::Progress| {
        if let Ok(mut last) = last_write.lock() {
            if last.is_none_or(|t| t.elapsed() >= Duration::from_millis(700)) {
                *last = Some(Instant::now());
                update_state(|state| {
                    if let Some(running) = state.running.as_mut() {
                        running.files = progress.files;
                        running.bytes = progress.bytes;
                        running.total_files = running.total_files.max(progress.files);
                        running.total_bytes = running.total_bytes.max(progress.bytes);
                        running.stored_bytes = progress.stored_bytes;
                    }
                });
            }
        }
    };
    // Noted before the snapshot is written, so a run that ends right after it does not forget.
    let linked = || {
        // A credential store that doesn't answer is not a disconnect.
        self::link().map_or(true, |link| {
            link.is_some_and(|link| link.instance_id == cloud.link.instance_id)
        })
    };
    let on_lost = |found: &[Vec<String>]| {
        let lost: Lost = lost.iter().chain(found).cloned().collect();
        note_while_linked(&lost_path(), &lost, linked)
    };
    let result = engine::backup(
        &mut repository,
        &source,
        &BackupOptions {
            on_lost: Some(&on_lost),
            sequence: Some(sequence),
            snapshot_id: Some(snapshot_id.simple().to_string()),
            stop: Some(stop),
            on_progress: Some(&progress),
            ..Default::default()
        },
    )
    .map_err(|e| engine_code(&e))?;
    drop(snapshot);
    lost.extend(result.lost.iter().cloned());
    let lost = still_lost(lost, settings, &chosen, &result.problems, |path| {
        engine::find(&repository, &result.snapshot, path).is_ok_and(|found| found.is_some())
    });

    // The receipt Cloud keeps: signed by this computer's key, chained to the one before.
    let jwk = cloud.jwk();
    let descriptor = SnapshotDescriptor {
        version: 2,
        instance_id: cloud.link.instance_id.clone(),
        vault_id: vault,
        snapshot_id: snapshot_id.to_string(),
        sequence,
        previous_digest: previous,
        created_at: result.snapshot.time.clone(),
        manifest: Manifest {
            format: "frameleaf-repository".into(),
            format_version: 1,
            key_version: 1,
            object_key: format!("{}{}", prefix(&cloud.link), result.key),
            version_id: result
                .version_id
                .clone()
                .ok_or("computer_backup_storage_unversioned")?,
            ciphertext_sha256: result.ciphertext_sha256.clone(),
        },
        signer_kid: jwk.kid,
    };
    let signature =
        sign_snapshot_descriptor(&descriptor, cloud.signing_key()).map_err(|e| engine_code(&e))?;
    cloud
        .post(
            "/v2/backup/snapshots",
            json!({"descriptor": descriptor, "signature": signature.signature}),
        )
        .map_err(|r| r.code())?;

    // Only now is this backup one to rely on. The note from before it says no less, so it may also stay.
    let _ = note_while_linked(&lost_path(), &lost, linked);

    // What each folder holds, for the page.
    let top = engine::list_folder(&repository, &result.snapshot, &[]);
    let held: Option<BTreeSet<String>> = top
        .as_ref()
        .ok()
        .map(|top| top.iter().map(|entry| entry.name.clone()).collect());
    let top = top.unwrap_or_default();
    let unread = unread_folders(&result.problems);
    // Where a folder that was not there was before still holds.
    let was_mounted: Mounts = chosen
        .iter()
        .filter_map(|folder| {
            let places = if unread.contains(folder.name.as_str()) {
                &known
            } else {
                &mounted_now
            };
            Some((folder.path.clone(), places.get(&folder.path)?.clone()))
        })
        .collect();
    update_state(|state| {
        state.mounted = was_mounted;
        forget_mounts(state, &load_settings());
        state.sizes = top
            .iter()
            .map(|entry| {
                (
                    entry.name.clone(),
                    Sizes {
                        files: entry.files.unwrap_or(0),
                        bytes: entry.size,
                    },
                )
            })
            .collect();
    });
    let mut added_places = Vec::new();
    for folder in &chosen {
        // One that was never read is not a place anything came from.
        if !unread.contains(folder.name.as_str())
            && !settings
                .places
                .iter()
                .any(|(name, path)| name == &folder.name && path == &folder.path)
        {
            added_places.push((folder.name.clone(), folder.path.clone()));
        }
    }
    if !added_places.is_empty() {
        let _ = update_settings(|current| {
            for (name, path) in &added_places {
                if !current.places.iter().any(|(n, p)| n == name && p == path) {
                    current.places.push((name.clone(), path.clone()));
                }
            }
        });
    }
    Ok(Finished {
        manifest: descriptor.manifest.object_key,
        problems: result.problems.len() as u64,
        lost: !lost.is_empty(),
        folders: partial_folders(
            &unread,
            &lost,
            |name| held.as_ref().is_none_or(|held| held.contains(name)),
            |name| {
                chosen.iter().any(|folder| {
                    folder.name == name
                        && (!Path::new(&folder.path).is_dir()
                            || known.contains_key(&folder.path)
                                && !mounted_now.contains_key(&folder.path))
                })
            },
        ),
        stats: result.snapshot.stats,
    })
}

/// A prune holds two credentials under one lease (FC-284): `prune` deletes and reads, `upload` writes
/// the packs and index that replace what it removes.
struct PruneStore {
    upload: S3Store,
    prune: S3Store,
}

impl Store for PruneStore {
    fn put(&self, key: &str, body: &[u8]) -> engine::Result<Option<String>> {
        self.upload.put(key, body)
    }
    fn get(&self, key: &str, range: Option<engine::ByteRange>) -> engine::Result<Vec<u8>> {
        self.prune.get(key, range)
    }
    fn list(&self, prefix: &str) -> engine::Result<Vec<engine::StoredObject>> {
        self.prune.list(prefix)
    }
    fn delete(&self, key: &str) -> engine::Result<()> {
        self.prune.delete(key)
    }
}

fn prune(cloud: &Arc<Cloud>, key: &[u8; 32], policy: RetentionPolicy) -> Result<(), String> {
    if stop_path().exists() {
        return Err("computer_backup_stopped".into());
    }
    let lease = uuid::Uuid::new_v4().to_string();
    cloud.take_lease(&lease, "prune").map_err(|r| r.code())?;
    update_state(|state| state.lease = Some(lease.clone()));
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let keeper = {
        let (cloud, lease, stop, done) = (cloud.clone(), lease.clone(), stop.clone(), done.clone());
        std::thread::spawn(move || {
            let mut renewed = Instant::now();
            let mut last_heartbeat = Instant::now();
            while !done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                if stop_path().exists() {
                    stop.store(true, Ordering::SeqCst);
                }
                if renewed.elapsed() >= Duration::from_secs(60) {
                    renewed = Instant::now();
                    if let Err(refusal) = cloud.renew_lease(&lease) {
                        if refusal.code == "lease-lost" {
                            stop.store(true, Ordering::SeqCst);
                        }
                    }
                }
                if last_heartbeat.elapsed() >= Duration::from_secs(15) {
                    last_heartbeat = Instant::now();
                    update_state(|state| {
                        if let Some(running) = state.running.as_mut() {
                            running.heartbeat = now_ms();
                        }
                    });
                }
            }
        })
    };
    let result = (|| {
        let (upload, _) = store_cancelable(
            cloud.clone(),
            "upload",
            Some(lease.clone()),
            None,
            Some(stop.clone()),
        )
        .map_err(|r| r.code())?;
        let (prune, _) = store_cancelable(
            cloud.clone(),
            "prune",
            Some(lease.clone()),
            None,
            Some(stop.clone()),
        )
        .map_err(|r| r.code())?;
        let store: Arc<dyn Store> = Arc::new(PruneStore { upload, prune });
        let mut repository = Repository::open(store, key).map_err(|e| engine_code(&e))?;
        engine::prune(
            &mut repository,
            &engine::PruneOptions {
                policy,
                ..Default::default()
            },
        )
        .map_err(|e| engine_code(&e))
    })();
    done.store(true, Ordering::SeqCst);
    let _ = keeper.join();
    if cloud.release_lease(&lease) {
        update_state(|state| state.lease = None);
    }
    result.map(drop)
}

/// Usage, the plan and any purge, as Cloud sees them now.
pub(crate) fn refresh_cloud(cloud: &Cloud) {
    let usage = cloud.get("/v1/backup/usage").ok();
    let purge = cloud.get("/v1/backup/purge");
    update_state(|state| {
        if let Some(usage) = &usage {
            let n = |field: &str| usage[field].as_u64().unwrap_or(0);
            state.usage = Some((
                n("bytesCurrent"),
                n("accountBytesCurrent"),
                n("allowanceBytes"),
            ));
        }
        match &purge {
            Ok(purge) if purge["status"] == "held" => {
                state.purge = purge["holdUntil"].as_str().map(str::to_string)
            }
            Ok(_) => state.purge = None,
            Err(refusal) if refusal.status == 404 => state.purge = None,
            Err(_) => {}
        }
    });
}

// ---------------------------------------------------------------- restore

/// An opened repository for browsing, with restore credentials only.
pub(crate) struct Browser {
    pub repository: Repository,
    pub snapshots: Vec<(String, engine::Snapshot)>,
}

pub(crate) fn open_browser() -> Result<Browser, String> {
    let link = link()?.ok_or("computer_backup_not_connected")?;
    let key = recovery_key()?.ok_or("computer_backup_key_missing")?;
    open_browser_with(link, &key)
}

fn read_browser_snapshot(
    repo: &Repository,
    key: &str,
    expected_head: Option<&str>,
) -> Result<Option<engine::Snapshot>, String> {
    match repo.read_snapshot(key) {
        Ok(snap) => Ok(Some(snap)),
        Err(err) => {
            if expected_head == Some(key) {
                return Err(if err.is_damage() {
                    "computer_backup_history_invalid".into()
                } else {
                    engine_code(&err)
                });
            }
            repo.assert_damage(err)
                .map_err(|outage| engine_code(&outage))?;
            Ok(None)
        }
    }
}

pub(crate) fn open_browser_with(link: Link, key: &[u8; 32]) -> Result<Browser, String> {
    let cloud = Arc::new(Cloud::try_new(link)?);
    let vault = cloud.link.instance_id.clone();
    let head = verified_head(&cloud, &vault)?;
    let (store, _) = store(cloud.clone(), "restore", None, None).map_err(|r| r.code())?;
    let mut repository = open_repository(store, key, false)?;
    repository.load_index().map_err(|e| engine_code(&e))?;
    let keys: Vec<String> = repository
        .list_snapshots()
        .map_err(|e| engine_code(&e))?
        .into_iter()
        .rev()
        .map(|(key, _)| key)
        .collect();
    let expected_head = head.as_ref().map(|head| {
        head.object_key
            .strip_prefix(&prefix(&cloud.link))
            .unwrap_or(&head.object_key)
            .to_string()
    });
    if let Some(expected_key) = expected_head.as_deref() {
        if !keys.iter().any(|key| key == expected_key) {
            return Err("computer_backup_history_invalid".into());
        }
    }
    let count = keys.len();
    let workers = count.min(6);
    let snapshots = if workers <= 1 {
        let mut out = Vec::with_capacity(count);
        for key in keys {
            if let Some(snap) = read_browser_snapshot(&repository, &key, expected_head.as_deref())?
            {
                out.push((key, snap));
            }
        }
        out
    } else {
        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let results: Mutex<Vec<Option<(String, engine::Snapshot)>>> =
            Mutex::new((0..count).map(|_| None).collect());
        let first_err: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let repo = &repository;
                let keys = &keys;
                let expected_head = expected_head.as_deref();
                let next = &next;
                let failed = &failed;
                let results = &results;
                let first_err = &first_err;
                scope.spawn(move || loop {
                    if failed.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= keys.len() {
                        return;
                    }
                    let key = &keys[idx];
                    match read_browser_snapshot(repo, key, expected_head) {
                        Ok(Some(snap)) => {
                            if let Ok(mut guard) = results.lock() {
                                guard[idx] = Some((key.clone(), snap));
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            failed.store(true, Ordering::Relaxed);
                            if let Ok(mut slot) = first_err.lock() {
                                if slot.is_none() {
                                    *slot = Some(err);
                                }
                            }
                            return;
                        }
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().unwrap_or(None) {
            return Err(err);
        }
        results
            .into_inner()
            .map_err(|_| "computer_backup_failed".to_string())?
            .into_iter()
            .flatten()
            .collect()
    };
    if count > 0 && snapshots.is_empty() {
        return Err("computer_backup_history_invalid".into());
    }
    Ok(Browser {
        repository,
        snapshots,
    })
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Item {
    pub name: String,
    pub folder: bool,
    pub size: u64,
    pub changed: i64,
    pub files: Option<u64>,
}

impl Browser {
    fn snapshot(&self, key: &str) -> Result<&engine::Snapshot, String> {
        self.snapshots
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, s)| s)
            .ok_or_else(|| "computer_backup_no_such_backup".into())
    }

    pub(crate) fn list(&self, key: &str, path: &[String]) -> Result<Vec<Item>, String> {
        let mut items: Vec<Item> = engine::list_folder(&self.repository, self.snapshot(key)?, path)
            .map_err(|e| engine_code(&e))?
            .into_iter()
            .filter(|entry| entry.kind != engine::EntryType::Symlink)
            .map(|entry| Item {
                folder: entry.kind == engine::EntryType::Dir,
                size: entry.size,
                changed: entry.mtime,
                files: entry.files,
                name: entry.name,
            })
            .collect();
        items.sort_by(|a, b| {
            b.folder
                .cmp(&a.folder)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(items)
    }

    /// Puts each item back where it was (`target` None) or into `target`. Nothing is deleted: what is in
    /// the way is renamed with the restore's date first.
    pub(crate) fn restore(
        &self,
        key: &str,
        items: &[Vec<String>],
        target: Option<&Path>,
        places: &[(String, String)],
        folders: &[Folder],
        again: bool,
    ) -> Result<engine::RestoreResult, String> {
        let restore = restorer(again);
        let snapshot = self.snapshot(key)?;
        let mut total = engine::RestoreResult::default();
        let origin = |top: &String| -> Result<PathBuf, String> {
            folders
                .iter()
                .find(|f| &f.name == top)
                .map(|f| PathBuf::from(&f.path))
                .or_else(|| {
                    places
                        .iter()
                        .rev()
                        .find(|(name, _)| name == top)
                        .map(|(_, p)| PathBuf::from(p))
                })
                .ok_or_else(|| "computer_backup_place_unknown".into())
        };
        let aside = |existing: &Path| {
            let date = time::OffsetDateTime::now_utc().date();
            let stem = existing
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let extension = existing
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            (1..)
                .map(|n| {
                    let suffix = if n == 1 {
                        String::new()
                    } else {
                        format!(" {n}")
                    };
                    existing.with_file_name(format!(
                        "{stem} (before restore {date}{suffix}){extension}"
                    ))
                })
                .find(|candidate| fs::symlink_metadata(candidate).is_err())
                .expect("a free name")
        };
        for item in items {
            let Some(top) = item.first() else { continue };
            if !item.iter().all(|segment| engine::tree::safe_name(segment)) {
                return Err("computer_backup_restore_failed".into());
            }
            // `restore` puts an item inside the folder it is given, under its own name.
            let result = match target {
                Some(target) => restore(&self.repository, snapshot, item, target, Some(&aside))
                    .map_err(|e| engine_code(&e))?,
                // A whole top folder goes back into its own place, whatever that folder is called on disk.
                None if item.len() == 1 => restore_folder_contents(
                    &self.repository,
                    snapshot,
                    item,
                    &origin(top)?,
                    &aside,
                    again,
                )?,
                None => {
                    let root = origin(top)?;
                    // User-configured original-place roots may be symlinks to real folders; resolve
                    // only the root once so descendant components remain strictly symlink-free.
                    let root = match fs::symlink_metadata(&root) {
                        Ok(info) if info.file_type().is_symlink() => {
                            let resolved = fs::canonicalize(&root)
                                .map_err(|_| "computer_backup_restore_failed".to_string())?;
                            if !fs::metadata(&resolved).is_ok_and(|m| m.is_dir()) {
                                return Err("computer_backup_restore_failed".into());
                            }
                            resolved
                        }
                        _ => root,
                    };
                    let parent = item[1..item.len() - 1]
                        .iter()
                        .fold(root, |at, name| at.join(name));
                    restore(&self.repository, snapshot, item, &parent, Some(&aside))
                        .map_err(|e| engine_code(&e))?
                }
            };
            total.add(result);
        }
        Ok(total)
    }
}

type Restorer = fn(
    &Repository,
    &engine::Snapshot,
    &[String],
    &Path,
    Option<&dyn Fn(&Path) -> PathBuf>,
) -> engine::Result<engine::RestoreResult>;

fn restorer(again: bool) -> Restorer {
    if again {
        engine::restore_again
    } else {
        engine::restore
    }
}

/// A top folder back in its own place: restored in a single pass so trees are decoded once and
/// interrupted temp files are tidied properly.
fn restore_folder_contents(
    repository: &Repository,
    snapshot: &engine::Snapshot,
    path: &[String],
    place: &Path,
    aside: &dyn Fn(&Path) -> PathBuf,
    again: bool,
) -> Result<engine::RestoreResult, String> {
    engine::restore_contents(repository, snapshot, path, place, Some(aside), again)
        .map_err(|e| engine_code(&e))
}

// ---------------------------------------------------------------- the agent

/// `frameleaf-desktop --computer-backup [--now]`: started by launchd or the Task Scheduler every 15 minutes,
/// and by Back Up Now. Runs one backup if one is due, then exits.
pub fn agent_main(now: bool) -> i32 {
    // Read before any thread starts: the local offset can't be read safely afterwards on Unix.
    let offset_ms = time::UtcOffset::current_local_offset()
        .map(|o| i64::from(o.whole_seconds()) * 1000)
        .unwrap_or(0);
    let _ = fs::create_dir_all(data_dir());
    let Ok(lock) = crate::computer_backup_platform::RunLock::take(&data_dir().join("run.lock"))
    else {
        return 0;
    };
    let result = run(&RunOptions { now, offset_ms });
    drop(lock);
    match result {
        Ok(_) => 0,
        Err(code) => {
            eprintln!("computer backup: {code}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule(every: &str, at: u32, stop_by: Option<u32>) -> Schedule {
        Schedule {
            every: every.into(),
            at,
            stop_by,
            ..Default::default()
        }
    }
    const DAY: i64 = 86_400_000;
    const MIN: i64 = 60_000;

    #[test]
    fn a_daily_backup_is_due_once_its_time_has_come_each_day() {
        let daily = schedule("day", 120, None);
        let midnight = 20_000 * DAY;
        assert!(
            due(&daily, None, midnight, 0),
            "the first backup is always due"
        );
        assert!(
            !due(&daily, Some(midnight + 130 * MIN), midnight + 300 * MIN, 0),
            "already ran today after 2:00"
        );
        assert!(
            due(&daily, Some(midnight - 600 * MIN), midnight + 121 * MIN, 0),
            "ran yesterday; 2:00 has come"
        );
        assert!(
            !due(&daily, Some(midnight - 600 * MIN), midnight + 119 * MIN, 0),
            "ran yesterday at 14:00; 2:00 not yet"
        );
        assert!(
            due(&daily, Some(midnight - 2 * DAY), midnight + 30 * MIN, 0),
            "missed yesterday's slot"
        );
        // UTC-6: 2:00 local is 8:00 UTC.
        assert!(!due(
            &daily,
            Some(midnight + 9 * 60 * MIN),
            midnight + 10 * 60 * MIN,
            -6 * 60 * MIN
        ));
        assert!(due(
            &daily,
            Some(midnight + 7 * 60 * MIN),
            midnight + 9 * 60 * MIN,
            -6 * 60 * MIN
        ));
    }

    #[test]
    fn an_hourly_backup_waits_an_hour_and_a_run_stops_by_its_time() {
        let hourly = schedule("hour", 0, Some(420));
        assert!(!due(&hourly, Some(0), 59 * MIN, 0));
        assert!(due(&hourly, Some(0), 60 * MIN, 0));
        let night = 20_000 * DAY + 120 * MIN;
        assert!(!past_stop_by(&hourly, night, night + 299 * MIN, 0));
        assert!(past_stop_by(&hourly, night, night + 300 * MIN, 0));
        // Started after the stop-by time: it may run until the next day's.
        assert!(!past_stop_by(
            &hourly,
            night + 400 * MIN,
            night + 600 * MIN,
            0
        ));
        assert!(!past_stop_by(
            &schedule("day", 0, None),
            night,
            night + 10 * DAY,
            0
        ));
    }

    #[test]
    fn added_folders_get_unique_names_and_the_photo_library_starts_left_out() {
        let mut settings = Settings {
            folders: default_folders(),
            ..Default::default()
        };
        assert!(settings.folders.iter().filter(|f| !f.photos).all(|f| f.on));
        assert!(settings.folders.iter().filter(|f| f.photos).all(|f| !f.on));
        add_folder(&mut settings, Path::new("/Volumes/Work/Documents")).unwrap();
        add_folder(&mut settings, Path::new("/Volumes/Work/Documents")).unwrap();
        let added: Vec<_> = settings
            .folders
            .iter()
            .filter(|f| f.path == "/Volumes/Work/Documents")
            .collect();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].name, "Documents 2");
    }

    /// One backup of the folders that are on, through the same sources a real run reads.
    fn back_up(
        repository: &mut Repository,
        settings: &Settings,
        mounted: &Mounts,
    ) -> engine::BackupResult {
        let held = last_held(repository).unwrap();
        let chosen = chosen_folders(settings, held.as_ref()).unwrap().folders;
        let folders = sources(&chosen, mounted, Path::to_path_buf);
        let mounts = chosen
            .iter()
            .zip(&folders)
            .map(|(folder, source)| (vec![folder.name.clone()], source as &dyn Source))
            .collect();
        let source = engine::mount_source(mounts).unwrap();
        engine::backup(repository, &source, &BackupOptions::default()).unwrap()
    }

    fn two_folders() -> (PathBuf, Settings, Repository) {
        let root = std::env::temp_dir().join(format!("fl-backup-{}", uuid::Uuid::new_v4()));
        let mut settings = Settings::default();
        for name in ["Documents", "Drive"] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("file.txt"), name).unwrap();
            add_folder(&mut settings, &root.join(name)).unwrap();
        }
        let store: Arc<dyn Store> = Arc::new(engine::MemoryStore::new());
        let repository = Repository::init(store, &[7; 32], Some("1"), None).unwrap();
        (root, settings, repository)
    }

    fn names(repository: &Repository, result: &engine::BackupResult, path: &[&str]) -> Vec<String> {
        let path: Vec<String> = path.iter().map(|name| name.to_string()).collect();
        engine::list_folder(repository, &result.snapshot, &path)
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect()
    }

    #[test]
    fn a_folder_that_is_not_there_keeps_what_it_held_until_it_is_turned_off() {
        let (root, mut settings, mut repository) = two_folders();
        let none = Mounts::new();
        let first = back_up(&mut repository, &settings, &none);
        assert!(first.problems.is_empty());

        fs::rename(root.join("Drive"), root.join("unplugged")).unwrap();
        for _ in 0..2 {
            let away = back_up(&mut repository, &settings, &none);
            assert_eq!(names(&repository, &away, &[]), ["Documents", "Drive"]);
            assert_eq!(names(&repository, &away, &["Drive"]), ["file.txt"]);
            assert_eq!(
                unread_folders(&away.problems),
                BTreeSet::from(["Drive"]),
                "reported"
            );
            assert!(away.lost.is_empty(), "kept");
        }

        // Back again: read as usual.
        fs::rename(root.join("unplugged"), root.join("Drive")).unwrap();
        fs::write(root.join("Drive/new.txt"), "new").unwrap();
        let back = back_up(&mut repository, &settings, &none);
        assert!(back.problems.is_empty());
        assert_eq!(
            names(&repository, &back, &["Drive"]),
            ["file.txt", "new.txt"]
        );

        // Turned off, it leaves the backup; with nothing left there is nothing to back up.
        settings.folders[1].on = false;
        let off = back_up(&mut repository, &settings, &none);
        assert!(off.problems.is_empty());
        assert_eq!(names(&repository, &off, &[]), ["Documents"]);
        fs::remove_dir_all(&root).unwrap();
        settings.folders[1].on = true;
        assert_eq!(
            chosen_folders(&settings, Some(&BTreeSet::new()))
                .err()
                .unwrap(),
            "computer_backup_no_folders"
        );
    }

    #[test]
    fn a_folder_that_never_was_backed_up_is_left_out_while_it_is_not_there() {
        let (root, mut settings, mut repository) = two_folders();
        fs::remove_dir_all(root.join("Drive")).unwrap();
        for _ in 0..2 {
            let held = last_held(&mut repository).unwrap();
            let chosen = chosen_folders(&settings, held.as_ref()).unwrap();
            assert!(chosen.lost.is_empty());
            let result = back_up(&mut repository, &settings, &Mounts::new());
            assert!(result.problems.is_empty() && result.lost.is_empty());
            assert_eq!(names(&repository, &result, &[]), ["Documents"]);
        }
        // One an earlier backup held, and the last one does not.
        let drive = &settings.folders[1];
        settings
            .places
            .push((drive.name.clone(), drive.path.clone()));
        let held = last_held(&mut repository).unwrap();
        let drive = Lost::from([vec!["Drive".to_string()]]);
        let chosen = chosen_folders(&settings, held.as_ref()).unwrap();
        assert!(chosen.lost == drive && chosen.folders.len() == 1);
        // The last backup can't say: it may have held it.
        settings.places.clear();
        assert_eq!(chosen_folders(&settings, None).unwrap().lost, drive);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_whose_disk_is_no_longer_mounted_keeps_what_it_held() {
        let (root, settings, mut repository) = two_folders();
        let drive = root.join("Drive").to_string_lossy().into_owned();
        let was = Mounts::from([(drive.clone(), fs::canonicalize(&drive).unwrap())]);
        back_up(&mut repository, &settings, &Mounts::new());
        fs::remove_file(root.join("Drive/file.txt")).unwrap();
        fs::write(root.join("Drive/stub"), "left in its place").unwrap();
        let unmounted = back_up(&mut repository, &settings, &was);
        assert_eq!(names(&repository, &unmounted, &["Drive"]), ["file.txt"]);
        assert_eq!(
            unread_folders(&unmounted.problems),
            BTreeSet::from(["Drive"])
        );

        // Somewhere else now (a link that was changed): what is there is what it is.
        let elsewhere = Mounts::from([(drive.clone(), root.join("another disk"))]);
        let moved = back_up(&mut repository, &settings, &elsewhere);
        assert!(moved.problems.is_empty());
        assert_eq!(names(&repository, &moved, &["Drive"]), ["stub"]);
        fs::remove_file(root.join("Drive/stub")).unwrap();

        // A folder that never was a mounted disk, emptied by the person, is empty.
        let emptied = back_up(&mut repository, &settings, &Mounts::new());
        assert!(emptied.problems.is_empty());
        assert!(names(&repository, &emptied, &["Drive"]).is_empty());

        // Every Unix has a file system of its own at /dev.
        assert!(crate::computer_backup_platform::mount_point(Path::new("/dev")).is_some());
        assert!(crate::computer_backup_platform::mount_point(Path::new(&drive)).is_none());

        // Turned off, it starts over.
        let mut state = State {
            mounted: was,
            ..Default::default()
        };
        let mut settings = settings;
        forget_mounts(&mut state, &settings);
        assert_eq!(state.mounted.len(), 1);
        settings.folders[1].on = false;
        forget_mounts(&mut state, &settings);
        assert!(state.mounted.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nothing_is_cleaned_up_after_a_backup_that_lost_something() {
        assert!(clean_up_due(false, None, 5));
        assert!(clean_up_due(false, Some(0), DAY + 1));
        assert!(!clean_up_due(false, Some(0), DAY));
        assert!(!clean_up_due(true, None, 5));
        assert!(!clean_up_due(true, Some(0), 100 * DAY));
    }

    #[test]
    fn a_failed_run_is_tried_again_after_one_hour_and_four_then_waits_for_the_schedule() {
        let mut state = State::default();
        begin(&mut state, false, 0);
        settle(&mut state, Some("lease-lost"), MIN);
        assert_eq!(state.retry_at, Some(61 * MIN));
        assert!(!retry_due(&state, 60 * MIN) && retry_due(&state, 61 * MIN));
        begin(&mut state, true, 61 * MIN);
        // Offline, or with no folder there: looked at again at every check, and not counted.
        for code in [cloud::UNREACHABLE, "computer_backup_no_folders"] {
            for _ in 0..10 {
                settle(&mut state, Some(code), 61 * MIN);
                assert_eq!(state.retry_at, Some(76 * MIN));
                begin(&mut state, true, 61 * MIN);
            }
        }
        assert_eq!(state.failures, 2);
        settle(&mut state, Some("rate-limited"), 62 * MIN);
        assert_eq!(state.retry_at, Some(302 * MIN));
        begin(&mut state, true, 302 * MIN);
        settle(&mut state, Some("region-unavailable"), 303 * MIN);
        assert!(state.retry_at.is_none() && !retry_due(&state, 100 * DAY));
        // The next scheduled run starts over.
        begin(&mut state, false, DAY);
        settle(&mut state, Some("rate-limited"), DAY);
        assert_eq!(state.retry_at, Some(DAY + 60 * MIN));
        // The clock went back a week: it does not wait a week.
        assert!(retry_due(&state, DAY - 7 * DAY));
    }

    #[test]
    fn a_run_that_never_says_how_it_ended_is_tried_again() {
        let mut state = State::default();
        for (retry, started, again) in [
            (false, 0, Some(60 * MIN)),
            (true, DAY, Some(DAY + 240 * MIN)),
            (true, 2 * DAY, None),
        ] {
            begin(&mut state, retry, started);
            assert_eq!(state.retry_at, again);
        }
        for ending in [None, Some("computer_backup_stopped")]
            .into_iter()
            .chain(LASTING.into_iter().map(Some))
        {
            begin(&mut state, false, 0);
            settle(&mut state, ending, MIN);
            assert!(
                state.retry_at.is_none() && state.failures == 0,
                "{ending:?}"
            );
        }
    }

    #[test]
    fn a_lost_lease_is_not_a_stop_the_person_asked_for() {
        let stopped = || Err::<(), _>("computer_backup_stopped".to_string());
        assert_eq!(ended(stopped(), true, false).unwrap_err(), "lease-lost");
        assert_eq!(ended(stopped(), true, true), stopped());
        assert_eq!(ended(stopped(), false, false), stopped());
        assert_eq!(ended(Ok(1), true, false), Ok(1));
    }

    #[test]
    fn trying_again_does_not_push_backups_out_of_the_list() {
        let run = |ok: bool, files: u64, problem: Option<&str>, at: i64| RunRecord {
            at,
            kind: "backup".into(),
            ok,
            files,
            bytes: files,
            took_ms: 1,
            problem: problem.map(Into::into),
            from: None,
            original: None,
        };
        let mut state = State::default();
        record(&mut state, run(true, 5, None, 1));
        // A backup that was stored, but not all of it, stays.
        record(&mut state, run(false, 5, Some("computer_backup_failed"), 2));
        for at in 3..40 {
            record_failure(
                &mut state,
                run(false, 0, Some("computer_backup_failed"), at),
            );
        }
        record_failure(&mut state, run(false, 0, Some("lease-held"), 40));
        let at: Vec<i64> = state.runs.iter().map(|run| run.at).collect();
        assert_eq!(at, [40, 39, 2, 1]);
    }

    #[test]
    fn credentials_that_could_not_be_asked_for_are_tried_again_and_count_as_offline() {
        let refused = |status: u16, code: &str| {
            credentials_refused(Refusal {
                status,
                code: code.into(),
            })
        };
        let away = refused(0, cloud::UNREACHABLE);
        assert!(matches!(away, engine::Error::S3 { status: None, .. }));
        assert_eq!(engine_code(&away), cloud::UNREACHABLE);
        assert_eq!(engine_code(&refused(409, "lease-lost")), "lease-lost");
        assert_eq!(
            engine_code(&refused(0, "computer_backup_storage_unsafe")),
            "computer_backup_storage_unsafe"
        );
        for (status, code) in [
            (0, cloud::UNREACHABLE),
            (404, "not-found"),
            (401, "unauthorized"),
        ] {
            assert!(!refused(status, code).is_damage());
        }
    }

    #[test]
    fn what_is_only_in_earlier_backups_is_remembered_until_it_is_read_again_or_gone() {
        let (root, mut settings, mut repository) = two_folders();
        let path = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let drive = path(&["Drive"]);
        let lost = Lost::from([
            path(&["Documents", "deleted", "old.txt"]),
            path(&["Documents", "file.txt"]),
            drive.clone(),
        ]);
        back_up(&mut repository, &settings, &Mounts::new());
        let mut still = |settings: &Settings, lost: &Lost| {
            let result = back_up(&mut repository, settings, &Mounts::new());
            let held = last_held(&mut repository).unwrap();
            let chosen = chosen_folders(settings, held.as_ref()).unwrap().folders;
            still_lost(lost.clone(), settings, &chosen, &result.problems, |path| {
                engine::find(&repository, &result.snapshot, path).is_ok_and(|found| found.is_some())
            })
        };
        // Read again, and deleted: no longer waited for. Not there: still waited for.
        fs::rename(root.join("Drive"), root.join("away")).unwrap();
        assert_eq!(still(&settings, &lost), Lost::from([drive.clone()]));
        // There again, but for what could not be read and is not kept either.
        fs::rename(root.join("away"), root.join("Drive")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = root.join("Drive/locked");
            let may =
                |mode| fs::set_permissions(&locked, fs::Permissions::from_mode(mode)).unwrap();
            fs::create_dir(&locked).unwrap();
            fs::write(locked.join("file"), "x").unwrap();
            may(0o000);
            // The superuser reads everything.
            if fs::read_dir(&locked).is_err() {
                let below = Lost::from([path(&["Drive", "locked"])]);
                for _ in 0..2 {
                    assert_eq!(still(&settings, &Lost::from([drive.clone()])), below);
                }
                may(0o755);
                assert!(still(&settings, &below).is_empty());
                // Not read, but kept.
                may(0o000);
                assert!(still(&settings, &Lost::from([drive.clone()])).is_empty());
            }
            may(0o755);
        }
        assert!(still(&settings, &lost).is_empty());
        // Turned off.
        fs::remove_dir_all(root.join("Drive")).unwrap();
        settings.folders[1].on = false;
        assert!(still(&settings, &lost).is_empty());

        // On, but not among the folders looked at: nothing is known.
        settings.folders[1].on = true;
        let only = Lost::from([drive]);
        let documents = [&settings.folders[0]];
        assert_eq!(
            still_lost(only.clone(), &settings, &documents, &[], |_| true),
            only
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_note_is_written_only_when_it_changed_and_is_never_lost() {
        let (root, settings, _) = two_folders();
        let file = root.join("lost.json");
        let path = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let lost = Lost::from([path(&["Documents", "old.txt"])]);
        let everything = Lost::from([path(&["Documents"]), path(&["Drive"])]);
        // Nothing to note, nothing written.
        note_lost(&file, &Lost::new()).unwrap();
        assert!(!file.exists());
        note_lost(&file, &lost).unwrap();
        assert_eq!(read_lost(&file, &settings), lost);

        // No room for another file: the same note needs none, and a new one is still not forgotten.
        fs::create_dir(file.with_extension("tmp")).unwrap();
        note_lost(&file, &lost).unwrap();
        assert_eq!(read_lost(&file, &settings), lost);
        note_lost(&file, &Lost::from([path(&["Drive", "new"])])).unwrap();
        assert_eq!(read_lost(&file, &settings), everything);
        fs::remove_dir(file.with_extension("tmp")).unwrap();

        // A great many are noted by their folder.
        let many = (0..501).map(|n| path(&["Drive", &n.to_string()])).collect();
        note_lost(&file, &many).unwrap();
        assert_eq!(read_lost(&file, &settings), Lost::from([path(&["Drive"])]));

        // Disconnected meanwhile: the note goes too, and no backup is written.
        note_while_linked(&file, &lost, || true).unwrap();
        assert!(matches!(
            note_while_linked(&file, &lost, || false),
            Err(engine::Error::Stopped)
        ));
        assert!(!file.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_backup_that_lost_something_is_reported_as_partial() {
        let finished = |lost, folders: &[&str]| Finished {
            stats: engine::Stats::default(),
            manifest: String::new(),
            problems: 0,
            lost,
            folders: folders
                .iter()
                .map(|name| PartialFolder {
                    name: (*name).into(),
                    why: "missing".into(),
                })
                .collect(),
        };
        assert!(finished(true, &[]).partial() && finished(false, &["Drive"]).partial());
        assert!(!finished(false, &[]).partial());
    }

    #[test]
    fn backups_wait_for_cloud_after_a_takeover_unless_the_clock_was_wrong() {
        let settings = Settings {
            writes_from: Some(1_000_000),
            ..Default::default()
        };
        assert!(held_back(&settings, 999_999));
        assert!(!held_back(&settings, 1_000_000));
        assert!(!held_back(&settings, 1_000_000 - 3_600_001));
        assert!(!held_back(&Settings::default(), 0));
    }

    #[test]
    fn a_partial_backup_names_its_folders_and_why() {
        let unread = BTreeSet::from(["Drive", "Documents", "Never", "New"]);
        let lost = Lost::from([
            vec!["Never".to_string()],
            vec!["Photos".to_string(), "2019".to_string()],
        ]);
        let named = partial_folders(
            &unread,
            &lost,
            |name| name != "New" && name != "Never",
            |name| name == "Drive" || name == "Never",
        );
        let named: Vec<_> = named
            .iter()
            .map(|folder| (folder.name.as_str(), folder.why.as_str()))
            .collect();
        assert_eq!(
            named,
            [
                ("Documents", "unread"),
                ("Drive", "missing"),
                ("Never", "lost"),
                ("New", "never"),
                ("Photos", "lost"),
            ]
        );
    }

    /// The whole journey against tools/computer_backup_stand_in.mjs (Cloud and versioned S3, both local):
    /// link in the browser, back up twice, browse, restore back where they were and into another folder,
    /// keep a locked copy of the key, delete with the 30-day hold, keep the backups, disconnect.
    /// `node tools/test_computer_backup_e2e.mjs` starts the stand-in and runs this.
    #[test]
    #[ignore = "needs the local Cloud stand-in; run by tools/test_computer_backup_e2e.mjs"]
    fn end_to_end_against_local_cloud_and_s3_stand_ins() {
        use crate::computer_backup_cloud::Poll;
        assert!(
            std::env::var("FRAMELEAF_CLOUD_URL")
                .is_ok_and(|url| url.starts_with("http://127.0.0.1:")),
            "only a local stand-in"
        );
        let _store = crate::credentials::use_test_store();
        let root = std::env::temp_dir().join(format!("fd77-e2e-{}", uuid::Uuid::new_v4()));
        let home = root.join("home");
        std::env::set_var("HOME", &home);
        std::env::set_var("USERPROFILE", &home);
        std::env::set_var("FRAMELEAF_COMPUTER_BACKUP_DIR", root.join("data"));
        let write = |path: &str, body: &[u8]| {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        };
        let big: Vec<u8> = (0..3_000_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        write("Documents/Tax 2025.xlsx", b"version one");
        write("Documents/Receipts/March.pdf", b"receipt");
        write("Documents/.DS_Store", b"clutter");
        write("Desktop/note.txt", b"a note");
        write("Downloads/big.bin", &big);
        write(
            if cfg!(target_os = "macos") {
                "Pictures/Photos Library.photoslibrary/database"
            } else {
                "Pictures/photo.jpg"
            },
            b"photos",
        );

        // Connect Cloud: the device flow, approved in the browser, then the link.
        let cloud_url = cloud::cloud_url().unwrap();
        let (issuer, api) = cloud::discover(&cloud_url);
        let key = cloud::new_key();
        let start =
            cloud::device_start(&issuer, "Pat’s MacBook Pro", &key, "desktop/macos").unwrap();
        assert!(matches!(
            cloud::device_poll(&issuer, &start.device_code).unwrap(),
            Poll::Pending
        ));
        reqwest::blocking::get(&start.verification_uri_complete)
            .unwrap()
            .error_for_status()
            .unwrap();
        let Poll::Approved(token) = cloud::device_poll(&issuer, &start.device_code).unwrap() else {
            panic!("approved")
        };
        let instance_id = uuid::Uuid::now_v7().to_string();
        let link = cloud::register(
            &issuer,
            &api,
            &cloud_url,
            &token,
            &key,
            &instance_id,
            "Pat’s MacBook Pro",
            "desktop/macos",
        )
        .unwrap();
        assert_eq!(link.instance_id, instance_id);
        crate::credentials::save(LINK_CREDENTIAL, &link).unwrap();
        let cloud = Cloud::new(link.clone());
        if let Err(refusal) = cloud.grant("restore", None) {
            panic!("the plan covers this computer: {refusal:?}");
        }

        // Choose folders: Documents, Desktop and Downloads on, the photo library left out. Save the key. Schedule.
        let mut settings = load_settings();
        let names: Vec<(&str, bool)> = settings
            .folders
            .iter()
            .map(|f| (f.name.as_str(), f.on))
            .collect();
        assert_eq!(
            &names[..3],
            &[("Documents", true), ("Desktop", true), ("Downloads", true)]
        );
        assert!(settings.folders[3].photos && !settings.folders[3].on);
        settings.enabled = true;
        save_settings(&settings).unwrap();
        let code = ensure_recovery_key().unwrap();
        assert!(code.starts_with("FLRK-"));
        assert_eq!(ensure_recovery_key().unwrap(), code, "made once");

        // First backup.
        let now = RunOptions {
            now: true,
            offset_ms: 0,
        };
        assert!(run(&now).unwrap());
        let state = load_state();
        assert!(state.runs[0].ok, "{:?}", state.runs[0]);
        assert_eq!(
            state.runs[0].files, 4,
            "clutter and the photo library are left out"
        );
        assert_eq!(state.sizes["Documents"].files, 2);
        assert!(
            state
                .usage
                .is_some_and(|(mine, _, plan)| mine > 0 && plan == 1_000_000_000_000),
            "{:?}",
            state.usage
        );
        assert!(state.lease.is_none() && state.running.is_none());

        // Changes, and a second backup.
        write("Documents/Tax 2025.xlsx", b"version two");
        fs::remove_file(home.join("Desktop/note.txt")).unwrap();
        assert!(run(&now).unwrap());
        let history = cloud
            .get(&format!("/v2/backup/snapshots?vaultId={instance_id}"))
            .unwrap();
        assert_eq!(
            history["head"]["sequence"], 2,
            "two signed, chained receipts"
        );

        // Restore: date → browse → tick.
        let browser = open_browser().unwrap();
        assert_eq!(browser.snapshots.len(), 2);
        let (newest, oldest) = (
            browser.snapshots[0].0.clone(),
            browser.snapshots[1].0.clone(),
        );
        let names = |items: Vec<Item>| {
            items
                .into_iter()
                .map(|i| (i.name, i.folder))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(browser.list(&newest, &[]).unwrap()),
            [
                ("Desktop".into(), true),
                ("Documents".into(), true),
                ("Downloads".into(), true)
            ]
        );
        assert_eq!(
            names(browser.list(&oldest, &["Documents".into()]).unwrap()),
            [("Receipts".into(), true), ("Tax 2025.xlsx".into(), false)]
        );
        assert!(browser
            .list(&newest, &["Desktop".into()])
            .unwrap()
            .is_empty());

        // Back where they were: what is there now is kept and renamed.
        let settings = load_settings();
        let tick = |path: &[&str]| path.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let result = browser
            .restore(
                &oldest,
                &[
                    tick(&["Documents", "Tax 2025.xlsx"]),
                    tick(&["Desktop", "note.txt"]),
                ],
                None,
                &settings.places,
                &settings.folders,
                false,
            )
            .unwrap();
        assert_eq!(result.files, 2);
        assert_eq!(
            fs::read(home.join("Documents/Tax 2025.xlsx")).unwrap(),
            b"version one"
        );
        assert_eq!(fs::read(home.join("Desktop/note.txt")).unwrap(), b"a note");
        assert_eq!(result.moved_aside.len(), 1);
        let (_, aside) = &result.moved_aside[0];
        assert!(
            aside
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("Tax 2025 (before restore "),
            "{aside:?}"
        );
        assert_eq!(fs::read(aside).unwrap(), b"version two");

        // Into another folder; and a whole folder back in its own place.
        let other = root.join("Restored");
        browser
            .restore(
                &newest,
                &[tick(&["Downloads"])],
                Some(&other),
                &settings.places,
                &settings.folders,
                false,
            )
            .unwrap();
        assert_eq!(fs::read(other.join("Downloads/big.bin")).unwrap(), big);
        fs::remove_dir_all(home.join("Downloads")).unwrap();
        browser
            .restore(
                &newest,
                &[tick(&["Downloads"])],
                None,
                &settings.places,
                &settings.folders,
                false,
            )
            .unwrap();
        assert_eq!(fs::read(home.join("Downloads/big.bin")).unwrap(), big);

        // A locked copy of the key in Cloud opens only with its passphrase.
        let recovery = recovery_key().unwrap().unwrap();
        let blob =
            engine::escrow::wrap_bucket_key(&recovery, "correct horse battery", None).unwrap();
        cloud
            .call(
                reqwest::Method::PUT,
                "/v1/backup/escrow",
                Some(serde_json::to_value(&blob).unwrap()),
            )
            .unwrap();
        let back: engine::escrow::KeyEscrowBlob =
            serde_json::from_value(cloud.get("/v1/backup/escrow").unwrap()).unwrap();
        assert_eq!(
            engine::escrow::unwrap_bucket_key(&back, "correct horse battery").unwrap(),
            recovery
        );

        // A chosen folder that is not there keeps what it held, and the run says so. One that never was backed
        // up is simply left out; one only an earlier backup holds stops the clean-up.
        let mut settings = load_settings();
        add_folder(&mut settings, &home.join("Never")).unwrap();
        save_settings(&settings).unwrap();
        update_state(|state| state.last_prune = None);
        fs::rename(home.join("Downloads"), home.join("unplugged")).unwrap();
        assert!(run(&now).unwrap());
        let state = load_state();
        assert_eq!(state.problem.as_deref(), Some("computer_backup_partial"));
        assert_eq!(
            state.partial,
            [PartialFolder {
                name: "Downloads".into(),
                why: "missing".into(),
            }]
        );
        assert!(!state.runs[0].ok && state.skipped == 1);
        assert!(state.last_prune.is_some(), "kept, so nothing is lost");
        assert_eq!(state.sizes["Downloads"].files, 1);
        assert!(!state.sizes.contains_key("Never"));
        fs::rename(home.join("unplugged"), home.join("Downloads")).unwrap();
        assert!(run(&now).unwrap());
        let state = load_state();
        assert!(state.runs[0].ok && state.problem.is_none() && state.skipped == 0);
        assert!(state.partial.is_empty());
        let mut earlier = settings.clone();
        earlier.places = load_settings().places;
        assert!(!earlier.places.iter().any(|(name, _)| name == "Never"));
        earlier.places.push((
            "Never".into(),
            home.join("Never").to_string_lossy().into_owned(),
        ));
        save_settings(&earlier).unwrap();
        // A run that ends right after its snapshot is stored has already noted it.
        reqwest::blocking::Client::new()
            .post(cloud_url.join("stand-in/refuse-receipt").unwrap())
            .send()
            .unwrap();
        assert_eq!(run(&now).unwrap_err(), "region-unavailable");
        assert!(fs::read_to_string(lost_path()).unwrap().contains("Never"));
        update_state(|state| state.last_prune = None);
        assert!(run(&now).unwrap());
        let state = load_state();
        assert!(!state.runs[0].ok && state.last_prune.is_none());
        assert!(fs::read_to_string(lost_path()).unwrap().contains("Never"));
        // Remembered when nothing else says so any more; there again, it is backed up and the clean-up goes on.
        earlier.places = settings.places.clone();
        save_settings(&earlier).unwrap();
        assert!(run(&now).unwrap());
        assert!(!load_state().runs[0].ok && load_state().last_prune.is_none());
        write("Never/back.txt", b"back");
        assert!(run(&now).unwrap());
        assert!(load_state().runs[0].ok && load_state().last_prune.is_some());
        assert_eq!(fs::read_to_string(lost_path()).unwrap(), "[]");
        settings.folders.pop();
        save_settings(&settings).unwrap();
        assert!(run(&now).unwrap());
        let state = load_state();
        assert!(state.runs[0].ok && state.last_prune.is_some());

        // A scheduled run that could not start is tried again at its time, and then waits for the schedule.
        let scheduled = RunOptions {
            now: false,
            offset_ms: 0,
        };
        let mut waiting = load_settings();
        waiting.schedule.wait_on_battery = false;
        waiting.schedule.stop_by = None;
        save_settings(&waiting).unwrap();
        assert!(!run(&scheduled).unwrap(), "already ran");
        let runs = |settings: &Settings| {
            save_settings(settings).unwrap();
            run(&now).unwrap_err()
        };
        let mut gone = load_settings();
        gone.folders
            .retain(|folder| !Path::new(&folder.path).is_dir());
        gone.folders.push(Folder {
            id: "gone".into(),
            name: "Gone".into(),
            path: home.join("Gone").to_string_lossy().into_owned(),
            on: true,
            photos: false,
        });
        // Looked at here, before Cloud is asked for anything.
        let other = uuid::Uuid::new_v4().to_string();
        cloud.take_lease(&other, "backup").unwrap();
        assert_eq!(runs(&gone), "computer_backup_no_folders");
        save_settings(&waiting).unwrap();
        cloud.release_lease(&other);
        cloud.take_lease(&other, "backup").unwrap();
        assert_eq!(run(&now).unwrap_err(), "lease-held");
        assert!(load_state().retry_at.is_some_and(|at| at > now_ms()));
        assert!(!run(&scheduled).unwrap(), "not yet");
        cloud.release_lease(&other);
        update_state(|state| state.retry_at = Some(now_ms()));
        assert!(run(&scheduled).unwrap());
        assert!(load_state().retry_at.is_none() && load_state().runs[0].ok);
        assert!(!run(&scheduled).unwrap());

        // Delete with the 30-day hold: backups can't write, restores still work; Keep My Backups undoes it.
        cloud.post("/v1/backup/purge", json!({})).unwrap();
        refresh_cloud(&cloud);
        assert!(load_state().purge.is_some());
        write("Documents/later.txt", b"later");
        let refused = run(&now).unwrap_err();
        assert!(
            refused == "backup-read-only" || refused == "computer_backup_read_only",
            "{refused}"
        );
        assert_eq!(
            open_browser().unwrap().snapshots.len(),
            10,
            "restores keep working during the hold"
        );
        cloud
            .call(reqwest::Method::DELETE, "/v1/backup/purge", None)
            .unwrap();
        refresh_cloud(&cloud);
        assert!(load_state().purge.is_none());
        assert!(run(&now).unwrap());
        assert_eq!(open_browser().unwrap().snapshots.len(), 11);

        // Disconnect: Cloud no longer accepts this computer.
        cloud
            .call(reqwest::Method::DELETE, "/v1/instance", None)
            .unwrap();
        assert!(Cloud::new(link).get("/v1/backup/usage").is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn browser_skips_damaged_non_head_snapshot_while_enforcing_signed_head_and_last_held() {
        let store = Arc::new(engine::MemoryStore::new());
        let key = [0x33u8; 32];
        let mut repo = Repository::init(store.clone(), &key, None, None).unwrap();
        let root =
            std::env::temp_dir().join(format!("frameleaf-browser-damage-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("Documents")).unwrap();
        fs::write(root.join("Documents/a.txt"), b"alpha").unwrap();
        let first = engine::backup(
            &mut repo,
            &engine::fs_source(&root),
            &BackupOptions::default(),
        )
        .unwrap();
        fs::write(root.join("Documents/b.txt"), b"beta").unwrap();
        let second = engine::backup(
            &mut repo,
            &engine::fs_source(&root),
            &BackupOptions::default(),
        )
        .unwrap();
        // Corrupt the second snapshot; `last_held` treats it as damaged (`Ok(None)`), and a third
        // backup still publishes cleanly.
        store
            .objects
            .lock()
            .unwrap()
            .get_mut(&second.key)
            .unwrap()
            .0[0] ^= 0xff;
        assert_eq!(last_held(&mut repo).unwrap(), None);
        fs::write(root.join("Documents/c.txt"), b"gamma").unwrap();
        let third = engine::backup(
            &mut repo,
            &engine::fs_source(&root),
            &BackupOptions::default(),
        )
        .unwrap();

        // With `third` as signed head: `third` and `first` open, damaged `second` is skipped.
        assert!(read_browser_snapshot(&repo, &third.key, Some(&third.key))
            .unwrap()
            .is_some());
        assert!(read_browser_snapshot(&repo, &second.key, Some(&third.key))
            .unwrap()
            .is_none());
        assert!(read_browser_snapshot(&repo, &first.key, Some(&third.key))
            .unwrap()
            .is_some());
        // If the signed head itself is damaged, refuse instead of silently dropping it.
        assert_eq!(
            read_browser_snapshot(&repo, &second.key, Some(&second.key)).unwrap_err(),
            "computer_backup_history_invalid"
        );
        // If `config` is missing (unmounted/outage), missing snapshots fail instead of skipping.
        store.delete("config").unwrap();
        assert!(read_browser_snapshot(&repo, "s/000000000099-deadbeef", None).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}

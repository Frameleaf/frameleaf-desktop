//! FL-1038: the Catalogs page. A catalog's folders are backed up as watched folders (they join
//! Folders to back up, `folder_watch`), and once their photos are in the library what the catalog
//! says about each one goes to the server (`POST /api/photo-sources/:id/catalog-metadata`), 500 at
//! a time. Nothing is ever written to the catalog, its folders or its photos.
//!
//! A photo is matched to the library through the folder backup: when a file is verified, the
//! source item it became is noted (`record_verified`), and the catalog's photo under the same root
//! and relative path is sent with that item's id, which is how the server finds the photo.
//!
//! Catalogs are read again here, not by the page (`start`): every minute, a catalog whose folders
//! have verified photos since its last read is read and what changed is sent.
//!
//! ponytail: a folder backed up before this noted its items has no notes, and its photos don't
//! get their details (`EARLIER`, said on the page): noting them would mean sending every file of
//! the folder again, as the upload has no way to ask the server about a file before sending it.
//! A server call that names a file's item by its path would let them be read in.
use crate::{
    catalog_read::{self, App, Catalog, Summary},
    connection::{normalize_server, SavedConnection},
    folder_watch,
    source_consent::CatalogMarker,
    transport, DesktopState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};

/// The server's limit per request (`PhotoSourceCatalogMetadataDto.items`).
const BATCH: usize = 500;
const LEDGER: &str = "verified-items.jsonl";
/// FL-1039: the originals a Photos library's watched folder may back up, and the library's
/// database stamp they were read at (`catalog_read::stamp`).
const ALLOWED: &str = "catalog-allowed.txt";
const ALLOWED_STAMP: &str = "catalog-allowed.stamp";
/// FL-1039: how soon a Capture One catalog or the Photos library that changed is read again on its
/// own, and how often the Photos library is read at most: each read copies its whole database.
const CHANGED_MS: u64 = 15 * 60 * 1000;
/// A folder of the catalog that isn't backed up.
const NOT_BACKED_UP: &str = "catalog_folder_not_backed_up";
/// A folder backed up before its items were noted: its photos don't get their details.
const EARLIER: &str = "catalog_folder_backed_up_earlier";
/// The catalog chosen on the page and what the review showed, until it is read or another is chosen.
static REVIEW: std::sync::Mutex<Option<(App, PathBuf, Summary)>> = std::sync::Mutex::new(None);
const SNAPSHOTS: &str = "catalog-snapshots";
/// One read at a time, so two never send the same photos or overwrite each other's record.
static READING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Notes the source item a verified file became, in the folder's own import journal. Best effort:
/// a photo whose note is lost is simply not given its catalog details.
pub(crate) fn record_verified(journal: &Path, relative: &str, item: &str) {
    let Ok(line) = serde_json::to_string(&(item, relative)) else {
        return;
    };
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = options
        .open(journal.join(LEDGER))
        .and_then(|mut file| writeln!(file, "{line}"));
}

/// FL-1039: for a Photos library's watched folder, the only files it may back up: those the
/// library shows. Never a hidden photo, so nothing until the library has been read. `None` for
/// any other folder. `journal` is the folder's import journal, `root` its folder (`originals`).
pub(crate) fn shown(
    journal: &Path,
    root: &Path,
    consent: &crate::source_consent::Consent,
) -> Option<Shown> {
    let library = consent
        .catalog
        .as_ref()
        .is_some_and(|catalog| catalog.app == App::Photos.server_id());
    if !library {
        return None;
    }
    let mut shown = Shown {
        journal: journal.to_path_buf(),
        library: root.parent().unwrap_or(root).to_path_buf(),
        files: allowed_in(journal),
    };
    // Photos added since the list was read come in, read again at most every so often.
    let age = std::fs::metadata(journal.join(ALLOWED_STAMP))
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .map_or(u64::MAX, |age| age.as_millis() as u64);
    if age >= CHANGED_MS && shown.stale() {
        let _ = shown.refresh();
    }
    Some(shown)
}
/// The files a Photos library's watched folder may back up, as last read.
pub(crate) struct Shown {
    journal: PathBuf,
    library: PathBuf,
    pub(crate) files: HashSet<String>,
}
impl Shown {
    /// The library changed since the list was read, or can't be looked at.
    fn stale(&self) -> bool {
        let now = catalog_read::stamp(App::Photos, &self.library);
        now.is_none() || std::fs::read_to_string(self.journal.join(ALLOWED_STAMP)).ok() != now
    }
    /// Just before files are backed up: the library is read again if it changed since the list
    /// was, so a photo hidden or deleted since isn't backed up. When it can't be read, nothing is.
    /// ponytail: a photo hidden after this, while its batch uploads, still goes; as does one
    /// hidden after it was backed up, which stays in the library.
    pub(crate) fn current(&mut self) -> Result<(), String> {
        if self.stale() {
            self.refresh()?;
        }
        Ok(())
    }
    fn refresh(&mut self) -> Result<(), String> {
        let stamp = catalog_read::stamp(App::Photos, &self.library);
        let base = self
            .journal
            .parent()
            .and_then(Path::parent)
            .ok_or("catalog_storage_failed")?;
        let catalog = catalog_read::read(App::Photos, &self.library, &scratch(base)?)?;
        let files = backed_up(&catalog, 0);
        write_allowed_in(&self.journal, &files, stamp.as_deref())?;
        self.files = files.into_iter().map(str::to_string).collect();
        Ok(())
    }
}
fn allowed_in(journal: &Path) -> HashSet<String> {
    crate::runtime_store::read_bounded(&journal.join(ALLOWED), 256 << 20)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}
/// The files of a catalog's folder its watched folder backs up: not one Photos keeps outside the
/// library.
fn backed_up(catalog: &Catalog, root: usize) -> Vec<&str> {
    catalog
        .photos
        .iter()
        .filter(|photo| {
            photo.root == root && catalog.elsewhere.get(&photo.key) != Some(&"referenced")
        })
        .map(|photo| photo.relative.as_str())
        .collect()
}
/// Writes the files a Photos library's watched folder may back up, all at once, then the stamp
/// they were read at.
fn write_allowed(
    base: &Path,
    source: &str,
    files: &[&str],
    stamp: Option<&str>,
) -> Result<(), String> {
    if uuid::Uuid::parse_str(source).is_err() {
        return Err("catalog_storage_failed".into());
    }
    crate::runtime_store::private_directory(&base.join("photo-imports"))?;
    let journal = base.join("photo-imports").join(source);
    crate::runtime_store::private_directory(&journal)?;
    write_allowed_in(&journal, files, stamp)
}
fn write_allowed_in(journal: &Path, files: &[&str], stamp: Option<&str>) -> Result<(), String> {
    static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = WRITE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let write = |name: &str, text: &str| {
        let temporary = journal.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
        std::fs::write(&temporary, text)
            .and_then(|_| std::fs::rename(&temporary, journal.join(name)))
            .map_err(|_| {
                let _ = std::fs::remove_file(&temporary);
                "catalog_storage_failed".to_string()
            })
    };
    write(ALLOWED, &files.join("\n"))?;
    write(ALLOWED_STAMP, stamp.unwrap_or_default())
}

/// Each verified file of a source (`/`-separated, under its folder) and its newest source item.
/// ponytail: a path is matched exactly as the catalog spells it; a file whose name differs only
/// in case or Unicode form from the catalog's is not matched and keeps its details out.
fn ledger(base: &Path, source: &str) -> HashMap<String, String> {
    let mut items = HashMap::new();
    if uuid::Uuid::parse_str(source).is_err() {
        return items;
    }
    let root = base.join("photo-imports").join(source);
    // A watched folder's batches are journaled in `watch-batch`, after any one-time copy.
    for file in [root.join(LEDGER), root.join("watch-batch").join(LEDGER)] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in text.lines() {
            if let Ok((item, relative)) = serde_json::from_str::<(String, String)>(line) {
                items.insert(relative.replace('\\', "/"), item);
            }
        }
    }
    items
}

/// What the page keeps about a catalog it has read, per library.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: String,
    #[serde(flatten)]
    summary: Summary,
    /// Each of the catalog's folders that is backed up, and its watched folder's source id.
    sources: BTreeMap<String, String>,
    /// The folders the person saw in the review: only these are added to Folders to back up.
    /// A folder the catalog gains later is listed and left for the person to add.
    #[serde(default)]
    approved: BTreeSet<String>,
    /// Why a folder of the catalog is not backed up (an error code), by folder.
    #[serde(default)]
    problems: BTreeMap<String, String>,
    /// Why the last read stopped, until a read gets through.
    #[serde(default)]
    error: Option<String>,
    /// When it was last read, whether or not the read got through.
    #[serde(default)]
    last_attempt: Option<u64>,
    /// FL-1039: the catalog database's stamp when it was last read through.
    #[serde(default)]
    stamp: Option<String>,
    /// ponytail: what changed is told by a digest of what was sent for each photo (by the
    /// catalog's own id), not by the catalog's modification times: the whole catalog is read
    /// again each time, which is seconds even for a large one, and only changes are sent.
    sent: BTreeMap<String, String>,
    last_read: Option<u64>,
    /// Files the server had verified across the catalog's folders when it was last read.
    verified_at_read: u64,
    /// Photos whose details the library has.
    brought: u64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogView {
    id: String,
    #[serde(flatten)]
    summary: Summary,
    sources: BTreeMap<String, String>,
    problems: BTreeMap<String, String>,
    error: Option<String>,
    last_read: Option<u64>,
    verified_at_read: u64,
    brought: u64,
}
impl Record {
    fn view(self) -> CatalogView {
        CatalogView {
            id: self.id,
            summary: self.summary,
            sources: self.sources,
            problems: self.problems,
            error: self.error,
            last_read: self.last_read,
            verified_at_read: self.verified_at_read,
            brought: self.brought,
        }
    }
    fn marker(&self) -> CatalogMarker {
        CatalogMarker {
            app: App::parse(&self.summary.app)
                .map_or("catalog", App::server_id)
                .into(),
            catalog_id: self.id.clone(),
            name: catalog_read::label(&self.summary.name, 256).unwrap_or_else(|| "Catalog".into()),
        }
    }
}

/// The records of the signed-in library: `catalogs/<library>/<id>.json` in the app's data.
fn store(base: &Path, saved: &SavedConnection) -> Result<PathBuf, String> {
    let library = format!(
        "{:x}",
        Sha256::digest(format!("{}\n{}", saved.server_id, saved.account_id))
    );
    let folder = base.join("catalogs");
    crate::runtime_store::private_directory(&folder)?;
    let folder = folder.join(&library[..16]);
    crate::runtime_store::private_directory(&folder)?;
    Ok(folder)
}
fn records(folder: &Path) -> Vec<Record> {
    let mut found: Vec<Record> = std::fs::read_dir(folder)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
                .filter_map(|entry| {
                    let bytes = crate::runtime_store::read_bounded(&entry.path(), 64 << 20).ok()?;
                    serde_json::from_slice(&bytes).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    // The newest read first; one still to be read before all.
    found.sort_by_key(|record| std::cmp::Reverse(record.last_read.unwrap_or(u64::MAX)));
    found
}
fn save(folder: &Path, record: &Record) -> Result<(), String> {
    let bytes = serde_json::to_vec(record).map_err(|_| "catalog_storage_failed")?;
    let temporary = folder.join(format!(".{}.tmp", record.id));
    std::fs::write(&temporary, bytes)
        .and_then(|_| std::fs::rename(&temporary, folder.join(format!("{}.json", record.id))))
        .map_err(|_| {
            let _ = std::fs::remove_file(&temporary);
            "catalog_storage_failed".into()
        })
}
fn list(folder: &Path) -> Vec<CatalogView> {
    records(folder).into_iter().map(Record::view).collect()
}

fn scratch(base: &Path) -> Result<PathBuf, String> {
    let scratch = base.join(SNAPSHOTS);
    crate::runtime_store::private_directory(&scratch)?;
    Ok(scratch)
}
/// Reads the catalog and works out what is there now, off the async runtime.
async fn read(
    app: App,
    path: PathBuf,
    base: PathBuf,
) -> Result<(Catalog, Summary, Vec<bool>), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let catalog = catalog_read::read(app, &path, &scratch(&base)?)?;
        let (summary, present) = catalog_read::summarize(app, &path, &catalog);
        Ok((catalog, summary, present))
    })
    .await
    .map_err(|_| "catalog_unreadable")?
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |value| value.as_millis() as u64)
}
/// What the server was sent for a photo, so the same thing is not sent again.
fn digest(item: &str, details: &Value) -> String {
    let digest = Sha256::digest(format!("{item}\n{details}"));
    format!("{digest:x}")[..16].to_string()
}

/// The photos to send: there now, backed up, and changed since they were last sent.
/// Each is `(source, catalog key, digest, item)`.
fn changes(
    catalog: &Catalog,
    summary: &Summary,
    present: &[bool],
    sources: &BTreeMap<String, String>,
    sent: &BTreeMap<String, String>,
    ledgers: &HashMap<String, HashMap<String, String>>,
) -> Vec<(String, String, String, Value)> {
    let mut found = Vec::new();
    // The server refuses a batch naming one item twice.
    let mut items = HashSet::new();
    for (photo, here) in catalog.photos.iter().zip(present) {
        let Some(source) = sources.get(&summary.roots[photo.root].path) else {
            continue;
        };
        let Some(item) = ledgers
            .get(source)
            .and_then(|ledger| ledger.get(&photo.relative))
        else {
            continue;
        };
        if !here || !items.insert(item) {
            continue;
        }
        let Ok(mut value) = serde_json::to_value(&photo.details) else {
            continue;
        };
        let digest = digest(item, &value);
        if sent.get(&photo.key) == Some(&digest) {
            continue;
        }
        value["itemId"] = json!(item);
        found.push((source.clone(), photo.key.clone(), digest, value));
    }
    found
}

/// Sends one batch; each item's id and the server's answer for it.
async fn post(
    client: &reqwest::Client,
    saved: &SavedConnection,
    source: &str,
    items: Vec<Value>,
) -> Result<Vec<(String, String)>, String> {
    let url = normalize_server(&saved.server)?
        .join(&format!("api/photo-sources/{source}/catalog-metadata"))
        .map_err(|_| "catalog_server_unavailable")?;
    let response = client
        .post(url)
        .bearer_auth(&saved.token)
        // Tags and albums for 500 photos can take the server a while.
        .timeout(std::time::Duration::from_secs(300))
        .json(&json!({ "items": items }))
        .send()
        .await
        .map_err(|_| "catalog_server_unavailable")?;
    // The server doesn't have this folder (it was removed there) or won't let this account add
    // to it: it isn't backed up, and isn't tried again on its own.
    let status = response.status().as_u16();
    if matches!(status, 403 | 404) {
        return Err(NOT_BACKED_UP.into());
    }
    // Refused for this folder: the other folders carry on, and it is sent again later.
    if (400..500).contains(&status) && !matches!(status, 401 | 408 | 429) {
        return Err("catalog_folder_refused".into());
    }
    let value: Value = transport::json_limit(response, 8 << 20).await?;
    Ok(value["items"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some((
                        item["itemId"].as_str()?.to_lowercase(),
                        item["status"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Whether the server takes catalog details: one that does refuses a request with no photos as
/// invalid (400); one from before catalogs doesn't know the address (404).
async fn supported(client: &reqwest::Client, saved: &SavedConnection) -> Result<(), String> {
    let url = normalize_server(&saved.server)?
        .join(&format!(
            "api/photo-sources/{}/catalog-metadata",
            uuid::Uuid::new_v4()
        ))
        .map_err(|_| "catalog_server_unavailable")?;
    let response = client
        .post(url)
        .bearer_auth(&saved.token)
        .json(&json!({ "items": [] }))
        .send()
        .await
        .map_err(|_| "catalog_server_unavailable")?;
    match response.status().as_u16() {
        400 => Ok(()),
        404 | 405 => Err("catalog_server_update_required".into()),
        _ => Err("catalog_server_unavailable".into()),
    }
}

/// Holds the library while a folder is added or sent through again, as Folders to back up does,
/// so a switch to another library can't land in between. Fails if it switched during the read.
async fn hold<'a>(
    state: &'a DesktopState,
    saved: &SavedConnection,
) -> Result<tokio::sync::MutexGuard<'a, Option<SavedConnection>>, String> {
    let current = state.0.lock().await;
    let same = current
        .as_ref()
        .is_some_and(|now| now.server_id == saved.server_id && now.account_id == saved.account_id);
    if !same {
        return Err("sign_in_required".into());
    }
    Ok(current)
}

/// Reads the catalog again and sends what changed for the photos already in the library. Why it
/// stopped, if it did, is kept with the catalog for the page.
async fn refresh(
    app: &AppHandle,
    saved: &SavedConnection,
    base: &Path,
    folder: &Path,
    record: &mut Record,
) -> Result<(), String> {
    record.last_attempt = Some(now());
    let result = read_in(app, saved, base, folder, record).await;
    record.error = result.as_ref().err().cloned();
    save(folder, record)?;
    result
}

async fn read_in(
    app: &AppHandle,
    saved: &SavedConnection,
    base: &Path,
    folder: &Path,
    record: &mut Record,
) -> Result<(), String> {
    let client = transport::client()?;
    supported(&client, saved).await?;
    let kind = App::parse(&record.summary.app)?;
    // Taken before the read, so a change made during it is read next time.
    let stamp = catalog_read::stamp(kind, Path::new(&record.summary.path));
    let (catalog, summary, present) = read(
        kind,
        PathBuf::from(&record.summary.path),
        base.to_path_buf(),
    )
    .await?;
    record.summary = summary;
    record.problems.clear();
    let marker = record.marker();
    // Each folder's watched folder as it is now. One removed from Folders to back up is let go
    // and not added back; one added there (again) is used. A folder whose drive isn't connected
    // keeps what it had.
    for root in record.summary.roots.clone() {
        if !root.present {
            continue;
        }
        let path = Path::new(&root.path);
        let state = app.state::<DesktopState>();
        let mut selection = String::new();
        // Looked up with the library held, then let go while a new folder is looked through, then
        // held again to add it (`add_for_catalog` uses one added meanwhile).
        let added = loop {
            let held = hold(state.inner(), saved).await?;
            let watched = folder_watch::watched_at(&folder_watch::watched(app, saved), path)
                .map(|folder| folder.id.clone());
            if watched.is_none() && record.sources.remove(&root.path).is_some() {
                record.approved.remove(&root.path);
            }
            if watched.is_none() && !record.approved.contains(&root.path) {
                break None;
            }
            if watched.is_none() && selection.is_empty() {
                drop(held);
                match folder_watch::select_for_catalog(app, path, &marker).await {
                    Ok(picked) => selection = picked,
                    Err(code) => break Some(Err(code)),
                }
                continue;
            }
            break Some(
                folder_watch::add_for_catalog(app, saved, path, &selection, marker.clone()).await,
            );
        };
        // A folder that can't be added (eight are already backed up, say) is skipped and says
        // why; the others carry on. One that was added but its server didn't take it yet is kept,
        // so taking it out of Folders to back up later is seen here.
        match added {
            None => {
                record.problems.insert(root.path, NOT_BACKED_UP.into());
            }
            Some(Ok((source, registered))) => {
                record.sources.insert(root.path.clone(), source);
                if let Err(code) = registered {
                    record.problems.insert(root.path, code);
                }
            }
            Some(Err(code)) => {
                record.sources.remove(&root.path);
                record.problems.insert(root.path, code);
            }
        }
        save(folder, record)?;
    }
    let sources: Vec<String> = record.sources.values().cloned().collect();
    // A Photos library's folder backs up what the library shows now, and nothing hidden.
    if kind == App::Photos {
        for (index, root) in record.summary.roots.iter().enumerate() {
            let Some(source) = record.sources.get(&root.path) else {
                continue;
            };
            write_allowed(base, source, &backed_up(&catalog, index), stamp.as_deref())?;
        }
    }
    // Counted before the notes are read, so a file verified meanwhile is read next time.
    let watched = folder_watch::watched(app, saved);
    let verified = verified(&watched, &sources);
    let ledgers: HashMap<String, HashMap<String, String>> = sources
        .iter()
        .map(|source| (source.clone(), ledger(base, source)))
        .collect();
    for (root, source) in &record.sources {
        if earlier(&watched, source, &ledgers[source]) {
            record
                .problems
                .entry(root.clone())
                .or_insert_with(|| EARLIER.into());
        }
    }
    let changed = changes(
        &catalog,
        &record.summary,
        &present,
        &record.sources,
        &record.sent,
        &ledgers,
    );
    let mut by_source: BTreeMap<String, Vec<(String, String, Value)>> = BTreeMap::new();
    for (source, key, digest, value) in changed {
        by_source
            .entry(source)
            .or_default()
            .push((key, digest, value));
    }
    let mut result = Ok(());
    'send: for (source, items) in by_source {
        for batch in items.chunks(BATCH) {
            let wanted: HashMap<String, (&String, &String)> = batch
                .iter()
                .filter_map(|(key, digest, value)| {
                    Some((value["itemId"].as_str()?.to_lowercase(), (key, digest)))
                })
                .collect();
            let answers = match post(
                &client,
                saved,
                &source,
                batch.iter().map(|(_, _, value)| value.clone()).collect(),
            )
            .await
            {
                Ok(answers) => answers,
                // This folder only: its photos are sent again on the next read.
                Err(code) if code == "catalog_folder_refused" || code == NOT_BACKED_UP => {
                    for (root, mapped) in &record.sources {
                        if *mapped == source {
                            record.problems.insert(root.clone(), code.clone());
                        }
                    }
                    break;
                }
                // The server can't be reached: nothing more gets through this time.
                Err(code) => {
                    result = Err(code);
                    break 'send;
                }
            };
            for (item, status) in answers {
                // Not verified yet: sent again on the next read. Anything else is settled,
                // including a photo the library no longer has.
                if status == "notReady" {
                    continue;
                }
                if let Some((key, digest)) = wanted.get(&item) {
                    record.sent.insert((*key).clone(), (*digest).clone());
                }
            }
        }
    }
    let keys: HashSet<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    record.sent.retain(|key, _| keys.contains(key.as_str()));
    record.brought = catalog
        .photos
        .iter()
        .zip(&present)
        .filter(|(photo, here)| **here && record.sent.contains_key(&photo.key))
        .count() as u64;
    if result.is_ok() {
        record.last_read = Some(now());
        record.verified_at_read = verified;
        record.stamp = stamp;
    }
    result
}

/// At launch: clears copies a read cut short left behind, and reads catalogs from here on, every
/// minute, while their folders have verified photos whose details are still to send.
pub(crate) fn start(app: &AppHandle) {
    if let Ok(base) = crate::import_base(app) {
        let _ = std::fs::remove_dir_all(base.join(SNAPSHOTS));
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            read_due(&app).await;
        }
    });
}
/// How long a folder that couldn't be added, or a read that stopped, waits before the background
/// read tries again.
const RETRY_MS: u64 = 10 * 60 * 1000;
/// Not tried again on its own: the person left the folder out, or it was backed up before.
fn retryable(code: &str) -> bool {
    code != NOT_BACKED_UP && code != EARLIER
}
/// Whether the background read reads a catalog now: never read; a folder's watched folder changed;
/// its folders verified photos since the last read; a folder that couldn't be added (all eight
/// in use, say) is due another try; or the catalog itself `changed` a while ago. After a read that
/// stopped, only once it's due another try. The Photos library at most every `CHANGED_MS`.
fn due(record: &Record, moved: bool, verified: u64, changed: bool, at: u64) -> bool {
    let since = |gap: u64| {
        record
            .last_attempt
            .is_none_or(|attempt| at.saturating_sub(attempt) >= gap)
    };
    if record.error.is_some() {
        return since(RETRY_MS);
    }
    if record.last_read.is_none() {
        return true;
    }
    if record.summary.app == App::Photos.id() && !since(CHANGED_MS) {
        return false;
    }
    let retry = record.problems.values().any(|code| retryable(code));
    moved
        || verified > record.verified_at_read
        || (retry && since(RETRY_MS))
        || (changed && since(CHANGED_MS))
}
/// FL-1039: a Capture One catalog or the Photos library changed since it was last read: photos
/// added there (a Photos library's new photos are backed up only once it's read) and new details.
/// ponytail: a Lightroom Classic catalog's own changes wait for its folders' next photos or Read
/// Again; it changes all the while Lightroom is open.
fn changed(record: &Record) -> bool {
    let Ok(kind) = App::parse(&record.summary.app) else {
        return false;
    };
    if kind == App::Lightroom {
        return false;
    }
    let now = catalog_read::stamp(kind, Path::new(&record.summary.path));
    now.is_some() && now != record.stamp
}
/// Files the server has verified across these watched folders.
fn verified(watched: &[folder_watch::Watched], sources: &[String]) -> u64 {
    watched
        .iter()
        .filter(|folder| sources.contains(&folder.id))
        .map(|folder| folder.files)
        .sum()
}
/// A folder with more verified files than notes was backed up, at least in part, before notes
/// were kept. ponytail: counted, not compared file by file.
fn earlier(
    watched: &[folder_watch::Watched],
    source: &str,
    ledger: &HashMap<String, String>,
) -> bool {
    verified(watched, &[source.to_string()]) > ledger.len() as u64
}
/// A folder taken out leaves fewer verified than at the last read: counted from there, so what
/// the others verify next is still new. True when it changed.
fn settle(record: &mut Record, verified: u64) -> bool {
    let lower = verified < record.verified_at_read;
    if lower {
        record.verified_at_read = verified;
    }
    lower
}
async fn read_due(app: &AppHandle) {
    let Some(saved) = app.state::<DesktopState>().0.lock().await.clone() else {
        return;
    };
    // A read the person started is under way.
    let Ok(_one) = READING.try_lock() else {
        return;
    };
    let Ok(base) = crate::import_base(app) else {
        return;
    };
    let Ok(folder) = store(&base, &saved) else {
        return;
    };
    // Read once for every catalog.
    let watched = folder_watch::watched(app, &saved);
    let mut read = false;
    for mut record in records(&folder) {
        // Each folder's watched folder as it is now: one added again under a new source counts.
        let mut moved = false;
        let sources: Vec<String> = record
            .sources
            .iter()
            .map(
                |(root, source)| match folder_watch::watched_at(&watched, Path::new(root)) {
                    Some(now) if now.id != *source => {
                        moved = true;
                        now.id.clone()
                    }
                    _ => source.clone(),
                },
            )
            .collect();
        let verified = verified(&watched, &sources);
        if settle(&mut record, verified) {
            let _ = save(&folder, &record);
        }
        // Read once the folders settle, not while they upload.
        if !due(&record, moved, verified, changed(&record), now())
            || folder_watch::uploading(app, &sources)
        {
            continue;
        }
        let _ = refresh(app, &saved, &base, &folder, &mut record).await;
        read = true;
    }
    if read {
        let _ = app.emit_to("main", "catalogs", &list(&folder));
    }
}

async fn session(state: &State<'_, DesktopState>) -> Result<SavedConnection, String> {
    state
        .0
        .lock()
        .await
        .clone()
        .ok_or_else(|| "sign_in_required".into())
}

/// Choose Catalog…: picks the catalog file and reads it for the review. Nothing is backed up yet.
#[tauri::command]
pub(crate) async fn choose_catalog(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    kind: String,
) -> Result<Option<Summary>, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::require_local(&window)?;
    session(&state).await?;
    let kind = App::parse(&kind)?;
    let base = crate::import_base(&app)?;
    let picker = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        let dialog = picker.dialog().file();
        let dialog = match kind {
            App::Lightroom => dialog
                .set_title("Choose a Lightroom Classic catalog")
                .add_filter("Lightroom Classic catalog", &["lrcat"]),
            // A Mac shows the `.cocatalog` package as one file; on Windows it's a folder, and
            // the database inside it is the file to choose.
            App::CaptureOne => dialog
                .set_title("Choose a Capture One catalog")
                .add_filter("Capture One catalog", &["cocatalog", "cocatalogdb"]),
            App::Photos => {
                let dialog = dialog
                    .set_title("Choose your Photos library")
                    .add_filter("Photos library", &["photoslibrary"]);
                match std::env::var_os("HOME") {
                    Some(home) => dialog.set_directory(PathBuf::from(home).join("Pictures")),
                    None => dialog,
                }
            }
        };
        dialog.blocking_pick_file()
    })
    .await
    .map_err(|_| "catalog_unavailable")?;
    let Some(picked) = picked else {
        return Ok(None);
    };
    let path = catalog_read::location(kind, picked.into_path().map_err(|_| "catalog_unavailable")?);
    let summary = review(kind, &path, base).await?;
    *REVIEW.lock().map_err(|_| "catalog_review_required")? = Some((kind, path, summary.clone()));
    Ok(Some(summary))
}

/// The review of a catalog. A Photos library macOS hasn't let Frameleaf read shows that instead.
async fn review(kind: App, path: &Path, base: PathBuf) -> Result<Summary, String> {
    match read(kind, path.to_path_buf(), base).await {
        Ok((_, summary, _)) => Ok(summary),
        Err(code) if code == "catalog_permission_required" && kind == App::Photos => {
            Ok(catalog_read::needs_permission(kind, path))
        }
        Err(code) => Err(code),
    }
}

/// FL-1039: the catalog under review read again, once the person may have let Frameleaf in.
#[tauri::command]
pub(crate) async fn review_catalog_again(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Summary, String> {
    crate::require_local(&window)?;
    session(&state).await?;
    let (kind, path, _) = REVIEW
        .lock()
        .map_err(|_| "catalog_review_required")?
        .clone()
        .ok_or("catalog_review_required")?;
    let summary = review(kind, &path, crate::import_base(&app)?).await?;
    if let Ok(mut review) = REVIEW.lock() {
        if review.as_ref().is_some_and(|(_, shown, _)| *shown == path) {
            *review = Some((kind, path, summary.clone()));
        }
    }
    Ok(summary)
}

/// FL-1039: Allow Access…: opens the Mac's Full Disk Access settings, where Frameleaf is let in.
/// ponytail: Full Disk Access because the library's database is read directly; a PhotoKit
/// helper would ask for Photos access in place.
#[tauri::command]
pub(crate) async fn open_catalog_access(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    crate::require_local(&window)?;
    app.opener()
        .open_url(
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
            None::<&str>,
        )
        .map_err(|_| "catalog_unavailable".into())
}

/// Back Up and Read: backs up the reviewed catalog's folders and reads its details in.
#[tauri::command]
pub(crate) async fn start_catalog(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<CatalogView>, String> {
    crate::require_local(&window)?;
    let saved = session(&state).await?;
    let _one = READING.lock().await;
    let (_, path, summary) = REVIEW
        .lock()
        .map_err(|_| "catalog_review_required")?
        .clone()
        .ok_or("catalog_review_required")?;
    // A Photos library macOS hasn't let Frameleaf read yet has nothing to back up.
    if summary.permission {
        return Err("catalog_permission_required".into());
    }
    let base = crate::import_base(&app)?;
    let folder = store(&base, &saved)?;
    let shown = path.to_string_lossy().into_owned();
    // The same catalog chosen again carries on from its earlier reads. Its review was the read:
    // the catalog is read once more only to back up and send.
    let mut record = records(&folder)
        .into_iter()
        .find(|record| record.summary.path == shown)
        .unwrap_or_else(|| Record {
            id: uuid::Uuid::new_v4().to_string(),
            summary: summary.clone(),
            sources: BTreeMap::new(),
            approved: BTreeSet::new(),
            problems: BTreeMap::new(),
            error: None,
            last_attempt: None,
            stamp: None,
            sent: BTreeMap::new(),
            last_read: None,
            verified_at_read: 0,
            brought: 0,
        });
    record
        .approved
        .extend(summary.roots.iter().map(|root| root.path.clone()));
    save(&folder, &record)?;
    if let Ok(mut review) = REVIEW.lock() {
        *review = None;
    }
    refresh(&app, &saved, &base, &folder, &mut record).await?;
    Ok(list(&folder))
}

#[tauri::command]
pub(crate) async fn catalog_list(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<CatalogView>, String> {
    crate::require_local(&window)?;
    let saved = session(&state).await?;
    Ok(list(&store(&crate::import_base(&app)?, &saved)?))
}

/// Read Again: only what changed since the last read is sent.
#[tauri::command]
pub(crate) async fn read_catalog_again(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    id: String,
) -> Result<Vec<CatalogView>, String> {
    crate::require_local(&window)?;
    let saved = session(&state).await?;
    let _one = READING.lock().await;
    let base = crate::import_base(&app)?;
    let folder = store(&base, &saved)?;
    let mut record = records(&folder)
        .into_iter()
        .find(|record| record.id == id)
        .ok_or("catalog_not_found")?;
    refresh(&app, &saved, &base, &folder, &mut record).await?;
    Ok(list(&folder))
}

/// Show in Finder / Explorer, for the catalog under review or one already read.
#[tauri::command]
pub(crate) async fn show_catalog(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    path: String,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    crate::require_local(&window)?;
    let saved = session(&state).await?;
    let reviewing = REVIEW.lock().ok().and_then(|review| {
        review
            .as_ref()
            .map(|(_, path, _)| path.to_string_lossy().into_owned())
    });
    let known = reviewing.as_deref() == Some(path.as_str())
        || records(&store(&crate::import_base(&app)?, &saved)?)
            .iter()
            .any(|record| record.summary.path == path);
    if !known {
        return Err("catalog_not_found".into());
    }
    app.opener()
        .reveal_item_in_dir(&path)
        .map_err(|_| "catalog_unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_read::{Details, Photo, RootView};

    fn summary() -> Summary {
        Summary {
            app: "lightroom".into(),
            name: "Taylor Photos.lrcat".into(),
            path: "/catalogs/Taylor Photos.lrcat".into(),
            snapshot: false,
            counts: Default::default(),
            roots: vec![RootView {
                path: "/photos".into(),
                name: "photos".into(),
                photos: 3,
                present: true,
                drive: None,
            }],
            missing: Vec::new(),
            permission: false,
        }
    }
    fn photo(key: &str, relative: &str, rating: u8) -> Photo {
        Photo {
            key: key.into(),
            root: 0,
            relative: relative.into(),
            details: Details {
                rating: Some(rating),
                ..Default::default()
            },
        }
    }

    #[test]
    fn a_read_again_sends_only_what_changed_since_the_last_read() {
        const SOURCE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let mut catalog = Catalog {
            roots: vec![PathBuf::from("/photos")],
            photos: vec![
                photo("1", "a.jpg", 3),
                photo("2", "b.jpg", 4),
                photo("3", "c.jpg", 5),
                photo("4", "d.jpg", 1),
            ],
            ..Default::default()
        };
        let sources = BTreeMap::from([("/photos".to_string(), SOURCE.to_string())]);
        // Photo 3 isn't backed up yet; photo 4's file is missing.
        let ledgers = HashMap::from([(
            SOURCE.to_string(),
            HashMap::from([
                ("a.jpg".to_string(), "item-a".to_string()),
                ("b.jpg".to_string(), "item-b".to_string()),
                ("d.jpg".to_string(), "item-d".to_string()),
            ]),
        )]);
        let present = [true, true, true, false];
        let first = changes(
            &catalog,
            &summary(),
            &present,
            &sources,
            &BTreeMap::new(),
            &ledgers,
        );
        let keys: Vec<&str> = first.iter().map(|change| change.1.as_str()).collect();
        assert_eq!(keys, ["1", "2"]);
        assert_eq!(
            first[0].3,
            json!({"itemId": "item-a", "rating": 3}),
            "the server's item shape"
        );
        let sent: BTreeMap<String, String> = first
            .iter()
            .map(|(_, key, digest, _)| (key.clone(), digest.clone()))
            .collect();
        // Nothing changed: nothing is sent.
        assert!(changes(&catalog, &summary(), &present, &sources, &sent, &ledgers).is_empty());
        // Photo 2 rated again in the catalog: only photo 2 goes.
        catalog.photos[1].details.rating = Some(1);
        let again = changes(&catalog, &summary(), &present, &sources, &sent, &ledgers);
        let keys: Vec<&str> = again.iter().map(|change| change.1.as_str()).collect();
        assert_eq!(keys, ["2"]);
        // A file backed up again as a new item goes again, with the new item's id.
        catalog.photos[1].details.rating = Some(4);
        let mut moved = ledgers.clone();
        moved
            .get_mut(SOURCE)
            .unwrap()
            .insert("a.jpg".into(), "item-a2".into());
        let again = changes(&catalog, &summary(), &present, &sources, &sent, &moved);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].3["itemId"], "item-a2");
    }

    #[test]
    fn an_item_is_sent_once_per_read_even_if_two_photos_name_it() {
        const SOURCE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        let catalog = Catalog {
            roots: vec![PathBuf::from("/photos")],
            photos: vec![photo("1", "a.jpg", 3), photo("2", "a.jpg", 4)],
            ..Default::default()
        };
        let sources = BTreeMap::from([("/photos".to_string(), SOURCE.to_string())]);
        let ledgers = HashMap::from([(
            SOURCE.to_string(),
            HashMap::from([("a.jpg".to_string(), "item-a".to_string())]),
        )]);
        let found = changes(
            &catalog,
            &summary(),
            &[true, true],
            &sources,
            &BTreeMap::new(),
            &ledgers,
        );
        assert_eq!(found.len(), 1);
    }

    fn record() -> Record {
        Record {
            id: "c".into(),
            summary: summary(),
            sources: BTreeMap::from([("/photos".into(), "s1".into())]),
            approved: BTreeSet::new(),
            problems: BTreeMap::new(),
            error: None,
            last_attempt: None,
            stamp: None,
            sent: BTreeMap::new(),
            last_read: None,
            verified_at_read: 10,
            brought: 0,
        }
    }

    #[test]
    fn a_read_that_stopped_is_tried_again_after_a_while_not_every_minute() {
        let mut record = record();
        record.last_attempt = Some(1_000);
        record.error = Some("catalog_server_unavailable".into());
        // Never read through, and more verified since: still waits.
        assert!(!due(&record, false, 50, false, 1_000 + 60_000));
        assert!(!due(&record, true, 50, false, 1_000 + RETRY_MS - 1));
        assert!(due(&record, false, 10, false, 1_000 + RETRY_MS));
        // Read through once before: the same wait.
        record.last_read = Some(500);
        assert!(!due(&record, false, 50, false, 1_000 + 60_000));
        assert!(due(&record, false, 50, false, 1_000 + RETRY_MS));
    }

    #[test]
    fn a_changed_library_is_read_after_a_while_and_photos_at_most_every_fifteen_minutes() {
        let mut record = record();
        record.last_read = Some(1_000);
        record.last_attempt = Some(1_000);
        // A Capture One catalog that changed: read again, but not straight away.
        record.summary.app = "captureone".into();
        assert!(!due(&record, false, 10, true, 1_000 + 60_000));
        assert!(due(&record, false, 10, true, 1_000 + CHANGED_MS));
        assert!(!due(&record, false, 10, false, 1_000 + CHANGED_MS));
        // The Photos library: not even for new photos within the fifteen minutes.
        record.summary.app = "photos".into();
        assert!(!due(&record, false, 50, false, 1_000 + 60_000));
        assert!(due(&record, false, 50, false, 1_000 + CHANGED_MS));
    }

    #[test]
    fn a_photo_hidden_since_the_list_was_read_is_not_backed_up() {
        let base = std::env::temp_dir().join(format!("frameleaf-shown-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let base = std::fs::canonicalize(base).unwrap();
        let library = base.join("Test.photoslibrary");
        for file in ["1.jpg", "2.jpg"] {
            std::fs::create_dir_all(library.join("originals/A")).unwrap();
            std::fs::write(library.join("originals/A").join(file), file).unwrap();
        }
        std::fs::create_dir_all(library.join("database")).unwrap();
        let journal = base
            .join("photo-imports")
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&journal).unwrap();
        let db = rusqlite::Connection::open(library.join("database/Photos.sqlite")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZDIRECTORY TEXT, ZFILENAME TEXT, ZHIDDEN INTEGER);
             INSERT INTO ZASSET VALUES (1, 'A', '1.jpg', 0), (2, 'A', '2.jpg', 0);",
        )
        .unwrap();
        let mut shown = Shown {
            journal: journal.clone(),
            library: library.clone(),
            files: HashSet::new(),
        };
        // Never read: read now.
        shown.current().unwrap();
        let mut files: Vec<&str> = shown.files.iter().map(String::as_str).collect();
        files.sort();
        assert_eq!(files, ["A/1.jpg", "A/2.jpg"]);
        assert_eq!(allowed_in(&journal), shown.files);
        // Hidden in Photos after the list was read: left out before anything is backed up.
        db.execute_batch("UPDATE ZASSET SET ZHIDDEN = 1 WHERE Z_PK = 2;")
            .unwrap();
        assert!(shown.stale());
        shown.current().unwrap();
        assert_eq!(
            shown.files,
            HashSet::from(["A/1.jpg".to_string()]),
            "the list was read again"
        );
        assert!(!shown.stale());
        // The library can't be read: nothing is backed up.
        drop(db);
        std::fs::remove_dir_all(library.join("database")).unwrap();
        assert!(shown.stale());
        assert!(shown.current().is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn photos_verified_after_a_folder_is_taken_out_are_still_read() {
        let mut record = record();
        record.last_read = Some(1_000);
        // 10 verified across two folders at the last read; one with 6 taken out leaves 4.
        assert!(settle(&mut record, 4));
        assert!(!due(&record, false, 4, false, 2_000));
        // The folder left verifies 2 more: read, though still under the 10 of the last read.
        assert!(!settle(&mut record, 6));
        assert!(due(&record, false, 6, false, 2_000));
    }

    #[test]
    fn a_folder_backed_up_before_its_items_were_noted_says_so() {
        let watched = [folder_watch::Watched {
            id: "s1".into(),
            path: None,
            files: 40_003,
        }];
        let noted: HashMap<String, String> = (0..3)
            .map(|index| (format!("{index}.jpg"), format!("item-{index}")))
            .collect();
        // 40,000 verified before notes were kept and 3 since: the folder says so.
        assert!(earlier(&watched, "s1", &noted));
        // Every verified file noted: nothing to say.
        let all: HashMap<String, String> = (0..40_003)
            .map(|index| (format!("{index}.jpg"), format!("item-{index}")))
            .collect();
        assert!(!earlier(&watched, "s1", &all));
        // Not tried again on its own, and not a reason to read again.
        let mut record = record();
        record.last_read = Some(1_000);
        record.last_attempt = Some(1_000);
        record.problems.insert("/photos".into(), EARLIER.into());
        assert!(!due(&record, false, 10, false, 1_000 + RETRY_MS));
    }

    #[test]
    fn the_background_read_comes_back_for_moved_folders_new_photos_and_skipped_folders() {
        let mut record = record();
        assert!(due(&record, false, 0, false, 0), "never read");
        record.last_read = Some(1_000);
        record.last_attempt = Some(1_000);
        assert!(!due(&record, false, 10, false, 2_000), "nothing new");
        assert!(due(&record, false, 11, false, 2_000), "more verified");
        // Removed and added again: the new source's photos are read even with fewer verified.
        assert!(
            due(&record, true, 3, false, 2_000),
            "watched folder replaced"
        );
        // All eight folders in use when it was read: tried again after a while.
        record
            .problems
            .insert("/photos".into(), "folder_watch_limit".into());
        assert!(!due(&record, false, 10, false, 2_000));
        assert!(due(&record, false, 10, false, 1_000 + RETRY_MS));
        // A folder the person left out is not tried again on its own.
        record
            .problems
            .insert("/photos".into(), "catalog_folder_not_backed_up".into());
        assert!(!due(&record, false, 10, false, 1_000 + RETRY_MS));
    }

    #[test]
    fn verified_files_are_noted_and_read_back_with_the_newest_item() {
        let base = std::env::temp_dir().join(format!("frameleaf-ledger-{}", uuid::Uuid::new_v4()));
        let source = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        let journal = base.join("photo-imports").join(source);
        std::fs::create_dir_all(journal.join("watch-batch")).unwrap();
        record_verified(&journal, "2024/a.jpg", "item-1");
        record_verified(&journal.join("watch-batch"), "2024\\b.jpg", "item-2");
        record_verified(&journal.join("watch-batch"), "2024/a.jpg", "item-3");
        let found = ledger(&base, source);
        assert_eq!(found.get("2024/a.jpg").map(String::as_str), Some("item-3"));
        assert_eq!(found.get("2024/b.jpg").map(String::as_str), Some("item-2"));
        assert!(ledger(&base, "../elsewhere").is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_photos_library_backs_up_only_what_it_was_last_read_to_show() {
        let base = std::env::temp_dir().join(format!("frameleaf-allowed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        // The app's data folder is a real one, never reached through a link.
        let base = std::fs::canonicalize(base).unwrap();
        let source = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        let journal = base.join("photo-imports").join(source);
        // Before the library is read, nothing may go.
        assert!(allowed_in(&journal).is_empty());
        write_allowed(&base, source, &["A/1.heic", "B/2.jpg"], None).unwrap();
        let allowed = allowed_in(&journal);
        assert_eq!(allowed.len(), 2);
        assert!(allowed.contains("A/1.heic") && !allowed.contains("C/3.jpg"));
        // Read again with nothing left to show: nothing may go.
        write_allowed(&base, source, &[], None).unwrap();
        assert!(allowed_in(&journal).is_empty());
        assert!(write_allowed(&base, "../elsewhere", &[], None).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}

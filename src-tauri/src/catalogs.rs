//! FL-1038: the Catalogs page. A catalog's folders are backed up as watched folders (they join
//! Folders to back up, `folder_watch`), and once their photos are in the library what the catalog
//! says about each one goes to the server (`POST /api/photo-sources/:id/catalog-metadata`), 500 at
//! a time. Nothing is ever written to the catalog, its folders or its photos.
//!
//! A photo is matched to the library through the folder backup: when a file is verified, the
//! source item it became is noted (`record_verified`), and the catalog's photo under the same root
//! and relative path is sent with that item's id, which is how the server finds the photo.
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
    collections::{BTreeMap, HashMap},
    io::Write,
    path::{Path, PathBuf},
};
use tauri::{AppHandle, State, WebviewWindow};

/// The server's limit per request (`PhotoSourceCatalogMetadataDto.items`).
const BATCH: usize = 500;
const LEDGER: &str = "verified-items.jsonl";
/// FL-1039: the originals a Photos library's watched folder may back up.
const ALLOWED: &str = "catalog-allowed.txt";
/// The catalog chosen on the page and shown for review, until it is read or another is chosen.
static REVIEW: std::sync::Mutex<Option<(App, PathBuf)>> = std::sync::Mutex::new(None);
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
/// library shows, as last read. Never a hidden photo, so nothing until the library has been read.
/// `None` for any other folder.
pub(crate) fn allowed(
    journal: &Path,
    consent: &crate::source_consent::Consent,
) -> Option<std::collections::HashSet<String>> {
    let library = consent
        .catalog
        .as_ref()
        .is_some_and(|catalog| catalog.app == App::Photos.server_id());
    library.then(|| allowed_in(journal))
}
fn allowed_in(journal: &Path) -> std::collections::HashSet<String> {
    crate::runtime_store::read_bounded(&journal.join(ALLOWED), 256 << 20)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}
/// Writes the files a Photos library's watched folder may back up, all at once.
fn write_allowed(base: &Path, source: &str, files: &[&str]) -> Result<(), String> {
    if uuid::Uuid::parse_str(source).is_err() {
        return Err("catalog_storage_failed".into());
    }
    crate::runtime_store::private_directory(&base.join("photo-imports"))?;
    let journal = base.join("photo-imports").join(source);
    crate::runtime_store::private_directory(&journal)?;
    let temporary = journal.join(format!(".{ALLOWED}.tmp"));
    std::fs::write(&temporary, files.join("\n"))
        .and_then(|_| std::fs::rename(&temporary, journal.join(ALLOWED)))
        .map_err(|_| {
            let _ = std::fs::remove_file(&temporary);
            "catalog_storage_failed".into()
        })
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
    let scratch = base.join("catalog-snapshots");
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
        if !here {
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

/// Reads the catalog again, backs up any of its folders that has appeared since (a drive that
/// was connected), and sends what changed for the photos already in the library.
async fn refresh(
    app: &AppHandle,
    saved: &SavedConnection,
    base: &Path,
    folder: &Path,
    record: &mut Record,
) -> Result<(), String> {
    let kind = App::parse(&record.summary.app)?;
    let (catalog, summary, present) = read(
        kind,
        PathBuf::from(&record.summary.path),
        base.to_path_buf(),
    )
    .await?;
    record.summary = summary;
    for root in record.summary.roots.clone() {
        if root.present && !record.sources.contains_key(&root.path) {
            let source =
                folder_watch::add_for_catalog(app, saved, Path::new(&root.path), record.marker())
                    .await?;
            record.sources.insert(root.path, source);
            save(folder, record)?;
        }
    }
    // A Photos library's folder backs up what the library shows now, and nothing hidden.
    if kind == App::Photos {
        for (index, root) in record.summary.roots.iter().enumerate() {
            let Some(source) = record.sources.get(&root.path) else {
                continue;
            };
            let files: Vec<&str> = catalog
                .photos
                .iter()
                .filter(|photo| photo.root == index)
                .map(|photo| photo.relative.as_str())
                .collect();
            write_allowed(base, source, &files)?;
        }
    }
    // Counted before the notes are read, so a file verified meanwhile is read next time.
    let sources: Vec<String> = record.sources.values().cloned().collect();
    let verified = folder_watch::verified(app, saved, &sources);
    let ledgers: HashMap<String, HashMap<String, String>> = sources
        .iter()
        .map(|source| (source.clone(), ledger(base, source)))
        .collect();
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
    let client = transport::client()?;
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
    let keys: std::collections::HashSet<&str> = catalog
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
    }
    save(folder, record)?;
    result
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
    *REVIEW.lock().map_err(|_| "catalog_review_required")? = Some((kind, path));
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
    let (kind, path) = REVIEW
        .lock()
        .map_err(|_| "catalog_review_required")?
        .clone()
        .ok_or("catalog_review_required")?;
    review(kind, &path, crate::import_base(&app)?).await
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
    let (kind, path) = REVIEW
        .lock()
        .map_err(|_| "catalog_review_required")?
        .clone()
        .ok_or("catalog_review_required")?;
    let base = crate::import_base(&app)?;
    let folder = store(&base, &saved)?;
    let shown = path.to_string_lossy().into_owned();
    // The same catalog chosen again carries on from its earlier reads.
    let mut record = match records(&folder)
        .into_iter()
        .find(|record| record.summary.path == shown)
    {
        Some(record) => record,
        None => {
            let (_, summary, _) = read(kind, path.clone(), base.clone()).await?;
            Record {
                id: uuid::Uuid::new_v4().to_string(),
                summary,
                sources: BTreeMap::new(),
                sent: BTreeMap::new(),
                last_read: None,
                verified_at_read: 0,
                brought: 0,
            }
        }
    };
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

/// Read Again, and the read the page asks for once a catalog's folders are backed up: only what
/// changed since the last read is sent.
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
            .map(|(_, path)| path.to_string_lossy().into_owned())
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
        write_allowed(&base, source, &["A/1.heic", "B/2.jpg"]).unwrap();
        let allowed = allowed_in(&journal);
        assert_eq!(allowed.len(), 2);
        assert!(allowed.contains("A/1.heic") && !allowed.contains("C/3.jpg"));
        // Read again with nothing left to show: nothing may go.
        write_allowed(&base, source, &[]).unwrap();
        assert!(allowed_in(&journal).is_empty());
        assert!(write_allowed(&base, "../elsewhere", &[]).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}

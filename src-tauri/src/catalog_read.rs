//! FL-1038: reads a photo catalog without changing it: each photo's rating, flag, colour label,
//! keywords, caption and collections, and where its file is. The catalog is opened read-only and
//! immutable, or copied first when its app has it open, so nothing is ever written next to it.
//! Whatever a catalog version lacks is left out (not brought over), never an error.
//! FL-1039 adds Capture One catalogs and the Apple Photos library.

mod captureone;
mod lightroom;
mod photos;

use rusqlite::{types::ValueRef, Connection, OpenFlags, Row};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
};

/// The catalog apps Frameleaf reads, by the id the page and the server use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum App {
    Lightroom,
    CaptureOne,
    Photos,
}
impl App {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "lightroom" => Ok(Self::Lightroom),
            "captureone" => Ok(Self::CaptureOne),
            // Apple Photos keeps its library this way only on a Mac.
            "photos" if cfg!(target_os = "macos") || cfg!(test) => Ok(Self::Photos),
            _ => Err("catalog_kind_invalid".into()),
        }
    }
    /// The page's name for the app.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Lightroom => "lightroom",
            Self::CaptureOne => "captureone",
            Self::Photos => "photos",
        }
    }
    /// The server's name for the app (`PhotoSourceCatalog.app`).
    pub(crate) fn server_id(self) -> &'static str {
        match self {
            Self::Lightroom => "lightroom-classic",
            Self::CaptureOne => "capture-one",
            Self::Photos => "apple-photos",
        }
    }
}

/// The catalog as the person sees it: a Capture One catalog is its `.cocatalog` package (or, on
/// Windows, folder), even when the database inside it was the file chosen.
pub(crate) fn location(app: App, picked: PathBuf) -> PathBuf {
    match app {
        App::CaptureOne => captureone::package(&picked),
        App::Lightroom | App::Photos => picked,
    }
}

/// What the review shows before the Photos library can be read: macOS hasn't let Frameleaf in.
pub(crate) fn needs_permission(app: App, path: &Path) -> Summary {
    let root = photos::originals(path);
    Summary {
        app: app.id().into(),
        name: shown_name(app, path),
        path: path.to_string_lossy().into_owned(),
        snapshot: false,
        counts: Counts::default(),
        roots: vec![RootView {
            name: shown_name(app, path),
            path: root.to_string_lossy().into_owned(),
            photos: 0,
            present: true,
            drive: drive_name(&root),
        }],
        missing: Vec::new(),
        permission: true,
    }
}
fn shown_name(app: App, path: &Path) -> String {
    let name = match app {
        // "Taylor Photos.lrcat", as Lightroom Classic shows it.
        App::Lightroom => path.file_name(),
        // "Studio 2026", "Photos Library".
        App::CaptureOne | App::Photos => path.file_stem(),
    };
    name.map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// What the server takes for one photo (`PhotoSourceCatalogItem`, less its `itemId`). A field the
/// catalog has no column for stays out, and an absent field changes nothing in the library.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Details {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<u8>,
    /// `Some(None)` is sent as `null`: neither pick nor reject, which also takes back a reject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flag: Option<Option<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_label: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<Collection>,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct Collection {
    /// The collection sets it sits in, outermost first.
    pub path: Vec<String>,
    pub name: String,
}

/// One photo the catalog knows, by its file under one of the catalog's root folders.
#[derive(Debug)]
pub(crate) struct Photo {
    /// The catalog's own id for the photo, stable across reads.
    pub key: String,
    pub root: usize,
    /// The file under its root, `/`-separated.
    pub relative: String,
    pub details: Details,
}

#[derive(Debug, Default)]
pub(crate) struct Catalog {
    pub roots: Vec<PathBuf>,
    pub photos: Vec<Photo>,
    /// Keywords on the photos read, each counted once.
    pub keywords: u64,
    /// Collections that come across as albums.
    pub collections: u64,
    /// Saved searches, which hold no list of photos and are skipped.
    pub smart: u64,
    /// Virtual copies: their original is read once.
    pub variants: u64,
    /// Read from a copy because the catalog's app has it open.
    pub snapshot: bool,
    /// FL-1039: where Apple Photos keeps a photo's original, by its key, when the library says:
    /// `referenced` (outside the library, never looked for) or `local` (on this Mac only, not in
    /// iCloud). Any other is in iCloud when it isn't in the library.
    pub elsewhere: HashMap<String, &'static str>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Counts {
    pub found: u64,
    pub missing: u64,
    pub keywords: u64,
    pub collections: u64,
    pub smart: u64,
    pub variants: u64,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RootView {
    pub path: String,
    pub name: String,
    /// Photos of the catalog in this folder that are there now.
    pub photos: u64,
    pub present: bool,
    /// The drive the folder is on, when it is a separate drive.
    pub drive: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MissingGroup {
    /// The folder the files were in.
    #[serde(rename = "where")]
    pub place: String,
    pub count: u64,
    /// `drive` (its drive isn't connected), `moved` (moved or renamed outside the app), `icloud`
    /// (Apple Photos keeps the original in iCloud only) or `referenced` (Apple Photos uses a file
    /// kept outside the library).
    pub reason: String,
    pub drive: Option<String>,
}
/// What the review shows, and what a catalog's last read found.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Summary {
    pub app: String,
    pub name: String,
    pub path: String,
    pub snapshot: bool,
    pub counts: Counts,
    pub roots: Vec<RootView>,
    pub missing: Vec<MissingGroup>,
    /// FL-1039: macOS hasn't let Frameleaf read the Photos library yet; nothing is counted.
    #[serde(default)]
    pub permission: bool,
}
/// ponytail: the missing-files sheet lists the 50 folders with most missing files; the count covers all.
const MISSING_GROUPS: usize = 50;

/// Reads the catalog at `path`. A copy, if one is needed, is made inside `scratch` and removed after.
pub(crate) fn read(app: App, path: &Path, scratch: &Path) -> Result<Catalog, String> {
    match app {
        App::Lightroom => {
            let opened = Opened::new(path, lightroom::lock_file(path).exists(), scratch)?;
            let mut catalog = lightroom::read(&opened.connection)?;
            catalog.snapshot = opened.snapshot.is_some();
            Ok(catalog)
        }
        App::CaptureOne => {
            let database = captureone::database(path)?;
            let opened = Opened::new(&database, captureone::open_in_app(&database), scratch)?;
            let mut catalog = captureone::read(&opened.connection, path)?;
            catalog.snapshot = opened.snapshot.is_some();
            Ok(catalog)
        }
        // Photos and its helpers keep the library open whether Photos is running or not, so it
        // is always read from a copy, and that isn't news to the person.
        App::Photos => {
            let opened = Opened::new(&photos::database(path), true, scratch).map_err(|code| {
                // macOS keeps the Photos library to apps the person has let in.
                if code == "catalog_access_denied" {
                    "catalog_permission_required".to_string()
                } else {
                    code
                }
            })?;
            photos::read(&opened.connection, path)
        }
    }
}

/// FL-1039: the catalog database's and its companions' sizes and times, to tell it changed since
/// it was last read. `None` when the database can't be looked at.
pub(crate) fn stamp(app: App, path: &Path) -> Option<String> {
    let database = match app {
        App::Lightroom => path.to_path_buf(),
        App::CaptureOne => captureone::database(path).ok()?,
        App::Photos => photos::database(path),
    };
    let found = stamps(&database);
    found[0].as_ref()?;
    Some(format!("{found:?}"))
}

/// Which photos are there now, and the review's counts, folders and missing files.
pub(crate) fn summarize(app: App, path: &Path, catalog: &Catalog) -> (Summary, Vec<bool>) {
    let roots_present: Vec<bool> = catalog.roots.iter().map(|root| root.is_dir()).collect();
    let mut present = Vec::with_capacity(catalog.photos.len());
    let mut photos = vec![0u64; catalog.roots.len()];
    let mut missing: BTreeMap<String, MissingGroup> = BTreeMap::new();
    for photo in &catalog.photos {
        let root = &catalog.roots[photo.root];
        let file = root.join(&photo.relative);
        let elsewhere = catalog.elsewhere.get(&photo.key).copied();
        // Metadata only: a file kept in the cloud counts as there and is never downloaded here.
        let here = elsewhere != Some("referenced")
            && roots_present[photo.root]
            && std::fs::symlink_metadata(&file).is_ok();
        present.push(here);
        if here {
            photos[photo.root] += 1;
            continue;
        }
        let folder = file
            .parent()
            .map_or_else(|| root.clone(), Path::to_path_buf)
            .to_string_lossy()
            .into_owned();
        let drive = drive_name(root);
        // Photos keeps every original it has on this Mac in the library. One that isn't there is
        // in iCloud only (never downloaded here), kept outside the library, or gone.
        if app == App::Photos {
            let (place, reason) = match elsewhere {
                Some("referenced") => ("Outside the Photos library", "referenced"),
                Some(_) => ("Photos library", "moved"),
                None => ("iCloud Photos", "icloud"),
            };
            missing
                .entry(reason.into())
                .or_insert(MissingGroup {
                    place: place.into(),
                    count: 0,
                    reason: reason.into(),
                    drive: None,
                })
                .count += 1;
            continue;
        }
        let group = missing.entry(folder.clone()).or_insert(MissingGroup {
            place: folder,
            count: 0,
            reason: if roots_present[photo.root] {
                "moved"
            } else {
                "drive"
            }
            .into(),
            drive: if roots_present[photo.root] {
                None
            } else {
                drive
            },
        });
        group.count += 1;
    }
    let found = catalog.photos.len() as u64;
    let missing_count = present.iter().filter(|here| !**here).count() as u64;
    let mut groups: Vec<MissingGroup> = missing.into_values().collect();
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.place.cmp(&b.place)));
    groups.truncate(MISSING_GROUPS);
    let summary = Summary {
        app: app.id().into(),
        name: shown_name(app, path),
        path: path.to_string_lossy().into_owned(),
        snapshot: catalog.snapshot,
        counts: Counts {
            found,
            missing: missing_count,
            keywords: catalog.keywords,
            collections: catalog.collections,
            smart: catalog.smart,
            variants: catalog.variants,
        },
        roots: catalog
            .roots
            .iter()
            .enumerate()
            .map(|(index, root)| RootView {
                path: root.to_string_lossy().into_owned(),
                // A Photos library's one folder is the library itself to the person.
                name: if app == App::Photos {
                    shown_name(app, path)
                } else {
                    root.file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| root.to_string_lossy().into_owned())
                },
                photos: photos[index],
                present: roots_present[index],
                drive: drive_name(root),
            })
            .collect(),
        missing: groups,
        permission: false,
    };
    (summary, present)
}

/// The drive a path is on, when it is not the system drive: `/Volumes/<name>` on a Mac, a drive
/// letter other than C: on Windows, `/media/<user>/<name>` or `/mnt/<name>` on Linux.
pub(crate) fn drive_name(path: &Path) -> Option<String> {
    let text = path.to_string_lossy().replace('\\', "/");
    let parts: Vec<&str> = text.split('/').filter(|part| !part.is_empty()).collect();
    match parts.as_slice() {
        ["Volumes", name, ..] | ["mnt", name, ..] | ["media", _, name, ..] => Some((*name).into()),
        [letter, ..]
            if letter.len() == 2 && letter.ends_with(':') && !letter.eq_ignore_ascii_case("c:") =>
        {
            Some(letter.to_ascii_uppercase())
        }
        _ => None,
    }
}

/// An open catalog: the file itself, read-only and immutable, or a copy of it.
struct Opened {
    connection: Connection,
    snapshot: Option<Snapshot>,
}
/// A copy of a catalog its app has open, removed once read.
struct Snapshot(PathBuf);
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
/// A file next to the catalog that SQLite or its app keeps: `-wal`, `-journal`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut companion = path.as_os_str().to_owned();
    companion.push(suffix);
    PathBuf::from(companion)
}
const COMPANIONS: [&str; 2] = ["-wal", "-journal"];
/// A file's size and modification time, when it is there.
type Stamp = Option<(u64, Option<std::time::SystemTime>)>;
/// The catalog's and its companions' stamps, to tell a copy taken mid-write.
fn stamps(path: &Path) -> Vec<Stamp> {
    std::iter::once(path.to_path_buf())
        .chain(COMPANIONS.iter().map(|suffix| beside(path, suffix)))
        .map(|file| {
            std::fs::metadata(file)
                .ok()
                .map(|meta| (meta.len(), meta.modified().ok()))
        })
        .collect()
}
impl Opened {
    /// `copy`: its app has it open, so a copy is read instead.
    fn new(path: &Path, copy: bool, scratch: &Path) -> Result<Self, String> {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err("catalog_access_denied".into())
            }
            _ => return Err("catalog_unavailable".into()),
        }
        // Changes not yet folded into the catalog sit in its `-wal`, and a write cut short leaves
        // a `-journal` to roll back; an immutable open reads neither. A catalog with either is
        // copied too, even when its app has quit.
        let pending = COMPANIONS
            .iter()
            .any(|suffix| std::fs::metadata(beside(path, suffix)).is_ok_and(|meta| meta.len() > 0));
        if !copy && !pending {
            // `immutable=1`: SQLite takes no lock and never creates a journal, WAL or shared-memory
            // file, so the catalog and its folder stay exactly as they were.
            let mut uri = url::Url::from_file_path(path).map_err(|_| "catalog_unavailable")?;
            uri.set_query(Some("mode=ro&immutable=1"));
            let connection = Connection::open_with_flags(
                uri.as_str(),
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|_| "catalog_unreadable")?;
            check(&connection)?;
            return Ok(Self {
                connection,
                snapshot: None,
            });
        }
        // Read a copy, with whatever the app has not yet folded into the catalog.
        let folder = scratch.join(format!("snapshot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&folder).map_err(|_| "catalog_snapshot_failed")?;
        let snapshot = Snapshot(folder);
        let target = snapshot.0.join("catalog.db");
        let denied = |error: std::io::Error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                "catalog_access_denied"
            } else {
                "catalog_snapshot_failed"
            }
        };
        // Room for the copy, and as much again for SQLite to finish on it what the app had under
        // way, before anything is copied.
        let size: u64 = stamps(path).iter().flatten().map(|(bytes, _)| bytes).sum();
        if crate::host_storage::available_bytes(scratch).is_ok_and(|free| free < size * 2) {
            return Err("catalog_snapshot_space".into());
        }
        // A copy taken while the app writes can be torn: the files are compared before and after
        // copying, copied again after a short wait if they changed, and the copy is checked
        // before it is read.
        // ponytail: `-shm` is left behind; SQLite rebuilds it from the WAL copied here.
        let mut steady = false;
        for attempt in 0..3u64 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(500 * attempt));
            }
            let before = stamps(path);
            std::fs::copy(path, &target).map_err(denied)?;
            for suffix in COMPANIONS {
                let (from, to) = (beside(path, suffix), beside(&target, suffix));
                let _ = std::fs::remove_file(&to);
                // A companion SQLite removed mid-copy (a checkpoint) is a change like any other:
                // the stamps below differ and the copy is taken again.
                if from.is_file() {
                    if let Err(error) = std::fs::copy(&from, to) {
                        if from.exists() {
                            return Err(denied(error).into());
                        }
                    }
                }
            }
            if stamps(path) == before {
                steady = true;
                break;
            }
        }
        if !steady {
            return Err("catalog_snapshot_inconsistent".into());
        }
        // The copy is ours, so SQLite may finish what the app had in progress on it.
        let connection = Connection::open_with_flags(
            &target,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| "catalog_unreadable")?;
        check(&connection)?;
        let health: String = connection
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(|_| "catalog_snapshot_inconsistent")?;
        if health != "ok" {
            return Err("catalog_snapshot_inconsistent".into());
        }
        Ok(Self {
            connection,
            snapshot: Some(snapshot),
        })
    }
}
/// A file that is not a SQLite database fails here rather than as an empty catalog.
fn check(connection: &Connection) -> Result<(), String> {
    connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(drop)
        .map_err(|_| "catalog_unreadable".into())
}

/// Quotes a SQLite identifier safely (`"` doubled) so table/column names read from `sqlite_master`
/// or `PRAGMA table_info` can never break out of identifier syntax.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The columns a table has; none when the table is missing.
fn columns(connection: &Connection, table: &str) -> HashSet<String> {
    let Ok(mut statement) =
        connection.prepare(&format!("PRAGMA table_info({})", quote_ident(table)))
    else {
        return HashSet::new();
    };
    statement
        .query_map([], |row| row.get::<_, String>(1))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}
/// `alias.column` when the table has it, otherwise NULL, so a missing column reads as absent.
fn column(columns: &HashSet<String>, alias: &str, name: &str) -> String {
    if columns.contains(name) {
        format!("{alias}.{}", quote_ident(name))
    } else {
        "NULL".into()
    }
}
/// A text value whatever SQLite type it was stored with.
fn text(row: &Row<'_>, index: usize) -> Option<String> {
    match row.get_ref(index).ok()? {
        ValueRef::Text(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Integer(value) => Some(value.to_string()),
        ValueRef::Real(value) => Some(value.to_string()),
        ValueRef::Null | ValueRef::Blob(_) => None,
    }
}
fn number(row: &Row<'_>, index: usize) -> Option<f64> {
    match row.get_ref(index).ok()? {
        ValueRef::Integer(value) => Some(value as f64),
        ValueRef::Real(value) => Some(value),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok()?.trim().parse().ok(),
        ValueRef::Null | ValueRef::Blob(_) => None,
    }
}
fn integer(row: &Row<'_>, index: usize) -> Option<i64> {
    number(row, index).map(|value| value as i64)
}

/// The server's short text: trimmed, no control characters, at most `max` UTF-16 units.
pub(crate) fn label(value: &str, max: usize) -> Option<String> {
    let mut units = 0;
    let kept: String = value
        .chars()
        // Control characters, and the invisible ones (zero-width spaces, a byte-order mark) a
        // keyword pasted from elsewhere can carry.
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}')
        })
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect();
    Some(kept.trim().to_string()).filter(|kept| !kept.is_empty())
}
/// A caption or title: trimmed, no control characters but line breaks and tabs, at most `max`
/// UTF-16 units.
fn long_text(value: &str, max: usize) -> Option<String> {
    let mut units = 0;
    let kept: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect();
    Some(kept.trim().to_string()).filter(|kept| !kept.is_empty())
}
/// The server takes at most this many keywords and albums per photo, and this deep an album path.
const MAX_KEYWORDS: usize = 500;
const MAX_COLLECTIONS: usize = 200;
const MAX_DEPTH: usize = 16;
/// Steps up a keyword or collection tree before a damaged one with a loop is given up on.
const MAX_STEPS: usize = 64;

/// Sorted, each once, and no more than the server takes.
fn tidy(details: &mut Details) {
    details.keywords.sort();
    details.keywords.dedup();
    details.keywords.truncate(MAX_KEYWORDS);
    details.collections.sort();
    details.collections.dedup();
    details.collections.truncate(MAX_COLLECTIONS);
}

/// `(left, right)` id pairs from a join table, or none when the table or a column is missing.
fn pairs(connection: &Connection, table: &str, left: &str, right: &str) -> Vec<(i64, i64)> {
    let have = columns(connection, table);
    if !have.contains(left) || !have.contains(right) {
        return Vec::new();
    }
    let Ok(mut statement) = connection.prepare(&format!(
        "SELECT {}, {} FROM {} WHERE {} IS NOT NULL",
        quote_ident(left),
        quote_ident(right),
        quote_ident(table),
        quote_ident(right)
    )) else {
        return Vec::new();
    };
    statement
        .query_map([], |row| Ok((integer(row, 0), integer(row, 1))))
        .map(|rows| {
            rows.flatten()
                .filter_map(|pair| Some((pair.0?, pair.1?)))
                .collect()
        })
        .unwrap_or_default()
}

/// FL-1039: a Core Data catalog's join table, found by its columns because Core Data numbers
/// them per version (`Z_1KEYWORDS` with `Z_1ASSETATTRIBUTES` and `Z_40KEYWORDS`, say): the
/// `(left, right)` pairs of the first table with a column `left` accepts and one `right` accepts.
fn link(
    connection: &Connection,
    left: impl Fn(&str) -> bool,
    right: impl Fn(&str) -> bool,
) -> Vec<(i64, i64)> {
    let Ok(mut statement) = connection
        // Core Data's own join tables (`Z_…`) first.
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'Z%'
             ORDER BY substr(name, 1, 2) != 'Z_', name",
        )
    else {
        return Vec::new();
    };
    let tables: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default();
    for table in tables {
        // `Z_FOK_…` columns only keep an order.
        let have: Vec<String> = columns(connection, &table)
            .into_iter()
            .filter(|name| !name.starts_with("Z_FOK"))
            .collect();
        let a = have.iter().find(|name| left(name.as_str()));
        let b = have
            .iter()
            .find(|name| right(name.as_str()) && Some(*name) != a);
        if let (Some(a), Some(b)) = (a, b) {
            return pairs(connection, &table, a, b);
        }
    }
    Vec::new()
}

/// FL-1039: a Core Data join table found by its entities' numbers in `Z_PRIMARYKEY`: the pairs
/// of the table with columns `Z_<n><left rel>` and `Z_<m><right rel>`, where `n` and `m` are the
/// numbers of one of the left and right entity names. `None` when the database has no numbers for
/// them, to be found by `link` instead.
fn entity_link(
    connection: &Connection,
    left: (&[&str], &str),
    right: (&[&str], &str),
) -> Option<Vec<(i64, i64)>> {
    let mut numbers: HashMap<String, i64> = HashMap::new();
    if let Ok(mut statement) = connection.prepare("SELECT Z_NAME, Z_ENT FROM Z_PRIMARYKEY") {
        if let Ok(rows) = statement.query_map([], |row| Ok((text(row, 0), integer(row, 1)))) {
            for (name, number) in rows.flatten() {
                if let (Some(name), Some(number)) = (name, number) {
                    numbers.insert(name, number);
                }
            }
        }
    }
    let names = |(entities, relation): (&[&str], &str)| -> Vec<String> {
        entities
            .iter()
            .filter_map(|entity| numbers.get(*entity))
            .map(|number| format!("Z_{number}{relation}"))
            .collect()
    };
    let (lefts, rights) = (names(left), names(right));
    if lefts.is_empty() || rights.is_empty() {
        return None;
    }
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'Z\\_%' ESCAPE '\\' ORDER BY name")
        .ok()?;
    let tables: Vec<String> = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default();
    for table in tables {
        let have = columns(connection, &table);
        let a = lefts.iter().find(|name| have.contains(*name));
        let b = rights.iter().find(|name| have.contains(*name));
        if let (Some(a), Some(b)) = (a, b) {
            return Some(pairs(connection, &table, a, b));
        }
    }
    Some(Vec::new())
}

/// Each node's names from the outermost down, through `parent`: a keyword or album's place in
/// its tree. Nameless nodes (a tree's root) are left out.
fn tree_paths(nodes: &HashMap<i64, (Option<String>, Option<i64>)>) -> HashMap<i64, Vec<String>> {
    nodes
        .keys()
        .map(|&id| {
            let mut levels = Vec::new();
            let mut at = Some(id);
            // Every step counts, named or not, so a damaged tree with a loop ends instead of
            // running forever.
            for _ in 0..MAX_STEPS {
                let Some((name, parent)) = at.and_then(|id| nodes.get(&id)) else {
                    break;
                };
                if let Some(level) = name.as_deref().and_then(|name| label(name, 255)) {
                    levels.push(level);
                }
                at = *parent;
            }
            levels.reverse();
            (id, levels)
        })
        .collect()
}
/// `id → (name, parent)` from a table, or nothing when it lacks those columns.
fn nodes(
    connection: &Connection,
    table: &str,
    name: &str,
    parent: &str,
    filter: &str,
) -> HashMap<i64, (Option<String>, Option<i64>)> {
    let have = columns(connection, table);
    if !have.contains("Z_PK") || !have.contains(name) {
        return HashMap::new();
    }
    let sql = format!(
        "SELECT t.Z_PK, t.\"{name}\", {} FROM \"{table}\" t {filter}",
        column(&have, "t", parent)
    );
    let Ok(mut statement) = connection.prepare(&sql) else {
        return HashMap::new();
    };
    statement
        .query_map([], |row| {
            Ok((integer(row, 0), text(row, 1), integer(row, 2)))
        })
        .map(|rows| {
            rows.flatten()
                .filter_map(|(id, name, parent)| Some((id?, (name, parent))))
                .collect()
        })
        .unwrap_or_default()
}
/// A collection from its place in the album tree: the innermost name, inside the rest.
fn collection(mut levels: Vec<String>) -> Option<Collection> {
    let name = levels.pop()?;
    // The server keeps the innermost sets when a path is deeper than it takes.
    let extra = levels.len().saturating_sub(MAX_DEPTH);
    levels.drain(..extra);
    Some(Collection { path: levels, name })
}

/// FL-1039: the folders to back up for a catalog that lists files, not root folders: each
/// file's folder under the deepest folder they share, split below anything too broad to watch
/// (a drive's top, the home folder or above it).
fn group_roots(folders: Vec<PathBuf>, home: Option<&Path>) -> Vec<PathBuf> {
    let Some(first) = folders.first() else {
        return Vec::new();
    };
    let mut shared: Vec<std::path::Component<'_>> = first.components().collect();
    for folder in &folders[1..] {
        let same = shared
            .iter()
            .zip(folder.components())
            .take_while(|(a, b)| **a == *b)
            .count();
        shared.truncate(same);
    }
    let common: PathBuf = shared.iter().collect();
    let normal = shared
        .iter()
        .filter(|part| matches!(part, std::path::Component::Normal(_)))
        .count();
    let drive_top =
        drive_name(&common).is_some() && common.parent().is_none_or(|up| drive_name(up).is_none());
    let broad = normal <= 1 || drive_top || home.is_some_and(|home| home.starts_with(&common));
    if !broad {
        return vec![common];
    }
    let depth = shared.len();
    let mut below: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    let mut roots = Vec::new();
    for folder in &folders {
        match folder.components().nth(depth) {
            // ponytail: photos right in a broad folder keep it as their root; backing it up is
            // then refused with the usual message to choose a folder inside it.
            None => {
                if !roots.contains(&common) {
                    roots.push(common.clone());
                }
            }
            Some(next) => below
                .entry(common.join(next))
                .or_default()
                .push(folder.clone()),
        }
    }
    for group in below.into_values() {
        roots.extend(group_roots(group, home));
    }
    roots
}
/// Each file's root and its path under it, `/`-separated.
fn place(roots: &[PathBuf], file: &Path) -> Option<(usize, String)> {
    roots.iter().enumerate().find_map(|(index, root)| {
        let relative = file.strip_prefix(root).ok()?;
        let parts: Vec<String> = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        (!parts.is_empty()).then(|| (index, parts.join("/")))
    })
}

/// A 0–5 star rating from whatever number the catalog stores.
fn stars(value: Option<f64>) -> u8 {
    value.map_or(0, |value| value.round().clamp(0.0, 5.0) as u8)
}

#[cfg(test)]
mod tests;

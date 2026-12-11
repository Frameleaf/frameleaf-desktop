//! FL-1038: reads a photo catalog without changing it: each photo's rating, flag, colour label,
//! keywords, caption and collections, and where its file is. The catalog is opened read-only and
//! immutable, or copied first when its app has it open, so nothing is ever written next to it.
//! Whatever a catalog version lacks is left out (not brought over), never an error.

mod lightroom;

use rusqlite::{types::ValueRef, Connection, OpenFlags, Row};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
};

/// The catalog apps Frameleaf reads, by the id the page and the server use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum App {
    Lightroom,
}
impl App {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "lightroom" => Ok(Self::Lightroom),
            _ => Err("catalog_kind_invalid".into()),
        }
    }
    /// The page's name for the app.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Lightroom => "lightroom",
        }
    }
    /// The server's name for the app (`PhotoSourceCatalog.app`).
    pub(crate) fn server_id(self) -> &'static str {
        match self {
            Self::Lightroom => "lightroom-classic",
        }
    }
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
    /// `drive` (its drive isn't connected) or `moved` (moved or renamed outside the app).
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
    }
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
        // Metadata only: a file kept in the cloud counts as there and is never downloaded here.
        let here = roots_present[photo.root] && std::fs::symlink_metadata(&file).is_ok();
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
        name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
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
                name: root
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| root.to_string_lossy().into_owned()),
                photos: photos[index],
                present: roots_present[index],
                drive: drive_name(root),
            })
            .collect(),
        missing: groups,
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
    /// `copy`: the catalog's app has it open (its lock file is there), so a copy is read.
    fn new(path: &Path, copy: bool, scratch: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Err("catalog_unavailable".into());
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
        // A copy taken while the app writes can be torn: the files are compared before and after
        // copying, copied once more if they changed, and the copy is checked before it is read.
        let mut steady = false;
        for _ in 0..2 {
            let before = stamps(path);
            std::fs::copy(path, &target).map_err(|_| "catalog_snapshot_failed")?;
            for suffix in COMPANIONS {
                let (from, to) = (beside(path, suffix), beside(&target, suffix));
                let _ = std::fs::remove_file(&to);
                // A companion SQLite removed mid-copy (a checkpoint) is a change like any other:
                // the stamps below differ and the copy is taken again.
                if from.is_file() && std::fs::copy(&from, to).is_err() && from.exists() {
                    return Err("catalog_snapshot_failed".into());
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

/// The columns a table has; none when the table is missing.
fn columns(connection: &Connection, table: &str) -> HashSet<String> {
    let Ok(mut statement) = connection.prepare(&format!("PRAGMA table_info(\"{table}\")")) else {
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
        format!("{alias}.\"{name}\"")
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
/// A 0–5 star rating from whatever number the catalog stores.
fn stars(value: Option<f64>) -> u8 {
    value.map_or(0, |value| value.round().clamp(0.0, 5.0) as u8)
}

#[cfg(test)]
mod tests;

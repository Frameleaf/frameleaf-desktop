//! FL-1038: a Lightroom Classic catalog (`.lrcat`, a SQLite database). Read best-effort across
//! catalog versions: a table or column a version lacks leaves that detail out.
//!
//! - `Adobe_images`: one row per photo, with `rating`, `pick` (1 pick, -1 reject), `colorLabels`,
//!   `rootFile` (its file) and `masterImage` (set on a virtual copy, naming its original).
//! - `AgLibraryFile` → `AgLibraryFolder` (`pathFromRoot`) → `AgLibraryRootFolder` (`absolutePath`).
//! - `AgLibraryKeyword` (a tree through `parent`; the root has no name) and `AgLibraryKeywordImage`.
//! - `AgLibraryCollection` (`creationId` says collection, smart collection or collection set,
//!   nested through `parent`) and `AgLibraryCollectionImage`.
//! - `AgLibraryIPTC`: `caption`, and `title` where the version keeps it there.
use super::{
    column, columns, integer, label, long_text, number, stars, text, Catalog, Collection, Details,
    Photo,
};
use rusqlite::Connection;
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
};

const COLLECTION: &str = "com.adobe.ag.library.collection";
const SMART_COLLECTION: &str = "com.adobe.ag.library.smart_collection";
/// The server takes at most this many of each per photo, and this deep a collection path.
const MAX_KEYWORDS: usize = 500;
const MAX_COLLECTIONS: usize = 200;
const MAX_DEPTH: usize = 16;

/// Lightroom Classic keeps `<catalog>.lock` next to a catalog it has open.
pub(super) fn lock_file(path: &Path) -> PathBuf {
    let mut lock = path.as_os_str().to_owned();
    lock.push(".lock");
    PathBuf::from(lock)
}

pub(super) fn read(connection: &Connection) -> Result<Catalog, String> {
    let images = columns(connection, "Adobe_images");
    let files = columns(connection, "AgLibraryFile");
    let folders = columns(connection, "AgLibraryFolder");
    let roots = columns(connection, "AgLibraryRootFolder");
    let filename = if files.contains("idx_filename") {
        "f.idx_filename".to_string()
    } else if files.contains("baseName") && files.contains("extension") {
        "f.baseName || '.' || f.extension".to_string()
    } else {
        return Err("catalog_unreadable".into());
    };
    if !["id_local", "rootFile"].iter().all(|c| images.contains(*c))
        || !files.contains("folder")
        || !["pathFromRoot", "rootFolder"]
            .iter()
            .all(|c| folders.contains(*c))
        || !roots.contains("absolutePath")
    {
        return Err("catalog_unreadable".into());
    }
    let failed = |_: rusqlite::Error| "catalog_unreadable".to_string();

    let mut root_index = HashMap::new();
    let mut catalog = Catalog::default();
    {
        let mut statement = connection
            .prepare("SELECT id_local, absolutePath FROM AgLibraryRootFolder ORDER BY id_local")
            .map_err(failed)?;
        let rows = statement
            .query_map([], |row| Ok((integer(row, 0), text(row, 1))))
            .map_err(failed)?;
        for (id, path) in rows.flatten() {
            if let (Some(id), Some(path)) = (id, path) {
                root_index.insert(id, catalog.roots.len());
                catalog.roots.push(PathBuf::from(path));
            }
        }
    }

    let keywords = keyword_paths(connection);
    let mut photo_keywords: HashMap<i64, Vec<String>> = HashMap::new();
    if !keywords.is_empty() {
        for (image, tag) in pairs(connection, "AgLibraryKeywordImage", "image", "tag") {
            if let Some(path) = keywords.get(&tag) {
                photo_keywords.entry(image).or_default().push(path.clone());
            }
        }
    }
    let (collections, smart) = collections(connection);
    catalog.collections = collections.len() as u64;
    catalog.smart = smart;
    let mut photo_collections: HashMap<i64, Vec<Collection>> = HashMap::new();
    if !collections.is_empty() {
        for (collection, image) in pairs(
            connection,
            "AgLibraryCollectionImage",
            "collection",
            "image",
        ) {
            if let Some(found) = collections.get(&collection) {
                photo_collections
                    .entry(image)
                    .or_default()
                    .push(found.clone());
            }
        }
    }
    let captions = captions(connection);

    let sql = format!(
        "SELECT i.id_local, {filename}, fo.pathFromRoot, fo.rootFolder, {}, {}, {}, {}
         FROM Adobe_images i
         JOIN AgLibraryFile f ON f.id_local = i.rootFile
         JOIN AgLibraryFolder fo ON fo.id_local = f.folder
         ORDER BY i.id_local",
        column(&images, "i", "rating"),
        column(&images, "i", "pick"),
        column(&images, "i", "colorLabels"),
        column(&images, "i", "masterImage"),
    );
    let mut statement = connection.prepare(&sql).map_err(failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                integer(row, 0),
                text(row, 1),
                text(row, 2),
                integer(row, 3),
                number(row, 4),
                number(row, 5),
                text(row, 6),
                integer(row, 7),
            ))
        })
        .map_err(failed)?;
    let mut used_keywords = BTreeSet::new();
    for row in rows {
        let (Some(id), Some(name), folder, Some(root), rating, pick, colour, master) =
            row.map_err(failed)?
        else {
            continue;
        };
        let Some(&root) = root_index.get(&root) else {
            continue;
        };
        // The original is read once; a virtual copy is only counted.
        if master.is_some() {
            catalog.variants += 1;
            continue;
        }
        // The folder backup copies only photos and videos it knows; anything else (a .psd, say)
        // never reaches the library, so it is not counted as found either.
        if !crate::photo_sources::is_media_filename(&name) {
            continue;
        }
        let mut keywords = photo_keywords.remove(&id).unwrap_or_default();
        keywords.sort();
        keywords.dedup();
        keywords.truncate(MAX_KEYWORDS);
        used_keywords.extend(keywords.iter().cloned());
        let mut collections = photo_collections.remove(&id).unwrap_or_default();
        collections.sort();
        collections.dedup();
        collections.truncate(MAX_COLLECTIONS);
        let (title, caption) = captions.get(&id).cloned().unwrap_or_default();
        let folder = folder.unwrap_or_default();
        let folder = folder.trim_matches('/');
        catalog.photos.push(Photo {
            key: id.to_string(),
            root,
            relative: if folder.is_empty() {
                name
            } else {
                format!("{folder}/{name}")
            },
            details: Details {
                rating: images.contains("rating").then(|| stars(rating)),
                flag: images.contains("pick").then_some(match pick {
                    Some(value) if value > 0.5 => Some("pick"),
                    Some(value) if value < -0.5 => Some("reject"),
                    _ => None,
                }),
                color_label: colour.as_deref().and_then(|value| label(value, 64)),
                keywords,
                title,
                caption,
                collections,
            },
        });
    }
    catalog.keywords = used_keywords.len() as u64;
    Ok(catalog)
}

/// `(left, right)` id pairs from a join table, or none when the table or a column is missing.
fn pairs(connection: &Connection, table: &str, left: &str, right: &str) -> Vec<(i64, i64)> {
    let have = columns(connection, table);
    if !have.contains(left) || !have.contains(right) {
        return Vec::new();
    }
    let Ok(mut statement) = connection.prepare(&format!("SELECT {left}, {right} FROM {table}"))
    else {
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

/// Each keyword's place in the tree, outermost first and `|`-separated: `Places|Italy|Rome`.
fn keyword_paths(connection: &Connection) -> HashMap<i64, String> {
    let have = columns(connection, "AgLibraryKeyword");
    if !["id_local", "name", "parent"]
        .iter()
        .all(|c| have.contains(*c))
    {
        return HashMap::new();
    }
    let Ok(mut statement) =
        connection.prepare("SELECT id_local, name, parent FROM AgLibraryKeyword")
    else {
        return HashMap::new();
    };
    let nodes: HashMap<i64, (Option<String>, Option<i64>)> = statement
        .query_map([], |row| {
            Ok((integer(row, 0), text(row, 1), integer(row, 2)))
        })
        .map(|rows| {
            rows.flatten()
                .filter_map(|(id, name, parent)| Some((id?, (name, parent))))
                .collect()
        })
        .unwrap_or_default();
    let mut paths = HashMap::new();
    for &id in nodes.keys() {
        let mut levels = Vec::new();
        let mut at = Some(id);
        // A damaged tree with a loop ends at the depth guard instead of running forever.
        while let Some((name, parent)) = at.and_then(|id| nodes.get(&id)) {
            if levels.len() > 64 {
                break;
            }
            // The tree's root has no name.
            if let Some(level) = name.as_deref().and_then(|name| label(name, 255)) {
                levels.push(level);
            }
            at = *parent;
        }
        levels.reverse();
        if let Some(path) = label(&levels.join("|"), 1024) {
            paths.insert(id, path);
        }
    }
    paths
}

/// A collection's name, parent and kind (`creationId`).
type CollectionRow = (Option<String>, Option<i64>, Option<String>);

/// Collections that become albums, with the sets they sit in, and how many smart collections there are.
fn collections(connection: &Connection) -> (HashMap<i64, Collection>, u64) {
    let have = columns(connection, "AgLibraryCollection");
    if !["id_local", "name", "creationId"]
        .iter()
        .all(|c| have.contains(*c))
    {
        return (HashMap::new(), 0);
    }
    let sql = format!(
        "SELECT c.id_local, c.name, {}, c.creationId FROM AgLibraryCollection c",
        column(&have, "c", "parent")
    );
    let Ok(mut statement) = connection.prepare(&sql) else {
        return (HashMap::new(), 0);
    };
    let rows: HashMap<i64, CollectionRow> = statement
        .query_map([], |row| {
            Ok((integer(row, 0), text(row, 1), integer(row, 2), text(row, 3)))
        })
        .map(|rows| {
            rows.flatten()
                .filter_map(|(id, name, parent, kind)| Some((id?, (name, parent, kind))))
                .collect()
        })
        .unwrap_or_default();
    let mut smart = 0;
    let mut found = HashMap::new();
    for (&id, (name, parent, kind)) in &rows {
        match kind.as_deref() {
            Some(SMART_COLLECTION) => smart += 1,
            Some(COLLECTION) => {
                let Some(name) = name.as_deref().and_then(|name| label(name, 255)) else {
                    continue;
                };
                let mut path = Vec::new();
                let mut at = *parent;
                while let Some((set, parent, _)) = at.and_then(|id| rows.get(&id)) {
                    if path.len() > 64 {
                        break;
                    }
                    if let Some(set) = set.as_deref().and_then(|set| label(set, 255)) {
                        path.push(set);
                    }
                    at = *parent;
                }
                path.reverse();
                // The server keeps the innermost sets when a path is deeper than it takes.
                let extra = path.len().saturating_sub(MAX_DEPTH);
                path.drain(..extra);
                found.insert(id, Collection { path, name });
            }
            // Collection sets only hold collections; publish services and the like are not albums.
            _ => {}
        }
    }
    (found, smart)
}

/// Each photo's title and caption, where the catalog keeps them.
fn captions(connection: &Connection) -> HashMap<i64, (Option<String>, Option<String>)> {
    let have = columns(connection, "AgLibraryIPTC");
    if !have.contains("image") || !(have.contains("caption") || have.contains("title")) {
        return HashMap::new();
    }
    let sql = format!(
        "SELECT t.image, {}, {} FROM AgLibraryIPTC t",
        column(&have, "t", "title"),
        column(&have, "t", "caption")
    );
    let Ok(mut statement) = connection.prepare(&sql) else {
        return HashMap::new();
    };
    statement
        .query_map([], |row| Ok((integer(row, 0), text(row, 1), text(row, 2))))
        .map(|rows| {
            rows.flatten()
                .filter_map(|(image, title, caption)| {
                    Some((
                        image?,
                        (
                            title.as_deref().and_then(|value| long_text(value, 2000)),
                            caption
                                .as_deref()
                                .and_then(|value| long_text(value, 10_000)),
                        ),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

//! FL-1038: a Lightroom Classic catalog (`.lrcat`, a SQLite database). Read best-effort across
//! catalog versions: a table or column a version lacks leaves that detail out.
//!
//! - `Adobe_images`: one row per photo, with `rating`, `pick` (1 pick, -1 reject), `colorLabels`,
//!   `rootFile` (its file) and `masterImage` (set on a virtual copy, naming its original).
//! - `AgLibraryFile` → `AgLibraryFolder` (`pathFromRoot`) → `AgLibraryRootFolder` (`absolutePath`).
//! - `AgLibraryKeyword` (a tree through `parent`; the root has no name) and `AgLibraryKeywordImage`.
//! - `AgLibraryCollection` (`creationId` says collection, smart collection or collection set,
//!   nested through `parent`; `systemOnly` marks the Quick Collection) and
//!   `AgLibraryCollectionImage`.
//! - `AgLibraryIPTC`: `caption`. The title is not kept there: it is read from the photo's XMP
//!   (`dc:title`) in `Adobe_AdditionalMetadata.xmp`, plain or zlib-compressed after a 4-byte length.
use super::{
    column, columns, integer, label, long_text, number, pairs, stars, text, Catalog, Collection,
    Details, Photo, MAX_COLLECTIONS, MAX_DEPTH, MAX_KEYWORDS, MAX_STEPS,
};
use rusqlite::{types::ValueRef, Connection};
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
};

const COLLECTION: &str = "com.adobe.ag.library.collection";
const SMART_COLLECTION: &str = "com.adobe.ag.library.smart_collection";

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
    // A virtual copy's keywords and collections belong to the photo it is a copy of.
    for (copy, master) in pairs(connection, "Adobe_images", "id_local", "masterImage") {
        if let Some(moved) = photo_keywords.remove(&copy) {
            photo_keywords.entry(master).or_default().extend(moved);
        }
        if let Some(moved) = photo_collections.remove(&copy) {
            photo_collections.entry(master).or_default().extend(moved);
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
        let Some(relative) = safe_relative(folder.as_deref().unwrap_or_default(), &name) else {
            continue;
        };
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
        catalog.photos.push(Photo {
            key: id.to_string(),
            root,
            relative,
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
        // Every step counts, named or not, so a damaged tree with a loop ends instead of running
        // forever.
        for _ in 0..MAX_STEPS {
            let Some((name, parent)) = at.and_then(|id| nodes.get(&id)) else {
                break;
            };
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
    // The Quick Collection (`systemOnly`) is a scratch list, not an album.
    let sql = format!(
        "SELECT c.id_local, c.name, {}, c.creationId FROM AgLibraryCollection c WHERE NOT coalesce({}, 0)",
        column(&have, "c", "parent"),
        column(&have, "c", "systemOnly")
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
                for _ in 0..MAX_STEPS {
                    let Some((set, parent, _)) = at.and_then(|id| rows.get(&id)) else {
                        break;
                    };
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
    let mut found: HashMap<i64, (Option<String>, Option<String>)> = HashMap::new();
    let have = columns(connection, "AgLibraryIPTC");
    if have.contains("image") && have.contains("caption") {
        if let Ok(mut statement) = connection.prepare("SELECT image, caption FROM AgLibraryIPTC") {
            let rows = statement.query_map([], |row| Ok((integer(row, 0), text(row, 1))));
            for (image, caption) in rows.into_iter().flatten().flatten() {
                if let (Some(image), Some(caption)) =
                    (image, caption.and_then(|value| long_text(&value, 10_000)))
                {
                    found.entry(image).or_default().1 = Some(caption);
                }
            }
        }
    }
    let have = columns(connection, "Adobe_AdditionalMetadata");
    if have.contains("image") && have.contains("xmp") {
        if let Ok(mut statement) =
            connection.prepare("SELECT image, xmp FROM Adobe_AdditionalMetadata")
        {
            let rows = statement.query_map([], |row| {
                let xmp = match row.get_ref(1)? {
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => xmp_text(bytes),
                    _ => None,
                };
                Ok((integer(row, 0), xmp))
            });
            for (image, xmp) in rows.into_iter().flatten().flatten() {
                if let (Some(image), Some(title)) = (image, xmp.as_deref().and_then(xmp_title)) {
                    found.entry(image).or_default().0 = Some(title);
                }
            }
        }
    }
    found
}

/// The XMP packet as text: stored plain, or zlib-compressed after its 4-byte length.
fn xmp_text(bytes: &[u8]) -> Option<String> {
    use std::io::Read;
    if bytes.first() == Some(&b'<') {
        return Some(String::from_utf8_lossy(&bytes[..bytes.len().min(1 << 20)]).into_owned());
    }
    let mut text = String::new();
    flate2::read::ZlibDecoder::new(bytes.get(4..)?)
        .take(1 << 20)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The photo's title, `dc:title`'s first entry.
/// ponytail: found by its tags, not an XML parser; XMP written by Lightroom has one shape.
fn xmp_title(xmp: &str) -> Option<String> {
    let start = xmp.find("<dc:title")?;
    let block = &xmp[start..start + xmp[start..].find("</dc:title>")?];
    let item = block.find("<rdf:li")?;
    let open = item + block[item..].find('>')? + 1;
    let close = open + block[open..].find("</rdf:li>")?;
    long_text(&unescape(&block[open..close]), 2000)
}
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // Only as far as the longest entity, so a run of stray `&`s stays linear.
        let Some(end) = rest.bytes().take(11).position(|byte| byte == b';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let character = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse::<u32>))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match character {
            Some(character) => {
                out.push(character);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Validates every segment of a Lightroom `pathFromRoot` + `idx_filename` so crafted catalogs
/// cannot escape the declared root folder via `..`, path prefixes, backslashes, or controls,
/// while preserving valid native characters such as colons in Unix folder/file names.
fn safe_relative(folder: &str, name: &str) -> Option<String> {
    let valid_part = |part: &str| {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains(['\\', '\0'])
            || part.chars().any(char::is_control)
        {
            return false;
        }
        #[cfg(windows)]
        if part.contains(':') {
            return false;
        }
        let mut components = std::path::Path::new(part).components();
        matches!(components.next(), Some(std::path::Component::Normal(_)))
            && components.next().is_none()
    };
    if !valid_part(name) || name.contains('/') {
        return None;
    }
    let folder = folder.trim_matches('/');
    if folder.is_empty() {
        return Some(name.to_string());
    }
    let mut parts = Vec::new();
    for segment in folder.split('/') {
        if segment.is_empty() {
            continue;
        }
        if !valid_part(segment) {
            return None;
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        Some(name.to_string())
    } else {
        parts.push(name);
        Some(parts.join("/"))
    }
}

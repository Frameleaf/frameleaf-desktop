//! FL-1039: a Capture One catalog: a `.cocatalog` package (a folder on Windows) holding a Core
//! Data SQLite database, `<name>.cocatalogdb`. Sessions (`.cosessiondb`) aren't read.
//! Capture One publishes no schema; this follows the tables it is known to keep, and anything a
//! version lacks is left out:
//! - `ZIMAGE`: one row per photo, its file name and `ZIMAGELOCATION` (its folder).
//! - `ZPATHLOCATION`: the folder, `ZRELATIVEPATH` under `ZMACROOT` / `ZWINROOT` (a volume). A
//!   folder with no root is inside the catalog: an image the catalog manages.
//! - `ZVARIANT`: the variants of each photo; the first carries `ZRATING` and `ZCOLORTAG`.
//! - `ZKEYWORD` (a tree through `ZPARENT`) and its join table with the variants or images.
//! - `ZCOLLECTION` (albums, projects and groups through `ZPARENT`) and `ZIMAGEINCOLLECTION`.
use super::{
    column, columns, group_roots, integer, label, link, nodes, number, place, stars, text, tidy,
    tree_paths, Catalog, Details, Photo,
};
use rusqlite::Connection;
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
};

const DATABASE: &str = ".cocatalogdb";

/// The package a catalog lives in, when its database was the file chosen.
pub(super) fn package(picked: &Path) -> PathBuf {
    match picked.parent() {
        Some(parent)
            if picked.is_file()
                && parent
                    .to_string_lossy()
                    .to_lowercase()
                    .ends_with(".cocatalog") =>
        {
            parent.to_path_buf()
        }
        _ => picked.to_path_buf(),
    }
}
/// The database inside a catalog package.
pub(super) fn database(path: &Path) -> Result<PathBuf, String> {
    if !path.is_dir() {
        return Ok(path.to_path_buf());
    }
    std::fs::read_dir(path)
        .map_err(|_| "catalog_unavailable")?
        .flatten()
        .map(|entry| entry.path())
        .find(|file| file.to_string_lossy().to_lowercase().ends_with(DATABASE) && file.is_file())
        .ok_or_else(|| "catalog_unreadable".into())
}
/// Capture One keeps its write-ahead log next to a catalog it has open.
pub(super) fn open_in_app(database: &Path) -> bool {
    ["-wal", "-shm", "-journal"].iter().any(|suffix| {
        let mut companion = database.as_os_str().to_owned();
        companion.push(suffix);
        Path::new(&companion).exists()
    })
}

/// Collections Capture One keeps itself, not albums the person made: left out with everything
/// in them. ponytail: told by their names, as the versions read here keep no kind for them.
const SYSTEM: [&str; 5] = [
    "All Images",
    "Recent Imports",
    "Recent Captures",
    "In Catalog",
    "Trash",
];
/// Groups Capture One shows the person's own albums under: left out of an album's path.
const CONTAINERS: [&str; 2] = ["User Collections", "Catalog Collections"];

/// A name from the catalog that stays one part of a path: no separators, no `..`.
fn part(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', ':'])
}
/// The folder a `ZPATHLOCATION` names, on this computer. `None` for a path that would climb out
/// of its volume.
fn folder(
    package: &Path,
    mac: Option<String>,
    windows: Option<String>,
    relative: &str,
) -> Option<PathBuf> {
    let relative = relative.replace('\\', "/");
    let relative = relative.trim_matches('/');
    if !relative.is_empty() && !relative.split('/').all(part) {
        return None;
    }
    let root = if cfg!(windows) {
        windows.or(mac)
    } else {
        mac.or(windows)
    }
    .filter(|root| !root.trim().is_empty());
    let Some(root) = root else {
        return Some(package.join(relative));
    };
    let base = if Path::new(&root).is_absolute() {
        PathBuf::from(&root)
    } else if cfg!(windows) {
        // A drive letter: `D:`.
        PathBuf::from(format!("{}\\", root.trim_end_matches(['\\', '/'])))
    } else {
        volume(&root)
    };
    Some(base.join(relative))
}
/// A Mac volume by name. The startup disk ("Macintosh HD") is `/`: its entry in /Volumes is only
/// a link there, and the folder is backed up by its usual path.
fn volume(name: &str) -> PathBuf {
    let mounted = Path::new("/Volumes").join(name);
    match std::fs::canonicalize(&mounted) {
        Ok(real) if real == Path::new("/") => real,
        _ => mounted,
    }
}

/// Colour tags by Capture One's number for them.
fn colour(value: Option<String>) -> Option<String> {
    let value = value?;
    let named = match value.trim() {
        "1" => "Red",
        "2" => "Orange",
        "3" => "Yellow",
        "4" => "Green",
        "5" => "Blue",
        "6" => "Pink",
        "7" => "Purple",
        "0" | "" => return None,
        other => return label(other, 64),
    };
    Some(named.into())
}

pub(super) fn read(connection: &Connection, package: &Path) -> Result<Catalog, String> {
    let images = columns(connection, "ZIMAGE");
    let places = columns(connection, "ZPATHLOCATION");
    let name = ["ZIMAGEFILENAME", "ZDISPLAYNAME", "ZFILENAME"]
        .into_iter()
        .find(|name| images.contains(*name))
        .ok_or("catalog_unreadable")?;
    if !images.contains("Z_PK")
        || !images.contains("ZIMAGELOCATION")
        || !places.contains("Z_PK")
        || !places.contains("ZRELATIVEPATH")
    {
        return Err("catalog_unreadable".into());
    }
    let failed = |_: rusqlite::Error| "catalog_unreadable".to_string();

    let mut folders = HashMap::new();
    {
        let sql = format!(
            "SELECT p.Z_PK, p.ZRELATIVEPATH, {}, {} FROM ZPATHLOCATION p",
            column(&places, "p", "ZMACROOT"),
            column(&places, "p", "ZWINROOT")
        );
        let mut statement = connection.prepare(&sql).map_err(failed)?;
        let rows = statement
            .query_map([], |row| {
                Ok((integer(row, 0), text(row, 1), text(row, 2), text(row, 3)))
            })
            .map_err(failed)?;
        for (id, relative, mac, windows) in rows.flatten() {
            let relative = relative.unwrap_or_default();
            if let (Some(id), Some(found)) = (id, folder(package, mac, windows, &relative)) {
                folders.insert(id, found);
            }
        }
    }

    // The first variant of each photo carries its stars and colour tag; the rest are noted.
    let variant_columns = columns(connection, "ZVARIANT");
    let mut variant_image = HashMap::new();
    let mut first: HashMap<i64, (Option<f64>, Option<String>)> = HashMap::new();
    let mut variants = 0;
    let rated_variants = variant_columns.contains("Z_PK") && variant_columns.contains("ZIMAGE");
    if rated_variants {
        let sql = format!(
            "SELECT v.Z_PK, v.ZIMAGE, {}, {} FROM ZVARIANT v ORDER BY v.Z_PK",
            column(&variant_columns, "v", "ZRATING"),
            column(&variant_columns, "v", "ZCOLORTAG")
        );
        if let Ok(mut statement) = connection.prepare(&sql) {
            if let Ok(rows) = statement.query_map([], |row| {
                Ok((
                    integer(row, 0),
                    integer(row, 1),
                    number(row, 2),
                    text(row, 3),
                ))
            }) {
                for (variant, image, rating, tag) in rows.flatten() {
                    let (Some(variant), Some(image)) = (variant, image) else {
                        continue;
                    };
                    variant_image.insert(variant, image);
                    match first.entry(image) {
                        std::collections::hash_map::Entry::Occupied(_) => variants += 1,
                        std::collections::hash_map::Entry::Vacant(slot) => {
                            slot.insert((rating, tag));
                        }
                    }
                }
            }
        }
    }
    let on_variant = |name: &str| variant_columns.contains(name);
    let has_rating = on_variant("ZRATING") || images.contains("ZRATING");
    let has_colour = on_variant("ZCOLORTAG") || images.contains("ZCOLORTAG");

    // Keywords, whether the catalog ties them to variants or to images.
    let keyword_paths = tree_paths(&nodes(connection, "ZKEYWORD", "ZNAME", "ZPARENT", ""));
    let mut photo_keywords: HashMap<i64, Vec<String>> = HashMap::new();
    if !keyword_paths.is_empty() {
        let owner = |name: &str| {
            matches!(name, "ZVARIANT" | "ZIMAGE")
                || name.ends_with("VARIANTS")
                || name.ends_with("IMAGES")
        };
        let keyword = |name: &str| name == "ZKEYWORD" || name.ends_with("KEYWORDS");
        let by_variant = link(
            connection,
            |name| name == "ZVARIANT" || name.ends_with("VARIANTS"),
            keyword,
        );
        let pairs = if by_variant.is_empty() {
            link(connection, owner, keyword)
        } else {
            by_variant
                .into_iter()
                .filter_map(|(variant, tag)| Some((*variant_image.get(&variant)?, tag)))
                .collect()
        };
        for (image, tag) in pairs {
            if let Some(path) = keyword_paths
                .get(&tag)
                .and_then(|levels| label(&levels.join("|"), 1024))
            {
                photo_keywords.entry(image).or_default().push(path);
            }
        }
    }

    // Albums: collections that list photos. Smart albums hold a search instead.
    let collection_columns = columns(connection, "ZCOLLECTION");
    let tree = nodes(connection, "ZCOLLECTION", "ZNAME", "ZPARENT", "");
    let paths = tree_paths(&tree);
    let mut photo_collections: HashMap<i64, Vec<super::Collection>> = HashMap::new();
    let mut albums = BTreeSet::new();
    // Photos in Capture One's Trash are left out altogether.
    let mut trashed = BTreeSet::new();
    for (collection, image) in
        super::pairs(connection, "ZIMAGEINCOLLECTION", "ZCOLLECTION", "ZIMAGE")
    {
        let Some(mut levels) = paths.get(&collection).cloned() else {
            continue;
        };
        if levels
            .first()
            .is_some_and(|top| CONTAINERS.contains(&top.as_str()))
        {
            levels.remove(0);
        }
        match levels.first().map(String::as_str) {
            Some("Trash") => {
                trashed.insert(image);
                continue;
            }
            Some(top) if SYSTEM.contains(&top) => continue,
            _ => {}
        }
        if let Some(found) = super::collection(levels) {
            albums.insert(collection);
            photo_collections.entry(image).or_default().push(found);
        }
    }
    // ponytail: a smart album is told by a column holding its search, whatever this version
    // calls it; none found counts none.
    let smart = collection_columns
        .iter()
        .find(|name| name.contains("SEARCH") || name.contains("SMART") || name.contains("FILTER"))
        .and_then(|search| {
            let quoted = super::quote_ident(search);
            connection
                .query_row(
                    &format!(
                        "SELECT count(*) FROM ZCOLLECTION WHERE {quoted} IS NOT NULL AND {quoted} != ''"
                    ),
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .ok()
        })
        .unwrap_or(0) as u64;

    // A version that marks trashed images on the image itself.
    let in_trash = images
        .iter()
        .find(|name| name.contains("TRASH"))
        .map_or_else(String::new, |name| {
            format!("WHERE coalesce(i.{}, 0) = 0", super::quote_ident(name))
        });
    let sql = format!(
        "SELECT i.Z_PK, i.{}, i.ZIMAGELOCATION, {}, {} FROM ZIMAGE i {in_trash} ORDER BY i.Z_PK",
        super::quote_ident(name),
        column(&images, "i", "ZRATING"),
        column(&images, "i", "ZCOLORTAG")
    );
    let mut statement = connection.prepare(&sql).map_err(failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                integer(row, 0),
                text(row, 1),
                integer(row, 2),
                number(row, 3),
                text(row, 4),
            ))
        })
        .map_err(failed)?;
    let mut found = Vec::new();
    for row in rows {
        let (Some(id), Some(file), Some(location), rating, tag) = row.map_err(failed)? else {
            continue;
        };
        let Some(folder) = folders.get(&location) else {
            continue;
        };
        if trashed.contains(&id) || !part(&file) || !crate::photo_sources::is_media_filename(&file)
        {
            continue;
        }
        let (rating, tag) = first.get(&id).cloned().unwrap_or((rating, tag));
        let mut details = Details {
            rating: has_rating.then(|| stars(rating)),
            color_label: if has_colour { colour(tag) } else { None },
            keywords: photo_keywords.remove(&id).unwrap_or_default(),
            collections: photo_collections.remove(&id).unwrap_or_default(),
            ..Default::default()
        };
        tidy(&mut details);
        found.push((id, folder.join(&file), details));
    }

    let mut catalog = Catalog {
        variants,
        smart,
        collections: albums.len() as u64,
        ..Default::default()
    };
    let parents: BTreeSet<PathBuf> = found
        .iter()
        .filter_map(|(_, file, _)| file.parent().map(Path::to_path_buf))
        .collect();
    let home =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    catalog.roots = group_roots(parents.into_iter().collect(), home.as_deref());
    let mut used = BTreeSet::new();
    for (id, file, details) in found {
        let Some((root, relative)) = place(&catalog.roots, &file) else {
            continue;
        };
        used.extend(details.keywords.iter().cloned());
        catalog.photos.push(Photo {
            key: id.to_string(),
            root,
            relative,
            details,
        });
    }
    catalog.keywords = used.len() as u64;
    Ok(catalog)
}

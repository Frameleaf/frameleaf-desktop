//! FL-1039: the Apple Photos library (`<name>.photoslibrary`, macOS only), read from a copy of
//! its `database/Photos.sqlite` (Core Data, macOS 10.15 and later). Originals are the files under
//! `originals/`, which the library's watched folder backs up.
//!
//! ponytail: the database is read directly instead of through PhotoKit, which would need a
//! signed Swift helper in the app. Upgrade path: a PhotoKit helper, which also reads libraries
//! of older macOS versions and asks for Photos access itself instead of Full Disk Access.
//!
//! - `ZASSET` (`ZGENERICASSET` before macOS 11): `ZDIRECTORY` / `ZFILENAME` under `originals`,
//!   `ZHIDDEN`, `ZTRASHEDSTATE`, `ZVISIBILITYSTATE` (a burst's other frames).
//! - `ZADDITIONALASSETATTRIBUTES` (`ZASSET`, `ZTITLE`) and `ZASSETDESCRIPTION`
//!   (`ZASSETATTRIBUTES`, `ZLONGDESCRIPTION`).
//! - `ZKEYWORD` (`ZTITLE`), joined to the attributes by `Z_<n>KEYWORDS`.
//! - `ZGENERICALBUM`: `ZKIND` 2 an album, 4000 a folder, 1507 a smart album; `ZPARENTFOLDER`;
//!   joined to the assets by `Z_<n>ASSETS`.
//! - Join tables are found through `Z_PRIMARYKEY`, Core Data's number for each entity, which
//!   prefixes their column names.
//! - `ZSAVEDASSETTYPE` 10: the original is kept outside the library (referenced).
//!   `ZCLOUDLOCALSTATE` 1: the original is in iCloud. `ZCLOUDBATCHPUBLISHDATE`: a photo from a
//!   shared album, which isn't the person's own and is left out.
//!
//! Hidden photos are never read: they never reach the library, and nothing about them is sent.
//! Favourites aren't sent: the server's catalog details have no favourite yet.
use super::{
    columns, entity_link, integer, link, long_text, nodes, text, tidy, tree_paths, Catalog,
    Details, Photo,
};
use rusqlite::Connection;
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
};

const ALBUM: i64 = 2;
const SMART_ALBUM: i64 = 1507;
const FOLDER: i64 = 4000;
const REFERENCED: i64 = 10;

pub(super) fn database(library: &Path) -> PathBuf {
    library.join("database").join("Photos.sqlite")
}
pub(crate) fn originals(library: &Path) -> PathBuf {
    library.join("originals")
}

pub(super) fn read(connection: &Connection, library: &Path) -> Result<Catalog, String> {
    let table = if columns(connection, "ZASSET").contains("Z_PK") {
        "ZASSET"
    } else {
        "ZGENERICASSET"
    };
    let assets = columns(connection, table);
    if !["Z_PK", "ZDIRECTORY", "ZFILENAME"]
        .iter()
        .all(|name| assets.contains(*name))
    {
        return Err("catalog_unreadable".into());
    }
    let failed = |_: rusqlite::Error| "catalog_unreadable".to_string();
    // Only what Photos shows in the library: never hidden, deleted or a burst's other frames.
    let mut shown = Vec::new();
    for (name, wanted) in [
        ("ZHIDDEN", "0"),
        ("ZTRASHEDSTATE", "0"),
        ("ZVISIBILITYSTATE", "0"),
    ] {
        if assets.contains(name) {
            shown.push(format!("coalesce(a.{name}, 0) = {wanted}"));
        }
    }
    // A shared album's photos belong to whoever shared them.
    if assets.contains("ZCLOUDBATCHPUBLISHDATE") {
        shown.push("a.ZCLOUDBATCHPUBLISHDATE IS NULL".into());
    }
    // Without its hidden flag nothing can be told apart, so nothing is read.
    if !assets.contains("ZHIDDEN") {
        return Err("catalog_unreadable".into());
    }

    let attributes = columns(connection, "ZADDITIONALASSETATTRIBUTES");
    let mut asset_of = HashMap::new();
    let mut titles = HashMap::new();
    if attributes.contains("Z_PK") && attributes.contains("ZASSET") {
        let title = if attributes.contains("ZTITLE") {
            "t.ZTITLE"
        } else {
            "NULL"
        };
        if let Ok(mut statement) = connection.prepare(&format!(
            "SELECT t.Z_PK, t.ZASSET, {title} FROM ZADDITIONALASSETATTRIBUTES t"
        )) {
            if let Ok(rows) = statement.query_map([], |row| {
                Ok((integer(row, 0), integer(row, 1), text(row, 2)))
            }) {
                for (id, asset, title) in rows.flatten() {
                    let (Some(id), Some(asset)) = (id, asset) else {
                        continue;
                    };
                    asset_of.insert(id, asset);
                    if let Some(title) = title.as_deref().and_then(|title| long_text(title, 2000)) {
                        titles.insert(asset, title);
                    }
                }
            }
        }
    }
    let mut captions = HashMap::new();
    if columns(connection, "ZASSETDESCRIPTION").contains("ZLONGDESCRIPTION") {
        if let Ok(mut statement) =
            connection.prepare("SELECT ZASSETATTRIBUTES, ZLONGDESCRIPTION FROM ZASSETDESCRIPTION")
        {
            if let Ok(rows) = statement.query_map([], |row| Ok((integer(row, 0), text(row, 1)))) {
                for (owner, caption) in rows.flatten() {
                    let Some(asset) = owner.and_then(|owner| asset_of.get(&owner)) else {
                        continue;
                    };
                    if let Some(caption) = caption
                        .as_deref()
                        .and_then(|value| long_text(value, 10_000))
                    {
                        captions.insert(*asset, caption);
                    }
                }
            }
        }
    }

    let keyword_names = tree_paths(&nodes(connection, "ZKEYWORD", "ZTITLE", "", ""));
    let mut photo_keywords: HashMap<i64, Vec<String>> = HashMap::new();
    if !keyword_names.is_empty() {
        let joined = entity_link(
            connection,
            (&["AdditionalAssetAttributes"], "ASSETATTRIBUTES"),
            (&["Keyword"], "KEYWORDS"),
        )
        .unwrap_or_else(|| {
            link(
                connection,
                |name| name.ends_with("ASSETATTRIBUTES"),
                |name| name.ends_with("KEYWORDS"),
            )
        });
        for (owner, keyword) in joined {
            let (Some(asset), Some(levels)) = (asset_of.get(&owner), keyword_names.get(&keyword))
            else {
                continue;
            };
            if let Some(name) = levels.last() {
                photo_keywords.entry(*asset).or_default().push(name.clone());
            }
        }
    }

    // Albums inside their folders. The library's top folder has no name and is left out.
    let mut kinds = HashMap::new();
    let mut smart = 0;
    let album_columns = columns(connection, "ZGENERICALBUM");
    let tree = if album_columns.contains("ZKIND") {
        let trashed = if album_columns.contains("ZTRASHEDSTATE") {
            "AND coalesce(t.ZTRASHEDSTATE, 0) = 0"
        } else {
            ""
        };
        if let Ok(mut statement) = connection.prepare(&format!(
            "SELECT t.Z_PK, t.ZKIND FROM ZGENERICALBUM t WHERE 1 {trashed}"
        )) {
            if let Ok(rows) = statement.query_map([], |row| Ok((integer(row, 0), integer(row, 1))))
            {
                for (id, kind) in rows.flatten() {
                    match (id, kind) {
                        (Some(_), Some(SMART_ALBUM)) => smart += 1,
                        (Some(id), Some(kind)) => {
                            kinds.insert(id, kind);
                        }
                        _ => {}
                    }
                }
            }
        }
        nodes(connection, "ZGENERICALBUM", "ZTITLE", "ZPARENTFOLDER", "")
    } else {
        HashMap::new()
    };
    // Only folders and albums name a place in the tree.
    let tree: HashMap<i64, (Option<String>, Option<i64>)> = tree
        .into_iter()
        .map(|(id, (name, parent))| {
            let name = name.filter(|_| matches!(kinds.get(&id), Some(&ALBUM | &FOLDER)));
            (id, (name, parent))
        })
        .collect();
    let paths = tree_paths(&tree);
    let mut photo_collections: HashMap<i64, Vec<super::Collection>> = HashMap::new();
    let mut albums = BTreeSet::new();
    let joined = entity_link(
        connection,
        (&["GenericAlbum", "Album"], "ALBUMS"),
        (&["Asset", "GenericAsset"], "ASSETS"),
    )
    .unwrap_or_else(|| {
        link(
            connection,
            |name| name.ends_with("ALBUMS"),
            |name| name.ends_with("ASSETS"),
        )
    });
    for (album, asset) in joined {
        if kinds.get(&album) != Some(&ALBUM) {
            continue;
        }
        if let Some(found) = paths.get(&album).cloned().and_then(super::collection) {
            albums.insert(album);
            photo_collections.entry(asset).or_default().push(found);
        }
    }

    let filter = shown.join(" AND ");
    let optional = |name: &str| {
        if assets.contains(name) {
            format!("a.{name}")
        } else {
            "NULL".into()
        }
    };
    let sql = format!(
        "SELECT a.Z_PK, a.ZDIRECTORY, a.ZFILENAME, {}, {} FROM {table} a WHERE {filter} ORDER BY a.Z_PK",
        optional("ZSAVEDASSETTYPE"),
        optional("ZCLOUDLOCALSTATE")
    );
    // Without the cloud column, a missing original is taken to be in iCloud, as Photos keeps
    // every other original in the library.
    let cloud_known = assets.contains("ZCLOUDLOCALSTATE");
    let mut statement = connection.prepare(&sql).map_err(failed)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                integer(row, 0),
                text(row, 1),
                text(row, 2),
                integer(row, 3),
                integer(row, 4),
            ))
        })
        .map_err(failed)?;
    let mut catalog = Catalog {
        roots: vec![originals(library)],
        smart,
        collections: albums.len() as u64,
        ..Default::default()
    };
    let mut used = BTreeSet::new();
    for row in rows {
        let (Some(id), directory, Some(file), saved, cloud) = row.map_err(failed)? else {
            continue;
        };
        let referenced = saved == Some(REFERENCED);
        // Names from the database stay inside `originals`. A referenced original isn't there:
        // it's counted, never looked for.
        let safe = |part: &str| {
            !part.is_empty() && part != "." && part != ".." && !part.contains(['/', '\\'])
        };
        let directory = directory.unwrap_or_default();
        if (!referenced && !safe(&directory))
            || !safe(&file)
            || !crate::photo_sources::is_media_filename(&file)
        {
            continue;
        }
        if referenced {
            catalog.elsewhere.insert(id.to_string(), "referenced");
        } else if cloud_known && cloud != Some(1) {
            catalog.elsewhere.insert(id.to_string(), "local");
        }
        let mut details = Details {
            keywords: photo_keywords.remove(&id).unwrap_or_default(),
            collections: photo_collections.remove(&id).unwrap_or_default(),
            title: titles.remove(&id),
            caption: captions.remove(&id),
            ..Default::default()
        };
        tidy(&mut details);
        used.extend(details.keywords.iter().cloned());
        catalog.photos.push(Photo {
            key: id.to_string(),
            root: 0,
            relative: format!("{directory}/{file}"),
            details,
        });
    }
    catalog.keywords = used.len() as u64;
    Ok(catalog)
}

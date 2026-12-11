//! Fixture catalogs are built here with SQLite, shaped like a Lightroom Classic catalog; no
//! customer catalog is used.
use super::*;
use std::fs;

struct Fixture {
    dir: PathBuf,
    catalog: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn temp() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("frameleaf-catalog-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}
fn slashed(path: &Path) -> String {
    format!("{}/", path.to_string_lossy().replace('\\', "/"))
}

/// A catalog with one root folder holding `2024/Rome/` and `2024/Scotland/`:
/// - 1 `IMG_1.CR2`: 4 stars, pick, Red, keywords Places > Italy > Rome and Food, in collection
///   "Best" inside the set "Trips", with a title and a caption
/// - 2 `IMG_2.jpg`: unrated, rejected, no label
/// - 3 a virtual copy of 1
/// - 4 `IMG_4.jpg` in Scotland, whose file is not there (moved outside Lightroom)
/// - 5 `notes.psd`, not a photo the folder backup copies
/// - 6 `IMG_6.jpg` on a root folder whose drive isn't connected
///
/// and a smart collection holding photo 2.
fn lightroom(full: bool) -> Fixture {
    let dir = temp();
    let root = dir.join("masters");
    fs::create_dir_all(root.join("2024/Rome")).unwrap();
    fs::create_dir_all(root.join("2024/Scotland")).unwrap();
    fs::write(root.join("2024/Rome/IMG_1.CR2"), b"raw").unwrap();
    fs::write(root.join("2024/Rome/IMG_2.jpg"), b"jpeg").unwrap();
    fs::write(root.join("2024/Rome/notes.psd"), b"psd").unwrap();
    let offline = dir.join("Archive SSD");
    let catalog = dir.join("Taylor Photos.lrcat");
    let db = Connection::open(&catalog).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    let colour = if full { ", colorLabels TEXT" } else { "" };
    db.execute_batch(&format!(
        "CREATE TABLE Adobe_images (id_local INTEGER PRIMARY KEY, rootFile INTEGER, rating REAL,
           pick REAL, masterImage INTEGER, captureTime TEXT{colour});
         CREATE TABLE AgLibraryFile (id_local INTEGER PRIMARY KEY, folder INTEGER, baseName TEXT,
           extension TEXT, idx_filename TEXT);
         CREATE TABLE AgLibraryFolder (id_local INTEGER PRIMARY KEY, pathFromRoot TEXT, rootFolder INTEGER);
         CREATE TABLE AgLibraryRootFolder (id_local INTEGER PRIMARY KEY, absolutePath TEXT, name TEXT);"
    ))
    .unwrap();
    db.execute(
        "INSERT INTO AgLibraryRootFolder VALUES (1, ?1, 'masters'), (2, ?2, 'Archive SSD')",
        [slashed(&root), slashed(&offline)],
    )
    .unwrap();
    db.execute_batch(
        "INSERT INTO AgLibraryFolder VALUES (10, '2024/Rome/', 1), (11, '2024/Scotland/', 1), (12, 'Iceland/', 2);
         INSERT INTO AgLibraryFile VALUES (100, 10, 'IMG_1', 'CR2', 'IMG_1.CR2'), (101, 10, 'IMG_2', 'jpg', 'IMG_2.jpg'),
           (102, 11, 'IMG_4', 'jpg', 'IMG_4.jpg'), (103, 10, 'notes', 'psd', 'notes.psd'), (104, 12, 'IMG_6', 'jpg', 'IMG_6.jpg');",
    )
    .unwrap();
    if full {
        db.execute_batch(
            "INSERT INTO Adobe_images VALUES (1, 100, 4, 1, NULL, '2024-05-01', 'Red'), (2, 101, NULL, -1, NULL, NULL, ''),
               (3, 100, 2, 0, 1, NULL, 'Blue'), (4, 102, 5, 0, NULL, NULL, 'Green'), (5, 103, 1, 0, NULL, NULL, ''),
               (6, 104, 3, 0, NULL, NULL, '');
             CREATE TABLE AgLibraryKeyword (id_local INTEGER PRIMARY KEY, name TEXT, parent INTEGER);
             INSERT INTO AgLibraryKeyword VALUES (1, NULL, NULL), (2, 'Places', 1), (3, 'Italy', 2), (4, 'Rome', 3), (5, 'Food', 1);
             CREATE TABLE AgLibraryKeywordImage (id_local INTEGER PRIMARY KEY, image INTEGER, tag INTEGER);
             INSERT INTO AgLibraryKeywordImage VALUES (1, 1, 4), (2, 1, 5), (3, 3, 5);
             CREATE TABLE AgLibraryCollection (id_local INTEGER PRIMARY KEY, name TEXT, parent INTEGER, creationId TEXT);
             INSERT INTO AgLibraryCollection VALUES (1, 'Trips', NULL, 'com.adobe.ag.library.group'),
               (2, 'Best', 1, 'com.adobe.ag.library.collection'),
               (3, 'Five stars', NULL, 'com.adobe.ag.library.smart_collection');
             CREATE TABLE AgLibraryCollectionImage (id_local INTEGER PRIMARY KEY, collection INTEGER, image INTEGER);
             INSERT INTO AgLibraryCollectionImage VALUES (1, 2, 1), (2, 3, 2);
             CREATE TABLE AgLibraryIPTC (id_local INTEGER PRIMARY KEY, image INTEGER, caption TEXT, title TEXT);
             INSERT INTO AgLibraryIPTC VALUES (1, 1, '  The Forum at dusk  ', 'Rome');",
        )
        .unwrap();
    } else {
        db.execute_batch(
            "INSERT INTO Adobe_images VALUES (1, 100, 4, 1, NULL, NULL), (2, 101, NULL, -1, NULL, NULL);",
        )
        .unwrap();
    }
    drop(db);
    Fixture { dir, catalog }
}

/// Every byte and the modification time of the catalog, and the names next to it.
fn state(fixture: &Fixture) -> (Vec<u8>, std::time::SystemTime, Vec<String>) {
    let mut names: Vec<String> = fs::read_dir(&fixture.dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    (
        fs::read(&fixture.catalog).unwrap(),
        fs::metadata(&fixture.catalog).unwrap().modified().unwrap(),
        names,
    )
}

fn photo<'a>(catalog: &'a Catalog, key: &str) -> &'a Photo {
    catalog
        .photos
        .iter()
        .find(|photo| photo.key == key)
        .unwrap()
}

#[test]
fn ratings_flags_labels_keywords_collections_and_captions_come_across() {
    let fixture = lightroom(true);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    assert!(!catalog.snapshot);
    let first = photo(&catalog, "1");
    assert_eq!(first.root, 0);
    assert_eq!(first.relative, "2024/Rome/IMG_1.CR2");
    assert_eq!(
        first.details,
        Details {
            rating: Some(4),
            flag: Some(Some("pick")),
            color_label: Some("Red".into()),
            keywords: vec!["Food".into(), "Places|Italy|Rome".into()],
            title: Some("Rome".into()),
            caption: Some("The Forum at dusk".into()),
            collections: vec![Collection {
                path: vec!["Trips".into()],
                name: "Best".into()
            }],
        }
    );
    let second = photo(&catalog, "2");
    assert_eq!(second.details.rating, Some(0));
    assert_eq!(second.details.flag, Some(Some("reject")));
    assert_eq!(second.details.color_label, None);
    // The smart collection holding photo 2 is skipped and counted, never an album.
    assert!(second.details.collections.is_empty());
    assert_eq!((catalog.collections, catalog.smart), (1, 1));
    // Photo 4's details are read even though its file is missing.
    assert_eq!(photo(&catalog, "4").details.flag, Some(None));
    assert_eq!(catalog.keywords, 2);
    // What the server is sent: no empty lists, and an explicit null flag for neither pick nor
    // reject, which takes back an earlier reject.
    assert_eq!(
        serde_json::to_value(&second.details).unwrap(),
        serde_json::json!({"rating": 0, "flag": "reject"})
    );
    assert_eq!(
        serde_json::to_value(&photo(&catalog, "4").details).unwrap(),
        serde_json::json!({"rating": 5, "flag": null, "colorLabel": "Green"})
    );
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_virtual_copy_is_noted_and_its_original_read_once() {
    let fixture = lightroom(true);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    assert_eq!(catalog.variants, 1);
    assert!(catalog.photos.iter().all(|photo| photo.key != "3"));
    assert_eq!(
        catalog
            .photos
            .iter()
            .filter(|photo| photo.relative.ends_with("IMG_1.CR2"))
            .count(),
        1
    );
    // A file the folder backup doesn't copy is not counted as found.
    assert!(catalog.photos.iter().all(|photo| photo.key != "5"));
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn missing_and_offline_files_are_listed_never_fatal() {
    let fixture = lightroom(true);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    let (summary, present) = summarize(App::Lightroom, &fixture.catalog, &catalog);
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    assert_eq!(keys, ["1", "2", "4", "6"]);
    assert_eq!(present, [true, true, false, false]);
    assert_eq!(summary.name, "Taylor Photos.lrcat");
    assert_eq!(
        summary.counts,
        Counts {
            found: 4,
            missing: 2,
            keywords: 2,
            collections: 1,
            smart: 1,
            variants: 1
        }
    );
    assert_eq!(summary.roots.len(), 2);
    assert_eq!(
        (summary.roots[0].photos, summary.roots[0].present),
        (2, true)
    );
    assert!(!summary.roots[1].present);
    let reasons: Vec<(&str, u64)> = summary
        .missing
        .iter()
        .map(|group| (group.reason.as_str(), group.count))
        .collect();
    assert_eq!(reasons, [("drive", 1), ("moved", 1)]);
    assert!(summary.missing[1].place.ends_with("Scotland"));
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn reading_changes_nothing_next_to_the_catalog() {
    let fixture = lightroom(true);
    let before = state(&fixture);
    let scratch = temp();
    read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    // Same bytes, same modification time, and no journal, WAL or lock file appeared beside it.
    assert_eq!(state(&fixture), before);
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_catalog_open_in_lightroom_is_read_from_a_snapshot() {
    let fixture = lightroom(true);
    fs::write(lightroom::lock_file(&fixture.catalog), b"").unwrap();
    let before = state(&fixture);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    assert!(catalog.snapshot);
    assert_eq!(photo(&catalog, "1").details.rating, Some(4));
    assert_eq!(state(&fixture), before);
    // The copy goes once it is read.
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn an_older_catalog_without_some_tables_still_reads() {
    let fixture = lightroom(false);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    assert_eq!(catalog.photos.len(), 2);
    let first = photo(&catalog, "1");
    assert_eq!(first.details.color_label, None);
    assert!(first.details.keywords.is_empty() && first.details.collections.is_empty());
    assert_eq!(
        (catalog.keywords, catalog.collections, catalog.smart),
        (0, 0, 0)
    );
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn something_that_is_not_a_catalog_is_refused() {
    let dir = temp();
    let scratch = temp();
    let fake = dir.join("fake.lrcat");
    fs::write(&fake, b"not a database at all, just some bytes").unwrap();
    assert_eq!(
        read(App::Lightroom, &fake, &scratch).err().as_deref(),
        Some("catalog_unreadable")
    );
    assert_eq!(
        read(App::Lightroom, &dir.join("gone.lrcat"), &scratch)
            .err()
            .as_deref(),
        Some("catalog_unavailable")
    );
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn drives_are_named_from_where_they_mount() {
    assert_eq!(
        drive_name(Path::new("/Volumes/Archive SSD/2019")).as_deref(),
        Some("Archive SSD")
    );
    assert_eq!(drive_name(Path::new("E:/2019")).as_deref(), Some("E:"));
    assert_eq!(drive_name(Path::new("C:/Users/Taylor")), None);
    assert_eq!(drive_name(Path::new("/Users/taylor/Pictures")), None);
}

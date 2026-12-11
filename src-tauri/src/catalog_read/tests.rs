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
///   "Best" inside the set "Trips" and in the Quick Collection, with a title (in its XMP) and a
///   caption
/// - 2 `IMG_2.jpg`: unrated, rejected, no label
/// - 3 a virtual copy of 1, with the keyword Sunset and in the collection "Shortlist"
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
             INSERT INTO AgLibraryKeyword VALUES (1, NULL, NULL), (2, 'Places', 1), (3, 'Italy', 2), (4, 'Rome', 3),
               (5, 'Food', 1), (6, 'Sunset', 1);
             CREATE TABLE AgLibraryKeywordImage (id_local INTEGER PRIMARY KEY, image INTEGER, tag INTEGER);
             INSERT INTO AgLibraryKeywordImage VALUES (1, 1, 4), (2, 1, 5), (3, 3, 5), (4, 3, 6);
             CREATE TABLE AgLibraryCollection (id_local INTEGER PRIMARY KEY, name TEXT, parent INTEGER, creationId TEXT,
               systemOnly REAL);
             INSERT INTO AgLibraryCollection VALUES (1, 'Trips', NULL, 'com.adobe.ag.library.group', 0),
               (2, 'Best', 1, 'com.adobe.ag.library.collection', 0),
               (3, 'Five stars', NULL, 'com.adobe.ag.library.smart_collection', 0),
               (4, 'quick collection', NULL, 'com.adobe.ag.library.collection', 1),
               (5, 'Shortlist', NULL, 'com.adobe.ag.library.collection', 0);
             CREATE TABLE AgLibraryCollectionImage (id_local INTEGER PRIMARY KEY, collection INTEGER, image INTEGER);
             INSERT INTO AgLibraryCollectionImage VALUES (1, 2, 1), (2, 3, 2), (3, 4, 1), (4, 5, 3);
             CREATE TABLE AgLibraryIPTC (id_local INTEGER PRIMARY KEY, image INTEGER, caption TEXT);
             INSERT INTO AgLibraryIPTC VALUES (1, 1, '  The Forum at dusk  ');
             CREATE TABLE Adobe_AdditionalMetadata (id_local INTEGER PRIMARY KEY, image INTEGER, xmp BLOB);",
        )
        .unwrap();
        // Lightroom keeps a photo's XMP compressed after its length; an older version, plain.
        let xmp = |title: &str| {
            format!(
                "<x:xmpmeta><rdf:RDF><rdf:Description><dc:title><rdf:Alt>\
                 <rdf:li xml:lang=\"x-default\">{title}</rdf:li></rdf:Alt></dc:title>\
                 </rdf:Description></rdf:RDF></x:xmpmeta>"
            )
        };
        let mut compressed = (xmp("Rome &amp; Ostia").len() as u32)
            .to_be_bytes()
            .to_vec();
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, xmp("Rome &amp; Ostia").as_bytes()).unwrap();
        compressed.extend(encoder.finish().unwrap());
        db.execute(
            "INSERT INTO Adobe_AdditionalMetadata VALUES (1, 1, ?1), (2, 2, ?2)",
            rusqlite::params![compressed, xmp("  ").into_bytes()],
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
            // Its virtual copy's keyword and collection are its own too.
            keywords: vec!["Food".into(), "Places|Italy|Rome".into(), "Sunset".into()],
            title: Some("Rome & Ostia".into()),
            caption: Some("The Forum at dusk".into()),
            // Not the Quick Collection.
            collections: vec![
                Collection {
                    path: Vec::new(),
                    name: "Shortlist".into()
                },
                Collection {
                    path: vec!["Trips".into()],
                    name: "Best".into()
                }
            ],
        }
    );
    let second = photo(&catalog, "2");
    assert_eq!(second.details.rating, Some(0));
    assert_eq!(second.details.flag, Some(Some("reject")));
    assert_eq!(second.details.color_label, None);
    // The smart collection holding photo 2 is skipped and counted, never an album.
    assert!(second.details.collections.is_empty());
    assert_eq!(second.details.title, None);
    assert_eq!((catalog.collections, catalog.smart), (2, 1));
    // Photo 4's details are read even though its file is missing.
    assert_eq!(photo(&catalog, "4").details.flag, Some(None));
    assert_eq!(catalog.keywords, 3);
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
            keywords: 3,
            collections: 2,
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

/// Each file's bytes and modification time, and the names in each folder, under `dir`.
fn tree_state(dir: &Path) -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
    let mut found = Vec::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::metadata(&path).unwrap();
            if meta.is_dir() {
                folders.push(path.clone());
                found.push((slashed(&path), Vec::new(), meta.modified().unwrap()));
            } else {
                found.push((
                    path.to_string_lossy().into_owned(),
                    fs::read(&path).unwrap(),
                    meta.modified().unwrap(),
                ));
            }
        }
    }
    found.sort();
    found
}

/// FL-1039: a Capture One catalog package `Studio 2026.cocatalog` next to `Shoots/2026/`:
/// - 1 `Lookbook/a.jpg`: 4 stars, Red, keyword Clients > Harbour Hotel, in album "Lookbook"
///   inside the project "Projects"
/// - 2 `Lookbook/b.jpg`: unrated, with a second variant
/// - 3 `Gone/c.jpg`, whose file is not there
/// - 4 `m.jpg`, managed inside the catalog under `Originals/2026`
/// - 5 `Lookbook/notes.txt`, not a photo
///
/// and a smart album.
fn capture_one() -> (PathBuf, PathBuf) {
    let dir = temp();
    fs::create_dir_all(dir.join("Shoots/2026/Lookbook")).unwrap();
    fs::write(dir.join("Shoots/2026/Lookbook/a.jpg"), b"a").unwrap();
    fs::write(dir.join("Shoots/2026/Lookbook/b.jpg"), b"b").unwrap();
    fs::write(dir.join("Shoots/2026/Lookbook/notes.txt"), b"notes").unwrap();
    let package = dir.join("Studio 2026.cocatalog");
    fs::create_dir_all(package.join("Originals/2026")).unwrap();
    fs::write(package.join("Originals/2026/m.jpg"), b"m").unwrap();
    let db = Connection::open(package.join("Studio 2026.cocatalogdb")).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    db.execute_batch(
        "CREATE TABLE ZPATHLOCATION (Z_PK INTEGER PRIMARY KEY, ZRELATIVEPATH TEXT, ZMACROOT TEXT, ZWINROOT TEXT);
         CREATE TABLE ZIMAGE (Z_PK INTEGER PRIMARY KEY, ZIMAGEFILENAME TEXT, ZIMAGELOCATION INTEGER);
         CREATE TABLE ZVARIANT (Z_PK INTEGER PRIMARY KEY, ZIMAGE INTEGER, ZRATING INTEGER, ZCOLORTAG INTEGER);
         CREATE TABLE ZKEYWORD (Z_PK INTEGER PRIMARY KEY, ZNAME TEXT, ZPARENT INTEGER);
         CREATE TABLE Z_12KEYWORDS (Z_12VARIANTS INTEGER, Z_15KEYWORDS INTEGER);
         CREATE TABLE ZCOLLECTION (Z_PK INTEGER PRIMARY KEY, ZNAME TEXT, ZPARENT INTEGER, ZSEARCHCRITERIA TEXT);
         CREATE TABLE ZIMAGEINCOLLECTION (Z_PK INTEGER PRIMARY KEY, ZCOLLECTION INTEGER, ZIMAGE INTEGER);
         INSERT INTO ZIMAGE VALUES (1, 'a.jpg', 1), (2, 'b.jpg', 1), (3, 'c.jpg', 2), (4, 'm.jpg', 3), (5, 'notes.txt', 1);
         INSERT INTO ZVARIANT VALUES (10, 1, 4, 1), (11, 2, 0, 0), (12, 2, 5, 3), (13, 4, 2, NULL);
         INSERT INTO ZKEYWORD VALUES (1, 'Clients', NULL), (2, 'Harbour Hotel', 1);
         INSERT INTO Z_12KEYWORDS VALUES (10, 2);
         INSERT INTO ZCOLLECTION VALUES (1, 'Projects', NULL, NULL), (2, 'Lookbook', 1, NULL), (3, 'Five stars', NULL, 'rating >= 5');
         INSERT INTO ZIMAGEINCOLLECTION VALUES (1, 2, 1);",
    )
    .unwrap();
    let root = dir.to_string_lossy().into_owned();
    db.execute(
        "INSERT INTO ZPATHLOCATION VALUES (1, 'Shoots/2026/Lookbook', ?1, ?1), (2, 'Shoots\\2026\\Gone', ?1, ?1),
           (3, 'Originals/2026', NULL, NULL)",
        [&root],
    )
    .unwrap();
    drop(db);
    (dir, package)
}

#[test]
fn a_capture_one_catalog_reads_without_changing_it() {
    let (dir, package) = capture_one();
    let before = tree_state(&dir);
    let scratch = temp();
    // Choosing the database inside the package reads the package.
    assert_eq!(
        location(App::CaptureOne, package.join("Studio 2026.cocatalogdb")),
        package
    );
    let catalog = read(App::CaptureOne, &package, &scratch).unwrap();
    assert!(!catalog.snapshot);
    assert_eq!(catalog.roots, std::slice::from_ref(&dir));
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    assert_eq!(keys, ["1", "2", "3", "4"]);
    let first = photo(&catalog, "1");
    assert_eq!(first.relative, "Shoots/2026/Lookbook/a.jpg");
    assert_eq!(
        first.details,
        Details {
            rating: Some(4),
            color_label: Some("Red".into()),
            keywords: vec!["Clients|Harbour Hotel".into()],
            collections: vec![Collection {
                path: vec!["Projects".into()],
                name: "Lookbook".into()
            }],
            ..Default::default()
        }
    );
    // The first variant carries the photo's details; the other is noted.
    assert_eq!(photo(&catalog, "2").details.rating, Some(0));
    assert_eq!(photo(&catalog, "2").details.color_label, None);
    assert_eq!(catalog.variants, 1);
    assert_eq!(
        photo(&catalog, "4").relative,
        "Studio 2026.cocatalog/Originals/2026/m.jpg"
    );
    assert_eq!(
        (catalog.keywords, catalog.collections, catalog.smart),
        (1, 1, 1)
    );
    let (summary, present) = summarize(App::CaptureOne, &package, &catalog);
    assert_eq!(summary.name, "Studio 2026");
    assert_eq!(present, [true, true, false, true]);
    assert_eq!(summary.missing.len(), 1);
    assert_eq!(summary.missing[0].reason, "moved");
    // Same bytes and modification times, and nothing new beside the catalog or the photos.
    assert_eq!(tree_state(&dir), before);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn capture_ones_own_collections_its_trash_and_paths_out_of_a_folder_are_left_out() {
    let (dir, package) = capture_one();
    let db = Connection::open(package.join("Studio 2026.cocatalogdb")).unwrap();
    db.execute_batch(
        "INSERT INTO ZCOLLECTION VALUES (4, 'Recent Imports', NULL, NULL), (5, 'Import 5 Dec', 4, NULL),
           (6, 'Trash', NULL, NULL), (7, 'User Collections', NULL, NULL), (8, 'Portfolio', 7, NULL);
         INSERT INTO ZIMAGEINCOLLECTION VALUES (2, 5, 1), (3, 6, 2), (4, 8, 1);
         INSERT INTO ZPATHLOCATION VALUES (4, 'Shoots/../../Elsewhere', NULL, NULL);
         INSERT INTO ZIMAGE VALUES (6, 'x.jpg', 4), (7, '../y.jpg', 1);",
    )
    .unwrap();
    drop(db);
    let scratch = temp();
    let catalog = read(App::CaptureOne, &package, &scratch).unwrap();
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    // 2 is in the Trash; 6's folder and 7's name would climb out of their folders.
    assert_eq!(keys, ["1", "3", "4"]);
    let names: Vec<&str> = photo(&catalog, "1")
        .details
        .collections
        .iter()
        .map(|collection| collection.name.as_str())
        .collect();
    // Recent Imports isn't an album; a user collection keeps its name without its group.
    assert_eq!(names, ["Portfolio", "Lookbook"]);
    assert!(photo(&catalog, "1").details.collections[0].path.is_empty());
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_capture_one_catalog_open_in_capture_one_is_read_from_a_snapshot() {
    let (dir, package) = capture_one();
    fs::write(package.join("Studio 2026.cocatalogdb-shm"), b"").unwrap();
    let before = tree_state(&dir);
    let scratch = temp();
    let catalog = read(App::CaptureOne, &package, &scratch).unwrap();
    assert!(catalog.snapshot);
    assert_eq!(photo(&catalog, "1").details.rating, Some(4));
    assert_eq!(tree_state(&dir), before);
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

/// FL-1039: a Photos library `Test.photoslibrary`:
/// - 1 `A/1.heic`: keyword Italy, in album "Italy" inside the folder "Trips", titled and captioned
/// - 2 `B/2.jpg`
/// - 3 `C/3.jpg`: hidden, with a keyword and caption of its own
/// - 4 `E/4.heic`: kept in iCloud only, so not on this Mac
/// - 5 `D/5.jpg`: recently deleted
///
/// and a smart album and a deleted album.
fn photos_library() -> (PathBuf, PathBuf) {
    let dir = temp();
    let library = dir.join("Test.photoslibrary");
    for (folder, file) in [
        ("A", "1.heic"),
        ("B", "2.jpg"),
        ("C", "3.jpg"),
        ("D", "5.jpg"),
    ] {
        fs::create_dir_all(library.join("originals").join(folder)).unwrap();
        fs::write(library.join("originals").join(folder).join(file), file).unwrap();
    }
    fs::create_dir_all(library.join("database")).unwrap();
    let db = Connection::open(library.join("database/Photos.sqlite")).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    db.execute_batch(
        "CREATE TABLE ZASSET (Z_PK INTEGER PRIMARY KEY, ZDIRECTORY TEXT, ZFILENAME TEXT, ZHIDDEN INTEGER,
           ZTRASHEDSTATE INTEGER, ZVISIBILITYSTATE INTEGER, ZFAVORITE INTEGER);
         INSERT INTO ZASSET VALUES (1, 'A', '1.heic', 0, 0, 0, 1), (2, 'B', '2.jpg', 0, 0, 0, 0),
           (3, 'C', '3.jpg', 1, 0, 0, 0), (4, 'E', '4.heic', 0, 0, 0, 0), (5, 'D', '5.jpg', 0, 1, 0, 0);
         CREATE TABLE ZADDITIONALASSETATTRIBUTES (Z_PK INTEGER PRIMARY KEY, ZASSET INTEGER, ZTITLE TEXT);
         INSERT INTO ZADDITIONALASSETATTRIBUTES VALUES (101, 1, 'Rome'), (102, 2, NULL), (103, 3, 'Secret');
         CREATE TABLE ZASSETDESCRIPTION (Z_PK INTEGER PRIMARY KEY, ZASSETATTRIBUTES INTEGER, ZLONGDESCRIPTION TEXT);
         INSERT INTO ZASSETDESCRIPTION VALUES (1, 101, 'At dusk'), (2, 103, 'Hidden caption');
         CREATE TABLE ZKEYWORD (Z_PK INTEGER PRIMARY KEY, ZTITLE TEXT);
         INSERT INTO ZKEYWORD VALUES (1, 'Italy'), (2, 'Private');
         CREATE TABLE Z_1KEYWORDS (Z_1ASSETATTRIBUTES INTEGER, Z_40KEYWORDS INTEGER);
         INSERT INTO Z_1KEYWORDS VALUES (101, 1), (103, 2);
         CREATE TABLE ZGENERICALBUM (Z_PK INTEGER PRIMARY KEY, ZTITLE TEXT, ZKIND INTEGER, ZPARENTFOLDER INTEGER,
           ZTRASHEDSTATE INTEGER);
         INSERT INTO ZGENERICALBUM VALUES (1, NULL, 3999, NULL, 0), (2, 'Trips', 4000, 1, 0), (3, 'Italy', 2, 2, 0),
           (4, 'Favourite places', 1507, 1, 0), (5, 'Old', 2, 1, 1);
         CREATE TABLE Z_28ASSETS (Z_28ALBUMS INTEGER, Z_3ASSETS INTEGER, Z_FOK_3ASSETS INTEGER);
         INSERT INTO Z_28ASSETS VALUES (3, 1, 1), (3, 3, 2), (5, 2, 1);
         CREATE TABLE Z_PRIMARYKEY (Z_ENT INTEGER PRIMARY KEY, Z_NAME VARCHAR, Z_SUPER INTEGER, Z_MAX INTEGER);
         INSERT INTO Z_PRIMARYKEY VALUES (1, 'AdditionalAssetAttributes', 0, 103), (3, 'Asset', 0, 5),
           (28, 'GenericAlbum', 0, 5), (40, 'Keyword', 0, 2);
         -- Another relationship whose columns end the same way, which a guess by name would take.
         CREATE TABLE Z_10KEYWORDS (Z_10ASSETATTRIBUTES INTEGER, Z_12KEYWORDS INTEGER);
         INSERT INTO Z_10KEYWORDS VALUES (101, 2);",
    )
    .unwrap();
    drop(db);
    (dir, library)
}

#[test]
fn a_photos_library_never_reads_a_hidden_photo_and_changes_nothing() {
    let (dir, library) = photos_library();
    let before = tree_state(&dir);
    let scratch = temp();
    let catalog = read(App::Photos, &library, &scratch).unwrap();
    // Read from a copy, which is removed, and that isn't shown as news.
    assert!(!catalog.snapshot);
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    assert_eq!(catalog.roots, [library.join("originals")]);
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    // Hidden (3) and deleted (5) photos are never read.
    assert_eq!(keys, ["1", "2", "4"]);
    assert_eq!(
        photo(&catalog, "1").details,
        Details {
            keywords: vec!["Italy".into()],
            title: Some("Rome".into()),
            caption: Some("At dusk".into()),
            collections: vec![Collection {
                path: vec!["Trips".into()],
                name: "Italy".into()
            }],
            ..Default::default()
        }
    );
    assert_eq!(photo(&catalog, "1").relative, "A/1.heic");
    // Nothing of the hidden photo is counted either: its keyword, its album membership.
    assert_eq!(
        (catalog.keywords, catalog.collections, catalog.smart),
        (1, 1, 1)
    );
    let (summary, present) = summarize(App::Photos, &library, &catalog);
    assert_eq!(present, [true, true, false]);
    assert_eq!(summary.name, "Test");
    assert_eq!(summary.roots[0].name, "Test");
    assert_eq!(
        (
            summary.missing[0].place.as_str(),
            summary.missing[0].reason.as_str(),
            summary.missing[0].count
        ),
        ("iCloud Photos", "icloud", 1)
    );
    assert_eq!(tree_state(&dir), before);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_damaged_tree_with_a_loop_ends() {
    let fixture = lightroom(true);
    let db = Connection::open(&fixture.catalog).unwrap();
    // Unnamed levels in a loop, which a count of named levels never stops.
    db.execute_batch(
        "INSERT INTO AgLibraryKeyword VALUES (7, 'Loop', 8), (8, NULL, 9), (9, NULL, 8);
         INSERT INTO AgLibraryKeywordImage VALUES (5, 2, 7);
         INSERT INTO AgLibraryCollection VALUES (6, NULL, 7, 'com.adobe.ag.library.group', 0),
           (7, NULL, 6, 'com.adobe.ag.library.group', 0),
           (8, 'Round', 6, 'com.adobe.ag.library.collection', 0);
         INSERT INTO AgLibraryCollectionImage VALUES (5, 8, 2);",
    )
    .unwrap();
    drop(db);
    let scratch = temp();
    let catalog = read(App::Lightroom, &fixture.catalog, &scratch).unwrap();
    let second = photo(&catalog, "2");
    assert_eq!(second.details.keywords, ["Loop"]);
    assert_eq!(second.details.collections[0].name, "Round");
    fs::remove_dir_all(scratch).unwrap();
}

/// The catalog's and its `-wal`'s bytes and modification times.
fn files(catalog: &Path) -> Vec<(Vec<u8>, std::time::SystemTime)> {
    [catalog.to_path_buf(), beside(catalog, "-wal")]
        .iter()
        .map(|file| {
            (
                fs::read(file).unwrap(),
                fs::metadata(file).unwrap().modified().unwrap(),
            )
        })
        .collect()
}

#[test]
fn changes_still_in_the_wal_are_read_from_a_snapshot_with_or_without_the_app() {
    let fixture = lightroom(true);
    // Lightroom (or anything) still writing: its last change is in the `-wal`, not the catalog.
    let writer = Connection::open(&fixture.catalog).unwrap();
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             UPDATE Adobe_images SET rating = 1 WHERE id_local = 1;",
        )
        .unwrap();
    assert!(
        fs::metadata(beside(&fixture.catalog, "-wal"))
            .unwrap()
            .len()
            > 0
    );
    // The same files left behind by an app that stopped without folding them in: no lock file.
    let left = temp();
    let leftover = left.join("Taylor Photos.lrcat");
    fs::copy(&fixture.catalog, &leftover).unwrap();
    fs::copy(beside(&fixture.catalog, "-wal"), beside(&leftover, "-wal")).unwrap();
    let scratch = temp();
    for catalog in [&fixture.catalog, &leftover] {
        let before = files(catalog);
        let found = read(App::Lightroom, catalog, &scratch).unwrap();
        assert!(found.snapshot);
        assert_eq!(photo(&found, "1").details.rating, Some(1));
        assert_eq!(files(catalog), before);
    }
    assert_eq!(fs::read_dir(&scratch).unwrap().count(), 0);
    drop(writer);
    fs::remove_dir_all(left).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn folders_to_back_up_are_split_below_anything_too_broad_to_watch() {
    let roots = group_roots(
        vec![
            PathBuf::from("/Volumes/RAID/Shoots/2026/a"),
            PathBuf::from("/Volumes/RAID/Shoots/2026/b"),
            PathBuf::from("/Users/t/Pictures/Tethered"),
        ],
        Some(Path::new("/Users/t")),
    );
    assert_eq!(
        roots,
        [
            PathBuf::from("/Users/t/Pictures/Tethered"),
            PathBuf::from("/Volumes/RAID/Shoots/2026")
        ]
    );
    let roots = group_roots(
        vec![
            PathBuf::from("/Users/t/Pictures/A"),
            PathBuf::from("/Users/t/Desktop/B"),
        ],
        Some(Path::new("/Users/t")),
    );
    assert_eq!(
        roots,
        [
            PathBuf::from("/Users/t/Desktop/B"),
            PathBuf::from("/Users/t/Pictures/A")
        ]
    );
    assert_eq!(
        place(&roots, Path::new("/Users/t/Pictures/A/x/1.jpg")),
        Some((1, "x/1.jpg".into()))
    );
}

#[test]
fn a_catalog_left_with_a_journal_is_read_from_a_snapshot() {
    let fixture = lightroom(false);
    // An app that stopped mid-write leaves a `-journal`; no lock file.
    let left = temp();
    let leftover = left.join("Taylor Photos.lrcat");
    fs::copy(&fixture.catalog, &leftover).unwrap();
    fs::write(beside(&leftover, "-journal"), [0u8; 512]).unwrap();
    let before = fs::read(&leftover).unwrap();
    let scratch = temp();
    let found = read(App::Lightroom, &leftover, &scratch).unwrap();
    assert!(found.snapshot);
    assert_eq!(fs::read(&leftover).unwrap(), before);
    assert_eq!(fs::read(beside(&leftover, "-journal")).unwrap(), [0u8; 512]);
    fs::remove_dir_all(left).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn invisible_characters_are_left_out_of_a_keyword() {
    assert_eq!(label("\u{FEFF}Rome\u{200B}", 255).as_deref(), Some("Rome"));
}

#[test]
fn control_characters_are_left_out_of_a_caption_but_line_breaks_stay() {
    assert_eq!(
        long_text("Rome\u{0007}\n\tat dusk\u{001B}", 100).as_deref(),
        Some("Rome\n\tat dusk")
    );
}

#[test]
fn an_older_photos_library_keeps_its_photos_in_zgenericasset() {
    let (dir, library) = photos_library();
    let db = Connection::open(library.join("database/Photos.sqlite")).unwrap();
    db.execute_batch(
        "ALTER TABLE ZASSET RENAME TO ZGENERICASSET;
         UPDATE Z_PRIMARYKEY SET Z_NAME = 'GenericAsset' WHERE Z_ENT = 3;",
    )
    .unwrap();
    drop(db);
    let scratch = temp();
    let catalog = read(App::Photos, &library, &scratch).unwrap();
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    assert_eq!(keys, ["1", "2", "4"]);
    assert_eq!(photo(&catalog, "1").details.collections[0].name, "Italy");
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_photos_library_that_cant_tell_hidden_photos_is_not_read() {
    let (dir, library) = photos_library();
    let db = Connection::open(library.join("database/Photos.sqlite")).unwrap();
    db.execute_batch("ALTER TABLE ZASSET DROP COLUMN ZHIDDEN;")
        .unwrap();
    drop(db);
    let scratch = temp();
    assert_eq!(
        read(App::Photos, &library, &scratch).unwrap_err(),
        "catalog_unreadable"
    );
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn a_photo_hidden_a_moment_ago_still_in_the_wal_is_not_read() {
    let (dir, library) = photos_library();
    let database = library.join("database/Photos.sqlite");
    // Photos still running: the change is in the `-wal`, not the database.
    let writer = Connection::open(&database).unwrap();
    writer
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             UPDATE ZASSET SET ZHIDDEN = 1 WHERE Z_PK = 2;",
        )
        .unwrap();
    assert!(fs::metadata(beside(&database, "-wal")).unwrap().len() > 0);
    let before = tree_state(&dir);
    let scratch = temp();
    let catalog = read(App::Photos, &library, &scratch).unwrap();
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    assert_eq!(keys, ["1", "4"]);
    assert_eq!(tree_state(&dir), before);
    drop(writer);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[test]
fn shared_referenced_and_local_only_photos_are_told_apart() {
    let (dir, library) = photos_library();
    let db = Connection::open(library.join("database/Photos.sqlite")).unwrap();
    db.execute_batch(
        "ALTER TABLE ZASSET ADD COLUMN ZSAVEDASSETTYPE INTEGER;
         ALTER TABLE ZASSET ADD COLUMN ZCLOUDLOCALSTATE INTEGER;
         ALTER TABLE ZASSET ADD COLUMN ZCLOUDBATCHPUBLISHDATE REAL;
         UPDATE ZASSET SET ZSAVEDASSETTYPE = 3, ZCLOUDLOCALSTATE = 1;
         INSERT INTO ZASSET VALUES (6, 'F', '6.jpg', 0, 0, 0, 0, 3, 1, 700000000),
           (7, '/Users/t/Pictures/Elsewhere', '7.jpg', 0, 0, 0, 0, 10, 0, NULL),
           (8, 'G', '8.jpg', 0, 0, 0, 0, 3, 0, NULL);",
    )
    .unwrap();
    drop(db);
    let scratch = temp();
    let catalog = read(App::Photos, &library, &scratch).unwrap();
    let keys: Vec<&str> = catalog
        .photos
        .iter()
        .map(|photo| photo.key.as_str())
        .collect();
    // 6 is from a shared album: someone else's photo.
    assert_eq!(keys, ["1", "2", "4", "7", "8"]);
    let (summary, present) = summarize(App::Photos, &library, &catalog);
    assert_eq!(present, [true, true, false, false, false]);
    let mut reasons: Vec<(&str, u64)> = summary
        .missing
        .iter()
        .map(|group| (group.reason.as_str(), group.count))
        .collect();
    reasons.sort();
    // 4 is in iCloud, 7 is kept outside the library, 8 was on this Mac only and is gone.
    assert_eq!(reasons, [("icloud", 1), ("moved", 1), ("referenced", 1)]);
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

#[cfg(unix)]
#[test]
fn a_catalog_frameleaf_isnt_let_into_says_so_and_photos_asks_for_access() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, library) = photos_library();
    let fixture = lightroom(false);
    let locked = [library.join("database"), fixture.dir.clone()];
    let catalog = fixture.catalog.clone();
    for folder in &locked {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o000)).unwrap();
    }
    // Someone who can read anything (root) isn't kept out, and there's nothing to check.
    let kept_out = fs::metadata(library.join("database/Photos.sqlite")).is_err();
    let scratch = temp();
    let photos = read(App::Photos, &library, &scratch).map(drop);
    let lightroom = read(App::Lightroom, &catalog, &scratch).map(drop);
    for folder in &locked {
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700)).unwrap();
    }
    if kept_out {
        assert_eq!(photos.unwrap_err(), "catalog_permission_required");
        assert_eq!(lightroom.unwrap_err(), "catalog_access_denied");
    }
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(scratch).unwrap();
}

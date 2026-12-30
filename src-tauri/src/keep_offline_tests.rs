use super::*;
use crate::copy_upload::tests::{protocol, Server};
use serde_json::json;

const OWNER: &str = "owner";

fn rule(id: &str) -> Rule {
    Rule {
        id: id.into(),
        ..Rule::default()
    }
}

fn sha1(bytes: &[u8]) -> String {
    STANDARD.encode(<sha1::Sha1 as Digest>::digest(bytes))
}

/// A search reply item for this account's own photo, with `changes` laid over it.
fn found(changes: serde_json::Value) -> Found {
    let mut value = json!({
        "id": Uuid::new_v4(),
        "ownerId": OWNER,
        "originalFileName": "IMG_0001.jpg",
        "checksum": sha1(b"photo"),
        "visibility": "timeline",
        "isTrashed": false,
        "type": "IMAGE",
        "localDateTime": "2026-06-02T10:00:00.000Z",
        "exifInfo": { "fileSizeInByte": 10, "rating": 5 },
    });
    for (key, change) in changes.as_object().unwrap() {
        value[key.as_str()] = change.clone();
    }
    serde_json::from_value(value).unwrap()
}

fn scratch() -> PathBuf {
    let root = std::env::temp_dir().join(format!("keep-offline-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    root
}

/// Removes a scratch folder once the test has closed its handles. Windows can still be holding
/// one a moment longer (a virus scan, the search indexer), so there it is left for the system to
/// clear; anywhere else a folder that won't go is a failure.
fn tidy(root: PathBuf) {
    #[cfg(windows)]
    let _ = std::fs::remove_dir_all(root);
    #[cfg(not(windows))]
    std::fs::remove_dir_all(root).unwrap();
}

/// Where the mirror keeps the download of `id` under `target`.
fn part(target: &Path, id: Uuid) -> PathBuf {
    target.join(part_of(id))
}

fn entry(path: &str, rules: &[&str], verified: bool) -> Entry {
    Entry {
        path: path.into(),
        size: 100,
        rules: rules.iter().map(|rule| (*rule).to_owned()).collect(),
        verified,
        video: false,
        source: path.split('/').next().unwrap().into(),
        album: true,
        leftover: None,
        validator: None,
        copy: None,
    }
}

#[test]
fn only_this_accounts_own_ordinary_photos_that_match_the_rule_are_planned() {
    let mut stars = rule("stars");
    stars.min_rating = Some(4);
    assert!(found(json!({})).eligible(OWNER, &stars, true).is_some());
    for refused in [
        json!({ "ownerId": "someone-else" }),
        json!({ "visibility": "locked" }),
        json!({ "visibility": "hidden" }),
        json!({ "isTrashed": true }),
        json!({ "isTrashed": null }),
        json!({ "checksum": "not a checksum" }),
        json!({ "exifInfo": { "fileSizeInByte": 10, "rating": 3 } }),
        json!({ "exifInfo": { "fileSizeInByte": 10, "rating": null } }),
        json!({ "type": "AUDIO" }),
    ] {
        assert!(
            found(refused.clone())
                .eligible(OWNER, &stars, true)
                .is_none(),
            "{refused}"
        );
    }
    let video = json!({ "type": "VIDEO" });
    assert!(found(video.clone())
        .eligible(OWNER, &stars, false)
        .is_none());
    let (_, item) = found(video).eligible(OWNER, &stars, true).unwrap();
    assert!(item.video);

    let mut summer = rule("summer");
    summer.taken_after = Some("2026-06-01".into());
    summer.taken_before = Some("2026-08-31".into());
    let (_, item) = found(json!({})).eligible(OWNER, &summer, true).unwrap();
    assert_eq!(item.date, "2026-06-02");
    assert_eq!(item.size, 10);
    for outside in [
        json!({ "localDateTime": "2026-09-01T00:00:00.000Z" }),
        json!({ "localDateTime": "2026-05-31T23:59:59.000Z" }),
        json!({ "localDateTime": null }),
    ] {
        assert!(found(outside).eligible(OWNER, &summer, true).is_none());
    }
}

#[test]
fn a_photo_matching_several_rules_is_kept_once_and_counted_for_each() {
    let item = Item {
        name: "IMG_0001.jpg".into(),
        date: "2026-06-02".into(),
        checksum: sha1(b"photo"),
        size: 10,
        video: false,
        external: false,
    };
    let id = Uuid::new_v4();
    let mut plan = Plan::default();
    plan.add("italy", "Italy 2026", true, id, item.clone());
    plan.add("stars", "Rated 4 stars and up", false, id, item.clone());
    plan.add("stars", "Rated 4 stars and up", false, id, item);
    assert_eq!(plan.items.len(), 1);
    let kept = &plan.items[&id];
    assert_eq!(kept.source, "Italy 2026");
    assert!(kept.album);
    assert_eq!(kept.rules, ["italy", "stars"]);
    assert_eq!(plan.stats["italy"], (1, 10));
    assert_eq!(plan.stats["stars"], (1, 10));
}

#[test]
fn rules_say_what_they_keep_and_refuse_nonsense() {
    let mut album = rule("a");
    album.albums = vec![AlbumRef {
        id: Uuid::new_v4(),
        name: "Italy 2026".into(),
    }];
    assert_eq!(album.label(), "Album “Italy 2026”");
    assert_eq!(album.kind(), "album");
    let mut stars = rule("b");
    stars.min_rating = Some(4);
    assert_eq!(stars.label(), "Rated 4 stars and up");
    let mut summer = rule("c");
    summer.taken_after = Some("2026-06-01".into());
    summer.taken_before = Some("2026-08-31".into());
    assert_eq!(summer.label(), "Taken 1 June to 31 August 2026");
    assert_eq!(summer.kind(), "dates");
    assert!(album.valid() && stars.valid() && summer.valid());

    assert!(!rule("empty").valid(), "a rule must keep something");
    let mut backwards = summer.clone();
    backwards.taken_after = Some("2026-09-01".into());
    assert!(!backwards.valid());
    let mut six = stars.clone();
    six.min_rating = Some(6);
    assert!(!six.valid());
    let mut bad_id = stars.clone();
    bad_id.id = "../x".into();
    assert!(!bad_id.valid());
    assert!(checked(&[stars.clone(), stars]).is_err(), "ids are unique");
}

#[test]
fn names_on_disk_never_leave_their_folder_or_use_reserved_names() {
    assert_eq!(safe_name("a/b\\c:d*e?.jpg", "x", 120), "a_b_c_d_e_.jpg");
    assert_eq!(safe_name("..", "Untitled", 80), "Untitled");
    assert_eq!(safe_name(" . ", "Untitled", 80), "Untitled");
    assert_eq!(safe_name("CON.jpg", "x", 120), "_CON.jpg");
    assert_eq!(safe_name("lpt1", "x", 120), "_lpt1");
    assert_eq!(safe_name("COM0.jpg", "x", 120), "COM0.jpg");
    assert_eq!(safe_name("Trip.", "x", 120), "Trip");
    let long = format!("{}.jpeg", "a".repeat(300));
    let short = safe_name(&long, "x", 120);
    assert_eq!(short.len(), 120);
    assert!(short.ends_with(".jpeg"));
    // File systems count bytes: a name in a script of two-byte letters is cut between them.
    assert_eq!(safe_name(&"é".repeat(100), "x", 9), "éééé");
    assert!(safe_name(&format!("{}.jpg", "日".repeat(200)), "x", 154).len() <= 154);
}

#[test]
fn a_taken_name_gets_a_piece_of_the_photo_id_and_a_strangers_file_is_never_reused() {
    let item = Item {
        name: "IMG_0001.jpg".into(),
        date: "2026-06-02".into(),
        checksum: sha1(b"photo"),
        size: 10,
        video: false,
        external: false,
    };
    let id = Uuid::parse_str("0f1e2d3c-4b5a-4968-8776-655443322110").unwrap();
    let mut taken = HashSet::new();
    let none = |_: &str| false;
    let first = place("Italy", &item, id, &mut taken, &none);
    assert_eq!(first, "Italy/2026-06-02 IMG_0001.jpg");
    // Another photo with the same name, in the same folder.
    let second = place("Italy", &item, id, &mut taken, &none);
    assert_eq!(second, "Italy/2026-06-02 IMG_0001 (0f1e2d3c).jpg");
    // A file the mirror did not write is already there.
    let mut fresh = HashSet::new();
    let theirs = |path: &str| path == "Italy/2026-06-02 IMG_0001.jpg";
    assert_eq!(
        place("Italy", &item, id, &mut fresh, &theirs),
        "Italy/2026-06-02 IMG_0001 (0f1e2d3c).jpg"
    );
}

#[test]
fn copies_that_stop_matching_are_listed_with_their_reason_and_keep_their_files() {
    let kept = Uuid::new_v4();
    let rule_removed = Uuid::new_v4();
    let left_album = Uuid::new_v4();
    let unfinished = Uuid::new_v4();
    let removed_by_hand = Uuid::new_v4();
    let mut manifest = Manifest::default();
    manifest
        .items
        .insert(kept, entry("Italy/2026-06-02 a.jpg", &["italy"], true));
    manifest.items.insert(
        rule_removed,
        entry("Garden/2026-04-01 b.jpg", &["garden"], true),
    );
    manifest.items.insert(
        left_album,
        entry("Italy/2026-06-03 c.jpg", &["italy"], true),
    );
    manifest.items.insert(
        unfinished,
        entry("Garden/2026-04-02 d.jpg", &["garden"], false),
    );
    manifest.items.insert(
        removed_by_hand,
        entry("Italy/2026-06-04 e.jpg", &["italy"], true),
    );
    let mut plan = Plan::default();
    plan.add(
        "italy",
        "Italy",
        true,
        kept,
        Item {
            name: "a.jpg".into(),
            date: "2026-06-02".into(),
            checksum: sha1(b"a"),
            size: 100,
            video: false,
            external: false,
        },
    );
    let mut italy = rule("italy");
    italy.albums = vec![AlbumRef {
        id: Uuid::new_v4(),
        name: "Italy".into(),
    }];
    let config = Config {
        rules: vec![italy],
        ..Config::default()
    };
    let exists = |path: &str| path != "Italy/2026-06-04 e.jpg";
    let merged = merge(&mut manifest, &plan, &config, &exists);

    assert_eq!(merged.orphans, [left_album]);
    assert_eq!(merged.dropped, [unfinished]);
    assert!(!manifest.items.contains_key(&unfinished));
    assert!(!manifest.items.contains_key(&removed_by_hand));
    assert_eq!(manifest.items[&kept].leftover, None);
    assert_eq!(manifest.items[&rule_removed].leftover, Some(Reason::Rule));
    // The server then says why the album copy no longer matches.
    manifest.items.get_mut(&left_album).unwrap().leftover = Some(Reason::Left);

    let shared = Shared {
        root: PathBuf::new(),
        fallback: PathBuf::new(),
        config,
        manifest,
        live: Live::default(),
    };
    let view = status(
        &shared,
        Some((10_000, 100_000)),
        "~/Pictures/Frameleaf Offline".into(),
        "Macintosh HD".into(),
    );
    assert_eq!(view.items, 1);
    assert_eq!(view.copied_items, 1);
    let rows: Vec<_> = view
        .leftovers
        .iter()
        .map(|row| {
            (
                row.reason,
                row.source.as_str(),
                row.folder.as_deref(),
                row.items,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (Reason::Rule, "Garden", Some("Garden"), 1),
            (Reason::Left, "Italy", Some("Italy"), 1),
        ]
    );
}

#[test]
fn removing_leftovers_touches_only_listed_files_inside_the_target_folder() {
    let root = scratch();
    let target = root.join("Frameleaf Offline");
    std::fs::create_dir_all(target.join("Garden")).unwrap();
    std::fs::create_dir_all(target.join("Italy")).unwrap();
    // The size the record has for each copy (100 bytes).
    std::fs::write(target.join("Garden/x.jpg"), [b'x'; 100]).unwrap();
    std::fs::write(target.join("Garden/z.jpg"), b"saved over by someone").unwrap();
    std::fs::write(target.join("Italy/y.jpg"), b"y").unwrap();
    std::fs::write(root.join("outside.jpg"), b"o").unwrap();
    let mut manifest = Manifest::default();
    let mut leftover = |path: &str| {
        let mut entry = entry(path, &[], true);
        entry.leftover = Some(Reason::Rule);
        manifest.items.insert(Uuid::new_v4(), entry);
    };
    leftover("Garden/x.jpg");
    leftover("Garden/z.jpg");
    leftover("../outside.jpg");
    leftover("Garden/../../outside.jpg");
    leftover("outside.jpg");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&root, target.join("Link")).unwrap();
        leftover("Link/outside.jpg");
    }
    manifest
        .items
        .insert(Uuid::new_v4(), entry("Italy/y.jpg", &["italy"], true));

    let dir = Dir::open_ambient_dir(&target, ambient_authority()).unwrap();
    let removed = Mutex::new(Vec::new());
    let to_bin = |path: &Path| {
        removed.lock().unwrap().push(path.to_owned());
        std::fs::remove_file(path).is_ok()
    };
    let list = leftover_list(&manifest);
    assert_eq!(list.len(), if cfg!(unix) { 6 } else { 5 });
    let (gone, failed) = remove_leftovers(&dir, &target, &list, &to_bin);

    assert_eq!(
        removed.into_inner().unwrap(),
        [target.join("Garden").join("x.jpg")]
    );
    assert_eq!(failed, if cfg!(unix) { 4 } else { 3 });
    assert!(!target.join("Garden/x.jpg").exists());
    // A file saved over a copy is somebody's own: the record lets it go and it stays.
    assert!(target.join("Garden/z.jpg").exists());
    let mut gone: Vec<_> = gone.into_iter().map(|(_, path)| path).collect();
    gone.sort();
    assert_eq!(gone, ["Garden/x.jpg", "Garden/z.jpg"]);
    assert!(target.join("Italy/y.jpg").exists());
    assert!(root.join("outside.jpg").exists());
    // The key names the list the person saw: it changes when the list, a copy's size or the
    // copy itself does, or when the folder does.
    let before = leftover_key(&manifest, &target);
    assert_ne!(leftover_key(&manifest, &root), before);
    let shown = |manifest: &mut Manifest| {
        manifest
            .items
            .values_mut()
            .find(|entry| entry.path == "Garden/x.jpg")
            .unwrap()
            .size += 1;
    };
    shown(&mut manifest);
    let resized = leftover_key(&manifest, &target);
    assert_ne!(resized, before);
    for entry in manifest.items.values_mut() {
        if entry.path == "Garden/x.jpg" {
            entry.copy = Some(Uuid::new_v4());
        }
    }
    assert_ne!(leftover_key(&manifest, &target), resized);
    manifest
        .items
        .retain(|_, entry| entry.path != "Garden/x.jpg");
    assert_ne!(leftover_key(&manifest, &target), before);
    assert!(contained("Garden/x.jpg"));
    assert!(!contained("Garden/x.jpg/z") && !contained("./x") && !contained("C:/x"));
    assert!(
        !contained(".frameleaf-partial/x.part"),
        "the mirror's own folder is never a copy"
    );
    drop(dir);
    tidy(root);
}

#[test]
fn copying_stops_before_the_disk_is_95_percent_full() {
    const GB: u64 = 1_000_000_000;
    // 100 GB disk with 10 GB free: 5 GB more is fine (95%), 6 GB is not.
    assert!(room(10 * GB, 100 * GB, 5 * GB));
    assert!(!room(10 * GB, 100 * GB, 6 * GB));
    assert!(!room(GB, 100 * GB, 2 * GB), "it has to fit at all");
    assert!(
        room(GB, 0, GB),
        "a disk that won't say its size only has to fit"
    );
}

/// An older-server library (404 on `/api/desktop/offline-grant`) that answers the sign-in checks,
/// then `reply` for everything else.
fn library(
    mut reply: impl FnMut(&str, &[u8]) -> String + Send + 'static,
) -> (Server, SavedConnection) {
    let server = Server::handle(move |headers, body| {
        let json = "Content-Type: application/json\r\n";
        if headers.starts_with("POST /api/desktop/offline-grant ") {
            protocol(
                404,
                json,
                r#"{"message":"Cannot POST /api/desktop/offline-grant"}"#,
            )
        } else if headers.starts_with("GET /api/desktop/capabilities ") {
            protocol(
                200,
                json,
                r#"{"protocolVersion":1,"serverId":"nas","features":{"enrollment":true,"worker":true,"sources":false,"nativeHost":false}}"#,
            )
        } else if headers.starts_with("GET /api/users/me ") {
            protocol(200, json, r#"{"id":"owner"}"#)
        } else {
            reply(&headers.to_ascii_lowercase(), body)
        }
    });
    let saved = SavedConnection {
        server: server.base.to_string(),
        server_id: "nas".into(),
        account_id: OWNER.into(),
        name: "Fixture".into(),
        token: "synthetic-token".into(),
        device_name: "Fixture".into(),
        mode: "client-worker".into(),
        device_id: None,
        network: None,
        signed_in_at: None,
    };
    (server, saved)
}

fn photo(bytes: &[u8]) -> Item {
    Item {
        name: "a.jpg".into(),
        date: "2026-06-01".into(),
        checksum: sha1(bytes),
        size: bytes.len() as u64,
        video: false,
        external: false,
    }
}

const PATH: &str = "Italy/2026-06-01 a.jpg";

#[tokio::test]
async fn an_interrupted_copy_carries_on_from_its_part_file_and_is_checked_whole() {
    let root = scratch();
    let target = root.join("target");
    std::fs::create_dir_all(target.join(PARTIAL)).unwrap();
    let id = Uuid::new_v4();
    std::fs::write(part(&target, id), b"01234").unwrap();
    let (_server, saved) = library(move |headers, _| {
        assert!(headers.starts_with(&format!("get /api/assets/{id}/original?edited=false ")));
        assert!(headers.contains("\r\nrange: bytes=5-\r\n"), "{headers}");
        protocol(206, "Content-Range: bytes 5-9/10\r\n", "56789")
    });
    let handle = Handle::new(Shared::load(root.join("state"), target.clone()).unwrap());
    let library = Library::connect(&saved).await.ok().unwrap();
    let dir = Dir::open_ambient_dir(&target, ambient_authority()).unwrap();
    let download = Download {
        library: &library,
        dir: &dir,
        handle: &handle,
        generation: 0,
        edited: false,
    };
    let mut seen = Vec::new();
    let result = download
        .fetch(id, PATH, &photo(b"0123456789"), &mut |bytes: u64| {
            seen.push(bytes)
        })
        .await;
    assert!(matches!(result, Ok(10)));
    assert_eq!(seen.first(), Some(&5));
    assert_eq!(seen.last(), Some(&10));
    assert!(matches!(download.finish(id, PATH), Ok(true)));
    assert_eq!(std::fs::read(target.join(PATH)).unwrap(), b"0123456789");
    assert!(!part(&target, id).exists());
    drop(dir);
    tidy(root);
}

#[tokio::test]
async fn a_copy_that_does_not_match_the_servers_checksum_is_thrown_away() {
    let root = scratch();
    let target = root.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let id = Uuid::new_v4();
    let (_server, saved) = library(|_, _| protocol(200, "", "tampered!!"));
    let handle = Handle::new(Shared::load(root.join("state"), target.clone()).unwrap());
    let library = Library::connect(&saved).await.ok().unwrap();
    let dir = Dir::open_ambient_dir(&target, ambient_authority()).unwrap();
    let download = Download {
        library: &library,
        dir: &dir,
        handle: &handle,
        generation: 0,
        edited: false,
    };
    let result = download
        .fetch(id, PATH, &photo(b"0123456789"), &mut |_: u64| {})
        .await;
    assert!(matches!(result, Err(Halt::Skip(code)) if code == CHANGED));
    assert!(!part(&target, id).exists());
    assert!(!target.join(PATH).exists());
    drop(dir);
    tidy(root);
}

#[tokio::test]
async fn a_finished_copy_never_replaces_a_file_already_there() {
    let root = scratch();
    std::fs::create_dir_all(root.join("Italy")).unwrap();
    std::fs::create_dir_all(root.join(PARTIAL)).unwrap();
    std::fs::write(root.join(PATH), b"theirs").unwrap();
    let id = Uuid::new_v4();
    std::fs::write(part(&root, id), b"ours").unwrap();
    let (_server, saved) = library(|headers, _| panic!("unexpected request {headers}"));
    let handle = Handle::new(Shared::load(root.join("state"), root.clone()).unwrap());
    let library = Library::connect(&saved).await.ok().unwrap();
    let dir = Dir::open_ambient_dir(&root, ambient_authority()).unwrap();
    let download = Download {
        library: &library,
        dir: &dir,
        handle: &handle,
        generation: 0,
        edited: false,
    };
    assert!(matches!(download.finish(id, PATH), Ok(false)));
    assert_eq!(std::fs::read(root.join(PATH)).unwrap(), b"theirs");
    drop(dir);
    tidy(root);
}

#[tokio::test]
async fn a_part_that_is_already_the_whole_file_is_checked_and_kept() {
    let root = scratch();
    let target = root.join("target");
    std::fs::create_dir_all(target.join(PARTIAL)).unwrap();
    let id = Uuid::new_v4();
    std::fs::write(part(&target, id), b"0123456789").unwrap();
    let (_server, saved) = library(move |headers, _| {
        assert!(headers.contains("\r\nrange: bytes=10-\r\n"), "{headers}");
        protocol(416, "Content-Range: bytes */10\r\n", "")
    });
    let handle = Handle::new(Shared::load(root.join("state"), target.clone()).unwrap());
    let library = Library::connect(&saved).await.ok().unwrap();
    let dir = Dir::open_ambient_dir(&target, ambient_authority()).unwrap();
    let download = Download {
        library: &library,
        dir: &dir,
        handle: &handle,
        generation: 0,
        edited: false,
    };
    let result = download
        .fetch(id, PATH, &photo(b"0123456789"), &mut |_: u64| {})
        .await;
    assert!(matches!(result, Ok(10)));
    assert!(matches!(download.finish(id, PATH), Ok(true)));
    assert_eq!(std::fs::read(target.join(PATH)).unwrap(), b"0123456789");
    drop(dir);
    tidy(root);
}

/// A search reply page: one photo of this account's, rated 5 and taken 2 June 2026.
fn page(next: Option<&str>) -> String {
    let reply = json!({
        "assets": {
            "items": [{
                "id": Uuid::new_v4(),
                "ownerId": OWNER,
                "originalFileName": "IMG_0001.jpg",
                "checksum": sha1(b"photo"),
                "visibility": "timeline",
                "isTrashed": false,
                "type": "IMAGE",
                "localDateTime": "2026-06-02T10:00:00.000Z",
                "exifInfo": { "fileSizeInByte": 10, "rating": 5 },
                "libraryId": null,
            }],
            "nextCursor": next,
        }
    });
    protocol(
        200,
        "Content-Type: application/json\r\n",
        &reply.to_string(),
    )
}

fn summer_stars() -> Config {
    let mut summer = rule("summer");
    summer.min_rating = Some(4);
    summer.taken_after = Some("2026-06-01".into());
    summer.taken_before = Some("2026-08-31".into());
    Config {
        rules: vec![summer],
        ..Config::default()
    }
}

#[tokio::test]
async fn the_search_asks_for_exactly_the_rule_a_page_at_a_time() {
    let bodies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let seen = bodies.clone();
    let (_server, saved) = library(move |headers, body| {
        assert!(
            headers.starts_with("post /api/search/metadata "),
            "{headers}"
        );
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        let first = body.get("cursor").is_none();
        seen.lock().unwrap().push(body);
        page(if first { Some("next-page") } else { None })
    });
    let library = Library::connect(&saved).await.ok().unwrap();
    let Ok(plan) = plan(&library, &summer_stars()).await else {
        panic!("the search failed");
    };
    assert_eq!(plan.items.len(), 2);
    assert_eq!(plan.stats["summer"], (2, 20));
    let mut first = json!({
        "filter": {
            "visibility": { "in": ["timeline", "archive"] },
            "trashedAt": { "eq": null },
            "type": { "in": ["IMAGE", "VIDEO"] },
            "rating": { "gte": 4 },
            "localDateTime": {
                "gte": "2026-06-01T00:00:00.000Z",
                "lte": "2026-08-31T23:59:59.999Z",
            },
        },
        "withExif": true,
        "size": 1000,
        "orderBy": { "field": "fileCreatedAt", "direction": "asc" },
    });
    let bodies = bodies.lock().unwrap().clone();
    assert_eq!(bodies[0], first);
    first["cursor"] = "next-page".into();
    assert_eq!(bodies[1], first);
    assert_eq!(bodies.len(), 2);
}

#[tokio::test]
async fn a_server_that_sends_the_same_page_again_is_not_trusted() {
    let (_server, saved) = library(|_, _| page(Some("again")));
    let library = Library::connect(&saved).await.ok().unwrap();
    assert!(matches!(
        plan(&library, &summer_stars()).await,
        Err(Access::Invalid)
    ));
}

#[tokio::test]
async fn nothing_is_copied_from_a_look_made_while_the_sign_in_is_unlocked() {
    // Unlocked before the search, then unlocked only after it.
    for unlocked_at in [0, 1] {
        let root = scratch();
        let target = root.join("target");
        let mut asked = 0;
        let (server, saved) = library(move |headers, _| {
            if headers.starts_with("get /api/auth/status ") {
                asked += 1;
                let elevated = asked > unlocked_at;
                let reply = json!({ "isElevated": elevated, "pinCode": true, "password": true });
                return protocol(
                    200,
                    "Content-Type: application/json\r\n",
                    &reply.to_string(),
                );
            }
            assert!(
                headers.starts_with("post /api/search/metadata "),
                "{headers}"
            );
            page(None)
        });
        let handle = Handle::new(Shared::load(root.join("state"), target.clone()).unwrap());
        handle.lock().config = summer_stars();
        let wait = pass(&handle, &saved, &[], &|_: bool| {}).await;
        assert_eq!(wait, UNLOCKED);
        assert!(handle.lock().manifest.items.is_empty());
        assert!(!target.exists(), "nothing was made");
        let searched = server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(headers, _)| headers.contains("/api/search/"));
        assert_eq!(searched, unlocked_at == 1);
        drop(server);
        tidy(root);
    }
}

#[test]
fn a_record_that_cannot_be_read_is_set_aside_before_starting_afresh() {
    let root = scratch();
    let record = root.join("copies-0123.json");
    std::fs::write(&record, b"{ not json").unwrap();
    assert_eq!(read_record(&record).ok(), Some(Manifest::default()));
    assert!(!record.exists());
    let aside: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(aside.len(), 1);
    assert!(aside[0].starts_with("copies-0123.") && aside[0].ends_with(".broken"));
    assert_eq!(std::fs::read(root.join(&aside[0])).unwrap(), b"{ not json");
    tidy(root);
}

#[tokio::test]
async fn copies_that_become_locked_or_rule_hidden_get_their_own_manual_removal_reason_and_stay_on_disk(
) {
    let locked_by_status = Uuid::new_v4();
    let forbidden_by_status = Uuid::new_v4();
    let hidden_visibility = Uuid::new_v4();
    let locked_flag = Uuid::new_v4();
    let other_owner = Uuid::new_v4();
    let ordinary_left = Uuid::new_v4();
    let trashed = Uuid::new_v4();
    let gone = Uuid::new_v4();

    let (_server, saved) = library(move |headers, _| {
        let json = "Content-Type: application/json\r\n";
        if headers.starts_with(&format!("get /api/assets/{locked_by_status} ")) {
            protocol(
                400,
                json,
                r#"{"message":"Not found or no asset.read access"}"#,
            )
        } else if headers.starts_with(&format!("get /api/assets/{forbidden_by_status} ")) {
            protocol(403, json, r#"{"message":"Forbidden"}"#)
        } else if headers.starts_with(&format!("get /api/assets/{hidden_visibility} ")) {
            protocol(
                200,
                json,
                r#"{"isTrashed":false,"visibility":"hidden","ownerId":"owner"}"#,
            )
        } else if headers.starts_with(&format!("get /api/assets/{locked_flag} ")) {
            protocol(
                200,
                json,
                r#"{"isTrashed":false,"visibility":"timeline","isLocked":true,"ownerId":"owner"}"#,
            )
        } else if headers.starts_with(&format!("get /api/assets/{other_owner} ")) {
            protocol(
                200,
                json,
                r#"{"isTrashed":false,"visibility":"timeline","ownerId":"partner"}"#,
            )
        } else if headers.starts_with(&format!("get /api/assets/{ordinary_left} ")) {
            protocol(
                200,
                json,
                r#"{"isTrashed":false,"visibility":"timeline","ownerId":"owner"}"#,
            )
        } else if headers.starts_with(&format!("get /api/assets/{trashed} ")) {
            protocol(200, json, r#"{"isTrashed":true}"#)
        } else if headers.starts_with(&format!("get /api/assets/{gone} ")) {
            protocol(404, json, r#"{"message":"Not Found"}"#)
        } else {
            panic!("unexpected request: {headers}");
        }
    });
    let client = Library::connect(&saved).await.ok().unwrap();
    // HTTP 400 is the server's non-disclosure response (Locked, rule-hidden, OR permanently deleted),
    // so it maps to `Reason::Unavailable` rather than falsely claiming permanently deleted items are Locked.
    assert_eq!(
        why_gone(&client, locked_by_status).await,
        Some(Reason::Unavailable)
    );
    assert_eq!(
        why_gone(&client, forbidden_by_status).await,
        Some(Reason::Locked)
    );
    assert_eq!(
        why_gone(&client, hidden_visibility).await,
        Some(Reason::Locked)
    );
    assert_eq!(why_gone(&client, locked_flag).await, Some(Reason::Locked));
    assert_eq!(why_gone(&client, other_owner).await, Some(Reason::Locked));
    assert_eq!(why_gone(&client, ordinary_left).await, Some(Reason::Left));
    assert_eq!(why_gone(&client, trashed).await, Some(Reason::Deleted));
    assert_eq!(why_gone(&client, gone).await, Some(Reason::Deleted));

    // Legacy manifests that recorded `"unavailable"` remain `Reason::Unavailable` with dedicated copy.
    let legacy: Reason = serde_json::from_str(r#""unavailable""#).unwrap();
    assert_eq!(legacy, Reason::Unavailable);

    // Copies belonging solely to a Locked album are classified immediately as `Reason::Locked`.
    let album_id = Uuid::new_v4();
    let photo_id = Uuid::new_v4();
    let mut manifest = Manifest::default();
    manifest
        .items
        .insert(photo_id, entry("Private/2026-06-02 a.jpg", &["priv"], true));
    let mut rule_item = rule("priv");
    rule_item.albums = vec![AlbumRef {
        id: album_id,
        name: "Private".into(),
    }];
    let config = Config {
        rules: vec![rule_item],
        ..Config::default()
    };
    let mut plan = Plan::default();
    plan.locked_albums.insert(album_id);
    let merged = merge(&mut manifest, &plan, &config, &|_| true);
    assert!(merged.orphans.is_empty());
    assert_eq!(manifest.items[&photo_id].leftover, Some(Reason::Locked));

    // End-to-end pass(): a copy whose photo later becomes Locked stays on disk and shows up
    // under its own `Reason::Locked` row for manual removal.
    let root = scratch();
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let target = root.join("target");
    std::fs::create_dir_all(target.join("Italy")).unwrap();
    std::fs::write(target.join(PATH), b"keep-on-disk").unwrap();
    let locked_photo = Uuid::new_v4();
    let (_server2, saved2) = library(move |headers, _| {
        let json = "Content-Type: application/json\r\n";
        if headers.starts_with("get /api/auth/status ") {
            protocol(200, json, r#"{"isElevated":false}"#)
        } else if headers.starts_with("post /api/search/metadata ") {
            protocol(200, json, r#"{"assets":{"items":[],"nextCursor":null}}"#)
        } else if headers.starts_with(&format!("get /api/assets/{locked_photo} ")) {
            protocol(
                400,
                json,
                r#"{"message":"Not found or no asset.read access"}"#,
            )
        } else {
            panic!("unexpected request: {headers}");
        }
    });
    let handle = Handle::new(Shared::load(state_dir, target.clone()).unwrap());
    {
        let mut shared = handle.lock();
        shared.config = summer_stars();
        shared
            .manifest
            .items
            .insert(locked_photo, entry(PATH, &["summer"], true));
    }
    let _ = pass(&handle, &saved2, &[], &|_: bool| {}).await;
    assert!(
        target.join(PATH).exists(),
        "Keep offline must never auto-delete a copy on disk"
    );
    let view = status(
        &handle.lock(),
        Some((10_000, 100_000)),
        target.display().to_string(),
        "Macintosh HD".into(),
    );
    assert_eq!(view.leftovers.len(), 1);
    assert_eq!(view.leftovers[0].reason, Reason::Unavailable);
    assert_eq!(view.leftovers[0].items, 1);

    // >200 orphans from a Locked/withheld album must never be mislabeled as `Reason::Left`, and
    // distinct sources each get at least one probe before the 200-probe budget fills up.
    let mut bulk_manifest = Manifest::default();
    let mut bulk_orphans = Vec::new();
    for i in 0..205 {
        let id = Uuid::new_v4();
        bulk_manifest
            .items
            .insert(id, entry(&format!("AlbumA/photo-{i}.jpg"), &["a"], true));
        bulk_orphans.push(id);
    }
    let album_b_id = Uuid::new_v4();
    bulk_manifest
        .items
        .insert(album_b_id, entry("AlbumB/secret.jpg", &["b"], true));
    bulk_orphans.push(album_b_id);
    let prioritized = prioritize_orphans(&bulk_orphans, &bulk_manifest);
    assert!(
        prioritized[..2].contains(&album_b_id),
        "each distinct source must receive a probe before the 200-probe cap is exhausted"
    );
    assert_eq!(
        fallback_orphan_reason(&[Reason::Unavailable, Reason::Unavailable]),
        Reason::Unavailable
    );
    assert_eq!(fallback_orphan_reason(&[Reason::Locked]), Reason::Locked);
    assert_eq!(fallback_orphan_reason(&[Reason::Left]), Reason::Left);
    tidy(root);
}

#[test]
fn copies_folder_overlap_with_backed_up_folders_is_refused_across_nesting_symlinks_and_case() {
    let root = scratch();
    let pictures = root.join("Pictures");
    let camera = pictures.join("Camera");
    let nested = camera.join("Frameleaf Offline");
    let sibling = pictures.join("Frameleaf Offline");
    let similar_prefix = pictures.join("CameraRoll");
    std::fs::create_dir_all(&camera).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::create_dir_all(&similar_prefix).unwrap();

    let backed_up = vec![camera.clone()];
    // Equal, nested (even if not yet created), and enclosing folders are all refused.
    assert_eq!(
        validate_copies_folder_against(&camera, &backed_up, false),
        Err(BACKED_UP)
    );
    assert_eq!(
        validate_copies_folder_against(&nested, &backed_up, false),
        Err(BACKED_UP)
    );
    assert_eq!(
        validate_copies_folder_against(&pictures, &backed_up, false),
        Err(BACKED_UP)
    );
    // Relative `..` components cannot hide an overlap — including through a non-existent segment.
    let dotdot = sibling.join("..").join("Camera").join("Offline");
    assert_eq!(
        validate_copies_folder_against(&dotdot, &backed_up, false),
        Err(BACKED_UP)
    );
    let missing_dotdot = pictures
        .join("does-not-exist")
        .join("..")
        .join("Camera")
        .join("Offline");
    assert_eq!(
        validate_copies_folder_against(&missing_dotdot, &backed_up, false),
        Err(BACKED_UP)
    );
    // Sibling and prefix-similar directories are allowed.
    assert_eq!(
        validate_copies_folder_against(&sibling, &backed_up, false),
        Ok(())
    );
    assert_eq!(
        validate_copies_folder_against(&similar_prefix, &backed_up, false),
        Ok(())
    );

    // Case-insensitive overlap detection (macOS / Windows semantics).
    let case_variant = PathBuf::from("/Users/Example/pictures/camera/Frameleaf Offline");
    let upper_root = vec![PathBuf::from("/Users/Example/Pictures/Camera")];
    assert_eq!(
        validate_copies_folder_against(&case_variant, &upper_root, true),
        Err(BACKED_UP)
    );
    assert_eq!(
        validate_copies_folder_against(&case_variant, &upper_root, false),
        Ok(())
    );

    // Symlink pointing into a backed-up folder is resolved and refused (even after non-existent `..`).
    #[cfg(unix)]
    {
        let alias = root.join("camera-link");
        std::os::unix::fs::symlink(&camera, &alias).unwrap();
        assert_eq!(
            validate_copies_folder_against(&alias.join("Offline"), &backed_up, false),
            Err(BACKED_UP)
        );
        let missing_then_symlink = root
            .join("missing-dir")
            .join("..")
            .join("camera-link")
            .join("Offline");
        assert_eq!(
            validate_copies_folder_against(&missing_then_symlink, &backed_up, false),
            Err(BACKED_UP)
        );
    }

    // `configured_targets_in` ignores untouched default state, and detects configured targets.
    let import_base = root.join("import-base");
    let default_target = root.join("Default Offline");
    let untouched = import_base.join(DIR).join("scope-untouched");
    std::fs::create_dir_all(&untouched).unwrap();
    write(&untouched.join(CONFIG), &Config::default()).unwrap();
    assert!(configured_targets_in(&import_base, Some(&default_target)).is_empty());

    let with_rule = import_base.join(DIR).join("scope-with-rule");
    std::fs::create_dir_all(&with_rule).unwrap();
    write(&with_rule.join(CONFIG), &summer_stars()).unwrap();

    let custom_dir = root.join("Custom Copies");
    let with_custom = import_base.join(DIR).join("scope-custom");
    std::fs::create_dir_all(&with_custom).unwrap();
    write(
        &with_custom.join(CONFIG),
        &Config {
            target: Some(custom_dir.to_string_lossy().into_owned()),
            ..Config::default()
        },
    )
    .unwrap();

    let detected = configured_targets_in(&import_base, Some(&default_target));
    assert!(detected.contains(&default_target));
    assert!(detected.contains(&custom_dir));
    tidy(root);
}

#[tokio::test]
async fn pass_refuses_to_copy_or_create_folder_when_target_overlaps_backed_up_folder() {
    let root = scratch();
    let watched = root.join("Watched");
    std::fs::create_dir_all(&watched).unwrap();
    let target = watched.join("Frameleaf Offline");
    let (server, saved) = library(|headers, _| panic!("no server calls expected: {headers}"));
    let handle = Handle::new(Shared::load(root.join("state"), target.clone()).unwrap());
    handle.lock().config = summer_stars();

    let wait = pass(&handle, &saved, &[watched], &|_: bool| {}).await;
    assert_eq!(wait, REPLAN);
    assert_eq!(handle.lock().live.code.as_deref(), Some(BACKED_UP));
    assert!(
        !target.exists(),
        "overlapping target folder must not be created"
    );
    assert!(server.requests.lock().unwrap().is_empty());
    drop(server);
    tidy(root);
}

#[tokio::test]
async fn keep_offline_uses_non_elevatable_grant_and_refreshes_once_on_unauthorized() {
    let root = scratch();
    let target = root.join("target");
    let grant_one = format!("flo_{}", "A".repeat(43));
    let grant_two = format!("flo_{}", "B".repeat(43));
    let g1 = grant_one.clone();
    let g2 = grant_two.clone();
    let asset_id = Uuid::new_v4();
    let issued_count = Arc::new(Mutex::new(0usize));
    let issued_count_srv = issued_count.clone();
    let saw_search_with_g1 = Arc::new(Mutex::new(false));
    let saw_search_with_g1_srv = saw_search_with_g1.clone();

    let server = Server::handle(move |headers, _| {
        let json = "Content-Type: application/json\r\n";
        let lower = headers.to_ascii_lowercase();
        let auth_ok = |token: &str| {
            headers.contains(&format!("\r\nauthorization: Bearer {token}\r\n"))
                || headers.contains(&format!("\r\nAuthorization: Bearer {token}\r\n"))
        };
        if headers.starts_with("POST /api/desktop/offline-grant ") {
            assert!(
                auth_ok("synthetic-token"),
                "grant issuance must authenticate with interactive session token: {headers}"
            );
            let mut count = issued_count_srv.lock().unwrap();
            *count += 1;
            let token = if *count == 1 {
                g1.as_str()
            } else {
                g2.as_str()
            };
            let reply = json!({
                "token": token,
                "expiresAt": "2099-01-01T00:00:00.000Z",
                "serverId": "nas",
                "userId": OWNER,
            });
            return protocol(200, json, &reply.to_string());
        }
        assert!(
            !lower.starts_with("get /api/auth/status "),
            "grant-authenticated Keep offline must never query /api/auth/status"
        );
        assert!(
            !auth_ok("synthetic-token"),
            "after acquiring a grant, read endpoints must not send the interactive session token: {headers}"
        );
        if headers.starts_with("GET /api/desktop/capabilities ") {
            assert!(auth_ok(&g1) || auth_ok(&g2), "{headers}");
            protocol(
                200,
                json,
                r#"{"protocolVersion":1,"serverId":"nas","features":{"enrollment":true,"worker":true,"sources":false,"nativeHost":false}}"#,
            )
        } else if headers.starts_with("GET /api/users/me ") {
            assert!(auth_ok(&g1) || auth_ok(&g2), "{headers}");
            protocol(200, json, r#"{"id":"owner"}"#)
        } else if headers.starts_with("POST /api/search/metadata ") {
            // Force a single 401 on the first grant token so Desktop refreshes to grant_two.
            if auth_ok(&g1) {
                *saw_search_with_g1_srv.lock().unwrap() = true;
                return protocol(401, json, r#"{"message":"Grant expired"}"#);
            }
            assert!(auth_ok(&g2), "retry must use refreshed grant: {headers}");
            let reply = json!({
                "assets": {
                    "items": [{
                        "id": asset_id,
                        "ownerId": OWNER,
                        "originalFileName": "IMG_0001.jpg",
                        "checksum": sha1(b"grant-photo"),
                        "visibility": "timeline",
                        "isTrashed": false,
                        "type": "IMAGE",
                        "localDateTime": "2026-06-02T10:00:00.000Z",
                        "exifInfo": { "fileSizeInByte": 11, "rating": 5 },
                        "libraryId": null,
                    }],
                    "nextCursor": null,
                }
            });
            protocol(200, json, &reply.to_string())
        } else if headers.starts_with(&format!(
            "GET /api/assets/{asset_id}/original?edited=false "
        )) {
            assert!(auth_ok(&g2), "download must use refreshed grant: {headers}");
            protocol(200, "Content-Type: image/jpeg\r\n", "grant-photo")
        } else {
            panic!("unexpected request: {headers}");
        }
    });

    let saved = SavedConnection {
        server: server.base.to_string(),
        server_id: "nas".into(),
        account_id: OWNER.into(),
        name: "Fixture".into(),
        token: "synthetic-token".into(),
        device_name: "Fixture".into(),
        mode: "client-worker".into(),
        device_id: None,
        network: None,
        signed_in_at: None,
    };

    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let handle = Handle::new(Shared::load(state_dir, target.clone()).unwrap());
    handle.lock().config = summer_stars();
    let wait = pass(&handle, &saved, &[], &|_: bool| {}).await;
    assert_eq!(wait, REPLAN);
    assert_eq!(*issued_count.lock().unwrap(), 2);
    assert!(*saw_search_with_g1.lock().unwrap());
    let entry = handle
        .lock()
        .manifest
        .items
        .get(&asset_id)
        .cloned()
        .unwrap();

    // Also verify original download uses the cached refreshed grant deterministically even if
    // the test host's disk is above the 95% `pass()` space guard.
    if !entry.verified {
        let client = Library::connect(&saved).await.ok().unwrap();
        assert!(client.using_grant());
        let dir = Dir::open_ambient_dir(&target, ambient_authority()).unwrap();
        let download = Download {
            library: &client,
            dir: &dir,
            handle: &handle,
            generation: 0,
            edited: false,
        };
        let fetched = download
            .fetch(
                asset_id,
                &entry.path,
                &photo(b"grant-photo"),
                &mut |_: u64| {},
            )
            .await;
        assert!(matches!(fetched, Ok(11)));
        assert!(matches!(download.finish(asset_id, &entry.path), Ok(true)));
        drop(dir);
    }
    assert_eq!(
        std::fs::read(target.join(rel(&entry.path))).unwrap(),
        b"grant-photo"
    );
    assert_eq!(*issued_count.lock().unwrap(), 2);
    drop(server);
    tidy(root);
}

#[tokio::test]
async fn older_server_pass_aborts_before_why_gone_if_elevated_mid_pass() {
    let root = scratch();
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let target = root.join("target");
    std::fs::create_dir_all(target.join("Italy")).unwrap();
    std::fs::write(target.join(PATH), b"keep-on-disk").unwrap();
    let orphan_id = Uuid::new_v4();
    let status_checks = Arc::new(Mutex::new(0usize));
    let status_checks_srv = status_checks.clone();
    let (server, saved) = library(move |headers, _| {
        let json = "Content-Type: application/json\r\n";
        if headers.starts_with("get /api/auth/status ") {
            let mut count = status_checks_srv.lock().unwrap();
            *count += 1;
            // Checks 1 & 2 (before/after plan) see not elevated; check 3 (before why_gone) sees elevated!
            let elevated = *count >= 3;
            return protocol(200, json, &json!({ "isElevated": elevated }).to_string());
        } else if headers.starts_with("post /api/search/metadata ") {
            return protocol(200, json, r#"{"assets":{"items":[],"nextCursor":null}}"#);
        }
        panic!("must not probe assets once elevated: {headers}");
    });
    let handle = Handle::new(Shared::load(state_dir, target.clone()).unwrap());
    {
        let mut shared = handle.lock();
        shared.config = summer_stars();
        shared
            .manifest
            .items
            .insert(orphan_id, entry(PATH, &["summer"], true));
    }
    let wait = pass(&handle, &saved, &[], &|_: bool| {}).await;
    assert_eq!(wait, UNLOCKED);
    assert_eq!(*status_checks.lock().unwrap(), 3);
    assert_eq!(handle.lock().manifest.items[&orphan_id].leftover, None);
    assert!(target.join(PATH).exists());
    drop(server);
    tidy(root);
}

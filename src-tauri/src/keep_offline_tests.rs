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

/// Windows can't remove a folder while the test still holds it open as a `Dir`, so a scratch
/// folder that won't go is left for the system to clear.
fn tidy(root: PathBuf) {
    let _ = std::fs::remove_dir_all(root);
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
    assert_eq!(short.chars().count(), 120);
    assert!(short.ends_with(".jpeg"));
}

#[test]
fn a_taken_name_gets_a_piece_of_the_photo_id_and_a_strangers_file_is_never_reused() {
    let item = Item {
        name: "IMG_0001.jpg".into(),
        date: "2026-06-02".into(),
        checksum: sha1(b"photo"),
        size: 10,
        video: false,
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
    assert_eq!(merged.dropped, ["Garden/2026-04-02 d.jpg"]);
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
    std::fs::write(target.join("Garden/x.jpg"), b"x").unwrap();
    std::fs::write(target.join("Italy/y.jpg"), b"y").unwrap();
    std::fs::write(root.join("outside.jpg"), b"o").unwrap();
    let mut manifest = Manifest::default();
    let mut leftover = |path: &str| {
        let mut entry = entry(path, &[], true);
        entry.leftover = Some(Reason::Rule);
        manifest.items.insert(Uuid::new_v4(), entry);
    };
    leftover("Garden/x.jpg");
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
    let failed = remove_leftovers(&dir, &target, &mut manifest, &to_bin);

    assert_eq!(
        removed.into_inner().unwrap(),
        [target.join("Garden").join("x.jpg")]
    );
    assert_eq!(failed, if cfg!(unix) { 4 } else { 3 });
    assert!(!target.join("Garden/x.jpg").exists());
    assert!(target.join("Italy/y.jpg").exists());
    assert!(root.join("outside.jpg").exists());
    // What could not be removed stays listed; the removed copy is no longer.
    assert!(manifest
        .items
        .values()
        .all(|entry| entry.path != "Garden/x.jpg"));
    assert_eq!(manifest.items.len(), failed + 1);
    assert!(contained("Garden/x.jpg"));
    assert!(!contained("Garden/x.jpg/z") && !contained("./x") && !contained("C:/x"));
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

/// A library that answers the sign-in checks, then `reply` for everything else.
fn library(mut reply: impl FnMut(&str) -> String + Send + 'static) -> (Server, SavedConnection) {
    let server = Server::handle(move |headers, _| {
        let json = "Content-Type: application/json\r\n";
        if headers.starts_with("GET /api/desktop/capabilities ") {
            protocol(
                200,
                json,
                r#"{"protocolVersion":1,"serverId":"nas","features":{"enrollment":true,"worker":true,"sources":false,"nativeHost":false}}"#,
            )
        } else if headers.starts_with("GET /api/users/me ") {
            protocol(200, json, r#"{"id":"owner"}"#)
        } else {
            reply(&headers.to_ascii_lowercase())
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
    }
}

const PATH: &str = "Italy/2026-06-01 a.jpg";

#[tokio::test]
async fn an_interrupted_copy_carries_on_from_its_part_file_and_is_checked_whole() {
    let root = scratch();
    let target = root.join("target");
    std::fs::create_dir_all(target.join("Italy")).unwrap();
    std::fs::write(target.join(format!("{PATH}.part")), b"01234").unwrap();
    let id = Uuid::new_v4();
    let (_server, saved) = library(move |headers| {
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
    assert!(matches!(download.finish(PATH), Ok(true)));
    assert_eq!(std::fs::read(target.join(PATH)).unwrap(), b"0123456789");
    assert!(!target.join(format!("{PATH}.part")).exists());
    tidy(root);
}

#[tokio::test]
async fn a_copy_that_does_not_match_the_servers_checksum_is_thrown_away() {
    let root = scratch();
    let target = root.join("target");
    std::fs::create_dir_all(&target).unwrap();
    let id = Uuid::new_v4();
    let (_server, saved) = library(|_| protocol(200, "", "tampered!!"));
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
    assert!(!target.join(format!("{PATH}.part")).exists());
    assert!(!target.join(PATH).exists());
    tidy(root);
}

#[tokio::test]
async fn a_finished_copy_never_replaces_a_file_already_there() {
    let root = scratch();
    std::fs::create_dir_all(root.join("Italy")).unwrap();
    std::fs::write(root.join(PATH), b"theirs").unwrap();
    std::fs::write(root.join(format!("{PATH}.part")), b"ours").unwrap();
    let (_server, saved) = library(|headers| panic!("unexpected request {headers}"));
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
    assert!(matches!(download.finish(PATH), Ok(false)));
    assert_eq!(std::fs::read(root.join(PATH)).unwrap(), b"theirs");
    tidy(root);
}

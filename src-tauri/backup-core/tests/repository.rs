//! The TypeScript engine's repository, hardening and maintenance tests, ported.

mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::{
    manifest, noise, path, sha256, Dying, Folder, Refusing, CHUNKER, PACK_TARGET, ROOT_KEY,
};
use frameleaf_backup_core::{
    backup, find, fs_source, list_folder, prune, read_file, restore, restore_again, retain, verify,
    BackupOptions, ByteRange, DirStore, EntryType, Error, MemoryStore, PruneOptions, Repository,
    RetentionPolicy, Snapshot, Source, SourceEntry, Store, StoredObject,
};

fn options() -> BackupOptions<'static> {
    BackupOptions {
        pack_target: Some(PACK_TARGET),
        ..Default::default()
    }
}

fn library(root: &Path) -> std::path::PathBuf {
    let library = root.join("library");
    fs::create_dir_all(library.join("Documents/Tax")).unwrap();
    fs::create_dir(library.join("empty")).unwrap();
    fs::write(
        library.join("Documents/Tax/Return 2025.xlsx"),
        noise(50_000, 2),
    )
    .unwrap();
    fs::write(
        library.join("Documents/notes.txt"),
        "remember the milk\n".repeat(400),
    )
    .unwrap();
    fs::write(library.join("big.bin"), noise(300_000, 3)).unwrap();
    fs::write(library.join("nothing"), "").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("Documents/notes.txt", library.join("link")).unwrap();
    library
}

fn dir_repository(root: &Path) -> (Arc<dyn Store>, Repository) {
    let store: Arc<dyn Store> = Arc::new(DirStore::new(root.join("storage")));
    let repository = Repository::init(store.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    (store, repository)
}

fn content(repository: &Repository, snapshot: &Snapshot, name: &str) -> Vec<u8> {
    let entry = find(repository, snapshot, &path(&[name])).unwrap().unwrap();
    read_file(repository, &entry)
        .unwrap()
        .flat_map(Result::unwrap)
        .collect()
}

#[test]
fn brings_back_everything_exactly_then_one_folder_then_one_file() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (store, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    assert!(first.problems.is_empty());
    assert_eq!(first.snapshot.stats.files, 4);

    let reopened = Repository::open(store, &ROOT_KEY).unwrap();
    let mut reopened = reopened;
    reopened.load_index().unwrap();
    let snapshot = reopened.read_snapshot(&first.key).unwrap();
    restore(
        &reopened,
        &snapshot,
        &[],
        &work.path().join("everything"),
        None,
    )
    .unwrap();
    assert_eq!(
        manifest(&work.path().join("everything")),
        manifest(&library)
    );

    let names: Vec<_> = list_folder(&reopened, &snapshot, &path(&["Documents"]))
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["Tax", "notes.txt"]);
    let folder = list_folder(&reopened, &snapshot, &[])
        .unwrap()
        .into_iter()
        .find(|e| e.name == "Documents")
        .unwrap();
    assert_eq!((folder.files, folder.size), (Some(2), 50_000 + 18 * 400));

    restore(
        &reopened,
        &snapshot,
        &path(&["Documents", "Tax"]),
        &work.path().join("one-folder"),
        None,
    )
    .unwrap();
    assert_eq!(
        fs::read(work.path().join("one-folder/Tax/Return 2025.xlsx")).unwrap(),
        noise(50_000, 2)
    );
    restore(
        &reopened,
        &snapshot,
        &path(&["big.bin"]),
        &work.path().join("one/file"),
        None,
    )
    .unwrap();
    assert_eq!(
        fs::read(work.path().join("one/file/big.bin")).unwrap(),
        noise(300_000, 3)
    );
}

#[test]
fn sends_nothing_new_and_reads_no_unchanged_file_on_a_second_run() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (_, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    let second = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    assert_eq!(second.snapshot.stats.stored_bytes, 0);
    assert_eq!(second.unchanged, 4);
    assert_eq!(
        second.snapshot.tree, first.snapshot.tree,
        "an unchanged library has the same root"
    );
    assert_eq!(second.snapshot.parent.as_deref(), Some(first.key.as_str()));
    assert_eq!(second.snapshot.seq, 2);
}

#[test]
fn stores_only_the_changed_part_of_an_edited_file_and_keeps_the_earlier_version() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (_, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    let mut edited = noise(300_000, 3);
    edited[150_000..150_010].copy_from_slice(b"0123456789");
    fs::write(library.join("big.bin"), &edited).unwrap();
    let second = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    assert!(
        second.snapshot.stats.stored_bytes < 60_000,
        "{}",
        second.snapshot.stats.stored_bytes
    );
    assert_eq!(content(&repository, &second.snapshot, "big.bin"), edited);
    assert_eq!(
        content(&repository, &first.snapshot, "big.bin"),
        noise(300_000, 3)
    );
}

#[test]
fn moves_aside_what_is_in_the_way_and_deletes_nothing() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (_, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    let target = work.path().join("target");
    fs::create_dir_all(target.join("Documents")).unwrap();
    fs::write(target.join("Documents/notes.txt"), "newer words").unwrap();
    fs::write(target.join("Documents/mine.txt"), "untouched").unwrap();
    fs::write(target.join("Documents/notes.txt.kept"), "taken").unwrap();
    let aside = |place: &Path| std::path::PathBuf::from(format!("{}.kept", place.display()));
    let result = restore(
        &repository,
        &first.snapshot,
        &path(&["Documents"]),
        &target,
        Some(&aside),
    )
    .unwrap();
    assert_eq!(
        result.moved_aside,
        [(
            target.join("Documents/notes.txt"),
            target.join("Documents/notes.txt.kept-2")
        )]
    );
    assert_eq!(
        fs::read_to_string(target.join("Documents/notes.txt.kept-2")).unwrap(),
        "newer words"
    );
    assert_eq!(
        fs::read_to_string(target.join("Documents/notes.txt.kept")).unwrap(),
        "taken"
    );
    assert_eq!(
        fs::read_to_string(target.join("Documents/mine.txt")).unwrap(),
        "untouched"
    );
    assert_eq!(
        fs::read_to_string(target.join("Documents/notes.txt")).unwrap(),
        "remember the milk\n".repeat(400)
    );
}

#[test]
fn refuses_the_wrong_key_and_notices_changed_bytes() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (store, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    assert!(matches!(
        Repository::open(store.clone(), &[9; 32]),
        Err(Error::Unseal)
    ));
    let pack = store.list("p/").unwrap()[0].key.clone();
    let file = work.path().join("storage").join(&pack);
    let mut bytes = fs::read(&file).unwrap();
    bytes[20] ^= 1;
    fs::remove_file(&file).unwrap();
    fs::write(&file, bytes).unwrap();
    let report = verify(&mut repository, Some(&|_, _| true)).unwrap();
    assert_eq!(report.damaged_packs, [pack]);
    let snapshot = repository.read_snapshot(&first.key).unwrap();
    // What is damaged is named and not written; what is whole is put back.
    let out = work.path().join("out");
    let result = restore(&repository, &snapshot, &[], &out, None).unwrap();
    assert!(!result.failed.is_empty());
    for failed in &result.failed {
        assert!(!failed.is_file(), "{failed:?}");
    }
    let whole = manifest(&library);
    assert!(manifest(&out)
        .iter()
        .all(|(name, held)| whole.get(name) == Some(held)));
}

#[test]
fn keeps_names_and_content_out_of_storage() {
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    let secret = "Tax return of a very private person".to_string();
    backup(
        &mut repository,
        &Folder(vec![
            (secret.clone(), noise(40_000, 11)),
            ("notes".into(), secret.repeat(50).into_bytes()),
        ]),
        &options(),
    )
    .unwrap();
    let everything: Vec<u8> = store
        .objects
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(key, (body, _))| [key.as_bytes(), body].concat())
        .collect();
    let contains = |needle: &[u8]| {
        everything
            .windows(needle.len())
            .any(|window| window == needle)
    };
    assert!(!contains(secret.as_bytes()));
    assert!(!contains(&noise(40_000, 11)[..64]));
}

/// Kill mid-run: a run whose index write fails leaves packs nobody points at; the next run adopts them.
#[test]
fn loses_nothing_when_a_run_stops_before_its_index_or_snapshot_is_written() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (store, mut repository) = dir_repository(work.path());
    let first = backup(&mut repository, &fs_source(&library), &options()).unwrap();

    fs::write(library.join("new.bin"), noise(120_000, 9)).unwrap();
    let failing: Arc<dyn Store> = Arc::new(Refusing {
        inner: store.clone(),
        prefix: "i/",
    });
    let mut interrupted = Repository::open(failing, &ROOT_KEY).unwrap();
    assert!(backup(&mut interrupted, &fs_source(&library), &options())
        .unwrap_err()
        .to_string()
        .contains("connection lost"));
    assert_eq!(
        repository
            .list_snapshots()
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect::<Vec<_>>(),
        [first.key]
    );

    let mut resumed = Repository::open(store, &ROOT_KEY).unwrap();
    let second = backup(&mut resumed, &fs_source(&library), &options()).unwrap();
    assert!(
        second.snapshot.stats.stored_bytes < 20_000,
        "{}",
        second.snapshot.stats.stored_bytes
    );
    restore(
        &resumed,
        &second.snapshot,
        &[],
        &work.path().join("after"),
        None,
    )
    .unwrap();
    assert_eq!(manifest(&work.path().join("after")), manifest(&library));
}

#[test]
fn ignores_an_index_that_points_at_a_pack_which_is_gone_and_reads_the_file_again() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (store, mut repository) = dir_repository(work.path());
    backup(&mut repository, &fs_source(&library), &options()).unwrap();
    for pack in store.list("p/").unwrap() {
        store.delete(&pack.key).unwrap();
    }
    let second = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    assert_eq!(second.unchanged, 0);
    restore(
        &repository,
        &second.snapshot,
        &[],
        &work.path().join("again"),
        None,
    )
    .unwrap();
    assert_eq!(manifest(&work.path().join("again")), manifest(&library));
}

/// Stopped while reading a file: what was stored is kept, no snapshot is written, and the next run sends none of it again.
#[test]
fn keeps_what_it_stored_when_it_is_stopped_so_the_next_run_sends_none_of_it_again() {
    struct StopOn<'a>(Folder, &'a AtomicBool);
    impl Source for StopOn<'_> {
        fn list(&self, at: &[String]) -> io::Result<Vec<SourceEntry>> {
            self.0.list(at)
        }
        fn read<'a>(&'a self, at: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            if at[0] == "c-keep.bin" {
                self.1.store(true, Ordering::SeqCst);
            }
            self.0.read(at)
        }
    }
    let first = vec![
        ("a-small.bin".to_string(), noise(10_000, 1)),
        ("b-old.bin".into(), noise(200_000, 2)),
        ("c-keep.bin".into(), noise(60_000, 3)),
    ];
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    let stop = AtomicBool::new(false);
    let stopped = backup(
        &mut repository,
        &StopOn(Folder(first.clone()), &stop),
        &BackupOptions {
            stop: Some(&stop),
            ..options()
        },
    );
    assert!(matches!(stopped, Err(Error::Stopped)));
    assert!(store.list("s/").unwrap().is_empty());
    assert!(store.list("p/").unwrap().len() > 2);

    let mut reopened = Repository::open(store, &ROOT_KEY).unwrap();
    let resumed = backup(&mut reopened, &Folder(first.clone()), &options()).unwrap();
    assert!(
        resumed.snapshot.stats.stored_bytes < 80_000,
        "{}",
        resumed.snapshot.stats.stored_bytes
    );
    assert_eq!(
        content(&reopened, &resumed.snapshot, "b-old.bin"),
        first[1].1
    );
}

/// Killed after each write a backup makes, in turn: the earlier snapshot stays whole, no snapshot ever
/// points at something missing, and the next run finishes the job.
#[test]
fn is_safe_to_kill_a_backup_at_each_commit_step() {
    let before = vec![
        ("a.bin".to_string(), noise(30_000, 1)),
        ("b.bin".into(), noise(90_000, 2)),
    ];
    let after = vec![
        ("a.bin".to_string(), noise(30_000, 1)),
        ("b.bin".into(), noise(90_000, 2)),
        ("c.bin".into(), noise(150_000, 3)),
    ];
    let base = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(base.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    let first = backup(&mut repository, &Folder(before.clone()), &options()).unwrap();
    let mut finished = false;
    let mut stop_at = 1;
    while !finished {
        assert!(stop_at < 100);
        let attempt = Arc::new(base.copy());
        let dying: Arc<dyn Store> = Arc::new(Dying::new(attempt.clone(), stop_at));
        match backup(
            &mut Repository::open(dying, &ROOT_KEY).unwrap(),
            &Folder(after.clone()),
            &options(),
        ) {
            Ok(_) => finished = true,
            Err(error) => assert_eq!(error.to_string(), "stopped"),
        }
        let mut reopened = Repository::open(attempt.clone(), &ROOT_KEY).unwrap();
        let report = verify(&mut reopened, Some(&|_, _| true)).unwrap();
        assert!(
            report.missing.is_empty()
                && report.damaged_snapshots.is_empty()
                && report.damaged_packs.is_empty(),
            "step {stop_at}: {report:?}"
        );
        let old = reopened.read_snapshot(&first.key).unwrap();
        assert_eq!(content(&reopened, &old, "b.bin"), before[1].1);
        let next = backup(&mut reopened, &Folder(after.clone()), &options()).unwrap();
        for (name, body) in &after {
            assert_eq!(
                &content(&reopened, &next.snapshot, name),
                body,
                "step {stop_at}"
            );
        }
        stop_at += 1;
    }
    assert!(stop_at > 3, "the backup made several writes");
}

fn two_backups() -> (Arc<MemoryStore>, String) {
    let first = vec![
        ("a-small.bin".to_string(), noise(10_000, 1)),
        ("b-old.bin".into(), noise(200_000, 2)),
        ("c-keep.bin".into(), noise(60_000, 3)),
    ];
    let second = vec![
        first[0].clone(),
        first[2].clone(),
        ("d-new.bin".into(), noise(30_000, 4)),
    ];
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    backup(&mut repository, &Folder(first), &options()).unwrap();
    let b = backup(&mut repository, &Folder(second), &options()).unwrap();
    (store, b.key)
}

fn everything() -> PruneOptions<'static> {
    PruneOptions {
        policy: RetentionPolicy {
            keep_last: 1,
            keep_days: 0,
            keep_monthly: 0,
        },
        min_age_days: 0,
        pack_target: PACK_TARGET,
        now: Some(time::OffsetDateTime::now_utc() + time::Duration::days(1)),
        ..Default::default()
    }
}

fn whole(store: Arc<dyn Store>, key: &str) {
    let mut repository = Repository::open(store, &ROOT_KEY).unwrap();
    let report = verify(&mut repository, Some(&|_, _| true)).unwrap();
    assert!(
        report.missing.is_empty()
            && report.damaged_packs.is_empty()
            && report.damaged_snapshots.is_empty(),
        "{report:?}"
    );
    let snapshot = repository.read_snapshot(key).unwrap();
    assert_eq!(
        content(&repository, &snapshot, "a-small.bin"),
        noise(10_000, 1)
    );
    assert_eq!(
        content(&repository, &snapshot, "c-keep.bin"),
        noise(60_000, 3)
    );
    assert_eq!(
        content(&repository, &snapshot, "d-new.bin"),
        noise(30_000, 4)
    );
}

fn size(store: &MemoryStore) -> usize {
    store
        .objects
        .lock()
        .unwrap()
        .values()
        .map(|(body, _)| body.len())
        .sum()
}

#[test]
fn keeps_recent_backups_then_the_newest_of_each_month_and_always_the_last_few() {
    let parse = |text: &str| {
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).unwrap()
    };
    let snapshots: Vec<(String, String)> = [
        ("a", "2025-01-05T00:00:00.000Z"),
        ("b", "2025-01-20T00:00:00.000Z"),
        ("c", "2025-02-10T00:00:00.000Z"),
        ("d", "2025-11-01T00:00:00.000Z"),
        ("e", "2025-11-30T00:00:00.000Z"),
        ("f", "not a date"),
        ("g", "2026-01-01T00:00:00.000Z"),
    ]
    .iter()
    .map(|(key, time)| (key.to_string(), time.to_string()))
    .collect();
    let mut kept: Vec<_> = retain(
        &snapshots,
        &RetentionPolicy {
            keep_last: 1,
            keep_days: 40,
            keep_monthly: 12,
        },
        parse("2026-01-15T00:00:00.000Z"),
    )
    .into_iter()
    .collect();
    kept.sort();
    // As the TypeScript engine answers: January 2025 is twelve months back, one too many.
    assert_eq!(kept, ["c", "e", "f", "g"]);
    // A clock years ahead never empties a repository.
    let ahead = retain(
        &snapshots,
        &RetentionPolicy {
            keep_last: 0,
            keep_days: 0,
            keep_monthly: 0,
        },
        parse("2099-01-01T00:00:00.000Z"),
    );
    assert_eq!(ahead.len(), 2);
    assert!(ahead.contains("g") && ahead.contains("f"));
}

#[test]
fn prunes_an_old_backup_and_the_data_only_it_needed() {
    let (store, b) = two_backups();
    let before = size(&store);
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    let report = prune(&mut repository, &everything()).unwrap();
    assert_eq!(report.removed_snapshots.len(), 1);
    assert!(report.freed_bytes > 150_000, "{report:?}");
    assert!(size(&store) < before - 150_000);
    whole(store, &b);
}

#[test]
fn leaves_packs_younger_than_the_minimum_age_alone() {
    let (store, b) = two_backups();
    let packs = store.list("p/").unwrap();
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    let report = prune(
        &mut repository,
        &PruneOptions {
            min_age_days: 90,
            ..everything()
        },
    )
    .unwrap();
    assert_eq!(report.deleted_packs, 0);
    assert_eq!(store.list("p/").unwrap(), packs);
    whole(store, &b);
}

#[test]
fn refuses_to_thin_a_repository_in_which_a_kept_backup_is_missing_a_piece() {
    let (store, _) = two_backups();
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    repository.load_index().unwrap();
    let snapshot = repository
        .read_snapshot(&repository.list_snapshots().unwrap()[1].0)
        .unwrap();
    let entry = find(&repository, &snapshot, &path(&["d-new.bin"]))
        .unwrap()
        .unwrap();
    let chunk: [u8; 32] = hex::decode(&entry.chunks.unwrap()[0])
        .unwrap()
        .try_into()
        .unwrap();
    let pack = repository.index[&chunk].pack.to_string();
    store.delete(&pack).unwrap();
    let objects = store.list("").unwrap().len();
    assert!(matches!(
        prune(&mut repository, &everything()),
        Err(Error::MissingBlob(_))
    ));
    assert_eq!(
        store.list("").unwrap().len(),
        objects,
        "nothing was changed"
    );
}

#[test]
fn is_safe_to_stop_a_prune_at_any_step_and_a_second_run_finishes_the_job() {
    let (store, b) = two_backups();
    let mut finished = false;
    let mut stop_at = 1;
    while !finished {
        assert!(stop_at < 200);
        let attempt = Arc::new(store.copy());
        let dying: Arc<dyn Store> = Arc::new(Dying::new(attempt.clone(), stop_at));
        match prune(
            &mut Repository::open(dying, &ROOT_KEY).unwrap(),
            &everything(),
        ) {
            Ok(_) => finished = true,
            Err(error) => assert_eq!(error.to_string(), "stopped"),
        }
        whole(attempt.clone(), &b);
        prune(
            &mut Repository::open(attempt.clone(), &ROOT_KEY).unwrap(),
            &everything(),
        )
        .unwrap();
        whole(attempt.clone(), &b);
        assert_eq!(
            attempt
                .list("s/")
                .unwrap()
                .into_iter()
                .map(|o| o.key)
                .collect::<Vec<_>>(),
            std::slice::from_ref(&b)
        );
        stop_at += 1;
    }
    assert!(stop_at > 3, "the prune made several changes");
}

#[test]
fn only_says_what_it_would_remove_when_asked_for_a_dry_run() {
    let (store, _) = two_backups();
    let objects = store.copy().objects.into_inner().unwrap();
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    let report = prune(
        &mut repository,
        &PruneOptions {
            dry_run: true,
            ..everything()
        },
    )
    .unwrap();
    assert_eq!(report.removed_snapshots.len(), 1);
    assert!(report.freed_bytes > 0);
    assert_eq!(*store.objects.lock().unwrap(), objects);
}

#[test]
fn keeps_what_the_caller_chooses_and_the_newest_backup_whatever_it_chooses() {
    let (store, b) = two_backups();
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    let first = repository.list_snapshots().unwrap()[0].0.clone();
    let choose = |snapshots: &[(String, String)]| {
        vec![
            snapshots[0].0.clone(),
            "s/000000000099-ffffffffffffffff".into(),
        ]
    };
    let report = prune(
        &mut repository,
        &PruneOptions {
            keep: Some(&choose),
            ..everything()
        },
    )
    .unwrap();
    assert_eq!(
        (report.kept_snapshots, report.removed_snapshots.len()),
        (2, 0)
    );
    let none = |_: &[(String, String)]| Vec::new();
    let report = prune(
        &mut repository,
        &PruneOptions {
            keep: Some(&none),
            ..everything()
        },
    )
    .unwrap();
    assert_eq!(report.removed_snapshots, [first]);
    whole(store, &b);
}

#[test]
fn works_around_an_index_object_that_can_no_longer_be_opened_and_replaces_it() {
    let (store, b) = two_backups();
    let index = store.list("i/").unwrap()[0].key.clone();
    store.objects.lock().unwrap().get_mut(&index).unwrap().0[30] ^= 1;
    let mut repository = Repository::open(store.clone(), &ROOT_KEY).unwrap();
    let report = verify(&mut repository, None).unwrap();
    assert_eq!(report.damaged_indexes, std::slice::from_ref(&index));
    assert!(report.missing.is_empty());
    prune(
        &mut repository,
        &PruneOptions {
            min_age_days: 90,
            ..everything()
        },
    )
    .unwrap();
    assert!(!store
        .list("i/")
        .unwrap()
        .iter()
        .any(|object| object.key == index));
    whole(store, &b);
}

#[test]
fn numbers_and_names_a_snapshot_as_asked() {
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store, &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    let files = Folder(vec![("a".into(), noise(1000, 1))]);
    let id = "0123456789abcdef0123456789abcdef";
    let named = backup(
        &mut repository,
        &files,
        &BackupOptions {
            sequence: Some(7),
            snapshot_id: Some(id.into()),
            ..options()
        },
    )
    .unwrap();
    assert_eq!(named.key, format!("s/000000000007-{id}"));
    assert_eq!(named.snapshot.seq, 7);
    assert!(matches!(
        backup(
            &mut repository,
            &files,
            &BackupOptions {
                sequence: Some(7),
                snapshot_id: Some(id.into()),
                ..options()
            }
        ),
        Err(Error::ObjectExists(_))
    ));
    let again = backup(
        &mut repository,
        &files,
        &BackupOptions {
            sequence: Some(7),
            ..options()
        },
    )
    .unwrap();
    assert_eq!(
        repository
            .list_snapshots()
            .unwrap()
            .iter()
            .map(|(_, seq)| *seq)
            .collect::<Vec<_>>(),
        [7, 7]
    );
    assert_eq!(again.ciphertext_sha256.len(), 64);
    assert!(backup(
        &mut repository,
        &files,
        &BackupOptions {
            snapshot_id: Some("NOT-HEX".into()),
            ..options()
        }
    )
    .is_err());
}

#[test]
fn reports_a_file_it_cannot_read_and_an_unsafe_name_and_still_finishes() {
    struct Troubled;
    impl Source for Troubled {
        fn list(&self, _: &[String]) -> io::Result<Vec<SourceEntry>> {
            let entry = |name: &str| SourceEntry {
                name: name.into(),
                kind: frameleaf_backup_core::EntryType::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 0,
                size: 3,
                target: None,
                unreadable: None,
                key: None,
            };
            Ok(vec![
                entry("nothing"),
                entry("fine"),
                entry(".."),
                entry("a/b"),
            ])
        }
        fn read<'a>(&'a self, at: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            if at[0] == "nothing" {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "permission denied",
                ));
            }
            Ok(Box::new(&b"abc"[..]))
        }
    }
    let mut repository =
        Repository::init(Arc::new(MemoryStore::new()), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    let result = backup(&mut repository, &Troubled, &options()).unwrap();
    assert_eq!(result.problems.len(), 3);
    assert_eq!(result.problems[0].message, "permission denied");
    assert_eq!(result.snapshot.stats.files, 1);
    assert_eq!(content(&repository, &result.snapshot, "fine"), b"abc");
}

#[test]
fn a_file_that_cannot_be_read_keeps_what_it_held_if_storage_still_has_it() {
    /// Files whose content is gone (`None`, half way with time 3), or none of which can be looked at.
    struct Files(Vec<(&'static str, i64, Option<&'static [u8]>)>, bool);
    impl Source for Files {
        fn list(&self, _: &[String]) -> io::Result<Vec<SourceEntry>> {
            Ok(self
                .0
                .iter()
                .map(|(name, mtime, _)| SourceEntry {
                    name: name.to_string(),
                    kind: frameleaf_backup_core::EntryType::File,
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime: *mtime,
                    size: 3,
                    target: None,
                    unreadable: self.1.then(|| "cannot be looked at".to_string()),
                    key: None,
                })
                .collect())
        }
        fn read<'a>(&'a self, at: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            /// A disk that goes away after the first bytes.
            struct Gone;
            impl io::Read for Gone {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("the disk is gone"))
                }
            }
            let (_, mtime, body) = self.0.iter().find(|(name, ..)| *name == at[0]).unwrap();
            match body {
                Some(body) => Ok(Box::new(*body)),
                None if *mtime == 3 => Ok(Box::new(io::Read::chain(&b"v"[..], Gone))),
                None => Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked")),
            }
        }
    }
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    backup(
        &mut repository,
        &Files(vec![("held", 1, Some(b"one"))], false),
        &options(),
    )
    .unwrap();

    // Locked, and then cut off half way: kept both times. A file never backed up has nothing to keep.
    for mtime in [2, 3] {
        let result = backup(
            &mut repository,
            &Files(vec![("held", mtime, None), ("new", 1, None)], false),
            &options(),
        )
        .unwrap();
        assert_eq!(result.problems.len(), 2);
        assert_eq!(content(&repository, &result.snapshot, "held"), b"one");
        assert!(find(&repository, &result.snapshot, &path(&["new"]))
            .unwrap()
            .is_none());
        assert!(result.lost.is_empty());
    }
    // Readable again, it is read again.
    let result = backup(
        &mut repository,
        &Files(vec![("held", 4, Some(b"two"))], false),
        &options(),
    )
    .unwrap();
    assert_eq!(content(&repository, &result.snapshot, "held"), b"two");
    assert!(result.problems.is_empty() && result.lost.is_empty());

    // One that can't even be looked at: the same.
    let result = backup(
        &mut repository,
        &Files(vec![("held", 5, Some(b"two"))], true),
        &options(),
    )
    .unwrap();
    assert_eq!(content(&repository, &result.snapshot, "held"), b"two");
    assert!(result.lost.is_empty());

    // What storage no longer has is never pointed at, and the caller is told.
    let data_pack = {
        let entry = find(&repository, &result.snapshot, &path(&["held"]))
            .unwrap()
            .unwrap();
        let id = hex::decode(&entry.chunks.unwrap()[0]).unwrap();
        let id: frameleaf_backup_core::Id = id.try_into().unwrap();
        repository.index[&id].pack.clone()
    };
    store.delete(&data_pack).unwrap();
    for unreadable in [false, true] {
        let store: Arc<dyn Store> = Arc::new(store.copy());
        let mut repository = Repository::open(store, &ROOT_KEY).unwrap();
        let result = backup(
            &mut repository,
            &Files(vec![("held", 5, None)], unreadable),
            &options(),
        )
        .unwrap();
        assert!(find(&repository, &result.snapshot, &path(&["held"]))
            .unwrap()
            .is_none());
        assert_eq!(result.lost, [path(&["held"])]);
    }
}

/// Storage whose reads by range (trees and chunks; the rest is read whole) fail after the first few.
struct Silent {
    inner: MemoryStore,
    /// Reads by range that still answer.
    left: std::sync::atomic::AtomicUsize,
    status: Option<u16>,
    code: Option<&'static str>,
}

impl Store for Silent {
    fn put(&self, key: &str, body: &[u8]) -> Result<Option<String>, Error> {
        self.inner.put(key, body)
    }
    // fetch_update was renamed try_update in Rust 1.95; this crate still supports 1.90.
    #[allow(deprecated)]
    fn get(&self, key: &str, range: Option<ByteRange>) -> Result<Vec<u8>, Error> {
        let answers = |left: usize| left.checked_sub(1);
        if range.is_some()
            && self
                .left
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, answers)
                .is_err()
        {
            return Err(Error::S3 {
                message: "no answer".into(),
                status: self.status,
                code: self.code.map(Into::into),
            });
        }
        self.inner.get(key, range)
    }
    fn list(&self, prefix: &str) -> Result<Vec<StoredObject>, Error> {
        self.inner.list(prefix)
    }
    fn delete(&self, key: &str) -> Result<(), Error> {
        self.inner.delete(key)
    }
}

fn silent(status: Option<u16>, code: Option<&'static str>) -> (Arc<Silent>, Repository) {
    let silent = Arc::new(Silent {
        inner: MemoryStore::new(),
        left: usize::MAX.into(),
        status,
        code,
    });
    let store: Arc<dyn Store> = silent.clone();
    let repository = Repository::init(store, &ROOT_KEY, None, Some(CHUNKER)).unwrap();
    (silent, repository)
}

#[test]
fn ends_the_run_when_storage_does_not_say_what_a_folder_held() {
    /// A folder with one folder in it, which can't be listed once it is away.
    struct Away(bool);
    impl Source for Away {
        fn list(&self, at: &[String]) -> io::Result<Vec<SourceEntry>> {
            if !at.is_empty() && self.0 {
                return Err(io::Error::other("away"));
            }
            let kind = if at.is_empty() {
                frameleaf_backup_core::EntryType::Dir
            } else {
                frameleaf_backup_core::EntryType::File
            };
            Ok(vec![SourceEntry {
                name: if at.is_empty() { "Drive" } else { "file" }.into(),
                kind,
                mode: 0o755,
                uid: 0,
                gid: 0,
                mtime: 0,
                size: 3,
                target: None,
                unreadable: None,
                key: None,
            }])
        }
        fn read<'a>(&'a self, _: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            Ok(Box::new(&b"abc"[..]))
        }
    }
    for (status, code) in [
        (None, None),
        (Some(0), Some("computer_backup_cloud_unreachable")),
        (Some(401), Some("invalid_client")),
        (Some(403), Some("AccessDenied")),
        (Some(404), Some("not-found")),
        (Some(404), Some("NoSuchBucket")),
        (Some(404), None),
        (Some(408), None),
        (Some(409), Some("lease-lost")),
        (Some(429), None),
        (Some(503), None),
    ] {
        // The folder's own tree, and the one above it.
        for left in [0, 1] {
            let (silent, mut repository) = silent(status, code);
            backup(&mut repository, &Away(false), &options()).unwrap();
            silent.left.store(left, Ordering::SeqCst);
            let again = backup(&mut repository, &Away(true), &options());
            assert!(again.is_err(), "{status:?} {code:?}");
            assert_eq!(repository.list_snapshots().unwrap().len(), 1);
        }
    }
    // Gone from storage: backed up again if it can be read, and named if not.
    for (left, away, status, code) in [
        (0, false, 404, Some("NoSuchKey")),
        (0, true, 404, Some("NoSuchKey")),
        (1, false, 404, Some("NoSuchKey")),
        (1, true, 404, Some("NoSuchKey")),
        (1, true, 416, None),
    ] {
        {
            let (silent, mut repository) = silent(Some(status), code);
            backup(&mut repository, &Away(false), &options()).unwrap();
            silent.left.store(left, Ordering::SeqCst);
            let noted = std::cell::RefCell::new(Vec::new());
            let result = backup(
                &mut repository,
                &Away(away),
                &BackupOptions {
                    on_lost: Some(&|lost: &[Vec<String>]| {
                        noted.borrow_mut().extend(lost.to_vec());
                        Ok(())
                    }),
                    ..options()
                },
            )
            .unwrap();
            let expected = if away {
                vec![path(&["Drive"])]
            } else {
                Vec::new()
            };
            assert_eq!(result.lost, expected);
            assert_eq!(noted.into_inner(), expected);
            // Not stored as if it were empty.
            silent.left.store(usize::MAX, Ordering::SeqCst);
            assert_eq!(
                list_folder(&repository, &result.snapshot, &[])
                    .unwrap()
                    .len(),
                usize::from(!away)
            );
        }
    }
    // What could not be noted is not backed up over.
    let (silent, mut repository) = silent(Some(404), Some("NoSuchKey"));
    backup(&mut repository, &Away(false), &options()).unwrap();
    silent.left.store(0, Ordering::SeqCst);
    let refuse = |_: &[Vec<String>]| Err(io::Error::other("the disk is full").into());
    assert!(backup(
        &mut repository,
        &Away(true),
        &BackupOptions {
            on_lost: Some(&refuse),
            ..options()
        },
    )
    .is_err());
    assert_eq!(repository.list_snapshots().unwrap().len(), 1);
}

#[test]
fn ends_the_run_when_storage_does_not_say_what_a_big_file_held() {
    /// More chunks than a folder's tree holds itself.
    struct Big(Vec<u8>, bool, i64);
    impl Source for Big {
        fn list(&self, _: &[String]) -> io::Result<Vec<SourceEntry>> {
            Ok(vec![SourceEntry {
                name: "big".into(),
                kind: frameleaf_backup_core::EntryType::File,
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: self.2,
                size: self.0.len() as u64,
                target: None,
                unreadable: None,
                key: None,
            }])
        }
        fn read<'a>(&'a self, _: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            if self.1 {
                return Err(io::Error::other("locked"));
            }
            Ok(Box::new(&self.0[..]))
        }
    }
    let body = noise(8_000_000, 5);
    let (silent, mut repository) = silent(Some(403), Some("AccessDenied"));
    let first = backup(&mut repository, &Big(body.clone(), false, 1), &options()).unwrap();
    let entry = find(&repository, &first.snapshot, &path(&["big"]))
        .unwrap()
        .unwrap();
    assert!(entry.lists.is_some(), "more chunks than fit");
    // The tree answers, the file's own list does not.
    for (locked, mtime) in [(true, 2), (false, 1)] {
        silent.left.store(1, Ordering::SeqCst);
        assert!(backup(
            &mut repository,
            &Big(body.clone(), locked, mtime),
            &options()
        )
        .is_err());
    }
    silent.left.store(usize::MAX, Ordering::SeqCst);
    let kept = backup(&mut repository, &Big(body, true, 2), &options()).unwrap();
    assert!(kept.lost.is_empty() && kept.problems[0].unread);
}

#[test]
fn keeps_dates_before_1970_and_exact_modes() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("old.txt"), "old").unwrap();
    let old = std::time::UNIX_EPOCH - std::time::Duration::from_millis(86_400_123);
    fs::File::options()
        .write(true)
        .open(source.join("old.txt"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(source.join("old.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    }
    let (_, mut repository) = dir_repository(work.path());
    let result = backup(&mut repository, &fs_source(&source), &options()).unwrap();
    restore(
        &repository,
        &result.snapshot,
        &[],
        &work.path().join("out"),
        None,
    )
    .unwrap();
    let info = fs::metadata(work.path().join("out/old.txt")).unwrap();
    assert_eq!(info.modified().unwrap(), old);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(info.permissions().mode() & 0o7777, 0o640);
    }
    assert_eq!(
        sha256(&fs::read(work.path().join("out/old.txt")).unwrap()),
        sha256(b"old")
    );
}

#[test]
fn never_replaces_an_object_and_leaves_no_half_written_file_behind() {
    let work = tempfile::tempdir().unwrap();
    let store = DirStore::new(work.path());
    store.put("p/aa", b"first").unwrap();
    assert!(matches!(
        store.put("p/aa", b"second"),
        Err(Error::ObjectExists(_))
    ));
    assert_eq!(store.get("p/aa", None).unwrap(), b"first");
    assert_eq!(store.list("p/").unwrap().len(), 1);
    assert_eq!(fs::read_dir(work.path().join("p")).unwrap().count(), 1);
    assert!(store.put("../escape", b"x").is_err());
    assert!(DirStore::new(work.path().join("not-yet"))
        .list("")
        .unwrap()
        .is_empty());
}

#[test]
fn a_link_that_cannot_be_made_is_named_and_everything_else_is_restored() {
    let work = tempfile::tempdir().unwrap();
    let (_store, mut repository) = dir_repository(work.path());
    let entry = |name: &str, kind: EntryType, target: Option<&str>| SourceEntry {
        name: name.into(),
        kind,
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: 1_700_000_000_000,
        size: 0,
        target: target.map(String::from),
        unreadable: None,
        key: None,
    };
    struct Fixed(Vec<SourceEntry>);
    impl Source for Fixed {
        fn list(&self, _path: &[String]) -> std::io::Result<Vec<SourceEntry>> {
            Ok(self.0.clone())
        }
        fn read<'a>(&'a self, _path: &[String]) -> std::io::Result<Box<dyn std::io::Read + 'a>> {
            Ok(Box::new(&b"kept"[..]))
        }
    }
    let source = Fixed(vec![
        // No system makes a link to a name with a NUL in it.
        entry("My Music", EntryType::Symlink, Some("no\0where")),
        entry("Notes.txt", EntryType::File, None),
        entry("same", EntryType::Symlink, Some("Notes.txt")),
    ]);
    let made = backup(&mut repository, &source, &options()).unwrap();
    repository.load_index().unwrap();
    let target = work.path().join("Documents");
    fs::create_dir_all(target.join("My Music")).unwrap();
    let result = restore(&repository, &made.snapshot, &[], &target, None).unwrap();
    assert_eq!(result.links[0], target.join("My Music"));
    // What was in the link's place is as it was.
    assert!(target.join("My Music").is_dir());
    assert!(result.moved_aside.is_empty());
    assert_eq!(fs::read(target.join("Notes.txt")).unwrap(), b"kept");
    let names = |at: &Path| {
        let mut names: Vec<_> = fs::read_dir(at)
            .unwrap()
            .map(|item| item.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    #[cfg(unix)]
    {
        assert_eq!(names(&target), ["My Music", "Notes.txt", "same"]);
        assert_eq!(
            fs::read_link(target.join("same")).unwrap(),
            Path::new("Notes.txt")
        );
        // A link that already leads to its target stays; only the file in the way is moved aside.
        let again = restore(&repository, &made.snapshot, &[], &target, None).unwrap();
        assert_eq!(again.moved_aside.len(), 1);
        assert_eq!(again.moved_aside[0].0, target.join("Notes.txt"));
    }
    #[cfg(windows)]
    assert!(names(&target)
        .iter()
        .all(|name| !name.starts_with(".frameleaf-restore")));
}

#[test]
fn one_file_that_cannot_be_put_back_stops_nothing_and_trying_again_leaves_what_is_there() {
    let work = tempfile::tempdir().unwrap();
    let library = library(work.path());
    let (_store, mut repository) = dir_repository(work.path());
    let made = backup(&mut repository, &fs_source(&library), &options()).unwrap();
    repository.load_index().unwrap();
    let target = work.path().join("back");
    // A folder where a file can't be written: its own files fail, the rest is put back.
    fs::create_dir_all(target.join("Documents")).unwrap();
    let locked = |readonly: bool| {
        let mut mode = fs::metadata(target.join("Documents"))
            .unwrap()
            .permissions();
        mode.set_readonly(readonly);
        fs::set_permissions(target.join("Documents"), mode).unwrap();
    };
    if cfg!(unix) {
        locked(true);
        let first = restore(&repository, &made.snapshot, &[], &target, None).unwrap();
        locked(false);
        assert_eq!(
            first.failed,
            [
                target.join("Documents/Tax"),
                target.join("Documents/notes.txt")
            ]
        );
        assert_eq!(first.files, 2);
    }
    let again = restore_again(&repository, &made.snapshot, &[], &target, None).unwrap();
    assert!(again.failed.is_empty() && again.moved_aside.is_empty());
    assert_eq!(again.files, if cfg!(unix) { 2 } else { 4 });
    assert_eq!(manifest(&target), manifest(&library));
    // What changed since is moved aside, as ever.
    fs::write(target.join("big.bin"), "mine").unwrap();
    fs::write(target.join(".frameleaf-restore-1"), "half").unwrap();
    fs::write(target.join(".frameleaf-restore-notes"), "kept").unwrap();
    let third = restore_again(&repository, &made.snapshot, &[], &target, None).unwrap();
    assert_eq!((third.files, third.moved_aside.len()), (1, 1));
    assert_eq!(fs::read(&third.moved_aside[0].1).unwrap(), b"mine");
    assert!(!target.join(".frameleaf-restore-1").exists());
    assert!(target.join(".frameleaf-restore-notes").exists());
}

#[test]
fn load_index_reads_indexes_oldest_first_so_newer_repaired_copy_wins() {
    use frameleaf_backup_core::repository::{PackEntry, WrittenPack};
    use std::time::{Duration, SystemTime};

    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, None).unwrap();
    let id = [0x42u8; 32];
    let old_pack = format!("p/{}", "11".repeat(16));
    let new_pack = format!("p/{}", "22".repeat(16));
    store.put(&old_pack, b"old-pack").unwrap();
    store.put(&new_pack, b"new-pack").unwrap();

    repository
        .write_index(&[WrittenPack {
            pack: old_pack.clone(),
            entries: vec![PackEntry {
                id,
                offset: 0,
                length: 10,
            }],
        }])
        .unwrap();
    let old_index = store.list("i/").unwrap()[0].key.clone();

    repository
        .write_index(&[WrittenPack {
            pack: new_pack.clone(),
            entries: vec![PackEntry {
                id,
                offset: 12,
                length: 20,
            }],
        }])
        .unwrap();
    let new_index = store
        .list("i/")
        .unwrap()
        .into_iter()
        .map(|o| o.key)
        .find(|key| key != &old_index)
        .unwrap();

    // Force deterministic timestamps regardless of lexical key order.
    {
        let mut objects = store.objects.lock().unwrap();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t1 = t0 + Duration::from_secs(60);
        objects.get_mut(&old_index).unwrap().1 = t0;
        objects.get_mut(&new_index).unwrap().1 = t1;
    }

    repository.load_index().unwrap();
    let location = repository.index.get(&id).unwrap();
    assert_eq!(location.pack.as_ref(), new_pack.as_str());
    assert_eq!((location.offset, location.length), (12, 20));

    // Reverse timestamps so the result depends on modification time regardless of lexical names.
    {
        let mut objects = store.objects.lock().unwrap();
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t1 = t0 + Duration::from_secs(60);
        objects.get_mut(&old_index).unwrap().1 = t1;
        objects.get_mut(&new_index).unwrap().1 = t0;
    }

    repository.load_index().unwrap();
    let location = repository.index.get(&id).unwrap();
    assert_eq!(location.pack.as_ref(), old_pack.as_str());
    assert_eq!((location.offset, location.length), (0, 10));
}

#[test]
fn backup_skips_damaged_newest_snapshot_and_outage_is_not_treated_as_damage() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a.txt"), "alpha").unwrap();

    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, None).unwrap();
    let first = backup(&mut repository, &fs_source(&source), &options()).unwrap();
    fs::write(source.join("b.txt"), "beta").unwrap();
    let second = backup(&mut repository, &fs_source(&source), &options()).unwrap();

    // Corrupt the newest snapshot so it fails to unseal.
    store
        .objects
        .lock()
        .unwrap()
        .get_mut(&second.key)
        .unwrap()
        .0[0] ^= 0xff;

    let newest = repository.newest_snapshot().unwrap().unwrap();
    assert_eq!(newest.0, first.key);

    // Next backup recovers by comparing against the newest valid snapshot.
    fs::write(source.join("c.txt"), "gamma").unwrap();
    let third = backup(&mut repository, &fs_source(&source), &options()).unwrap();
    assert_eq!(third.snapshot.parent.as_deref(), Some(first.key.as_str()));

    // A storage outage (e.g. S3 503 or unmounted repo without `config`) is never treated as damage.
    assert!(repository
        .assert_damage(Error::S3 {
            message: "ServiceUnavailable".into(),
            status: Some(503),
            code: Some("ServiceUnavailable".into()),
        })
        .is_err());
    assert!(repository
        .assert_damage(Error::S3 {
            message: "NoSuchBucket".into(),
            status: Some(404),
            code: Some("NoSuchBucket".into()),
        })
        .is_err());
    assert!(repository
        .assert_damage(Error::S3 {
            message: "NoSuchKey".into(),
            status: Some(404),
            code: Some("NoSuchKey".into()),
        })
        .is_ok());

    store.delete("config").unwrap();
    assert!(repository
        .assert_damage(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "unmounted",
        )))
        .is_err());
}

#[test]
fn backup_reports_unread_paths_as_lost_when_a_newer_snapshot_was_skipped() {
    struct UnreadableOverlay {
        entries: Vec<SourceEntry>,
        unreadable: Vec<String>,
        contents: std::collections::HashMap<String, Vec<u8>>,
    }
    impl Source for UnreadableOverlay {
        fn list(&self, path: &[String]) -> io::Result<Vec<SourceEntry>> {
            assert!(path.is_empty());
            Ok(self.entries.clone())
        }
        fn read<'a>(&'a self, path: &[String]) -> io::Result<Box<dyn io::Read + 'a>> {
            let name = path.last().unwrap();
            if self.unreadable.iter().any(|item| item == name) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"));
            }
            Ok(Box::new(self.contents[name].as_slice()))
        }
    }
    let file_entry = |name: &str, data: &[u8]| SourceEntry {
        name: name.into(),
        kind: EntryType::File,
        mode: 0o644,
        uid: 0,
        gid: 0,
        mtime: 1_700_000_000_000,
        size: data.len() as u64,
        target: None,
        unreadable: None,
        key: None,
    };

    // Empty history stays distinct: an unreadable file on the first backup is not reported as lost.
    let empty_store = Arc::new(MemoryStore::new());
    let mut empty_repo = Repository::init(empty_store, &ROOT_KEY, None, None).unwrap();
    let first_only = UnreadableOverlay {
        entries: vec![file_entry("only.txt", b"first")],
        unreadable: vec!["only.txt".into()],
        contents: std::collections::HashMap::new(),
    };
    let empty_result = backup(&mut empty_repo, &first_only, &options()).unwrap();
    assert!(empty_result.lost.is_empty());

    // Snapshot A holds `a.txt`; snapshot B adds `b.txt` and updates `a.txt`, then B is corrupted.
    let store = Arc::new(MemoryStore::new());
    let mut repository = Repository::init(store.clone(), &ROOT_KEY, None, None).unwrap();
    let snap_a = UnreadableOverlay {
        entries: vec![file_entry("a.txt", b"v1")],
        unreadable: vec![],
        contents: [("a.txt".into(), b"v1".to_vec())].into_iter().collect(),
    };
    let first = backup(&mut repository, &snap_a, &options()).unwrap();
    let snap_b = UnreadableOverlay {
        entries: vec![
            file_entry("a.txt", b"v2-updated"),
            file_entry("b.txt", b"from-b"),
        ],
        unreadable: vec![],
        contents: [
            ("a.txt".into(), b"v2-updated".to_vec()),
            ("b.txt".into(), b"from-b".to_vec()),
        ]
        .into_iter()
        .collect(),
    };
    let second = backup(&mut repository, &snap_b, &options()).unwrap();
    store
        .objects
        .lock()
        .unwrap()
        .get_mut(&second.key)
        .unwrap()
        .0[0] ^= 0xff;

    // On the next backup, both `a.txt` (modified mtime/size vs A) and `b.txt` (absent from A) are unreadable.
    let snap_c = UnreadableOverlay {
        entries: vec![
            file_entry("a.txt", b"v2-updated"),
            file_entry("b.txt", b"from-b"),
        ],
        unreadable: vec!["a.txt".into(), "b.txt".into()],
        contents: std::collections::HashMap::new(),
    };
    let third = backup(&mut repository, &snap_c, &options()).unwrap();
    assert_eq!(third.snapshot.parent.as_deref(), Some(first.key.as_str()));
    assert_eq!(third.lost, vec![vec!["a.txt"], vec!["b.txt"]]);
}

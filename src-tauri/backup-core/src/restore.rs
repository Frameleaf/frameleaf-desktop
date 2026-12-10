use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::repository::{Repository, Snapshot};
use crate::tree::{file_chunks, read_tree, safe_name, Entry, EntryType};
use crate::{invalid, Result};

fn stamp(milliseconds: i64) -> SystemTime {
    if milliseconds >= 0 {
        UNIX_EPOCH + Duration::from_millis(milliseconds as u64)
    } else {
        UNIX_EPOCH - Duration::from_millis(milliseconds.unsigned_abs())
    }
}

fn top(snapshot: &Snapshot) -> Entry {
    let mtime = time::OffsetDateTime::parse(
        &snapshot.time,
        &time::format_description::well_known::Rfc3339,
    )
    .map(|time| (time.unix_timestamp_nanos() / 1_000_000) as i64)
    .unwrap_or(0);
    Entry {
        name: String::new(),
        kind: EntryType::Dir,
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime,
        key: None,
        size: 0,
        target: None,
        chunks: None,
        lists: None,
        files: None,
        tree: Some(snapshot.tree.clone()),
    }
}

/// Finds one file or folder in a snapshot. An empty path is the top.
pub fn find(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
) -> Result<Option<Entry>> {
    let mut found = top(snapshot);
    for name in path {
        if !safe_name(name) {
            return Err(invalid(
                "This backup holds a name that cannot be restored safely",
            ));
        }
        let Some(tree) = found
            .tree
            .as_deref()
            .filter(|_| found.kind == EntryType::Dir)
        else {
            return Ok(None);
        };
        match read_tree(repository, tree)?
            .into_iter()
            .find(|entry| &entry.name == name)
        {
            Some(next) => found = next,
            None => return Ok(None),
        }
    }
    Ok(Some(found))
}

/// What a folder held in a snapshot. Reads only that folder, so browsing a huge backup stays quick.
pub fn list_folder(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
) -> Result<Vec<Entry>> {
    match find(repository, snapshot, path)? {
        Some(Entry {
            kind: EntryType::Dir,
            tree: Some(tree),
            ..
        }) => read_tree(repository, &tree),
        _ => Err(invalid("No such folder in this backup")),
    }
}

/// A file's content as stored, chunk by chunk.
pub fn read_file<'a>(
    repository: &'a Repository,
    entry: &Entry,
) -> Result<impl Iterator<Item = Result<Vec<u8>>> + 'a> {
    Ok(file_chunks(repository, entry)?
        .into_iter()
        .map(move |id| repository.read_blob(&id)))
}

#[derive(Debug, Default)]
pub struct RestoreResult {
    pub files: u64,
    pub bytes: u64,
    /// What was already there and was renamed out of the way. Nothing is ever deleted.
    pub moved_aside: Vec<(PathBuf, PathBuf)>,
    /// Links that could not be made here (Windows asks for a permission most people don't have). What
    /// was in their place is untouched, and everything else is restored.
    pub links: Vec<PathBuf>,
    /// What else could not be put back, and where it would be: a name this system can't have, a file in use, a
    /// damaged one. What was in its place is untouched, and everything else is restored.
    pub failed: Vec<PathBuf>,
}

impl RestoreResult {
    pub fn add(&mut self, more: RestoreResult) {
        self.files += more.files;
        self.bytes += more.bytes;
        self.moved_aside.extend(more.moved_aside);
        self.links.extend(more.links);
        self.failed.extend(more.failed);
    }
}

#[cfg(unix)]
fn chmod(place: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(place, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn chmod(place: &Path, mode: u32) -> std::io::Result<()> {
    // Windows keeps one bit: read-only.
    let mut permissions = fs::metadata(place)?.permissions();
    permissions.set_readonly(mode & 0o222 == 0);
    fs::set_permissions(place, permissions)
}

/// Ownership needs root; a restore by an ordinary user keeps the files and skips it.
fn own(place: &Path, entry: &Entry) {
    #[cfg(unix)]
    let _ = std::os::unix::fs::chown(place, Some(entry.uid), Some(entry.gid));
    #[cfg(not(unix))]
    let _ = (place, entry);
}

fn set_times(file: &File, mtime: i64) -> std::io::Result<()> {
    let at = stamp(mtime);
    file.set_times(FileTimes::new().set_accessed(at).set_modified(at))
}

/// What is being put back has this name, and a number, until it is whole.
pub const RESTORING: &str = ".frameleaf-restore-";

/// A name this system keeps as it is written. Windows drops a dot or space at the end, reserves
/// DOS device names, and rejects control characters and certain punctuation.
fn fits(name: &str) -> bool {
    if !cfg!(windows) {
        return true;
    }
    if name.ends_with(['.', ' '])
        || name
            .bytes()
            .any(|b| b <= 0x1f || matches!(b, b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    !matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Removes what an earlier try that was cut short left in `folder`.
fn tidy(folder: &Path) {
    for item in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = item.file_name();
        let left = name.to_string_lossy();
        let left = left.strip_prefix(RESTORING);
        if left.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
            let _ = fs::remove_file(item.path());
        }
    }
}

/// A free name in the same folder.
fn beside(place: &Path) -> PathBuf {
    (1..)
        .map(|n| place.with_file_name(format!("{RESTORING}{n}")))
        .find(|name| fs::symlink_metadata(name).is_err())
        .expect("a free name")
}

#[cfg(unix)]
fn link(target: &Path, _place: &Path, made: &Path, _entry: &Entry) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, made)
}

/// Windows has a kind of link for folders and another for files. What the target is here says which;
/// without one, a backup made on Windows (it has no owners) notes a folder's with a folder's mode.
#[cfg(windows)]
fn link(target: &Path, place: &Path, made: &Path, entry: &Entry) -> std::io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    let noted = (entry.uid, entry.gid, entry.mode) == (0, 0, 0o755);
    let here = place
        .parent()
        .and_then(|at| fs::metadata(at.join(target)).ok());
    if here.map_or(noted, |target| target.is_dir()) {
        symlink_dir(target, made)
    } else {
        symlink_file(target, made)
    }
}

struct Restorer<'a> {
    repository: &'a Repository,
    aside: &'a dyn Fn(&Path) -> PathBuf,
    /// A file that is already here as it was then is left.
    again: bool,
    result: RestoreResult,
}

/// Whether the file at `place` is as `entry` was: what a backup itself takes for unchanged.
fn same_file(entry: &Entry, place: &Path) -> bool {
    fs::symlink_metadata(place).is_ok_and(|info| {
        info.is_file()
            && info.len() == entry.size
            && info.modified().is_ok_and(|at| at == stamp(entry.mtime))
    })
}

impl Restorer<'_> {
    fn clear(&mut self, place: &Path) -> Result<()> {
        if fs::symlink_metadata(place).is_ok() {
            // Never onto something moved aside earlier: a taken name gets a number until one is free.
            let wanted = (self.aside)(place);
            let mut to = wanted.clone();
            let mut attempt = 2;
            while fs::symlink_metadata(&to).is_ok() {
                to = PathBuf::from(format!("{}-{attempt}", wanted.display()));
                attempt += 1;
            }
            fs::rename(place, &to)?;
            self.result.moved_aside.push((place.to_path_buf(), to));
        }
        Ok(())
    }

    /// Puts what was made beside its place there. Should that fail, what was there goes back.
    fn swap(&mut self, made: &Path, place: &Path) -> Result<()> {
        let aside = self.result.moved_aside.len();
        self.clear(place)?;
        fs::rename(made, place).inspect_err(|_| {
            if self.result.moved_aside.len() > aside {
                if let Some((from, to)) = self.result.moved_aside.pop() {
                    if fs::rename(&to, &from).is_err() {
                        self.result.moved_aside.push((from, to));
                    }
                }
            }
        })?;
        Ok(())
    }

    fn put(&mut self, entry: &Entry, place: &Path) -> Result<()> {
        match entry.kind {
            EntryType::Dir => {
                let existing = fs::symlink_metadata(place).ok();
                if existing.as_ref().is_some_and(|info| !info.is_dir()) {
                    self.clear(place)?;
                }
                let made = !existing.as_ref().is_some_and(|info| info.is_dir());
                if made {
                    // Made writable for the one restoring, whatever its stored mode, so a read-only folder can be
                    // filled. Set after it is made: the mode given to mkdir is cut down by the umask, chmod's is not.
                    fs::create_dir(place)?;
                    chmod(place, 0o700)?;
                }
                if self.again {
                    tidy(place);
                }
                if let Some(tree) = &entry.tree {
                    for child in read_tree(self.repository, tree)? {
                        if !safe_name(&child.name) {
                            self.result.failed.push(place.to_path_buf());
                            continue;
                        }
                        let at = place.join(&child.name);
                        if !fits(&child.name) {
                            self.result.failed.push(at);
                            continue;
                        }
                        if let Err(error) = self.put(&child, &at) {
                            if error.ends_restore() {
                                if made {
                                    let _ = chmod(place, entry.mode & !0o6000);
                                }
                                return Err(error);
                            }
                            self.result.failed.push(at);
                        }
                    }
                }
                own(place, entry);
                if made {
                    let _ = chmod(place, entry.mode & !0o6000);
                }
                if let Ok(folder) = File::open(place) {
                    let _ = set_times(&folder, entry.mtime);
                }
            }
            EntryType::Symlink => {
                let target = Path::new(entry.target.as_deref().unwrap_or(""));
                // A link that already leads there needs nothing.
                if fs::read_link(place).is_ok_and(|existing| existing == target) {
                    return Ok(());
                }
                // Made beside its place first: only a link that can be made moves anything aside.
                let made = beside(place);
                if link(target, place, &made, entry).is_err() {
                    self.result.links.push(place.to_path_buf());
                    return Ok(());
                }
                self.swap(&made, place).inspect_err(|_| {
                    // Windows removes a folder's link as a folder.
                    drop(fs::remove_file(&made).or_else(|_| fs::remove_dir(&made)))
                })?;
            }
            EntryType::File => {
                if self.again && same_file(entry, place) {
                    return Ok(());
                }
                // Written beside its place first: only a whole file moves anything aside.
                let made = beside(place);
                let write = || -> Result<u64> {
                    let mut options = OpenOptions::new();
                    options.write(true).create_new(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                    let mut file = options.open(&made)?;
                    let mut bytes = 0;
                    for chunk in read_file(self.repository, entry)? {
                        let chunk = chunk?;
                        file.write_all(&chunk)?;
                        bytes += chunk.len() as u64;
                    }
                    own(&made, entry);
                    set_times(&file, entry.mtime)?;
                    // On disk before it takes its place: a power cut must not leave a file of the
                    // right size and date with nothing in it, which a second restore would keep.
                    file.sync_all()?;
                    Ok(bytes)
                };
                let wrote = write();
                let put = wrote.and_then(|bytes| {
                    self.swap(&made, place)?;
                    Ok(bytes)
                });
                self.result.bytes += put.inspect_err(|_| drop(fs::remove_file(&made)))?;
                self.result.files += 1;
                // Set outright, after ownership and times: strip setuid/setgid bits, and do not
                // treat an unsupported chmod (e.g. exFAT/SMB) as a failed restore after swap.
                let _ = chmod(place, entry.mode & !0o6000);
            }
        }
        Ok(())
    }
}

/// Puts one file, one folder or everything (an empty path) from a snapshot into `target`. A folder that
/// exists is filled in; a file or link in the way is moved aside first (by default to
/// `<name>.before-restore-<time>`).
pub fn restore(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
    target: &Path,
    aside: Option<&dyn Fn(&Path) -> PathBuf>,
) -> Result<RestoreResult> {
    restore_to(repository, snapshot, path, target, aside, false, false)
}

/// As `restore`, and what an earlier try put back is left as it is.
pub fn restore_again(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
    target: &Path,
    aside: Option<&dyn Fn(&Path) -> PathBuf>,
) -> Result<RestoreResult> {
    restore_to(repository, snapshot, path, target, aside, true, false)
}

/// Puts the contents of a snapshot folder directly into `target` in a single pass.
pub fn restore_contents(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
    target: &Path,
    aside: Option<&dyn Fn(&Path) -> PathBuf>,
    again: bool,
) -> Result<RestoreResult> {
    restore_to(repository, snapshot, path, target, aside, again, true)
}

fn restore_to(
    repository: &Repository,
    snapshot: &Snapshot,
    path: &[String],
    target: &Path,
    aside: Option<&dyn Fn(&Path) -> PathBuf>,
    again: bool,
    into_target: bool,
) -> Result<RestoreResult> {
    for segment in path {
        if !safe_name(segment) {
            return Err(invalid(
                "This backup holds a name that cannot be restored safely",
            ));
        }
    }
    let started = crate::iso(time::OffsetDateTime::now_utc()).replace([':', '.'], "-");
    let default_aside = move |existing: &Path| {
        PathBuf::from(format!("{}.before-restore-{started}", existing.display()))
    };
    let start = find(repository, snapshot, path)?
        .ok_or_else(|| invalid("No such file or folder in this backup"))?;
    if !path.is_empty() && (!safe_name(&start.name) || (!into_target && !fits(&start.name))) {
        return Err(invalid(
            "This backup holds a name that cannot be restored safely",
        ));
    }
    // A destination made here is made usable by the one restoring, whatever the umask. Its missing folders
    // are made one at a time for that reason.
    let absolute = std::path::absolute(target)?;
    let mut missing = Vec::new();
    let mut at = absolute.as_path();
    while fs::symlink_metadata(at).is_err() {
        missing.push(at.to_path_buf());
        match at.parent() {
            Some(parent) => at = parent,
            None => break,
        }
    }
    if into_target && missing.is_empty() {
        // User-configured original-place roots may be symlinks to real folders; follow only the root.
        if !fs::metadata(at).is_ok_and(|info| info.is_dir()) {
            return Err(invalid("The restore destination is not a folder"));
        }
    } else if let Ok(info) = fs::symlink_metadata(at) {
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(invalid("The restore destination is not a folder"));
        }
    }
    for folder in missing.iter().rev() {
        fs::create_dir(folder)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            chmod(
                folder,
                (fs::metadata(folder)?.permissions().mode() & 0o7777) | 0o700,
            )?;
        }
    }
    let mut restorer = Restorer {
        repository,
        aside: aside.unwrap_or(&default_aside),
        again,
        result: RestoreResult::default(),
    };
    if into_target && start.kind == EntryType::Dir {
        // Restore only the children into `target` without applying synthetic container metadata
        // (such as `mtime=0`, `uid=0`, `gid=0`) to the user's real destination directory.
        if again {
            tidy(target);
        }
        if let Some(tree) = &start.tree {
            for child in read_tree(repository, tree)? {
                if !safe_name(&child.name) {
                    restorer.result.failed.push(target.to_path_buf());
                    continue;
                }
                let at = target.join(&child.name);
                if !fits(&child.name) {
                    restorer.result.failed.push(at);
                    continue;
                }
                if let Err(error) = restorer.put(&child, &at) {
                    if error.ends_restore() {
                        return Err(error);
                    }
                    restorer.result.failed.push(at);
                }
            }
        }
    } else {
        // Everything goes straight into `target`; otherwise one file or folder keeps its own name inside it.
        let place = if path.is_empty() || into_target {
            target.to_path_buf()
        } else {
            target.join(&start.name)
        };
        restorer.put(&start, &place)?;
    }
    Ok(restorer.result)
}

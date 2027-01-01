use reqwest::{
    header::{HeaderValue, CONTENT_RANGE, ETAG, IF_RANGE, LAST_MODIFIED, RANGE},
    Client,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime},
};

pub(crate) fn check_cancel(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Acquire) {
        Err("worker_setup_cancelled".into())
    } else {
        Ok(())
    }
}
pub(crate) fn verify_file(
    path: &Path,
    bytes: u64,
    sha256: &str,
    cancel: &AtomicBool,
) -> Result<(), String> {
    crate::native_runtime::absolute_directory(path.parent().ok_or("model_path_invalid")?)?;
    // Links are followed: a model reached through a symlink or junction is still the model.
    // Type and size are read from the opened file, so they describe the bytes that are hashed.
    let mut file = fs::File::open(path).map_err(|_| "model_file_unavailable")?;
    let meta = file.metadata().map_err(|_| "model_file_unavailable")?;
    if !meta.is_file() || meta.len() != bytes {
        return Err("model_file_changed".into());
    }
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buffer = [0; 65536];
    loop {
        check_cancel(cancel)?;
        let read = file
            .read(&mut buffer)
            .map_err(|_| "model_file_unavailable")?;
        if read == 0 {
            break;
        }
        count += read as u64;
        if count > bytes {
            return Err("model_file_changed".into());
        }
        hash.update(&buffer[..read]);
    }
    if count != bytes || format!("{:x}", hash.finalize()) != sha256 {
        return Err("model_file_changed".into());
    }
    Ok(())
}
/// A model file already in place: a plain file of its listed size. Its bytes were hashed when it
/// was downloaded (`verify_file`); a launch does not read them again (owner, 2026-11-23).
pub(crate) fn check_file(path: &Path, bytes: u64) -> Result<(), String> {
    crate::native_runtime::absolute_directory(path.parent().ok_or("model_path_invalid")?)?;
    let meta = fs::metadata(path).map_err(|_| "model_file_unavailable")?;
    if !meta.is_file() || meta.len() != bytes {
        return Err("model_file_changed".into());
    }
    Ok(())
}
fn partial_path(path: &Path, sha256: &str) -> PathBuf {
    path.with_file_name(format!(".download-{sha256}"))
}
/// Open the kept partial for appending, or create it, and report how much it already holds.
fn open_partial(partial: &Path) -> Result<(fs::File, u64), String> {
    // A partial that is a link is replaced by a fresh file: the download never writes through it.
    if fs::symlink_metadata(partial).is_ok_and(|meta| meta.file_type().is_symlink()) {
        fs::remove_file(partial).map_err(|_| "model_partial_invalid")?;
    }
    let existing = match fs::metadata(partial) {
        Ok(meta) if !meta.is_file() => return Err("model_partial_invalid".into()),
        Ok(meta) => Some(meta),
        Err(_) => None,
    };
    // Appending to a partial that shares its data with another name would write through to it.
    #[cfg(unix)]
    let existing = match existing {
        Some(meta) if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 => {
            fs::remove_file(partial).map_err(|_| "model_partial_invalid")?;
            None
        }
        existing => existing,
    };
    let existing = existing.map(|meta| meta.len());
    let mut options = OpenOptions::new();
    // Not append mode: Windows refuses to truncate through an append-only handle.
    options.write(true).create_new(existing.is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options
        .open(partial)
        .map_err(|_| "model_file_create_failed")?;
    file.seek(SeekFrom::End(0))
        .map_err(|_| "model_file_create_failed")?;
    Ok((file, existing.unwrap_or(0)))
}
/// Empty the partial and write from its start again.
fn truncate(mut file: &fs::File) -> std::io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0)).map(|_| ())
}
fn write_pinned(path: &Path, bytes: &[u8], cancel: &AtomicBool) -> Result<(), String> {
    check_cancel(cancel)?;
    let digest = format!("{:x}", Sha256::digest(bytes));
    if fs::symlink_metadata(path).is_ok() {
        return verify_file(path, bytes.len() as u64, &digest, cancel);
    }
    let temporary = partial_path(path, &digest);
    if let Ok(meta) = fs::symlink_metadata(&temporary) {
        if meta.is_dir() {
            return Err("model_partial_invalid".into());
        }
        fs::remove_file(&temporary).map_err(|_| "model_partial_invalid")?;
    }
    let (mut file, _) = open_partial(&temporary)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| "model_file_write_failed".to_string())
        .and_then(|()| {
            fs::hard_link(&temporary, path).map_err(|_| "model_file_publish_failed".into())
        });
    let _ = fs::remove_file(&temporary);
    written
}

/// Time allowed to connect and receive response headers.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest silence tolerated between body chunks before the attempt is resumed.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// The shared client carries a 30 s whole-request timeout and reqwest only lets a request replace
/// it, not remove it. No real download reaches this ceiling; stalls end at `STALL_TIMEOUT`.
const ATTEMPT_CEILING: Duration = Duration::from_secs(24 * 60 * 60);
const ATTEMPTS: u32 = 5;

fn backoff(attempt: u32) -> Duration {
    if cfg!(test) {
        Duration::from_millis(10)
    } else {
        Duration::from_secs(1 << attempt.min(4))
    }
}
enum Halt {
    /// Transient: the partial is kept and the next attempt resumes from it.
    Retry(&'static str),
    Fatal(String),
}
fn validator(response: &reqwest::Response) -> Option<HeaderValue> {
    let headers = response.headers();
    headers
        .get(ETAG)
        .filter(|tag| !tag.as_bytes().starts_with(b"W/"))
        .or_else(|| headers.get(LAST_MODIFIED))
        .cloned()
}
/// `(first byte, complete length)` of a `206` response.
fn content_range(response: &reqwest::Response) -> Option<(u64, u64)> {
    let value = response.headers().get(CONTENT_RANGE)?.to_str().ok()?;
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    Some((range.split_once('-')?.0.parse().ok()?, total.parse().ok()?))
}
fn restart(file: &fs::File, offset: &mut u64) -> Result<(), Halt> {
    truncate(file).map_err(|_| Halt::Fatal("model_file_write_failed".into()))?;
    *offset = 0;
    Ok(())
}
/// One request: continue the partial from `offset` with `Range`, or start over when the host
/// answers with the whole object or a different one.
#[allow(clippy::too_many_arguments)]
async fn fetch(
    client: &Client,
    url: &str,
    file: &mut fs::File,
    offset: &mut u64,
    known: &mut Option<HeaderValue>,
    bytes: u64,
    cancel: &AtomicBool,
    progress: &impl Fn(u64),
) -> Result<(), Halt> {
    use reqwest::StatusCode;
    let mut request = client.get(url).timeout(ATTEMPT_CEILING);
    if *offset > 0 {
        request = request.header(RANGE, format!("bytes={offset}-"));
        if let Some(known) = known.as_ref() {
            request = request.header(IF_RANGE, known);
        }
    }
    let Ok(Ok(mut response)) = tokio::time::timeout(RESPONSE_TIMEOUT, request.send()).await else {
        return Err(Halt::Retry("model_download_unavailable"));
    };
    let current = validator(&response);
    match response.status() {
        StatusCode::OK => {
            if response.content_length().is_some_and(|size| size != bytes) {
                return Err(Halt::Fatal("model_download_invalid".into()));
            }
            // The host ignored Range or the object changed: this body is the whole file.
            if *offset > 0 {
                restart(file, offset)?;
            }
        }
        StatusCode::PARTIAL_CONTENT if *offset > 0 => {
            let same = known.is_none() || current.is_none() || *known == current;
            if content_range(&response) != Some((*offset, bytes)) || !same {
                restart(file, offset)?;
                *known = None;
                return Err(Halt::Retry("model_download_interrupted"));
            }
        }
        StatusCode::RANGE_NOT_SATISFIABLE if *offset > 0 => {
            restart(file, offset)?;
            *known = None;
            return Err(Halt::Retry("model_download_interrupted"));
        }
        status
            if status.is_server_error()
                || matches!(
                    status,
                    StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                ) =>
        {
            return Err(Halt::Retry("model_download_unavailable"));
        }
        _ => return Err(Halt::Fatal("model_download_invalid".into())),
    }
    *known = current;
    progress(*offset);
    let mut reported_percent = offset.saturating_mul(100) / bytes.max(1);
    loop {
        let chunk = match tokio::time::timeout(STALL_TIMEOUT, response.chunk()).await {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            _ => return Err(Halt::Retry("model_download_interrupted")),
        };
        check_cancel(cancel).map_err(Halt::Fatal)?;
        let count = offset
            .checked_add(chunk.len() as u64)
            .filter(|count| *count <= bytes)
            .ok_or_else(|| Halt::Fatal("model_download_invalid".into()))?;
        file.write_all(&chunk)
            .map_err(|_| Halt::Fatal("model_file_write_failed".into()))?;
        *offset = count;
        let percent = count.saturating_mul(100) / bytes.max(1);
        if percent > reported_percent {
            reported_percent = percent;
            progress(count);
        }
    }
    if *offset != bytes {
        return Err(Halt::Retry("model_download_interrupted"));
    }
    file.sync_all()
        .map_err(|_| Halt::Fatal("model_file_write_failed".into()))
}
/// Fill the partial until it passes the catalogue size and SHA-256 check. Transient failures
/// resume it with bounded, backed-off retries; a partial that fails the check is fetched again
/// from the start once.
async fn download(
    client: &Client,
    url: &str,
    partial: &Path,
    bytes: u64,
    sha256: &str,
    cancel: &AtomicBool,
    progress: &impl Fn(u64),
) -> Result<(), String> {
    let (mut file, mut offset) = open_partial(partial)?;
    let mut known = None;
    let mut refetched = false;
    let mut failure = "model_download_unavailable";
    if offset > bytes {
        truncate(&file).map_err(|_| "model_file_write_failed")?;
        offset = 0;
    }
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(backoff(attempt)).await;
        }
        check_cancel(cancel)?;
        if offset < bytes {
            match fetch(
                client,
                url,
                &mut file,
                &mut offset,
                &mut known,
                bytes,
                cancel,
                progress,
            )
            .await
            {
                Ok(()) => {}
                Err(Halt::Retry(code)) => {
                    failure = code;
                    continue;
                }
                Err(Halt::Fatal(code)) => return Err(code),
            }
        }
        let verified = if cancel.load(Ordering::Acquire) {
            Err("worker_setup_cancelled".to_owned())
        } else {
            let partial_path = partial.to_path_buf();
            let expected_sha = sha256.to_owned();
            let blocking_cancel = std::sync::Arc::new(AtomicBool::new(false));
            let verify_cancel = blocking_cancel.clone();
            let mut handle = tauri::async_runtime::spawn_blocking(move || {
                verify_file(&partial_path, bytes, &expected_sha, &verify_cancel)
            });
            loop {
                tokio::select! {
                    res = &mut handle => {
                        break res.map_err(|_| "model_file_unavailable".to_owned())?;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {
                        if cancel.load(Ordering::Acquire) {
                            blocking_cancel.store(true, Ordering::Release);
                        }
                    }
                }
            }
        };
        match verified {
            Err(code) if code == "model_file_changed" => {
                if refetched {
                    return Err("model_download_hash_mismatch".into());
                }
                refetched = true;
                truncate(&file).map_err(|_| "model_file_write_failed")?;
                offset = 0;
                known = None;
            }
            result => return result,
        }
    }
    Err(failure.into())
}

#[cfg(test)]
pub(crate) async fn acquire_file(
    client: &Client,
    url: &str,
    path: &Path,
    bytes: u64,
    sha256: &str,
    cancel: &AtomicBool,
) -> Result<(), String> {
    acquire_file_with_progress(client, url, path, bytes, sha256, cancel, |_| {}).await
}

pub(crate) async fn acquire_file_with_progress(
    client: &Client,
    url: &str,
    path: &Path,
    bytes: u64,
    sha256: &str,
    cancel: &AtomicBool,
    progress: impl Fn(u64),
) -> Result<(), String> {
    check_cancel(cancel)?;
    crate::native_runtime::absolute_directory(path.parent().ok_or("model_path_invalid")?)?;
    let partial = partial_path(path, sha256);
    if fs::symlink_metadata(path).is_ok() {
        // Published only by hard link after passing `verify_file`: checked once, on arrival.
        check_file(path, bytes)?;
        // A crash right after publication leaves the partial linked beside the model.
        let _ = fs::remove_file(&partial);
        return Ok(());
    }
    let result = download(client, url, &partial, bytes, sha256, cancel, &progress)
        .await
        // Hard-link publication cannot overwrite a cache another process already published.
        .and_then(|()| {
            fs::hard_link(&partial, path).map_err(|_| "model_file_publish_failed".into())
        });
    // Only an interrupted transfer is worth resuming; everything else starts clean next time.
    let resumable = matches!(
        result.as_ref().map_err(String::as_str),
        Err("model_download_unavailable" | "model_download_interrupted" | "worker_setup_cancelled")
    ) && fs::symlink_metadata(&partial).is_ok_and(|meta| meta.len() > 0);
    if !resumable {
        let _ = fs::remove_file(&partial);
    }
    result
}

/// Delete one `(revision_dir, task, model)` cache directory without disturbing sibling task or
/// model directories that share the same snapshot revision. Prunes empty parent dirs.
fn remove_cache_entry(
    root: &Path,
    revision_dir: &str,
    task: &str,
    model: &str,
) -> Result<(), String> {
    let failed = || "model_cache_remove_failed".to_string();
    crate::native_runtime::absolute_directory(root)?;
    if !valid_single_segment(revision_dir)
        || !valid_single_segment(task)
        || !valid_single_segment(model)
    {
        return Err(failed());
    }
    let rev_path = root.join(revision_dir);
    let Ok(rev_meta) = fs::symlink_metadata(&rev_path) else {
        return Ok(());
    };
    if !rev_meta.is_dir() {
        return remove_contained(root, revision_dir);
    }
    let task_path = rev_path.join(task);
    let Ok(task_meta) = fs::symlink_metadata(&task_path) else {
        return Ok(());
    };
    if task_meta.file_type().is_symlink() {
        return Err(failed());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if task_meta.file_attributes() & 0x400 != 0 {
            return Err(failed());
        }
    }
    if task_meta.is_dir() {
        remove_contained(&task_path, model)?;
        let _ = fs::remove_dir(&task_path);
    } else {
        remove_contained(&rev_path, task)?;
    }
    let _ = fs::remove_dir(&rev_path);
    Ok(())
}

fn valid_single_segment(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// Delete one direct child of the cache root. Links are never followed or removed, and the
/// resolved path must still be a child of the resolved root.
pub(crate) fn remove_contained(root: &Path, name: &str) -> Result<(), String> {
    use std::path::Component;
    let failed = || "model_cache_remove_failed".to_string();
    crate::native_runtime::absolute_directory(root)?;
    let mut parts = Path::new(name).components();
    if !matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(failed());
    }
    let path = root.join(name);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(failed());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(failed());
        }
    }
    let resolved_root = root.canonicalize().map_err(|_| failed())?;
    let resolved = path.canonicalize().map_err(|_| failed())?;
    if resolved.parent() != Some(&resolved_root) {
        return Err(failed());
    }
    if meta.is_dir() {
        fs::remove_dir_all(&path)
    } else {
        fs::remove_file(&path)
    }
    .map_err(|_| failed())
}
fn newest_change(path: &Path) -> Option<SystemTime> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mut newest = meta.modified().ok()?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).ok()? {
            newest = newest.max(newest_change(&entry.ok()?.path())?);
        }
    }
    Some(newest)
}
const STAGING_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Reclaim disk once the current selection has qualified: published revisions the selection no
/// longer references, and staging nothing has touched for a week. Only recognised entries that
/// are direct children of `root` are removed; anything unreadable or unexpected is left alone.
pub(crate) fn prune(
    root: &Path,
    referenced: &std::collections::BTreeSet<String>,
    now: SystemTime,
) -> Result<(), String> {
    crate::native_runtime::absolute_directory(root)?;
    for entry in fs::read_dir(root).map_err(|_| "model_cache_remove_failed")? {
        let Ok(entry) = entry else { continue };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let stale = if name.starts_with(".staging-") {
            untouched_for_retention(&entry.path(), now)
        } else {
            hex_name(&name, 40) && !referenced.contains(&name)
        };
        if stale {
            let _ = remove_contained(root, &name);
        }
    }
    Ok(())
}

fn untouched_for_retention(path: &Path, now: SystemTime) -> bool {
    newest_change(path)
        .and_then(|newest| now.duration_since(newest).ok())
        .is_some_and(|age| age > STAGING_RETENTION)
}
fn hex_name(name: &str, length: usize) -> bool {
    name.len() == length && name.bytes().all(|b| b.is_ascii_hexdigit())
}
/// Whether a process still owns this inference scratch: `Some(true)` while its owner holds the
/// lock, `Some(false)` once the lock is free, `None` when that cannot be told.
fn scratch_in_use(scratch: &Path) -> Option<bool> {
    let owner = scratch.join(crate::native_runtime::SCRATCH_OWNER);
    let meta = match fs::symlink_metadata(&owner) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(true),
    };
    if !meta.is_file() {
        return Some(true);
    }
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&owner) else {
        return Some(true);
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Some(false)
        }
        Err(_) => Some(true),
    }
}
/// Remove inference scratch no running worker owns. A scratch whose owner lock is held is never
/// touched; one without an owner record (written by an earlier version, or unreadable) is only
/// removed once nothing in it has changed for a week.
pub(crate) fn prune_scratch(root: &Path, now: SystemTime) -> Result<(), String> {
    crate::native_runtime::absolute_directory(root)?;
    for entry in fs::read_dir(root).map_err(|_| "model_cache_remove_failed")? {
        let Ok(entry) = entry else { continue };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_dir())
            || name
                .strip_prefix("inference-")
                .is_none_or(|id| uuid::Uuid::parse_str(id).is_err())
        {
            continue;
        }
        let stale = match scratch_in_use(&entry.path()) {
            Some(true) => false,
            Some(false) => true,
            None => untouched_for_retention(&entry.path(), now),
        };
        if stale {
            let _ = remove_contained(root, &name);
        }
    }
    Ok(())
}
/// Remove combined model sets other than the one the current selection runs from, and set
/// staging nothing has touched for a week. `active` is the directory `shared_cache` returned; a
/// selection served from a single model cache has no set of its own.
pub(crate) fn prune_model_sets(root: &Path, active: &Path, now: SystemTime) -> Result<(), String> {
    if fs::symlink_metadata(root).is_err() {
        return Ok(());
    }
    crate::native_runtime::absolute_directory(root)?;
    let active = active
        .parent()
        .filter(|parent| *parent == root)
        .and_then(|_| active.file_name());
    for entry in fs::read_dir(root).map_err(|_| "model_cache_remove_failed")? {
        let Ok(entry) = entry else { continue };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let stale = if name.starts_with(".composition-") {
            untouched_for_retention(&entry.path(), now)
        } else {
            hex_name(&name, 64) && active != Some(entry.file_name().as_os_str())
        };
        if stale {
            let _ = remove_contained(root, &name);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct CachePlan<'a> {
    pub task: &'a str,
    pub name: &'a str,
    pub revision: &'a str,
    pub hashes: &'a serde_json::Map<String, serde_json::Value>,
    pub sizes: &'a std::collections::BTreeMap<String, u64>,
}
#[derive(Debug, PartialEq)]
pub(crate) enum CacheProgress {
    Verified(u64),
    Download { received: u64, total: u64 },
}
/// The client for model downloads: anonymous, HTTPS only, through the redirect Hugging Face answers with for
/// its CDN. Every file is still checked against the catalogue's SHA-256 wherever it was served from.
pub(crate) fn client() -> Result<Client, String> {
    crate::transport::public_client_builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| "network_client_unavailable".into())
}
/// The upstream model cards (`README.md`) the catalogue pins. Frameleaf's Hugging Face repositories
/// carry Frameleaf's own cards instead, so for a runtime that hashes every cached file (`25b22c16`,
/// `35ba35dd`) Desktop writes the pinned card from these bytes, never from a download.
const MODEL_CARDS: &[&[u8]] = &[
    include_bytes!("../model-cards/clip.md"),
    include_bytes!("../model-cards/antelopev2.md"),
    include_bytes!("../model-cards/buffalo_m.md"),
    include_bytes!("../model-cards/buffalo_s.md"),
];
/// The card with exactly this size and SHA-256; any other card is refused.
fn model_card(sha256: &str, bytes: u64) -> Result<&'static [u8], String> {
    MODEL_CARDS
        .iter()
        .copied()
        .find(|card| card.len() as u64 == bytes && format!("{:x}", Sha256::digest(card)) == sha256)
        .ok_or_else(|| "model_download_invalid".into())
}
/// Frameleaf's own Hugging Face organisation, read anonymously (FL-1839).
const HUGGING_FACE: &str = "https://huggingface.co/frameleaf";
/// `(model, catalogue snapshot revision, Hugging Face commit)`. The catalogue pins the revisions
/// the models were first qualified at; Frameleaf's Hugging Face repositories hold the same model
/// files under their own commits. Files are fetched at that immutable commit, never at a branch,
/// and each is still checked against the catalogue's SHA-256. A catalogue revision missing here
/// is refused, never fetched from somewhere else.
const HUGGING_FACE_REVISIONS: &[(&str, &str, &str)] = &[
    (
        "ViT-B-16-SigLIP-384__webli",
        "77dda0dfc7afd494b918ec174cddca24854a73d1",
        "b1f7280d66de57c4899fba12e04d4a53556cd863",
    ),
    (
        "ViT-B-32__openai",
        "a857c8de2c07bbcfa6646adfcf31b798845afa1e",
        "f55d8eec1cdd158d82835b94379ed852a8f706b8",
    ),
    (
        "ViT-SO400M-16-SigLIP2-384__webli",
        "19baa26af70bd3639ca0ca17d1560cb8056dd983",
        "33f713835144fc1e605578c5c14712ddc9e34f58",
    ),
    (
        "PP-OCRv5_mobile",
        "be303f8b8cfb14da088d60b5e8ba6f3eafa4a823",
        "644109087ddbc4ce09614dffb5a46952eb912423",
    ),
    (
        "PP-OCRv5_server",
        "1892860981cc723ac039bcc7a1de1fd85b86d830",
        "842d5090ca9656d355f74800c6deac548fffafed",
    ),
    (
        "buffalo_l",
        "d09715916a0778919a770c343533641e250b8699",
        "86aefdd33aaca3b1620eb7a2689783a5c9b0e179",
    ),
    (
        "buffalo_m",
        "b95a1bc582b2e58f9555673bdcfd5e14e1fbdc61",
        "992eb3d14db3f2319efa2453960d29a197812a25",
    ),
    (
        "buffalo_s",
        "0ff1751885575e62e084dff70549ce24a11fa5dc",
        "b852f23a0aa07c05f751bafa0249938fa4a42766",
    ),
    (
        "antelopev2",
        "51ca7e153bccebdbae224779e23c9c243e2fec85",
        "71ba0500c05fe3565b89f5022d612279b3d56ec1",
    ),
    (
        "Qwen3.5-4B",
        "90ad97bb0b99e8ec58c6eb1a53d04baac0570482",
        "e146e7dca2fd5785b51aefb35b56afe369e05b2a",
    ),
    (
        "Qwen2.5-VL-7B-Instruct",
        "b58477fc3ac80fa7f38d5cabf30bd2cdc1d9444f",
        "512762b2652e922aa6ccc6272296af4a9d29c641",
    ),
    (
        "Qwen2.5-VL-7B-Instruct",
        "512762b2652e922aa6ccc6272296af4a9d29c641",
        "512762b2652e922aa6ccc6272296af4a9d29c641",
    ),
    (
        "Qwen2.5-VL-3B-Instruct",
        "2e2a48bd10ffed252fe8ad38fad0e844ce26874b",
        "2e2a48bd10ffed252fe8ad38fad0e844ce26874b",
    ),
    (
        "Qwen2.5-VL-32B-Instruct",
        "5d83e2d261e4edeaf6da5f29c18e1afe575cbf02",
        "5d83e2d261e4edeaf6da5f29c18e1afe575cbf02",
    ),
    (
        "Qwen3.5-4B",
        "e146e7dca2fd5785b51aefb35b56afe369e05b2a",
        "e146e7dca2fd5785b51aefb35b56afe369e05b2a",
    ),
    (
        "Qwen3.5-9B",
        "f4370713670062bea547fa750d423bdcbd6a71f7",
        "f4370713670062bea547fa750d423bdcbd6a71f7",
    ),
    (
        "Qwen3.5-27B",
        "1659a67fb0a84edde87d28d27f08bd511c5fc1a9",
        "1659a67fb0a84edde87d28d27f08bd511c5fc1a9",
    ),
    (
        "Qwen3.5-35B-A3B",
        "51b1e5f5da56242d764d9e150ef3bbccd35fcdb5",
        "51b1e5f5da56242d764d9e150ef3bbccd35fcdb5",
    ),
    (
        "gemma-4-E4B",
        "8014b24deb642a7eb5143357f3d70aa3c1b9f268",
        "8014b24deb642a7eb5143357f3d70aa3c1b9f268",
    ),
    (
        "gemma-4-12B",
        "2d30249f4e5cc910e1285e3a4c72b7bbea76acce",
        "2d30249f4e5cc910e1285e3a4c72b7bbea76acce",
    ),
    (
        "PP-OCRv5_mobile",
        "644109087ddbc4ce09614dffb5a46952eb912423",
        "644109087ddbc4ce09614dffb5a46952eb912423",
    ),
    (
        "PP-OCRv5_server",
        "842d5090ca9656d355f74800c6deac548fffafed",
        "842d5090ca9656d355f74800c6deac548fffafed",
    ),
    (
        "EL__PP-OCRv5_mobile",
        "383ecfdf239fcae133b41785c3a3898e33865e80",
        "383ecfdf239fcae133b41785c3a3898e33865e80",
    ),
    (
        "EN__PP-OCRv5_mobile",
        "a6c0af1f3038fe063a88735d4a012aca88d5239c",
        "a6c0af1f3038fe063a88735d4a012aca88d5239c",
    ),
    (
        "ESLAV__PP-OCRv5_mobile",
        "ecbd9da8da87323aa32d69f700d9a09df7777e2d",
        "ecbd9da8da87323aa32d69f700d9a09df7777e2d",
    ),
    (
        "KOREAN__PP-OCRv5_mobile",
        "8ce690c68eaed95fad34426565c007972e43e038",
        "8ce690c68eaed95fad34426565c007972e43e038",
    ),
    (
        "LATIN__PP-OCRv5_mobile",
        "3108e813e6fe29f7aa8bd9cb795a768c3c5999f9",
        "3108e813e6fe29f7aa8bd9cb795a768c3c5999f9",
    ),
    (
        "TH__PP-OCRv5_mobile",
        "d0f5f172d35ec0777275d8c055cb2806a6f5c76b",
        "d0f5f172d35ec0777275d8c055cb2806a6f5c76b",
    ),
    (
        "PP-OCRv6_tiny",
        "b9498309b41f0fc4aae3774082e89ca285722c49",
        "b9498309b41f0fc4aae3774082e89ca285722c49",
    ),
    (
        "PP-OCRv6_small",
        "7e563feb6ce6f56083b38aa6357dbced5292590c",
        "7e563feb6ce6f56083b38aa6357dbced5292590c",
    ),
    (
        "PP-OCRv6_medium",
        "0e0e72d5bbd4dc1f79186ba34e8f25091d99976e",
        "0e0e72d5bbd4dc1f79186ba34e8f25091d99976e",
    ),
    (
        "ViT-L-16-SigLIP2-384__webli",
        "20c4d1191a49d0e0dc4a57e271a6a68fc3e55a1d",
        "20c4d1191a49d0e0dc4a57e271a6a68fc3e55a1d",
    ),
    (
        "ViT-SO400M-16-SigLIP2-512__webli",
        "29a961533f3462936f1da96d6b3dcd9bd9cb8b0a",
        "29a961533f3462936f1da96d6b3dcd9bd9cb8b0a",
    ),
    (
        "ViT-gopt-16-SigLIP2-384__webli",
        "22d4d61a1e2267c574237064bc443b7fb93c608c",
        "22d4d61a1e2267c574237064bc443b7fb93c608c",
    ),
    (
        "nllb-clip-large-siglip__v1",
        "979780916661ff9b29d09ba6314c776c661e89cc",
        "979780916661ff9b29d09ba6314c776c661e89cc",
    ),
    (
        "XLM-Roberta-Large-ViT-H-14__frozen_laion5b_s13b_b90k",
        "2e0aad11b2cb3ebe2a4475a393d57793cd7e85ac",
        "2e0aad11b2cb3ebe2a4475a393d57793cd7e85ac",
    ),
    (
        "buffalo_l-landmarks",
        "63eab5ca1865e4cc9bfcc04b0d6b52c41620f5d1",
        "63eab5ca1865e4cc9bfcc04b0d6b52c41620f5d1",
    ),
    (
        "dfine-s-coco",
        "4ffd97346acddf30348b054bf4c50745b3057e47",
        "4ffd97346acddf30348b054bf4c50745b3057e47",
    ),
    (
        "dinov2-s-reg4",
        "54f36c7973893e34aa8190a3bb26215a09537f78",
        "54f36c7973893e34aa8190a3bb26215a09537f78",
    ),
    (
        "nsfw_image_detection-ONNX",
        "c114e7b050d5564464415296e26767d833ea920c",
        "c114e7b050d5564464415296e26767d833ea920c",
    ),
    (
        "nsfw_image_detection-ONNX",
        "1ceb3c7fe1e9f3f2507e6df577437f23a9149fd5",
        "c114e7b050d5564464415296e26767d833ea920c",
    ),
    (
        "frameleaf-inpaint",
        "bad2cea53d109311ac96dd0d5c236890df4d2d06",
        "bad2cea53d109311ac96dd0d5c236890df4d2d06",
    ),
    (
        "scan-split",
        "de52e87eea524b461b944a27e50cdf7c76bb021d",
        "de52e87eea524b461b944a27e50cdf7c76bb021d",
    ),
    (
        "frameleaf-florence2-sam2.1",
        "831f018ba1a7687b8bcc89b685819e542606c074",
        "831f018ba1a7687b8bcc89b685819e542606c074",
    ),
    (
        "deepfilternet3",
        "5e56ac3e35c7db1a0d9ee5f2c3e2c818295a35d4",
        "5e56ac3e35c7db1a0d9ee5f2c3e2c818295a35d4",
    ),
    (
        "musicgen-small",
        "dff5639ea144f5a7a7ac103a763d295c6f0aad3b",
        "dff5639ea144f5a7a7ac103a763d295c6f0aad3b",
    ),
    (
        "parakeet-tdt-0.6b-v3",
        "9b7613c2e358251021f94da279da6d18ff39a623",
        "9b7613c2e358251021f94da279da6d18ff39a623",
    ),
    (
        "whisper-small",
        "f4b77bd5ba100a3115aee4c4bf3f7601b34eeeec",
        "f4b77bd5ba100a3115aee4c4bf3f7601b34eeeec",
    ),
    (
        "whisper-large-v3",
        "4ece0dd3662b54178d0abc4f0736bee4f9b3d8e4",
        "4ece0dd3662b54178d0abc4f0736bee4f9b3d8e4",
    ),
    (
        "whisper-large-v3",
        "edaa852ec7e145841d8ffdb056a99866b5f0a478",
        "4ece0dd3662b54178d0abc4f0736bee4f9b3d8e4",
    ),
    (
        "whisper-large-v3-turbo",
        "aed7e8957309261b62a71591ccc7c28711bdb958",
        "aed7e8957309261b62a71591ccc7c28711bdb958",
    ),
    (
        "m2m100-418m",
        "d26826d288f7f815aef880055b2bb81a4087e38c",
        "d26826d288f7f815aef880055b2bb81a4087e38c",
    ),
    (
        "qwen3-8b-q4",
        "25f6613b6983e3be15e6c412189049ef2dce0005",
        "25f6613b6983e3be15e6c412189049ef2dce0005",
    ),
    (
        "GFPGANv1.4",
        "b632f17fd942ff23f62926cd51464ca352b48c78",
        "b632f17fd942ff23f62926cd51464ca352b48c78",
    ),
    (
        "HAT_SRx4",
        "4ef1fe3384076a641fcc3205c8fa0264bf957a7e",
        "4ef1fe3384076a641fcc3205c8fa0264bf957a7e",
    ),
    (
        "RealESRGAN_x4plus",
        "383f0e10b6af20dadfbc1d969ca0c00b4945170e",
        "383f0e10b6af20dadfbc1d969ca0c00b4945170e",
    ),
    (
        "RealBasicVSR_x4",
        "a2e780bddff8b7508bacc87043f326f7d3f3c966",
        "a2e780bddff8b7508bacc87043f326f7d3f3c966",
    ),
    (
        "SeedVR2-3B",
        "ea4674797e2a1e7d39eba98de76a75dd86a1e6db",
        "ea4674797e2a1e7d39eba98de76a75dd86a1e6db",
    ),
    (
        "SeedVR2-7B",
        "c67eab5dfffb026029f0f7305ed679f36e39a1d1",
        "c67eab5dfffb026029f0f7305ed679f36e39a1d1",
    ),
    (
        "lama-photo-repair",
        "51462934833f5d3f9eddd30d00a0739d97266911",
        "51462934833f5d3f9eddd30d00a0739d97266911",
    ),
    (
        "ddcolor",
        "487cc2477aab9331d8d7bdb6449b4c7bae92dfd2",
        "487cc2477aab9331d8d7bdb6449b4c7bae92dfd2",
    ),
    (
        "rife-4.25",
        "73f519ad2804a0f10c9c46530a2c48b31a34edad",
        "73f519ad2804a0f10c9c46530a2c48b31a34edad",
    ),
    (
        "qwen-image-2.1",
        "08a984882342b8972859eef2752ebaa3bdd8363f",
        "08a984882342b8972859eef2752ebaa3bdd8363f",
    ),
    (
        "objectclear",
        "759aeb0888c2700d725add70e7e2640f91d299b6",
        "759aeb0888c2700d725add70e7e2640f91d299b6",
    ),
    (
        "realesr-general-x4v3",
        "a07796c26ae159d057a7d72c6e121c16acde4951",
        "a07796c26ae159d057a7d72c6e121c16acde4951",
    ),
    (
        "rife-4.25-onnx",
        "0e63eb92b47c7d5752c64ff5ca9155020eee54b6",
        "0e63eb92b47c7d5752c64ff5ca9155020eee54b6",
    ),
    (
        "frameleaf-photo-repair",
        "04667978da4703d885e8e6fcd954395110d19d5a",
        "04667978da4703d885e8e6fcd954395110d19d5a",
    ),
    (
        "ddcolor-onnx",
        "ce0058897eb0d0c751f689c605a86f35a6ae5c9e",
        "ce0058897eb0d0c751f689c605a86f35a6ae5c9e",
    ),
];
/// The tests' stand-in model: catalogue revision `1…1`, served at commit `2…2`.
#[cfg(test)]
const TEST_REVISION: &[(&str, &str, &str)] = &[(
    "test",
    "1111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222",
)];
#[cfg(not(test))]
const TEST_REVISION: &[(&str, &str, &str)] = &[];
/// Runtime sources that compare only the files that decide a model's output (no snapshot refs,
/// dotfiles or `*.md`, frameleaf-app FL-1831). Every other runtime hashes every file of a cache
/// against its profile. Both are FL-1839's ports of that rule onto the released sources, CPU
/// (`35ba35dd`) and accelerated (`b3905b4a`). A CPU pack and a separately downloaded GPU pack share
/// model caches, so on any one target both are decisive or neither is (`runtime/profiles.json`).
const DECISIVE_RUNTIMES: &[&str] = &[
    "eab833240036a10b33c1eff5155be154793143cc",
    "8f59d32af167975a3469c53fa7d8f7dc96ae0aeb",
    "ea52acac2cef1bf4e6ba1c8d07f625185ac1194d",
    "da044eba26913a6ee8339ac51071cc03bd244479",
    "172bdf687cba1f0a041a9c6d92497af355d4896c",
    "64eae8b8b2d8ef62db65f75bcc863f36667dd598",
    "efe40ba9722bc39d1bb79ebc7764197e60c8e5cf",
    "1e3da43d0e06a9050545bc45593686ced98b3332",
    #[cfg(test)]
    "dddddddddddddddddddddddddddddddddddddddd",
];
/// Whether a profile file is kept in the cache for a runtime: every file for a runtime that
/// compares them all, and only the output-deciding ones (plus the snapshot ref Desktop writes
/// itself) for one that does not.
pub(crate) fn stored(name: &str, runtime: &str) -> bool {
    !(decisive(runtime) && non_deciding(name))
}
pub(crate) fn decisive(runtime: &str) -> bool {
    DECISIVE_RUNTIMES.contains(&runtime)
}
/// A directory that is not a symlink, junction or other reparse point.
fn plain_directory(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    if std::os::windows::fs::MetadataExt::file_attributes(meta) & 0x400 != 0 {
        return false;
    }
    meta.is_dir() && !meta.file_type().is_symlink()
}
/// Every directory below `base`, down to and including `path`, is a plain directory.
fn plain_between(base: &Path, path: &Path) -> bool {
    path.ancestors()
        .take_while(|directory| *directory != base)
        .all(|directory| fs::symlink_metadata(directory).is_ok_and(|meta| plain_directory(&meta)))
}
/// A read-me file or a dotfile: never loaded, so it cannot change a model's output.
fn non_deciding(name: &str) -> bool {
    crate::native_runtime::relative(name).is_ok()
        && (name.to_ascii_lowercase().ends_with(".md")
            || name.split('/').any(|part| part.starts_with('.')))
}
/// A cache published before its runtime compared only output-deciding files still holds the
/// model cards and dotfiles, and its receipt lists them. When the receipt is exactly this plan's
/// files plus such non-deciding ones, with the same hashes, those files are removed and the
/// receipt rewritten, so the verified weights are kept instead of being downloaded again.
/// Anything else is left for the usual checks, which discard and repair the cache.
fn drop_non_deciding_files(
    model: &Path,
    hashes: &serde_json::Map<String, serde_json::Value>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    // Migration deletes files, and nothing is deleted through a link: not through the model
    // directory, nor its task or revision directory. The cache root may itself be relocated.
    if !model
        .ancestors()
        .nth(3)
        .is_some_and(|root| plain_between(root, model))
    {
        return Ok(());
    }
    let receipt_path = model.join(".frameleaf-staged.json");
    let Ok(meta) = fs::symlink_metadata(&receipt_path) else {
        return Ok(());
    };
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4 * 1024 * 1024 {
        return Ok(());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Ok(());
        }
    }
    let Some(old) = read_regular_file(&receipt_path, 4 * 1024 * 1024).and_then(|raw| {
        serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&raw).ok()
    }) else {
        return Ok(());
    };
    let extra: Vec<&String> = old
        .keys()
        .filter(|name| !hashes.contains_key(*name))
        .collect();
    if extra.is_empty()
        || !extra.iter().all(|name| non_deciding(name))
        || !hashes
            .iter()
            .all(|(name, hash)| old.get(name) == Some(hash))
    {
        return Ok(());
    }
    // Nor through a link inside the model: checked for every file before any is removed.
    if !extra.iter().all(|name| {
        crate::native_runtime::relative(name)
            .ok()
            .and_then(|relative| model.join(relative).parent().map(Path::to_path_buf))
            .is_some_and(|parent| plain_between(model, &parent))
    }) {
        return Ok(());
    }
    let resolved_model = fs::canonicalize(model).map_err(|_| "model_path_invalid")?;
    for name in extra {
        check_cancel(cancel)?;
        let relative = crate::native_runtime::relative(name).map_err(|_| "model_path_invalid")?;
        let path = model.join(relative);
        let parent = path.parent().ok_or("model_path_invalid")?;
        crate::native_runtime::absolute_directory(parent)?;
        let resolved_parent = fs::canonicalize(parent).map_err(|_| "model_path_invalid")?;
        if !resolved_parent.starts_with(&resolved_model) {
            return Err("model_path_invalid".into());
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err("model_link_forbidden".into());
                    }
                }
                fs::remove_file(&path).map_err(|_| "model_inventory_invalid")?
            }
            Ok(_) => return Err("model_inventory_invalid".into()),
            Err(_) => {}
        }
    }
    fs::remove_file(&receipt_path).map_err(|_| "model_inventory_invalid")?;
    let receipt = serde_json::to_vec(hashes).map_err(|_| "model_plan_invalid")?;
    write_pinned(&receipt_path, &receipt, cancel)
}
fn read_regular_file(path: &Path, max_len: u64) -> Option<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_len {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(max_len + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_len {
        return None;
    }
    Some(buf)
}
#[cfg_attr(not(test), allow(dead_code))]
fn hugging_face_revision(name: &str, revision: &str) -> Option<&'static str> {
    hugging_face_revision_for(name, revision, false)
}

fn hugging_face_revision_for(
    repo: &str,
    revision: &str,
    allow_repo_fallback: bool,
) -> Option<&'static str> {
    HUGGING_FACE_REVISIONS
        .iter()
        .chain(TEST_REVISION)
        .find(|(model, pinned, _)| *model == repo && *pinned == revision)
        .map(|(_, _, commit)| *commit)
        .or_else(|| {
            allow_repo_fallback.then(|| {
                HUGGING_FACE_REVISIONS
                    .iter()
                    .chain(TEST_REVISION)
                    .find(|(model, _, _)| *model == repo)
                    .map(|(_, _, commit)| *commit)
            })?
        })
}

pub(crate) fn valid_cache_task(task: &str) -> bool {
    matches!(
        task,
        "clip"
            | "ocr"
            | "facial-recognition"
            | crate::model_catalogue::DESCRIPTION_TASK
            | "face-eye-score"
            | "animal-detect"
            | "animal-embed"
            | "pet-recognition"
            | "nsfw-detection"
            | "inpaint"
            | "scan-split"
            | "video-moment-captions"
            | "subject-matte"
            | "voice-cleanup"
            | "music"
            | "music-gen"
            | "transcribe"
            | "speech-transcribe"
            | "translate"
            | "speech-translate"
            | "assistant-plan"
            | "restoration-faithful"
            | "restoration-creative"
            | "photo-repair"
            | "colourise"
            | "interpolation"
            | "generative-edit"
            | "semantic-mask"
    )
}
/// Free space kept beyond the bytes still to download: the receipt, the published copy's
/// directory entries, and whatever else on the computer is writing at the same time.
const DISK_MARGIN: u64 = 64 * 1024 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn prepare(
    plan: CachePlan<'_>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    prepare_multi(plan, None, root, client, cancel, allow_download, progress).await
}

pub(crate) async fn prepare_multi(
    plan: CachePlan<'_>,
    artifact_repos: Option<&std::collections::BTreeMap<String, String>>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    prepare_from_multi(
        HUGGING_FACE,
        plan,
        artifact_repos,
        root,
        client,
        cancel,
        allow_download,
        progress,
    )
    .await
}
#[cfg_attr(not(test), allow(dead_code))]
async fn prepare_from(
    hugging_face: &str,
    plan: CachePlan<'_>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    prepare_from_multi(
        hugging_face,
        plan,
        None,
        root,
        client,
        cancel,
        allow_download,
        progress,
    )
    .await
}
/// A cache that fails its hash or inventory check is discarded and acquired again once; nothing
/// is returned for use until every file has passed the catalogue check.
#[allow(clippy::too_many_arguments)]
async fn prepare_from_multi(
    hugging_face: &str,
    plan: CachePlan<'_>,
    artifact_repos: Option<&std::collections::BTreeMap<String, String>>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    let credited = std::sync::atomic::AtomicU64::new(0);
    let first = prepare_once_multi(
        hugging_face,
        plan,
        artifact_repos,
        root,
        client,
        cancel,
        allow_download,
        |event| {
            if let CacheProgress::Verified(bytes) = event {
                credited.fetch_add(bytes, Ordering::AcqRel);
            }
            progress(event)
        },
    )
    .await;
    let code = match first {
        Err(code)
            // FD-64: a file or a folder that is gone is repaired like one that changed.
            if matches!(
                code.as_str(),
                "model_file_changed"
                    | "model_inventory_invalid"
                    | "model_file_unavailable"
                    | "runtime_file_unavailable"
            ) =>
        {
            code
        }
        result => return result,
    };
    check_cancel(cancel)?;
    for revision_dir in [
        plan.revision.to_owned(),
        format!(".staging-{}", plan.revision),
    ] {
        if remove_cache_entry(root, &revision_dir, plan.task, plan.name).is_err() {
            return Err(code);
        }
    }
    // Files already reported as verified must not be counted twice.
    prepare_once_multi(
        hugging_face,
        plan,
        artifact_repos,
        root,
        client,
        cancel,
        allow_download,
        |event| match event {
            CacheProgress::Verified(bytes) if credited.load(Ordering::Acquire) >= bytes => {
                credited.fetch_sub(bytes, Ordering::AcqRel);
            }
            event => progress(event),
        },
    )
    .await
}
fn check_inventory(
    model: &Path,
    sizes: &std::collections::BTreeMap<String, u64>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    use crate::native_runtime::absolute_directory;
    use std::collections::BTreeSet;
    let mut expected: BTreeSet<_> = sizes.keys().cloned().collect();
    expected.insert(".frameleaf-staged.json".into());
    let mut pending = vec![model.to_path_buf()];
    let mut actual = BTreeSet::new();
    let mut count = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).map_err(|_| "model_inventory_invalid")? {
            check_cancel(cancel)?;
            count += 1;
            if count > 8192 {
                return Err("model_inventory_invalid".into());
            }
            let entry = entry.map_err(|_| "model_inventory_invalid")?;
            let path = entry.path();
            // Follows links, as `check_file` does; the entry limit above bounds a link loop.
            let meta = fs::metadata(&path).map_err(|_| "model_inventory_invalid")?;
            if meta.is_dir() {
                absolute_directory(&path)?;
                pending.push(path);
            } else if meta.is_file() {
                // Finder and Explorer drop these into any folder the user opens.
                if [".DS_Store", "Thumbs.db", "desktop.ini"]
                    .iter()
                    .any(|name| entry.file_name().eq_ignore_ascii_case(name))
                {
                    continue;
                }
                actual.insert(
                    path.strip_prefix(model)
                        .map_err(|_| "model_inventory_invalid")?
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            } else {
                return Err("model_inventory_invalid".into());
            }
        }
    }
    if actual != expected {
        return Err("model_inventory_invalid".into());
    }
    Ok(())
}
/// Fast production check: if the model cache directory is already published, its
/// `.frameleaf-staged.json` receipt matches `plan.hashes`, every expected artifact and its parent
/// directory pass `check_file`, and the directory inventory matches, return immediately without
/// re-hashing model weight files on disk. Falls back to full `prepare()` when missing, mismatched,
/// or incomplete.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn prepare_fast(
    plan: CachePlan<'_>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    prepare_fast_multi(plan, None, root, client, cancel, allow_download, progress).await
}

pub(crate) async fn prepare_fast_multi(
    plan: CachePlan<'_>,
    artifact_repos: Option<&std::collections::BTreeMap<String, String>>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    check_cancel(cancel)?;
    let active = root.join(plan.revision);
    let model = active.join(plan.task).join(plan.name);
    let receipt = model.join(".frameleaf-staged.json");
    let expected_receipt = serde_json::to_vec(plan.hashes).ok();
    let receipt_ok = expected_receipt.as_deref().is_some_and(|expected| {
        expected.len() <= 4 * 1024 * 1024
            && crate::native_runtime::absolute_directory(&model).is_ok()
            && check_file(&receipt, expected.len() as u64).is_ok()
            && {
                let mut options = OpenOptions::new();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NOFOLLOW);
                }
                options.open(&receipt).ok().is_some_and(|file| {
                    let mut raw = Vec::with_capacity(expected.len());
                    file.take(expected.len() as u64 + 1)
                        .read_to_end(&mut raw)
                        .is_ok()
                        && raw == expected
                })
            }
    });
    if receipt_ok {
        let mut all_ok = true;
        let mut total = 0u64;
        for (name, bytes) in plan.sizes {
            check_cancel(cancel)?;
            if check_file(&model.join(name), *bytes).is_ok() {
                total += *bytes;
            } else {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            match check_inventory(&model, plan.sizes, cancel) {
                Ok(()) => {
                    check_cancel(cancel)?;
                    progress(CacheProgress::Verified(total));
                    check_cancel(cancel)?;
                    return Ok(active);
                }
                Err(code) if code == "worker_setup_cancelled" => return Err(code),
                Err(_) => {}
            }
        }
    }
    prepare_multi(
        plan,
        artifact_repos,
        root,
        client,
        cancel,
        allow_download,
        progress,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
async fn prepare_once(
    hugging_face: &str,
    plan: CachePlan<'_>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    prepare_once_multi(
        hugging_face,
        plan,
        None,
        root,
        client,
        cancel,
        allow_download,
        progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn prepare_once_multi(
    hugging_face: &str,
    plan: CachePlan<'_>,
    artifact_repos: Option<&std::collections::BTreeMap<String, String>>,
    root: &Path,
    client: &Client,
    cancel: &AtomicBool,
    allow_download: bool,
    progress: impl Fn(CacheProgress),
) -> Result<PathBuf, String> {
    use crate::{native_runtime::absolute_directory, runtime_store::private_directory};
    if !valid_cache_task(plan.task) {
        return Err("model_plan_invalid".into());
    }
    absolute_directory(root)?;
    check_cancel(cancel)?;
    if !valid_single_segment(plan.revision)
        || !valid_single_segment(plan.task)
        || !valid_single_segment(plan.name)
    {
        return Err("model_plan_invalid".into());
    }
    let active = root.join(plan.revision);
    let active_model = active.join(plan.task).join(plan.name);
    let complete = fs::symlink_metadata(&active_model).is_ok();
    let candidate = if complete {
        active.clone()
    } else {
        root.join(format!(".staging-{}", plan.revision))
    };
    if complete {
        absolute_directory(&active)?;
        absolute_directory(&active.join(plan.task))?;
        let active_meta =
            fs::metadata(&active_model).map_err(|_| "runtime_file_unavailable".to_owned())?;
        if !active_meta.is_dir() {
            return Err("runtime_file_unavailable".into());
        }
        absolute_directory(&active_model)?;
    } else {
        private_directory(&candidate)?;
    }
    let model = if complete {
        active_model.clone()
    } else {
        let task_dir = candidate.join(plan.task);
        let model_dir = task_dir.join(plan.name);
        private_directory(&task_dir)?;
        private_directory(&model_dir)?;
        model_dir
    };
    if complete {
        drop_non_deciding_files(&model, plan.hashes, cancel)?;
    }
    let reference = format!("models--frameleaf--{}/refs/main", plan.name);
    let is_ref_path = |name: &str| {
        name == reference
            || (artifact_repos.is_some()
                && name.starts_with("models--frameleaf--")
                && name.ends_with("/refs/main"))
    };
    let ref_for_repo = |name: &str| -> Option<String> {
        let repo = name
            .strip_prefix("models--frameleaf--")
            .and_then(|rest| rest.strip_suffix("/refs/main"))?;
        let sha256 = plan.hashes.get(name)?.as_str()?;
        let sha_matches = |rev: &str| format!("{:x}", Sha256::digest(rev.as_bytes())) == sha256;
        if sha_matches(plan.revision) {
            return Some(plan.revision.to_owned());
        }
        for &(entry_model, catalogue_rev, hf_commit) in
            HUGGING_FACE_REVISIONS.iter().chain(TEST_REVISION.iter())
        {
            if entry_model == repo {
                if sha_matches(catalogue_rev) {
                    return Some(catalogue_rev.to_owned());
                }
                if sha_matches(hf_commit) {
                    return Some(hf_commit.to_owned());
                }
            }
        }
        None
    };
    for name in plan.sizes.keys() {
        crate::native_runtime::relative(name).map_err(|_| "model_path_invalid")?;
    }
    if !complete {
        // Before the first request: what is still to download must fit, with room to spare.
        let remaining: u64 = plan
            .sizes
            .iter()
            // The revision reference is written here, not downloaded.
            .filter(|(name, _)| !is_ref_path(name) && !model.join(name).exists())
            .map(|(name, bytes)| {
                let partial = plan.hashes[name]
                    .as_str()
                    .map(|sha256| partial_path(&model.join(name), sha256));
                let received = partial
                    .and_then(|path| fs::metadata(path).ok())
                    .map_or(0, |meta| meta.len());
                bytes.saturating_sub(received)
            })
            .fold(0, u64::saturating_add);
        if remaining > 0
            && crate::host_storage::available_bytes(root)
                .is_ok_and(|free| free < remaining.saturating_add(DISK_MARGIN))
        {
            return Err("model_disk_space_insufficient".into());
        }
    }
    for (name, bytes) in plan.sizes {
        check_cancel(cancel)?;
        let rel = crate::native_runtime::relative(name).map_err(|_| "model_path_invalid")?;
        let path = model.join(&rel);
        if complete {
            check_file(&path, *bytes)?;
            progress(CacheProgress::Verified(*bytes));
            continue;
        }
        let mut directory = model.clone();
        for part in rel.parent().ok_or("model_path_invalid")?.components() {
            directory.push(part);
            private_directory(&directory)?;
        }
        let sha256 = plan.hashes[name].as_str().ok_or("model_plan_invalid")?;
        if is_ref_path(name) {
            let revision_bytes = ref_for_repo(name).ok_or("model_download_invalid")?;
            write_pinned(&path, revision_bytes.as_bytes(), cancel)?;
        } else if name.to_ascii_lowercase().ends_with(".md") {
            // Frameleaf's Hugging Face repositories hold every file of each profile byte for byte
            // except the model cards, which are new there: a pinned card is written from Desktop.
            write_pinned(&path, model_card(sha256, *bytes)?, cancel)?;
            // A card an earlier version was downloading leaves its partial behind; drop it.
            let _ = fs::remove_file(partial_path(&path, sha256));
        } else {
            if !path.exists() && !allow_download {
                return Err("model_download_permission_required".into());
            }
            let repo = artifact_repos
                .and_then(|repos| repos.get(name.as_str()))
                .map(String::as_str)
                .unwrap_or(plan.name);
            let commit = hugging_face_revision_for(repo, plan.revision, repo != plan.name)
                .ok_or("model_download_invalid")?;
            let url = format!("{hugging_face}/{repo}/resolve/{commit}/{name}");
            acquire_file_with_progress(client, &url, &path, *bytes, sha256, cancel, |received| {
                progress(CacheProgress::Download {
                    received,
                    total: *bytes,
                })
            })
            .await?;
        }
        progress(CacheProgress::Verified(*bytes));
    }
    let receipt = serde_json::to_vec(plan.hashes).map_err(|_| "model_plan_invalid")?;
    let receipt_path = model.join(".frameleaf-staged.json");
    if complete {
        verify_file(
            &receipt_path,
            receipt.len() as u64,
            &format!("{:x}", Sha256::digest(&receipt)),
            cancel,
        )?;
    } else {
        write_pinned(&receipt_path, &receipt, cancel)?;
    }
    check_inventory(&model, plan.sizes, cancel)?;
    check_cancel(cancel)?;
    if !complete {
        if fs::symlink_metadata(&active).is_err() {
            fs::rename(&candidate, &active).map_err(|_| "model_cache_publish_failed")?;
        } else {
            // Preserve sibling task/model caches that share this snapshot revision.
            absolute_directory(&active)?;
            let active_task = active.join(plan.task);
            private_directory(&active_task)?;
            fs::rename(&model, &active_model).map_err(|_| "model_cache_publish_failed")?;
            let _ = fs::remove_dir(candidate.join(plan.task));
            let _ = fs::remove_dir(&candidate);
        }
    }
    Ok(active)
}

#[cfg(test)]
mod check_file_tests {
    use super::*;

    #[test]
    fn a_model_file_in_place_is_checked_by_its_size_alone() {
        let root = std::env::temp_dir().join(format!("frameleaf-model-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap_or(root);
        let path = root.join("model.onnx");
        fs::write(&path, b"weights").unwrap();
        assert_eq!(check_file(&path, 7), Ok(()));
        // The same length: its bytes were hashed when it was downloaded, not at each launch.
        fs::write(&path, b"wrights").unwrap();
        assert_eq!(check_file(&path, 7), Ok(()));
        fs::write(&path, b"weights!").unwrap();
        assert_eq!(check_file(&path, 7), Err("model_file_changed".to_owned()));
        fs::remove_file(&path).unwrap();
        assert_eq!(
            check_file(&path, 7),
            Err("model_file_unavailable".to_owned())
        );
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
    };
    use uuid::Uuid;

    fn response(body: &'static [u8], status: u16) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/model", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            let _ = stream.write_all(body);
        });
        (url, task)
    }
    /// Serve one scripted raw reply per connection, then report the requests it received.
    fn serve(script: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            script
                .into_iter()
                .map(|reply| {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).unwrap();
                    let _ = stream.write_all(&reply);
                    String::from_utf8_lossy(&request[..read]).to_lowercase()
                })
                .collect()
        });
        (url, task)
    }
    /// A reply that declares `length` body bytes; a shorter `body` drops the connection early.
    fn reply(status: &str, headers: &str, length: usize, body: &[u8]) -> Vec<u8> {
        let mut reply = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {length}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        reply.extend_from_slice(body);
        reply
    }
    fn weights_hash() -> String {
        format!("{:x}", Sha256::digest(b"weights"))
    }
    struct Staged {
        revision: String,
        hashes: serde_json::Value,
        sizes: std::collections::BTreeMap<String, u64>,
    }
    impl Staged {
        /// Verified weights left in staging, as an interrupted setup leaves them.
        fn new(root: &Path) -> Self {
            let revision = "1".repeat(40);
            let model = root.join(format!(".staging-{revision}")).join("clip/test");
            let mut directory = root.to_path_buf();
            for part in [
                model.parent().unwrap().parent().unwrap(),
                "clip".as_ref(),
                "test".as_ref(),
                "visual".as_ref(),
            ] {
                directory.push(part);
                crate::runtime_store::private_directory(&directory).unwrap();
            }
            fs::write(model.join("visual/model.onnx"), b"weights").unwrap();
            Self {
                hashes: serde_json::json!({
                    "visual/model.onnx": weights_hash(),
                    "models--frameleaf--test/refs/main": format!("{:x}", Sha256::digest(revision.as_bytes())),
                }),
                sizes: std::collections::BTreeMap::from([
                    ("visual/model.onnx".into(), 7),
                    ("models--frameleaf--test/refs/main".into(), 40),
                ]),
                revision,
            }
        }
        fn plan(&self) -> CachePlan<'_> {
            CachePlan {
                task: "clip",
                name: "test",
                revision: &self.revision,
                hashes: self.hashes.as_object().unwrap(),
                sizes: &self.sizes,
            }
        }
    }
    struct Root(std::path::PathBuf);
    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("frameleaf-model-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn verified_download_is_installed_and_reused_without_a_second_request() {
        let root = Root::new();
        let path = root.0.join("model.onnx");
        let (url, response) = response(b"weights", 200);
        let hash = format!("{:x}", Sha256::digest(b"weights"));
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        acquire_file(&client, &url, &path, 7, &hash, &cancel)
            .await
            .unwrap();
        response.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"weights");
        acquire_file(
            &client,
            "http://127.0.0.1:1/unreachable",
            &path,
            7,
            &hash,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn corrupt_oversized_and_http_error_downloads_never_publish_a_model() {
        for (body, size, status) in [
            (b"weights".as_slice(), 7, 200),
            (b"oversized", 7, 200),
            (b"error", 7, 403),
        ] {
            let root = Root::new();
            let (url, response) = response(body, status);
            let result = acquire_file(
                &crate::transport::client().unwrap(),
                &url,
                &root.0.join("model"),
                size,
                &"0".repeat(64),
                &AtomicBool::new(false),
            )
            .await;
            response.join().unwrap();
            assert!(result.is_err());
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn cancellation_and_changed_existing_files_fail_without_network_or_replacement() {
        let root = Root::new();
        let path = root.0.join("model");
        let hash = format!("{:x}", Sha256::digest(b"weights"));
        let client = crate::transport::client().unwrap();
        assert!(acquire_file(
            &client,
            "http://127.0.0.1:1",
            &path,
            7,
            &hash,
            &AtomicBool::new(true)
        )
        .await
        .is_err());
        assert!(!path.exists());
        // A file already published was hashed when it arrived; after that its size is checked.
        fs::write(&path, b"changed!").unwrap();
        assert!(acquire_file(
            &client,
            "http://127.0.0.1:1",
            &path,
            7,
            &hash,
            &AtomicBool::new(false)
        )
        .await
        .is_err());
        assert_eq!(fs::read(&path).unwrap(), b"changed!");
    }

    #[tokio::test]
    async fn unknown_network_requires_permission_before_acquiring_missing_weights() {
        let root = Root::new();
        let hashes = serde_json::json!({"visual/model.onnx": "a".repeat(64)});
        let sizes = std::collections::BTreeMap::from([("visual/model.onnx".into(), 7)]);
        let result = prepare(
            CachePlan {
                task: "clip",
                name: "test",
                revision: &"1".repeat(40),
                hashes: hashes.as_object().unwrap(),
                sizes: &sizes,
            },
            &root.0,
            &crate::transport::client().unwrap(),
            &AtomicBool::new(false),
            false,
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err(), "model_download_permission_required");
        assert!(!root.0.join("1".repeat(40)).exists());
    }

    #[tokio::test]
    async fn a_model_that_cannot_fit_is_refused_before_anything_is_requested() {
        let root = Root::new();
        // Larger than any disk; the source would be asked for it first otherwise.
        let hashes = serde_json::json!({"visual/model.onnx": "a".repeat(64)});
        let sizes = std::collections::BTreeMap::from([("visual/model.onnx".into(), 1u64 << 60)]);
        // A source that would notice any connection made to it.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let result = prepare_from(
            &source,
            CachePlan {
                task: "clip",
                name: "test",
                revision: &"1".repeat(40),
                hashes: hashes.as_object().unwrap(),
                sizes: &sizes,
            },
            &root.0,
            &crate::transport::client().unwrap(),
            &AtomicBool::new(false),
            true,
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err(), "model_disk_space_insufficient");
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "the source was contacted");
        // Nothing half-written is left to take up the space that is missing.
        let staging = root.0.join(format!(".staging-{}", "1".repeat(40)));
        let partials = walk(&staging)
            .into_iter()
            .filter(|path| path.is_file())
            .count();
        assert_eq!(partials, 0);
    }
    fn walk(root: &Path) -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            found.push(entry.path());
            found.extend(walk(&entry.path()));
        }
        found
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_linked_model_or_parent_is_used_and_never_replaced() {
        let root = Root::new();
        let original = root.0.join("original");
        fs::write(&original, b"weights").unwrap();
        let link = root.0.join("model");
        std::os::unix::fs::symlink(&original, &link).unwrap();
        let hash = format!("{:x}", Sha256::digest(b"weights"));
        let client = crate::transport::client().unwrap();
        assert!(acquire_file(
            &client,
            "http://127.0.0.1:1",
            &link,
            7,
            &hash,
            &AtomicBool::new(false)
        )
        .await
        .is_ok());
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        // Verification hashes the file the link reaches, and the inventory counts it.
        verify_file(&link, 7, &hash, &AtomicBool::new(false)).unwrap();
        let listed = root.0.join("listed");
        fs::create_dir(&listed).unwrap();
        fs::write(listed.join(".frameleaf-staged.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(&original, listed.join("weights")).unwrap();
        let sizes = std::collections::BTreeMap::from([("weights".to_owned(), 7)]);
        check_inventory(&listed, &sizes, &AtomicBool::new(false)).unwrap();
        // A linked partial is replaced by a fresh file; its target is left alone.
        let partial = root.0.join(".download-partial");
        std::os::unix::fs::symlink(&original, &partial).unwrap();
        let (_, held) = open_partial(&partial).unwrap();
        assert_eq!(held, 0);
        assert!(!fs::symlink_metadata(&partial)
            .unwrap()
            .file_type()
            .is_symlink());
        let directory = root.0.join("linked-directory");
        std::os::unix::fs::symlink(&root.0, &directory).unwrap();
        assert!(acquire_file(
            &client,
            "http://127.0.0.1:1",
            &directory.join("original"),
            7,
            &hash,
            &AtomicBool::new(false)
        )
        .await
        .is_ok());
        assert_eq!(fs::read(&original).unwrap(), b"weights");
    }

    #[tokio::test]
    async fn interrupted_staging_reuses_verified_files_and_publishes_an_offline_receipt() {
        let root = Root::new();
        let stage = root.0.join(format!(".staging-{}", "1".repeat(40)));
        let model = stage.join("clip/test");
        for path in [&stage, &stage.join("clip"), &model, &model.join("visual")] {
            crate::runtime_store::private_directory(path).unwrap();
        }
        fs::write(model.join("visual/model.onnx"), b"weights").unwrap();
        let reference = "1".repeat(40);
        let hashes = serde_json::json!({"visual/model.onnx":format!("{:x}",Sha256::digest(b"weights")), "models--frameleaf--test/refs/main":format!("{:x}",Sha256::digest(reference.as_bytes()))});
        let sizes = std::collections::BTreeMap::from([
            ("visual/model.onnx".into(), 7),
            ("models--frameleaf--test/refs/main".into(), 40),
        ]);
        let plan = || CachePlan {
            task: "clip",
            name: "test",
            revision: &reference,
            hashes: hashes.as_object().unwrap(),
            sizes: &sizes,
        };
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let events = std::cell::RefCell::new(Vec::new());
        let cache = prepare(plan(), &root.0, &client, &cancel, false, |event| {
            events.borrow_mut().push(event)
        })
        .await
        .unwrap();
        let events = events.into_inner();
        assert!(events
            .iter()
            .all(|event| matches!(event, CacheProgress::Verified(_))));
        assert!(events.contains(&CacheProgress::Verified(7)));
        assert_eq!(cache, root.0.join(&reference));
        assert!(!stage.exists());
        assert_eq!(
            fs::read(cache.join("clip/test/models--frameleaf--test/refs/main")).unwrap(),
            reference.as_bytes()
        );
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(cache.join("clip/test/.frameleaf-staged.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt, hashes);
        assert_eq!(
            prepare(plan(), &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap(),
            cache
        );
        // Without download permission a changed cache (here, another size: a file in place is
        // checked by size) is discarded, never returned for use.
        fs::write(cache.join("clip/test/visual/model.onnx"), b"changed!").unwrap();
        assert_eq!(
            prepare(plan(), &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap_err(),
            "model_download_permission_required"
        );
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn interrupted_download_resumes_with_range_and_verifies() {
        let root = Root::new();
        let path = root.0.join("model.onnx");
        let (url, server) = serve(vec![
            reply("200 OK", "ETag: \"v1\"\r\n", 7, b"wei"),
            reply(
                "206 Partial Content",
                "ETag: \"v1\"\r\nContent-Range: bytes 3-6/7\r\n",
                4,
                b"ghts",
            ),
        ]);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        acquire_file(&client, &url, &path, 7, &weights_hash(), &cancel)
            .await
            .unwrap();
        let requests = server.join().unwrap();
        assert!(!requests[0].contains("range:"));
        assert!(requests[1].contains("\r\nrange: bytes=3-\r\n"));
        assert!(requests[1].contains("\r\nif-range: \"v1\"\r\n"));
        assert_eq!(fs::read(&path).unwrap(), b"weights");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn partial_survives_exhausted_retries_and_resumes_on_the_next_call() {
        let root = Root::new();
        let path = root.0.join("model.onnx");
        let partial = root.0.join(format!(".download-{}", weights_hash()));
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let (url, server) = serve(vec![reply("200 OK", "", 7, b"wei")]);
        let error = acquire_file(&client, &url, &path, 7, &weights_hash(), &cancel)
            .await
            .unwrap_err();
        server.join().unwrap();
        assert!(matches!(
            error.as_str(),
            "model_download_interrupted" | "model_download_unavailable"
        ));
        assert!(!path.exists());
        assert_eq!(fs::read(&partial).unwrap(), b"wei");
        let (url, server) = serve(vec![reply(
            "206 Partial Content",
            "Content-Range: bytes 3-6/7\r\n",
            4,
            b"ghts",
        )]);
        acquire_file(&client, &url, &path, 7, &weights_hash(), &cancel)
            .await
            .unwrap();
        assert!(server.join().unwrap()[0].contains("\r\nrange: bytes=3-\r\n"));
        assert_eq!(fs::read(&path).unwrap(), b"weights");
        assert!(!partial.exists());
    }

    #[tokio::test]
    async fn source_without_range_support_restarts_cleanly() {
        let root = Root::new();
        let path = root.0.join("model.onnx");
        let (url, server) = serve(vec![
            reply("200 OK", "", 7, b"wei"),
            reply("200 OK", "", 7, b"weights"),
        ]);
        acquire_file(
            &crate::transport::client().unwrap(),
            &url,
            &path,
            7,
            &weights_hash(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        assert!(server.join().unwrap()[1].contains("\r\nrange: bytes=3-\r\n"));
        assert_eq!(fs::read(&path).unwrap(), b"weights");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn corrupted_partial_is_detected_by_hash_and_fetched_again() {
        let root = Root::new();
        let path = root.0.join("model.onnx");
        fs::write(root.0.join(format!(".download-{}", weights_hash())), b"XXX").unwrap();
        let (url, server) = serve(vec![
            reply(
                "206 Partial Content",
                "Content-Range: bytes 3-6/7\r\n",
                4,
                b"ghts",
            ),
            reply("200 OK", "", 7, b"weights"),
        ]);
        acquire_file(
            &crate::transport::client().unwrap(),
            &url,
            &path,
            7,
            &weights_hash(),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();
        let requests = server.join().unwrap();
        assert!(requests[0].contains("\r\nrange: bytes=3-\r\n"));
        assert!(!requests[1].contains("range:"));
        assert_eq!(fs::read(&path).unwrap(), b"weights");
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn busy_source_is_retried_and_missing_or_forbidden_model_is_terminal() {
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        for status in [
            "503 Service Unavailable",
            "408 Request Timeout",
            "429 Too Many Requests",
        ] {
            let root = Root::new();
            let path = root.0.join("model.onnx");
            let (url, server) = serve(vec![
                reply(status, "", 0, b""),
                reply("200 OK", "", 7, b"weights"),
            ]);
            acquire_file(&client, &url, &path, 7, &weights_hash(), &cancel)
                .await
                .unwrap();
            assert_eq!(server.join().unwrap().len(), 2);
            assert_eq!(fs::read(&path).unwrap(), b"weights");
        }
        for status in ["404 Not Found", "403 Forbidden"] {
            let root = Root::new();
            let (url, server) = serve(vec![reply(status, "", 0, b"")]);
            // A retry would find the fixture gone and report the source unavailable instead.
            assert_eq!(
                acquire_file(
                    &client,
                    &url,
                    &root.0.join("model.onnx"),
                    7,
                    &weights_hash(),
                    &cancel
                )
                .await
                .unwrap_err(),
                "model_download_invalid"
            );
            server.join().unwrap();
            assert_eq!(fs::read_dir(&root.0).unwrap().count(), 0);
        }
    }

    #[tokio::test]
    async fn os_metadata_files_do_not_invalidate_the_inventory() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        for name in [".DS_Store", "visual/Thumbs.db", "visual/desktop.ini"] {
            fs::write(cache.join("clip/test").join(name), b"os").unwrap();
        }
        assert_eq!(
            prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap(),
            cache
        );
    }

    #[tokio::test]
    async fn a_model_of_another_size_is_downloaded_again_once_then_succeeds() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let model = cache.join("clip/test/visual/model.onnx");
        // A file already in place is checked by size, not read (owner, 2026-11-23): the same
        // length with other bytes is used as it is, without asking the source.
        fs::write(&model, b"wrights").unwrap();
        assert_eq!(
            prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap(),
            cache
        );
        // Another length is noticed and repaired from the source, once.
        fs::write(&model, b"changed!").unwrap();
        let (source, server) = serve(vec![reply("200 OK", "", 7, b"weights")]);
        let verified = std::cell::Cell::new(0);
        let repaired = prepare_from(
            &source,
            staged.plan(),
            &root.0,
            &client,
            &cancel,
            true,
            |event| {
                if let CacheProgress::Verified(bytes) = event {
                    verified.set(verified.get() + bytes);
                }
            },
        )
        .await
        .unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        // At the Hugging Face commit mapped from the catalogue revision, never the revision itself.
        assert!(requests[0].starts_with(&format!(
            "get /test/resolve/{}/visual/model.onnx ",
            "2".repeat(40)
        )));
        assert_eq!(repaired, cache);
        assert_eq!(fs::read(&model).unwrap(), b"weights");
        assert_eq!(verified.get(), 47, "repair must not count a file twice");
        // A source that keeps serving other bytes fails after that one repair, with nothing
        // unverified left where the runtime would load it.
        fs::write(&model, b"changed!").unwrap();
        let (source, server) = serve(vec![
            reply("200 OK", "", 7, b"changed"),
            reply("200 OK", "", 7, b"changed"),
        ]);
        assert_eq!(
            prepare_from(
                &source,
                staged.plan(),
                &root.0,
                &client,
                &cancel,
                true,
                |_| {}
            )
            .await
            .unwrap_err(),
            "model_download_hash_mismatch"
        );
        assert_eq!(server.join().unwrap().len(), 2);
        assert!(!cache.exists());
        assert!(!root
            .0
            .join(format!(
                ".staging-{}/clip/test/visual/model.onnx",
                staged.revision
            ))
            .exists());
    }

    #[test]
    fn every_catalogue_model_has_a_fixed_hugging_face_commit_and_every_kept_card_is_in_desktop() {
        assert_eq!(HUGGING_FACE, "https://huggingface.co/frameleaf");
        let catalogue: serde_json::Value =
            serde_json::from_str(include_str!("../../runtime/model-catalogue.json")).unwrap();
        let mut with_card = std::collections::BTreeSet::new();
        let mut decisive_profiles = 0;
        for profile in catalogue["profiles"].as_array().unwrap() {
            let name = profile["modelName"].as_str().unwrap();
            let revision = profile["modelSnapshotRevision"].as_str().unwrap();
            let commit = hugging_face_revision(name, revision)
                .unwrap_or_else(|| panic!("{name}@{revision} has no Hugging Face commit"));
            assert!(
                commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
                "{name}: {commit} is not a commit"
            );
            // Expanded (protocol 3) profiles and Epoch 32/45/48 desktop packs name the Hugging Face
            // commit itself, as do their twins for the server's own AI build.
            if profile["runtimeSourceRevision"] != "64eae8b8b2d8ef62db65f75bcc863f36667dd598"
                && profile["runtimeSourceRevision"] != "efe40ba9722bc39d1bb79ebc7764197e60c8e5cf"
                && profile["runtimeSourceRevision"] != "1e3da43d0e06a9050545bc45593686ced98b3332"
                && profile["spec"]["protocolVersion"] != 3
            {
                assert_ne!(commit, revision, "{name}");
            }
            // A runtime that hashes every file keeps the card, written from Desktop's own copy; a
            // decisive runtime keeps no card.
            let runtime = profile["runtimeSourceRevision"].as_str().unwrap();
            let artifacts = profile["artifactBytes"].as_object().unwrap();
            let decisive = DECISIVE_RUNTIMES.contains(&runtime);
            assert_eq!(
                artifacts.keys().all(|file| stored(file, runtime)),
                !decisive || !artifacts.keys().any(|file| non_deciding(file)),
                "{name} {runtime}"
            );
            // Epochs 33 to 44, 46 and 47 are the server's own AI build: no desktop runtime has these sources, so
            // Desktop never stages these profiles and carries no card for the models only they keep
            // one for.
            let server_only = [
                "5485717d8e1191260ee0b90eb29ac628d97fa36f",
                "ef88a7d78f77e21470ceab5ecef17ad9525439e8",
                "4bf4c47776a0e7a045f4d39a3c4229a96ef51b2a",
                "98f672e65a34ab38aefc0a186aa2d4882efe7032",
                "4c79a91b6302cc5c918d9a3da63c02186cea716c",
                "53aab4832ed3549baf6cf3fdd405b891e5436576",
                "ae95e1bcd8ef5d3d2edafb3670be9b6a6f5a842e",
                "13be975a95ae220a92cd5792340b2d27b3db7252",
                "22cb89e0d7e35c37706dce81e08a4a4043456b58",
                "761e1a283974a38fdcc4095c3a591208dca76cfe",
                "6e528585c9c998a722d177336172f4b117131eae",
                "4e54a3244556ca5036e40a6a0dc0c992f51b0326",
                "da0399e4b682b3bae6f29f01114abaa9c039ba63",
                "01d29b2f8e0b0974baf601a0d104a3658f3bdb71",
            ]
            .contains(&runtime);
            for file in artifacts.keys().filter(|file| non_deciding(file)) {
                if !server_only
                    && file.to_ascii_lowercase().ends_with(".md")
                    && stored(file, runtime)
                {
                    let sha256 = profile["spec"]["models"][0]["artifacts"][file]
                        .as_str()
                        .unwrap();
                    let bytes = artifacts[file].as_u64().unwrap();
                    assert!(model_card(sha256, bytes).is_ok(), "{name} {file}");
                    with_card.insert(name);
                }
            }
            decisive_profiles += usize::from(decisive);
        }
        assert_eq!(
            with_card,
            std::collections::BTreeSet::from([
                "ViT-B-16-SigLIP-384__webli",
                "ViT-B-32__openai",
                "ViT-SO400M-16-SigLIP2-384__webli",
                "antelopev2",
                "buffalo_m",
                "buffalo_s",
            ])
        );
        // FL-1839 (epoch 22: 77 profiles) + direct-mode port (epoch 29: 77 profiles) +
        // concurrent CoreML accelerated runtime (epoch 31: 60 profiles) +
        // Epoch 32 GPU expansion (337 profiles) + Epoch 45 efe40ba972 + objectclear (339 profiles) +
        // Epoch 48 every model Desktop runs (295 profiles).
        assert_eq!(decisive_profiles, 1185);
        assert_eq!(hugging_face_revision("buffalo_l", &"0".repeat(40)), None);
        assert_eq!(
            hugging_face_revision("buffalo_s", "d09715916a0778919a770c343533641e250b8699"),
            None,
            "a revision belongs to its own model only"
        );
    }

    #[test]
    fn a_decisive_runtime_keeps_only_output_deciding_files_and_the_snapshot_ref() {
        let decisive = "d".repeat(40);
        for file in [
            "visual/model.onnx",
            "config.json",
            "textual/tokenizer.json",
            "LICENSE",
            "models--frameleaf--test/refs/main",
        ] {
            assert!(stored(file, &decisive), "{file}");
        }
        for file in [
            "README.md",
            "notes/Card.MD",
            ".gitattributes",
            "visual/.hidden",
        ] {
            assert!(!stored(file, &decisive), "{file}");
            assert!(
                stored(file, "25b22c16e47a27a2eb50017d838497abce850d11"),
                "{file}"
            );
        }
    }

    #[tokio::test]
    async fn a_cache_from_before_keeps_its_weights_and_loses_only_cards_and_dotfiles() {
        let root = Root::new();
        let revision = "1".repeat(40);
        let model = root.0.join(&revision).join("clip/test");
        for directory in ["visual", "models--frameleaf--test/refs"] {
            fs::create_dir_all(model.join(directory)).unwrap();
        }
        fs::write(model.join("visual/model.onnx"), b"weights").unwrap();
        fs::write(model.join("models--frameleaf--test/refs/main"), &revision).unwrap();
        fs::write(model.join("README.md"), b"card").unwrap();
        fs::write(model.join(".gitattributes"), b"attributes").unwrap();
        let reference = format!("{:x}", Sha256::digest(revision.as_bytes()));
        let full = serde_json::json!({
            "visual/model.onnx": weights_hash(),
            "models--frameleaf--test/refs/main": reference,
            "README.md": format!("{:x}", Sha256::digest(b"card")),
            ".gitattributes": format!("{:x}", Sha256::digest(b"attributes")),
        });
        fs::write(
            model.join(".frameleaf-staged.json"),
            serde_json::to_vec(&full).unwrap(),
        )
        .unwrap();
        // The plan of a decisive runtime: the same profile without the card and the dotfile.
        let hashes = serde_json::json!({
            "visual/model.onnx": weights_hash(),
            "models--frameleaf--test/refs/main": reference,
        });
        let sizes = std::collections::BTreeMap::from([
            ("visual/model.onnx".into(), 7),
            ("models--frameleaf--test/refs/main".into(), 40),
        ]);
        let plan = CachePlan {
            task: "clip",
            name: "test",
            revision: &revision,
            hashes: hashes.as_object().unwrap(),
            sizes: &sizes,
        };
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        // No download permission and no host: the cache is kept, not acquired again.
        let cache = prepare(plan, &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        assert_eq!(cache, root.0.join(&revision));
        assert_eq!(
            fs::read(model.join("visual/model.onnx")).unwrap(),
            b"weights"
        );
        assert!(!model.join("README.md").exists());
        assert!(!model.join(".gitattributes").exists());
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(model.join(".frameleaf-staged.json")).unwrap())
                .unwrap();
        assert_eq!(receipt, hashes);
        // A receipt that differs in a model file is not rewritten: the cache is repaired as before.
        let other = serde_json::json!({
            "visual/model.onnx": "0".repeat(64),
            "models--frameleaf--test/refs/main": reference,
            "README.md": format!("{:x}", Sha256::digest(b"card")),
        });
        fs::remove_file(model.join(".frameleaf-staged.json")).unwrap();
        fs::write(
            model.join(".frameleaf-staged.json"),
            serde_json::to_vec(&other).unwrap(),
        )
        .unwrap();
        assert_eq!(
            prepare(plan, &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap_err(),
            "model_download_permission_required"
        );
    }

    #[tokio::test]
    async fn a_pinned_card_is_written_from_desktop_and_the_rest_comes_from_hugging_face() {
        let root = Root::new();
        let card = MODEL_CARDS[0];
        let revision = "1".repeat(40);
        let hashes = serde_json::json!({
            "README.md": format!("{:x}", Sha256::digest(card)),
            "visual/model.onnx": weights_hash(),
            "models--frameleaf--test/refs/main": format!("{:x}", Sha256::digest(revision.as_bytes())),
        });
        let sizes = std::collections::BTreeMap::from([
            ("README.md".into(), card.len() as u64),
            ("visual/model.onnx".into(), 7),
            ("models--frameleaf--test/refs/main".into(), 40),
        ]);
        let (hugging_face, server) = serve(vec![reply("200 OK", "", 7, b"weights")]);
        let cache = prepare_from(
            &hugging_face,
            CachePlan {
                task: "clip",
                name: "test",
                revision: &revision,
                hashes: hashes.as_object().unwrap(),
                sizes: &sizes,
            },
            &root.0,
            &crate::transport::client().unwrap(),
            &AtomicBool::new(false),
            true,
            |_| {},
        )
        .await
        .unwrap();
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1, "only the weights are downloaded");
        assert!(requests[0].starts_with(&format!(
            "get /test/resolve/{}/visual/model.onnx ",
            "2".repeat(40)
        )));
        assert_eq!(fs::read(cache.join("clip/test/README.md")).unwrap(), card);
    }

    #[test]
    fn a_card_desktop_does_not_hold_is_refused() {
        let card = MODEL_CARDS[1];
        let sha256 = format!("{:x}", Sha256::digest(card));
        assert_eq!(model_card(&sha256, card.len() as u64).unwrap(), card);
        assert!(model_card(&sha256, card.len() as u64 + 1).is_err());
        assert!(model_card(&"a".repeat(64), card.len() as u64).is_err());
    }

    #[tokio::test]
    async fn a_revision_without_a_hugging_face_commit_is_refused_without_a_request() {
        let root = Root::new();
        let revision = "3".repeat(40);
        let hashes = serde_json::json!({"visual/model.onnx": weights_hash()});
        let sizes = std::collections::BTreeMap::from([("visual/model.onnx".into(), 7)]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = format!("http://{}", listener.local_addr().unwrap());
        let result = prepare_from(
            &source,
            CachePlan {
                task: "clip",
                name: "test",
                revision: &revision,
                hashes: hashes.as_object().unwrap(),
                sizes: &sizes,
            },
            &root.0,
            &crate::transport::client().unwrap(),
            &AtomicBool::new(false),
            true,
            |_| {},
        )
        .await;
        assert_eq!(result.unwrap_err(), "model_download_invalid");
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err(), "the source was contacted");
        assert!(!root.0.join(&revision).exists());
    }

    #[tokio::test]
    async fn a_missing_model_file_or_folder_is_downloaded_again_instead_of_failing_for_ever() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let model = cache.join("clip/test/visual/model.onnx");
        for (folder, code) in [
            (false, "model_file_unavailable"),
            (true, "runtime_file_unavailable"),
        ] {
            if folder {
                fs::remove_dir_all(model.parent().unwrap()).unwrap();
            } else {
                fs::remove_file(&model).unwrap();
            }
            // The check alone reports what is missing; the repair acquires it again.
            assert_eq!(
                prepare_once(
                    "http://127.0.0.1:1",
                    staged.plan(),
                    &root.0,
                    &client,
                    &cancel,
                    false,
                    |_| {}
                )
                .await
                .unwrap_err(),
                code
            );
            let (source, server) = serve(vec![reply("200 OK", "", 7, b"weights")]);
            let repaired = prepare_from(
                &source,
                staged.plan(),
                &root.0,
                &client,
                &cancel,
                true,
                |_| {},
            )
            .await
            .unwrap();
            assert_eq!(server.join().unwrap().len(), 1, "{code}");
            assert_eq!(repaired, cache);
            assert_eq!(fs::read(&model).unwrap(), b"weights");
        }
    }

    #[test]
    fn prune_removes_only_unreferenced_revisions_and_old_staging_inside_the_cache_root() {
        let root = Root::new();
        let models = root.0.join("models");
        let (current, superseded, outside) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
        let staging = format!(".staging-{}", "4".repeat(40));
        for directory in [
            models.join(&current),
            models.join(&superseded),
            models.join(&staging),
            models.join("notes"),
            root.0.join(&outside),
        ] {
            fs::create_dir_all(directory.join("clip")).unwrap();
            fs::write(directory.join("clip/model.onnx"), b"weights").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.0.join(&outside), models.join("5".repeat(40))).unwrap();
        let referenced = std::collections::BTreeSet::from([current.clone()]);
        prune(&models, &referenced, SystemTime::now()).unwrap();
        assert!(!models.join(&superseded).exists());
        for kept in [
            models.join(&current),
            models.join(&staging),
            models.join("notes"),
            root.0.join(&outside),
        ] {
            assert!(kept.join("clip/model.onnx").exists(), "{kept:?}");
        }
        #[cfg(unix)]
        assert!(fs::symlink_metadata(models.join("5".repeat(40))).is_ok());
        prune(
            &models,
            &referenced,
            SystemTime::now() + STAGING_RETENTION + Duration::from_secs(60),
        )
        .unwrap();
        assert!(!models.join(&staging).exists());
        assert!(models.join(&current).join("clip/model.onnx").exists());
        for escape in [
            format!("../{outside}"),
            root.0.join(&outside).display().to_string(),
        ] {
            assert!(remove_contained(&models, &escape).is_err());
        }
        assert!(root.0.join(&outside).join("clip/model.onnx").exists());
    }

    #[test]
    fn scratch_prune_never_removes_scratch_a_worker_owns_or_anything_else() {
        let root = Root::new();
        let scratch = root.0.join("scratch");
        let id = || format!("inference-{}", uuid::Uuid::new_v4());
        let (owned, released, legacy, other) = (id(), id(), id(), "inference-notes".to_string());
        for name in [&owned, &released, &legacy, &other] {
            fs::create_dir_all(scratch.join(name).join("cache")).unwrap();
            fs::write(scratch.join(name).join("cache/blob"), b"scratch").unwrap();
        }
        fs::write(scratch.join("report.json"), b"file").unwrap();
        let outside = root.0.join(id());
        fs::create_dir_all(&outside).unwrap();
        #[cfg(unix)]
        let link = id();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, scratch.join(&link)).unwrap();
        let owner = |name: &str| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(
                    scratch
                        .join(name)
                        .join(crate::native_runtime::SCRATCH_OWNER),
                )
                .unwrap()
        };
        let held = owner(&owned);
        held.try_lock().unwrap();
        drop(owner(&released));
        let later = SystemTime::now() + STAGING_RETENTION + Duration::from_secs(60);
        prune_scratch(&scratch, SystemTime::now()).unwrap();
        // The lock is free: its worker has gone. No owner record: unknown, so it is kept for now.
        assert!(!scratch.join(&released).exists());
        for kept in [&owned, &legacy, &other] {
            assert!(scratch.join(kept).join("cache/blob").exists(), "{kept}");
        }
        prune_scratch(&scratch, later).unwrap();
        assert!(!scratch.join(&legacy).exists());
        // A running worker's scratch survives however old it is; so does anything unrecognised.
        assert!(scratch.join(&owned).join("cache/blob").exists());
        assert!(scratch.join(&other).join("cache/blob").exists());
        assert!(scratch.join("report.json").exists());
        assert!(outside.exists());
        #[cfg(unix)]
        assert!(fs::symlink_metadata(scratch.join(&link)).is_ok());
        drop(held);
        prune_scratch(&scratch, SystemTime::now()).unwrap();
        assert!(!scratch.join(&owned).exists());
    }

    #[test]
    fn model_set_prune_keeps_the_active_set_and_everything_outside_the_set_root() {
        let root = Root::new();
        let sets = root.0.join("model-sets");
        let (active, superseded) = ("a".repeat(64), "b".repeat(64));
        let staging = format!(".composition-{}", uuid::Uuid::new_v4());
        let outside = root.0.join("c".repeat(64));
        for directory in [
            sets.join(&active),
            sets.join(&superseded),
            sets.join(&staging),
            sets.join("notes"),
            outside.clone(),
        ] {
            fs::create_dir_all(directory.join("clip")).unwrap();
            fs::write(directory.join("clip/model.onnx"), b"weights").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, sets.join("d".repeat(64))).unwrap();
        prune_model_sets(&sets, &sets.join(&active), SystemTime::now()).unwrap();
        assert!(!sets.join(&superseded).exists());
        for kept in [
            sets.join(&active),
            sets.join(&staging),
            sets.join("notes"),
            outside.clone(),
        ] {
            assert!(kept.join("clip/model.onnx").exists(), "{kept:?}");
        }
        #[cfg(unix)]
        assert!(fs::symlink_metadata(sets.join("d".repeat(64))).is_ok());
        let later = SystemTime::now() + STAGING_RETENTION + Duration::from_secs(60);
        // A selection served straight from one model cache has no set: every set is superseded,
        // and a path that merely shares the active set's name elsewhere protects nothing here.
        prune_model_sets(&sets, &outside, later).unwrap();
        assert!(!sets.join(&active).exists());
        assert!(!sets.join(&staging).exists());
        assert!(sets.join("notes/clip/model.onnx").exists());
        assert!(outside.join("clip/model.onnx").exists());
        // A missing set root is nothing to prune.
        prune_model_sets(&root.0.join("absent"), &outside, later).unwrap();
    }

    #[tokio::test]
    async fn prepare_fast_checks_inventory_and_allows_finder_metadata_files() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let model = cache.join("clip/test");

        // Finder/Explorer metadata files are ignored on fast hits.
        fs::write(model.join(".DS_Store"), b"finder").unwrap();
        fs::write(model.join("visual/Thumbs.db"), b"explorer").unwrap();
        let verified = std::sync::atomic::AtomicU64::new(0);
        let hit = prepare_fast(staged.plan(), &root.0, &client, &cancel, false, |event| {
            if let CacheProgress::Verified(bytes) = event {
                verified.fetch_add(bytes, Ordering::AcqRel);
            }
        })
        .await
        .unwrap();
        assert_eq!(hit, cache);
        assert_eq!(verified.load(Ordering::Acquire), 47);

        // An unexpected extra file must miss the fast hit and trigger repair fallback.
        fs::write(model.join("visual/unexpected.bin"), b"extra").unwrap();
        let err = prepare_fast(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap_err();
        assert_eq!(err, "model_download_permission_required");
        assert!(!cache.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_fast_uses_a_linked_artifact_directory() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let visual = cache.join("clip/test/visual");
        let outside = root.0.join("outside-visual");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("model.onnx"), b"weights").unwrap();
        fs::remove_dir_all(&visual).unwrap();
        std::os::unix::fs::symlink(&outside, &visual).unwrap();

        // The linked folder holds the verified weights: it is used, with no download.
        prepare_fast(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        assert_eq!(fs::read(outside.join("model.onnx")).unwrap(), b"weights");
        // The full preparation path accepts it too, and a linked weight in a plain folder.
        prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        fs::remove_file(&visual).unwrap();
        fs::create_dir(&visual).unwrap();
        std::os::unix::fs::symlink(outside.join("model.onnx"), visual.join("model.onnx")).unwrap();
        for _ in 0..2 {
            prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap();
        }
        prepare_fast(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        assert!(cache.join("clip/test").is_dir());
        assert_eq!(fs::read(outside.join("model.onnx")).unwrap(), b"weights");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn receipt_migration_deletes_nothing_through_a_link() {
        // `linked` names what is replaced by a link: the task directory, or the obsolete
        // file's own parent, pointed back inside the model.
        for linked in ["task", "parent"] {
            let root = Root::new();
            let revision = "1".repeat(40);
            let model = root.0.join(&revision).join("clip/test");
            for directory in ["visual", "models--frameleaf--test/refs"] {
                fs::create_dir_all(model.join(directory)).unwrap();
            }
            fs::write(model.join("visual/model.onnx"), b"weights").unwrap();
            fs::write(model.join("models--frameleaf--test/refs/main"), &revision).unwrap();
            let card = if linked == "parent" {
                fs::write(model.join("visual/README.md"), b"card").unwrap();
                std::os::unix::fs::symlink(model.join("visual"), model.join("docs")).unwrap();
                "docs/README.md"
            } else {
                fs::write(model.join("README.md"), b"card").unwrap();
                "README.md"
            };
            let reference = format!("{:x}", Sha256::digest(revision.as_bytes()));
            let mut full = serde_json::json!({
                "visual/model.onnx": weights_hash(),
                "models--frameleaf--test/refs/main": reference,
            });
            full[card] = format!("{:x}", Sha256::digest(b"card")).into();
            let receipt = serde_json::to_vec(&full).unwrap();
            fs::write(model.join(".frameleaf-staged.json"), &receipt).unwrap();
            let kept = if linked == "task" {
                let task = root.0.join(&revision).join("clip");
                let elsewhere = root.0.join("elsewhere");
                fs::rename(&task, &elsewhere).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &task).unwrap();
                elsewhere.join("test")
            } else {
                model.clone()
            };
            let hashes = serde_json::json!({
                "visual/model.onnx": weights_hash(),
                "models--frameleaf--test/refs/main": reference,
            });
            drop_non_deciding_files(&model, hashes.as_object().unwrap(), &AtomicBool::new(false))
                .unwrap();
            let card = if linked == "parent" {
                "visual/README.md"
            } else {
                "README.md"
            };
            assert_eq!(fs::read(kept.join(card)).unwrap(), b"card", "{linked}");
            assert_eq!(
                fs::read(kept.join(".frameleaf-staged.json")).unwrap(),
                receipt,
                "{linked}"
            );
        }
    }

    #[tokio::test]
    async fn prepare_fast_rejects_receipt_with_trailing_newline() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let receipt = cache.join("clip/test/.frameleaf-staged.json");
        let mut bytes = fs::read(&receipt).unwrap();
        bytes.push(b'\n');
        fs::write(&receipt, &bytes).unwrap();

        let err = prepare_fast(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap_err();
        assert_eq!(err, "model_download_permission_required");
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn prepare_fast_respects_cancellation_before_and_during_verified_progress() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let cache = prepare(staged.plan(), &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        assert!(cache.exists());

        // Cancelled before fast hit emits Verified.
        let precancelled = AtomicBool::new(true);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = prepare_fast(
            staged.plan(),
            &root.0,
            &client,
            &precancelled,
            false,
            |_| {
                calls.fetch_add(1, Ordering::AcqRel);
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, "worker_setup_cancelled");
        assert_eq!(calls.load(Ordering::Acquire), 0);

        // Cancelled inside the Verified progress callback must not return Ok(active).
        let during = AtomicBool::new(false);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let err = prepare_fast(staged.plan(), &root.0, &client, &during, false, |event| {
            if matches!(event, CacheProgress::Verified(_)) {
                calls.fetch_add(1, Ordering::AcqRel);
                during.store(true, Ordering::Release);
            }
        })
        .await
        .unwrap_err();
        assert_eq!(err, "worker_setup_cancelled");
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn shared_snapshot_revision_preserves_sibling_task_on_stage_and_repair() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);

        // Stage first task (`clip`).
        let clip_plan = staged.plan();
        prepare(clip_plan, &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap();
        let clip_dir = root
            .0
            .join(clip_plan.revision)
            .join("clip")
            .join(clip_plan.name);
        assert!(clip_dir.join("visual/model.onnx").is_file());

        // Stage a sibling task (`subject-matte`) under the SAME snapshot revision + model name
        // via `prepare_from` so it goes through staging -> publication while `clip` exists.
        let matte_hashes = serde_json::json!({
            "visual/model.onnx": weights_hash(),
            "models--frameleaf--test/refs/main": format!("{:x}", Sha256::digest(clip_plan.revision.as_bytes())),
        });
        let matte_sizes = std::collections::BTreeMap::from([
            ("visual/model.onnx".into(), 7),
            ("models--frameleaf--test/refs/main".into(), 40),
        ]);
        let matte_plan = CachePlan {
            task: "subject-matte",
            name: clip_plan.name,
            revision: clip_plan.revision,
            hashes: matte_hashes.as_object().unwrap(),
            sizes: &matte_sizes,
        };
        let (hugging_face, server) = serve(vec![reply("200 OK", "", 7, b"weights")]);
        prepare_from(
            &hugging_face,
            matte_plan,
            &root.0,
            &client,
            &cancel,
            true,
            |_| {},
        )
        .await
        .unwrap();
        let _ = server.join().unwrap();
        let matte_dir = root
            .0
            .join(clip_plan.revision)
            .join("subject-matte")
            .join(clip_plan.name);
        assert!(clip_dir.join("visual/model.onnx").is_file());
        assert!(matte_dir.join("visual/model.onnx").is_file());

        // Corrupt `subject-matte`'s file to trigger repair in `prepare_fast`; `clip` must remain intact!
        fs::write(matte_dir.join("visual/model.onnx"), b"corrupted").unwrap();
        let err = prepare_fast(matte_plan, &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap_err();
        assert_eq!(err, "model_download_permission_required");
        assert!(
            clip_dir.join("visual/model.onnx").is_file(),
            "repairing sibling task must preserve existing task cache"
        );
        assert!(
            !matte_dir.exists(),
            "corrupted task directory should be cleaned up during repair"
        );
    }

    #[tokio::test]
    async fn non_directory_active_model_entry_is_repaired_and_a_linked_one_is_never_deleted() {
        let root = Root::new();
        let staged = Staged::new(&root.0);
        let plan = staged.plan();
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);

        let rev_dir = root.0.join(plan.revision);
        let task_dir = rev_dir.join(plan.task);
        fs::create_dir_all(&task_dir).unwrap();
        let model_entry = task_dir.join(plan.name);

        // Ordinary regular file at active_model must trigger repair -> model_download_permission_required.
        fs::write(&model_entry, b"not-a-directory").unwrap();
        let err = prepare_fast(plan, &root.0, &client, &cancel, false, |_| {})
            .await
            .unwrap_err();
        assert_eq!(err, "model_download_permission_required");
        assert!(
            !model_entry.exists(),
            "repair should have removed non-directory entry"
        );

        // A linked model directory is followed like any other, and its target is kept.
        #[cfg(unix)]
        {
            fs::create_dir_all(&task_dir).unwrap();
            let target = root.0.join("elsewhere");
            fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, &model_entry).unwrap();
            let err = prepare_fast(plan, &root.0, &client, &cancel, false, |_| {})
                .await
                .unwrap_err();
            // Followed, found empty, and reported: repair never deletes through a link.
            assert_eq!(err, "runtime_file_unavailable");
            assert!(target.is_dir());
        }
    }
}

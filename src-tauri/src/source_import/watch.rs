//! Reconcile an approved folder in the background using the verified copy executor.

use super::*;
use std::collections::HashSet;
use std::time::Duration;

const STATE: &str = "watch.json";
const SCAN_INTERVAL: Duration = if cfg!(test) {
    Duration::from_millis(5)
} else {
    Duration::from_secs(60)
};
/// The longest pause between attempts after repeated failures.
const MAX_BACKOFF: Duration = if cfg!(test) {
    Duration::from_millis(40)
} else {
    Duration::from_secs(15 * 60)
};
/// The longest pause between looks at a folder where nothing has been changing.
const MAX_QUIET: Duration = if cfg!(test) {
    Duration::from_millis(40)
} else {
    Duration::from_secs(10 * 60)
};
/// Verified keys kept in the state file itself; a signed journal file stays under 4 MiB.
const SEGMENT_KEYS: usize = 40_000;
const MAX_SEGMENTS: u32 = 4096;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchState {
    source: String,
    active: Option<String>,
    verified: BTreeSet<String>,
    /// Full sets of verified keys moved to their own signed files, so the record of what the
    /// server verified has no ceiling and a verified file is never sent again.
    #[serde(default, skip_serializing_if = "is_zero")]
    segments: u32,
}
fn is_zero(value: &u32) -> bool {
    *value == 0
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    source: String,
    index: u32,
    keys: BTreeSet<String>,
}
fn segment_name(index: u32) -> String {
    format!("watch-verified-{index}.json")
}
fn parse_hex_key(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// The verified keys of every sealed segment, read once and kept compactly in memory while the watcher runs.
#[derive(Default)]
struct Sealed {
    segments: u32,
    keys: HashSet<[u8; 32]>,
}
impl Sealed {
    fn sync(
        &mut self,
        journal: &Journal,
        state: &WatchState,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        if self.segments > state.segments {
            *self = Self::default();
        }
        while self.segments < state.segments {
            let segment: Segment = journal.read(&segment_name(self.segments), identity)?;
            if segment.source != state.source || segment.index != self.segments {
                return Err("source_journal_invalid".into());
            }
            self.keys.reserve(segment.keys.len());
            for key in segment.keys {
                let parsed = parse_hex_key(&key).ok_or("source_journal_invalid")?;
                self.keys.insert(parsed);
            }
            self.segments += 1;
        }
        Ok(())
    }
}
impl WatchState {
    fn load(
        journal: &Journal,
        consent: &Consent,
        identity: &DeviceIdentity,
    ) -> Result<Self, String> {
        let state: Self = match fs::symlink_metadata(journal.root.join(STATE)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self {
                source: consent.source_id().into(),
                ..Self::default()
            },
            _ => journal.read(STATE, identity)?,
        };
        if state.source != consent.source_id()
            || state.active.as_deref().is_some_and(|id| !uuid(id))
            || state.verified.len() > SEGMENT_KEYS + crate::photo_sources::BATCH_FILES
            || state.segments > MAX_SEGMENTS
        {
            return Err("source_journal_invalid".into());
        }
        Ok(state)
    }

    fn record(&mut self, files: &[String], position: usize, skipped: &BTreeSet<usize>) {
        self.verified.extend(
            files[..position]
                .iter()
                .enumerate()
                .filter(|(index, _)| !skipped.contains(index))
                .map(|(_, key)| key.clone()),
        );
        self.active = None;
    }

    /// Moves a full set of verified keys into its own signed file. The segment is durable before
    /// the state that counts it, so a stop in between only rewrites the same segment.
    fn seal(
        &mut self,
        journal: &Journal,
        sealed: &mut Sealed,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        if self.verified.len() < SEGMENT_KEYS {
            return Ok(());
        }
        if self.segments >= MAX_SEGMENTS {
            return Err("source_watch_history_full".into());
        }
        sealed.sync(journal, self, identity)?;
        let segment = Segment {
            source: self.source.clone(),
            index: self.segments,
            keys: std::mem::take(&mut self.verified),
        };
        journal.write(&segment_name(segment.index), &segment, identity)?;
        sealed.keys.reserve(segment.keys.len());
        for key in segment.keys {
            let parsed = parse_hex_key(&key).ok_or("source_journal_invalid")?;
            sealed.keys.insert(parsed);
        }
        sealed.segments += 1;
        self.segments += 1;
        Ok(())
    }
}

fn file_key(file: &SourceFile) -> Result<String, String> {
    digest(&(
        &file.relative,
        file.watch_version
            .as_ref()
            .ok_or("source_journal_invalid")?,
    ))
}

fn file_key_bytes(file: &SourceFile) -> Result<[u8; 32], String> {
    let encoded = serde_json::to_vec(&(
        &file.relative,
        file.watch_version
            .as_ref()
            .ok_or("source_journal_invalid")?,
    ))
    .map_err(|_| "source_journal_invalid")?;
    Ok(Sha256::digest(&encoded).into())
}

pub(super) fn batch(journal: &Journal) -> Result<Journal, String> {
    let root = journal.root.join("watch-batch");
    crate::runtime_store::private_directory(&root)?;
    crate::runtime_store::private_directory(&root.join("stage"))?;
    Ok(Journal { root })
}

fn idle(consent: &Consent, state: &str) -> ImportView {
    ImportView {
        state: state.into(),
        source_id: consent.source_id().into(),
        ..ImportView::default()
    }
}

pub(super) fn status(
    base: &Path,
    saved: &SavedConnection,
    consent: &Consent,
    identity: &DeviceIdentity,
) -> Result<ImportView, String> {
    check_location(base, consent.approval(saved, identity)?)?;
    let journal = Journal::new(base, consent.source_id())?;
    status_at(&journal, saved, consent, identity)
}

fn status_at(
    journal: &Journal,
    saved: &SavedConnection,
    consent: &Consent,
    identity: &DeviceIdentity,
) -> Result<ImportView, String> {
    let state = WatchState::load(journal, consent, identity)?;
    if state.active.is_none() {
        return Ok(idle(consent, "watch-paused"));
    }
    let (manifest, cursor) = load(&batch(journal)?, identity, consent, saved)?;
    if state.active.as_deref() != Some(&manifest.id) {
        return Err("source_journal_invalid".into());
    }
    Ok(view(&manifest, &cursor, "watch-paused", None))
}

/// How many files of this folder the server has verified. ponytail: a sealed segment counts as
/// `SEGMENT_KEYS`, so a folder past 40,000 files may read a little low; count segments exactly if
/// that ever matters.
pub(super) fn verified_count(
    base: &Path,
    consent: &Consent,
    identity: &DeviceIdentity,
) -> Result<u64, String> {
    let state = WatchState::load(&Journal::new(base, consent.source_id())?, consent, identity)?;
    Ok(state.verified.len() as u64 + u64::from(state.segments) * SEGMENT_KEYS as u64)
}

/// FL-1038: forgets which files of this folder the server verified, so its next pass sends each
/// one again. Nothing when a batch is under way (false): forgetting then would lose its place.
/// The folder's job must be stopped.
pub(super) fn forget_verified(
    base: &Path,
    consent: &Consent,
    identity: &DeviceIdentity,
) -> Result<bool, String> {
    let journal = Journal::new(base, consent.source_id())?;
    let state = WatchState::load(&journal, consent, identity)?;
    if state.active.is_some() {
        return Ok(false);
    }
    // The state first: segments it no longer counts are only ever written over.
    match fs::remove_file(journal.root.join(STATE)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err("source_journal_invalid".into())
        }
        _ => {}
    }
    for index in 0..state.segments {
        let _ = fs::remove_file(journal.root.join(segment_name(index)));
    }
    Ok(true)
}

pub(super) fn history_run(
    journal: &Journal,
    saved: &SavedConnection,
    consent: &Consent,
    identity: &DeviceIdentity,
) -> Result<Option<(Manifest, Cursor)>, String> {
    let state = WatchState::load(journal, consent, identity)?;
    let batch = Journal {
        root: journal.root.join("watch-batch"),
    };
    let run = history::snapshot(&batch, saved, consent, identity)?;
    Ok(run.filter(|(manifest, cursor)| match &state.active {
        Some(id) => id == &manifest.id,
        None => cursor.state == "complete",
    }))
}

fn check_location(base: &Path, approval: &crate::copy_source::CopyApproval) -> Result<(), String> {
    if base.starts_with(approval.root()) || approval.root().starts_with(base) {
        return Err("source_staging_overlap".into());
    }
    Ok(())
}

fn watch_manifest(
    consent: &Consent,
    approval: &crate::copy_source::CopyApproval,
    scan: crate::photo_sources::FolderScan,
) -> Result<Manifest, String> {
    let mut manifest = make_manifest(consent, approval, scan, None)?;
    // Availability from the full scan is not a summary of this incremental batch.
    manifest.availability = None;
    // Incremental watch batches stand on their own: any files deferred by the batch cap are
    // picked up under a new batch id on the next scan rather than continued as one import.
    manifest.import = None;
    manifest.more = false;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn prepare_batch(
    journal: &Journal,
    batch: &Journal,
    watch: &mut WatchState,
    sealed: &HashSet<[u8; 32]>,
    set_aside: &HashSet<[u8; 32]>,
    observed: &mut HashSet<[u8; 32]>,
    consent: &Consent,
    approval: &crate::copy_source::CopyApproval,
    identity: &DeviceIdentity,
) -> Result<bool, String> {
    use crate::photo_sources::{Pin, BATCH_FILES};
    let verified_bytes: HashSet<[u8; 32]> = watch
        .verified
        .iter()
        .filter_map(|hex| parse_hex_key(hex))
        .collect();
    let mut new = Vec::new();
    let mut latest = HashSet::new();
    // FL-1039: a Photos library backs up only what the library shows; never a hidden photo.
    let allowed = crate::catalogs::allowed(&journal.root, consent);
    let pin = if allowed.is_some() {
        Pin::Library(Some(approval.root_identity()))
    } else {
        Pin::Watched(approval.root_identity())
    };
    // The folder is streamed: stop as soon as one batch of unverified files is collected.
    let mut scan = crate::photo_sources::scan_until(approval.root(), pin, &mut |file| {
        if allowed
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&file.relative))
        {
            return Ok(true);
        }
        let key = file_key_bytes(&file)?;
        if !sealed.contains(&key) && !set_aside.contains(&key) && !verified_bytes.contains(&key) {
            // Wait for a second scan so a file still being written is not imported immediately.
            if observed.contains(&key) {
                new.push(file);
            }
            latest.insert(key);
            if latest.len() >= BATCH_FILES {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    if scan.inventory.truncated {
        return Err("source_inventory_partial".into());
    }
    *observed = latest;
    if new.is_empty() {
        return Ok(false);
    }
    new.sort_by(|a, b| a.relative.cmp(&b.relative));
    scan.files = new;
    let manifest = watch_manifest(consent, approval, scan)?;
    // With no committed batch, these slots may contain a completed batch or a pre-launch
    // checkpoint. Both have empty staging. The active id is durable before any server call.
    if fs::read_dir(batch.root.join("stage"))
        .map_err(|_| "source_journal_invalid")?
        .next()
        .is_some()
    {
        return Err("source_journal_invalid".into());
    }
    batch.write("manifest.json", &manifest, identity)?;
    batch.write("cursor.json", &Cursor::new(&manifest)?, identity)?;
    watch.active = Some(manifest.id);
    journal.write(STATE, watch, identity)?;
    Ok(true)
}

/// Failures that only the person can resolve: the approval, the signed-in account or server, or
/// the signed journal itself is no longer what was approved. Everything else (a busy disk or
/// server, a dropped connection, a full staging volume) may pass, so the watcher tries again.
fn needs_person(code: &str) -> bool {
    matches!(
        code,
        "source_approval_required"
            | "source_approval_changed"
            | "source_approval_invalid"
            | "source_photo_session_changed"
            | "source_root_changed"
            | "source_download_permission_required"
            | "source_control_invalid"
            | "source_staging_overlap"
            | "source_watch_local_required"
            | "source_folder_invalid"
            | "source_folder_excluded"
            | "source_choose_photo_subfolder"
            | "source_package_requires_provider"
            | "source_journal_invalid"
            | "source_journal_too_large"
            | "source_stage_invalid"
            | "source_stage_changed"
            | "source_receipt_invalid"
            | "source_upload_journal_invalid"
            | "source_upload_binding_invalid"
            | "source_upload_receipt_invalid"
            | "source_upload_budget_exhausted"
            | "source_upload_budget_required"
            | "source_run_changed"
            | "source_run_terminal"
            | "source_watch_history_full"
            | "server_identity_changed"
            | "account_identity_changed"
            | "sign_in_required"
            | REVOKED
    ) || code.starts_with("source_album_")
        || ["server_http_", "source_upload_http_"]
            .iter()
            .any(|prefix| matches!(code.strip_prefix(prefix), Some("401" | "403")))
}
/// FL-1645: the folder was removed from Frameleaf on the server. The watcher stops; copies stay.
pub(crate) const REVOKED: &str = "source_revoked";
const REVOKED_MARK: &str = "revoked.json";
/// The server's answer about this folder, unless the person stops the watcher first.
async fn removed(
    client: &Client,
    origin: &url::Url,
    saved: &SavedConnection,
    consent: &Consent,
    cancel: &AtomicBool,
    wake: &tokio::sync::Notify,
) -> Option<bool> {
    tokio::select! {
        biased;
        _ = wait_cancelled(cancel, wake) => None,
        answer = consent.removed_on_server(client, origin, saved) => answer,
    }
}
/// Whether a folder marked as removed stays stopped, given the server's answer now. Only the
/// server taking the folder again clears the mark; no answer leaves it.
fn stays_revoked(journal: &Journal, answer: Option<bool>) -> bool {
    if answer == Some(false) {
        let _ = std::fs::remove_file(journal.root.join(REVOKED_MARK));
        return false;
    }
    true
}
fn retryable(code: &str) -> bool {
    !needs_person(code)
}
/// The pause before the next attempt: the scan interval, doubled after each failure in a row.
fn backoff(failures: u32) -> Duration {
    SCAN_INTERVAL
        .saturating_mul(1u32 << failures.min(16))
        .min(MAX_BACKOFF.max(SCAN_INTERVAL))
}

/// The pause before the next look: the scan interval, doubled after each look in a row that
/// found nothing new. ponytail: a quiet folder is walked every 10 minutes at most, so a new file
/// there can wait that long; use the system's file events if that latency ever matters.
fn quiet_pause(quiet: u32) -> Duration {
    SCAN_INTERVAL
        .saturating_mul(1u32 << quiet.min(16))
        .min(MAX_QUIET.max(SCAN_INTERVAL))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    client: &Client,
    origin: &url::Url,
    saved: &SavedConnection,
    identity: &DeviceIdentity,
    consent: &Consent,
    journal: &Journal,
    base: &Path,
    cancel: &AtomicBool,
    wake: &tokio::sync::Notify,
    gate: &(dyn Fn() -> Result<(), String> + Sync),
    notify: &(dyn Fn(ImportView) + Sync),
    transfer: &ImportTransfer,
) -> Result<(), String> {
    let approval = consent.approval(saved, identity)?;
    if journal.read::<bool>(REVOKED_MARK, identity).is_ok()
        && stays_revoked(
            journal,
            removed(client, origin, saved, consent, cancel, wake).await,
        )
    {
        return Err(REVOKED.into());
    }
    let batch = batch(journal)?;
    let mut observed = HashSet::new();
    let mut sealed = Sealed::default();
    let mut set_aside = HashSet::new();
    let mut backfill = true;
    let mut failures = 0;
    let mut quiet = 0u32;
    while !cancel.load(Ordering::Acquire) {
        let result = async {
            // Recheck the current session and pause state before inspecting any folder entries.
            gate()?;
            let mut watch = WatchState::load(journal, consent, identity)?;
            sealed.sync(journal, &watch, identity)?;
            if backfill && watch.active.is_none() {
                if let Ok(Some((manifest, cursor))) =
                    history::snapshot(&batch, saved, consent, identity)
                {
                    history::completed_watch(base, saved, identity, &manifest, &cursor);
                }
                backfill = false;
            }
            if watch.active.is_none()
                && !prepare_batch(
                    journal,
                    &batch,
                    &mut watch,
                    &sealed.keys,
                    &set_aside,
                    &mut observed,
                    consent,
                    approval,
                    identity,
                )?
            {
                return Ok(());
            }
            let (manifest, cursor) = load(&batch, identity, consent, saved)?;
            if watch.active.as_deref() != Some(&manifest.id) {
                return Err("source_journal_invalid".into());
            }
            if !matches!(cursor.state.as_str(), "complete" | "cancelled") {
                let _permit = transfer.acquire(cancel, wake).await?;
                notify(view(&manifest, &cursor, "copying", None));
                let publish = |value: ImportView| {
                    if value.state != "needs-attention"
                        || !value.code.as_deref().is_some_and(retryable)
                    {
                        notify(value);
                    }
                };
                execute_with_wake(
                    client,
                    origin,
                    saved,
                    identity,
                    consent,
                    &batch,
                    cancel,
                    Some(wake),
                    gate,
                    &publish,
                )
                .await?;
            }
            let (_, cursor) = load(&batch, identity, consent, saved)?;
            if cursor.state != "complete" {
                return Err("source_run_terminal".into());
            }
            history::completed_watch(base, saved, identity, &manifest, &cursor);
            backfill = false;
            let keys = manifest
                .files
                .iter()
                .map(file_key)
                .collect::<Result<Vec<_>, _>>()?;
            watch.record(&keys, cursor.position, &cursor.watch_skipped);
            // A refused file was not verified: it waits for the next start, or for a change to it.
            set_aside.extend(
                cursor
                    .refused
                    .keys()
                    .filter_map(|index| parse_hex_key(&keys[*index])),
            );
            watch.seal(journal, &mut sealed, identity)?;
            journal.write(STATE, &watch, identity)?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => {
                failures = 0;
                // Nothing new seen and nothing waiting for its second look.
                quiet = match observed.is_empty() {
                    true => quiet.saturating_add(1),
                    false => 0,
                };
                notify(idle(consent, "watching"));
            }
            Err(code) if cancel.load(Ordering::Acquire) => return Err(code),
            // "Not found" for a folder the server removed is final; for anything else it passes.
            Err(code)
                if code == "server_http_404"
                    && removed(client, origin, saved, consent, cancel, wake).await
                        == Some(true) =>
            {
                // Kept, so a restart (or a changed option starting every folder) does not
                // show it as watched again. Best effort: a full disk must not hide the reason.
                let _ = journal.write(REVOKED_MARK, &true, identity);
                return Err(REVOKED.into());
            }
            Err(code) if retryable(&code) => {
                failures += 1;
                quiet = 0;
                observed.clear();
                // The stored state may itself be what could not be read; keep watching.
                let mut value = status_at(journal, saved, consent, identity)
                    .unwrap_or_else(|_| idle(consent, "watching"));
                value.state = "watching".into();
                value.code = Some(code);
                notify(value);
            }
            Err(code) => return Err(code),
        }
        tokio::select! {
            biased;
            _ = wait_cancelled(cancel, wake) => break,
            _ = tokio::time::sleep(match failures {
                0 => quiet_pause(quiet.saturating_sub(1)),
                _ => backoff(failures),
            }) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quiet_folder_is_looked_at_less_often_up_to_a_ceiling() {
        assert_eq!(quiet_pause(0), SCAN_INTERVAL);
        assert_eq!(quiet_pause(1), SCAN_INTERVAL * 2);
        assert_eq!(quiet_pause(30), MAX_QUIET);
    }

    #[test]
    fn interrupted_inventory_retries_but_replaced_roots_require_approval() {
        assert!(retryable("source_inventory_unreadable"));
        assert!(retryable("source_inventory_partial"));
        assert!(!retryable("source_root_changed"));
    }

    #[tokio::test]
    async fn a_folder_removed_on_the_server_is_told_from_one_the_server_still_has() {
        use crate::copy_upload::tests::{protocol, Server};
        let (base, saved, identity, consent) = watched();
        let client = reqwest::Client::new();
        let server = Server::new(vec![
            protocol(409, "", r#"{"message":"photo_source_identity_changed"}"#),
            protocol(200, "", "{}"),
            protocol(404, "", r#"{"message":"Photo source unavailable"}"#),
            protocol(502, "", "Bad Gateway"),
        ]);
        let at = server.base.clone();
        let ask = || consent.removed_on_server(&client, &at, &saved);
        assert_eq!(ask().await, Some(true));
        // The server has it: keep trying.
        assert_eq!(ask().await, Some(false));
        // Anything else (the sign-in not found, a proxy while the server restarts) is no answer.
        assert_eq!(ask().await, None);
        assert_eq!(ask().await, None);
        assert!(server
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|(head, _)| head.starts_with("POST /api/photo-sources ")));
        drop(server);
        // A server that cannot be reached gives no answer, which is not a "no".
        assert_eq!(ask().await, None);

        // A removed folder stays stopped across restarts until the server takes it again.
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        journal.write(REVOKED_MARK, &true, &identity).unwrap();
        assert!(stays_revoked(&journal, None));
        assert!(stays_revoked(&journal, Some(true)));
        assert!(journal.read::<bool>(REVOKED_MARK, &identity).is_ok());
        assert!(!stays_revoked(&journal, Some(false)));
        assert!(journal.read::<bool>(REVOKED_MARK, &identity).is_err());
        let _ = fs::remove_dir_all(base);
    }

    /// A watched source folder with two photos, and its approval.
    fn watched() -> (PathBuf, SavedConnection, DeviceIdentity, Consent) {
        // Linux /tmp can be tmpfs, which is outside the watched-volume allowlist.
        #[cfg(target_os = "linux")]
        let fixture_parent = {
            let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
            fs::create_dir_all(&target).unwrap();
            target
        };
        #[cfg(not(target_os = "linux"))]
        let fixture_parent = std::env::temp_dir();
        let base = fs::canonicalize(fixture_parent)
            .unwrap()
            .join(format!("frameleaf-watch-{}", uuid::Uuid::new_v4()));
        crate::runtime_store::private_directory(&base).unwrap();
        let source = base.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("one.jpg"), b"first").unwrap();
        fs::write(source.join("two.jpg"), b"second").unwrap();
        let saved = SavedConnection {
            server: "https://nas.test/".into(),
            server_id: "nas".into(),
            account_id: "owner".into(),
            name: "Fixture".into(),
            token: "synthetic-token".into(),
            device_name: "Fixture".into(),
            mode: "client-worker".into(),
            device_id: Some("device".into()),
        };
        let identity = DeviceIdentity::generate();
        let picker = crate::source_consent::SourceConsent::default();
        let chosen = picker
            .select(picker.generation().unwrap(), source.clone())
            .unwrap();
        let mut consent = picker
            .approve(
                &saved,
                &identity,
                &chosen.selection_id,
                true,
                true,
                None,
                |_| Ok(()),
            )
            .unwrap();
        consent.registered = true;
        (base, saved, identity, consent)
    }

    #[test]
    fn the_watcher_keeps_running_after_a_transient_failure_and_backs_off() {
        assert!(retryable("source_stage_write_failed"));
        assert!(retryable("source_capacity_insufficient"));
        assert!(retryable("source_upload_capacity_exceeded"));
        assert!(retryable("server_http_404"));
        assert!(retryable("source_upload_http_503"));
        for code in [
            "source_approval_required",
            "source_journal_invalid",
            "server_identity_changed",
            "source_upload_budget_exhausted",
            "server_http_401",
            "source_upload_http_403",
            "source_album_unavailable_for_write",
            REVOKED,
        ] {
            assert!(!retryable(code), "{code}");
        }
        assert_eq!(backoff(0), SCAN_INTERVAL);
        assert_eq!(backoff(1), SCAN_INTERVAL * 2);
        assert!(backoff(2) > backoff(1));
        assert_eq!(backoff(40), MAX_BACKOFF);

        let (base, saved, identity, consent) = watched();
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        let cancel = AtomicBool::new(false);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        // The first pass fails as a full staging disk would; the third is the person stopping.
        let gate = || match calls.fetch_add(1, Ordering::AcqRel) {
            0 => Err("source_stage_write_failed".into()),
            1 => Ok(()),
            _ => {
                cancel.store(true, Ordering::Release);
                Err("source_copy_cancelled".into())
            }
        };
        let seen = Mutex::new(Vec::new());
        let notify = |value: ImportView| seen.lock().unwrap().push((value.state, value.code));
        let result = tauri::async_runtime::block_on(run(
            &transport::client().unwrap(),
            &url::Url::parse("http://127.0.0.1:9/").unwrap(),
            &saved,
            &identity,
            &consent,
            &journal,
            &base,
            &cancel,
            &tokio::sync::Notify::new(),
            &gate,
            &notify,
            &ImportTransfer::default(),
        ));
        assert_eq!(result.unwrap_err(), "source_copy_cancelled");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (
                    "watching".to_string(),
                    Some("source_stage_write_failed".to_string())
                ),
                ("watching".to_string(), None),
            ]
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_verified_record_has_no_ceiling_and_sealed_files_are_never_selected_again() {
        let (base, saved, identity, consent) = watched();
        let approval = consent.approval(&saved, &identity).unwrap();
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        let batch = batch(&journal).unwrap();
        let mut state = WatchState::load(&journal, &consent, &identity).unwrap();
        let mut sealed = Sealed::default();
        // More verified files than the old 50,000 ceiling, recorded a batch at a time.
        for round in 0..6 {
            let keys: Vec<String> = (0..10_000)
                .map(|index| format!("{:064x}", round * 10_000 + index))
                .collect();
            state.record(&keys, keys.len(), &BTreeSet::new());
            state.seal(&journal, &mut sealed, &identity).unwrap();
            journal.write(STATE, &state, &identity).unwrap();
        }
        assert_eq!((state.segments, state.verified.len()), (1, 20_000));
        assert_eq!(sealed.keys.len(), 40_000);

        // After a restart every verified key is known again.
        let mut state = WatchState::load(&journal, &consent, &identity).unwrap();
        let mut restored = Sealed::default();
        restored.sync(&journal, &state, &identity).unwrap();
        assert_eq!(restored.keys.len() + state.verified.len(), 60_000);
        assert!(restored
            .keys
            .contains(&parse_hex_key(&format!("{:064x}", 0)).unwrap()));

        // A file whose verification lives only in a sealed segment is not imported again.
        let mut observed = HashSet::new();
        let none = HashSet::new();
        for _ in 0..2 {
            prepare_batch(
                &journal,
                &batch,
                &mut state,
                &none,
                &HashSet::new(),
                &mut observed,
                &consent,
                approval,
                &identity,
            )
            .unwrap();
        }
        let manifest: Manifest = batch.read("manifest.json", &identity).unwrap();
        assert_eq!(manifest.files.len(), 2);
        let verified: HashSet<[u8; 32]> = manifest
            .files
            .iter()
            .map(|file| file_key_bytes(file).unwrap())
            .collect();
        state.active = None;
        let mut observed = HashSet::new();
        for _ in 0..2 {
            assert!(!prepare_batch(
                &journal,
                &batch,
                &mut state,
                &verified,
                &HashSet::new(),
                &mut observed,
                &consent,
                approval,
                &identity
            )
            .unwrap());
        }
        assert!(observed.is_empty());

        // A segment that was replaced or belongs elsewhere is refused, not ignored.
        let other: Segment = journal.read(&segment_name(0), &identity).unwrap();
        journal
            .write(&segment_name(0), &Segment { index: 7, ..other }, &identity)
            .unwrap();
        assert!(Sealed::default().sync(&journal, &state, &identity).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_refused_file_is_not_selected_again_while_the_rest_of_the_folder_is() {
        let (base, saved, identity, consent) = watched();
        let approval = consent.approval(&saved, &identity).unwrap();
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        let batch = batch(&journal).unwrap();
        let mut state = WatchState::load(&journal, &consent, &identity).unwrap();
        let mut observed = HashSet::new();
        let none = HashSet::new();
        let mut select = |state: &mut WatchState, set_aside: &HashSet<[u8; 32]>| {
            state.active = None;
            for _ in 0..2 {
                prepare_batch(
                    &journal,
                    &batch,
                    state,
                    &none,
                    set_aside,
                    &mut observed,
                    &consent,
                    approval,
                    &identity,
                )
                .unwrap();
            }
            let manifest: Manifest = batch.read("manifest.json", &identity).unwrap();
            manifest.files
        };
        let files = select(&mut state, &HashSet::new());
        assert_eq!(files.len(), 2);
        let set_aside = HashSet::from([file_key_bytes(&files[0]).unwrap()]);
        let rest = select(&mut state, &set_aside);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].relative, files[1].relative);
        // Once changed, it is considered again.
        fs::write(
            base.join("source").join(&files[0].relative),
            b"changed since",
        )
        .unwrap();
        assert_eq!(select(&mut state, &set_aside).len(), 2);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_watcher_goes_on_past_a_refused_file_and_does_not_ask_for_it_again() {
        let (base, saved, identity, consent) = watched();
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        let cancel = AtomicBool::new(false);
        let server = super::super::tests::refusing(|line| {
            line.starts_with("POST /api/assets/uploads ").then(|| {
                crate::copy_upload::tests::protocol(409, "", r#"{"message":"deleted_by_owner"}"#)
            })
        });
        let scans = std::sync::atomic::AtomicUsize::new(0);
        let notify = |value: ImportView| {
            if value.state == "watching" && scans.fetch_add(1, Ordering::AcqRel) == 8 {
                cancel.store(true, Ordering::Release);
            }
        };
        tauri::async_runtime::block_on(run(
            &transport::client().unwrap(),
            &server.base,
            &saved,
            &identity,
            &consent,
            &journal,
            &base,
            &cancel,
            &tokio::sync::Notify::new(),
            &|| Ok(()),
            &notify,
            &ImportTransfer::default(),
        ))
        .unwrap();
        let state = WatchState::load(&journal, &consent, &identity).unwrap();
        assert_eq!((state.active, state.verified.len()), (None, 1));
        let requests = server.requests.lock().unwrap();
        let planned = requests.iter().filter(|(line, _)| line.contains("/items "));
        assert_eq!(planned.count(), 2);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn checkpoint_reconciles_new_files_and_refuses_a_replaced_root() {
        let (base, saved, identity, consent) = watched();
        let source = base.join("source");
        let approval = consent.approval(&saved, &identity).unwrap();
        let journal = Journal::new(&base, consent.source_id()).unwrap();
        let batch = batch(&journal).unwrap();
        let mut state = WatchState::load(&journal, &consent, &identity).unwrap();
        let mut observed = HashSet::new();
        assert!(!prepare_batch(
            &journal,
            &batch,
            &mut state,
            &HashSet::new(),
            &HashSet::new(),
            &mut observed,
            &consent,
            approval,
            &identity
        )
        .unwrap());
        assert!(prepare_batch(
            &journal,
            &batch,
            &mut state,
            &HashSet::new(),
            &HashSet::new(),
            &mut observed,
            &consent,
            approval,
            &identity
        )
        .unwrap());
        let manifest: Manifest = batch.read("manifest.json", &identity).unwrap();
        let versions = manifest
            .files
            .iter()
            .map(file_key)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        state.record(&versions, 2, &BTreeSet::from([1]));
        journal.write(STATE, &state, &identity).unwrap();

        fs::write(source.join("three.jpg"), b"new").unwrap();
        observed.clear(); // In-memory observations are rebuilt after restart.
        let mut state = WatchState::load(&journal, &consent, &identity).unwrap();
        let mut observed = HashSet::new();
        assert!(!prepare_batch(
            &journal,
            &batch,
            &mut state,
            &HashSet::new(),
            &HashSet::new(),
            &mut observed,
            &consent,
            approval,
            &identity
        )
        .unwrap());
        assert!(prepare_batch(
            &journal,
            &batch,
            &mut state,
            &HashSet::new(),
            &HashSet::new(),
            &mut observed,
            &consent,
            approval,
            &identity
        )
        .unwrap());
        let manifest: Manifest = batch.read("manifest.json", &identity).unwrap();
        assert_eq!(
            manifest
                .files
                .iter()
                .map(|file| file.relative.as_str())
                .collect::<Vec<_>>(),
            ["three.jpg", "two.jpg"]
        );

        fs::rename(&source, base.join("old")).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("private.jpg"), b"unapproved").unwrap();
        assert_eq!(
            crate::photo_sources::scan_batch(
                &source,
                crate::photo_sources::Pin::Watched(approval.root_identity()),
                None
            )
            .err()
            .as_deref(),
            Some("source_root_changed")
        );
        assert_eq!(fs::read(base.join("old/one.jpg")).unwrap(), b"first");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn only_verified_versions_are_remembered() {
        let mut watch = WatchState::default();
        let files = ["verified", "changed", "pending"].map(String::from);
        watch.record(&files, 2, &BTreeSet::from([1]));
        assert!(watch.verified.contains("verified"));
        assert!(!watch.verified.contains("changed"));
        assert!(!watch.verified.contains("pending"));
    }

    #[test]
    fn byte_capped_watch_batches_do_not_retain_whole_import_totals() {
        let (base, saved, identity, consent) = watched();
        let approval = consent.approval(&saved, &identity).unwrap();
        let size = 800 * (1u64 << 30); // 800 GiB each: two fit under the 2 TiB batch cap, third spills over.
        let make_scan = || crate::photo_sources::FolderScan {
            inventory: crate::photo_sources::FolderInventory {
                path: approval.root().display().to_string(),
                photos: 3,
                logical_bytes: size * 3,
                skipped: 0,
                truncated: false,
                availability: crate::source_metadata::AvailabilitySummary::default(),
                root_identity: None,
                media_identity: None,
                empty: 0,
            },
            files: ["a.mov", "b.mov", "c.mov"]
                .into_iter()
                .map(|name| SourceFile {
                    relative: name.into(),
                    bytes: size,
                    watch_version: Some(format!("v-{name}")),
                })
                .collect(),
            unreadable: BTreeMap::new(),
            more: false,
        };

        // Ordinary imports preserve continuation metadata (`import` and `more`).
        let ordinary = make_manifest(&consent, approval, make_scan(), None).unwrap();
        assert_eq!(ordinary.files.len(), 2);
        assert!(ordinary.more);
        let totals = ordinary
            .import
            .as_ref()
            .expect("ordinary import tracks whole-import totals");
        assert_eq!(totals.files, 3);
        assert_eq!(totals.bytes, size * 3);

        // Incremental watch batches stand on their own without whole-import continuation totals.
        let watched_manifest = watch_manifest(&consent, approval, make_scan()).unwrap();
        assert_eq!(watched_manifest.files.len(), 2);
        assert_eq!(watched_manifest.total_bytes, size * 2);
        assert!(watched_manifest.import.is_none());
        assert!(!watched_manifest.more);
        assert!(watched_manifest.availability.is_none());

        let mut cursor = Cursor::new(&watched_manifest).unwrap();
        cursor.position = 2;
        cursor.state = "complete".into();
        let entry = serde_json::to_value(history::Entry::from_run(
            history::Kind::Watch,
            &watched_manifest,
            &cursor,
            false,
        ))
        .unwrap();
        assert_eq!(entry["status"], "complete");
        assert_eq!(entry["verified"], 2);
        assert_eq!(entry["total"], 2);

        fs::remove_dir_all(base).unwrap();
    }
}

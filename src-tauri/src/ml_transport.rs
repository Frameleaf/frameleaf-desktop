use crate::{
    connection::{normalize_server, DeviceIdentity, SavedConnection},
    credentials,
    hardware_profile::DesktopHardwareProfile,
    transport,
    worker::{bind_renewal, reserve_proof_batched_at, SavedWorker, SessionResponse},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{Client, Method, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, AtomicI64, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard};
use url::Url;
use uuid::Uuid;

use crate::{
    model_catalogue::ApprovedProfile,
    native_runtime::{digest_valid, QualifiedRuntime},
    runtime_store::{InstalledRuntime, RuntimeAttestation, Staging},
};

// Every field is compared with what this computer derives itself; a field a newer server adds
// is not one of them and is ignored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChallengeResponse {
    id: String,
    model_key: String,
    spec_json: String,
    binding_sha256: String,
    fixture_base64: String,
    manifest_sha256: String,
    expires_at: String,
    report_sha256: Option<String>,
}

struct ChallengeAuthority {
    server_id: String,
    account_id: String,
    device_id: String,
    session_id: String,
    authorization_epoch: u32,
}
impl ChallengeAuthority {
    fn from_worker(worker: &SavedWorker) -> Self {
        Self {
            server_id: worker.server_id.clone(),
            account_id: worker.account_id.clone(),
            device_id: worker.device_id.clone(),
            session_id: worker.session_id.clone(),
            authorization_epoch: worker.authorization_epoch,
        }
    }
    fn matches_association(&self, worker: &SavedWorker) -> bool {
        self.server_id == worker.server_id
            && self.account_id == worker.account_id
            && self.device_id == worker.device_id
            && self.session_id == worker.session_id
            && self.authorization_epoch == worker.authorization_epoch
    }
}

/// Bound to a compiled profile and a locally verified signed runtime; no NAS-selected code or fixture.
/// ```compile_fail
/// let _: frameleaf_desktop::ml_transport::QualificationChallenge = serde_json::from_str("{}").unwrap();
/// ```
pub struct QualificationChallenge {
    authority: ChallengeAuthority,
    id: String,
    spec: Vec<u8>,
    fixture: Vec<u8>,
    binding_sha256: String,
    manifest_sha256: String,
    expires_at: i64,
    report_sha256: Option<String>,
}
impl QualificationChallenge {
    pub fn bind(
        worker: &SavedWorker,
        profile: &ApprovedProfile,
        attestation: &RuntimeAttestation,
        raw: &[u8],
        at: i64,
    ) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > 4 * 1024 * 1024 {
            return Err("worker_challenge_invalid".into());
        }
        let response: ChallengeResponse =
            serde_json::from_slice(raw).map_err(|_| "worker_challenge_invalid")?;
        let (spec, fixture) = profile.challenge(&response.id)?;
        let expires_at = millis(&response.expires_at)?;
        let digest_valid = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if response.model_key != profile.model_key()
            || response.spec_json.as_bytes() != spec
            || response.binding_sha256 != hash(&spec)
            || response.manifest_sha256 != attestation.manifest_sha256()
            || response.fixture_base64 != STANDARD.encode(&fixture)
            || response
                .report_sha256
                .as_ref()
                .is_some_and(|value| !digest_valid(value))
            || expires_at <= at
            || expires_at > at + 720_000
            || expires_at > millis(&worker.expires_at)?
        {
            return Err("worker_challenge_invalid".into());
        }
        Ok(Self {
            authority: ChallengeAuthority::from_worker(worker),
            id: response.id,
            spec,
            fixture,
            binding_sha256: response.binding_sha256,
            manifest_sha256: response.manifest_sha256,
            expires_at,
            report_sha256: response.report_sha256,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn specification(&self) -> &[u8] {
        &self.spec
    }
    pub fn fixture(&self) -> &[u8] {
        &self.fixture
    }
    pub fn report_sha256(&self) -> Option<&str> {
        self.report_sha256.as_deref()
    }
    pub fn validate_authority(&self, worker: &SavedWorker) -> Result<(), String> {
        // As the server binds it: to the session and its authorization epoch, not to the
        // session's token, which a renewal in the middle of a check replaces.
        if !self.authority.matches_association(worker) {
            return Err("worker_challenge_association_changed".into());
        }
        Ok(())
    }
    pub fn validate_submission(
        &self,
        worker: &SavedWorker,
        qualified: &QualifiedRuntime,
        at: i64,
    ) -> Result<(), String> {
        self.validate_authority(worker)?;
        if at >= self.expires_at
            || millis(&worker.expires_at)? <= at
            || qualified.manifest_sha256() != self.manifest_sha256
            || qualified.specification() != self.spec
            || qualified.report()["bindingSha256"] != self.binding_sha256
        {
            return Err("worker_qualification_changed_or_expired".into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptedResponse {
    id: String,
    device_id: String,
    session_id: String,
    authorization_epoch: u32,
    model_key: String,
    config_sha256: String,
    input_kind: InputKind,
    binding_sha256: String,
    manifest_sha256: String,
    runtime_fingerprint: String,
    report_sha256: String,
    qualified_at: String,
    expires_at: String,
}
fn canonical_hash(value: &serde_json::Value) -> Result<String, String> {
    serde_json_canonicalizer::to_vec(value)
        .map(|bytes| hash(&bytes))
        .map_err(|_| "worker_qualification_invalid".into())
}
/// Accepted runtime evidence, never a renderer-supplied grant or a promise of processing scope.
/// ```compile_fail
/// let _: frameleaf_desktop::ml_transport::AcceptedQualification = serde_json::from_str("{}").unwrap();
/// ```
pub struct AcceptedQualification {
    authority: ChallengeAuthority,
    id: String,
    model_key: String,
    config_sha256: String,
    input_kind: InputKind,
    binding_sha256: String,
    manifest_sha256: String,
    runtime_fingerprint: String,
    report_sha256: String,
    qualified_at: i64,
    expires_at: i64,
}
impl AcceptedQualification {
    pub fn bind(
        worker: &SavedWorker,
        profile: &ApprovedProfile,
        qualified: &QualifiedRuntime,
        raw: &[u8],
        at: i64,
    ) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > 65_536 {
            return Err("worker_qualification_invalid".into());
        }
        let response: AcceptedResponse =
            serde_json::from_slice(raw).map_err(|_| "worker_qualification_invalid")?;
        let (spec, _) = profile.challenge(&response.id)?;
        let specification: serde_json::Value =
            serde_json::from_slice(&spec).map_err(|_| "worker_qualification_invalid")?;
        let expires_at = millis(&response.expires_at)?;
        let qualified_at = millis(&response.qualified_at)?;
        if response.device_id != worker.device_id
            || response.session_id != worker.session_id
            || response.authorization_epoch != worker.authorization_epoch
            || response.model_key != profile.model_key()
            || spec != qualified.specification()
            || response.config_sha256 != canonical_hash(&specification["entries"])?
            || serde_json::to_value(&response.input_kind)
                .map_err(|_| "worker_qualification_invalid")?
                != specification["fixtureKind"]
            || response.binding_sha256 != hash(&spec)
            || response.manifest_sha256 != qualified.manifest_sha256()
            || qualified.report()["runtimeFingerprint"] != response.runtime_fingerprint
            || response.report_sha256 != canonical_hash(qualified.report())?
            || qualified_at > at + 120_000
            || expires_at <= at
            || expires_at <= qualified_at
            || expires_at > qualified_at + 3_600_000
        {
            return Err("worker_qualification_invalid".into());
        }
        let accepted = Self {
            authority: ChallengeAuthority::from_worker(worker),
            id: response.id,
            model_key: response.model_key,
            config_sha256: response.config_sha256,
            input_kind: response.input_kind,
            binding_sha256: response.binding_sha256,
            manifest_sha256: response.manifest_sha256,
            runtime_fingerprint: response.runtime_fingerprint,
            report_sha256: response.report_sha256,
            qualified_at,
            expires_at,
        };
        accepted.validate_authority(worker, at)?;
        Ok(accepted)
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn validate_authority(&self, worker: &SavedWorker, at: i64) -> Result<(), String> {
        // Accepted evidence survives token renewal; a new sign-in replaces the session UUID.
        if !self.authority.matches_association(worker)
            || at >= self.expires_at
            || millis(&worker.expires_at)? <= at
        {
            return Err("worker_qualification_association_changed_or_expired".into());
        }
        Ok(())
    }
    pub fn validate_runtime(&self, qualified: &QualifiedRuntime, at: i64) -> Result<(), String> {
        if at >= self.expires_at
            || qualified.manifest_sha256() != self.manifest_sha256
            || hash(qualified.specification()) != self.binding_sha256
            || qualified.report()["runtimeFingerprint"] != self.runtime_fingerprint
            || canonical_hash(qualified.report())? != self.report_sha256
        {
            return Err("worker_qualified_runtime_changed_or_expired".into());
        }
        Ok(())
    }
    /// Record the observed fixture result without persisting association details or raw reports.
    pub(crate) fn write_evidence(
        &self,
        root: &std::path::Path,
        app_version: &str,
        profile: &ApprovedProfile,
        installed: &InstalledRuntime,
        qualified: &QualifiedRuntime,
        // The server's time (`WorkerTransport::now`), as when the grant was bound.
        at: i64,
    ) -> Result<(), String> {
        self.validate_runtime(qualified, at)?;
        let report = qualified.report();
        let provider = installed.provider();
        if profile.model_key() != self.model_key
            || report["provider"] != provider
            || profile.runtime_source_revision() != installed.source_revision()
            || installed.manifest_sha256() != self.manifest_sha256
        {
            return Err("worker_qualification_evidence_mismatch".into());
        }
        let evidence = serde_json::json!({
            "schemaVersion": 1,
            "kind": "nas-accepted-native-fixture",
            "targetOs": std::env::consts::OS,
            "targetArch": std::env::consts::ARCH,
            "appVersion": app_version,
            "modelKey": self.model_key,
            "modelName": profile.model_name(),
            "modelSnapshotRevision": profile.model_snapshot_revision(),
            "provider": provider,
            "executionState": report["state"],
            "runtimeSourceRevision": installed.source_revision(),
            "runtimeEpoch": installed.epoch(),
            "manifestSha256": self.manifest_sha256,
            "runtimeFingerprint": self.runtime_fingerprint,
            "qualificationId": self.id,
            "qualifiedAtUnixMs": self.qualified_at,
            "expiresAtUnixMs": self.expires_at,
            "inputKind": self.input_kind,
            "configSha256": self.config_sha256,
            "fixtureSha256": report["fixtureSha256"],
            "preprocessingSha256": report["preprocessingSha256"],
            "bindingSha256": self.binding_sha256,
            "reportSha256": self.report_sha256,
        });
        let name = hash(format!("{}\0{provider}", self.model_key).as_bytes());
        crate::runtime_store::private_directory(root)?;
        let staging = Staging::create(root.join(format!(".pending-{}", Uuid::new_v4())))?;
        let staged = staging.path().join("evidence.json");
        let bytes = serde_json::to_vec_pretty(&evidence)
            .map_err(|_| "worker_qualification_evidence_encode_failed")?;
        crate::runtime_store::write_new(&staged, &bytes)?;
        std::fs::rename(staged, root.join(format!("{name}.json")))
            .map_err(|_| "worker_qualification_evidence_write_failed".into())
    }
    pub fn validate_task(
        &self,
        worker: &SavedWorker,
        task: &ClaimedTask,
        at: i64,
    ) -> Result<(), String> {
        self.validate_authority(worker, at)?;
        task.validate_result_at(worker, std::slice::from_ref(&self.model_key), at)?;
        if task.qualification_id != self.id
            || millis(&task.qualification_expires_at)? != self.expires_at
            || task.config_sha256 != self.config_sha256
            || task.input_kind != self.input_kind
        {
            return Err("worker_task_qualification_changed".into());
        }
        Ok(())
    }
}

const MAX_INPUT: usize = 16 * 1024 * 1024;
pub(crate) const MAX_MEDIA_GRANT_INPUT: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const MAX_V3_BINARY_RESULT: usize = 8 * 1024 * 1024;
pub(crate) const MAX_V3_RESULT_PAYLOAD: usize = 12 * 1024 * 1024;
pub(crate) const MAX_V3_ARTIFACT_RESULT: usize = 512 * 1024 * 1024;
fn millis(value: &str) -> Result<i64, String> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map(|v| (v.unix_timestamp_nanos() / 1_000_000) as i64)
        .map_err(|_| "worker_deadline_invalid".into())
}
fn now() -> Result<i64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock_invalid")?
        .as_millis() as i64)
}
fn hash(value: &[u8]) -> String {
    format!("{:x}", Sha256::digest(value))
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedTask {
    pub id: String,
    pub task_id: String,
    pub device_id: String,
    pub session_id: String,
    pub authorization_epoch: u32,
    pub generation: u32,
    pub qualification_id: String,
    pub qualification_expires_at: String,
    pub model_key: String,
    pub config_json: String,
    pub config_sha256: String,
    pub input_sha256: String,
    pub input_kind: InputKind,
    pub max_input_bytes: usize,
    pub expires_at: String,
    pub execution_deadline: String,
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InputKind {
    Text,
    Image,
}
impl ClaimedTask {
    pub fn validate_at(
        &self,
        saved: &SavedWorker,
        qualified: &[String],
        now: i64,
    ) -> Result<(), String> {
        self.validate_result_at(saved, qualified, now)?;
        if millis(&self.expires_at)? <= now {
            return Err("worker_lease_expired".into());
        }
        Ok(())
    }
    pub fn validate_result_at(
        &self,
        saved: &SavedWorker,
        qualified: &[String],
        now: i64,
    ) -> Result<(), String> {
        let expires = millis(&self.expires_at)?;
        let deadline = millis(&self.execution_deadline)?;
        let qualification_expiry = millis(&self.qualification_expires_at)?;
        let config: serde_json::Value =
            serde_json::from_str(&self.config_json).map_err(|_| "worker_config_invalid")?;
        if self.device_id != saved.device_id
            || self.session_id != saved.session_id
            || self.authorization_epoch != saved.authorization_epoch
            || Uuid::parse_str(&self.id).is_err()
            || Uuid::parse_str(&self.task_id).is_err()
            || Uuid::parse_str(&self.qualification_id).is_err()
            || qualification_expiry <= now
            || qualification_expiry < expires
            || self.generation == 0
            || self.generation > 2_147_483_647
            || self.model_key.len() > 256
            || !qualified.contains(&self.model_key)
            || !config.is_object()
            || self.config_json.len() > 65_536
            || hash(self.config_json.as_bytes()) != self.config_sha256
            || self.input_sha256.len() != 64
            || !self
                .input_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.max_input_bytes == 0
            || self.max_input_bytes > MAX_INPUT
            || deadline <= now
            || deadline < expires
            || deadline > now + 720_000
        {
            return Err("worker_claim_invalid".into());
        }
        Ok(())
    }
    pub fn renew_lease(&mut self, expires_at: &str, now: i64) -> Result<(), String> {
        let expires = millis(expires_at)?;
        if expires <= now
            || expires > millis(&self.execution_deadline)?
            || expires > millis(&self.qualification_expires_at)?
        {
            return Err("worker_lease_invalid".into());
        }
        self.expires_at = expires_at.into();
        Ok(())
    }
    pub fn verify_input(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty()
            || bytes.len() > self.max_input_bytes
            || hash(bytes) != self.input_sha256
        {
            return Err("worker_input_invalid".into());
        }
        Ok(())
    }
}
/// Streaming input descriptor for media > 16 MiB (Protocol v3).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MediaGrantInput {
    pub kind: String,
    pub file_sha256: String,
    pub bytes: u64,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub expires_at: String,
}

/// Fast-path task claimed directly without qualification ceremony or redundant payload hashing.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectTask {
    pub id: String,
    pub task_id: String,
    pub model_key: String,
    pub config_json: String,
    #[serde(default)]
    pub config_sha256: Option<String>,
    #[serde(default)]
    pub input_sha256: Option<String>,
    pub input_kind: InputKind,
    pub max_input_bytes: usize,
    #[serde(default)]
    pub input_base64: Option<String>,
    #[serde(default)]
    pub qualification_id: Option<String>,
    #[serde(default)]
    pub qualification_expires_at: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<u8>,
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub runtime_options: Option<serde_json::Value>,
    #[serde(default)]
    pub input_grant: Option<MediaGrantInput>,
    pub expires_at: String,
    pub execution_deadline: String,
}
impl DirectTask {
    pub(crate) fn decode_inline_raw(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(encoded) = self.input_base64.as_deref() else {
            return Ok(None);
        };
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| "worker_input_invalid")?;
        if bytes.is_empty() || bytes.len() > self.max_input_bytes {
            return Err("worker_input_invalid".into());
        }
        Ok(Some(bytes))
    }
    pub(crate) fn verify_input_sha256(&self, bytes: &[u8]) -> Result<(), String> {
        if let Some(expected) = self.input_sha256.as_deref() {
            if !digest_valid(expected, 64) || hash(bytes) != expected {
                return Err("worker_input_invalid".into());
            }
        }
        Ok(())
    }
    pub fn decode_inline_input(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(bytes) = self.decode_inline_raw()? else {
            return Ok(None);
        };
        self.verify_input_sha256(&bytes)?;
        Ok(Some(bytes))
    }
    pub fn resolve_media_grant(&self) -> Option<MediaGrantInput> {
        if let Some(grant) = &self.input_grant {
            if grant.kind == "media-grant" {
                return Some(grant.clone());
            }
        }
        if self.input_kind == InputKind::Text {
            if let Ok(Some(raw)) = self.decode_inline_raw() {
                if let Ok(grant) = serde_json::from_slice::<MediaGrantInput>(&raw) {
                    if grant.kind == "media-grant" {
                        return Some(grant);
                    }
                }
            }
        }
        None
    }
    /// An input too large for a request: it is saved to disk first, and the runtime reads it there.
    pub fn saved_input(&self) -> Option<MediaGrantInput> {
        self.resolve_media_grant()
            .filter(|grant| grant.bytes > MAX_INPUT as u64)
    }
    pub fn is_interactive(&self) -> bool {
        self.priority.unwrap_or(0) >= 10
    }
    pub fn pure_config_json(&self) -> String {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&self.config_json) else {
            return self.config_json.clone();
        };
        if let Some(obj) = val.as_object_mut() {
            let removed = obj.remove("priority").is_some()
                | obj.remove("runtimeOptions").is_some()
                | obj.remove("inputGrant").is_some();
            if removed {
                return serde_json::to_string(&val).unwrap_or_else(|_| self.config_json.clone());
            }
        }
        self.config_json.clone()
    }
    pub fn renew_lease(&mut self, expires_at: &str, at: i64) -> Result<(), String> {
        let expires = millis(expires_at)?;
        if expires <= at || expires > millis(&self.execution_deadline)? {
            return Err("worker_lease_invalid".into());
        }
        self.expires_at = expires_at.into();
        Ok(())
    }
}
#[derive(Deserialize)]
struct DirectClaimResponse {
    task: Option<DirectTask>,
    #[serde(default)]
    tasks: Vec<DirectTask>,
}
#[derive(Deserialize)]
struct ClaimResponse {
    task: Option<ClaimedTask>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ack {
    accepted: bool,
    expires_at: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerFailure {
    InferenceFailed,
    InputInvalid,
    InvalidRuntimeOptions,
    ModelUnavailable,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskArtifactUploadAck {
    pub accepted: bool,
    pub artifact_id: String,
    pub sequence: u32,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderAdmissionResponse {
    pub render_worker_id: String,
    #[serde(alias = "enrolmentSecret")]
    pub enrollment_secret: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub kinds: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum DirectResultEnvelope<'a> {
    Json(&'a serde_json::Value),
    BinaryBase64 {
        bytes: &'a [u8],
        mime_type: Option<&'a str>,
        metadata: Option<&'a serde_json::Value>,
    },
    ArtifactUpload {
        artifact_id: &'a str,
        sha256: &'a str,
        bytes: u64,
        mime_type: Option<&'a str>,
        metadata: Option<&'a serde_json::Value>,
    },
}

// Leave room for the 20-second claim and the longest ten-minute execution.
const RENEW_BEFORE_MS: i64 = 15 * 60 * 1000;
fn renewal_due(worker: &SavedWorker, at: i64) -> Result<bool, String> {
    let remaining = millis(&worker.expires_at)? - at;
    if remaining <= 0 || worker.next_sequence == 0 || worker.next_sequence > 2_147_483_647 {
        return Err("worker_session_renewal_required".into());
    }
    Ok(remaining <= RENEW_BEFORE_MS || worker.next_sequence >= 2_147_483_646)
}
fn renewed_worker(
    worker: &SavedWorker,
    response: &SessionResponse,
    at: i64,
) -> Result<SavedWorker, String> {
    let renewed = bind_renewal(worker, response)?;
    let remaining = millis(&renewed.expires_at)? - at;
    if renewed.worker_token == worker.worker_token
        || remaining <= RENEW_BEFORE_MS
        || remaining > 3_720_000
    {
        return Err("worker_session_response_invalid".into());
    }
    Ok(renewed)
}

struct Connection {
    client: Client,
    /// Optional longer-timeout client for streaming bodies (inputs/models); falls back to `client`.
    streaming_client: Option<Client>,
    base: Url,
    worker: SavedWorker,
    /// The `next_sequence` the credential store holds. Numbers below it are already reserved, so
    /// only every `SEQUENCE_BLOCK_STRIDE`th signed request reads and writes the store. The server
    /// takes any higher number than the last, so the numbers a crash leaves unused are simply
    /// skipped.
    reserved: u32,
    identity: DeviceIdentity,
    /// Durable sequence and token checkpoints; tests keep them out of the OS credential store.
    checkpoint: fn(&SavedWorker, &SavedWorker) -> Result<(), String>,
    /// The server's clock, kept current from every response.
    clock: Arc<ServerClock>,
    /// The server understands `reportWithdrawn` on a claim (`features.workerWithdrawalNotice`).
    report_withdrawn: bool,
    /// The server lets this computer hold several leases (`features.workerConcurrentLeases`).
    concurrent_leases: bool,
}
/// How far the server's clock is ahead of this computer's (`transport::clock_skew`), and when
/// that was read. The difference only holds while this computer's clock keeps time: after it is
/// corrected, or the computer sleeps, the server's time is read again before it is relied on.
#[derive(Default)]
pub(crate) struct ServerClock {
    skew_ms: AtomicI64,
    read: std::sync::Mutex<Option<(SystemTime, std::time::Instant)>>,
}
/// This computer's clock moved against steady time by more than the server tolerates being
/// guessed: it was set, or the computer slept.
fn clock_moved(wall_elapsed_ms: i64, steady_elapsed_ms: i64) -> bool {
    (wall_elapsed_ms - steady_elapsed_ms).abs() > 30_000
}
impl ServerClock {
    /// As after the OS set this computer's clock an hour forward, with the old difference kept.
    #[cfg(test)]
    fn set_back_an_hour_ago(&self) {
        let hour = std::time::Duration::from_secs(3600);
        *self.read.lock().unwrap() = Some((SystemTime::now() - hour, std::time::Instant::now()));
    }
    fn set(&self, skew_ms: i64) {
        self.skew_ms.store(skew_ms, Ordering::Release);
        *self.read.lock().unwrap() = Some((SystemTime::now(), std::time::Instant::now()));
    }
    fn skew_ms(&self) -> i64 {
        self.skew_ms.load(Ordering::Acquire)
    }
    fn suspect(&self) -> bool {
        let Some((wall, steady)) = *self.read.lock().unwrap() else {
            return false;
        };
        let wall_elapsed = match SystemTime::now().duration_since(wall) {
            Ok(forward) => forward.as_millis() as i64,
            Err(back) => -(back.duration().as_millis() as i64),
        };
        clock_moved(wall_elapsed, steady.elapsed().as_millis() as i64)
    }
}
#[test]
fn a_corrected_clock_or_a_sleep_makes_the_server_time_be_read_again() {
    // Ordinary running: both clocks advance together.
    assert!(!clock_moved(600_000, 600_000));
    assert!(!clock_moved(600_000, 590_000));
    // The OS set the clock forward or back by an hour.
    assert!(clock_moved(3_600_000 + 5_000, 5_000));
    assert!(clock_moved(-3_600_000 + 5_000, 5_000));
    // The computer slept: wall time passed, steady time did not.
    assert!(clock_moved(1_800_000, 2_000));
    let clock = ServerClock::default();
    assert!(!clock.suspect());
    clock.set(3_600_000);
    assert_eq!(clock.skew_ms(), 3_600_000);
    assert!(!clock.suspect());
}
impl Connection {
    /// The server's time now. Every deadline it sends is read against this, and every request is
    /// timed by it, so a wrong clock on this computer does not stop the worker.
    fn now(&self) -> Result<i64, String> {
        Ok(now()? + self.clock.skew_ms())
    }
    /// After this computer's clock moved, ask the server the time again before judging any
    /// deadline: one unsigned request whose `Date` header is all that is read. When the server
    /// can't be asked, no deadline is judged by a difference that may no longer hold: the
    /// caller gets the same error as for any request that did not get through.
    async fn resync(&mut self) -> Result<(), String> {
        if !self.clock.suspect() {
            return Ok(());
        }
        let url = self
            .base
            .join("api/server/ping")
            .map_err(|_| "worker_path_invalid")?;
        let asked = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            self.client.get(url).send().await
        });
        let Ok(Ok(response)) = asked.await else {
            return Err("worker_request_interrupted".into());
        };
        match transport::clock_skew(&response) {
            Some(skew) => self.clock.set(skew),
            // No usable `Date`, and no correction was in use: this computer's clock is all
            // there is to go by, as it was before.
            None if self.clock.skew_ms() == 0 => self.clock.set(0),
            // A correction was in use and can't be confirmed (a proxy's page, a broken
            // header): judge nothing by it; ask again on the next call.
            None => return Err("worker_request_interrupted".into()),
        }
        Ok(())
    }
    /// The worker record as the credential store holds it.
    fn stored(&self) -> SavedWorker {
        let mut stored = self.worker.clone();
        stored.next_sequence = self.reserved;
        stored
    }
    async fn ensure_current(&mut self, protocol_v3: bool) -> Result<(), String> {
        self.resync().await?;
        if renewal_due(&self.worker, self.now()?)? {
            self.renew(protocol_v3).await?;
        }
        Ok(())
    }
    async fn renew(&mut self, protocol_v3: bool) -> Result<(), String> {
        let payload = if protocol_v3 {
            if let Some(profile) = crate::hardware_profile::probe_live_installed() {
                serde_json::json!({ "hardwareProfile": profile }).to_string()
            } else {
                "{}".to_owned()
            }
        } else {
            "{}".to_owned()
        };
        let req = self
            .build_request(
                Method::POST,
                "api/desktop/worker/session",
                "renew",
                &payload,
                false,
            )
            .await?;
        let response = req
            .send()
            .await
            .map_err(|_| "worker_request_interrupted".to_owned())?;
        if let Some(skew) = transport::clock_skew(&response) {
            self.clock.set(skew);
        }
        let session: SessionResponse = worker_json(response, 65_536).await?;
        let worker = renewed_worker(&self.worker, &session, self.now()?)?;
        let expected = self.stored();
        let next = worker.clone();
        let checkpoint = self.checkpoint;
        tokio::task::spawn_blocking(move || checkpoint(&expected, &next))
            .await
            .map_err(|_| "worker_session_renewal_required")??;
        self.reserved = worker.next_sequence;
        self.worker = worker;
        Ok(())
    }
    async fn build_request(
        &mut self,
        method: Method,
        path: &str,
        operation: &str,
        payload: &str,
        streaming: bool,
    ) -> Result<reqwest::RequestBuilder, String> {
        let mut pending_persist: Option<(SavedWorker, SavedWorker)> = None;
        let expected = self.stored();
        let prev_sequence = self.worker.next_sequence;
        let prev_reserved = self.reserved;
        let proof = reserve_proof_batched_at(
            &mut self.worker,
            &mut self.reserved,
            &self.identity,
            operation,
            payload,
            self.clock.skew_ms(),
            |next| {
                pending_persist = Some((expected.clone(), next.clone()));
                Ok(())
            },
        )?;
        if let Some((expected, next)) = pending_persist {
            let checkpoint = self.checkpoint;
            if let Err(err) = tokio::task::spawn_blocking(move || checkpoint(&expected, &next))
                .await
                .map_err(|_| "worker_session_renewal_required".to_owned())
                .and_then(|res| res)
            {
                // Roll back in-memory reservation on failed checkpoint persistence.
                self.worker.next_sequence = prev_sequence;
                self.reserved = prev_reserved;
                return Err(err);
            }
        }
        let header =
            STANDARD.encode(serde_json::to_vec(&proof).map_err(|_| "worker_proof_invalid")?);
        let client = if streaming {
            self.streaming_client.as_ref().unwrap_or(&self.client)
        } else {
            &self.client
        };
        let mut request = client
            .request(
                method.clone(),
                self.base.join(path).map_err(|_| "worker_path_invalid")?,
            )
            .bearer_auth(&self.worker.worker_token)
            .header("x-frameleaf-desktop-proof", header);
        if method == Method::POST {
            request = request.json(&serde_json::json!({"payload":payload}));
        }
        Ok(request)
    }
}

/// Owned connection lock wrapper: exposes `lock_owned()` so sequence checkpoint persistence and
/// session token renewal can run inside non-cancellable tasks while holding the guard, without
/// breaking test helpers that inspect or unwrap the inner `Connection`.
struct ConnectionLock(Arc<Mutex<Connection>>);
impl ConnectionLock {
    fn new(connection: Connection) -> Self {
        Self(Arc::new(Mutex::new(connection)))
    }
    async fn lock(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().await
    }
    async fn lock_owned(&self) -> OwnedMutexGuard<Connection> {
        self.0.clone().lock_owned().await
    }
    fn get_mut(&mut self) -> &mut Connection {
        Arc::get_mut(&mut self.0)
            .expect("connection lock shared during configuration")
            .get_mut()
    }
    #[cfg(test)]
    fn blocking_lock(&self) -> MutexGuard<'_, Connection> {
        self.0.blocking_lock()
    }
    #[cfg(test)]
    fn into_inner(self) -> Connection {
        Arc::try_unwrap(self.0)
            .ok()
            .expect("connection lock still shared")
            .into_inner()
    }
}

/// Run `ensure_current` inside a non-cancellable task holding `OwnedMutexGuard<Connection>` so
/// dropping a caller mid-renewal cannot release the lock before the rotated token is persisted.
async fn ensure_current_owned(
    connection: OwnedMutexGuard<Connection>,
    protocol_v3: bool,
) -> Result<OwnedMutexGuard<Connection>, String> {
    tokio::spawn(async move {
        let mut connection = connection;
        connection.ensure_current(protocol_v3).await?;
        Ok(connection)
    })
    .await
    .map_err(|_| "worker_session_renewal_required".to_owned())?
}

/// Reserve a sequence proof (including durable checkpoint write and rollback on failure) inside
/// a non-cancellable task holding `OwnedMutexGuard<Connection>` so dropping the caller future
/// cannot release the lock while an unpersisted sequence reservation is in flight.
async fn build_request_owned(
    connection: OwnedMutexGuard<Connection>,
    method: Method,
    path: String,
    operation: String,
    payload: String,
    streaming: bool,
) -> Result<(OwnedMutexGuard<Connection>, reqwest::RequestBuilder), String> {
    tokio::spawn(async move {
        let mut connection = connection;
        let request = connection
            .build_request(method, &path, &operation, &payload, streaming)
            .await?;
        Ok((connection, request))
    })
    .await
    .map_err(|_| "worker_session_renewal_required".to_owned())?
}

/// `body_limit`: for a response whose body is read after the lock is released, which may take
/// far longer than the client's own limit. Its headers must still arrive promptly, because
/// the lock is held until they do.
async fn request_with_body_limit_owned(
    connection: OwnedMutexGuard<Connection>,
    method: Method,
    path: String,
    operation: String,
    payload: String,
    body_limit: Option<std::time::Duration>,
) -> Result<(OwnedMutexGuard<Connection>, Response), String> {
    let (connection, request) =
        build_request_owned(connection, method, path, operation, payload, false).await?;
    let response = match body_limit {
        None => request.send().await,
        Some(limit) => tokio::time::timeout(
            std::time::Duration::from_secs(30),
            request.timeout(limit).send(),
        )
        .await
        .map_err(|_| "worker_request_interrupted")?,
    }
    .map_err(|_| "worker_request_interrupted")?;
    if let Some(skew) = transport::clock_skew(&response) {
        connection.clock.set(skew);
    }
    Ok((connection, response))
}

async fn request_owned(
    connection: OwnedMutexGuard<Connection>,
    method: Method,
    path: String,
    operation: String,
    payload: String,
) -> Result<(OwnedMutexGuard<Connection>, Response), String> {
    request_with_body_limit_owned(connection, method, path, operation, payload, None).await
}

/// One signed request at a time, in sequence order: the lock is held from the moment a sequence
/// number is reserved until that request's response headers have arrived, so concurrent callers
/// (claims, heartbeats, inputs, results, and transcodes) never reach the server out of sequence.
pub struct WorkerTransport(ConnectionLock, Arc<ServerClock>, Arc<AtomicBool>);

/// A refusal of one task's model, by name. The others carry on.
fn qualification_refusal(message: &str) -> Option<String> {
    match message {
        // Only servers from before desktop auto-setup refuse a task over their own AI or its
        // routing: the fix is a server update, never a setting on this computer.
        "desktop_nas_producer_unavailable"
        | "desktop_nas_face_producer_unavailable"
        | "desktop_nas_fixture_mismatch"
        | "desktop_nas_model_unavailable"
        | "desktop_nas_producer_changed"
        | "desktop_nas_producer_expired"
        | "desktop_pool_config_changed"
        | "desktop_pool_destination_changed"
        | "desktop_pool_route_changed"
        | "desktop_route_review_required" => Some("workload_server_update_required".into()),
        "desktop_model_profile_unavailable"
        | "desktop_model_profile_changed"
        | "desktop_clip_profile_unavailable"
        | "desktop_face_profile_unavailable"
        | "desktop_clip_space_unavailable"
        | "desktop_clip_index_changed"
        | "desktop_clip_index_dimensions"
        | "desktop_clip_index_incompatible"
        | "desktop_clip_index_invalid"
        | "desktop_pool_model_unavailable"
        // The server withdrew this model after failed tasks and takes no new check for it
        // for five minutes. The other tasks carry on.
        | "desktop_qualification_hold" => Some(format!("workload_{message}")),
        _ => None,
    }
}
#[test]
fn scopes_only_explicit_model_refusals_to_one_workload() {
    assert_eq!(
        qualification_refusal("desktop_model_profile_unavailable").as_deref(),
        Some("workload_desktop_model_profile_unavailable")
    );
    assert_eq!(
        qualification_refusal("desktop_qualification_hold").as_deref(),
        Some("workload_desktop_qualification_hold")
    );
    // An older server's refusals over its own AI or routing ask for a server update.
    for message in [
        "desktop_nas_face_producer_unavailable",
        "desktop_route_review_required",
        "desktop_pool_route_changed",
    ] {
        assert_eq!(
            qualification_refusal(message).as_deref(),
            Some("workload_server_update_required")
        );
    }
    for message in [
        "desktop_pool_policy_required",
        "desktop_pool_policy_changed",
        "desktop_worker_activation_invalid",
        "desktop_runtime_attestation_invalid",
        "Internal server error",
        "",
    ] {
        assert!(qualification_refusal(message).is_none());
    }
}
/// Refusals the worker acts on, by the server's `message`. The HTTP status is not part of the
/// name: servers have sent the same refusal under different statuses (policy-off as 401, 403 and
/// 409), and the name is what both sides agree on (docs/desktop-worker-setup-protocol.md).
/// A refusal without a known name stays `server_http_<status>`.
///
/// `desktop_worker_credential_invalid` here is about the worker session, never the device: only
/// issuing a new session (`session_refusal`) can show that the device itself is refused.
pub(crate) fn worker_refusal(status: u16, message: &str) -> String {
    let code = match message {
        "desktop_worker_credential_invalid" => "worker_session_rejected",
        "desktop_lease_invalid" => "worker_lease_refused",
        "desktop_pool_policy_required" => "worker_policy_required",
        "desktop_worker_lan_required" => "worker_lan_required",
        "desktop_pool_policy_changed" => "worker_policy_changed",
        "desktop_runtime_attestation_invalid" => "worker_runtime_unsigned",
        "desktop_qualification_report_invalid" => "worker_qualification_report_refused",
        // The challenge or qualification is no longer the server's (it expired, or was issued
        // to a session since replaced): ask for a new challenge for that model.
        "desktop_challenge_invalid"
        | "desktop_qualification_invalid"
        | "desktop_worker_activation_invalid" => "worker_qualification_restart",
        // The same answer every time for this model and runtime (its fixture is too large, or
        // the runtime is not the one this device enrolled): tried a few times, then named.
        "desktop_challenge_too_large" | "desktop_challenge_runtime_invalid" => {
            "worker_challenge_rejected"
        }
        // The server refuses a request timed more than two minutes from its own clock.
        "desktop_proof_expired" => "clock_invalid",
        // On a claim: one of the models asked for was withdrawn from this computer after
        // failed tasks. (On a challenge or report the same name is that model's hold.)
        "desktop_qualification_hold" => "worker_model_withdrawn",
        // Challenge bookkeeping the server clears by itself: ask again shortly.
        "desktop_challenge_conflict"
        | "desktop_challenge_capacity"
        | "desktop_qualification_capacity"
        // The grant collided with another one being published: the server says to retry.
        | "desktop_clip_publication_isolation" => "worker_challenge_busy",
        _ => return format!("server_http_{status}"),
    };
    code.into()
}
/// A refusal to issue a worker session (`POST /api/desktop/devices/session`). The policy and
/// home-network refusals keep the names the worker waits out; a refused credential here is the
/// device or its sign-in, which a new session cannot cure.
pub(crate) fn session_refusal(status: u16, message: &str) -> String {
    match message {
        "desktop_worker_credential_invalid" | "desktop_identity_revoked_or_changed" => {
            "worker_device_refused".into()
        }
        "desktop_worker_photo_session_required" | "desktop_photo_session_required" => {
            "worker_sign_in_required".into()
        }
        // Any other 401 here is the server's ordinary sign-in check, before the device is
        // looked at: the photo sign-in has expired.
        _ if status == 401 && !message.starts_with("desktop_") => "worker_sign_in_required".into(),
        _ => worker_refusal(status, message),
    }
}
#[test]
fn refusals_are_named_by_message_whatever_the_status() {
    for (status, message, expected) in [
        (
            400,
            "desktop_runtime_attestation_invalid",
            "worker_runtime_unsigned",
        ),
        (
            400,
            "desktop_qualification_report_invalid",
            "worker_qualification_report_refused",
        ),
        // Policy-off has been a 401, a 403 and a 409 on different endpoints and servers.
        (
            401,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (
            403,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (
            409,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (
            401,
            "desktop_challenge_invalid",
            "worker_qualification_restart",
        ),
        (
            401,
            "desktop_qualification_invalid",
            "worker_qualification_restart",
        ),
        (
            401,
            "desktop_worker_activation_invalid",
            "worker_qualification_restart",
        ),
        (409, "desktop_challenge_conflict", "worker_challenge_busy"),
        (409, "desktop_challenge_capacity", "worker_challenge_busy"),
        (
            409,
            "desktop_challenge_too_large",
            "worker_challenge_rejected",
        ),
        (
            409,
            "desktop_challenge_runtime_invalid",
            "worker_challenge_rejected",
        ),
        (
            409,
            "desktop_qualification_capacity",
            "worker_challenge_busy",
        ),
        (
            500,
            "desktop_qualification_capacity",
            "worker_challenge_busy",
        ),
        (
            409,
            "desktop_clip_publication_isolation",
            "worker_challenge_busy",
        ),
        (401, "desktop_lease_invalid", "worker_lease_refused"),
        (400, "other", "server_http_400"),
        (500, "Internal server error", "server_http_500"),
    ] {
        assert_eq!(
            worker_refusal(status, message),
            expected,
            "{status} {message}"
        );
    }
    // Issuing a session: policy and network keep their names, a refused device is not a
    // session to reissue, and an ended sign-in is named.
    for (status, message, expected) in [
        (
            401,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (
            403,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
        (403, "desktop_worker_lan_required", "worker_lan_required"),
        (
            401,
            "desktop_worker_credential_invalid",
            "worker_device_refused",
        ),
        (
            409,
            "desktop_identity_revoked_or_changed",
            "worker_device_refused",
        ),
        (
            403,
            "desktop_worker_photo_session_required",
            "worker_sign_in_required",
        ),
        (503, "", "server_http_503"),
        // A timestamp the server refuses, named apart from a refused device.
        (401, "desktop_proof_expired", "clock_invalid"),
        // The photo sign-in expired: refused by the ordinary sign-in check, with its own words.
        (401, "Authentication required", "worker_sign_in_required"),
        (401, "", "worker_sign_in_required"),
        (
            401,
            "desktop_pool_policy_required",
            "worker_policy_required",
        ),
    ] {
        assert_eq!(
            session_refusal(status, message),
            expected,
            "{status} {message}"
        );
    }
}
/// What `render-admission` is sent. `studio_engine` names the engine of the Studio renderer in this
/// app (FD-107) and is there only when the app has one.
fn render_admission_payload(
    gpu_memory_bytes: Option<u64>,
    max_concurrent_operations: Option<u32>,
    engine_digest: Option<&str>,
    kinds: &[&str],
    studio_engine: Option<&str>,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "capabilities": ["render"],
    });
    if let Some(vram) = gpu_memory_bytes {
        // A decimal string, the only form the server takes for a number of bytes.
        payload["gpuMemoryBytes"] = vram.to_string().into();
    }
    if let Some(conc) = max_concurrent_operations {
        payload["maxConcurrentOperations"] = conc.into();
    }
    if let Some(digest) = engine_digest {
        payload["engineDigest"] = digest.into();
    }
    if !kinds.is_empty() {
        payload["kinds"] = serde_json::json!(kinds);
    }
    if let Some(engine) = studio_engine {
        payload["studioEngine"] = engine.into();
    }
    payload
}
#[cfg(test)]
#[test]
fn render_admission_names_the_studio_engine_only_when_there_is_one() {
    assert_eq!(
        render_admission_payload(
            Some(8_589_934_592),
            Some(2),
            Some("engine"),
            &["quick_edit"],
            None
        ),
        serde_json::json!({
            "capabilities": ["render"],
            "gpuMemoryBytes": "8589934592",
            "maxConcurrentOperations": 2,
            "engineDigest": "engine",
            "kinds": ["quick_edit"],
        })
    );
    let engine = "4d62e8082c5eb387a96275bcbd323d28f6e41a62";
    assert_eq!(
        render_admission_payload(None, None, None, &["studio_export"], Some(engine)),
        serde_json::json!({
            "capabilities": ["render"],
            "kinds": ["studio_export"],
            "studioEngine": engine,
        })
    );
}
use transport::refused;
async fn worker_json<T: serde::de::DeserializeOwned>(
    response: Response,
    limit: usize,
) -> Result<T, String> {
    if !response.status().is_success() {
        let (status, message) = refused(response).await;
        return Err(worker_refusal(status, &message));
    }
    transport::json_limit(response, limit).await
}
async fn qualification_json<T: serde::de::DeserializeOwned>(
    response: Response,
    limit: usize,
) -> Result<T, String> {
    if !response.status().is_success() {
        let (status, message) = refused(response).await;
        return Err(
            qualification_refusal(&message).unwrap_or_else(|| worker_refusal(status, &message))
        );
    }
    transport::json_limit(response, limit).await
}
fn claim_models(
    qualifications: &[&AcceptedQualification],
    worker: &SavedWorker,
    at: i64,
) -> Result<Vec<String>, String> {
    if qualifications.is_empty() || qualifications.len() > 64 {
        return Err("worker_models_unavailable".into());
    }
    let mut keys = Vec::new();
    for qualification in qualifications {
        qualification.validate_authority(worker, at)?;
        if keys.contains(&qualification.model_key) {
            return Err("worker_models_ambiguous".into());
        }
        keys.push(qualification.model_key.clone());
    }
    Ok(keys)
}
fn bind_claim(
    qualifications: &[&AcceptedQualification],
    task: &ClaimedTask,
    worker: &SavedWorker,
    at: i64,
) -> Result<usize, String> {
    let keys = claim_models(qualifications, worker, at)?;
    task.validate_at(worker, &keys, at)?;
    let index = qualifications
        .iter()
        .position(|q| q.model_key == task.model_key && q.id == task.qualification_id)
        .ok_or("worker_task_qualification_changed")?;
    qualifications[index].validate_task(worker, task, at)?;
    Ok(index)
}
impl WorkerTransport {
    /// Serialize every signed HTTP request through the connection lock in strict sequence order.
    /// Session renewal and sequence checkpoint persistence run inside non-cancellable tasks
    /// holding the owned mutex guard, and the lock stays held until response headers arrive so
    /// sequence `N` always reaches the server before `N+1` is signed and sent. Once response
    /// headers arrive, the lock is dropped so streaming bodies (such as task inputs) can read
    /// concurrently.
    async fn send_serialized(
        &self,
        method: Method,
        path: &str,
        operation: &str,
        payload: &str,
        streaming: bool,
        ensure_session: bool,
    ) -> Result<Response, String> {
        self.send_serialized_tracked(
            method,
            path,
            operation,
            |_| Some(payload.to_owned()),
            streaming,
            ensure_session,
            None,
        )
        .await?
        .ok_or_else(|| "worker_request_interrupted".to_owned())
    }
    #[allow(clippy::too_many_arguments)]
    async fn send_serialized_tracked<F>(
        &self,
        method: Method,
        path: &str,
        operation: &str,
        build_payload: F,
        streaming: bool,
        ensure_session: bool,
        dispatched: Option<&AtomicBool>,
    ) -> Result<Option<Response>, String>
    where
        F: FnOnce(bool) -> Option<String>,
    {
        let mut connection = self.0.lock_owned().await;
        if ensure_session {
            connection = ensure_current_owned(connection, self.2.load(Ordering::Acquire)).await?;
        } else {
            connection.resync().await?;
        }
        let Some(payload) = build_payload(connection.concurrent_leases) else {
            return Ok(None);
        };
        let (connection, request) = build_request_owned(
            connection,
            method,
            path.to_owned(),
            operation.to_owned(),
            payload,
            streaming,
        )
        .await?;
        if let Some(flag) = dispatched {
            flag.store(true, Ordering::Release);
        }
        let response = if streaming {
            tokio::time::timeout(std::time::Duration::from_secs(30), request.send())
                .await
                .map_err(|_| "worker_request_interrupted".to_owned())?
        } else {
            request.send().await
        }
        .map_err(|_| "worker_request_interrupted".to_owned())?;
        if let Some(skew) = transport::clock_skew(&response) {
            connection.clock.set(skew);
        }
        drop(connection);
        Ok(Some(response))
    }
    /// Register ready models directly on the server without running fixture qualification.
    /// Returns `Ok(true)` when accepted, `Err("server_http_404" | "server_http_405")` on older servers.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn register_ready(&self, model_keys: &[String]) -> Result<bool, String> {
        let missing = self.register_ready_v3(model_keys, None, None, None).await?;
        Ok(missing.is_some())
    }
    /// The models of `model_keys` the server did not grant (held back after failures, say), or
    /// `None` when it did not accept the request.
    pub(crate) async fn register_ready_v3(
        &self,
        model_keys: &[String],
        _providers: Option<&[String]>,
        hardware_profile: Option<&DesktopHardwareProfile>,
        sleeping: Option<bool>,
    ) -> Result<Option<Vec<String>>, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Ready {
            accepted: bool,
            model_keys: Option<Vec<String>>,
        }
        let protocol_v3 = self.2.load(Ordering::Acquire);
        let mut payload = serde_json::json!({ "modelKeys": model_keys });
        if protocol_v3 {
            payload["protocolVersion"] = 3.into();
            if let Some(profile) = hardware_profile {
                payload["hardwareProfile"] =
                    serde_json::to_value(profile).map_err(|_| "worker_hardware_profile_invalid")?;
            }
            if let Some(sleeping) = sleeping {
                payload["sleepState"] = if sleeping { "sleeping" } else { "awake" }.into();
            }
        }
        let payload = payload.to_string();
        let response = self
            .send_serialized(
                Method::POST,
                "api/desktop/worker/ready",
                "ready",
                &payload,
                false,
                true,
            )
            .await?;
        let reply: Ready = worker_json(response, 65_536).await?;
        // A server that does not say granted them all.
        let missing = reply.model_keys.map_or_else(Vec::new, |granted| {
            let held = |key: &&String| !granted.contains(key);
            model_keys.iter().filter(held).cloned().collect()
        });
        Ok(reply.accepted.then_some(missing))
    }

    /// How many tasks wait for each of `model_keys` (FD-100), so a computer that holds only some of
    /// its models at once loads the ones with work. `Err("server_http_404" | "server_http_405")`
    /// on servers without it.
    pub(crate) async fn pending(
        &self,
        model_keys: &[String],
    ) -> Result<std::collections::BTreeMap<String, u64>, String> {
        #[derive(Deserialize)]
        struct Pending {
            pending: std::collections::BTreeMap<String, u64>,
        }
        let payload = serde_json::json!({ "modelKeys": model_keys, "protocolVersion": 3 });
        // Only advice, on the connection that renews and hands back leases: never hold it long.
        // So no session renewal either, which keeps the connection after the caller gave up;
        // the claims around this call renew it.
        let payload = payload.to_string();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let response = self
                .send_serialized(
                    Method::POST,
                    "api/desktop/worker/pending",
                    "pending",
                    &payload,
                    false,
                    false,
                )
                .await?;
            Ok(worker_json::<Pending>(response, 65_536).await?.pending)
        })
        .await
        .unwrap_or_else(|_| Err("worker_request_interrupted".to_owned()))
    }

    pub(crate) async fn resume(
        &self,
        model_keys: Option<&[String]>,
        hardware_profile: Option<&DesktopHardwareProfile>,
    ) -> Result<bool, String> {
        let mut payload = serde_json::json!({});
        if let Some(keys) = model_keys {
            payload["modelKeys"] = serde_json::json!(keys);
        }
        if let Some(profile) = hardware_profile {
            payload["hardwareProfile"] =
                serde_json::to_value(profile).map_err(|_| "worker_hardware_profile_invalid")?;
        }
        let response = self
            .send_serialized(
                Method::POST,
                "api/desktop/worker/resume",
                "resume",
                &payload.to_string(),
                false,
                true,
            )
            .await?;
        Ok(worker_json::<Ack>(response, 65_536).await?.accepted)
    }

    pub(crate) async fn render_admission(
        &self,
        gpu_memory_bytes: Option<u64>,
        max_concurrent_operations: Option<u32>,
        engine_digest: Option<&str>,
        kinds: &[&str],
        studio_engine: Option<&str>,
    ) -> Result<RenderAdmissionResponse, String> {
        let payload = render_admission_payload(
            gpu_memory_bytes,
            max_concurrent_operations,
            engine_digest,
            kinds,
            studio_engine,
        );
        let response = self
            .send_serialized(
                Method::POST,
                "api/desktop/worker/render-admission",
                "render-admission",
                &payload.to_string(),
                false,
                true,
            )
            .await?;
        worker_json(response, 65_536).await
    }
    /// Claim up to `max_tasks` tasks in one call, requesting inline input bytes up to
    /// `inline_input_max_bytes` so thumbnails/text avoid an extra round trip.
    /// `wait_ms` should be `0` while tasks are in hand so a long-poll never stalls heartbeats,
    /// inputs, results, or video transcodes on the serialized connection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn claim_batch(
        &self,
        model_keys: &[String],
        max_tasks: usize,
        slots: Option<usize>,
        wait_ms: u64,
        inline_input_max_bytes: usize,
    ) -> Result<Vec<DirectTask>, String> {
        self.claim_batch_tracked(
            model_keys,
            max_tasks,
            slots,
            wait_ms,
            inline_input_max_bytes,
            None,
            None,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn claim_batch_tracked(
        &self,
        model_keys: &[String],
        max_tasks: usize,
        slots: Option<usize>,
        wait_ms: u64,
        inline_input_max_bytes: usize,
        dispatched: Option<&AtomicBool>,
        live_capacity: Option<&(dyn Fn() -> usize + Send + Sync)>,
    ) -> Result<Vec<DirectTask>, String> {
        if model_keys.is_empty() {
            return Err("worker_models_unavailable".into());
        }
        let protocol_v3 = self.2.load(Ordering::Acquire);
        let Some(response) = self
            .send_serialized_tracked(
                Method::POST,
                "api/desktop/worker/claim",
                "claim",
                |concurrent_leases| {
                    let (req_max, req_slots) = match live_capacity {
                        Some(check) => {
                            let remaining = check();
                            if remaining == 0 {
                                return None;
                            }
                            (remaining.min(16), Some(remaining))
                        }
                        None => (max_tasks, slots),
                    };
                    let effective_max_tasks = if concurrent_leases {
                        req_max.clamp(1, 16)
                    } else {
                        1
                    };
                    let mut payload = serde_json::json!({
                        "modelKeys": model_keys,
                        "waitMs": wait_ms.min(20_000),
                        "maxTasks": effective_max_tasks,
                        "inlineInputMaxBytes": inline_input_max_bytes,
                    });
                    if protocol_v3 {
                        payload["protocolVersion"] = 3.into();
                    }
                    if let Some(slots) = req_slots.filter(|_| concurrent_leases) {
                        payload["slots"] = slots.clamp(1, 64).into();
                    }
                    Some(payload.to_string())
                },
                false,
                true,
                dispatched,
            )
            .await?
        else {
            return Ok(Vec::new());
        };
        let reply: DirectClaimResponse = worker_json(response, 16 * 1024 * 1024).await?;
        let tasks: Vec<DirectTask> = if !reply.tasks.is_empty() {
            reply.tasks
        } else {
            reply.task.into_iter().collect()
        };
        let now_ms = self.now().ok();
        for task in &tasks {
            let valid_id = !task.id.is_empty()
                && task.id.len() <= 128
                && task
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            let valid_grant = task.input_grant.as_ref().is_none_or(|grant| {
                grant.kind == "media-grant"
                    && grant.bytes > 0
                    && grant.bytes <= MAX_MEDIA_GRANT_INPUT
                    && digest_valid(&grant.file_sha256, 64)
            });
            let valid_config = serde_json::from_str::<serde_json::Value>(&task.config_json)
                .is_ok_and(|value| value.is_object());
            let valid_config_sha = task.config_sha256.as_ref().is_none_or(|sha| {
                digest_valid(sha, 64) && hash(task.config_json.as_bytes()) == *sha
            });
            let valid_input_sha = task
                .input_sha256
                .as_ref()
                .is_none_or(|sha| digest_valid(sha, 64));
            let expires = millis(&task.expires_at)?;
            let deadline = millis(&task.execution_deadline)?;
            let valid_deadlines = deadline >= expires
                && now_ms
                    .is_none_or(|now| expires > now && deadline > now && deadline <= now + 720_000);
            if !valid_id
                || task.model_key.is_empty()
                || task.model_key.len() > 256
                || task.max_input_bytes == 0
                || task.max_input_bytes > MAX_INPUT
                || task.config_json.len() > 65_536
                || !valid_config
                || !valid_config_sha
                || !valid_input_sha
                || !valid_deadlines
                || !valid_grant
            {
                return Err("worker_claim_invalid".into());
            }
        }
        Ok(tasks)
    }
    pub(crate) async fn input_direct(&self, task: &DirectTask) -> Result<Vec<u8>, String> {
        let grant = task.resolve_media_grant();
        if let Some(grant) = &grant {
            if grant.bytes == 0
                || grant.bytes > MAX_INPUT as u64
                || !digest_valid(&grant.file_sha256, 64)
            {
                return Err(if grant.bytes > MAX_INPUT as u64 {
                    "worker_input_too_large"
                } else {
                    "worker_input_invalid"
                }
                .into());
            }
        } else if let Some(inline) = task.decode_inline_input()? {
            return Ok(inline);
        }
        let mut response = self
            .send_serialized(
                Method::GET,
                &format!("api/desktop/tasks/{}/input", task.id),
                &format!("input:{}", task.id),
                "",
                true,
                false,
            )
            .await?;
        if !response.status().is_success() {
            let (status, message) = refused(response).await;
            return Err(worker_refusal(status, &message));
        }
        let limit = task.max_input_bytes.min(MAX_INPUT);
        let hint = response
            .content_length()
            .map(|len| {
                if len > limit as u64 {
                    Err("worker_input_too_large".to_owned())
                } else {
                    Ok(len as usize)
                }
            })
            .transpose()?
            .unwrap_or(0);
        let mut bytes = Vec::with_capacity(hint);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "worker_input_interrupted")?
        {
            if bytes.len() + chunk.len() > limit {
                return Err("worker_input_too_large".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() {
            return Err("worker_input_invalid".into());
        }
        if let Some(grant) = &grant {
            if (bytes.len() as u64) != grant.bytes || hash(&bytes) != grant.file_sha256 {
                return Err("worker_input_invalid".into());
            }
        } else {
            task.verify_input_sha256(&bytes)?;
        }
        Ok(bytes)
    }
    /// Stream a large `media-grant` input (up to 2 GiB) directly to disk without buffering in RAM.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn download_media_grant_to_file(
        &self,
        task: &DirectTask,
        dest: &std::path::Path,
    ) -> Result<MediaGrantInput, String> {
        use tokio::io::AsyncWriteExt;

        let grant = task
            .resolve_media_grant()
            .ok_or_else(|| "worker_input_invalid".to_owned())?;
        if grant.bytes == 0
            || grant.bytes > MAX_MEDIA_GRANT_INPUT
            || !digest_valid(&grant.file_sha256, 64)
        {
            return Err("worker_input_invalid".into());
        }
        let mut response = self
            .send_serialized(
                Method::GET,
                &format!("api/desktop/tasks/{}/input", task.id),
                &format!("input:{}", task.id),
                "",
                true,
                false,
            )
            .await?;
        if !response.status().is_success() {
            let (status, message) = refused(response).await;
            return Err(worker_refusal(status, &message));
        }
        if let Some(len) = response.content_length() {
            if len != grant.bytes {
                return Err("worker_input_invalid".into());
            }
        }
        let std_file = crate::transcode_runner::create_private(dest)
            .map_err(|_| "worker_input_io_failed".to_owned())?;
        let mut file = tokio::fs::File::from_std(std_file);
        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "worker_input_interrupted")?
        {
            let next = written
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| "worker_input_too_large".to_owned())?;
            if next > grant.bytes {
                let _ = tokio::fs::remove_file(dest).await;
                return Err("worker_input_too_large".into());
            }
            file.write_all(&chunk)
                .await
                .map_err(|_| "worker_input_io_failed".to_owned())?;
            hasher.update(&chunk);
            written = next;
        }
        file.flush()
            .await
            .map_err(|_| "worker_input_io_failed".to_owned())?;
        if written != grant.bytes || format!("{:x}", hasher.finalize()) != grant.file_sha256 {
            let _ = tokio::fs::remove_file(dest).await;
            return Err("worker_input_invalid".into());
        }
        Ok(grant)
    }
    pub(crate) async fn heartbeat_direct(&self, task: &mut DirectTask) -> Result<bool, String> {
        let payload = serde_json::json!({ "id": task.id }).to_string();
        let response = self
            .send_serialized(
                Method::POST,
                "api/desktop/worker/heartbeat",
                "heartbeat",
                &payload,
                false,
                false,
            )
            .await?;
        let ack = worker_json::<Ack>(response, 65_536).await?;
        if ack.accepted {
            let expires_at = ack.expires_at.as_deref().ok_or("worker_lease_invalid")?;
            task.renew_lease(expires_at, self.now()?)?;
        }
        Ok(ack.accepted)
    }
    pub(crate) async fn complete_direct(
        &self,
        task: &DirectTask,
        result: &serde_json::Value,
    ) -> Result<bool, String> {
        self.complete_direct_envelope(task, &DirectResultEnvelope::Json(result))
            .await
    }

    pub(crate) async fn complete_direct_envelope(
        &self,
        task: &DirectTask,
        envelope: &DirectResultEnvelope<'_>,
    ) -> Result<bool, String> {
        let is_v3 = task.protocol_version == Some(3) || self.2.load(Ordering::Acquire);
        let max_payload = if is_v3 {
            MAX_V3_RESULT_PAYLOAD
        } else {
            4 * 1024 * 1024
        };
        let payload = match envelope {
            DirectResultEnvelope::Json(result) => {
                if !result.is_object() {
                    return Err("worker_result_invalid".into());
                }
                if is_v3 && task.protocol_version == Some(3) {
                    let digest = format!(
                        "{:x}",
                        Sha256::digest(
                            serde_json::to_vec(result).map_err(|_| "worker_result_invalid")?
                        )
                    );
                    serde_json::json!({
                        "resultKind": "json",
                        "result": result,
                        "resultSha256": digest,
                    })
                    .to_string()
                } else {
                    serde_json::json!({ "result": result }).to_string()
                }
            }
            DirectResultEnvelope::BinaryBase64 {
                bytes,
                mime_type,
                metadata,
            } => {
                if bytes.is_empty() || bytes.len() > MAX_V3_BINARY_RESULT {
                    return Err("worker_result_too_large".into());
                }
                let digest = format!("{:x}", Sha256::digest(bytes));
                let mut inner = serde_json::json!({
                    "base64": STANDARD.encode(bytes),
                    "sha256": digest,
                    "bytes": bytes.len(),
                });
                if let Some(mime) = mime_type {
                    inner["mimeType"] = (*mime).into();
                }
                if let Some(meta) = metadata {
                    inner["metadata"] = (*meta).clone();
                }
                serde_json::json!({
                    "result": inner,
                    "resultKind": "binary-base64",
                    "resultSha256": digest,
                    "resultBytes": bytes.len(),
                })
                .to_string()
            }
            DirectResultEnvelope::ArtifactUpload {
                artifact_id,
                sha256,
                bytes,
                mime_type,
                metadata,
            } => {
                if *bytes == 0
                    || *bytes > MAX_V3_ARTIFACT_RESULT as u64
                    || !digest_valid(sha256, 64)
                {
                    return Err("worker_result_invalid".into());
                }
                let mut inner = serde_json::json!({
                    "artifactId": artifact_id,
                    "sha256": sha256,
                    "bytes": bytes,
                });
                if let Some(mime) = mime_type {
                    inner["mimeType"] = (*mime).into();
                }
                if let Some(meta) = metadata {
                    inner["metadata"] = (*meta).clone();
                }
                serde_json::json!({
                    "result": inner,
                    "resultKind": "artifact-upload",
                    "resultSha256": sha256,
                    "resultBytes": bytes,
                    "artifactId": artifact_id,
                })
                .to_string()
            }
        };
        if payload.len() > max_payload {
            return Err("worker_result_too_large".into());
        }
        let response = self
            .send_serialized(
                Method::POST,
                &format!("api/desktop/tasks/{}/result", task.id),
                &format!("result:{}", task.id),
                &payload,
                false,
                false,
            )
            .await?;
        Ok(worker_json::<Ack>(response, 65_536).await?.accepted)
    }

    async fn upload_task_artifact_chunk(
        &self,
        task_id: &str,
        sequence: u32,
        artifact_id: Option<&str>,
        data: &[u8],
    ) -> Result<TaskArtifactUploadAck, String> {
        let sha256 = format!("{:x}", Sha256::digest(data));
        let bytes = data.len();
        let mut path = format!(
            "api/desktop/tasks/{task_id}/artifacts/{sequence}?sha256={sha256}&bytes={bytes}"
        );
        if let Some(id) = artifact_id {
            path.push_str(&format!("&artifactId={id}"));
        }
        for attempt in 0..3u32 {
            let mut connection = self.0.lock_owned().await;
            connection.resync().await?;
            let (connection, request) = build_request_owned(
                connection,
                Method::PUT,
                path.clone(),
                format!("artifact:{task_id}:{sequence}"),
                String::new(),
                true,
            )
            .await?;
            let request = request
                .header("content-type", "application/octet-stream")
                .body(data.to_vec());
            let sent =
                tokio::time::timeout(std::time::Duration::from_secs(120), request.send()).await;
            if let Ok(Ok(ref res)) = sent {
                if let Some(skew) = transport::clock_skew(res) {
                    connection.clock.set(skew);
                }
            }
            drop(connection);
            let response = match sent {
                Ok(Ok(res)) => res,
                _ => {
                    if attempt < 2 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            150 * u64::from(attempt + 1),
                        ))
                        .await;
                        continue;
                    }
                    return Err("worker_request_interrupted".to_owned());
                }
            };
            match worker_json::<TaskArtifactUploadAck>(response, 65_536).await {
                Ok(ack) => {
                    if !ack.accepted
                        || ack.sequence != sequence
                        || ack.bytes != bytes as u64
                        || ack.sha256 != sha256
                        || ack.artifact_id.is_empty()
                        || artifact_id.is_some_and(|expected| ack.artifact_id != expected)
                    {
                        return Err("worker_result_invalid".into());
                    }
                    return Ok(ack);
                }
                Err(code)
                    if attempt < 2
                        && (matches!(code.as_str(), "server_http_408" | "server_http_429")
                            || code.starts_with("server_http_5")) =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        150 * u64::from(attempt + 1),
                    ))
                    .await;
                }
                Err(code) => return Err(code),
            }
        }
        Err("worker_request_interrupted".into())
    }

    pub(crate) async fn upload_task_artifact(
        &self,
        task_id: &str,
        sequence: u32,
        artifact_id: Option<&str>,
        data: &[u8],
    ) -> Result<TaskArtifactUploadAck, String> {
        if data.is_empty() || data.len() > MAX_V3_ARTIFACT_RESULT {
            return Err("worker_result_too_large".into());
        }
        let overall_sha256 = format!("{:x}", Sha256::digest(data));
        let mut current_artifact_id = artifact_id.map(str::to_owned);
        let mut last_seq = sequence;
        for (idx, chunk) in data.chunks(MAX_V3_BINARY_RESULT).enumerate() {
            let seq = sequence
                .checked_add(idx as u32)
                .ok_or("worker_result_invalid")?;
            let ack = self
                .upload_task_artifact_chunk(task_id, seq, current_artifact_id.as_deref(), chunk)
                .await?;
            if current_artifact_id.is_none() {
                current_artifact_id = Some(ack.artifact_id);
            }
            last_seq = seq;
        }
        Ok(TaskArtifactUploadAck {
            accepted: true,
            artifact_id: current_artifact_id.ok_or("worker_result_invalid")?,
            sequence: last_seq,
            sha256: overall_sha256,
            bytes: data.len() as u64,
        })
    }

    pub(crate) async fn upload_task_artifact_file(
        &self,
        task_id: &str,
        path: &std::path::Path,
    ) -> Result<TaskArtifactUploadAck, String> {
        use tokio::io::AsyncReadExt;
        let meta = tokio::fs::metadata(path)
            .await
            .map_err(|_| "worker_result_invalid".to_owned())?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_V3_ARTIFACT_RESULT as u64 {
            return Err("worker_result_too_large".into());
        }
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|_| "worker_result_invalid".to_owned())?;
        let mut buf = vec![0u8; MAX_V3_BINARY_RESULT];
        let mut hasher = Sha256::new();
        let mut total_bytes = 0u64;
        let mut sequence = 0u32;
        let mut artifact_id: Option<String> = None;
        loop {
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = file
                    .read(&mut buf[filled..])
                    .await
                    .map_err(|_| "worker_result_invalid".to_owned())?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let chunk = &buf[..filled];
            let next_total = total_bytes
                .checked_add(filled as u64)
                .ok_or("worker_result_too_large")?;
            if next_total > MAX_V3_ARTIFACT_RESULT as u64 {
                return Err("worker_result_too_large".into());
            }
            hasher.update(chunk);
            let ack = self
                .upload_task_artifact_chunk(task_id, sequence, artifact_id.as_deref(), chunk)
                .await?;
            total_bytes = next_total;
            if artifact_id.is_none() {
                artifact_id = Some(ack.artifact_id);
            }
            sequence = sequence.checked_add(1).ok_or("worker_result_invalid")?;
        }
        if total_bytes == 0 {
            return Err("worker_result_invalid".into());
        }
        Ok(TaskArtifactUploadAck {
            accepted: true,
            artifact_id: artifact_id.ok_or("worker_result_invalid")?,
            sequence: sequence.saturating_sub(1),
            sha256: format!("{:x}", hasher.finalize()),
            bytes: total_bytes,
        })
    }
    pub(crate) async fn fail_direct(
        &self,
        task: &DirectTask,
        code: WorkerFailure,
    ) -> Result<bool, String> {
        let payload = serde_json::json!({ "code": code }).to_string();
        let response = self
            .send_serialized(
                Method::POST,
                &format!("api/desktop/tasks/{}/fail", task.id),
                &format!("fail:{}", task.id),
                &payload,
                false,
                false,
            )
            .await?;
        Ok(worker_json::<Ack>(response, 65_536).await?.accepted)
    }
    pub(crate) async fn model_inventory_v3(
        &self,
        source: &str,
        provider: &str,
        hardware_profile: Option<&DesktopHardwareProfile>,
    ) -> Result<serde_json::Value, String> {
        let (concurrent_leases, protocol_v3) = (
            self.0.lock().await.concurrent_leases,
            self.2.load(Ordering::Acquire),
        );
        let protocol_version = if protocol_v3 { 3 } else { 2 };
        let mut payload = serde_json::json!({
            "runtimeSourceRevision": source,
            "provider": provider,
            "protocolVersion": protocol_version,
        });
        if concurrent_leases {
            // The reply then says how many tasks of each kind may run at once here.
            payload["concurrentLeases"] = true.into();
        }
        if protocol_v3 {
            if let Some(profile) = hardware_profile {
                payload["hardwareProfile"] =
                    serde_json::to_value(profile).map_err(|_| "worker_hardware_profile_invalid")?;
            }
        }
        let payload = payload.to_string();
        let response = self
            .send_serialized(
                Method::POST,
                "api/desktop/worker/models",
                "models",
                &payload,
                true,
                true,
            )
            .await?;
        // Each profile carries its fixture (up to 2 MiB, base64): room for every task's profiles.
        worker_json(response, 32 * 1024 * 1024).await
    }
    /// FL-1760: one signed video conversion request, in its turn with the AI worker's. The lock is
    /// released when this returns, before any body is read. These can be dropped part way (a
    /// stop, a timeout), so they never renew the session: a renewal cut short would lose the
    /// rotated token. `maintain_session` does that, from callers that see it through.
    pub(crate) async fn transcode_request(
        &self,
        method: Method,
        path: &str,
        operation: &str,
        payload: &str,
        body_limit: Option<std::time::Duration>,
    ) -> Result<Response, String> {
        let mut connection = self.0.lock_owned().await;
        connection.resync().await?;
        let (_connection, response) = request_with_body_limit_owned(
            connection,
            method,
            path.to_owned(),
            operation.to_owned(),
            payload.to_owned(),
            body_limit,
        )
        .await?;
        Ok(response)
    }
    pub(crate) async fn transcode_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        operation: &str,
        payload: &str,
    ) -> Result<T, String> {
        let response = self
            .transcode_request(Method::POST, path, operation, payload, None)
            .await?;
        worker_json(response, 256 * 1024).await
    }
    /// The client and address for the unsigned upload, which must not hold the lock.
    pub(crate) async fn transcode_upload_target(
        &self,
        path: &str,
    ) -> Result<(Client, Url), String> {
        let connection = self.0.lock().await;
        let url = connection
            .base
            .join(path)
            .map_err(|_| "worker_path_invalid")?;
        Ok((connection.client.clone(), url))
    }
    pub(crate) async fn maintain_session(&self) -> Result<(), String> {
        let connection = self.0.lock_owned().await;
        let _ = ensure_current_owned(connection, self.2.load(Ordering::Acquire)).await?;
        Ok(())
    }
    /// The server's time now, in milliseconds: this computer's clock corrected by what the
    /// server's own responses say (`transport::clock_skew`).
    pub(crate) fn now(&self) -> Result<i64, String> {
        Ok(now()? + self.1.skew_ms())
    }
    /// Start from the clock difference a response just showed (`Capabilities::clock_skew_ms`),
    /// so the first signed request is already timed by the server's clock.
    pub(crate) fn with_clock_skew(self, clock_skew_ms: i64) -> Self {
        self.1.set(clock_skew_ms);
        self
    }
    /// Ask the server to say so when a claim names a model it has withdrawn from this computer.
    /// Only for a server that advertises it: an older one refuses a claim with a field it
    /// does not know.
    pub(crate) fn with_withdrawal_notice(mut self, supported: bool) -> Self {
        self.0.get_mut().report_withdrawn = supported;
        self
    }
    /// Hold several leases at once, where the server offers it. Only then does `/models` ask
    /// for each task's `concurrency` and a claim carry `slots`: an older server refuses a
    /// field it does not know.
    pub(crate) fn with_concurrent_leases(mut self, supported: bool) -> Self {
        self.0.get_mut().concurrent_leases = supported;
        self
    }
    pub(crate) fn with_protocol_v3(self, supported: bool) -> Self {
        self.2.store(supported, Ordering::Release);
        self
    }
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn is_protocol_v3(&self) -> bool {
        self.2.load(Ordering::Acquire)
    }
    fn over(connection: Connection) -> Self {
        let clock = connection.clock.clone();
        Self(
            ConnectionLock::new(connection),
            clock,
            Arc::new(AtomicBool::new(false)),
        )
    }
    #[cfg(test)]
    pub(crate) async fn next_sequence(&self) -> u32 {
        self.0.lock().await.worker.next_sequence
    }
    #[cfg(test)]
    pub(crate) fn test_direct(base: &str, concurrent_leases: bool) -> Self {
        let mut worker: SavedWorker = serde_json::from_value(serde_json::json!({
            "serverId": "server",
            "accountId": "account",
            "deviceId": "device",
            "sessionId": "1117c1ca-0495-46e9-b579-f321520c2b1a",
            "authorizationEpoch": 2,
            "workerToken": "a".repeat(64),
            "expiresAt": (OffsetDateTime::now_utc() + time::Duration::hours(1))
                .format(&Rfc3339)
                .unwrap(),
            "nextSequence": 1
        }))
        .unwrap();
        worker.next_sequence = 1;
        Self::over(Connection {
            client: transport::client().unwrap(),
            streaming_client: None,
            base: Url::parse(base).unwrap(),
            reserved: worker.next_sequence,
            worker,
            identity: DeviceIdentity::generate(),
            checkpoint: |_, _| Ok(()),
            clock: Arc::default(),
            report_withdrawn: false,
            concurrent_leases: false,
        })
        .with_concurrent_leases(concurrent_leases)
    }
    pub fn load(saved: &SavedConnection) -> Result<Self, String> {
        let worker: SavedWorker =
            credentials::load("worker-session")?.ok_or("worker_session_required")?;
        if worker.server_id != saved.server_id
            || worker.account_id != saved.account_id
            || Some(&worker.device_id) != saved.device_id.as_ref()
            || saved.mode != "client-worker"
        {
            return Err("worker_association_changed".into());
        }
        let identity = credentials::load("installation")?.ok_or("installation_identity_missing")?;
        #[cfg(not(test))]
        let streaming_client = Some(
            transport::streaming_client_builder()
                .pool_idle_timeout(std::time::Duration::from_secs(4))
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .map_err(|_| "network_client_unavailable")?,
        );
        #[cfg(test)]
        let streaming_client = None;
        Ok(Self::over(Connection {
            client: transport::client()?,
            streaming_client,
            base: normalize_server(&saved.server)?,
            reserved: worker.next_sequence,
            worker,
            identity,
            checkpoint: credentials::save_worker_checkpoint,
            clock: Arc::default(),
            report_withdrawn: false,
            concurrent_leases: false,
        }))
    }
    pub async fn request_qualification(
        &self,
        profile: &ApprovedProfile,
        attestation: &RuntimeAttestation,
        request_id: &str,
    ) -> Result<QualificationChallenge, String> {
        let id = Uuid::parse_str(request_id).map_err(|_| "worker_challenge_request_invalid")?;
        if id.get_version_num() != 4 || id.to_string() != request_id {
            return Err("worker_challenge_request_invalid".into());
        }
        let payload = serde_json::json!({ "requestId":request_id, "modelKey":profile.model_key(),
            "provider":profile.provider(), "runtimeSourceRevision":profile.runtime_source_revision(), "runtime":attestation }).to_string();
        if payload.len() > 4 * 1024 * 1024 {
            return Err("worker_payload_invalid".into());
        }
        let connection =
            ensure_current_owned(self.0.lock_owned().await, self.2.load(Ordering::Acquire)).await?;
        let (connection, response) = request_owned(
            connection,
            Method::POST,
            "api/desktop/worker/challenges".to_owned(),
            "challenge".to_owned(),
            payload,
        )
        .await?;
        let value: serde_json::Value = qualification_json(response, 4 * 1024 * 1024).await?;
        let raw = serde_json::to_vec(&value).map_err(|_| "worker_challenge_invalid")?;
        QualificationChallenge::bind(
            &connection.worker,
            profile,
            attestation,
            &raw,
            connection.now()?,
        )
    }
    pub async fn submit_qualification(
        &self,
        challenge: &QualificationChallenge,
        qualified: &QualifiedRuntime,
    ) -> Result<bool, String> {
        let mut connection = self.0.lock_owned().await;
        connection.resync().await?;
        challenge.validate_submission(&connection.worker, qualified, connection.now()?)?;
        let payload = serde_json::json!({"report":qualified.report()}).to_string();
        if payload.len() > 4 * 1024 * 1024 {
            return Err("worker_payload_invalid".into());
        }
        let (_connection, response) = request_owned(
            connection,
            Method::POST,
            format!("api/desktop/worker/challenges/{}/report", challenge.id()),
            format!("qualification:{}", challenge.id()),
            payload,
        )
        .await?;
        Ok(qualification_json::<Ack>(response, 65_536).await?.accepted)
    }

    pub async fn read_accepted_qualification(
        &self,
        profile: &ApprovedProfile,
        qualified: &QualifiedRuntime,
        id: &str,
    ) -> Result<AcceptedQualification, String> {
        profile.challenge(id)?;
        let connection = self.0.lock_owned().await;
        let (connection, response) = request_owned(
            connection,
            Method::GET,
            format!("api/desktop/worker/qualifications/{id}"),
            format!("accepted-qualification:{id}"),
            String::new(),
        )
        .await?;
        let value: serde_json::Value = qualification_json(response, 65_536).await?;
        let raw = serde_json::to_vec(&value).map_err(|_| "worker_qualification_invalid")?;
        let accepted = AcceptedQualification::bind(
            &connection.worker,
            profile,
            qualified,
            &raw,
            connection.now()?,
        )?;
        if accepted.id() != id {
            return Err("worker_qualification_invalid".into());
        }
        Ok(accepted)
    }

    /// Carry on a qualification this computer already holds, with no test: the server checks it
    /// against the models configured now and grants it to this session for another hour. Any
    /// refusal (a server from before this, a withdrawn model, a changed profile) means the model
    /// is tested again.
    pub(crate) async fn renew_qualification(
        &self,
        profile: &ApprovedProfile,
        qualified: &QualifiedRuntime,
        id: &str,
    ) -> Result<AcceptedQualification, String> {
        profile.challenge(id)?;
        let connection = self.0.lock_owned().await;
        let (connection, response) = request_owned(
            connection,
            Method::POST,
            format!("api/desktop/worker/qualifications/{id}/renew"),
            format!("renew-qualification:{id}"),
            "{}".to_owned(),
        )
        .await?;
        let value: serde_json::Value = qualification_json(response, 65_536).await?;
        let raw = serde_json::to_vec(&value).map_err(|_| "worker_qualification_invalid")?;
        let accepted = AcceptedQualification::bind(
            &connection.worker,
            profile,
            qualified,
            &raw,
            connection.now()?,
        )?;
        if accepted.id() != id {
            return Err("worker_qualification_invalid".into());
        }
        Ok(accepted)
    }

    pub async fn claim_many(
        &self,
        qualifications: &[&AcceptedQualification],
    ) -> Result<Option<(usize, ClaimedTask)>, String> {
        self.claim_with(qualifications, None, 20_000).await
    }
    /// As `claim_many`. `slots`: how many more tasks this computer can take right now; sent
    /// only to a server that lets a desktop hold several leases, which then returns a new
    /// lease each time, never one already held. `wait_ms`: how long the server may hold the
    /// request open for work to arrive; zero while leases are held, because signed requests go
    /// one at a time and a held-open claim would keep their heartbeats and results waiting.
    pub(crate) async fn claim_with(
        &self,
        qualifications: &[&AcceptedQualification],
        slots: Option<u32>,
        wait_ms: u32,
    ) -> Result<Option<(usize, ClaimedTask)>, String> {
        let mut connection = self.0.lock_owned().await;
        connection.resync().await?;
        let at = connection.now()?;
        let keys = claim_models(qualifications, &connection.worker, at)?;
        let connection = ensure_current_owned(connection, self.2.load(Ordering::Acquire)).await?;
        claim_models(qualifications, &connection.worker, connection.now()?)?;
        let mut payload = serde_json::json!({"modelKeys":keys,"waitMs":wait_ms.min(20_000)});
        if let Some(slots) = slots.filter(|_| connection.concurrent_leases) {
            payload["slots"] = slots.clamp(1, 64).into();
        }
        if connection.report_withdrawn {
            payload["reportWithdrawn"] = true.into();
        }
        let payload = payload.to_string();
        let (connection, response) = request_owned(
            connection,
            Method::POST,
            "api/desktop/worker/claim".to_owned(),
            "claim".to_owned(),
            payload,
        )
        .await?;
        let claim: ClaimResponse = worker_json(response, 256 * 1024).await?;
        claim
            .task
            .map(|task| {
                Ok((
                    bind_claim(qualifications, &task, &connection.worker, connection.now()?)?,
                    task,
                ))
            })
            .transpose()
    }
    pub async fn input(
        &self,
        task: &ClaimedTask,
        qualification: &AcceptedQualification,
    ) -> Result<Vec<u8>, String> {
        // The request goes in its turn; the body is then read without holding the line, so
        // the inputs of several tasks arrive side by side and heartbeats are not kept waiting.
        let mut response = {
            let mut connection = self.0.lock_owned().await;
            connection.resync().await?;
            qualification.validate_task(&connection.worker, task, connection.now()?)?;
            task.validate_at(
                &connection.worker,
                std::slice::from_ref(&task.model_key),
                connection.now()?,
            )?;
            let (_connection, response) = request_owned(
                connection,
                Method::GET,
                format!("api/desktop/tasks/{}/input", task.id),
                format!("input:{}", task.id),
                String::new(),
            )
            .await?;
            response
        };
        if !response.status().is_success() {
            let (status, message) = refused(response).await;
            return Err(worker_refusal(status, &message));
        }
        let hint = response
            .content_length()
            .map(|len| {
                if len > task.max_input_bytes as u64 {
                    Err("worker_input_too_large".to_owned())
                } else {
                    Ok(len as usize)
                }
            })
            .transpose()?
            .unwrap_or(0);
        let mut bytes = Vec::with_capacity(hint);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "worker_input_interrupted")?
        {
            if bytes.len() + chunk.len() > task.max_input_bytes {
                return Err("worker_input_too_large".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        task.verify_input(&bytes)?;
        Ok(bytes)
    }
    async fn acknowledge(
        &self,
        task: &ClaimedTask,
        qualification: &AcceptedQualification,
        path: &str,
        operation: &str,
        payload: String,
    ) -> Result<Ack, String> {
        if payload.len() > 4 * 1024 * 1024 {
            return Err("worker_result_too_large".into());
        }
        let mut connection = self.0.lock_owned().await;
        connection.resync().await?;
        qualification.validate_task(&connection.worker, task, connection.now()?)?;
        task.validate_result_at(
            &connection.worker,
            std::slice::from_ref(&task.model_key),
            connection.now()?,
        )?;
        let (_connection, response) = request_owned(
            connection,
            Method::POST,
            path.to_owned(),
            operation.to_owned(),
            payload,
        )
        .await?;
        worker_json::<Ack>(response, 65_536).await
    }
    pub async fn heartbeat(
        &self,
        task: &mut ClaimedTask,
        qualification: &AcceptedQualification,
    ) -> Result<bool, String> {
        let ack = self
            .acknowledge(
                task,
                qualification,
                "api/desktop/worker/heartbeat",
                "heartbeat",
                serde_json::json!({"id":task.id}).to_string(),
            )
            .await?;
        if ack.accepted {
            task.renew_lease(
                ack.expires_at.as_deref().ok_or("worker_lease_invalid")?,
                self.now()?,
            )?;
        }
        Ok(ack.accepted)
    }
    pub async fn complete(
        &self,
        task: &ClaimedTask,
        result: &serde_json::Value,
        qualification: &AcceptedQualification,
    ) -> Result<bool, String> {
        if !result.is_object() {
            return Err("worker_result_invalid".into());
        }
        // A result is only for a lease still held: the last expiry the server granted must be
        // ahead, by the server's time (read again first if this computer's clock moved).
        self.0.lock().await.resync().await?;
        if millis(&task.expires_at)? <= self.now()? {
            return Err("worker_lease_expired".into());
        }
        self.acknowledge(
            task,
            qualification,
            &format!("api/desktop/tasks/{}/result", task.id),
            &format!("result:{}", task.id),
            serde_json::json!({"result":result}).to_string(),
        )
        .await
        .map(|ack| ack.accepted)
    }
    pub async fn fail(
        &self,
        task: &ClaimedTask,
        code: WorkerFailure,
        qualification: &AcceptedQualification,
    ) -> Result<bool, String> {
        self.acknowledge(
            task,
            qualification,
            &format!("api/desktop/tasks/{}/fail", task.id),
            &format!("fail:{}", task.id),
            serde_json::json!({"code":code}).to_string(),
        )
        .await
        .map(|ack| ack.accepted)
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;
    use serde_json::json;

    const AT: i64 = 1_792_094_400_000;
    #[test]
    fn multi_model_claim_selects_only_its_exact_qualification_and_rechecks_every_association() {
        let worker = worker();
        let accepted = |key: &str, id: &str| AcceptedQualification {
            authority: ChallengeAuthority::from_worker(&worker),
            id: id.into(),
            model_key: key.into(),
            config_sha256: hash(b"{}"),
            input_kind: InputKind::Text,
            binding_sha256: "a".repeat(64),
            manifest_sha256: "b".repeat(64),
            runtime_fingerprint: "c".repeat(64),
            report_sha256: "d".repeat(64),
            qualified_at: AT,
            expires_at: AT + 600000,
        };
        let first = accepted("first", "c1a52b82-60da-4fa2-8814-e028a088206f");
        let mut second = accepted("second", "c4d607b0-20de-4c68-bb05-c68cc5bfecb9");
        let task:ClaimedTask=serde_json::from_value(json!({"id":"a793f54d-394c-49be-af87-509cceddfdd9","taskId":"15ee79b9-c6ab-4d34-bade-67f654136396","deviceId":worker.device_id,"sessionId":worker.session_id,"authorizationEpoch":2,"generation":1,"qualificationId":second.id,"qualificationExpiresAt":"2026-10-15T20:10:00Z","modelKey":"second","configJson":"{}","configSha256":hash(b"{}"),"inputSha256":"e".repeat(64),"inputKind":"text","maxInputBytes":1024,"expiresAt":"2026-10-15T20:01:00Z","executionDeadline":"2026-10-15T20:02:00Z"})).unwrap();
        assert_eq!(
            bind_claim(&[&first, &second], &task, &worker, AT).unwrap(),
            1
        );
        let mut changed = task.clone();
        changed.qualification_id = first.id.clone();
        assert!(bind_claim(&[&first, &second], &changed, &worker, AT).is_err());
        second.authority.account_id = "other".into();
        assert!(bind_claim(&[&first, &second], &task, &worker, AT).is_err());
        assert!(claim_models(&[], &worker, AT).is_err());
        assert!(claim_models(&[&first, &first], &worker, AT).is_err());
        assert!(claim_models(&[&first], &worker, AT + 600000).is_err());
    }
    fn worker() -> SavedWorker {
        serde_json::from_value(
            json!({"serverId":"server","accountId":"account","deviceId":"device",
          "sessionId":"1117c1ca-0495-46e9-b579-f321520c2b1a","authorizationEpoch":2,
          "workerToken":"a".repeat(64),"expiresAt":"2026-10-15T21:00:00Z","nextSequence":1}),
        )
        .unwrap()
    }
    #[test]
    fn renews_before_the_longest_claim_and_execution_or_counter_exhaustion() {
        let mut worker = worker();
        assert!(!renewal_due(&worker, AT + 2_699_999).unwrap());
        assert!(renewal_due(&worker, AT + 2_700_000).unwrap());
        worker.next_sequence = 2_147_483_646;
        assert!(renewal_due(&worker, AT).unwrap());
    }
    #[test]
    fn expired_invalid_or_exhausted_credentials_cannot_attempt_renewal() {
        let mut worker = worker();
        assert!(renewal_due(&worker, AT + 3_600_000).is_err());
        worker.expires_at = "invalid".into();
        assert!(renewal_due(&worker, AT).is_err());
        worker = self::worker();
        for sequence in [0, 2_147_483_648] {
            worker.next_sequence = sequence;
            assert!(renewal_due(&worker, AT).is_err());
        }
    }
    #[test]
    fn renewal_requires_a_new_token_and_a_bounded_future_lifetime_on_the_same_association() {
        let worker = worker();
        let response = json!({"sessionId":worker.session_id,"authorizationEpoch":2,
          "workerToken":"b".repeat(64),"expiresAt":"2026-10-15T21:00:00Z","scopes":["library-inference"]});
        let renewed = renewed_worker(
            &worker,
            &serde_json::from_value(response.clone()).unwrap(),
            AT,
        )
        .unwrap();
        assert_eq!(renewed.worker_token, "b".repeat(64));
        assert_eq!(renewed.next_sequence, 1);
        assert_eq!(renewed.session_id, worker.session_id);
        assert_eq!(renewed.device_id, worker.device_id);
        for (field, value) in [
            ("workerToken", json!("a".repeat(64))),
            ("expiresAt", json!("2026-10-15T20:15:00Z")),
            ("expiresAt", json!("2026-10-15T19:59:00Z")),
            ("expiresAt", json!("2026-10-15T21:03:00Z")),
            ("expiresAt", json!("invalid")),
            ("sessionId", json!("445bc2b6-f4cd-439e-b8bb-7e84d7ee0550")),
            ("authorizationEpoch", json!(3)),
            ("scopes", json!(["photos"])),
        ] {
            let mut changed = response.clone();
            changed[field] = value;
            assert!(
                renewed_worker(&worker, &serde_json::from_value(changed).unwrap(), AT).is_err(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    async fn direct_claim_gates_slots_and_max_tasks_on_concurrent_leases_capability() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut payloads = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let end = loop {
                    let mut chunk = [0u8; 4096];
                    let read = stream.read(&mut chunk).unwrap();
                    assert!(read > 0);
                    raw.extend_from_slice(&chunk[..read]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .map_or(0, |v| v.trim().parse().unwrap());
                        if raw.len() >= pos + 4 + len {
                            break pos;
                        }
                    }
                };
                let envelope: serde_json::Value = serde_json::from_slice(&raw[end + 4..]).unwrap();
                let payload: serde_json::Value =
                    serde_json::from_str(envelope["payload"].as_str().unwrap()).unwrap();
                payloads.push(payload);
                let reply = r#"{"tasks":[]}"#;
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                )
                .unwrap();
            }
            payloads
        });

        let make_transport = |concurrent: bool| {
            let mut w = worker();
            w.expires_at = (OffsetDateTime::now_utc() + time::Duration::hours(1))
                .format(&Rfc3339)
                .unwrap();
            let identity = DeviceIdentity::generate();
            WorkerTransport::over(Connection {
                client: transport::client().unwrap(),
                streaming_client: None,
                base: Url::parse(&format!("http://{addr}/")).unwrap(),
                reserved: w.next_sequence,
                worker: w,
                identity,
                checkpoint: |_, _| Ok(()),
                clock: Arc::default(),
                report_withdrawn: false,
                concurrent_leases: false,
            })
            .with_concurrent_leases(concurrent)
        };

        let models = vec!["clip:test".to_owned()];
        let single = make_transport(false);
        assert!(single
            .claim_batch(&models, 4, Some(4), 0, 512 * 1024)
            .await
            .unwrap()
            .is_empty());

        let multi = make_transport(true);
        assert!(multi
            .claim_batch(&models, 4, Some(4), 0, 512 * 1024)
            .await
            .unwrap()
            .is_empty());

        let payloads = server.join().unwrap();
        assert_eq!(payloads.len(), 2);
        // Without workerConcurrentLeases: omit `slots` and clamp `maxTasks` to 1.
        assert!(payloads[0].get("slots").is_none());
        assert_eq!(payloads[0]["maxTasks"], 1);
        // With workerConcurrentLeases: include `slots` and requested `maxTasks`.
        assert_eq!(payloads[1]["slots"], 4);
        assert_eq!(payloads[1]["maxTasks"], 4);
    }

    #[tokio::test]
    async fn asking_what_waits_never_keeps_the_connection_once_given_up() {
        // Takes connections and never answers; the session is due for renewal.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut worker = worker();
        worker.expires_at = (OffsetDateTime::now_utc() + time::Duration::minutes(5))
            .format(&Rfc3339)
            .unwrap();
        let transport = WorkerTransport::over(Connection {
            client: transport::client().unwrap(),
            streaming_client: None,
            base: Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap(),
            reserved: worker.next_sequence,
            worker,
            identity: DeviceIdentity::generate(),
            checkpoint: |_, _| Ok(()),
            clock: Arc::default(),
            report_withdrawn: false,
            concurrent_leases: false,
        });
        assert!(transport.pending(&["clip:test".to_owned()]).await.is_err());
        // A lease can be handed back at once.
        let free = tokio::time::timeout(std::time::Duration::from_millis(500), transport.0.lock());
        assert!(free.await.is_ok());
    }

    #[tokio::test]
    async fn queued_claim_aborts_before_dispatch_when_live_capacity_drops_to_in_hand() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{
                atomic::{AtomicUsize, Ordering},
                Mutex as StdMutex,
            },
            time::Duration,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_claims: Arc<StdMutex<Vec<serde_json::Value>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let claims_server = recorded_claims.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut stream) = socket else { break };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let Some(end) = (loop {
                    let mut chunk = [0u8; 4096];
                    let Ok(read) = stream.read(&mut chunk) else {
                        break None;
                    };
                    if read == 0 {
                        break None;
                    }
                    raw.extend_from_slice(&chunk[..read]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .map_or(0, |v| v.trim().parse().unwrap_or(0));
                        if raw.len() >= pos + 4 + len {
                            break Some(pos);
                        }
                    }
                }) else {
                    continue;
                };
                let head = String::from_utf8_lossy(&raw[..end]);
                let path = head
                    .lines()
                    .next()
                    .and_then(|line| line.split(' ').nth(1))
                    .unwrap_or("");
                let envelope: serde_json::Value =
                    serde_json::from_slice(&raw[end + 4..]).unwrap_or(serde_json::Value::Null);
                let payload: serde_json::Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(serde_json::Value::Null);
                let reply = if path.ends_with("/worker/ready") {
                    // Hold the transport lock open while a claim queues behind it.
                    std::thread::sleep(Duration::from_millis(200));
                    r#"{"accepted":true}"#
                } else if path.ends_with("/worker/claim") {
                    claims_server.lock().unwrap().push(payload);
                    r#"{"tasks":[]}"#
                } else {
                    r#"{"accepted":true}"#
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
            }
        });

        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{addr}/"),
            true,
        ));
        let models = vec!["clip:test".to_owned()];

        // 1) Capacity drops from 4 -> 2 while in_hand drops from 3 -> 2 (`live_limit <= in_hand`):
        //    queued claim must abort pre-dispatch without sending or bumping `next_sequence`.
        let max_batch = Arc::new(AtomicUsize::new(4));
        let in_hand = Arc::new(AtomicUsize::new(3));
        let holder = {
            let t = transport.clone();
            let m = models.clone();
            tokio::spawn(async move { t.register_ready(&m).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        let dispatched = Arc::new(AtomicBool::new(false));
        let claimer = {
            let t = transport.clone();
            let m = models.clone();
            let d = dispatched.clone();
            let max_b = max_batch.clone();
            let hand = in_hand.clone();
            tokio::spawn(async move {
                let check = || {
                    max_b
                        .load(Ordering::Acquire)
                        .saturating_sub(hand.load(Ordering::Acquire))
                };
                t.claim_batch_tracked(&m, 1, Some(1), 0, 512 * 1024, Some(&d), Some(&check))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        max_batch.store(2, Ordering::Release);
        in_hand.store(2, Ordering::Release);

        assert!(holder.await.unwrap().unwrap());
        assert!(claimer.await.unwrap().unwrap().is_empty());
        assert!(!dispatched.load(Ordering::Acquire));
        assert!(recorded_claims.lock().unwrap().is_empty());
        // Sequence 1 was used by `register_ready`; the aborted claim must not burn sequence 2.
        assert_eq!(transport.next_sequence().await, 2);

        // 2) Capacity drops partially from 4 -> 2 while in_hand stays 1 (`remaining` shrinks 3 -> 1):
        //    queued claim recomputes its payload under the lock and requests only 1 slot.
        max_batch.store(4, Ordering::Release);
        in_hand.store(1, Ordering::Release);
        let holder2 = {
            let t = transport.clone();
            let m = models.clone();
            tokio::spawn(async move { t.register_ready(&m).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        let dispatched2 = Arc::new(AtomicBool::new(false));
        let claimer2 = {
            let t = transport.clone();
            let m = models.clone();
            let d = dispatched2.clone();
            let max_b = max_batch.clone();
            let hand = in_hand.clone();
            tokio::spawn(async move {
                let check = || {
                    max_b
                        .load(Ordering::Acquire)
                        .saturating_sub(hand.load(Ordering::Acquire))
                };
                t.claim_batch_tracked(&m, 3, Some(3), 0, 512 * 1024, Some(&d), Some(&check))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        max_batch.store(2, Ordering::Release);

        assert!(holder2.await.unwrap().unwrap());
        assert!(claimer2.await.unwrap().unwrap().is_empty());
        assert!(dispatched2.load(Ordering::Acquire));
        let claims = recorded_claims.lock().unwrap().clone();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0]["maxTasks"], 1);
        assert_eq!(claims[0]["slots"], 1);
    }
}

#[cfg(test)]
pub(crate) mod native_nas_tests;

#[cfg(test)]
pub(crate) mod household_tests;

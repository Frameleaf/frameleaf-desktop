use crate::connection::DeviceIdentity;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRequest {
    pub device_id: String,
    pub request_id: String,
    pub timestamp: u64,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_profile: Option<crate::hardware_profile::DesktopHardwareProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sleeping: Option<bool>,
}

/// The time the server reads: this computer's clock corrected by `clock_skew_ms`
/// (`transport::clock_skew`). The server refuses a request timed more than two minutes off.
fn server_time(clock_skew_ms: i64) -> Result<u64, String> {
    let local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock_invalid")?
        .as_millis() as i64;
    Ok((local + clock_skew_ms).max(0) as u64)
}

pub fn session_request(
    identity: &DeviceIdentity,
    server: &str,
    account: &str,
    device: &str,
) -> Result<SessionRequest, String> {
    session_request_at(identity, server, account, device, 0)
}
pub fn session_request_at(
    identity: &DeviceIdentity,
    server: &str,
    account: &str,
    device: &str,
    clock_skew_ms: i64,
) -> Result<SessionRequest, String> {
    let mut request = SessionRequest {
        device_id: device.into(),
        request_id: Uuid::new_v4().to_string(),
        timestamp: server_time(clock_skew_ms)?,
        signature: String::new(),
        hardware_profile: None,
        protocol_version: None,
        sleeping: None,
    };
    request.signature = identity.sign(
        &[
            "frameleaf-desktop/session/v1",
            server,
            account,
            device,
            &request.request_id,
            &request.timestamp.to_string(),
        ]
        .join("\n"),
    );
    Ok(request)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkerProof {
    pub session_id: String,
    pub sequence: u32,
    pub timestamp: u64,
    pub signature: String,
}

pub fn worker_message(
    server: &str,
    epoch: u32,
    token: &str,
    proof: &WorkerProof,
    operation: &str,
    payload: &str,
) -> String {
    [
        "frameleaf-desktop/request/v1",
        server,
        &proof.session_id,
        &epoch.to_string(),
        &proof.sequence.to_string(),
        &proof.timestamp.to_string(),
        operation,
        &format!("{:x}", Sha256::digest(payload.as_bytes())),
        &format!("{:x}", Sha256::digest(token.as_bytes())),
    ]
    .join("\n")
}

#[derive(Clone, PartialEq, Serialize, Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct SavedWorker {
    pub server_id: String,
    pub account_id: String,
    pub device_id: String,
    pub session_id: String,
    pub authorization_epoch: u32,
    pub worker_token: String,
    pub expires_at: String,
    pub next_sequence: u32,
}

pub const SEQUENCE_BLOCK_STRIDE: u32 = 256;

/// Reserve a monotonic sequence proof using block checkpointing: persists `next_sequence + stride`
/// to durable storage once every `stride` requests so hot-path requests incur zero OS Keychain I/O
/// while still guaranteeing a crash can only skip unused counters and never replay one.
#[allow(dead_code)]
pub fn reserve_proof_batched(
    saved: &mut SavedWorker,
    reserved_until: &mut u32,
    identity: &DeviceIdentity,
    operation: &str,
    payload: &str,
    persist: impl FnOnce(&SavedWorker) -> Result<(), String>,
) -> Result<WorkerProof, String> {
    reserve_proof_batched_at(
        saved,
        reserved_until,
        identity,
        operation,
        payload,
        0,
        persist,
    )
}
pub fn reserve_proof_batched_at(
    saved: &mut SavedWorker,
    reserved_until: &mut u32,
    identity: &DeviceIdentity,
    operation: &str,
    payload: &str,
    clock_skew_ms: i64,
    persist: impl FnOnce(&SavedWorker) -> Result<(), String>,
) -> Result<WorkerProof, String> {
    if saved.next_sequence == 0 || saved.next_sequence > 2_147_483_647 {
        return Err("worker_session_renewal_required".into());
    }
    let sequence = saved.next_sequence;
    let mut proof = WorkerProof {
        session_id: saved.session_id.clone(),
        sequence,
        timestamp: server_time(clock_skew_ms)?,
        signature: String::new(),
    };
    if sequence >= *reserved_until {
        let next_reserved = sequence
            .saturating_add(SEQUENCE_BLOCK_STRIDE)
            .min(2_147_483_648);
        let mut checkpoint = saved.clone();
        checkpoint.next_sequence = next_reserved;
        persist(&checkpoint)?;
        *reserved_until = next_reserved;
    }
    saved.next_sequence = sequence + 1;
    proof.signature = identity.sign(&worker_message(
        &saved.server_id,
        saved.authorization_epoch,
        &saved.worker_token,
        &proof,
        operation,
        payload,
    ));
    Ok(proof)
}

pub fn reserve_proof(
    saved: &mut SavedWorker,
    identity: &DeviceIdentity,
    operation: &str,
    payload: &str,
    persist: impl FnOnce(&SavedWorker) -> Result<(), String>,
) -> Result<WorkerProof, String> {
    reserve_proof_at(saved, identity, operation, payload, 0, persist)
}
pub fn reserve_proof_at(
    saved: &mut SavedWorker,
    identity: &DeviceIdentity,
    operation: &str,
    payload: &str,
    clock_skew_ms: i64,
    persist: impl FnOnce(&SavedWorker) -> Result<(), String>,
) -> Result<WorkerProof, String> {
    if saved.next_sequence == 0 || saved.next_sequence > 2_147_483_647 {
        return Err("worker_session_renewal_required".into());
    }
    let mut proof = WorkerProof {
        session_id: saved.session_id.clone(),
        sequence: saved.next_sequence,
        timestamp: server_time(clock_skew_ms)?,
        signature: String::new(),
    };
    let mut checkpoint = saved.clone();
    checkpoint.next_sequence += 1;
    // Reserve before sending so a crash can skip a counter but can never replay one.
    persist(&checkpoint)?;
    saved.next_sequence = checkpoint.next_sequence;
    proof.signature = identity.sign(&worker_message(
        &saved.server_id,
        saved.authorization_epoch,
        &saved.worker_token,
        &proof,
        operation,
        payload,
    ));
    Ok(proof)
}

#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub session_id: String,
    pub authorization_epoch: u32,
    pub worker_token: String,
    pub expires_at: String,
    pub scopes: Vec<String>,
}

fn validate_response(response: &SessionResponse) -> Result<(), String> {
    if Uuid::parse_str(&response.session_id).is_err()
        || response.authorization_epoch == 0
        || response.worker_token.len() != 64
        || !response
            .worker_token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || response.scopes != ["library-inference"]
        || response.expires_at.len() > 64
        || response.expires_at.is_empty()
    {
        return Err("worker_session_response_invalid".into());
    }
    Ok(())
}

pub fn bind_session(
    saved: &crate::connection::SavedConnection,
    response: &SessionResponse,
) -> Result<SavedWorker, String> {
    let device = saved
        .device_id
        .as_ref()
        .ok_or("desktop_enrollment_required")?;
    if saved.server_id.is_empty()
        || saved.account_id.is_empty()
        || saved.mode != "client-worker"
        || Uuid::parse_str(device).is_err()
    {
        return Err("worker_session_response_invalid".into());
    }
    validate_response(response)?;
    Ok(SavedWorker {
        server_id: saved.server_id.clone(),
        account_id: saved.account_id.clone(),
        device_id: device.clone(),
        session_id: response.session_id.clone(),
        authorization_epoch: response.authorization_epoch,
        worker_token: response.worker_token.clone(),
        expires_at: response.expires_at.clone(),
        next_sequence: 1,
    })
}

pub fn bind_renewal(
    saved: &SavedWorker,
    response: &SessionResponse,
) -> Result<SavedWorker, String> {
    validate_response(response)?;
    if response.session_id != saved.session_id
        || response.authorization_epoch != saved.authorization_epoch
    {
        return Err("worker_association_changed".into());
    }
    Ok(SavedWorker {
        server_id: saved.server_id.clone(),
        account_id: saved.account_id.clone(),
        device_id: saved.device_id.clone(),
        session_id: response.session_id.clone(),
        authorization_epoch: response.authorization_epoch,
        worker_token: response.worker_token.clone(),
        expires_at: response.expires_at.clone(),
        next_sequence: 1,
    })
}

pub fn persist_checkpoint(
    current: Option<&SavedWorker>,
    expected: &SavedWorker,
    next: &SavedWorker,
    save: impl FnOnce(&SavedWorker) -> Result<(), String>,
) -> Result<(), String> {
    if current != Some(expected) {
        return Err("worker_association_changed".into());
    }
    save(next)
}

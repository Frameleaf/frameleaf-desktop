//! Unified Desktop `render-worker` enrollment & `/api/render-workers/*` client (`SPEC.md` §2.4.A).
use crate::{
    hardware_profile::DesktopHardwareProfile,
    ml_transport::{RenderAdmissionResponse, WorkerTransport},
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::io::AsyncWriteExt;
use url::Url;

const CLAIM_POLL_INTERVAL: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_secs(15);
/// A server that answered no says the same until a person changes something there.
const REFUSED_RETRY_LIMIT: Duration = Duration::from_secs(6 * 60 * 60);
/// One that could not be asked may be back any minute.
const UNREACHABLE_RETRY_LIMIT: Duration = Duration::from_secs(10 * 60);
/// While waiting, how often to look for a change here that makes asking again worthwhile.
const CHANGE_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const HEADER_WAIT_LIMIT: Duration = Duration::from_secs(60);
const ACK_WAIT_LIMIT: Duration = Duration::from_secs(60);
const CONTROL_WAIT_LIMIT: Duration = Duration::from_secs(30);
const STOP_POLL: Duration = Duration::from_millis(100);
const TRANSFER_LIMIT: Duration = Duration::from_secs(12 * 60 * 60);
const STALL_LIMIT: Duration = Duration::from_secs(60);
const MAX_RENDER_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const RENDER_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn canonical_sha256(value: &serde_json::Value) -> String {
    let bytes = serde_json_canonicalizer::to_vec(value)
        .unwrap_or_else(|_| serde_json::to_vec(value).unwrap_or_default());
    format!("{:x}", Sha256::digest(&bytes))
}

pub(crate) struct RenderSignals<'a> {
    pub cancelled: &'a AtomicBool,
    pub paused: &'a AtomicBool,
    pub ended: &'a AtomicBool,
}

impl<'a> RenderSignals<'a> {
    fn over(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.ended.load(Ordering::Acquire)
    }

    fn stop_work(&self) -> bool {
        self.over() || self.paused.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy)]
struct OpSignals<'a> {
    render: &'a RenderSignals<'a>,
    lease_expired: &'a AtomicBool,
}

impl<'a> OpSignals<'a> {
    fn stop_work(&self) -> bool {
        self.render.stop_work() || self.lease_expired.load(Ordering::Acquire)
    }
}

struct LeaseKeeper {
    expired: Arc<AtomicBool>,
    cancel_requested: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl LeaseKeeper {
    fn start(
        client: RenderWorkerClient,
        operation_id: String,
        claim_token: String,
        initial_deadline: tokio::time::Instant,
        heartbeat_interval_ms: u64,
        lease_ms: u64,
    ) -> Self {
        let expired = Arc::new(AtomicBool::new(false));
        let cancel_requested = Arc::new(AtomicBool::new(false));
        let flag = expired.clone();
        let cancel_flag = cancel_requested.clone();
        let hb_interval = Duration::from_millis(heartbeat_interval_ms.clamp(250, 20_000))
            .min(Duration::from_millis((lease_ms.max(1_000) / 2).max(250)));
        let handle = tokio::spawn(async move {
            let mut deadline = initial_deadline;
            let mut next_beat = tokio::time::Instant::now() + hb_interval;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    flag.store(true, Ordering::Release);
                    break;
                }
                tokio::time::sleep_until(next_beat.min(deadline)).await;
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    flag.store(true, Ordering::Release);
                    break;
                }
                match tokio::time::timeout_at(
                    deadline,
                    client.heartbeat(&operation_id, &claim_token, None),
                )
                .await
                {
                    Ok(Ok(hb)) => {
                        if hb.cancel_requested {
                            // Revoke local permission BEFORE post-cleanup acknowledgment runs.
                            cancel_flag.store(true, Ordering::Release);
                            flag.store(true, Ordering::Release);
                            break;
                        }
                        if hb.pause_requested || hb.refusal.is_some() {
                            flag.store(true, Ordering::Release);
                            break;
                        }
                        if hb.lease_extended {
                            let next_lease = Duration::from_millis(hb.lease_ms.max(1_000));
                            deadline = tokio::time::Instant::now() + next_lease;
                            next_beat = tokio::time::Instant::now()
                                + hb_interval.min((next_lease / 2).max(Duration::from_millis(250)));
                        } else {
                            // Server declined to extend; do not move the local deadline forward.
                            next_beat = (tokio::time::Instant::now() + hb_interval).min(deadline);
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        if tokio::time::Instant::now() >= deadline {
                            flag.store(true, Ordering::Release);
                            break;
                        }
                        let retry = Duration::from_secs(2).min(hb_interval);
                        next_beat = (tokio::time::Instant::now() + retry).min(deadline);
                    }
                }
            }
        });
        Self {
            expired,
            cancel_requested,
            handle,
        }
    }
}

impl Drop for LeaseKeeper {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
#[serde(rename_all = "camelCase")]
pub struct RenderWorkerSession {
    pub worker_id: String,
    pub session_token: String,
    pub expires_at: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub lease_ms: u64,
    pub heartbeat_interval_ms: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
#[serde(rename_all = "camelCase")]
pub struct RenderInputGrant {
    pub input_id: String,
    pub kind: String,
    pub resource_id: String,
    pub checksum: Option<String>,
    pub url: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderClaim {
    pub operation_id: String,
    pub kind: String,
    pub claim_token: String,
    pub lease_ms: u64,
    #[serde(default)]
    pub snapshot: serde_json::Value,
    #[serde(default)]
    pub settings: serde_json::Value,
    #[allow(dead_code)]
    pub attempt: u32,
    #[serde(default)]
    pub checkpoints: Vec<serde_json::Value>,
    #[serde(default)]
    pub artifact_input_digest: Option<String>,
    #[serde(default)]
    pub inputs: Vec<RenderInputGrant>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderHeartbeatResponse {
    pub lease_extended: bool,
    pub lease_ms: u64,
    pub cancel_requested: bool,
    pub pause_requested: bool,
    pub refusal: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[allow(dead_code)]
#[serde(rename_all = "camelCase")]
pub struct RenderWriteResult {
    #[serde(default)]
    pub accepted: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RenderWorkerAdmissionRequest<'a> {
    worker_id: &'a str,
    enrolment_secret: &'a str,
    engine_digest: &'a str,
    conformance_reported_at: String,
    software_renderer: bool,
    gpu_memory_bytes: Option<u64>,
    codecs: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct RenderWorkerClient {
    http: Client,
    transfer_http: Client,
    base: Url,
    pub session: RenderWorkerSession,
}

/// The server's origin, by the rule every other connection follows: HTTPS anywhere, or plain
/// HTTP on the home network.
fn server_origin(base: Url) -> Result<Url, String> {
    crate::connection::normalize_server(normalize_origin(base).as_str())
}

async fn unless_stopped_render<T>(
    signals: &RenderSignals<'_>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    if signals.stop_work() {
        return None;
    }
    let stopped = async {
        while !signals.stop_work() {
            tokio::time::sleep(STOP_POLL).await;
        }
    };
    tokio::select! {
        biased;
        () = stopped => None,
        answer = work => Some(answer),
    }
}

async fn control_wait<T>(
    signals: OpSignals<'_>,
    work: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    unless_stopped(
        Some(signals),
        tokio::time::timeout(CONTROL_WAIT_LIMIT, work),
    )
    .await
    .ok_or_else(|| "worker_cancelled".to_owned())?
    .map_err(|_| "render_worker_request_interrupted".to_owned())?
}

async fn unless_stopped<T>(
    signals: Option<OpSignals<'_>>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let Some(signals) = signals else {
        return Some(work.await);
    };
    if signals.stop_work() {
        return None;
    }
    let stopped = async {
        while !signals.stop_work() {
            tokio::time::sleep(STOP_POLL).await;
        }
    };
    tokio::select! {
        biased;
        () = stopped => None,
        answer = work => Some(answer),
    }
}

struct TransferActivity {
    last: Mutex<tokio::time::Instant>,
    sent: AtomicU64,
    total: u64,
}

impl TransferActivity {
    fn new(total: u64) -> Self {
        Self {
            last: Mutex::new(tokio::time::Instant::now()),
            sent: AtomicU64::new(0),
            total,
        }
    }

    fn moved(&self, bytes: u64) {
        self.sent.fetch_add(bytes, Ordering::AcqRel);
        *self
            .last
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = tokio::time::Instant::now();
    }

    async fn stalled(&self, chunk_limit: Duration, ack_limit: Duration) {
        loop {
            let last = *self
                .last
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let finished_bytes = self.sent.load(Ordering::Acquire) >= self.total;
            let due = last
                + if finished_bytes {
                    ack_limit
                } else {
                    chunk_limit
                };
            if tokio::time::Instant::now() >= due {
                return;
            }
            tokio::time::sleep_until(due).await;
        }
    }
}

fn normalize_origin(mut base: Url) -> Url {
    let trimmed = base.path().trim_end_matches('/');
    if trimmed == "/api" || trimmed == "/api/render-workers" {
        base.set_path("/");
    }
    base.set_query(None);
    base.set_fragment(None);
    base
}

impl RenderWorkerClient {
    fn endpoint(&self, suffix: &str) -> Result<Url, String> {
        let suffix = suffix.trim_start_matches('/');
        self.base
            .join(&format!("api/render-workers/{suffix}"))
            .map_err(|_| "render_worker_path_invalid".into())
    }

    pub(crate) async fn admit_with_secret(
        http: Client,
        base: Url,
        admission: &RenderAdmissionResponse,
        profile: &DesktopHardwareProfile,
        engine_digest: &str,
    ) -> Result<Self, String> {
        let base = server_origin(base)?;
        let transfer_http = crate::transport::streaming_client_builder()
            .timeout(TRANSFER_LIMIT)
            .build()
            .map_err(|_| "network_client_unavailable")?;
        let gpu_memory_bytes = profile
            .gpus
            .iter()
            .filter_map(|gpu| gpu.vram_bytes)
            .max()
            .or(profile.unified_memory_bytes);
        let software_renderer = profile.gpus.is_empty();
        let codecs: Vec<String> = profile
            .hardware_encoders
            .iter()
            .map(|e| e.as_str().to_owned())
            .collect();
        let body = RenderWorkerAdmissionRequest {
            worker_id: &admission.render_worker_id,
            enrolment_secret: &admission.enrollment_secret,
            engine_digest,
            conformance_reported_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned()),
            software_renderer,
            gpu_memory_bytes,
            codecs,
        };
        let url = base
            .join("api/render-workers/admission")
            .map_err(|_| "render_worker_path_invalid")?;
        let response = http
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|_| "render_worker_admission_interrupted")?;
        if !response.status().is_success() {
            return Err(format!("server_http_{}", response.status().as_u16()));
        }
        let session: RenderWorkerSession = crate::transport::json_limit(response, 65_536).await?;
        Ok(Self {
            http,
            transfer_http,
            base,
            session,
        })
    }

    pub(crate) async fn claim(
        &self,
        kinds: Option<&[&str]>,
    ) -> Result<Option<RenderClaim>, String> {
        let url = self.endpoint("claims")?;
        let payload = match kinds {
            Some(list) if !list.is_empty() => serde_json::json!({ "kinds": list }),
            _ => serde_json::json!({}),
        };
        let response = self
            .http
            .post(url)
            .header("x-frameleaf-worker-session", &self.session.session_token)
            .json(&payload)
            .send()
            .await
            .map_err(|_| "render_worker_claim_interrupted")?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(format!("server_http_{}", response.status().as_u16()));
        }
        let claim: RenderClaim = crate::transport::json_limit(response, 2 * 1024 * 1024).await?;
        Ok(Some(claim))
    }

    async fn download_input_to_file_bounded(
        &self,
        operation_id: &str,
        grant: &RenderInputGrant,
        dest: &Path,
        signals: Option<OpSignals<'_>>,
        header_limit: Duration,
        chunk_limit: Duration,
    ) -> Result<u64, String> {
        let relative = grant.url.trim_start_matches('/');
        let url = if relative.starts_with("api/") {
            self.base
                .join(relative)
                .map_err(|_| "render_worker_path_invalid".to_owned())?
        } else {
            self.endpoint(&format!("operations/{operation_id}/inputs/{}", grant.url))?
        };
        if signals.is_some_and(|s| s.stop_work()) {
            return Err("worker_cancelled".into());
        }
        let mut response = unless_stopped(
            signals,
            tokio::time::timeout(
                header_limit,
                self.transfer_http
                    .get(url)
                    .header("x-frameleaf-worker-session", &self.session.session_token)
                    .send(),
            ),
        )
        .await
        .ok_or_else(|| "worker_cancelled".to_owned())?
        .map_err(|_| "render_worker_input_interrupted".to_owned())?
        .map_err(|_| "render_worker_input_interrupted")?;
        if !response.status().is_success() {
            return Err(format!("server_http_{}", response.status().as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RENDER_INPUT_BYTES)
        {
            return Err("render_worker_input_too_large".into());
        }
        let dest_buf = dest.to_path_buf();
        let std_file = crate::transcode_runner::create_private(&dest_buf)
            .map_err(|_| "render_worker_io_failed")?;
        let mut file = tokio::fs::File::from_std(std_file);
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        loop {
            let Some(next) =
                unless_stopped(signals, tokio::time::timeout(chunk_limit, response.chunk())).await
            else {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err("worker_cancelled".into());
            };
            let chunk = match next {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => break,
                Ok(Err(_)) | Err(_) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err("render_worker_input_interrupted".into());
                }
            };
            let Some(next_written) = written.checked_add(chunk.len() as u64) else {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err("render_worker_input_too_large".into());
            };
            written = next_written;
            if written > MAX_RENDER_INPUT_BYTES {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err("render_worker_input_too_large".into());
            }
            if file.write_all(&chunk).await.is_err() {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err("render_worker_io_failed".into());
            }
            hasher.update(&chunk);
        }
        if file.flush().await.is_err() {
            drop(file);
            let _ = tokio::fs::remove_file(dest).await;
            return Err("render_worker_io_failed".into());
        }
        if let Some(expected) = grant.checksum.as_deref() {
            if expected.len() == 64 && format!("{:x}", hasher.finalize()) != expected {
                let _ = tokio::fs::remove_file(dest).await;
                return Err("render_worker_input_checksum_mismatch".into());
            }
        }
        Ok(written)
    }

    pub(crate) async fn heartbeat(
        &self,
        operation_id: &str,
        claim_token: &str,
        output_bytes: Option<u64>,
    ) -> Result<RenderHeartbeatResponse, String> {
        let mut body = serde_json::json!({ "claimToken": claim_token });
        if let Some(bytes) = output_bytes {
            body["outputBytes"] = bytes.to_string().into();
        }
        let url = self.endpoint(&format!("operations/{operation_id}/heartbeat"))?;
        let response = self
            .http
            .post(url)
            .header("x-frameleaf-worker-session", &self.session.session_token)
            .json(&body)
            .send()
            .await
            .map_err(|_| "render_worker_heartbeat_interrupted")?;
        crate::transport::json_limit(response, 65_536).await
    }

    pub(crate) async fn progress(
        &self,
        operation_id: &str,
        claim_token: &str,
        status: &str,
        processed_units: u64,
        total_units: Option<u64>,
        output_bytes: Option<u64>,
    ) -> Result<RenderWriteResult, String> {
        let mut body = serde_json::json!({
            "claimToken": claim_token,
            "status": status,
            "processedUnits": processed_units,
            "totalUnits": total_units,
        });
        if let Some(bytes) = output_bytes {
            body["outputBytes"] = bytes.to_string().into();
        }
        self.post_op(operation_id, "progress", &body).await
    }

    #[cfg(test)]
    pub(crate) async fn upload_artifact(
        &self,
        operation_id: &str,
        claim_token: &str,
        chunk_key: &str,
        role: Option<&str>,
        bytes: &[u8],
    ) -> Result<RenderWriteResult, String> {
        let sha256 = format!("{:x}", Sha256::digest(bytes));
        let mut url = self.endpoint(&format!("operations/{operation_id}/artifacts/0"))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("chunkKey", chunk_key);
            query.append_pair("checksum", &sha256);
            query.append_pair("sizeInBytes", &bytes.len().to_string());
            if let Some(role) = role {
                query.append_pair("role", role);
            }
        }
        let response = self
            .http
            .put(url)
            .header("x-frameleaf-worker-session", &self.session.session_token)
            .header("x-render-claim-token", claim_token)
            .header("content-type", "application/octet-stream")
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|_| "render_worker_upload_interrupted")?;
        crate::transport::json_limit(response, 65_536).await
    }

    #[cfg(test)]
    pub(crate) async fn upload_artifact_file(
        &self,
        operation_id: &str,
        claim_token: &str,
        chunk_key: &str,
        role: Option<&str>,
        path: &Path,
    ) -> Result<(u64, String), String> {
        self.upload_artifact_file_bounded(
            operation_id,
            claim_token,
            chunk_key,
            role,
            path,
            None,
            STALL_LIMIT,
            ACK_WAIT_LIMIT,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_artifact_file_bounded(
        &self,
        operation_id: &str,
        claim_token: &str,
        chunk_key: &str,
        role: Option<&str>,
        path: &Path,
        signals: Option<OpSignals<'_>>,
        chunk_limit: Duration,
        ack_limit: Duration,
    ) -> Result<(u64, String), String> {
        use tokio::io::AsyncReadExt;
        if signals.is_some_and(|s| s.stop_work()) {
            return Err("worker_cancelled".into());
        }
        let meta = tokio::fs::metadata(path)
            .await
            .map_err(|_| "render_worker_io_failed")?;
        if !meta.is_file() || meta.len() == 0 {
            return Err("render_worker_io_failed".into());
        }
        let mut hash_file = tokio::fs::File::open(path)
            .await
            .map_err(|_| "render_worker_io_failed")?;
        let mut buf = vec![0u8; RENDER_STREAM_CHUNK_BYTES];
        let mut hasher = Sha256::new();
        let mut total_bytes = 0u64;
        loop {
            let n = unless_stopped(signals, hash_file.read(&mut buf))
                .await
                .ok_or_else(|| "worker_cancelled".to_owned())?
                .map_err(|_| "render_worker_io_failed")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total_bytes = total_bytes
                .checked_add(n as u64)
                .ok_or("render_worker_io_failed")?;
        }
        if total_bytes == 0 {
            return Err("render_worker_io_failed".into());
        }
        let checksum = format!("{:x}", hasher.finalize());
        let mut url = self.endpoint(&format!("operations/{operation_id}/artifacts/0"))?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("chunkKey", chunk_key);
            query.append_pair("checksum", &checksum);
            query.append_pair("sizeInBytes", &total_bytes.to_string());
            if let Some(role) = role {
                query.append_pair("role", role);
            }
        }
        for attempt in 0..3u32 {
            if signals.is_some_and(|s| s.stop_work()) {
                return Err("worker_cancelled".into());
            }
            let stream_file = tokio::fs::File::open(path)
                .await
                .map_err(|_| "render_worker_io_failed")?;
            let activity = Arc::new(TransferActivity::new(total_bytes));
            let moved = activity.clone();
            let stream = futures_util::stream::try_unfold(stream_file, move |mut file| {
                let moved = moved.clone();
                async move {
                    let mut chunk = vec![0u8; RENDER_STREAM_CHUNK_BYTES];
                    let n = file.read(&mut chunk).await?;
                    if n == 0 {
                        Ok::<_, std::io::Error>(None)
                    } else {
                        chunk.truncate(n);
                        moved.moved(n as u64);
                        Ok(Some((chunk, file)))
                    }
                }
            });
            let sending = self
                .transfer_http
                .put(url.clone())
                .header("x-frameleaf-worker-session", &self.session.session_token)
                .header("x-render-claim-token", claim_token)
                .header("content-type", "application/octet-stream")
                .header("content-length", total_bytes.to_string())
                .body(reqwest::Body::wrap_stream(stream))
                .send();
            let attempt_res = tokio::select! {
                biased;
                _ = async {
                    loop {
                        if signals.is_some_and(|s| s.stop_work()) {
                            break;
                        }
                        tokio::time::sleep(STOP_POLL).await;
                    }
                }, if signals.is_some() => return Err("worker_cancelled".into()),
                () = activity.stalled(chunk_limit, ack_limit) => Err("render_worker_upload_interrupted".to_owned()),
                res = sending => res.map_err(|_| "render_worker_upload_interrupted".to_owned()),
            };
            let ack_res: Result<RenderWriteResult, String> = match attempt_res {
                Ok(response) => {
                    let parsed = unless_stopped(
                        signals,
                        tokio::time::timeout(
                            ack_limit,
                            crate::transport::json_limit::<RenderWriteResult>(response, 65_536),
                        ),
                    )
                    .await
                    .ok_or_else(|| "worker_cancelled".to_owned())?;
                    parsed.unwrap_or_else(|_| Err("render_worker_upload_interrupted".into()))
                }
                Err(code) => Err(code),
            };
            match ack_res {
                Ok(parsed) if parsed.accepted => return Ok((total_bytes, checksum)),
                Ok(_) => return Err("render_worker_upload_interrupted".into()),
                Err(code)
                    if attempt < 2
                        && (code == "render_worker_upload_interrupted"
                            || code == "server_response_interrupted"
                            || matches!(code.as_str(), "server_http_408" | "server_http_429")
                            || code.starts_with("server_http_5")) =>
                {
                    if signals.is_some_and(|s| s.stop_work()) {
                        return Err("worker_cancelled".into());
                    }
                    tokio::time::sleep(Duration::from_millis(150 * u64::from(attempt + 1))).await;
                }
                Err(code) => return Err(code),
            }
        }
        Err("render_worker_upload_interrupted".into())
    }

    pub(crate) async fn plan_checkpoint(
        &self,
        operation_id: &str,
        payload: &serde_json::Value,
    ) -> Result<RenderWriteResult, String> {
        self.post_op(operation_id, "checkpoints", payload).await
    }

    pub(crate) async fn complete_checkpoint(
        &self,
        operation_id: &str,
        sequence: u32,
        payload: &serde_json::Value,
    ) -> Result<RenderWriteResult, String> {
        self.post_op(
            operation_id,
            &format!("checkpoints/{sequence}/complete"),
            payload,
        )
        .await
    }

    pub(crate) async fn validate(
        &self,
        operation_id: &str,
        payload: &serde_json::Value,
    ) -> Result<RenderWriteResult, String> {
        let res = self.post_op(operation_id, "validate", payload).await?;
        if !res.accepted {
            return Err("render_worker_request_interrupted".into());
        }
        Ok(res)
    }

    pub(crate) async fn complete(
        &self,
        operation_id: &str,
        payload: &serde_json::Value,
    ) -> Result<RenderWriteResult, String> {
        let res = self.post_op(operation_id, "complete", payload).await?;
        if !res.accepted {
            return Err("render_worker_request_interrupted".into());
        }
        Ok(res)
    }

    pub(crate) async fn fail(
        &self,
        operation_id: &str,
        claim_token: &str,
        code: &str,
        detail: Option<&str>,
    ) -> Result<RenderWriteResult, String> {
        let body = serde_json::json!({
            "claimToken": claim_token,
            "errorCode": code,
            "error": detail.unwrap_or(code),
        });
        self.post_op(operation_id, "fail", &body).await
    }

    pub(crate) async fn cancel_ack(
        &self,
        operation_id: &str,
        claim_token: &str,
    ) -> Result<RenderWriteResult, String> {
        let body = serde_json::json!({
            "claimToken": claim_token,
            "released": true,
        });
        self.post_op(operation_id, "cancel-ack", &body).await
    }

    async fn post_op(
        &self,
        operation_id: &str,
        suffix: &str,
        body: &serde_json::Value,
    ) -> Result<RenderWriteResult, String> {
        let url = self.endpoint(&format!("operations/{operation_id}/{suffix}"))?;
        let response = self
            .http
            .post(url)
            .header("x-frameleaf-worker-session", &self.session.session_token)
            .json(body)
            .send()
            .await
            .map_err(|_| "render_worker_request_interrupted")?;
        crate::transport::json_limit(response, 65_536).await
    }
}

async fn monitor_spawned_command(
    mut child: std::process::Child,
    tree: crate::process_tree::ProcessTree,
    signals: OpSignals<'_>,
) -> Result<(), String> {
    loop {
        if signals.stop_work() {
            if tree
                .terminate_and_confirm(&mut child, Duration::from_secs(2))
                .is_err()
            {
                return Err("render_execution_failed".into());
            }
            return Err("worker_cancelled".into());
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|_| "render_execution_failed".to_owned())?
        {
            // Even when the leader exited, confirm every descendant in the group/job is gone
            // before returning so workspace cleanup or pack replacement never races live children.
            if tree
                .terminate_and_confirm(&mut child, Duration::from_secs(2))
                .is_err()
            {
                return Err("render_execution_failed".into());
            }
            if signals.stop_work() {
                return Err("worker_cancelled".into());
            }
            if !status.success() {
                return Err("render_execution_failed".into());
            }
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn run_monitored_command(
    mut cmd: std::process::Command,
    signals: OpSignals<'_>,
) -> Result<(), String> {
    if signals.stop_work() {
        return Err("worker_cancelled".into());
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let (child, tree) = crate::process_tree::spawn_attached(&mut cmd)
        .map_err(|_| "render_execution_failed".to_owned())?;
    monitor_spawned_command(child, tree, signals).await
}

async fn execute_studio_render(
    claim: &RenderClaim,
    workspace: &Path,
    ffmpeg_path: &Path,
    input_path: &Path,
    signals: OpSignals<'_>,
) -> Result<(std::path::PathBuf, String), String> {
    let input_opts: Vec<String> = claim
        .settings
        .get("inputOptions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let output_opts: Vec<String> = claim
        .settings
        .get("outputOptions")
        .or_else(|| claim.settings.get("ffmpegArgs"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .ok_or("render_settings_invalid")?;
    if output_opts.is_empty() {
        return Err("render_settings_invalid".into());
    }
    let format = crate::transcode_args::OutputFormat::from_studio(
        claim.settings.get("format").and_then(|v| v.as_str()),
        &claim.kind,
    )?;
    let (validated_in, validated_out) =
        crate::transcode_args::validate_split_for_format(&input_opts, &output_opts, format)
            .map_err(|_| "render_settings_invalid".to_owned())?;
    let output_path = workspace.join(format!("output.{}", format.extension()));
    let pass_log = workspace.join("pass");
    let args = crate::transcode_args::ffmpeg_args_with_format(
        input_path,
        &output_path,
        &pass_log,
        &validated_in,
        &validated_out,
        crate::transcode_args::Pass::Only,
        format,
    );
    let mut cmd = std::process::Command::new(ffmpeg_path);
    cmd.args(&args)
        .current_dir(workspace)
        .env_clear()
        .env("LANG", "C")
        .env("TMPDIR", workspace)
        .env("TMP", workspace)
        .env("TEMP", workspace);
    if let Some(tools) = ffmpeg_path.parent() {
        cmd.env("PATH", tools);
    }
    #[cfg(windows)]
    cmd.env(
        "SystemRoot",
        crate::windows_protection::system_root().map_err(|_| "render_execution_failed")?,
    );
    run_monitored_command(cmd, signals).await?;
    Ok((output_path, format.content_type().into()))
}

async fn execute_pro_gpu_operation(
    claim: &RenderClaim,
    data: &Path,
    workspace: &Path,
    input_path: &Path,
    admitted_generation: Option<&str>,
    signals: OpSignals<'_>,
) -> Result<(std::path::PathBuf, String), String> {
    if signals.stop_work() {
        return Err("worker_cancelled".into());
    }
    let output_path = workspace.join(if claim.kind == "quick_edit" {
        "output.png"
    } else {
        "output.mp4"
    });
    let settings_path = workspace.join("settings.json");
    let settings_bytes = serde_json::to_vec(&serde_json::json!({
        "operationId": claim.operation_id,
        "kind": claim.kind,
        "settings": claim.settings,
        "snapshot": claim.snapshot,
        "inputPath": input_path,
        "outputPath": output_path,
    }))
    .map_err(|_| "render_settings_invalid".to_owned())?;
    tokio::fs::write(&settings_path, settings_bytes)
        .await
        .map_err(|_| "render_worker_io_failed")?;

    let cache_dir = workspace.join("cache");
    let xdg_cache = workspace.join("xdg-cache");
    let _ = crate::runtime_store::private_directory(&cache_dir);
    let _ = crate::runtime_store::private_directory(&xdg_cache);

    let data_buf = data.to_path_buf();
    let workspace_buf = workspace.to_path_buf();
    let settings_buf = settings_path.clone();
    let xdg_buf = xdg_cache.clone();
    let cache_buf = cache_dir.clone();
    let expected_gen = admitted_generation.map(str::to_owned);
    let launch_stop = Arc::new(AtomicBool::new(signals.stop_work()));
    let launch_stop_cb = launch_stop.clone();

    let mut spawn_task = tokio::task::spawn_blocking(move || {
        crate::accelerated_pack::with_verified_pro_gpu_lock(
            &data_buf,
            std::env::consts::OS,
            std::env::consts::ARCH,
            |verified, gen_lease| {
                // Recheck Stop/lease expiry AFTER acquiring READY and verifying the pack,
                // immediately before spawning Python!
                if launch_stop_cb.load(Ordering::Acquire) {
                    return Err("worker_cancelled".into());
                }
                let manifest_raw = crate::runtime_store::read_bounded(
                    &verified
                        .ready_dir
                        .join(crate::provider_selection::ACCELERATED_MANIFEST),
                    8 * 1024 * 1024,
                )
                .map_err(|_| "pro_gpu_pack_required".to_owned())?;
                if let Some(expected) = expected_gen.as_deref() {
                    let current = format!("{:x}", Sha256::digest(&manifest_raw));
                    if current != expected {
                        return Err("pro_gpu_pack_required".into());
                    }
                }
                let manifest: serde_json::Value = serde_json::from_slice(&manifest_raw)
                    .map_err(|_| "pro_gpu_pack_required".to_owned())?;
                let py_rel = manifest
                    .get("python")
                    .and_then(|v| v.as_str())
                    .ok_or("pro_gpu_pack_required")?;
                let rel_path = crate::native_runtime::relative(py_rel)
                    .map_err(|_| "pro_gpu_pack_required".to_owned())?;
                let payload_root = verified.ready_dir.join("payload");
                let py_bin = payload_root.join(rel_path);
                if !py_bin.is_file() {
                    return Err("pro_gpu_pack_required".into());
                }

                let mut cmd = std::process::Command::new(&py_bin);
                cmd.arg("-I")
                    .arg("-B")
                    .arg("-m")
                    .arg("frameleaf_ml.video_restoration")
                    .arg("--run-job")
                    .arg(&settings_buf)
                    .current_dir(&workspace_buf)
                    .env_clear()
                    .env("LANG", "C")
                    .env("TMPDIR", &workspace_buf)
                    .env("TMP", &workspace_buf)
                    .env("TEMP", &workspace_buf)
                    .env("XDG_CACHE_HOME", &xdg_buf)
                    .env("HF_HOME", cache_buf.join("huggingface"))
                    .env("TORCH_HOME", cache_buf.join("torch"))
                    .env("HF_HUB_OFFLINE", "1")
                    .env("TRANSFORMERS_OFFLINE", "1")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                #[cfg(unix)]
                cmd.env("PATH", "/usr/bin:/bin");
                #[cfg(windows)]
                {
                    if let Some(system_root) = std::env::var_os("SystemRoot") {
                        let mut folders = Vec::new();
                        if let Some(files) = manifest.get("files").and_then(|v| v.as_object()) {
                            for folder in crate::native_runtime::device_library_folders(
                                &verified.provider,
                                files.keys().map(String::as_str),
                            ) {
                                let rel = crate::native_runtime::relative(&folder)
                                    .map_err(|_| "pro_gpu_pack_required".to_owned())?;
                                folders.push(payload_root.join(rel));
                            }
                        }
                        let program_files = crate::host_install::windows_program_files()
                            .map_err(|_| "render_execution_failed".to_owned())?;
                        let env_vars = crate::native_runtime::windows_environment(
                            &system_root,
                            &workspace_buf,
                            &folders,
                            program_files.as_os_str(),
                        )
                        .map_err(|_| "render_execution_failed".to_owned())?;
                        cmd.envs(env_vars);
                    }
                }
                if launch_stop_cb.load(Ordering::Acquire) {
                    return Err("worker_cancelled".into());
                }
                let (mut child, tree) = crate::process_tree::spawn_attached(&mut cmd)
                    .map_err(|_| "render_execution_failed".to_owned())?;
                if launch_stop_cb.load(Ordering::Acquire) {
                    let _ = tree.terminate_and_confirm(&mut child, Duration::from_secs(2));
                    drop(gen_lease);
                    return Err("worker_cancelled".into());
                }
                Ok((child, tree, gen_lease))
            },
        )
    });

    let (mut child, tree, _gen_lease) = tokio::select! {
        res = &mut spawn_task => {
            res.map_err(|_| "render_execution_failed".to_owned())??
        }
        () = async {
            while !signals.stop_work() {
                tokio::time::sleep(STOP_POLL).await;
            }
            launch_stop.store(true, Ordering::Release);
        } => {
            if let Ok(Ok((mut child, tree, gen_lease))) = spawn_task.await {
                let confirm = tree.terminate_and_confirm(&mut child, Duration::from_secs(2));
                drop(gen_lease);
                confirm.map_err(|_| "render_execution_failed".to_owned())?;
            }
            return Err("worker_cancelled".into());
        }
    };

    if signals.stop_work() {
        let confirm = tree.terminate_and_confirm(&mut child, Duration::from_secs(2));
        drop(_gen_lease);
        confirm.map_err(|_| "render_execution_failed".to_owned())?;
        return Err("worker_cancelled".into());
    }
    let mon_res = monitor_spawned_command(child, tree, signals).await;
    drop(_gen_lease);
    mon_res?;
    if !output_path.is_file() {
        return Err("render_execution_failed".into());
    }
    let content_type = if claim.kind == "quick_edit" {
        "image/png"
    } else {
        "video/mp4"
    };
    Ok((output_path, content_type.into()))
}

#[allow(clippy::too_many_arguments)]
async fn execute_operation(
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    data: &Path,
    workspace: &Path,
    pack_ffmpeg: Option<&Path>,
    profile: &DesktopHardwareProfile,
    admitted_generation: Option<&str>,
    signals: &RenderSignals<'_>,
) {
    let mut deadline =
        tokio::time::Instant::now() + Duration::from_millis(claim.lease_ms.max(1_000));
    let hb = match unless_stopped_render(
        signals,
        tokio::time::timeout_at(
            deadline,
            client.heartbeat(&claim.operation_id, &claim.claim_token, None),
        ),
    )
    .await
    {
        Some(Ok(Ok(hb))) => hb,
        Some(Ok(Err(_))) | Some(Err(_)) | None => return,
    };
    if hb.cancel_requested {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client.cancel_ack(&claim.operation_id, &claim.claim_token),
        )
        .await;
        return;
    }
    if hb.pause_requested || hb.refusal.is_some() {
        return;
    }
    if hb.lease_extended {
        deadline = tokio::time::Instant::now() + Duration::from_millis(hb.lease_ms.max(1_000));
    }
    let keeper = LeaseKeeper::start(
        client.clone(),
        claim.operation_id.clone(),
        claim.claim_token.clone(),
        deadline,
        client.session.heartbeat_interval_ms,
        claim.lease_ms,
    );
    let op_signals = OpSignals {
        render: signals,
        lease_expired: &keeper.expired,
    };

    execute_operation_body(
        client,
        claim,
        data,
        workspace,
        pack_ffmpeg,
        profile,
        admitted_generation,
        op_signals,
    )
    .await;

    // Post-cleanup recovery: if the server cancelled this claim, deliver bounded cancel_ack
    // AFTER local processes and transfers have stopped cleanly (never aborted by LeaseKeeper drop).
    if keeper.cancel_requested.load(Ordering::Acquire) {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            client.cancel_ack(&claim.operation_id, &claim.claim_token),
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_operation_body(
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    data: &Path,
    workspace: &Path,
    pack_ffmpeg: Option<&Path>,
    profile: &DesktopHardwareProfile,
    admitted_generation: Option<&str>,
    op_signals: OpSignals<'_>,
) {
    let is_pro =
        ["restoration", "restoration_preview", "quick_edit"].contains(&claim.kind.as_str());
    if is_pro && !profile.pro_gpu_pack.installed {
        let _ = control_wait(
            op_signals,
            client.fail(
                &claim.operation_id,
                &claim.claim_token,
                "pro_gpu_pack_required",
                Some("Pro GPU pack is not installed or verified on this desktop"),
            ),
        )
        .await;
        return;
    }

    let inputs_dir = workspace.join("inputs");
    if crate::runtime_store::private_directory(&inputs_dir).is_err() {
        let _ = control_wait(
            op_signals,
            client.fail(
                &claim.operation_id,
                &claim.claim_token,
                "render_worker_io_failed",
                Some("Unable to create render workspace"),
            ),
        )
        .await;
        return;
    }
    let total_inputs = claim.inputs.len() as u64;
    let mut primary_input: Option<std::path::PathBuf> = None;
    for (idx, grant) in claim.inputs.iter().enumerate() {
        if op_signals.stop_work() {
            return;
        }
        let dest = inputs_dir.join(format!("{idx}-input"));
        match client
            .download_input_to_file_bounded(
                &claim.operation_id,
                grant,
                &dest,
                Some(op_signals),
                HEADER_WAIT_LIMIT,
                STALL_LIMIT,
            )
            .await
        {
            Ok(_) => {}
            Err(code) if code == "worker_cancelled" => return,
            Err(code) => {
                let _ = control_wait(
                    op_signals,
                    client.fail(&claim.operation_id, &claim.claim_token, &code, None),
                )
                .await;
                return;
            }
        }
        if primary_input.is_none() {
            primary_input = Some(dest);
        }
        if control_wait(
            op_signals,
            client.progress(
                &claim.operation_id,
                &claim.claim_token,
                "preparing",
                (idx + 1) as u64,
                Some(total_inputs),
                None,
            ),
        )
        .await
        .is_err()
            && op_signals.stop_work()
        {
            return;
        }
    }
    let Some(input_path) = primary_input else {
        let _ = control_wait(
            op_signals,
            client.fail(
                &claim.operation_id,
                &claim.claim_token,
                "render_settings_invalid",
                Some("Render claim carried no inputs"),
            ),
        )
        .await;
        return;
    };

    let rendered = match claim.kind.as_str() {
        "studio_export" | "studio_preview" => {
            if op_signals.stop_work() {
                return;
            }
            let _lease_guard;
            let ffmpeg_path = if let Some(path) = pack_ffmpeg {
                path.to_path_buf()
            } else if let Some(leased) = crate::transcode_runner::locate_host_ffmpeg_leased() {
                let path = leased.path.clone();
                _lease_guard = leased;
                path
            } else {
                let _ = control_wait(
                    op_signals,
                    client.fail(
                        &claim.operation_id,
                        &claim.claim_token,
                        "render_ffmpeg_unavailable",
                        Some("No verified FFmpeg binary is available on this desktop"),
                    ),
                )
                .await;
                return;
            };
            execute_studio_render(claim, workspace, &ffmpeg_path, &input_path, op_signals).await
        }
        "restoration" | "restoration_preview" | "quick_edit" => {
            execute_pro_gpu_operation(
                claim,
                data,
                workspace,
                &input_path,
                admitted_generation,
                op_signals,
            )
            .await
        }
        _ => Err("render_settings_invalid".into()),
    };

    let (output_path, _content_type) = match rendered {
        Ok(res) => res,
        Err(code) if code == "worker_cancelled" => return,
        Err(code) => {
            let _ = control_wait(
                op_signals,
                client.fail(&claim.operation_id, &claim.claim_token, &code, None),
            )
            .await;
            return;
        }
    };

    let history_digest = canonical_sha256(&claim.snapshot);
    let config_digest = canonical_sha256(&claim.settings);
    let default_chunk_key = claim
        .checkpoints
        .first()
        .and_then(|cp| cp.get("chunkKey"))
        .and_then(|v| v.as_str())
        .unwrap_or(if claim.kind == "studio_export" {
            "whole-export"
        } else {
            "chunk-0"
        })
        .to_owned();

    if claim.kind != "studio_export" && !claim.checkpoints.is_empty() {
        for (idx, cp) in claim.checkpoints.iter().enumerate() {
            if op_signals.stop_work() {
                return;
            }
            if let Some(seq) = cp.get("sequence").and_then(|v| v.as_u64()) {
                let seq_u32 = u32::try_from(seq).unwrap_or(idx as u32);
                let chunk_key = cp
                    .get("chunkKey")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&default_chunk_key);
                let input_digest = cp
                    .get("inputDigest")
                    .and_then(|v| v.as_str())
                    .or(claim.artifact_input_digest.as_deref())
                    .unwrap_or(&history_digest);
                let plan_body = serde_json::json!({
                    "claimToken": claim.claim_token,
                    "sequence": seq_u32,
                    "chunkKey": chunk_key,
                    "inputDigest": input_digest,
                    "historyDigest": history_digest,
                    "configDigest": config_digest,
                    "seed": cp.get("seed").cloned().unwrap_or(serde_json::Value::Null),
                    "timebase": cp.get("timebase").and_then(|v| v.as_str()).unwrap_or("30/1"),
                    "startTicks": cp.get("startTicks").and_then(|v| v.as_str()).unwrap_or("0"),
                    "endTicks": cp.get("endTicks").and_then(|v| v.as_str()).unwrap_or("600"),
                });
                if control_wait(
                    op_signals,
                    client.plan_checkpoint(&claim.operation_id, &plan_body),
                )
                .await
                .is_err()
                    && op_signals.stop_work()
                {
                    return;
                }
            }
        }
    }

    if op_signals.stop_work() {
        return;
    }
    let (output_bytes, output_sha) = match client
        .upload_artifact_file_bounded(
            &claim.operation_id,
            &claim.claim_token,
            &default_chunk_key,
            Some("media"),
            &output_path,
            Some(op_signals),
            STALL_LIMIT,
            ACK_WAIT_LIMIT,
        )
        .await
    {
        Ok(res) => res,
        Err(code) if code == "worker_cancelled" => return,
        Err(code) => {
            let _ = control_wait(
                op_signals,
                client.fail(&claim.operation_id, &claim.claim_token, &code, None),
            )
            .await;
            return;
        }
    };
    if op_signals.stop_work() {
        return;
    }
    if claim.kind != "studio_export" && !claim.checkpoints.is_empty() {
        if let Some(cp) = claim.checkpoints.first() {
            let seq = cp.get("sequence").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let chunk_key = cp
                .get("chunkKey")
                .and_then(|v| v.as_str())
                .unwrap_or(&default_chunk_key);
            let cp_done = serde_json::json!({
                "claimToken": claim.claim_token,
                "chunkKey": chunk_key,
                "outputPath": format!("artifacts/0/{chunk_key}"),
                "outputChecksum": output_sha,
                "sizeInBytes": output_bytes.to_string(),
            });
            if control_wait(
                op_signals,
                client.complete_checkpoint(&claim.operation_id, seq, &cp_done),
            )
            .await
            .is_err()
                && op_signals.stop_work()
            {
                return;
            }
        }
    }

    if control_wait(
        op_signals,
        client.progress(
            &claim.operation_id,
            &claim.claim_token,
            "rendering",
            1,
            Some(1),
            Some(output_bytes),
        ),
    )
    .await
    .is_err()
        && op_signals.stop_work()
    {
        return;
    }

    if op_signals.stop_work() {
        return;
    }
    let complete_payload = serde_json::json!({
        "claimToken": claim.claim_token,
        "resultAssetId": serde_json::Value::Null,
        "artifactSequence": 0,
    });
    match control_wait(
        op_signals,
        client.validate(&claim.operation_id, &complete_payload),
    )
    .await
    {
        Ok(_) => {}
        Err(code) if code == "worker_cancelled" => return,
        Err(code) => {
            let _ = control_wait(
                op_signals,
                client.fail(&claim.operation_id, &claim.claim_token, &code, None),
            )
            .await;
            return;
        }
    }
    if op_signals.stop_work() {
        return;
    }
    match control_wait(
        op_signals,
        client.complete(&claim.operation_id, &complete_payload),
    )
    .await
    {
        Ok(_) => {}
        Err(code) if code == "worker_cancelled" => {}
        Err(code) => {
            let _ = control_wait(
                op_signals,
                client.fail(&claim.operation_id, &claim.claim_token, &code, None),
            )
            .await;
        }
    }
}

/// The pause after the `failures`th failure in a row to be admitted or to claim: it doubles each time.
fn retry_after(failures: u32, refused: bool) -> Duration {
    let limit = if refused {
        REFUSED_RETRY_LIMIT
    } else {
        UNREACHABLE_RETRY_LIMIT
    };
    RETRY_INTERVAL
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(limit)
}

/// Whether someone said no, rather than the server not answering or being busy.
fn is_refusal(code: &str) -> bool {
    !(code.ends_with("_interrupted")
        || code.starts_with("server_http_5")
        || matches!(
            code,
            "server_http_408" | "server_http_429" | "clock_invalid"
        ))
}

/// The kinds to ask for: what this computer can run, the server offers it, and its session allows.
fn shared_kinds(own: &[String], offered: &[String], scopes: &[String]) -> Vec<String> {
    own.iter()
        .filter(|kind| offered.contains(kind) && (scopes.is_empty() || scopes.contains(kind)))
        .cloned()
        .collect()
}

/// Waits out `pause`, ending early when the worker stops or `changed` says something new is here.
async fn wait_to_retry(
    pause: Duration,
    check_every: Duration,
    signals: &RenderSignals<'_>,
    changed: impl Fn() -> bool,
) -> bool {
    let until = tokio::time::Instant::now() + pause;
    let mut next_check = tokio::time::Instant::now() + check_every;
    while !signals.over() {
        let now = tokio::time::Instant::now();
        if now >= until {
            return false;
        }
        if now >= next_check {
            if changed() {
                return true;
            }
            next_check = tokio::time::Instant::now() + check_every;
        }
        tokio::time::sleep(STOP_POLL.min(until - now)).await;
    }
    false
}

/// The job kinds this computer can run now, and the engine it names itself by.
fn render_kinds_and_digest(
    profile: &DesktopHardwareProfile,
    has_ffmpeg: bool,
) -> (Vec<String>, String) {
    let mut kinds: Vec<String> = Vec::new();
    if has_ffmpeg {
        kinds.extend(["studio_export", "studio_preview"].map(str::to_owned));
    }
    if profile.pro_gpu_pack.installed {
        kinds.extend(
            ["restoration", "restoration_preview", "quick_edit"]
                .into_iter()
                .map(str::to_owned),
        );
    }
    let engine_digest = format!(
        "desktop-render:{}:{}:{}",
        profile.platform,
        profile.architecture,
        profile
            .pro_gpu_pack
            .version
            .as_deref()
            .unwrap_or("standard")
    );
    (kinds, engine_digest)
}

/// Asks the server for a render session. Nothing is asked of a server this computer may not use, or
/// when there is no kind of job it could run: each request replaces the server's enrolment secret.
async fn admit(
    worker: &WorkerTransport,
    profile: &DesktopHardwareProfile,
    has_pack_ffmpeg: bool,
) -> Result<(RenderWorkerClient, Vec<String>), String> {
    const NOTHING: &str = "render_worker_nothing_to_claim";
    let (http, base) = worker.transcode_upload_target("").await?;
    let base = server_origin(base)?;
    let has_ffmpeg =
        has_pack_ffmpeg || crate::transcode_runner::locate_host_ffmpeg_leased().is_some();
    let (own, engine_digest) = render_kinds_and_digest(profile, has_ffmpeg);
    if own.is_empty() {
        return Err(NOTHING.into());
    }
    let vram = profile
        .gpus
        .iter()
        .filter_map(|g| g.vram_bytes)
        .max()
        .or(profile.unified_memory_bytes);
    let own_refs: Vec<&str> = own.iter().map(String::as_str).collect();
    let admission = worker
        .render_admission(vram, Some(2), Some(&engine_digest), &own_refs)
        .await?;
    if shared_kinds(&own, &admission.kinds, &[]).is_empty() {
        return Err(NOTHING.into());
    }
    let client =
        RenderWorkerClient::admit_with_secret(http, base, &admission, profile, &engine_digest)
            .await?;
    // An empty list would ask the server for every kind.
    let kinds = shared_kinds(&own, &admission.kinds, &client.session.scopes);
    if kinds.is_empty() {
        return Err(NOTHING.into());
    }
    Ok((client, kinds))
}

/// Admits Desktop as a `render-worker` when `renderAdmission` is advertised by the server, and
/// claims/executes queued `MediaOperation` jobs until cancelled or ended.
pub(crate) async fn run(
    worker: &WorkerTransport,
    data: &Path,
    mut profile: DesktopHardwareProfile,
    pack_ffmpeg: Option<std::path::PathBuf>,
    signals: RenderSignals<'_>,
) {
    let generation = |profile: &DesktopHardwareProfile| {
        crate::accelerated_pack::current_pro_gpu_generation(
            data,
            &profile.platform,
            &profile.architecture,
        )
    };
    let mut client: Option<RenderWorkerClient> = None;
    let mut admitted_generation = generation(&profile);
    let mut kinds: Vec<String> = Vec::new();
    let mut failures = 0u32;

    while !signals.over() {
        if signals.stop_work() {
            tokio::time::sleep(CLAIM_POLL_INTERVAL).await;
            continue;
        }
        if client.is_some() && generation(&profile) != admitted_generation {
            // Pro GPU pack generation changed after admission; re-probe and re-admit before
            // claiming work against the new generation.
            client = None;
        }
        if client.is_none() {
            admitted_generation = generation(&profile);
            if let Some(updated) = crate::hardware_profile::probe_live_installed() {
                profile = updated;
            }
            match admit(worker, &profile, pack_ffmpeg.is_some()).await {
                Ok((admitted, shared)) => {
                    client = Some(admitted);
                    kinds = shared;
                }
                Err(code) => {
                    failures = failures.saturating_add(1);
                    let pause = retry_after(failures, is_refusal(&code));
                    let changed = || generation(&profile) != admitted_generation;
                    if wait_to_retry(pause, CHANGE_CHECK_INTERVAL, &signals, changed).await {
                        failures = 0;
                    }
                    continue;
                }
            }
        }
        let Some(active) = client.as_ref() else {
            continue;
        };

        let kind_refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
        let claimed = active.claim(Some(&kind_refs)).await;
        if claimed.is_ok() {
            failures = 0;
        }
        match claimed {
            Ok(Some(claim)) => {
                if signals.stop_work() {
                    continue;
                }
                let root = data.join("render-worker");
                if crate::runtime_store::private_directory(&root).is_err() {
                    let _ = active
                        .fail(
                            &claim.operation_id,
                            &claim.claim_token,
                            "render_worker_io_failed",
                            Some("Unable to initialize render root"),
                        )
                        .await;
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue;
                }
                let workspace = root.join(format!("job-{}", uuid::Uuid::new_v4()));
                if crate::runtime_store::private_directory(&workspace).is_err() {
                    let _ = active
                        .fail(
                            &claim.operation_id,
                            &claim.claim_token,
                            "render_worker_io_failed",
                            Some("Unable to create render workspace"),
                        )
                        .await;
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue;
                }
                struct WorkspaceGuard(std::path::PathBuf);
                impl Drop for WorkspaceGuard {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_dir_all(&self.0);
                    }
                }
                let _workspace_guard = WorkspaceGuard(workspace.clone());
                execute_operation(
                    active,
                    &claim,
                    data,
                    &workspace,
                    pack_ffmpeg.as_deref(),
                    &profile,
                    admitted_generation.as_deref(),
                    &signals,
                )
                .await;
            }
            Ok(None) => {
                tokio::time::sleep(CLAIM_POLL_INTERVAL).await;
            }
            Err(code) => {
                if code == "server_http_401" || code == "server_http_403" {
                    client = None;
                }
                failures = failures.saturating_add(1);
                let pause = retry_after(failures, is_refusal(&code));
                let changed = || generation(&profile) != admitted_generation;
                if wait_to_retry(pause, CHANGE_CHECK_INTERVAL, &signals, changed).await {
                    failures = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware_profile::{
        DesktopGpuBackend, DesktopGpuInfo, DesktopGpuVendor, DesktopHardwareEncoder,
        DesktopProGpuPackStatus,
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    fn test_profile() -> DesktopHardwareProfile {
        DesktopHardwareProfile {
            schema_version: 1,
            platform: "macos".into(),
            architecture: "aarch64".into(),
            cpu_model: Some("Apple M3 Max".into()),
            cpu_cores: 12,
            system_memory_bytes: 36 * 1024 * 1024 * 1024,
            unified_memory_bytes: Some(24 * 1024 * 1024 * 1024),
            gpus: vec![DesktopGpuInfo {
                vendor: DesktopGpuVendor::Apple,
                name: "Apple M3 Max".into(),
                vram_bytes: None,
                integrated: true,
                driver_version: None,
                backend: DesktopGpuBackend::Metal,
                compute_capability: None,
            }],
            installed_engines: vec!["onnxruntime-coreml".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![
                DesktopHardwareEncoder::H264Videotoolbox,
                DesktopHardwareEncoder::HevcVideotoolbox,
            ],
            runtime_epoch: Some(21),
            catalogue_epoch: Some(32),
            reported_at: "2026-12-16T00:00:00Z".into(),
            nvidia_card: None,
        }
    }

    #[tokio::test]
    async fn admits_and_uploads_render_artifact_with_session_and_claim_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for reply_idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + content_len {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                requests.push((head, raw[header_end..header_end + content_len].to_vec()));
                let (status, body) = match reply_idx {
                    0 => (
                        "201 Created",
                        serde_json::json!({
                            "workerId": "01950000-0000-7000-8000-000000000001",
                            "sessionToken": "session-tok-123",
                            "expiresAt": "2026-12-17T00:00:00Z",
                            "scopes": ["studio_export"],
                            "leaseMs": 120000,
                            "heartbeatIntervalMs": 30000
                        })
                        .to_string(),
                    ),
                    1 => (
                        "200 OK",
                        serde_json::json!({
                            "operationId": "01950000-0000-7000-8000-000000000002",
                            "kind": "studio_export",
                            "claimToken": "00000000-0000-4000-8000-000000000003",
                            "leaseMs": 120000,
                            "attempt": 1,
                            "checkpoints": [],
                            "inputs": []
                        })
                        .to_string(),
                    ),
                    _ => ("200 OK", r#"{"accepted":true}"#.to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            requests
        });

        let base = Url::parse(&format!("http://{addr}/api/render-workers")).unwrap();
        let admission = RenderAdmissionResponse {
            render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
            enrollment_secret: "secret-at-least-16-chars".into(),
            destination: "lan".into(),
            kinds: vec!["studio_export".into()],
        };
        let client = RenderWorkerClient::admit_with_secret(
            crate::transport::client().unwrap(),
            base,
            &admission,
            &test_profile(),
            "digest-123",
        )
        .await
        .unwrap();
        let claim = client
            .claim(Some(&["studio_export"]))
            .await
            .unwrap()
            .unwrap();
        let write = client
            .upload_artifact(
                &claim.operation_id,
                &claim.claim_token,
                "whole-export",
                Some("media"),
                b"rendered-chunk",
            )
            .await
            .unwrap();
        assert!(write.accepted);

        let requests = server.join().unwrap();
        assert!(requests[0]
            .0
            .starts_with("POST /api/render-workers/admission"));
        let adm_body: serde_json::Value = serde_json::from_slice(&requests[0].1).unwrap();
        assert_eq!(adm_body["enrolmentSecret"], "secret-at-least-16-chars");
        assert_eq!(adm_body["softwareRenderer"], false);
        assert!(requests[1]
            .0
            .to_ascii_lowercase()
            .contains("x-frameleaf-worker-session: session-tok-123"));
        assert!(requests[2].0.starts_with(
            "PUT /api/render-workers/operations/01950000-0000-7000-8000-000000000002/artifacts/0?"
        ));
        assert!(requests[2].0.contains("chunkKey=whole-export"));
        assert!(requests[2].0.contains("sizeInBytes=14"));
        assert!(requests[2].0.contains("role=media"));
        assert!(requests[2]
            .0
            .contains(&format!("checksum={:x}", Sha256::digest(b"rendered-chunk"))));
        assert!(requests[2]
            .0
            .to_ascii_lowercase()
            .contains("x-render-claim-token: 00000000-0000-4000-8000-000000000003"));
    }

    #[tokio::test]
    async fn upload_artifact_file_streams_single_put_sequence_zero_with_strict_query() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tmp.join(format!("frameleaf-render-stream-{}", uuid::Uuid::new_v4()));
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = Guard(dir.clone());
        let payload_path = dir.join("export.mp4");
        let payload_bytes = vec![0x5Au8; 192 * 1024];
        std::fs::write(&payload_path, &payload_bytes).unwrap();
        let expected_sha = format!("{:x}", Sha256::digest(&payload_bytes));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for reply_idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + content_len {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                requests.push((head, raw[header_end..header_end + content_len].to_vec()));
                let (status, body) = if reply_idx == 0 {
                    (
                        "201 Created",
                        serde_json::json!({
                            "workerId": "01950000-0000-7000-8000-000000000001",
                            "sessionToken": "session-tok-stream",
                            "expiresAt": "2026-12-17T00:00:00Z",
                            "scopes": ["studio_export"],
                            "leaseMs": 120000,
                            "heartbeatIntervalMs": 30000
                        })
                        .to_string(),
                    )
                } else {
                    ("200 OK", r#"{"accepted":true}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
            requests
        });

        let base = Url::parse(&format!("http://{addr}/")).unwrap();
        let admission = RenderAdmissionResponse {
            render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
            enrollment_secret: "secret-at-least-16-chars".into(),
            destination: "lan".into(),
            kinds: vec!["studio_export".into()],
        };
        let client = RenderWorkerClient::admit_with_secret(
            crate::transport::client().unwrap(),
            base,
            &admission,
            &test_profile(),
            "digest-stream",
        )
        .await
        .unwrap();
        let (bytes, sha) = client
            .upload_artifact_file(
                "01950000-0000-7000-8000-000000000009",
                "00000000-0000-4000-8000-000000000003",
                "whole-export",
                Some("media"),
                &payload_path,
            )
            .await
            .unwrap();
        assert_eq!(bytes, payload_bytes.len() as u64);
        assert_eq!(sha, expected_sha);

        let requests = server.join().unwrap();
        assert!(requests[1].0.starts_with(
            "PUT /api/render-workers/operations/01950000-0000-7000-8000-000000000009/artifacts/0?"
        ));
        assert!(requests[1].0.contains("chunkKey=whole-export"));
        assert!(requests[1].0.contains(&format!("checksum={expected_sha}")));
        assert!(requests[1]
            .0
            .contains(&format!("sizeInBytes={}", payload_bytes.len())));
        assert_eq!(requests[1].1, payload_bytes);
    }

    #[test]
    fn canonical_digest_computes_deterministic_sha256_for_snapshot_and_settings() {
        let a = serde_json::json!({ "b": 2, "a": 1 });
        let b = serde_json::json!({ "a": 1, "b": 2 });
        let digest = canonical_sha256(&a);
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, canonical_sha256(&b));
        assert_ne!(digest, "0");
    }

    #[test]
    fn plain_http_is_for_the_home_network_and_https_for_anywhere() {
        for (typed, kept) in [
            ("http://192.168.1.50:2283/", "http://192.168.1.50:2283/"),
            ("http://tower.local:2283/api", "http://tower.local:2283/"),
            (
                "http://100.101.102.103:2283/",
                "http://100.101.102.103:2283/",
            ),
            (
                "https://photos.example.com/api",
                "https://photos.example.com/",
            ),
        ] {
            let origin = server_origin(Url::parse(typed).unwrap()).unwrap();
            assert_eq!(origin.as_str(), kept);
        }
    }

    #[tokio::test]
    async fn admit_with_secret_rejects_plain_http_to_a_public_address() {
        let admission = RenderAdmissionResponse {
            render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
            enrollment_secret: "secret-at-least-16-chars".into(),
            destination: "lan".into(),
            kinds: vec!["studio_export".into()],
        };
        let err = match RenderWorkerClient::admit_with_secret(
            crate::transport::client().unwrap(),
            Url::parse("http://203.0.113.50:2283/").unwrap(),
            &admission,
            &test_profile(),
            "digest-http",
        )
        .await
        {
            Ok(_) => panic!("expected HTTPS origin error"),
            Err(err) => err,
        };
        assert_eq!(err, "server_requires_https_origin");
    }

    #[test]
    fn a_refusal_is_asked_again_after_hours_and_an_unreachable_server_after_minutes() {
        assert!(is_refusal("server_http_401") && is_refusal("server_http_403"));
        assert!(is_refusal("server_requires_https_origin"));
        assert!(!is_refusal("server_http_502"));
        assert!(!is_refusal("render_worker_admission_interrupted"));
        assert_eq!(retry_after(1, true), RETRY_INTERVAL);
        assert_eq!(retry_after(2, true), RETRY_INTERVAL * 2);
        assert_eq!(retry_after(40, true), REFUSED_RETRY_LIMIT);
        assert_eq!(retry_after(40, false), UNREACHABLE_RETRY_LIMIT);
        // It was one every 15 seconds: 5,760 a day.
        let mut asked = 0;
        let mut elapsed = Duration::ZERO;
        while elapsed < Duration::from_secs(24 * 60 * 60) {
            asked += 1;
            elapsed += retry_after(asked, true);
        }
        assert!(asked < 20, "{asked}");
    }

    #[tokio::test]
    async fn waiting_to_retry_ends_when_something_changes_here() {
        let off = AtomicBool::new(false);
        let signals = RenderSignals {
            cancelled: &off,
            paused: &off,
            ended: &off,
        };
        let hour = Duration::from_secs(3600);
        let tick = Duration::from_millis(1);
        let wait = wait_to_retry(hour, tick, &signals, || true);
        assert!(tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .unwrap());
        let stopped = AtomicBool::new(true);
        let signals = RenderSignals {
            cancelled: &stopped,
            paused: &off,
            ended: &off,
        };
        assert!(!wait_to_retry(hour, tick, &signals, || true).await);
    }

    #[test]
    fn only_kinds_both_sides_support_are_claimed() {
        let list = |kinds: &[&str]| kinds.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>();
        let offered = list(&[
            "restoration",
            "restoration_preview",
            "quick_edit",
            "studio_export",
        ]);
        let (own, _) = render_kinds_and_digest(&test_profile(), true);
        assert_eq!(shared_kinds(&own, &offered, &[]), ["studio_export"]);
        assert!(shared_kinds(&own, &offered, &list(&["restoration"])).is_empty());
        assert!(render_kinds_and_digest(&test_profile(), false).0.is_empty());
        let mut with_pack = test_profile();
        with_pack.pro_gpu_pack.installed = true;
        let (own, _) = render_kinds_and_digest(&with_pack, false);
        assert_eq!(
            shared_kinds(&own, &offered, &list(&["restoration", "quick_edit"])),
            ["restoration", "quick_edit"]
        );
    }

    #[tokio::test]
    async fn validate_and_complete_reject_accepted_false_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for reply_idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).unwrap();
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                let content_len = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + content_len {
                    let n = stream.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let (status, body) = if reply_idx == 0 {
                    (
                        "201 Created",
                        serde_json::json!({
                            "workerId": "01950000-0000-7000-8000-000000000001",
                            "sessionToken": "session-tok-refuse",
                            "expiresAt": "2026-12-17T00:00:00Z",
                            "scopes": ["studio_export"],
                            "leaseMs": 120000,
                            "heartbeatIntervalMs": 30000
                        })
                        .to_string(),
                    )
                } else {
                    ("200 OK", r#"{"accepted":false}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let admission = RenderAdmissionResponse {
            render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
            enrollment_secret: "secret-at-least-16-chars".into(),
            destination: "lan".into(),
            kinds: vec!["studio_export".into()],
        };
        let client = RenderWorkerClient::admit_with_secret(
            crate::transport::client().unwrap(),
            Url::parse(&format!("http://{addr}/")).unwrap(),
            &admission,
            &test_profile(),
            "digest-refuse",
        )
        .await
        .unwrap();
        let payload = serde_json::json!({ "claimToken": "00000000-0000-4000-8000-000000000003" });
        assert!(client.validate("op-1", &payload).await.is_err());
        assert!(client.complete("op-1", &payload).await.is_err());
        server.join().unwrap();
    }

    fn make_local_render_client(addr: std::net::SocketAddr) -> RenderWorkerClient {
        RenderWorkerClient {
            http: crate::transport::client_builder().build().unwrap(),
            transfer_http: crate::transport::streaming_client_builder()
                .timeout(TRANSFER_LIMIT)
                .build()
                .unwrap(),
            base: Url::parse(&format!("http://{addr}/")).unwrap(),
            session: RenderWorkerSession {
                worker_id: "01950000-0000-7000-8000-000000000001".into(),
                session_token: "session-tok".into(),
                expires_at: "2026-12-17T00:00:00Z".into(),
                scopes: vec!["studio_export".into()],
                lease_ms: 10_000,
                heartbeat_interval_ms: 1_000,
            },
        }
    }

    fn accept_bounded(listener: &TcpListener, timeout: Duration) -> Option<std::net::TcpStream> {
        listener.set_nonblocking(true).ok()?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(timeout));
                    return Some(stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
    }

    #[tokio::test]
    async fn download_times_out_when_headers_stall_and_upload_times_out_when_ack_stalls() {
        // 1. Download header stall triggers bounded error well before TRANSFER_LIMIT.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream =
                accept_bounded(&listener, Duration::from_secs(2)).expect("expected download GET");
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            thread::sleep(Duration::from_millis(250));
        });
        let client = make_local_render_client(addr);
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("render-dl-stall-{}", uuid::Uuid::new_v4()));
        crate::runtime_store::private_directory(&dir).unwrap();
        let grant = RenderInputGrant {
            input_id: "in-1".into(),
            kind: "source".into(),
            resource_id: "res-1".into(),
            checksum: None,
            url: "input.bin".into(),
            expires_at: "2026-12-17T00:00:00Z".into(),
        };
        let err = client
            .download_input_to_file_bounded(
                "op-1",
                &grant,
                &dir.join("out.bin"),
                None,
                Duration::from_millis(60),
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
        assert_eq!(err, "render_worker_input_interrupted");
        server.join().unwrap();

        // 2. Upload PUT receives all bytes, then server stalls headers past ack_limit -> fails cleanly.
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_server = thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) = accept_bounded(&up_listener, Duration::from_secs(2)) else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") && raw.ends_with(b"payload") {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(200));
            }
        });
        let up_client = make_local_render_client(up_addr);
        let artifact = dir.join("artifact.bin");
        std::fs::write(&artifact, b"payload").unwrap();
        let err = up_client
            .upload_artifact_file_bounded(
                "op-1",
                "tok-1",
                "chunk-0",
                None,
                &artifact,
                None,
                Duration::from_millis(60),
                Duration::from_millis(60),
            )
            .await
            .unwrap_err();
        assert_eq!(err, "render_worker_upload_interrupted");
        up_server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_stops_immediately_during_ack_body_and_lease_keeper_enforces_expiry() {
        // 1. Stop during ack body parse interrupts immediately (triggered deterministically right
        // after server flushes partial acknowledgment).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (partial_tx, partial_rx) = tokio::sync::oneshot::channel();
        let server = thread::spawn(move || {
            let mut stream =
                accept_bounded(&listener, Duration::from_secs(2)).expect("expected upload PUT");
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut buf).unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            while raw.len() < header_end + 7 {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"accepted\":",
            );
            let _ = stream.flush();
            let _ = partial_tx.send(());
            thread::sleep(Duration::from_millis(400));
        });
        let client = make_local_render_client(addr);
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("render-ack-stop-{}", uuid::Uuid::new_v4()));
        crate::runtime_store::private_directory(&dir).unwrap();
        let artifact = dir.join("artifact.bin");
        std::fs::write(&artifact, b"payload").unwrap();

        let cancelled = Arc::new(AtomicBool::new(false));
        let paused = AtomicBool::new(false);
        let ended = AtomicBool::new(false);
        let lease_expired = AtomicBool::new(false);
        let render = RenderSignals {
            cancelled: &cancelled,
            paused: &paused,
            ended: &ended,
        };
        let op_signals = OpSignals {
            render: &render,
            lease_expired: &lease_expired,
        };
        let cancel_trigger = cancelled.clone();
        let stopper = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), partial_rx).await;
            cancel_trigger.store(true, Ordering::Release);
        });
        let upload_res = client
            .upload_artifact_file_bounded(
                "op-1",
                "tok-1",
                "chunk-0",
                None,
                &artifact,
                Some(op_signals),
                Duration::from_secs(5),
                Duration::from_secs(5),
            )
            .await;
        stopper.await.unwrap();
        assert_eq!(upload_res.unwrap_err(), "worker_cancelled");
        server.join().unwrap();

        // 2. LeaseKeeper marks lease expired when deadline elapses without extension AND
        // sets `expired` immediately before any slow cancel_ack settles.
        let lease_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let lease_addr = lease_listener.local_addr().unwrap();
        let lease_server = thread::spawn(move || {
            let mut stream = accept_bounded(&lease_listener, Duration::from_secs(2))
                .expect("expected heartbeat");
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            if let Ok(n) = stream.read(&mut buf) {
                raw.extend_from_slice(&buf[..n]);
            }
            let body = r#"{"leaseExtended":false,"leaseMs":1000,"cancelRequested":false,"pauseRequested":false,"refusal":null}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        let lease_client = make_local_render_client(lease_addr);
        let keeper = LeaseKeeper::start(
            lease_client,
            "op-lease".into(),
            "tok-lease".into(),
            tokio::time::Instant::now() + Duration::from_millis(450),
            250,
            1_000,
        );
        tokio::time::sleep(Duration::from_millis(550)).await;
        assert!(
            keeper.expired.load(Ordering::Acquire),
            "LeaseKeeper must expire once local deadline elapses without extension"
        );
        lease_server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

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
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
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
    #[allow(dead_code)]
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
    #[allow(dead_code)]
    pub lease_extended: bool,
    #[allow(dead_code)]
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

pub(crate) struct RenderWorkerClient {
    http: Client,
    transfer_http: Client,
    base: Url,
    pub session: RenderWorkerSession,
}

fn require_https_origin(base: &Url) -> Result<(), String> {
    if base.scheme() == "https" {
        return Ok(());
    }
    #[cfg(test)]
    if base.scheme() == "http" && matches!(base.host_str(), Some("127.0.0.1" | "::1" | "localhost"))
    {
        return Ok(());
    }
    Err("server_requires_https_origin".into())
}

async fn unless_stopped<T>(
    signals: Option<&RenderSignals<'_>>,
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

    async fn stalled(&self, limit: Duration) {
        loop {
            let last = *self
                .last
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let due = last + limit;
            let remaining = self.sent.load(Ordering::Acquire) < self.total;
            if remaining && tokio::time::Instant::now() >= due {
                return;
            }
            let wake = if remaining {
                due
            } else {
                tokio::time::Instant::now() + limit
            };
            tokio::time::sleep_until(wake).await;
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
        let base = normalize_origin(base);
        require_https_origin(&base)?;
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

    pub(crate) async fn download_input_to_file(
        &self,
        operation_id: &str,
        grant: &RenderInputGrant,
        dest: &Path,
        signals: Option<&RenderSignals<'_>>,
    ) -> Result<u64, String> {
        let relative = grant.url.trim_start_matches('/');
        let url = if relative.starts_with("api/") {
            self.base
                .join(relative)
                .map_err(|_| "render_worker_path_invalid".to_owned())?
        } else {
            self.endpoint(&format!("operations/{operation_id}/inputs/{}", grant.url))?
        };
        if signals.is_some_and(RenderSignals::stop_work) {
            return Err("worker_cancelled".into());
        }
        let mut response = unless_stopped(
            signals,
            self.transfer_http
                .get(url)
                .header("x-frameleaf-worker-session", &self.session.session_token)
                .send(),
        )
        .await
        .ok_or_else(|| "worker_cancelled".to_owned())?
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
                unless_stopped(signals, tokio::time::timeout(STALL_LIMIT, response.chunk())).await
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
        self.upload_artifact_file_with_signals(
            operation_id,
            claim_token,
            chunk_key,
            role,
            path,
            None,
        )
        .await
    }

    pub(crate) async fn upload_artifact_file_with_signals(
        &self,
        operation_id: &str,
        claim_token: &str,
        chunk_key: &str,
        role: Option<&str>,
        path: &Path,
        signals: Option<&RenderSignals<'_>>,
    ) -> Result<(u64, String), String> {
        use tokio::io::AsyncReadExt;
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
            let n = hash_file
                .read(&mut buf)
                .await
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
            if signals.is_some_and(RenderSignals::stop_work) {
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
                        if signals.is_some_and(RenderSignals::stop_work) {
                            break;
                        }
                        tokio::time::sleep(STOP_POLL).await;
                    }
                }, if signals.is_some() => return Err("worker_cancelled".into()),
                () = activity.stalled(STALL_LIMIT) => Err("render_worker_upload_interrupted".to_owned()),
                res = sending => res.map_err(|_| "render_worker_upload_interrupted".to_owned()),
            };
            match attempt_res {
                Ok(response) => {
                    let parsed: RenderWriteResult =
                        crate::transport::json_limit(response, 65_536).await?;
                    if parsed.accepted {
                        return Ok((total_bytes, checksum));
                    }
                    return Err("render_worker_upload_interrupted".into());
                }
                Err(_) if attempt < 2 => {
                    if signals.is_some_and(RenderSignals::stop_work) {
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

async fn run_monitored_command(
    mut cmd: std::process::Command,
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    signals: &RenderSignals<'_>,
) -> Result<(), String> {
    if signals.stop_work() {
        return Err("worker_cancelled".into());
    }
    crate::process_tree::configure(&mut cmd);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|_| "render_execution_failed".to_owned())?;
    let tree = match crate::process_tree::ProcessTree::attach(&child) {
        Ok(tree) => tree,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("render_execution_failed".into());
        }
    };
    let terminate_child = |child: &mut std::process::Child,
                           tree: &crate::process_tree::ProcessTree| {
        tree.terminate();
        #[cfg(windows)]
        let _ = tree.terminate_confirmed(Duration::from_secs(2));
        let _ = child.kill();
        let _ = child.wait();
    };
    let mut last_hb = tokio::time::Instant::now();
    loop {
        if signals.stop_work() {
            terminate_child(&mut child, &tree);
            return Err("worker_cancelled".into());
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|_| "render_execution_failed".to_owned())?
        {
            if signals.stop_work() {
                return Err("worker_cancelled".into());
            }
            if !status.success() {
                return Err("render_execution_failed".into());
            }
            return Ok(());
        }
        if last_hb.elapsed() >= HEARTBEAT_INTERVAL {
            last_hb = tokio::time::Instant::now();
            if let Ok(hb) = client
                .heartbeat(&claim.operation_id, &claim.claim_token, None)
                .await
            {
                if hb.cancel_requested {
                    terminate_child(&mut child, &tree);
                    let _ = client
                        .cancel_ack(&claim.operation_id, &claim.claim_token)
                        .await;
                    return Err("worker_cancelled".into());
                }
                if hb.pause_requested || hb.refusal.is_some() {
                    terminate_child(&mut child, &tree);
                    return Err("worker_cancelled".into());
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn execute_studio_render(
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    workspace: &Path,
    ffmpeg_path: &Path,
    input_path: &Path,
    signals: &RenderSignals<'_>,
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
    run_monitored_command(cmd, client, claim, signals).await?;
    Ok((output_path, format.content_type().into()))
}

async fn execute_pro_gpu_operation(
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    data: &Path,
    workspace: &Path,
    input_path: &Path,
    signals: &RenderSignals<'_>,
) -> Result<(std::path::PathBuf, String), String> {
    let verified = crate::accelerated_pack::verified_pro_gpu_ready(
        data,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .map_err(|_| "pro_gpu_pack_required".to_owned())?;
    let manifest_raw = crate::runtime_store::read_bounded(
        &verified
            .ready_dir
            .join(crate::provider_selection::ACCELERATED_MANIFEST),
        8 * 1024 * 1024,
    )
    .map_err(|_| "pro_gpu_pack_required".to_owned())?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_raw).map_err(|_| "pro_gpu_pack_required".to_owned())?;
    let py_rel = manifest
        .get("python")
        .and_then(|v| v.as_str())
        .ok_or("pro_gpu_pack_required")?;
    let rel_path =
        crate::native_runtime::relative(py_rel).map_err(|_| "pro_gpu_pack_required".to_owned())?;
    let payload_root = verified.ready_dir.join("payload");
    let py_bin = payload_root.join(rel_path);
    if !py_bin.is_file() {
        return Err("pro_gpu_pack_required".into());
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

    let mut cmd = std::process::Command::new(&py_bin);
    cmd.arg("-I")
        .arg("-B")
        .arg("-m")
        .arg("frameleaf_ml.video_restoration")
        .arg("--run-job")
        .arg(&settings_path)
        .current_dir(workspace)
        .env_clear()
        .env("LANG", "C")
        .env("TMPDIR", workspace)
        .env("TMP", workspace)
        .env("TEMP", workspace)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("HF_HOME", cache_dir.join("huggingface"))
        .env("TORCH_HOME", cache_dir.join("torch"))
        .env("HF_HUB_OFFLINE", "1")
        .env("TRANSFORMERS_OFFLINE", "1");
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
                workspace,
                &folders,
                program_files.as_os_str(),
            )
            .map_err(|_| "render_execution_failed".to_owned())?;
            cmd.envs(env_vars);
        }
    }
    run_monitored_command(cmd, client, claim, signals).await?;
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

async fn execute_operation(
    client: &RenderWorkerClient,
    claim: &RenderClaim,
    data: &Path,
    workspace: &Path,
    pack_ffmpeg: Option<&Path>,
    profile: &DesktopHardwareProfile,
    signals: &RenderSignals<'_>,
) {
    let hb = match client
        .heartbeat(&claim.operation_id, &claim.claim_token, None)
        .await
    {
        Ok(hb) => hb,
        Err(_) => return,
    };
    if hb.cancel_requested {
        let _ = client
            .cancel_ack(&claim.operation_id, &claim.claim_token)
            .await;
        return;
    }
    if hb.pause_requested || hb.refusal.is_some() {
        return;
    }

    let is_pro =
        ["restoration", "restoration_preview", "quick_edit"].contains(&claim.kind.as_str());
    if is_pro && !profile.pro_gpu_pack.installed {
        let _ = client
            .fail(
                &claim.operation_id,
                &claim.claim_token,
                "pro_gpu_pack_required",
                Some("Pro GPU pack is not installed or verified on this desktop"),
            )
            .await;
        return;
    }

    let inputs_dir = workspace.join("inputs");
    if crate::runtime_store::private_directory(&inputs_dir).is_err() {
        let _ = client
            .fail(
                &claim.operation_id,
                &claim.claim_token,
                "render_worker_io_failed",
                Some("Unable to create render workspace"),
            )
            .await;
        return;
    }
    let total_inputs = claim.inputs.len() as u64;
    let mut primary_input: Option<std::path::PathBuf> = None;
    for (idx, grant) in claim.inputs.iter().enumerate() {
        if signals.stop_work() {
            return;
        }
        let dest = inputs_dir.join(format!("{idx}-input"));
        match client
            .download_input_to_file(&claim.operation_id, grant, &dest, Some(signals))
            .await
        {
            Ok(_) => {}
            Err(code) if code == "worker_cancelled" => return,
            Err(code) => {
                let _ = client
                    .fail(&claim.operation_id, &claim.claim_token, &code, None)
                    .await;
                return;
            }
        }
        if primary_input.is_none() {
            primary_input = Some(dest);
        }
        let _ = client
            .progress(
                &claim.operation_id,
                &claim.claim_token,
                "preparing",
                (idx + 1) as u64,
                Some(total_inputs),
                None,
            )
            .await;
    }
    let Some(input_path) = primary_input else {
        let _ = client
            .fail(
                &claim.operation_id,
                &claim.claim_token,
                "render_settings_invalid",
                Some("Render claim carried no inputs"),
            )
            .await;
        return;
    };

    let rendered = match claim.kind.as_str() {
        "studio_export" | "studio_preview" => {
            if signals.stop_work() {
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
                let _ = client
                    .fail(
                        &claim.operation_id,
                        &claim.claim_token,
                        "render_ffmpeg_unavailable",
                        Some("No verified FFmpeg binary is available on this desktop"),
                    )
                    .await;
                return;
            };
            execute_studio_render(client, claim, workspace, &ffmpeg_path, &input_path, signals)
                .await
        }
        "restoration" | "restoration_preview" | "quick_edit" => {
            execute_pro_gpu_operation(client, claim, data, workspace, &input_path, signals).await
        }
        _ => Err("render_settings_invalid".into()),
    };

    let (output_path, _content_type) = match rendered {
        Ok(res) => res,
        Err(code) if code == "worker_cancelled" => return,
        Err(code) => {
            let _ = client
                .fail(&claim.operation_id, &claim.claim_token, &code, None)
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
                let _ = client
                    .plan_checkpoint(&claim.operation_id, &plan_body)
                    .await;
            }
        }
    }

    if signals.stop_work() {
        return;
    }
    let (output_bytes, output_sha) = match client
        .upload_artifact_file_with_signals(
            &claim.operation_id,
            &claim.claim_token,
            &default_chunk_key,
            Some("media"),
            &output_path,
            Some(signals),
        )
        .await
    {
        Ok(res) => res,
        Err(code) if code == "worker_cancelled" => return,
        Err(code) => {
            let _ = client
                .fail(&claim.operation_id, &claim.claim_token, &code, None)
                .await;
            return;
        }
    };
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
            let _ = client
                .complete_checkpoint(&claim.operation_id, seq, &cp_done)
                .await;
        }
    }

    let _ = client
        .progress(
            &claim.operation_id,
            &claim.claim_token,
            "rendering",
            1,
            Some(1),
            Some(output_bytes),
        )
        .await;

    if signals.stop_work() {
        return;
    }
    let complete_payload = serde_json::json!({
        "claimToken": claim.claim_token,
        "resultAssetId": serde_json::Value::Null,
        "artifactSequence": 0,
    });
    if let Err(code) = client
        .validate(&claim.operation_id, &complete_payload)
        .await
    {
        let _ = client
            .fail(&claim.operation_id, &claim.claim_token, &code, None)
            .await;
        return;
    }
    if signals.stop_work() {
        return;
    }
    if let Err(code) = client
        .complete(&claim.operation_id, &complete_payload)
        .await
    {
        let _ = client
            .fail(&claim.operation_id, &claim.claim_token, &code, None)
            .await;
    }
}

/// Admits Desktop as a `render-worker` when `renderAdmission` is advertised by the server, and
/// claims/executes queued `MediaOperation` jobs until cancelled or ended.
pub(crate) async fn run(
    worker: &WorkerTransport,
    data: &Path,
    profile: DesktopHardwareProfile,
    pack_ffmpeg: Option<std::path::PathBuf>,
    signals: RenderSignals<'_>,
) {
    let mut client: Option<RenderWorkerClient> = None;
    let mut kinds: Vec<String> = ["studio_export", "studio_preview"]
        .into_iter()
        .map(str::to_owned)
        .collect();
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

    while !signals.over() {
        if signals.stop_work() {
            tokio::time::sleep(CLAIM_POLL_INTERVAL).await;
            continue;
        }
        if client.is_none() {
            let vram = profile
                .gpus
                .iter()
                .filter_map(|g| g.vram_bytes)
                .max()
                .or(profile.unified_memory_bytes);
            let kind_refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            match worker
                .render_admission(vram, Some(2), Some(&engine_digest), &kind_refs)
                .await
            {
                Ok(admission) => {
                    kinds = admission.kinds.clone();
                    if let Ok((http, base)) = worker.transcode_upload_target("").await {
                        match RenderWorkerClient::admit_with_secret(
                            http,
                            base,
                            &admission,
                            &profile,
                            &engine_digest,
                        )
                        .await
                        {
                            Ok(admitted) => client = Some(admitted),
                            Err(_) => {
                                tokio::time::sleep(RETRY_INTERVAL).await;
                                continue;
                            }
                        }
                    }
                }
                Err(_) => {
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue;
                }
            }
        }

        let Some(active) = client.as_ref() else {
            tokio::time::sleep(RETRY_INTERVAL).await;
            continue;
        };

        let kind_refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
        match active.claim(Some(&kind_refs)).await {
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
                    &signals,
                )
                .await;
            }
            Ok(None) => {
                tokio::time::sleep(CLAIM_POLL_INTERVAL).await;
            }
            Err(code) if code == "server_http_401" || code == "server_http_403" => {
                client = None;
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
            Err(_) => {
                tokio::time::sleep(RETRY_INTERVAL).await;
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

    #[tokio::test]
    async fn admit_with_secret_rejects_non_https_remote_origin() {
        let admission = RenderAdmissionResponse {
            render_worker_id: "01950000-0000-7000-8000-000000000001".into(),
            enrollment_secret: "secret-at-least-16-chars".into(),
            destination: "lan".into(),
            kinds: vec!["studio_export".into()],
        };
        let err = match RenderWorkerClient::admit_with_secret(
            crate::transport::client().unwrap(),
            Url::parse("http://192.168.1.50:2283/").unwrap(),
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
}

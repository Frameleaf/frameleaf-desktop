//! Resumable transfer of approved staged bytes; ingestion is not a managed-source receipt.
use crate::{
    connection::{normalize_server, Capabilities, DeviceIdentity, SavedConnection},
    copy_source::StagedCopy,
    transport,
    upload_parts::{self, Network, PartPolicy},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::{Client, Method, RequestBuilder, Response};
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use url::Url;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FolderUploadBinding {
    kind: String,
    source_id: String,
    run_id: String,
    item_id: String,
}
impl UploadSession {
    pub(crate) fn resource_id(&self) -> &str {
        &self.resource_id
    }
}
impl FolderUploadBinding {
    pub fn new(copy: &StagedCopy, run: &str, item: &str) -> Result<Self, String> {
        let value = Self {
            kind: "folder".into(),
            source_id: copy.source_id().into(),
            run_id: run.into(),
            item_id: item.into(),
        };
        value.validate(copy)?;
        Ok(value)
    }
    fn validate(&self, copy: &StagedCopy) -> Result<(), String> {
        if self.kind != "folder"
            || self.source_id != copy.source_id()
            || [&self.source_id, &self.run_id, &self.item_id]
                .iter()
                .any(|id| !canonical_uuid(id))
        {
            return Err("source_upload_binding_invalid".into());
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadSession {
    resource_id: String,
    stage_id: String,
    binding: FolderUploadBinding,
    signature: String,
}
/// Even a matching duplicate still needs the NAS source service's healthy-owned-bytes receipt.
#[derive(Debug, PartialEq)]
pub enum UploadOutcome {
    Pending,
    Ingested { asset_id: String, duplicate: bool },
}
fn session_signature(
    saved: &SavedConnection,
    identity: &DeviceIdentity,
    copy: &StagedCopy,
    resource: &str,
    binding: &FolderUploadBinding,
) -> Result<String, String> {
    let value = serde_json_canonicalizer::to_vec(&(
        normalize_server(saved.scope_server())?.as_str(),
        &saved.server_id,
        &saved.account_id,
        &saved.device_id,
        &identity.installation_id,
        &copy.id,
        &copy.sha256,
        copy.bytes,
        resource,
        binding,
    ))
    .map_err(|_| "source_upload_journal_invalid")?;
    Ok(identity.sign(&format!(
        "frameleaf-desktop/copy-upload/v2\n{}",
        String::from_utf8(value).map_err(|_| "source_upload_journal_invalid")?
    )))
}
fn canonical_uuid(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}
fn resource_id(base: &Url, location: &str) -> Result<String, String> {
    let url = base
        .join(location)
        .map_err(|_| "source_upload_location_invalid")?;
    let prefix = "/api/assets/uploads/";
    let id = url
        .path()
        .strip_prefix(prefix)
        .ok_or("source_upload_location_invalid")?;
    if url.origin() != base.origin()
        || !canonical_uuid(id)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (location != url.path() && location != url.as_str())
    {
        return Err("source_upload_location_invalid".into());
    }
    Ok(id.into())
}
fn header<'a>(response: &'a Response, name: &str) -> Result<&'a str, String> {
    let mut values = response.headers().get_all(name).iter();
    let value = values
        .next()
        .ok_or("source_upload_response_invalid")?
        .to_str()
        .map_err(|_| "source_upload_response_invalid")?;
    if values.next().is_some() {
        return Err("source_upload_response_invalid".into());
    }
    Ok(value)
}
fn number(value: &str) -> Result<u64, String> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err("source_upload_response_invalid".into());
    }
    value
        .parse()
        .map_err(|_| "source_upload_response_invalid".into())
}
fn offset(response: &Response, size: u64) -> Result<(u64, bool), String> {
    let offset = number(header(response, "upload-offset")?)?;
    let complete = match header(response, "upload-complete")? {
        "?0" => false,
        "?1" => true,
        _ => return Err("source_upload_response_invalid".into()),
    };
    if offset > size || (complete && offset != size) {
        return Err("source_upload_response_invalid".into());
    }
    Ok((offset, complete))
}
fn check_cancel(cancelled: &AtomicBool) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) {
        Err("source_copy_cancelled".into())
    } else {
        Ok(())
    }
}
pub(crate) async fn send(
    request: reqwest::RequestBuilder,
    cancelled: &AtomicBool,
) -> Result<Response, String> {
    send_notified(request, cancelled, None).await
}

pub(crate) async fn send_notified(
    request: reqwest::RequestBuilder,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
) -> Result<Response, String> {
    check_cancel(cancelled)?;
    let wait = async {
        if let Some(wake) = wake {
            loop {
                let notified = wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
            }
        } else {
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    };
    tokio::select! { biased;
        _=wait=>Err("source_copy_cancelled".into()),
        response=request.send()=>{check_cancel(cancelled)?;response.map_err(|_|String::from("source_upload_interrupted"))}
    }
}
fn retry_after_delay(response: &Response) -> Option<Duration> {
    let secs = response
        .headers()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(secs.min(60)))
}
/// A finished upload answers 200, one still being taken in 202.
const RESULT: &[u16] = &[200, 202];
/// The server took every byte and then dropped the upload.
pub(crate) const RESULT_GONE: &str = "source_upload_result_gone";
/// With this much room the server is not full, only too full for one larger file.
const ROOMY: u64 = 1 << 30;
/// As `success`, and a refusal of this one file keeps its named reason.
async fn accepted(response: Response, expected: &[u16]) -> Result<Response, String> {
    match success(&response, expected) {
        Ok(()) => Ok(response),
        Err(code) => {
            let (status, message) = transport::refused(response).await;
            if status == 404 && message == "Upload unavailable" && expected == RESULT {
                return Err(RESULT_GONE.into());
            }
            Err(transport::item_refusal(status, &message).map_or(code, String::from))
        }
    }
}
fn success(response: &Response, expected: &[u16]) -> Result<(), String> {
    if expected.contains(&response.status().as_u16()) {
        Ok(())
    } else {
        Err(format!("source_upload_http_{}", response.status().as_u16()))
    }
}
fn protocol(response: &Response) -> Result<(), String> {
    if header(response, "upload-draft-interop-version")? == "9" {
        Ok(())
    } else {
        Err("source_upload_protocol_unsupported".into())
    }
}
/// The server's per-request byte limit (the sequential PATCH path still caps it at 1 MiB), and the
/// largest file it has room for.
fn limits(response: &Response) -> Result<(u64, u64), String> {
    let mut max_size = None;
    let mut append = None;
    for part in header(response, "upload-limit")?.split(',') {
        let (name, value) = part
            .trim()
            .split_once('=')
            .ok_or("source_upload_response_invalid")?;
        match name {
            "max-size" => {
                let previous = max_size.replace(number(value)?);
                if previous.is_some() {
                    return Err("source_upload_response_invalid".into());
                }
            }
            "max-append-size" => {
                let previous = append.replace(number(value)?);
                if previous.is_some() {
                    return Err("source_upload_response_invalid".into());
                }
            }
            _ => {}
        }
    }
    match append {
        Some(n) if n > 0 => Ok((n, max_size.ok_or("source_upload_response_invalid")?)),
        _ => Err("source_upload_response_invalid".into()),
    }
}
/// The room is half of the server's free space, for the received parts and the whole file they
/// become. What it already received of a resumed upload is no longer needed.
fn fits(room: u64, bytes: u64, resumed: Option<u64>) -> Result<(), String> {
    if bytes > 0 && u128::from(bytes) * 2 <= u128::from(room) * 2 + u128::from(resumed.unwrap_or(0))
    {
        Ok(())
    } else if room >= ROOMY {
        // It is this file that does not fit, fresh or resumed: the others still do.
        Err("source_item_too_large".into())
    } else {
        Err("source_upload_capacity_exceeded".into())
    }
}
/// FL-1268 servers answer `Upload-Parts: max-parallel=N`; without it the server only knows PATCH.
fn parallel_parts(response: &Response) -> Result<Option<usize>, String> {
    if response.headers().get("upload-parts").is_none() {
        return Ok(None);
    }
    let mut max = None;
    for part in header(response, "upload-parts")?.split(',') {
        if let Some(("max-parallel", value)) = part.trim().split_once('=') {
            if max.replace(number(value)?).is_some() {
                return Err("source_upload_response_invalid".into());
            }
        }
    }
    match max {
        Some(n) if n > 0 => Ok(Some(n.min(64) as usize)),
        _ => Err("source_upload_response_invalid".into()),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultDto {
    id: String,
    status: String,
    sha256: String,
}
#[derive(Deserialize)]
struct PartsListing {
    offset: u64,
    size: Option<u64>,
    parts: Vec<ReceivedPart>,
}
#[derive(Deserialize)]
struct ReceivedPart {
    offset: u64,
    size: u64,
}
#[cfg(unix)]
fn read_exact_at(file: &std::fs::File, buffer: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, at)
}
#[cfg(windows)]
fn read_exact_at(file: &std::fs::File, mut buffer: &mut [u8], mut at: u64) -> std::io::Result<()> {
    while !buffer.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buffer, at)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                buffer = &mut buffer[n..];
                at += n as u64;
            }
        }
    }
    Ok(())
}
/// Streams `[start, start + len)` from the staged original so parts in flight never sit in memory.
/// A local read failure marks `stage_failed`, so it is reported as a staging error, not a network one.
pub(crate) fn part_body(
    file: Arc<std::fs::File>,
    start: u64,
    len: u64,
    stage_failed: Arc<AtomicBool>,
) -> reqwest::Body {
    reqwest::Body::wrap_stream(part_stream(file, start, len, stage_failed))
}
pub(crate) fn part_stream(
    file: Arc<std::fs::File>,
    start: u64,
    len: u64,
    stage_failed: Arc<AtomicBool>,
) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> + Send + Sync + 'static {
    futures_util::stream::try_unfold((start, len), move |(at, left)| {
        let file = file.clone();
        let stage_failed = stage_failed.clone();
        async move {
            if left == 0 {
                return Ok(None);
            }
            // Read on the blocking pool so a slow staging disk never stalls the other parts in
            // flight or the cancellation check on the async executor.
            let count = left.min(1024 * 1024) as usize;
            let read = tauri::async_runtime::spawn_blocking(move || {
                let mut chunk = vec![0; count];
                read_exact_at(&file, &mut chunk, at).map(|()| chunk)
            })
            .await
            .unwrap_or_else(|_| Err(std::io::Error::other("staged read task failed")));
            let chunk = match read {
                Ok(chunk) => chunk,
                Err(error) => {
                    stage_failed.store(true, Ordering::Release);
                    return Err(error);
                }
            };
            let n = chunk.len() as u64;
            Ok::<_, std::io::Error>(Some((chunk, (at + n, left - n))))
        }
    })
}
async fn pause(
    delay: Duration,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
) -> Result<(), String> {
    if delay.is_zero() {
        return check_cancel(cancelled);
    }
    check_cancel(cancelled)?;
    if let Some(wake) = wake {
        let wait = async {
            loop {
                let notified = wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
                if cancelled.load(Ordering::Acquire) {
                    break;
                }
            }
        };
        tokio::select! {
            biased;
            _ = wait => Err("source_copy_cancelled".into()),
            _ = tokio::time::sleep(delay) => check_cancel(cancelled),
        }
    } else {
        let until = tokio::time::Instant::now() + delay;
        while tokio::time::Instant::now() < until {
            check_cancel(cancelled)?;
            tokio::time::sleep(
                Duration::from_millis(100)
                    .min(until.saturating_duration_since(tokio::time::Instant::now())),
            )
            .await;
        }
        check_cancel(cancelled)
    }
}
async fn put_part(
    request: RequestBuilder,
    start: u64,
    len: u64,
    generation: u32,
    delay: Duration,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
) -> (u64, u64, u32, Result<Response, String>) {
    let result = match pause(delay, cancelled, wake).await {
        Ok(()) => send_notified(request, cancelled, wake).await,
        Err(error) => Err(error),
    };
    (start, len, generation, result)
}
/// Reads a short error body (the server's JSON message) without trusting its size.
async fn error_text(mut response: Response) -> String {
    let mut bytes = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        // Keep the first 4 KiB even when one chunk crosses the limit.
        bytes.extend_from_slice(&chunk[..chunk.len().min(4096 - bytes.len())]);
        if bytes.len() == 4096 {
            break;
        }
    }
    String::from_utf8_lossy(&bytes).to_ascii_lowercase()
}
const MAX_PART_FAILURES: u32 = 6;
const MAX_RATE_LIMITED: u32 = 60;
const MAX_REPLANS: u32 = 8;
/// A busy part (another request still holds it, or its admission lapsed) is retried for longer
/// than the server's 15-minute lease, outside the normal failure budget.
const BUSY_RETRY: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(30)
};
const MAX_BUSY: u32 = 33;
async fn parts_listing(
    request: &impl Fn(Method, &str) -> RequestBuilder,
    parts: &str,
    size: u64,
    policy: &mut PartPolicy,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
) -> Result<(u64, std::collections::VecDeque<(u64, u64)>), String> {
    let response = send_notified(request(Method::GET, parts), cancelled, wake).await?;
    success(&response, &[200])?;
    protocol(&response)?;
    if response.headers().contains_key("upload-limit") {
        policy.cap(limits(&response)?.0);
    }
    let listing: PartsListing = transport::json_limit(response, 4 * 1024 * 1024).await?;
    if listing.size != Some(size) {
        return Err("source_upload_response_invalid".into());
    }
    let received: Vec<_> = listing.parts.iter().map(|p| (p.offset, p.size)).collect();
    let missing = upload_parts::gaps(size, listing.offset, &received)?;
    Ok((listing.offset, missing))
}
/// Sends every missing range as parallel `PUT :id/parts`. Returns the response that completed the
/// file with a result, or `None` once every part is acknowledged and `GET :id/result` must decide.
#[allow(clippy::too_many_arguments)]
async fn put_parts(
    room: u64,
    request: &impl Fn(Method, &str) -> RequestBuilder,
    path: &str,
    size: u64,
    file: Arc<std::fs::File>,
    session: &UploadSession,
    mut policy: PartPolicy,
    persist: &mut impl FnMut(&UploadSession, u64) -> Result<(), String>,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
    gate: &(dyn Fn() -> Result<(), String> + Sync),
    skip_initial_listing: bool,
) -> Result<Option<Response>, String> {
    let parts = format!("{path}/parts");
    let stage_failed = Arc::new(AtomicBool::new(false));
    let (mut failures, mut rate_limited, mut busy, mut replans) = (0, 0, 0, 0);
    // Bumped by every counted failure; parts carry the generation they were sent under.
    let mut generation = 0u32;
    gate()?;
    let mut queue: std::collections::VecDeque<_> = if skip_initial_listing {
        std::collections::VecDeque::from([(0, size, Duration::ZERO, false)])
    } else {
        let (received, missing) =
            parts_listing(request, &parts, size, &mut policy, cancelled, wake).await?;
        if !missing.is_empty() {
            fits(room, size, Some(received))?;
        }
        missing
            .into_iter()
            .map(|(start, end)| (start, end, Duration::ZERO, false))
            .collect()
    };
    let mut inflight = FuturesUnordered::new();
    loop {
        while inflight.len() < policy.parallel {
            let Some((start, end, delay, charged)) = queue.pop_front() else {
                break;
            };
            check_cancel(cancelled)?;
            gate()?;
            let len = (end - start).min(policy.part_size);
            if start + len < end {
                // Carry any retry backoff onto the split tail so halving a part never bypasses backoff.
                queue.push_front((start + len, end, delay, charged));
            }
            // Persist admission before a send; a lost response or cancellation never refunds it.
            // The budget counts bytes put on the wire, so an interrupted or incomplete part is
            // charged again when resent. A part the server turned away at admission (429, busy
            // 409) never had its body read, so its resend reuses the earlier charge.
            if !charged {
                persist(session, len)?;
            }
            let builder = request(Method::PUT, &parts)
                .header("Upload-Offset", start)
                .header("Content-Length", len)
                .header("Content-Type", "application/octet-stream")
                .timeout(upload_parts::part_timeout(len, policy.parallel))
                .body(part_body(file.clone(), start, len, stage_failed.clone()));
            inflight.push(put_part(
                builder, start, len, generation, delay, cancelled, wake,
            ));
        }
        let Some((start, len, sent, result)) = inflight.next().await else {
            return Ok(None);
        };
        let mut retry = |delay, charged| queue.push_front((start, start + len, delay, charged));
        // Parts in flight fail together on a slow shared link. Only the first failure of a wave
        // counts and halves; parts sent before it (any size, even at the 8 MiB floor) just retry.
        let stale = sent < generation;
        let response = match result {
            Ok(response) => response,
            Err(_) if stage_failed.load(Ordering::Acquire) => {
                return Err("source_stage_changed".into())
            }
            Err(error) if error == "source_upload_interrupted" => {
                if !stale {
                    failures += 1;
                    generation += 1;
                    if failures > MAX_PART_FAILURES {
                        return Err(error);
                    }
                    policy.halve();
                }
                retry(upload_parts::backoff(failures.max(1)), false);
                continue;
            }
            Err(error) => return Err(error),
        };
        match response.status().as_u16() {
            204 => {
                protocol(&response)?;
                offset(&response, size)?;
                failures = 0;
                rate_limited = 0;
                busy = 0;
            }
            200 => {
                protocol(&response)?;
                return Ok(Some(response));
            }
            202 => {
                protocol(&response)?;
                return Ok(None);
            }
            // The server discarded an incomplete part: send it again, smaller.
            400 => {
                if !stale {
                    failures += 1;
                    generation += 1;
                    if failures > MAX_PART_FAILURES {
                        return Err("source_upload_http_400".into());
                    }
                    policy.halve();
                }
                retry(upload_parts::backoff(failures.max(1)), false);
            }
            429 => {
                rate_limited += 1;
                if rate_limited > MAX_RATE_LIMITED {
                    return Err("source_upload_http_429".into());
                }
                let delay = retry_after_delay(&response).unwrap_or(Duration::from_secs(1));
                retry(delay, true);
            }
            409 => {
                let message = error_text(response).await;
                if message.contains("\"deleted_by_owner\"") {
                    return Err("source_item_deleted_by_owner".into());
                }
                if message.contains("\"photo_source_managed_original_unavailable\"") {
                    return Err(transport::ITEM_HELD.into());
                }
                if message.contains("active request") || message.contains("admission expired") {
                    busy += 1;
                    if busy > MAX_BUSY {
                        return Err("source_upload_http_409".into());
                    }
                    retry(BUSY_RETRY, true);
                    continue;
                }
                // A lost response may have committed a different part over this range: resend
                // only what the server still lacks, or go to the result when nothing is missing.
                replans += 1;
                if replans > MAX_REPLANS {
                    return Err("source_upload_http_409".into());
                }
                gate()?;
                let (_, missing) =
                    parts_listing(request, &parts, size, &mut policy, cancelled, wake).await?;
                if missing.is_empty() {
                    return Ok(None);
                }
                for (gap_start, gap_end) in missing.into_iter().rev() {
                    let (from, to) = (gap_start.max(start), gap_end.min(start + len));
                    if from < to {
                        queue.push_front((from, to, Duration::ZERO, false));
                    }
                }
            }
            status => return Err(format!("source_upload_http_{status}")),
        }
    }
}
/// The upload's Content-Type from the file's extension. The server requires an image, video or audio
/// type before it reads the filename, so anything else is sent as an image of unknown format.
fn upload_mime(filename: &str) -> &'static str {
    let extension = Path::new(filename)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "heic" => "image/heic",
        "heif" => "image/heif",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "tif" | "tiff" => "image/tiff",
        _ => "image/octet-stream",
    }
}
fn date(ms: i64) -> Result<String, String> {
    let value = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_err(|_| "source_date_invalid")?;
    if !(0..=9999).contains(&value.year()) {
        return Err("source_date_invalid".into());
    }
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        value.year(),
        u8::from(value.month()),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
        value.millisecond()
    ))
}
/// The server and account that last passed the recheck before an upload, and when.
static RECHECKED: std::sync::Mutex<Option<(String, std::time::Instant)>> =
    std::sync::Mutex::new(None);
/// Tests answer each upload from a server of their own: every one is asked.
const RECHECK: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 60 });
/// `persist` must durably save the signed session before returning success. Cancellation pauses it.
#[allow(clippy::too_many_arguments, dead_code)]
pub(crate) async fn transfer(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    identity: &DeviceIdentity,
    copy: &StagedCopy,
    binding: &FolderUploadBinding,
    staging: &Path,
    session: &mut Option<UploadSession>,
    persist: impl FnMut(&UploadSession, u64) -> Result<(), String>,
    cancelled: &AtomicBool,
    gate: &(dyn Fn() -> Result<(), String> + Sync),
) -> Result<UploadOutcome, String> {
    transfer_with(
        client, base, saved, identity, copy, binding, staging, session, persist, cancelled, None,
        gate, false, false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn transfer_with(
    client: &Client,
    base: &Url,
    saved: &SavedConnection,
    identity: &DeviceIdentity,
    copy: &StagedCopy,
    binding: &FolderUploadBinding,
    staging: &Path,
    session: &mut Option<UploadSession>,
    mut persist: impl FnMut(&UploadSession, u64) -> Result<(), String>,
    cancelled: &AtomicBool,
    wake: Option<&tokio::sync::Notify>,
    gate: &(dyn Fn() -> Result<(), String> + Sync),
    fresh_stage: bool,
    skip_initial_parts_listing: bool,
) -> Result<UploadOutcome, String> {
    check_cancel(cancelled)?;
    gate()?;
    binding.validate(copy)?;
    copy.validate_receipt(saved, identity)?;
    // Read against its hash once, before the first byte is sent; a freshly staged copy (just
    // hashed while copying) or a resumed call checks its size. Run off the async pool so large
    // files never block Tokio workers.
    let every_byte = !fresh_stage && session.is_none();
    let file = {
        let copy = copy.clone();
        let staging = staging.to_path_buf();
        tauri::async_runtime::spawn_blocking(move || copy.open_staged_file(&staging, every_byte))
            .await
            .map_err(|_| String::from("source_stage_unavailable"))??
    };
    let file = Arc::new(file.into_std());
    let filename = copy.filename()?;
    let metadata=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&serde_json::json!({"filename":filename,"fileCreatedAt":date(copy.file_created_at_ms)?,"fileModifiedAt":date(copy.file_modified_at_ms)?,"sourceIdentity":binding})).map_err(|_|"source_upload_metadata_invalid")?);
    if metadata.len() > 8192 {
        return Err("source_upload_metadata_invalid".into());
    }
    let resumed = session.is_some();
    if let Some(current) = session.as_ref() {
        if current.stage_id != copy.id
            || current.binding != *binding
            || !canonical_uuid(&current.resource_id)
            || current.signature
                != session_signature(saved, identity, copy, &current.resource_id, binding)?
        {
            return Err("source_upload_journal_invalid".into());
        }
        persist(current, 0)?;
    }
    // Recheck the live server and photo owner before revealing filenames or media.
    let request = |method: Method, path: &str| {
        client
            .request(method, base.join(path).expect("fixed API path"))
            .bearer_auth(&saved.token)
    };
    // ponytail: the answer stands for a minute, so a folder of small files asks once a minute,
    // not twice per file; a server or account that changes is noticed within that minute.
    let checked = format!(
        "{:x}",
        <sha2::Sha256 as sha2::Digest>::digest(format!(
            "{base}\n{}\n{}\n{}",
            saved.token, saved.server_id, saved.account_id
        ))
    );
    let recent = RECHECKED.lock().is_ok_and(
        |last| matches!(&*last, Some((key, at)) if *key == checked && at.elapsed() < RECHECK),
    );
    if !recent {
        let caps: Capabilities = transport::json(
            send_notified(
                request(Method::GET, "api/desktop/capabilities"),
                cancelled,
                wake,
            )
            .await?,
        )
        .await?;
        if saved.server_id.is_empty()
            || caps.protocol_version != 1
            || caps.server_id != saved.server_id
        {
            return Err("server_identity_changed".into());
        }
        #[derive(Deserialize)]
        struct Owner {
            id: String,
        }
        gate()?;
        let owner: Owner = transport::json(
            send_notified(request(Method::GET, "api/users/me"), cancelled, wake).await?,
        )
        .await?;
        if owner.id != saved.account_id {
            return Err("account_identity_changed".into());
        }
        if let Ok(mut last) = RECHECKED.lock() {
            *last = Some((checked, std::time::Instant::now()));
        }
    }
    gate()?;
    let response = send_notified(
        request(Method::OPTIONS, "api/assets/uploads"),
        cancelled,
        wake,
    )
    .await?;
    success(&response, &[204])?;
    protocol(&response)?;
    let (max_append, room) = limits(&response)?;
    if session.is_none() {
        fits(room, copy.bytes, None)?;
    }
    let chunk_size = max_append.min(1024 * 1024) as usize;
    let parallel = parallel_parts(&response)?;
    gate()?;
    let (mut durable, complete) = if parallel.is_some() && session.is_some() {
        // The parts listing, not HEAD, says what a parallel upload still needs.
        (0, false)
    } else if let Some(current) = session.as_ref() {
        let response = send_notified(
            request(
                Method::HEAD,
                &format!("api/assets/uploads/{}", current.resource_id),
            )
            .header("Upload-Draft-Interop-Version", "9"),
            cancelled,
            wake,
        )
        .await?;
        success(&response, &[204])?;
        protocol(&response)?;
        let (received, complete) = offset(&response, copy.bytes)?;
        if !complete {
            fits(room, copy.bytes, Some(received))?;
        }
        (received, complete)
    } else {
        let digest: Vec<u8> = (0..copy.sha256.len())
            .step_by(2)
            .map(|index| {
                u8::from_str_radix(&copy.sha256[index..index + 2], 16)
                    .map_err(|_| "source_stage_invalid")
            })
            .collect::<Result<_, _>>()?;
        let mime = upload_mime(filename);
        // A busy server may refuse a create with 429; nothing exists yet, so trying again is safe.
        let mut attempts = 0;
        let response = loop {
            let response = send_notified(
                request(Method::POST, "api/assets/uploads")
                    .header("Upload-Draft-Interop-Version", "9")
                    .header("Upload-Complete", "?0")
                    .header("Upload-Length", copy.bytes)
                    .header(
                        "Repr-Digest",
                        format!("sha-256=:{}:", STANDARD.encode(&digest)),
                    )
                    .header("Asset-Metadata", metadata.as_str())
                    .header("Content-Type", mime)
                    .body(Vec::new()),
                cancelled,
                wake,
            )
            .await?;
            attempts += 1;
            if response.status().as_u16() != 429 || attempts >= 5 {
                break response;
            }
            let delay =
                retry_after_delay(&response).unwrap_or_else(|| upload_parts::backoff(attempts));
            pause(delay, cancelled, wake).await?;
        };
        let response = accepted(response, &[201]).await?;
        protocol(&response)?;
        let id = resource_id(base, header(&response, "location")?)?;
        let initial = offset(&response, copy.bytes)?;
        if initial != (0, false) {
            return Err("source_upload_response_invalid".into());
        }
        *session = Some(UploadSession {
            signature: session_signature(saved, identity, copy, &id, binding)?,
            resource_id: id,
            stage_id: copy.id.clone(),
            binding: binding.clone(),
        });
        persist(session.as_ref().unwrap(), 0)?;
        initial
    };
    let path = format!(
        "api/assets/uploads/{}",
        session.as_ref().unwrap().resource_id
    );
    let mut finished = None;
    if let Some(max_parallel) = parallel {
        // Asked off the async threads, as everywhere else: on Windows it starts and ends the
        // system's runtime on the thread that asks. Tests leave the system out of it.
        let metered = !cfg!(test)
            && tauri::async_runtime::spawn_blocking(crate::resource_policy::sample)
                .await
                .is_ok_and(|status| status.unmetered == Some(false));
        // Never PATCH a resource once parts are in play; parts carry the same admission and signing.
        finished = put_parts(
            room,
            &request,
            &path,
            copy.bytes,
            file,
            session.as_ref().unwrap(),
            // Smaller parts, fewer at once, where the person allowed a metered connection.
            PartPolicy::new(
                match metered {
                    true => Network::Metered,
                    false => Network::Unmetered,
                },
                max_append,
                max_parallel,
            ),
            &mut persist,
            cancelled,
            wake,
            gate,
            skip_initial_parts_listing && !resumed && !complete && durable == 0,
        )
        .await?;
    } else if !complete {
        // An empty completion retries ingestion when all bytes were acknowledged before interruption.
        loop {
            check_cancel(cancelled)?;
            gate()?;
            let count = (copy.bytes - durable).min(chunk_size as u64) as usize;
            let file_clone = file.clone();
            let at = durable;
            let bytes = tauri::async_runtime::spawn_blocking(move || {
                let mut buf = vec![0u8; count];
                read_exact_at(&file_clone, &mut buf, at).map(|()| buf)
            })
            .await
            .map_err(|_| String::from("source_stage_changed"))?
            .map_err(|_| String::from("source_stage_changed"))?;
            let expected = durable + count as u64;
            // Persist admission before a send; a lost response or cancellation never refunds it.
            persist(session.as_ref().unwrap(), count as u64)?;
            let response = send_notified(
                request(Method::PATCH, &path)
                    .header("Upload-Draft-Interop-Version", "9")
                    .header("Content-Type", "application/partial-upload")
                    .header("Upload-Offset", durable)
                    .header(
                        "Upload-Complete",
                        if expected == copy.bytes { "?1" } else { "?0" },
                    )
                    .body(bytes),
                cancelled,
                wake,
            )
            .await?;
            let response = accepted(response, &[200, 202, 204]).await?;
            protocol(&response)?;
            let (ack, _) = offset(&response, copy.bytes)?;
            if ack != expected {
                return Err("source_upload_offset_invalid".into());
            }
            durable = ack;
            if durable == copy.bytes {
                break;
            }
        }
    }
    let response = match finished {
        Some(response) => response,
        None => {
            // Parallel uploads may finish in another request's hands; give ingestion a moment.
            let mut polls = if parallel.is_some() { 10 } else { 1 };
            loop {
                gate()?;
                polls -= 1;
                let response = match send_notified(
                    request(Method::GET, &format!("{path}/result")),
                    cancelled,
                    wake,
                )
                .await
                {
                    Ok(response) => response,
                    // Network errors spend the poll budget instead of failing the upload.
                    Err(error) if error == "source_upload_interrupted" && polls > 0 => {
                        pause(Duration::from_secs(1), cancelled, wake).await?;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let response = accepted(response, RESULT).await?;
                protocol(&response)?;
                if response.status().as_u16() == 200 {
                    break response;
                }
                if polls == 0 {
                    return Ok(UploadOutcome::Pending);
                }
                pause(Duration::from_secs(1), cancelled, wake).await?;
            }
        }
    };
    let result: ResultDto = transport::json(response).await?;
    // A nil id: the server has these bytes as a photo it does not show this session. Verification
    // decides whether they count as copied.
    if !(canonical_uuid(&result.id) || result.id == Uuid::nil().to_string())
        || result.sha256 != copy.sha256
        || !matches!(result.status.as_str(), "created" | "duplicate")
    {
        return Err("source_upload_receipt_invalid".into());
    }
    check_cancel(cancelled)?;
    Ok(UploadOutcome::Ingested {
        asset_id: result.id,
        duplicate: result.status == "duplicate",
    })
}

#[cfg(test)]
#[path = "copy_upload_tests.rs"]
pub(crate) mod tests;

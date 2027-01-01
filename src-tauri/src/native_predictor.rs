//! One scoped NAS job at a time; the owned qualified process is stopped whenever a failure may
//! have left inference running, and on every failure that is not confined to one task.
use crate::{
    ml_transport::{
        AcceptedQualification, ClaimedTask, DirectResultEnvelope, DirectTask, InputKind,
        WorkerFailure, WorkerTransport, MAX_V3_BINARY_RESULT, MAX_V3_RESULT_PAYLOAD,
    },
    native_runtime::{NativeSidecar, QualifiedRuntime},
    runtime_store::InstalledRuntime,
    transport,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{
    multipart::{Form, Part},
    Client,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::sync::{mpsc, watch, Notify};
use zeroize::Zeroizing;

struct BoundClient {
    client: Client,
    base: String,
    token: Zeroizing<String>,
    model_key: String,
    entries: Value,
    kind: String,
}
/// `now_ms`: the server's time (`WorkerTransport::now`), which stamped every deadline here.
fn execution_duration(task: &ClaimedTask, now_ms: i64) -> Result<Duration, String> {
    let parse = |value: &str| -> Result<i128, String> {
        OffsetDateTime::parse(value, &Rfc3339)
            .map(|date| date.unix_timestamp_nanos())
            .map_err(|_| "worker_deadline_invalid".into())
    };
    let now = i128::from(now_ms) * 1_000_000;
    let deadline = parse(&task.execution_deadline)?.min(parse(&task.qualification_expires_at)?);
    let lease = parse(&task.expires_at)?;
    let remaining = deadline - now;
    if lease <= now || lease > deadline || remaining <= 0 || remaining > 600_000_000_000 {
        return Err("worker_execution_deadline".into());
    }
    Ok(Duration::from_nanos(remaining as u64))
}
impl BoundClient {
    fn new(port: u16, token: String, spec: &Value) -> Result<Self, String> {
        if port < 1024 || !spec["entries"].is_object() {
            return Err("worker_model_binding_invalid".into());
        }
        let model_key = spec["modelKey"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or("worker_model_binding_invalid")?;
        let kind = spec["fixtureKind"]
            .as_str()
            .filter(|s| matches!(*s, "text" | "image"))
            .ok_or("worker_model_binding_invalid")?;
        Ok(Self {
            client: Client::builder()
                .tls_built_in_native_certs(false)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .pool_max_idle_per_host(8)
                .build()
                .map_err(|_| "runtime_client_failed")?,
            base: format!("http://127.0.0.1:{port}"),
            token: Zeroizing::new(token),
            model_key: model_key.into(),
            entries: spec["entries"].clone(),
            kind: kind.into(),
        })
    }
    async fn health(&self) -> Result<bool, String> {
        let mut response = self
            .client
            .get(format!("{}/ping", self.base))
            .bearer_auth(self.token.as_str())
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|_| "runtime_not_ready")?;
        let ready = response.status().is_success();
        let mut size = 0;
        while let Some(bytes) = response.chunk().await.map_err(|_| "runtime_not_ready")? {
            size += bytes.len();
            if size > 256 {
                return Err("runtime_health_invalid".into());
            }
        }
        Ok(ready)
    }
    async fn predict(
        &self,
        task: &ClaimedTask,
        input: &[u8],
        now_ms: i64,
    ) -> Result<Value, String> {
        let config: Value =
            serde_json::from_str(&task.config_json).map_err(|_| "worker_model_binding_invalid")?;
        if task.model_key != self.model_key
            || config != self.entries
            || task.config_json.len() > 65_536
            || format!("{:x}", Sha256::digest(task.config_json.as_bytes())) != task.config_sha256
            || !matches!(
                (&task.input_kind, self.kind.as_str()),
                (InputKind::Text, "text") | (InputKind::Image, "image")
            )
            || task.max_input_bytes > 16 * 1024 * 1024
        {
            return Err("worker_model_binding_invalid".into());
        }
        task.verify_input(input)?;
        let duration = execution_duration(task, now_ms)?;
        let form = Form::new().text("entries", task.config_json.clone());
        let form = match task.input_kind {
            InputKind::Text => form.text(
                "text",
                String::from_utf8(input.to_vec()).map_err(|_| "worker_text_invalid")?,
            ),
            InputKind::Image => form.part(
                "image",
                Part::bytes(input.to_vec())
                    .file_name("input")
                    .mime_str("application/octet-stream")
                    .map_err(|_| "worker_input_invalid")?,
            ),
        };
        let response = self
            .client
            .post(format!("{}/predict", self.base))
            .bearer_auth(self.token.as_str())
            // A backstop only: the task's own deadline (`race_prediction`) ends a slow
            // prediction first, so a healthy runtime that runs late is never taken for one
            // whose answer broke off.
            .timeout(duration + PREDICTION_TIMEOUT_SLACK)
            .multipart(form)
            .send()
            .await
            .map_err(|error| match error.is_timeout() {
                true => "worker_execution_deadline",
                false => "runtime_prediction_interrupted",
            })?;
        let value: Value = transport::json_limit(response, 4 * 1024 * 1024).await?;
        if !value.is_object() {
            return Err("runtime_prediction_invalid".into());
        }
        Ok(value)
    }
}
async fn cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow_and_update() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}
type WorkerStep<'a> = std::pin::Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;
async fn worker_jobs<T>(
    state: &mut T,
    mut execute: impl for<'a> FnMut(&'a mut T, watch::Receiver<bool>) -> WorkerStep<'a>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        let execution_cancel = cancel.clone();
        let completed = tokio::select! {
            biased;
            _ = cancelled(cancel) => return Err("worker_cancelled".into()),
            result = execute(state, execution_cancel) => result?,
        };
        if !completed {
            // A server may answer an empty long-poll immediately; do not spin against it.
            tokio::select! {
                biased;
                _ = cancelled(cancel) => return Err("worker_cancelled".into()),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
        }
    }
}
async fn race_prediction<T>(
    prediction: impl Future<Output = Result<T, String>>,
    lease: impl Future<Output = Result<(), String>>,
    cancel: &mut watch::Receiver<bool>,
    duration: Duration,
) -> Result<T, String> {
    tokio::pin!(prediction, lease);
    tokio::select! {
        biased;
        _ = cancelled(cancel) => Err("worker_cancelled".into()),
        _ = tokio::time::sleep(duration) => Err("worker_execution_deadline".into()),
        result = &mut lease => Err(result.err().unwrap_or_else(|| "worker_lease_lost".into())),
        result = &mut prediction => result,
    }
}

/// What one turn of the claim loop did.
#[derive(Debug, PartialEq)]
pub(crate) enum Step {
    Idle,
    Completed,
    /// One task was given up. The session and its qualifications stay good for the next claim.
    Dropped(String),
    /// Nothing was claimed: the server is failing or busy. Ask again after a pause.
    Busy(String),
}
/// The server counts this failed task against the model's grant: after three in a row for one
/// model from this computer (kept across sessions) it withdraws the model, and `claim` then
/// returns nothing for it. A handed-back lease, a refused input and a lease the server already ended
/// are not counted.
pub(crate) fn counts_against_grant(code: &str) -> bool {
    !lease_gone(code)
        && matches!(
            failure_report(code),
            WorkerFailure::InferenceFailed | WorkerFailure::ModelUnavailable
        )
}

/// Whether this dropped task may eventually cause the server to withdraw the model grant.
/// In addition to direct failure codes (`counts_against_grant`), repeated `cancelled` hand-backs
/// from an overloaded runtime (`runtime_prediction_overloaded`) count toward the server's cancel
/// budget and can withdraw the model after sustained overload; scheduling a re-offer ensures the
/// model recovers once the cooldown ends.
pub(crate) fn may_withdraw_grant(code: &str) -> bool {
    counts_against_grant(code) || code == "runtime_prediction_overloaded"
}

/// Per-model failure streak and cooldown tracker so one failing model cools down without stalling
/// healthy models in the same wave.
#[derive(Default)]
struct ModelFailureBackoff {
    entries: std::collections::HashMap<String, (u32, tokio::time::Instant)>,
}

impl ModelFailureBackoff {
    fn record_success(&mut self, model_key: &str) {
        self.entries.remove(model_key);
    }

    fn record_failure(&mut self, model_key: &str, now: tokio::time::Instant) {
        let (streak, until) = self.entries.entry(model_key.to_owned()).or_insert((0, now));
        *streak = streak.saturating_add(1);
        if *streak >= 3 {
            let backoff = Duration::from_secs(1u64 << streak.saturating_sub(3).min(4));
            *until = now + backoff;
        }
    }

    fn eligible_models(
        &self,
        model_keys: &[String],
        now: tokio::time::Instant,
    ) -> (Vec<String>, Option<Duration>) {
        let mut ready = Vec::with_capacity(model_keys.len());
        let mut min_wait: Option<Duration> = None;
        for key in model_keys {
            match self.entries.get(key) {
                Some((streak, until)) if *streak >= 3 && *until > now => {
                    let wait = until.duration_since(now);
                    min_wait = Some(min_wait.map_or(wait, |cur| cur.min(wait)));
                }
                _ => ready.push(key.clone()),
            }
        }
        (ready, min_wait)
    }
}
struct TaskFailure {
    code: String,
    /// The local model may still be running this input.
    inferring: bool,
}
/// Failures that end one task only.
fn task_scoped(code: &str) -> bool {
    matches!(
        code,
        "worker_result_refused"
            | "worker_result_invalid"
            | "worker_result_too_large"
            | "worker_lease_refused"
            | "worker_lease_lost"
            | "worker_lease_expired"
            | "worker_execution_deadline"
            | "worker_input_interrupted"
            | "worker_input_io_failed"
            | "worker_input_invalid"
            | "worker_input_too_large"
            | "worker_text_invalid"
            | "worker_runtime_options_invalid"
            | "runtime_prediction_refused"
            | "runtime_prediction_overloaded"
            | "runtime_model_unavailable" // A status with no name the worker knows (a 4xx this app has never heard of, a 5xx from a
                                          // busy server) while fetching, heartbeating or reporting one task says nothing about the
                                          // session or the next task. A bare 401 or 403 is about who is asking, not about one task.
    ) || (code.starts_with("server_http_")
        && !matches!(code, "server_http_401" | "server_http_403"))
}
/// The server (or something in front of it) is failing or busy: nothing was refused.
fn server_unavailable(code: &str) -> bool {
    code.starts_with("server_http_5") || matches!(code, "server_http_408" | "server_http_429")
}
/// What the server is told about a task given up (`fail`), as accurately as this side knows.
fn failure_report(code: &str) -> WorkerFailure {
    match code {
        // The lease is handed back unfinished: stop, pause, sign-out, quit, or a wait for power.
        // So is one a busy runtime did not take: nothing failed (FD-118).
        "worker_cancelled" | "runtime_prediction_overloaded" => WorkerFailure::Cancelled,
        "worker_runtime_options_invalid" => WorkerFailure::InvalidRuntimeOptions,
        "worker_input_invalid"
        | "worker_input_too_large"
        | "worker_text_invalid"
        | "runtime_prediction_refused" => WorkerFailure::InputInvalid,
        "runtime_process_stopped"
        | "runtime_prediction_interrupted"
        | "runtime_model_unavailable"
        | "runtime_not_ready" => WorkerFailure::ModelUnavailable,
        _ => WorkerFailure::InferenceFailed,
    }
}

/// Validate per-workload `runtimeOptions` against strict Protocol v3 bounds (`SPEC.md` §2.2.C).
/// Invalid options return `worker_runtime_options_invalid` -> `invalid-runtime-options` without
/// withdrawing model qualification.
pub(crate) fn validate_runtime_options(task: &DirectTask) -> Result<(), String> {
    let Some(options) = task.runtime_options.as_ref() else {
        return Ok(());
    };
    let invalid = || "worker_runtime_options_invalid".to_owned();
    let obj = options.as_object().ok_or_else(invalid)?;
    let workload = task.model_key.split_once(':').map(|(w, _)| w).unwrap_or("");

    let check_keys =
        |map: &serde_json::Map<String, Value>, allowed: &[&str]| -> Result<(), String> {
            if map.keys().any(|k| !allowed.contains(&k.as_str())) {
                return Err(invalid());
            }
            Ok(())
        };
    let check_score = |v: &Value| -> Result<(), String> {
        let score = v.as_f64().ok_or_else(invalid)?;
        if !score.is_finite() || !(0.1..=1.0).contains(&score) {
            return Err(invalid());
        }
        Ok(())
    };
    let check_unit = |v: &Value| -> Result<(), String> {
        let val = v.as_f64().ok_or_else(invalid)?;
        if !val.is_finite() || !(0.0..=1.0).contains(&val) {
            return Err(invalid());
        }
        Ok(())
    };
    let check_string_list = |v: &Value, max_items: usize, max_len: usize| -> Result<(), String> {
        let arr = v.as_array().ok_or_else(invalid)?;
        if arr.len() > max_items {
            return Err(invalid());
        }
        for item in arr {
            let s = item.as_str().ok_or_else(invalid)?;
            if s.is_empty()
                || s.len() > max_len
                || s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
            {
                return Err(invalid());
            }
        }
        Ok(())
    };
    let check_lang = |v: &Value, max_len: usize| -> Result<(), String> {
        let s = v.as_str().ok_or_else(invalid)?;
        if s.len() < 2
            || s.len() > max_len
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(invalid());
        }
        Ok(())
    };

    match workload {
        "ocr" => {
            check_keys(
                obj,
                &[
                    "detection",
                    "recognition",
                    "languageVariant",
                    "detectionMinScore",
                    "recognitionMinScore",
                    "minScore",
                    "maxResolution",
                    "scoreMode",
                ],
            )?;
            if let Some(det) = obj.get("detection") {
                let det = det.as_object().ok_or_else(invalid)?;
                check_keys(det, &["minScore", "maxResolution", "scoreMode"])?;
                if let Some(score) = det.get("minScore") {
                    check_score(score)?;
                }
                if let Some(res) = det.get("maxResolution") {
                    let px = res.as_u64().ok_or_else(invalid)?;
                    if !(512..=8192).contains(&px) {
                        return Err(invalid());
                    }
                }
                if let Some(mode) = det.get("scoreMode") {
                    let s = mode.as_str().ok_or_else(invalid)?;
                    if !matches!(s, "fast" | "slow") {
                        return Err(invalid());
                    }
                }
            }
            if let Some(rec) = obj.get("recognition") {
                let rec = rec.as_object().ok_or_else(invalid)?;
                check_keys(rec, &["minScore"])?;
                if let Some(score) = rec.get("minScore") {
                    check_score(score)?;
                }
            }
            if let Some(variant) = obj.get("languageVariant") {
                let s = variant.as_str().ok_or_else(invalid)?;
                if !matches!(s, "LATIN" | "EN" | "KOREAN" | "ESLAV" | "EL" | "TH") {
                    return Err(invalid());
                }
            }
            for key in ["detectionMinScore", "recognitionMinScore", "minScore"] {
                if let Some(score) = obj.get(key) {
                    check_score(score)?;
                }
            }
            if let Some(res) = obj.get("maxResolution") {
                let px = res.as_u64().ok_or_else(invalid)?;
                if !(512..=8192).contains(&px) {
                    return Err(invalid());
                }
            }
            if let Some(mode) = obj.get("scoreMode") {
                let s = mode.as_str().ok_or_else(invalid)?;
                if !matches!(s, "fast" | "slow") {
                    return Err(invalid());
                }
            }
        }
        "face" | "face-eye-score" => {
            check_keys(
                obj,
                &[
                    "detection",
                    "recognition",
                    "computeEyeScore",
                    "eyeScores",
                    "minScore",
                    "maxFaces",
                ],
            )?;
            if let Some(det) = obj.get("detection") {
                let det = det.as_object().ok_or_else(invalid)?;
                check_keys(det, &["minScore"])?;
                if let Some(score) = det.get("minScore") {
                    check_score(score)?;
                }
            }
            if let Some(rec) = obj.get("recognition") {
                let rec = rec.as_object().ok_or_else(invalid)?;
                check_keys(rec, &["eyeScores"])?;
                if let Some(eye) = rec.get("eyeScores") {
                    eye.as_bool().ok_or_else(invalid)?;
                }
            }
            if let Some(eye) = obj.get("computeEyeScore") {
                eye.as_bool().ok_or_else(invalid)?;
            }
            if let Some(eye) = obj.get("eyeScores") {
                eye.as_bool().ok_or_else(invalid)?;
            }
            if let Some(score) = obj.get("minScore") {
                check_score(score)?;
            }
            if let Some(mf) = obj.get("maxFaces") {
                let n = mf.as_u64().ok_or_else(invalid)?;
                if !(1..=256).contains(&n) {
                    return Err(invalid());
                }
            }
        }
        "description" | "video-moment-captions" | "assistant-plan" => {
            check_keys(
                obj,
                &[
                    "length",
                    "maxTokens",
                    "names",
                    "look",
                    "never",
                    "tags",
                    "maxTags",
                    "extra",
                    "template",
                    "nsfwContext",
                    "promptKind",
                ],
            )?;
            if let Some(length) = obj.get("length") {
                let s = length.as_str().ok_or_else(invalid)?;
                if !matches!(s, "short" | "medium" | "detailed") {
                    return Err(invalid());
                }
            }
            if let Some(max_tokens) = obj.get("maxTokens") {
                let n = max_tokens.as_u64().ok_or_else(invalid)?;
                if !(64..=1024).contains(&n) {
                    return Err(invalid());
                }
            }
            if let Some(names) = obj.get("names") {
                check_string_list(names, 64, 128)?;
            }
            if let Some(look) = obj.get("look") {
                check_string_list(look, 32, 128)?;
            }
            if let Some(never) = obj.get("never") {
                check_string_list(never, 32, 128)?;
            }
            if let Some(tags) = obj.get("tags") {
                tags.as_bool().ok_or_else(invalid)?;
            }
            if let Some(max_tags) = obj.get("maxTags") {
                let n = max_tags.as_u64().ok_or_else(invalid)?;
                if !matches!(n, 3 | 6 | 12) {
                    return Err(invalid());
                }
            }
            if let Some(extra) = obj.get("extra") {
                let s = extra.as_str().ok_or_else(invalid)?;
                if s.len() > 512 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            if let Some(template) = obj.get("template") {
                let s = template.as_str().ok_or_else(invalid)?;
                if s.len() > 2048 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            if let Some(nsfw) = obj.get("nsfwContext") {
                let nsfw = nsfw.as_object().ok_or_else(invalid)?;
                check_keys(nsfw, &["isNsfw"])?;
                if let Some(flag) = nsfw.get("isNsfw") {
                    flag.as_bool().ok_or_else(invalid)?;
                }
            }
            if let Some(kind) = obj.get("promptKind") {
                let s = kind.as_str().ok_or_else(invalid)?;
                if !matches!(s, "photo" | "video-moment") {
                    return Err(invalid());
                }
            }
        }
        "clip" => {
            check_keys(obj, &["language"])?;
            if let Some(lang) = obj.get("language") {
                let s = lang.as_str().ok_or_else(invalid)?;
                if s.len() > 64 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
        }
        "speech-transcribe" | "speech-translate" => {
            check_keys(
                obj,
                &[
                    "language",
                    "sourceLanguage",
                    "targetLanguage",
                    "timestamps",
                    "wordTimestamps",
                    "diarize",
                ],
            )?;
            for field in ["language", "sourceLanguage", "targetLanguage"] {
                if let Some(lang) = obj.get(field) {
                    check_lang(lang, 16)?;
                }
            }
            for flag in ["timestamps", "wordTimestamps", "diarize"] {
                if let Some(val) = obj.get(flag) {
                    val.as_bool().ok_or_else(invalid)?;
                }
            }
        }
        "animal-detect" | "animal-embed" | "nsfw-detection" | "subject-matte" => {
            check_keys(
                obj,
                &["detection", "minScore", "threshold", "maxDetections"],
            )?;
            if let Some(det) = obj.get("detection") {
                let det = det.as_object().ok_or_else(invalid)?;
                check_keys(det, &["minScore"])?;
                if let Some(score) = det.get("minScore") {
                    check_score(score)?;
                }
            }
            for key in ["minScore", "threshold"] {
                if let Some(score) = obj.get(key) {
                    check_score(score)?;
                }
            }
            if let Some(max_det) = obj.get("maxDetections") {
                let n = max_det.as_u64().ok_or_else(invalid)?;
                if !(1..=64).contains(&n) {
                    return Err(invalid());
                }
            }
        }
        "scan-split" => {
            check_keys(obj, &["minAreaRatio", "maxPages"])?;
            if let Some(ratio) = obj.get("minAreaRatio") {
                let r = ratio.as_f64().ok_or_else(invalid)?;
                if !r.is_finite() || !(0.01..=1.0).contains(&r) {
                    return Err(invalid());
                }
            }
            if let Some(pages) = obj.get("maxPages") {
                let n = pages.as_u64().ok_or_else(invalid)?;
                if !(1..=32).contains(&n) {
                    return Err(invalid());
                }
            }
        }
        "voice-cleanup" => {
            check_keys(obj, &["strength"])?;
            if let Some(strength) = obj.get("strength") {
                check_unit(strength)?;
            }
        }
        "music-gen" => {
            check_keys(
                obj,
                &[
                    "prompt",
                    "durationSeconds",
                    "duration",
                    "bpm",
                    "mood",
                    "seed",
                ],
            )?;
            if let Some(prompt) = obj.get("prompt") {
                let s = prompt.as_str().ok_or_else(invalid)?;
                if s.len() > 1000 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            for key in ["durationSeconds", "duration"] {
                if let Some(d) = obj.get(key) {
                    let secs = d.as_f64().ok_or_else(invalid)?;
                    if !secs.is_finite() || !(1.0..=300.0).contains(&secs) {
                        return Err(invalid());
                    }
                }
            }
            if let Some(bpm) = obj.get("bpm") {
                let n = bpm.as_u64().ok_or_else(invalid)?;
                if !(20..=300).contains(&n) {
                    return Err(invalid());
                }
            }
            if let Some(mood) = obj.get("mood") {
                let s = mood.as_str().ok_or_else(invalid)?;
                if s.is_empty() || s.len() > 64 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            if let Some(seed) = obj.get("seed") {
                let n = seed.as_u64().ok_or_else(invalid)?;
                if n > 2_147_483_647 {
                    return Err(invalid());
                }
            }
        }
        "restoration-faithful"
        | "restoration-creative"
        | "photo-repair"
        | "colourise"
        | "interpolation"
        | "generative-edit"
        | "semantic-mask"
        | "object-removal"
        | "inpaint" => {
            check_keys(
                obj,
                &[
                    "prompt",
                    "negativePrompt",
                    "strength",
                    "scale",
                    "targetFps",
                    "seed",
                ],
            )?;
            if let Some(prompt) = obj.get("prompt") {
                let s = prompt.as_str().ok_or_else(invalid)?;
                if s.len() > 1000 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            if let Some(neg) = obj.get("negativePrompt") {
                let s = neg.as_str().ok_or_else(invalid)?;
                if s.len() > 500 || s.bytes().any(|b| b == 0) {
                    return Err(invalid());
                }
            }
            if let Some(strength) = obj.get("strength") {
                check_unit(strength)?;
            }
            if let Some(scale) = obj.get("scale") {
                let s = scale.as_f64().ok_or_else(invalid)?;
                if !s.is_finite() || !(1.0..=8.0).contains(&s) {
                    return Err(invalid());
                }
            }
            if let Some(fps) = obj.get("targetFps") {
                let f = fps.as_f64().ok_or_else(invalid)?;
                if !f.is_finite() || !(12.0..=240.0).contains(&f) {
                    return Err(invalid());
                }
            }
            if let Some(seed) = obj.get("seed") {
                let n = seed.as_u64().ok_or_else(invalid)?;
                if n > 2_147_483_647 {
                    return Err(invalid());
                }
            }
        }
        _ => return Err(invalid()),
    }
    Ok(())
}
/// The server no longer honours this lease, or the credential behind it: it hears nothing more
/// about the task, neither a result nor a failure.
fn lease_gone(code: &str) -> bool {
    matches!(
        code,
        "worker_result_refused"
            | "worker_lease_refused"
            | "worker_lease_lost"
            | "worker_lease_expired"
            | "worker_session_rejected"
            | "worker_policy_changed"
    )
}
fn heartbeat_undelivered(code: &str) -> bool {
    matches!(
        code,
        "worker_request_interrupted"
            | "server_response_interrupted"
            | "server_http_408"
            | "server_http_429"
    ) || code.starts_with("server_http_5")
}
fn lease_expired(task: &ClaimedTask, now_ms: Result<i64, String>) -> bool {
    let expires = OffsetDateTime::parse(&task.expires_at, &Rfc3339)
        .map(|expires| expires.unix_timestamp_nanos() / 1_000_000);
    match (expires, now_ms) {
        (Ok(expires), Ok(now)) => expires <= i128::from(now),
        _ => true,
    }
}
const HEARTBEAT: Duration = Duration::from_secs(20);
const HEARTBEAT_RETRY: Duration = Duration::from_secs(5);
/// Renew the lease until the prediction ends. A heartbeat that could not be delivered is retried
/// while the last expiry the server granted is still ahead; a refusal ends the task at once.
async fn hold_lease<F: Future<Output = Result<bool, String>>>(
    mut heartbeat: impl FnMut() -> F,
    expired: impl Fn() -> bool,
    every: Duration,
    retry: Duration,
) -> Result<(), String> {
    loop {
        tokio::time::sleep(every).await;
        loop {
            match heartbeat().await {
                Ok(true) => break,
                Ok(false) => return Err("worker_lease_lost".into()),
                Err(code) if heartbeat_undelivered(&code) && !expired() => {
                    tokio::time::sleep(retry).await;
                }
                Err(code) if heartbeat_undelivered(&code) => return Err("worker_lease_lost".into()),
                Err(code) => return Err(code),
            }
        }
    }
}
/// How long a claim already sent may still be answered after a stop is asked for. A task the
/// server leased in that moment is handed straight back instead of being left to expire.
const CLAIM_GRACE: Duration = Duration::from_secs(2);
async fn next_task(
    transport: &WorkerTransport,
    qualifications: &[&AcceptedQualification],
    cancel: &mut watch::Receiver<bool>,
    slots: Option<u32>,
) -> Result<Result<(usize, ClaimedTask), Step>, String> {
    let claim = transport.claim_with(qualifications, slots, 20_000);
    tokio::pin!(claim);
    let claimed = tokio::select! {
        biased;
        _ = cancelled(cancel) => {
            if let Ok(Ok(Some((index, task)))) = tokio::time::timeout(CLAIM_GRACE, &mut claim).await {
                let _ = transport
                    .fail(&task, WorkerFailure::Cancelled, qualifications[index])
                    .await;
            }
            return Err("worker_cancelled".into());
        }
        _ = tokio::time::sleep(Duration::from_secs(30)) => Err("worker_execution_deadline".into()),
        result = &mut claim => result,
    };
    match claimed {
        Ok(Some(claimed)) => Ok(Ok(claimed)),
        Ok(None) => Ok(Err(Step::Idle)),
        // Nothing was claimed and nothing is wrong with this session: ask again after a pause.
        Err(code) if server_unavailable(&code) => Ok(Err(Step::Busy(code))),
        Err(code) => Err(code),
    }
}
/// What became of one claimed task, and which model it was for.
#[derive(Debug, PartialEq)]
pub(crate) struct TaskStep {
    /// The model key of the task; `None` when nothing was claimed.
    pub model: Option<String>,
    pub step: Step,
    /// The server acknowledged the failure report of a dropped task: only then has it counted
    /// the failure toward withdrawing the model.
    pub reported: bool,
    /// From the claim to the server hearing what became of it; `None` when nothing was claimed.
    pub took: Option<Duration>,
}
/// How the worker steers the pool of tasks in hand.
pub(crate) struct Pool<'a> {
    /// How many tasks may be in hand right now, where the server lets a desktop hold several
    /// leases. `None` is one task, claimed the way it always was.
    pub slots: &'a (dyn Fn() -> Option<u32> + Sync),
    /// Whether to go on claiming. When it says no, the tasks in hand are finished and the pool
    /// ends, so its owner can do what it must between tasks.
    pub keep_claiming: &'a (dyn Fn() -> bool + Sync),
    /// Stop the runtime process: the only task in hand was given up in the middle of its
    /// prediction, which is still running there.
    pub abandon: &'a (dyn Fn() + Sync),
}
/// Work on tasks side by side, each under its own lease with its own heartbeat, input, result
/// and failure, and ask for another as soon as one is done.
///
/// - With nothing in hand the claim waits for work, as one always did. With tasks in hand it
///   does not wait: signed requests go one at a time, and a held-open claim would keep their
///   heartbeats and results waiting. When the server has nothing more, it is asked again in a
///   second.
/// - `on_step` hears of each task as soon as it is settled, and answers how long to hold off
///   the next claim; `None` is "stop claiming".
/// - A failure that is not one task's alone ends the claiming; the other tasks in hand are
///   still settled, and the failure is returned when they are.
/// - The pool ends when nothing was there to claim, or nothing is in hand and claiming stopped.
pub(crate) async fn run_pool<F, P>(
    transport: &WorkerTransport,
    qualifications: &[&AcceptedQualification],
    cancel: &mut watch::Receiver<bool>,
    pool: &Pool<'_>,
    mut on_claim: impl FnMut(&ClaimedTask),
    mut on_step: impl FnMut(TaskStep) -> Option<Duration>,
    predict: F,
) -> Result<(), String>
where
    F: Fn(usize, ClaimedTask, Vec<u8>) -> P,
    P: Future<Output = Result<Value, String>>,
{
    use futures_util::{stream::FuturesUnordered, StreamExt};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let (in_hand, crash_reported) = (AtomicUsize::new(0), tokio::sync::Mutex::new(false));
    // The runtime was stopped under an abandoned prediction: nothing more is started on it.
    let stopped = AtomicBool::new(false);
    let (in_hand, crash_reported, stopped, predict) =
        (&in_hand, &crash_reported, &stopped, &predict);
    // One task in hand, from its input to the server hearing what became of it.
    let work = |index: usize, task: ClaimedTask, mut cancel: watch::Receiver<bool>| async move {
        let began = tokio::time::Instant::now();
        let qualification = qualifications[index];
        let run = |held, input| predict(index, held, input);
        let outcome = run_claimed(transport, &task, qualification, &mut cancel, run).await;
        // A prediction given up on is still running in the process. With this the only task
        // in hand, the process is stopped before the server is told, as it always was; one
        // task's late deadline must not end the others' work.
        // A refusal is the model's answer: nothing is left running, and the process serves on.
        let abandoned = outcome.as_ref().is_err_and(|failure| {
            failure.inferring && failure.code != "runtime_prediction_refused"
        });
        if abandoned && in_hand.load(Ordering::Acquire) == 1 {
            stopped.store(true, Ordering::Release);
            (pool.abandon)();
        }
        let step = settle(transport, &task, qualification, outcome, crash_reported).await;
        in_hand.fetch_sub(1, Ordering::AcqRel);
        (task.model_key, step, began.elapsed())
    };
    let mut running = FuturesUnordered::new();
    // A claim for more room, made while tasks are in hand. It is waited for alongside them:
    // it takes its turn among their requests, and they must go on being served meanwhile.
    let mut more = None;
    let mut claiming = true;
    let mut next_claim = tokio::time::Instant::now();
    // Claims for more room the server answered with nothing, in a row: each waits twice as
    // long as the one before, up to `REFILL_WAIT_MOST` seconds. A task that finishes asks
    // again at once, since that is when the server's answer is likeliest to change.
    let mut empty = 0u32;
    let mut fatal: Option<String> = None;
    loop {
        let slots = (pool.slots)();
        let room = slots.unwrap_or(1).saturating_sub(running.len() as u32);
        claiming &= fatal.is_none()
            && (pool.keep_claiming)()
            && !*cancel.borrow()
            && !stopped.load(Ordering::Acquire);
        let due = claiming && room > 0 && more.is_none();
        if due && tokio::time::Instant::now() >= next_claim {
            if running.is_empty() {
                // Nothing in hand: wait for work, as one always did.
                let room = slots.map(|_| room);
                match next_task(transport, qualifications, cancel, room).await? {
                    // The owner stopped wanting tasks while the claim waited (a pause).
                    Ok((index, task)) if !(pool.keep_claiming)() => {
                        let _ = transport
                            .fail(&task, WorkerFailure::Cancelled, qualifications[index])
                            .await;
                    }
                    Ok((index, task)) => {
                        on_claim(&task);
                        in_hand.fetch_add(1, Ordering::AcqRel);
                        running.push(work(index, task, cancel.clone()));
                    }
                    Err(step) => {
                        on_step(TaskStep {
                            model: None,
                            step,
                            reported: false,
                            took: None,
                        });
                        return Ok(());
                    }
                }
                continue;
            }
            more = Some(Box::pin(transport.claim_with(
                qualifications,
                Some(room),
                0,
            )));
        }
        // Nothing in hand and nothing asked for: done, unless the next claim is only being
        // held off after a dropped task, which is waited out here.
        if running.is_empty() && more.is_none() && !due {
            return fatal.map_or(Ok(()), Err);
        }
        let asked = more.is_some();
        let answer = async {
            match more.as_mut() {
                Some(claim) => claim.await,
                None => std::future::pending().await,
            }
        };
        let wait = async {
            match due {
                // In steps of a second, so a pause or a stop is seen while holding off.
                true => {
                    let step = tokio::time::Instant::now() + Duration::from_secs(1);
                    tokio::time::sleep_until(next_claim.min(step)).await
                }
                false => std::future::pending().await,
            }
        };
        tokio::select! {
            claimed = answer, if asked => {
                more = None;
                // A refused or failed claim for more just waits a second: the tasks in hand
                // say soon enough if something is wrong.
                match claimed.ok().flatten() {
                    // No longer wanted (a stop, a pause, a failure, the runtime stopped):
                    // straight back to the server, its input never fetched.
                    Some((index, task))
                        if !claiming
                            || fatal.is_some()
                            || *cancel.borrow()
                            || stopped.load(Ordering::Acquire)
                            || !(pool.keep_claiming)() =>
                    {
                        let _ = transport
                            .fail(&task, WorkerFailure::Cancelled, qualifications[index])
                            .await;
                    }
                    Some((index, task)) => {
                        empty = 0;
                        on_claim(&task);
                        in_hand.fetch_add(1, Ordering::AcqRel);
                        running.push(work(index, task, cancel.clone()));
                    }
                    None => {
                        next_claim = tokio::time::Instant::now() + refill_wait(empty);
                        empty += 1;
                    }
                }
            }
            Some((model, step, took)) = running.next(), if !running.is_empty() => match step {
                Ok((step, reported)) => {
                    let done = step == Step::Completed;
                    let now = tokio::time::Instant::now();
                    let took = Some(took);
                    match on_step(TaskStep { model: Some(model), step, reported, took }) {
                        // A place came free: ask for more now, whatever was being waited out.
                        Some(pause) if done => {
                            empty = 0;
                            next_claim = now + pause;
                        }
                        Some(pause) => next_claim = next_claim.max(now + pause),
                        None => claiming = false,
                    }
                }
                Err(code) => {
                    fatal.get_or_insert(code);
                }
            },
            _ = wait => {}
        }
    }
}
fn is_clip_text_task(model_key: &str, input_kind: &InputKind) -> bool {
    model_key.starts_with("clip:") && *input_kind == InputKind::Text
}

/// One claimed task, from its input to an acknowledged result.
async fn run_claimed<F, P>(
    transport: &WorkerTransport,
    task: &ClaimedTask,
    qualification: &AcceptedQualification,
    cancel: &mut watch::Receiver<bool>,
    predict: F,
) -> Result<(), TaskFailure>
where
    F: FnOnce(ClaimedTask, Vec<u8>) -> P,
    P: Future<Output = Result<Value, String>>,
{
    let idle = |code: String| TaskFailure {
        code,
        inferring: false,
    };
    let now = || transport.now();
    let duration = execution_duration(task, now().map_err(idle)?).map_err(idle)?;
    let lease = std::sync::Mutex::new(task.clone());
    // Whether the model has been given the input: only then is something still running in the
    // process when the task is given up.
    let predicting = std::sync::atomic::AtomicBool::new(false);
    // The lease is kept alive from the claim on, while the input is fetched as well: with
    // several tasks in hand on a slow link, an input can take longer than a lease lasts.
    let value = race_prediction(
        async {
            let held = lease.lock().unwrap().clone();
            let input = transport.input(&held, qualification).await?;
            predicting.store(true, std::sync::atomic::Ordering::Release);
            // Under the lease as the heartbeat last renewed it: a slow input can outlast
            // the expiry the claim came with.
            let held = lease.lock().unwrap().clone();
            let infer_guard = crate::workload_rates::start_inference(
                &held.model_key,
                is_clip_text_task(&held.model_key, &held.input_kind),
            );
            let result = predict(held, input).await;
            if result.is_ok() {
                infer_guard.complete();
            }
            result
        },
        hold_lease(
            || async {
                let mut next = lease.lock().unwrap().clone();
                let accepted = transport.heartbeat(&mut next, qualification).await?;
                if accepted {
                    *lease.lock().unwrap() = next;
                }
                Ok(accepted)
            },
            || lease_expired(&lease.lock().unwrap(), now()),
            HEARTBEAT,
            HEARTBEAT_RETRY,
        ),
        cancel,
        duration,
    )
    .await
    .map_err(|code| TaskFailure {
        code,
        inferring: predicting.load(std::sync::atomic::Ordering::Acquire),
    })?;
    // Report under the last lease the server granted; `complete` refuses one that has run out.
    let held = lease.lock().unwrap().clone();
    let accepted = race_prediction(
        transport.complete(&held, &value, qualification),
        std::future::pending(),
        cancel,
        Duration::from_secs(30),
    )
    .await
    .map_err(idle)?;
    if !accepted {
        return Err(idle("worker_result_refused".into()));
    }
    Ok(())
}
const CRASH_REPORT_RETRY: Duration = Duration::from_secs(1);
/// How long a claim for more room is held off, at most, while the server has nothing to give.
const REFILL_WAIT_MOST: u64 = 8;
/// The wait before the next claim for more room, after `empty` of them in a row were
/// answered with nothing: 1, 2, 4 and then 8 seconds.
pub(crate) fn refill_wait(empty: u32) -> Duration {
    Duration::from_secs((1u64 << empty.min(3)).min(REFILL_WAIT_MOST))
}
/// `crash_reported`: shared by the tasks in hand together. When the runtime process ends
/// under several of them, one is reported as `model-unavailable` and the rest are handed back
/// as `cancelled`: it was one failure of the runtime, and the server, which withdraws a model
/// after three failed tasks in a row, must count it as one.
async fn settle(
    transport: &WorkerTransport,
    task: &ClaimedTask,
    qualification: &AcceptedQualification,
    outcome: Result<(), TaskFailure>,
    crash_reported: &tokio::sync::Mutex<bool>,
) -> Result<(Step, bool), String> {
    let Err(failure) = outcome else {
        return Ok((Step::Completed, false));
    };
    let mut reported = false;
    if !lease_gone(&failure.code) {
        let mut report = failure_report(&failure.code);
        // The one report that stands for the whole crash goes first: the server takes the
        // hand-backs that follow a `model-unavailable` as part of that failure, and would
        // count one that came before it as a hand-back of its own. The others wait here
        // until it has been sent.
        let mut first = None;
        if matches!(report, WorkerFailure::ModelUnavailable) {
            let mut told = crash_reported.lock().await;
            match *told {
                true => report = WorkerFailure::Cancelled,
                false => {
                    *told = true;
                    first = Some(told);
                }
            }
        }
        let mut sent = transport.fail(task, report, qualification).await;
        // It must arrive, or the server counts the crash as nothing: it is sent once more,
        // and if that fails too, the next task still in hand carries it instead.
        if let Some(mut told) = first {
            if sent.is_err() {
                tokio::time::sleep(CRASH_REPORT_RETRY).await;
                sent = transport.fail(task, report, qualification).await;
                if sent.is_err() {
                    *told = false;
                }
            }
        }
        reported = sent == Ok(true);
    }
    if task_scoped(&failure.code) {
        Ok((Step::Dropped(failure.code), reported))
    } else {
        Err(failure.code)
    }
}
/// The claim loop's own steps with the local model replaced, for tests without a signed runtime.
#[cfg(test)]
pub(crate) async fn step_with<F, P>(
    transport: &WorkerTransport,
    qualifications: &[&AcceptedQualification],
    cancel: &mut watch::Receiver<bool>,
    predict: F,
) -> Result<Step, String>
where
    F: FnOnce(Vec<u8>) -> P,
    P: Future<Output = Result<Value, String>>,
{
    let (index, task) = match next_task(transport, qualifications, cancel, None).await? {
        Ok(claimed) => claimed,
        Err(step) => return Ok(step),
    };
    let run = |_, input| predict(input);
    let outcome = run_claimed(transport, &task, qualifications[index], cancel, run).await;
    let alone = tokio::sync::Mutex::new(false);
    let settled = settle(transport, &task, qualifications[index], outcome, &alone).await;
    settled.map(|(step, _)| step)
}
/// As the worker with room for `slots` tasks at once, with the local model replaced: works
/// until the server has nothing more, and returns what became of each task in the order they
/// were settled.
#[cfg(test)]
pub(crate) async fn pool_with<F, P>(
    transport: &WorkerTransport,
    qualifications: &[&AcceptedQualification],
    cancel: &mut watch::Receiver<bool>,
    slots: Option<u32>,
    predict: F,
) -> Result<Vec<Step>, String>
where
    F: Fn(Vec<u8>) -> P,
    P: Future<Output = Result<Value, String>>,
{
    let mut steps = Vec::new();
    let pool = Pool {
        slots: &|| slots,
        keep_claiming: &|| true,
        abandon: &|| {},
    };
    let heard = |task: TaskStep| {
        if task.model.is_some() {
            steps.push(task.step);
        }
        Some(Duration::ZERO)
    };
    let run = |_, _, input| predict(input);
    run_pool(transport, qualifications, cancel, &pool, |_| {}, heard, run).await?;
    Ok(steps)
}

/// How much longer than the task's deadline a prediction request itself may run.
const PREDICTION_TIMEOUT_SLACK: Duration = Duration::from_secs(5);

/// How long a serving process may take to answer its first health check. It answers only once
/// it has loaded every model it was given. Fifteen seconds stopped a healthy RTX 3060 and Ryzen
/// 3600X process mid-load every time, and each stop began the whole round of checks again. A
/// process that exits is still noticed at once, and a stop or pause still ends the wait.
const SERVING_LOAD_DEADLINE: Duration = Duration::from_secs(5 * 60);
const READY_DEADLINE: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    SERVING_LOAD_DEADLINE
};

pub struct NativePredictor {
    /// One process per runtime in use (the processor runtime, an accelerated one, or both).
    children: Vec<Lane>,
    roles: Vec<BoundRole>,
    /// The process that was not serving when `ready` last failed.
    failed: Option<usize>,
    /// Set true after the initial `/ping` succeeds so steady-state pools skip redundant health RTTs.
    ready_checked: bool,
}
struct Lane {
    child: NativeSidecar,
    manifest_sha256: String,
    /// Predictions its process accepts at once (`predictions_at_once`).
    at_once: usize,
}
/// How many predictions one runtime process takes at once.
///
/// - DirectML sessions are not thread-safe for concurrent `InferenceSession.run()` calls, so its
///   sidecar enforces `MACHINE_LEARNING_REQUEST_THREADS=1`.
/// - Direct-mode-capable runtime packs (`supports_direct_mode == true`) skip `MetalObserver` in
///   `native_runtime` and honor up to 16 request threads, but already-released direct packs set
///   uvicorn `limit_concurrency=16` — and uvicorn rejects with 503 once `len(connections) >= 16`
///   (including the incoming and any closing keep-alive sockets). Capping admission at 14 keeps
///   every lane strictly below that rejection threshold with headroom for keep-alive turnover.
/// - Older pre-direct packs set `uvicorn limit_concurrency=2`, and on CoreML the device observer
///   proves one call at a time and refuses a second (409). More tasks than this are still in hand
///   at once, fetching inputs and reporting results: only the prediction waits.
fn predictions_at_once(provider: &str, supports_direct_mode: bool, threads: u32) -> usize {
    if provider == "DmlExecutionProvider" {
        return 1;
    }
    if supports_direct_mode {
        return threads.clamp(1, 14) as usize;
    }
    if provider == "CoreMLExecutionProvider" {
        1
    } else {
        threads.clamp(1, 2) as usize
    }
}
struct BoundRole {
    client: BoundClient,
    qualification_id: String,
    lane: usize,
}
struct ActiveExecution<'a> {
    predictor: &'a mut NativePredictor,
    retain: bool,
}
impl Drop for ActiveExecution<'_> {
    fn drop(&mut self) {
        if !self.retain {
            let _ = self.predictor.stop();
        }
    }
}
impl NativePredictor {
    /// Own the process for a serial, cancellable association; errors require fresh orchestration.
    pub async fn run(
        self,
        transport: WorkerTransport,
        qualification: AcceptedQualification,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let mut state = (self, transport, qualification);
        let outcome = worker_jobs(
            &mut state,
            |state, mut execution_cancel| {
                Box::pin(async move {
                    state
                        .0
                        .execute_next(&state.1, &state.2, &mut execution_cancel)
                        .await
                })
            },
            &mut cancel,
        )
        .await;
        state.0.stop()?;
        outcome
    }
    pub fn start_many(
        installed: &InstalledRuntime,
        bindings: &[(&QualifiedRuntime, &AcceptedQualification)],
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<Self, String> {
        Self::start_lanes(&[(installed, port)], bindings, cache, private_root)
    }
    /// Start one process per runtime that has a binding; each binding runs on the runtime whose
    /// signed manifest it was qualified with. Roles keep the order of `bindings`.
    pub(crate) fn start_lanes(
        runtimes: &[(&InstalledRuntime, u16)],
        bindings: &[(&QualifiedRuntime, &AcceptedQualification)],
        cache: &Path,
        private_root: &Path,
    ) -> Result<Self, String> {
        let now = (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        Self::start_lanes_at(runtimes, bindings, cache, private_root, now, 1)
    }
    /// `now_ms`: the server's time (`WorkerTransport::now`), which stamped the qualifications.
    pub(crate) fn start_lanes_at(
        runtimes: &[(&InstalledRuntime, u16)],
        bindings: &[(&QualifiedRuntime, &AcceptedQualification)],
        cache: &Path,
        private_root: &Path,
        now_ms: i64,
        // How many tasks the worker runs at once: each process serves that many requests.
        threads: u32,
    ) -> Result<Self, String> {
        if !(1..=64).contains(&bindings.len()) {
            return Err("worker_model_binding_invalid".into());
        }
        let mut keys = std::collections::BTreeSet::new();
        for (qualified, accepted) in bindings {
            accepted.validate_runtime(qualified, now_ms)?;
            let spec: Value = serde_json::from_slice(qualified.specification())
                .map_err(|_| "worker_model_binding_invalid")?;
            if !keys.insert(
                spec["modelKey"]
                    .as_str()
                    .ok_or("worker_model_binding_invalid")?
                    .to_owned(),
            ) {
                return Err("worker_model_binding_invalid".into());
            }
        }
        if bindings.iter().any(|(qualified, _)| {
            runtimes
                .iter()
                .filter(|(runtime, _)| runtime.manifest_sha256() == qualified.manifest_sha256())
                .count()
                != 1
        }) {
            return Err("runtime_qualification_binding_invalid".into());
        }
        let mut children: Vec<(Lane, u16)> = Vec::new();
        for (installed, port) in runtimes {
            let proofs: Vec<_> = bindings
                .iter()
                .map(|(qualified, _)| *qualified)
                .filter(|qualified| qualified.manifest_sha256() == installed.manifest_sha256())
                .collect();
            if proofs.is_empty() {
                continue;
            }
            // A failure here drops (and so stops) the processes already started.
            let child = installed.start_bound_sidecar_threads(
                &proofs,
                cache,
                private_root,
                *port,
                threads,
            )?;
            children.push((
                Lane {
                    child,
                    manifest_sha256: installed.manifest_sha256().into(),
                    at_once: predictions_at_once(
                        installed.provider(),
                        installed.supports_direct_mode(),
                        threads,
                    ),
                },
                *port,
            ));
        }
        let roles = bindings
            .iter()
            .map(|(qualified, accepted)| {
                let spec: Value = serde_json::from_slice(qualified.specification())
                    .map_err(|_| "worker_model_binding_invalid")?;
                let lane = children
                    .iter()
                    .position(|(lane, _)| lane.manifest_sha256 == qualified.manifest_sha256())
                    .ok_or("runtime_qualification_binding_invalid")?;
                let (owner, port) = &children[lane];
                Ok(BoundRole {
                    client: BoundClient::new(*port, owner.child.authorization().into(), &spec)?,
                    qualification_id: accepted.id().into(),
                    lane,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self {
            children: children.into_iter().map(|(lane, _)| lane).collect(),
            roles,
            failed: None,
            ready_checked: false,
        })
    }
    /// Carry the loaded models on under newly accepted qualifications of the same models, in
    /// the order they were started with: the processes are bound to a model and its settings,
    /// not to the grant the server leases tasks under.
    pub(crate) fn rebind<'a>(
        &mut self,
        accepted: impl ExactSizeIterator<Item = &'a AcceptedQualification>,
    ) -> Result<(), String> {
        if accepted.len() != self.roles.len() {
            return Err("worker_predictor_qualification_changed".into());
        }
        for (role, accepted) in self.roles.iter_mut().zip(accepted) {
            role.qualification_id = accepted.id().into();
        }
        Ok(())
    }
    /// Stop every process; the first failure is reported after all were asked to stop.
    pub fn stop(&mut self) -> Result<(), String> {
        let mut result = Ok(());
        for lane in &mut self.children {
            let stopped = lane.child.stop();
            if result.is_ok() {
                result = stopped;
            }
        }
        result
    }
    pub(crate) fn is_running(&mut self) -> Result<bool, String> {
        for lane in &mut self.children {
            if !lane.child.is_running()? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Why a runtime process ended by itself, if one did (`NativeSidecar::exit_report`).
    pub(crate) fn exit_report(&mut self) -> Option<String> {
        self.children
            .iter_mut()
            .find_map(|lane| lane.child.exit_report())
    }
    /// The signed manifest of the runtime whose process was not serving when work last failed
    /// to start: a provider that did not initialise.
    pub(crate) fn failed_lane(&self) -> Option<&str> {
        self.failed
            .map(|index| self.children[index].manifest_sha256.as_str())
    }
    /// A lane is blamed (`failed_lane`) only when it is the reason this returned a startup
    /// failure: its process had stopped, or it was still not serving at the deadline. A wait
    /// that is cancelled or dropped while a lane is merely loading blames nothing.
    async fn ready(&mut self, cancel: &mut watch::Receiver<bool>) -> Result<(), String> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const NONE: usize = usize::MAX;
        self.failed = None;
        let waiting = AtomicUsize::new(NONE);
        let (children, roles) = (&mut self.children, &self.roles);
        let wait = async {
            loop {
                let mut unready = NONE;
                for (index, lane) in children.iter_mut().enumerate() {
                    let role = roles.iter().find(|role| role.lane == index);
                    if !lane.child.is_running()? {
                        waiting.store(index, Ordering::Release);
                        return Err("runtime_process_stopped".into());
                    }
                    if let Some(role) = role {
                        // Named before the check: the deadline can fall while it is pending.
                        waiting.store(index, Ordering::Release);
                        if !role.client.health().await.unwrap_or(false) {
                            unready = index;
                            break;
                        }
                    }
                }
                waiting.store(unready, Ordering::Release);
                if unready == NONE {
                    // Recheck liveness across every lane after all `/ping` checks succeed so a
                    // lane that exited while a sibling ping was pending is caught and blamed.
                    for (index, lane) in children.iter_mut().enumerate() {
                        waiting.store(index, Ordering::Release);
                        if !lane.child.is_running()? {
                            return Err("runtime_process_stopped".into());
                        }
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let result = race_prediction(wait, std::future::pending(), cancel, READY_DEADLINE).await;
        if matches!(
            result.as_ref().map_err(String::as_str),
            Err("runtime_process_stopped" | "worker_execution_deadline")
        ) {
            self.failed = Some(waiting.load(Ordering::Acquire)).filter(|index| *index != NONE);
        }
        // The process started and never answered its health check: that is the runtime not
        // being ready, which the worker counts and backs off from, not a task that ran late.
        result.map_err(|code| match code.as_str() {
            "worker_execution_deadline" => "runtime_not_ready".into(),
            _ => code,
        })
    }
    /// After a failed prediction: a lane whose process is gone crashed while inferring (a
    /// cancelled or refused prediction leaves it running), so the caller can stop using it.
    fn blame_exited(&mut self, lane: usize) {
        if !self.children[lane].child.is_running().unwrap_or(false) {
            self.failed = Some(lane);
        }
    }
    /// Execute one admitted job; empty NAS model grants cannot claim work.
    pub async fn execute_next(
        &mut self,
        transport: &WorkerTransport,
        qualification: &AcceptedQualification,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<bool, String> {
        self.execute_next_many(transport, &[qualification], cancel)
            .await
    }
    pub async fn execute_next_many(
        &mut self,
        transport: &WorkerTransport,
        qualifications: &[&AcceptedQualification],
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<bool, String> {
        // One task, then back to this owner.
        let claimed = std::sync::atomic::AtomicBool::new(false);
        let mut done = None;
        let pool = Pool {
            slots: &|| None,
            keep_claiming: &|| !claimed.load(std::sync::atomic::Ordering::Acquire),
            abandon: &|| {},
        };
        let on_claim = |_: &str| claimed.store(true, std::sync::atomic::Ordering::Release);
        let on_step = |task: TaskStep| {
            done = Some(task.step);
            None
        };
        self.work(transport, qualifications, cancel, &pool, on_claim, on_step)
            .await?;
        match done {
            Some(Step::Completed) => Ok(true),
            Some(Step::Idle) | None => Ok(false),
            // This owner has no way to carry on after a dropped task: it ends with the error.
            Some(Step::Dropped(code) | Step::Busy(code)) => {
                self.stop()?;
                Err(code)
            }
        }
    }
    /// Work on tasks until the pool ends (`run_pool`). An error stops the runtime processes.
    pub(crate) async fn work(
        &mut self,
        transport: &WorkerTransport,
        qualifications: &[&AcceptedQualification],
        cancel: &mut watch::Receiver<bool>,
        pool: &Pool<'_>,
        on_claim: impl FnMut(&str),
        on_step: impl FnMut(TaskStep) -> Option<Duration>,
    ) -> Result<(), String> {
        let mut active = ActiveExecution {
            predictor: self,
            retain: false,
        };
        let outcome = active
            .predictor
            .execute(transport, qualifications, cancel, pool, on_claim, on_step)
            .await;
        if outcome.is_err() {
            active.predictor.stop()?;
        }
        active.retain = true;
        outcome
    }
    async fn execute(
        &mut self,
        transport: &WorkerTransport,
        qualifications: &[&AcceptedQualification],
        cancel: &mut watch::Receiver<bool>,
        pool: &Pool<'_>,
        mut on_claim: impl FnMut(&str),
        on_step: impl FnMut(TaskStep) -> Option<Duration>,
    ) -> Result<(), String> {
        if self.roles.len() != qualifications.len()
            || self
                .roles
                .iter()
                .zip(qualifications)
                .any(|(role, accepted)| role.qualification_id != accepted.id())
        {
            return Err("worker_predictor_qualification_changed".into());
        }
        use std::sync::atomic::Ordering;
        if self.ready_checked {
            for (index, lane) in self.children.iter_mut().enumerate() {
                match lane.child.is_running() {
                    Ok(true) => {}
                    Ok(false) => {
                        self.ready_checked = false;
                        self.failed = Some(index);
                        return Err("runtime_process_stopped".into());
                    }
                    Err(err) => {
                        self.ready_checked = false;
                        self.failed = Some(index);
                        return Err(err);
                    }
                }
            }
        } else {
            self.ready(cancel).await?;
            self.ready_checked = true;
        }
        let roles = &self.roles;
        // Each process's turns: a prediction waits for one rather than being refused.
        let turns: Vec<_> = self
            .children
            .iter()
            .map(|lane| tokio::sync::Semaphore::new(lane.at_once))
            .collect();
        let turns = &turns;
        // Shared by the tasks in hand: each checks its own process after its prediction.
        let children = std::sync::Mutex::new(&mut self.children);
        // Set when this owner stops the processes itself: that is not a process to blame.
        let stopped_here = std::sync::atomic::AtomicBool::new(false);
        // The lane whose process ended, or whose answer broke off, under a prediction. With
        // one task in hand this owner stops every process next (`abandon`), so it has to be
        // noted before.
        const NONE: usize = usize::MAX;
        let exited = std::sync::atomic::AtomicUsize::new(NONE);
        let exited = &exited;
        let abandon = || {
            stopped_here.store(true, Ordering::Release);
            for (index, lane) in children.lock().unwrap().iter_mut().enumerate() {
                // Already gone before this owner stops it (a deadline can win the race with
                // the broken connection, and then nothing else has looked): it ended by itself.
                if !lane.child.is_running().unwrap_or(true) {
                    let _ =
                        exited.compare_exchange(NONE, index, Ordering::AcqRel, Ordering::Acquire);
                }
                let _ = lane.child.stop();
            }
        };
        let pool = Pool {
            slots: pool.slots,
            keep_claiming: pool.keep_claiming,
            abandon: &abandon,
        };
        let outcome = run_pool(
            transport,
            qualifications,
            cancel,
            &pool,
            |task| {
                if let Some((workload, _)) = task.model_key.split_once(':') {
                    on_claim(workload);
                }
            },
            on_step,
            |index, task, input| {
                let (role, children) = (&roles[index], &children);
                async move {
                    let running = || children.lock().unwrap()[role.lane].child.is_running();
                    let _turn = turns[role.lane]
                        .acquire()
                        .await
                        .map_err(|_| "runtime_not_ready")?;
                    let answer = role.client.predict(&task, &input, transport.now()?).await;
                    let value = match answer {
                        Ok(value) => value,
                        // The local model refused this one input; the process itself is still serving.
                        Err(code) if code.starts_with("server_http_") => {
                            return Err("runtime_prediction_refused".into())
                        }
                        // Its answer broke off, before or after the first line: this runtime
                        // stopped answering, whether its process is already gone or still
                        // lingers. It is the one that failed, and it is reported as a crash.
                        Err(code)
                            if matches!(
                                code.as_str(),
                                "runtime_prediction_interrupted" | "server_response_interrupted"
                            ) =>
                        {
                            exited.store(role.lane, Ordering::Release);
                            return Err("runtime_prediction_interrupted".into());
                        }
                        Err(code) => return Err(code),
                    };
                    if !running()? {
                        exited.store(role.lane, Ordering::Release);
                        return Err("runtime_process_stopped".into());
                    }
                    Ok(value)
                }
            },
        )
        .await;
        if outcome.is_err() {
            self.ready_checked = false;
        }
        // The runtime seen to fail under a prediction is blamed. Otherwise a process that is
        // gone without this owner having stopped it ended by itself.
        if let Some(lane) = Some(exited.load(Ordering::Acquire)).filter(|lane| *lane != NONE) {
            self.failed = Some(lane);
            self.ready_checked = false;
        } else if !stopped_here.load(Ordering::Acquire) {
            for lane in 0..self.children.len() {
                self.blame_exited(lane);
            }
        }
        outcome
    }
}

/// Maximum total time spent handing back cancelled direct tasks on shutdown/sign-out.
const HAND_BACK_GRACE: Duration = Duration::from_secs(3);

/// Compute the remaining execution budget for a direct task against the server-corrected clock.
/// Immediately returns `Err("worker_execution_deadline")` if already expired instead of sending
/// an expired task to the sidecar.
fn direct_execution_duration(task: &DirectTask, now_ms: i64) -> Result<Duration, String> {
    let parse = |value: &str| -> Result<i128, String> {
        OffsetDateTime::parse(value, &Rfc3339)
            .map(|date| date.unix_timestamp_nanos())
            .map_err(|_| "worker_deadline_invalid".into())
    };
    let now = i128::from(now_ms) * 1_000_000;
    let mut deadline = parse(&task.execution_deadline)?;
    if let Some(qual_expires) = task.qualification_expires_at.as_deref() {
        deadline = deadline.min(parse(qual_expires)?);
    }
    let remaining = deadline - now;
    if remaining <= 0 {
        return Err("worker_execution_deadline".into());
    }
    Ok(Duration::from_nanos(
        (remaining as u64).min(600_000_000_000),
    ))
}

async fn wait_stop(
    cancel: &mut watch::Receiver<bool>,
    stop_flag: &AtomicBool,
    stop_notify: &Notify,
) {
    loop {
        let notified = stop_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if *cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire) {
            return;
        }
        tokio::select! {
            _ = cancel.changed() => {}
            _ = &mut notified => {}
        }
    }
}

async fn wait_stop_or_pause(
    cancel: &mut watch::Receiver<bool>,
    stop_claiming: &mut watch::Receiver<bool>,
    stop_flag: &AtomicBool,
    stop_notify: &Notify,
) {
    tokio::select! {
        biased;
        _ = wait_stop(cancel, stop_flag, stop_notify) => {}
        _ = cancelled(stop_claiming) => {}
    }
}

/// Result validation failures caught locally before any HTTP request is sent to the server.
fn local_result_rejected(code: &str) -> bool {
    matches!(code, "worker_result_invalid" | "worker_result_too_large")
}

async fn bounded_fail_direct(
    transport: &WorkerTransport,
    task: &DirectTask,
    code: WorkerFailure,
    deadline: Option<tokio::time::Instant>,
) -> Result<bool, String> {
    match deadline {
        None => tokio::time::timeout(Duration::from_secs(5), transport.fail_direct(task, code))
            .await
            .unwrap_or_else(|_| Err("worker_request_interrupted".to_owned())),
        Some(deadline) => {
            if tokio::time::Instant::now() < deadline {
                tokio::time::timeout_at(deadline, transport.fail_direct(task, code))
                    .await
                    .unwrap_or_else(|_| Err("worker_cancelled".to_owned()))
            } else {
                Err("worker_cancelled".to_owned())
            }
        }
    }
}

fn resolve_contained_artifact(
    path_str: &str,
    allowed_root: Option<&Path>,
) -> Result<std::path::PathBuf, String> {
    let root = allowed_root.ok_or_else(|| "worker_result_invalid".to_owned())?;
    let raw = Path::new(path_str);
    let meta = std::fs::symlink_metadata(raw).map_err(|_| "worker_result_invalid".to_owned())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("worker_result_invalid".into());
    }
    let canon_root = std::fs::canonicalize(root).map_err(|_| "worker_result_invalid".to_owned())?;
    let canon_file = std::fs::canonicalize(raw).map_err(|_| "worker_result_invalid".to_owned())?;
    if !canon_file.starts_with(&canon_root) {
        return Err("worker_result_invalid".into());
    }
    Ok(canon_file)
}

fn own_contained_artifact(
    value: &Value,
    allowed_root: Option<&Path>,
) -> Result<TempGrantGuard, String> {
    let kind = value.get("resultKind").and_then(Value::as_str);
    if kind == Some("artifact-upload") {
        if let Some(artifact_val) = value.get("artifactFile") {
            let path_str = artifact_val
                .as_str()
                .ok_or_else(|| "worker_result_invalid".to_owned())?;
            return Ok(TempGrantGuard(Some(resolve_contained_artifact(
                path_str,
                allowed_root,
            )?)));
        }
    }
    Ok(TempGrantGuard(None))
}

#[allow(clippy::too_many_arguments)]
async fn complete_with_grace(
    transport: &WorkerTransport,
    task: &DirectTask,
    value: &Value,
    allowed_artifact_root: Option<&Path>,
    cancel: &mut watch::Receiver<bool>,
    stop_flag: &AtomicBool,
    stop_notify: &Notify,
    cleanup_deadline: &OnceLock<tokio::time::Instant>,
    already_stopping: bool,
) -> Result<bool, String> {
    let shared_deadline =
        || *cleanup_deadline.get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);

    let kind = value.get("resultKind").and_then(Value::as_str);
    let _artifact_guard = own_contained_artifact(value, allowed_artifact_root)?;

    let submit_fut = async {
        match kind {
            Some("binary-base64") => {
                let encoded = value
                    .get("resultBase64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "worker_result_invalid".to_owned())?;
                let bytes = STANDARD
                    .decode(encoded)
                    .map_err(|_| "worker_result_invalid".to_owned())?;
                if bytes.len() > MAX_V3_BINARY_RESULT {
                    let ack = transport
                        .upload_task_artifact(&task.id, 0, None, &bytes)
                        .await?;
                    return transport
                        .complete_direct_envelope(
                            task,
                            &DirectResultEnvelope::ArtifactUpload {
                                artifact_id: &ack.artifact_id,
                                sha256: &ack.sha256,
                                bytes: ack.bytes,
                                mime_type: value.get("mimeType").and_then(Value::as_str),
                                metadata: value.get("metadata"),
                            },
                        )
                        .await;
                }
                transport
                    .complete_direct_envelope(
                        task,
                        &DirectResultEnvelope::BinaryBase64 {
                            bytes: &bytes,
                            mime_type: value.get("mimeType").and_then(Value::as_str),
                            metadata: value.get("metadata"),
                        },
                    )
                    .await
            }
            Some("artifact-upload") => {
                if let Some(ref artifact_path) = _artifact_guard.0 {
                    let ack = transport
                        .upload_task_artifact_file(&task.id, artifact_path)
                        .await?;
                    return transport
                        .complete_direct_envelope(
                            task,
                            &DirectResultEnvelope::ArtifactUpload {
                                artifact_id: &ack.artifact_id,
                                sha256: &ack.sha256,
                                bytes: ack.bytes,
                                mime_type: value.get("mimeType").and_then(Value::as_str),
                                metadata: value.get("metadata"),
                            },
                        )
                        .await;
                }
                let encoded = value
                    .get("resultBase64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "worker_result_invalid".to_owned())?;
                let bytes = STANDARD
                    .decode(encoded)
                    .map_err(|_| "worker_result_invalid".to_owned())?;
                let ack = transport
                    .upload_task_artifact(&task.id, 0, None, &bytes)
                    .await?;
                transport
                    .complete_direct_envelope(
                        task,
                        &DirectResultEnvelope::ArtifactUpload {
                            artifact_id: &ack.artifact_id,
                            sha256: &ack.sha256,
                            bytes: ack.bytes,
                            mime_type: value.get("mimeType").and_then(Value::as_str),
                            metadata: value.get("metadata"),
                        },
                    )
                    .await
            }
            _ => transport.complete_direct(task, value).await,
        }
    };
    tokio::pin!(submit_fut);
    if already_stopping || *cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire) {
        let limit = shared_deadline();
        return if tokio::time::Instant::now() < limit {
            tokio::time::timeout_at(limit, &mut submit_fut)
                .await
                .unwrap_or_else(|_| Err("worker_cancelled".to_owned()))
        } else {
            Err("worker_cancelled".to_owned())
        };
    }
    tokio::select! {
        biased;
        res = &mut submit_fut => res,
        _ = wait_stop(cancel, stop_flag, stop_notify) => {
            let limit = shared_deadline();
            if tokio::time::Instant::now() < limit {
                tokio::time::timeout_at(limit, &mut submit_fut)
                    .await
                    .unwrap_or_else(|_| Err("worker_cancelled".to_owned()))
            } else {
                Err("worker_cancelled".to_owned())
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fail_with_grace(
    transport: &WorkerTransport,
    task: &DirectTask,
    code: WorkerFailure,
    cancel: &mut watch::Receiver<bool>,
    stop_flag: &AtomicBool,
    stop_notify: &Notify,
    cleanup_deadline: &OnceLock<tokio::time::Instant>,
    already_stopping: bool,
) -> Result<bool, String> {
    let shared_deadline =
        || *cleanup_deadline.get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
    if already_stopping || *cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire) {
        return bounded_fail_direct(transport, task, code, Some(shared_deadline())).await;
    }
    let fail = transport.fail_direct(task, code);
    tokio::pin!(fail);
    tokio::select! {
        biased;
        res = &mut fail => res,
        _ = tokio::time::sleep(Duration::from_secs(5)) => Err("worker_request_interrupted".to_owned()),
        _ = wait_stop(cancel, stop_flag, stop_notify) => {
            let limit = shared_deadline();
            if tokio::time::Instant::now() < limit {
                tokio::time::timeout_at(limit, &mut fail)
                    .await
                    .unwrap_or_else(|_| Err("worker_cancelled".to_owned()))
            } else {
                Err("worker_cancelled".to_owned())
            }
        }
    }
}

/// Per-task lease keeper started immediately on claim: heartbeats across download, queueing, and
/// inference, retrying transient failures while the lease is still valid and signalling
/// immediate cancellation if the server refuses or loses the lease.
struct DirectLease {
    lost: watch::Receiver<Option<String>>,
    handle: tokio::task::JoinHandle<()>,
}
impl DirectLease {
    fn start(transport: Arc<WorkerTransport>, mut task: DirectTask) -> Self {
        let (lost_tx, lost_rx) = watch::channel(None);
        let handle = tokio::spawn(async move {
            let expired = |task: &DirectTask| -> bool {
                let expires = OffsetDateTime::parse(&task.expires_at, &Rfc3339)
                    .map(|v| v.unix_timestamp_nanos() / 1_000_000);
                match (expires, transport.now()) {
                    (Ok(expires), Ok(now)) => expires <= i128::from(now),
                    _ => true,
                }
            };
            let next_sleep = |task: &DirectTask| -> Duration {
                let remaining_ms = OffsetDateTime::parse(&task.expires_at, &Rfc3339)
                    .ok()
                    .and_then(|v| {
                        transport
                            .now()
                            .ok()
                            .map(|now| (v.unix_timestamp_nanos() / 1_000_000) - i128::from(now))
                    });
                match remaining_ms {
                    Some(ms) if ms > 0 => {
                        let half = (ms as u64 / 2).clamp(1_000, HEARTBEAT.as_millis() as u64);
                        Duration::from_millis(half)
                    }
                    _ => HEARTBEAT,
                }
            };
            loop {
                tokio::time::sleep(next_sleep(&task)).await;
                loop {
                    match transport.heartbeat_direct(&mut task).await {
                        Ok(true) => break,
                        Ok(false) => {
                            let _ = lost_tx.send(Some("worker_lease_lost".to_owned()));
                            return;
                        }
                        Err(code) if heartbeat_undelivered(&code) && !expired(&task) => {
                            tokio::time::sleep(HEARTBEAT_RETRY).await;
                        }
                        Err(code) if heartbeat_undelivered(&code) => {
                            let _ = lost_tx.send(Some("worker_lease_lost".to_owned()));
                            return;
                        }
                        Err(code) => {
                            let _ = lost_tx.send(Some(code));
                            return;
                        }
                    }
                }
            }
        });
        Self {
            lost: lost_rx,
            handle,
        }
    }
    fn loss(&self) -> Option<String> {
        self.lost.borrow().clone()
    }
    async fn wait_lost(&mut self) -> String {
        loop {
            if let Some(code) = self.lost.borrow_and_update().clone() {
                return code;
            }
            if self.lost.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}
impl Drop for DirectLease {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct TempGrantGuard(Option<std::path::PathBuf>);
impl Drop for TempGrantGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct TempGrantDirGuard(std::path::PathBuf);
impl Drop for TempGrantDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct LaneItem {
    task: DirectTask,
    lease: DirectLease,
    input: Vec<u8>,
    temp_file: Option<Arc<TempGrantGuard>>,
    began: Instant,
}

struct LaneOutcome {
    lane_index: usize,
    task: DirectTask,
    lease: Option<DirectLease>,
    began: Instant,
    outcome: Result<Value, String>,
}

/// The same face task without eye scores, when it asks for them.
fn without_eye_scores(task: &DirectTask) -> Option<DirectTask> {
    if !task.model_key.starts_with("face:") {
        return None;
    }
    let mut plain = task.clone();
    let options = plain.runtime_options.as_mut()?.as_object_mut()?;
    let mut asked = false;
    for name in ["computeEyeScore", "eyeScores"] {
        asked |= options.remove(name) == Some(Value::Bool(true));
    }
    if let Some(recognition) = options
        .get_mut("recognition")
        .and_then(Value::as_object_mut)
    {
        asked |= recognition.remove("eyeScores") == Some(Value::Bool(true));
    }
    asked.then_some(plain)
}
/// Why the local runtime answered 503: every slot is taken (its own `ml_worker_busy`, or its web
/// server's plain text), or it names a model it cannot load.
async fn unavailable_reason(mut response: reqwest::Response) -> &'static str {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        body.extend_from_slice(&chunk);
        if body.len() > 4096 {
            break;
        }
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(value)
            if value["detail"]
                .as_str()
                .is_some_and(|why| why != "ml_worker_busy") =>
        {
            "runtime_model_unavailable"
        }
        _ => "runtime_prediction_overloaded",
    }
}

/// Persistent keep-alive HTTP client bound to one local sidecar process lane.
#[derive(Clone)]
struct DirectLaneClient {
    client: Client,
    base: String,
    token: Arc<Zeroizing<String>>,
}
impl DirectLaneClient {
    fn new(port: u16, token: String) -> Result<Self, String> {
        Ok(Self {
            client: Client::builder()
                .tls_built_in_native_certs(false)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .pool_max_idle_per_host(14)
                .build()
                .map_err(|_| "runtime_client_failed")?,
            base: format!("http://127.0.0.1:{port}"),
            token: Arc::new(Zeroizing::new(token)),
        })
    }
    async fn health(&self) -> Result<bool, String> {
        let mut response = self
            .client
            .get(format!("{}/ping", self.base))
            .bearer_auth(self.token.as_str())
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .map_err(|_| "runtime_not_ready")?;
        let ready = response.status().is_success();
        let mut size = 0;
        while let Some(bytes) = response.chunk().await.map_err(|_| "runtime_not_ready")? {
            size += bytes.len();
            if size > 256 {
                return Err("runtime_health_invalid".into());
            }
        }
        Ok(ready)
    }
    /// FD-118: eye scores are an extra on a face task. Without their model the faces are still
    /// found: the task is run again without them, and the server scores the eyes separately.
    async fn predict(
        &self,
        task: &DirectTask,
        input: Vec<u8>,
        duration: Duration,
    ) -> Result<Value, String> {
        let Some(plain) = without_eye_scores(task) else {
            return self.predict_once(task, input, duration).await;
        };
        let began = Instant::now();
        match self.predict_once(task, input.clone(), duration).await {
            Err(code) if code == "runtime_model_unavailable" => {
                let left = duration.saturating_sub(began.elapsed());
                self.predict_once(&plain, input, left).await
            }
            result => result,
        }
    }
    async fn predict_once(
        &self,
        task: &DirectTask,
        input: Vec<u8>,
        duration: Duration,
    ) -> Result<Value, String> {
        let mut form = Form::new().text("entries", task.pure_config_json());
        if let Some(opts) = &task.runtime_options {
            let serialized = serde_json::to_string(opts)
                .map_err(|_| "worker_runtime_options_invalid".to_owned())?;
            form = form.text("runtimeOptions", serialized);
        }
        let form = match task.input_kind {
            // The input is then a note of where the file was saved, in a field of its own: text a person
            // wrote must never be able to name a file for the runtime to read.
            _ if task.saved_input().is_some() => form.text(
                "mediaGrant",
                String::from_utf8(input).map_err(|_| "worker_input_invalid")?,
            ),
            InputKind::Text => form.text(
                "text",
                String::from_utf8(input).map_err(|_| "worker_text_invalid")?,
            ),
            InputKind::Image => form.part(
                "image",
                Part::bytes(input)
                    .file_name("input")
                    .mime_str("application/octet-stream")
                    .map_err(|_| "worker_input_invalid")?,
            ),
        };
        let response = self
            .client
            .post(format!("{}/predict", self.base))
            .bearer_auth(self.token.as_str())
            // Transport backstop only: the caller enforces the exact `duration` deadline first.
            .timeout(duration + PREDICTION_TIMEOUT_SLACK)
            .multipart(form)
            .send()
            .await
            .map_err(|error| match error.is_timeout() {
                true => "worker_execution_deadline",
                false => "runtime_prediction_interrupted",
            })?;
        let limit = if task.protocol_version == Some(3) {
            MAX_V3_RESULT_PAYLOAD
        } else {
            4 * 1024 * 1024
        };
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            return Err(unavailable_reason(response).await.into());
        }
        let value: Value = match transport::json_limit(response, limit).await {
            Ok(value) => value,
            Err(code)
                if matches!(
                    code.as_str(),
                    "server_http_429" | "server_http_502" | "server_http_503" | "server_http_504"
                ) =>
            {
                return Err("runtime_prediction_overloaded".into());
            }
            Err(code) if code.starts_with("server_http_") => {
                return Err("runtime_prediction_refused".into());
            }
            Err(code) if code == "server_response_interrupted" => {
                return Err("runtime_prediction_interrupted".into());
            }
            Err(code) => return Err(code),
        };
        if !value.is_object() {
            return Err("runtime_prediction_invalid".into());
        }
        Ok(value)
    }
}

pub(crate) type DirectLaneSpec<'a> = (&'a InstalledRuntime, u16, Vec<(String, Vec<u8>)>);
pub(crate) type ActivityHook = Arc<dyn Fn(Option<&str>) + Send + Sync>;
pub(crate) type CompletedHook = Arc<dyn Fn(&str, Duration) + Send + Sync>;
pub(crate) type DroppedHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Callbacks for reporting live status, pace, and GPU crash recovery during direct pipelined work.
pub(crate) struct DirectHooks {
    pub on_state: Arc<dyn Fn(&str) + Send + Sync>,
    pub on_activity: ActivityHook,
    pub on_running: Arc<dyn Fn(u32) + Send + Sync>,
    pub on_completed: CompletedHook,
    pub on_dropped: DroppedHook,
}

/// Asks the server whether tasks wait for models outside the loaded set.
pub(crate) type OthersWaiting =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// FD-100: a computer that cannot hold every model at once loads them a set at a time. A set
/// gives way when its work runs out, or when its turn is over and other models have work.
#[derive(Clone)]
pub(crate) struct WaveTurn {
    /// Empty claims in a row, with nothing in hand, before asking about the other models.
    pub idle_claims: u32,
    /// How long a set keeps the computer while other models have work.
    pub slice: Duration,
    pub others_waiting: OthersWaiting,
}
/// How often a set that could give way asks the server again.
const TURN_CHECK_EVERY: Duration = Duration::from_secs(30);

/// High-throughput direct predictor: skips qualification reports, runs producer-consumer network
/// prefetching and concurrent result submission, and executes CPU and GPU sidecar lanes in parallel.
pub(crate) struct DirectPredictor {
    children: Vec<Lane>,
    clients: Vec<DirectLaneClient>,
    model_to_lane: HashMap<String, usize>,
    failed: Option<usize>,
    in_hand_at_crash: u32,
    ready_checked: bool,
    turn: Option<WaveTurn>,
    turn_ended: bool,
}
impl DirectPredictor {
    pub(crate) fn start_lanes(
        runtimes: &[DirectLaneSpec<'_>],
        cache: &Path,
        private_root: &Path,
        threads: u32,
    ) -> Result<Self, (Option<String>, String)> {
        let mut children = Vec::new();
        let mut clients = Vec::new();
        let mut model_to_lane = HashMap::new();
        for (installed, port, models) in runtimes {
            if models.is_empty() {
                continue;
            }
            let manifest = installed.manifest_sha256().to_owned();
            let per_lane = predictions_at_once(
                installed.provider(),
                installed.supports_direct_mode(),
                threads,
            );
            let spec_slices: Vec<&[u8]> = models.iter().map(|(_, spec)| spec.as_slice()).collect();
            let child = installed
                .start_direct_sidecar(&spec_slices, cache, private_root, *port, threads)
                .map_err(|code| (Some(manifest.clone()), code))?;
            let lane_index = children.len();
            let client = DirectLaneClient::new(*port, child.authorization().to_owned())
                .map_err(|code| (Some(manifest.clone()), code))?;
            for (key, _) in models {
                model_to_lane.insert(key.clone(), lane_index);
            }
            children.push(Lane {
                child,
                manifest_sha256: manifest,
                at_once: per_lane,
            });
            clients.push(client);
        }
        if children.is_empty() {
            return Err((None, "worker_models_unavailable".into()));
        }
        Ok(Self {
            children,
            clients,
            model_to_lane,
            failed: None,
            in_hand_at_crash: 0,
            ready_checked: false,
            turn: None,
            turn_ended: false,
        })
    }
    /// Work this set of models in turns with the others (FD-100); `None` keeps it loaded.
    pub(crate) fn set_turn(&mut self, turn: Option<WaveTurn>) {
        self.turn = turn;
    }
    /// The last `run_pipelined` ended because this set gave way to other models.
    pub(crate) fn turn_ended(&self) -> bool {
        self.turn_ended
    }
    pub(crate) fn stop(&mut self) -> Result<(), String> {
        let mut result = Ok(());
        for lane in &mut self.children {
            let stopped = lane.child.stop();
            if result.is_ok() {
                result = stopped;
            }
        }
        result
    }
    pub(crate) fn exit_report(&mut self) -> Option<String> {
        if let Some(index) = self.failed {
            return self
                .children
                .get_mut(index)
                .and_then(|lane| lane.child.exit_report());
        }
        self.children
            .iter_mut()
            .find_map(|lane| lane.child.exit_report())
    }
    pub(crate) fn failed_lane(&self) -> Option<&str> {
        self.failed
            .map(|index| self.children[index].manifest_sha256.as_str())
    }
    pub(crate) fn in_hand_at_crash(&self) -> u32 {
        self.in_hand_at_crash
    }
    pub(crate) async fn wait_ready(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        self.wait_ready_with_deadline(cancel, READY_DEADLINE).await
    }
    pub(crate) async fn wait_ready_with_deadline(
        &mut self,
        cancel: &mut watch::Receiver<bool>,
        deadline: Duration,
    ) -> Result<(), String> {
        if self.ready_checked {
            for (index, lane) in self.children.iter_mut().enumerate() {
                match lane.child.is_running() {
                    Ok(true) => {}
                    Ok(false) => {
                        self.ready_checked = false;
                        self.failed = Some(index);
                        return Err("runtime_process_stopped".into());
                    }
                    Err(err) => {
                        self.ready_checked = false;
                        self.failed = Some(index);
                        return Err(err);
                    }
                }
            }
            return Ok(());
        }
        const NONE: usize = usize::MAX;
        self.failed = None;
        let waiting = AtomicUsize::new(NONE);
        let (children, clients) = (&mut self.children, &self.clients);
        let wait = async {
            loop {
                // Check liveness of every lane first so a lane that crashes immediately on
                // startup is noticed right away even while another lane is still loading.
                for (index, lane) in children.iter_mut().enumerate() {
                    waiting.store(index, Ordering::Release);
                    if !lane.child.is_running()? {
                        return Err("runtime_process_stopped".into());
                    }
                }
                let mut unready = NONE;
                for (index, (lane, client)) in children.iter_mut().zip(clients.iter()).enumerate() {
                    waiting.store(index, Ordering::Release);
                    if !lane.child.is_running()? {
                        return Err("runtime_process_stopped".into());
                    }
                    if !client.health().await.unwrap_or(false) {
                        unready = index;
                        break;
                    }
                }
                waiting.store(unready, Ordering::Release);
                if unready == NONE {
                    // Recheck liveness across every lane after all `/ping` checks succeed so a
                    // lane that exited while a sibling ping was pending is caught and blamed.
                    for (index, lane) in children.iter_mut().enumerate() {
                        waiting.store(index, Ordering::Release);
                        if !lane.child.is_running()? {
                            return Err("runtime_process_stopped".into());
                        }
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let result = race_prediction(wait, std::future::pending(), cancel, deadline).await;
        if result.is_ok() {
            self.ready_checked = true;
            return Ok(());
        }
        if result
            .as_ref()
            .is_err_and(|code| code == "worker_execution_deadline")
        {
            // A child may have already exited while `client.health()` was blocked in a
            // loopback TCP connect refusal (notably ~1-2s per attempt on Windows); prefer
            // reporting the dead lane over a generic readiness timeout.
            if let Some((index, dead_code)) = self.dead_lane() {
                self.failed = Some(index);
                return Err(dead_code);
            }
        }
        if result
            .as_ref()
            .is_err_and(|code| code != "worker_cancelled")
        {
            self.failed = Some(waiting.load(Ordering::Acquire)).filter(|index| *index != NONE);
        }
        result.map_err(|code| match code.as_str() {
            "worker_execution_deadline" => "runtime_not_ready".into(),
            _ => code,
        })
    }
    fn dead_lane(&mut self) -> Option<(usize, String)> {
        for (index, lane) in self.children.iter_mut().enumerate() {
            match lane.child.is_running() {
                Ok(true) => {}
                Ok(false) => {
                    self.failed.get_or_insert(index);
                    self.ready_checked = false;
                    return Some((index, "runtime_process_stopped".into()));
                }
                Err(err) => {
                    self.failed.get_or_insert(index);
                    self.ready_checked = false;
                    return Some((index, err));
                }
            }
        }
        None
    }
    /// Run a continuous pipelined batch loop:
    /// - Claimer enforces the desktop's live `max_batch` in-hand budget, claims with `wait_ms = 0`
    ///   while tasks are in hand (`2_000` when idle), starts per-task lease heartbeating on claim,
    ///   dispatches inline inputs immediately, and streams non-inline downloads incrementally.
    /// - Each sidecar lane (GPU / CPU) executes concurrently (up to `lane.at_once` in flight per
    ///   lane), racing every prediction against cancellation, lease loss, and exact deadline.
    /// - Result submitter uploads results concurrently (up to 8 in flight) and drains all
    ///   buffered tasks cleanly on fatal error or shutdown under a bounded hand-back deadline.
    pub(crate) async fn run_pipelined(
        &mut self,
        transport: Arc<WorkerTransport>,
        model_keys: Vec<String>,
        max_batch: Arc<AtomicUsize>,
        cancel: watch::Receiver<bool>,
        stop_claiming: watch::Receiver<bool>,
        hooks: DirectHooks,
    ) -> Result<(), String> {
        use futures_util::stream::{FuturesUnordered, StreamExt};

        self.failed = None;
        self.in_hand_at_crash = 0;
        self.turn_ended = false;
        if *cancel.borrow() || *stop_claiming.borrow() {
            return Ok(());
        }
        let mut ready_cancel = cancel.clone();
        let mut ready_pause = stop_claiming.clone();
        let ready = tokio::select! {
            biased;
            _ = cancelled(&mut ready_pause) => return Ok(()),
            res = self.wait_ready(&mut ready_cancel) => res,
        };
        ready?;

        let lane_scratches: Vec<std::path::PathBuf> = self
            .children
            .iter()
            .map(|lane| lane.child.scratch().to_path_buf())
            .collect();
        let grant_parent = lane_scratches
            .first()
            .and_then(|s| s.parent().map(Path::to_path_buf))
            .unwrap_or_else(std::env::temp_dir);
        let grants_dir = grant_parent.join(format!("frameleaf-grants-{}", uuid::Uuid::new_v4()));
        let _grants_dir_guard = if crate::runtime_store::private_directory(&grants_dir).is_ok() {
            Some(TempGrantDirGuard(grants_dir.clone()))
        } else {
            None
        };

        let lane_count = self.clients.len();
        let mut lane_txs = Vec::with_capacity(lane_count);
        let mut priority_txs = Vec::with_capacity(lane_count);
        let mut lane_rxs = Vec::with_capacity(lane_count);
        let mut priority_rxs = Vec::with_capacity(lane_count);
        for _ in 0..lane_count {
            let (tx, rx) = mpsc::channel::<LaneItem>(16);
            let (ptx, prx) = mpsc::channel::<LaneItem>(16);
            lane_txs.push(tx);
            priority_txs.push(ptx);
            lane_rxs.push(rx);
            priority_rxs.push(prx);
        }
        let (result_tx, mut result_rx) = mpsc::channel::<LaneOutcome>(32);

        let fatal = Arc::new(tokio::sync::Mutex::new(None::<(Option<usize>, String)>));
        let lane_crash_reported: Arc<Vec<tokio::sync::Mutex<bool>>> = Arc::new(
            (0..lane_count)
                .map(|_| tokio::sync::Mutex::new(false))
                .collect(),
        );
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let settled_notify = Arc::new(Notify::new());
        let in_hand = Arc::new(AtomicU32::new(0));
        let crash_in_hand = Arc::new(AtomicU32::new(0));
        let cleanup_deadline = Arc::new(OnceLock::<tokio::time::Instant>::new());

        // 1) Spawn one independent inference pool per sidecar lane (GPU + CPU run in parallel!).
        let mut lane_handles = Vec::with_capacity(lane_count);
        for (lane_index, (((lane, client), mut rx), mut prx)) in self
            .children
            .iter()
            .zip(self.clients.iter().cloned())
            .zip(lane_rxs)
            .zip(priority_rxs)
            .enumerate()
        {
            let lane_at_once = lane.at_once.max(1);
            let result_tx = result_tx.clone();
            let transport = transport.clone();
            let on_activity = hooks.on_activity.clone();
            let mut lane_cancel = cancel.clone();
            let stop_flag = stop_flag.clone();
            let stop_notify = stop_notify.clone();
            lane_handles.push(tokio::spawn(async move {
                let mut active = FuturesUnordered::new();
                let mut prx_open = true;
                let mut rx_open = true;
                loop {
                    let stopping =
                        *lane_cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire);
                    let next_item = tokio::select! {
                        biased;
                        Some(done) = active.next(), if !active.is_empty() => {
                            if result_tx.send(done).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        maybe = prx.recv(), if prx_open && (active.len() < lane_at_once || stopping) => {
                            match maybe {
                                Some(item) => item,
                                None => {
                                    prx_open = false;
                                    continue;
                                }
                            }
                        }
                        maybe = rx.recv(), if rx_open && ((active.len() < lane_at_once && (!prx_open || prx.is_empty())) || stopping) => {
                            match maybe {
                                Some(item) => item,
                                None => {
                                    rx_open = false;
                                    continue;
                                }
                            }
                        }
                        else => break,
                    };
                    let LaneItem {
                        mut task,
                        mut lease,
                        input,
                        temp_file,
                        began,
                    } = next_item;
                    let _temp_guard = temp_file;
                    task.input_base64 = None;
                    // Do not start queued predictions once cancellation/stop is signalled.
                    if *lane_cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire) {
                        let code = lease
                            .loss()
                            .unwrap_or_else(|| "worker_cancelled".to_owned());
                        drop(lease);
                        let done = LaneOutcome {
                            lane_index,
                            task,
                            lease: None,
                            began,
                            outcome: Err(code),
                        };
                        if result_tx.send(done).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    if let Some(code) = lease.loss() {
                        drop(lease);
                        let done = LaneOutcome {
                            lane_index,
                            task,
                            lease: None,
                            began,
                            outcome: Err(code),
                        };
                        if result_tx.send(done).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    if let Some((workload, _)) = task.model_key.split_once(':') {
                        on_activity(Some(workload));
                    }
                    let client = client.clone();
                    let transport = transport.clone();
                    let mut task_cancel = lane_cancel.clone();
                    let task_stop_flag = stop_flag.clone();
                    let task_stop_notify = stop_notify.clone();
                    active.push(async move {
                        let _guard = _temp_guard;
                        let outcome = match transport
                            .now()
                            .and_then(|now_ms| direct_execution_duration(&task, now_ms))
                        {
                            Err(code) => Err(code),
                            Ok(duration) => {
                                let infer_guard = crate::workload_rates::start_inference(
                                    &task.model_key,
                                    is_clip_text_task(&task.model_key, &task.input_kind),
                                );
                                let pred = client.predict(&task, input, duration);
                                tokio::pin!(pred);
                                let outcome = tokio::select! {
                                    biased;
                                    _ = wait_stop(
                                        &mut task_cancel,
                                        &task_stop_flag,
                                        &task_stop_notify,
                                    ) => Err("worker_cancelled".to_owned()),
                                    code = lease.wait_lost() => Err(code),
                                    _ = tokio::time::sleep(duration) => {
                                        Err("worker_execution_deadline".to_owned())
                                    }
                                    res = &mut pred => res,
                                };
                                if outcome.is_ok() {
                                    infer_guard.complete();
                                }
                                outcome
                            }
                        };
                        let kept_lease = if outcome.is_ok() { Some(lease) } else { None };
                        LaneOutcome {
                            lane_index,
                            task,
                            lease: kept_lease,
                            began,
                            outcome,
                        }
                    });
                }
                while let Some(done) = active.next().await {
                    if result_tx.send(done).await.is_err() {
                        break;
                    }
                }
            }));
        }
        drop(result_tx);

        // 2) Spawn concurrent result submitter (up to 8 in flight so uploads never stall inference).
        // On a fatal error, signal stop to the claimer and lanes, then KEEP draining `result_rx`
        // until every lane sender closes so every buffered task gets a proper disposition.
        let submit_transport = transport.clone();
        let submit_completed = hooks.on_completed.clone();
        let submit_dropped = hooks.on_dropped.clone();
        let submit_running = hooks.on_running.clone();
        let submit_in_hand = in_hand.clone();
        let submit_crash_in_hand = crash_in_hand.clone();
        let submit_fatal = fatal.clone();
        let submit_lane_crash = lane_crash_reported.clone();
        let submit_stop = stop_flag.clone();
        let submit_stop_notify = stop_notify.clone();
        let submit_settled_notify = settled_notify.clone();
        let submit_cancel = cancel.clone();
        let submit_deadline = cleanup_deadline.clone();
        let submit_scratches = lane_scratches.clone();
        let model_failure_backoff = Arc::new(std::sync::Mutex::new(ModelFailureBackoff::default()));
        let submit_failure_backoff = model_failure_backoff.clone();
        let submit_handle = tokio::spawn(async move {
            let mut in_flight = FuturesUnordered::new();
            let mut fatal_seen = false;
            let mut rx_open = true;
            while rx_open || !in_flight.is_empty() {
                tokio::select! {
                    maybe = result_rx.recv(), if rx_open && in_flight.len() < 8 => {
                        match maybe {
                            Some(LaneOutcome {
                                lane_index,
                                task,
                                lease,
                                began,
                                outcome,
                            }) => {
                                let t = submit_transport.clone();
                                let stopping = fatal_seen
                                    || submit_stop.load(Ordering::Acquire)
                                    || *submit_cancel.borrow();
                                let mut task_cancel = submit_cancel.clone();
                                let task_stop = submit_stop.clone();
                                let task_stop_notify = submit_stop_notify.clone();
                                let task_deadline = submit_deadline.clone();
                                let task_lane_crash = submit_lane_crash.clone();
                                let lane_scratch = submit_scratches.get(lane_index).cloned();
                                in_flight.push(async move {
                                    let model_key = task.model_key.clone();
                                    let settled = match outcome {
                                        Ok(value) => {
                                            let _lease_loss_artifact_guard =
                                                own_contained_artifact(
                                                    &value,
                                                    lane_scratch.as_deref(),
                                                )
                                                .ok();
                                            let outcome_res = if let Some(code) =
                                                lease.as_ref().and_then(DirectLease::loss)
                                            {
                                                Err(code)
                                            } else {
                                                let sent = complete_with_grace(
                                                    &t,
                                                    &task,
                                                    &value,
                                                    lane_scratch.as_deref(),
                                                    &mut task_cancel,
                                                    &task_stop,
                                                    &task_stop_notify,
                                                    &task_deadline,
                                                    stopping,
                                                )
                                                .await;
                                                if let Err(ref code) = sent {
                                                    if local_result_rejected(code)
                                                        && !lease
                                                            .as_ref()
                                                            .and_then(DirectLease::loss)
                                                            .as_deref()
                                                            .is_some_and(lease_gone)
                                                    {
                                                        let _ = fail_with_grace(
                                                            &t,
                                                            &task,
                                                            failure_report(code),
                                                            &mut task_cancel,
                                                            &task_stop,
                                                            &task_stop_notify,
                                                            &task_deadline,
                                                            stopping,
                                                        )
                                                        .await;
                                                    }
                                                }
                                                Ok(sent)
                                            };
                                            drop(_lease_loss_artifact_guard);
                                            outcome_res
                                        }
                                        Err(code) => {
                                            if !lease_gone(&code) {
                                                let mut report = failure_report(&code);
                                                // Report one sidecar crash once per lane, first,
                                                // and hand sibling leases back as `cancelled`.
                                                let mut first_crash = None;
                                                if matches!(report, WorkerFailure::ModelUnavailable)
                                                    && code != "runtime_model_unavailable"
                                                {
                                                    if let Some(lock) =
                                                        task_lane_crash.get(lane_index)
                                                    {
                                                        let mut told = lock.lock().await;
                                                        if *told {
                                                            report = WorkerFailure::Cancelled;
                                                        } else {
                                                            *told = true;
                                                            first_crash = Some(told);
                                                        }
                                                    }
                                                }
                                                let sent = fail_with_grace(
                                                    &t,
                                                    &task,
                                                    report,
                                                    &mut task_cancel,
                                                    &task_stop,
                                                    &task_stop_notify,
                                                    &task_deadline,
                                                    stopping,
                                                )
                                                .await;
                                                if let Some(mut told) = first_crash {
                                                    if sent.is_err() {
                                                        *told = false;
                                                    }
                                                }
                                            }
                                            Err(code)
                                        }
                                    };
                                    drop(lease);
                                    (lane_index, model_key, began.elapsed(), settled)
                                });
                            }
                            None => rx_open = false,
                        }
                    }
                    Some((lane_index, model_key, took, settled)) = in_flight.next(), if !in_flight.is_empty() => {
                        let before = submit_in_hand.fetch_sub(1, Ordering::AcqRel);
                        let left = before.saturating_sub(1);
                        submit_running(left);
                        match settled {
                            Ok(Ok(true)) => {
                                submit_failure_backoff
                                    .lock()
                                    .unwrap()
                                    .record_success(&model_key);
                                submit_completed(&model_key, took);
                            }
                            Ok(Ok(false)) => {
                                submit_dropped(&model_key, "worker_result_refused");
                                submit_failure_backoff
                                    .lock()
                                    .unwrap()
                                    .record_failure(&model_key, tokio::time::Instant::now());
                            }
                            Ok(Err(code)) if code == "worker_cancelled" => {}
                            Ok(Err(code)) => {
                                submit_dropped(&model_key, &code);
                                submit_failure_backoff
                                    .lock()
                                    .unwrap()
                                    .record_failure(&model_key, tokio::time::Instant::now());
                                if !fatal_seen && !task_scoped(&code) {
                                    fatal_seen = true;
                                    submit_crash_in_hand.fetch_max(before, Ordering::AcqRel);
                                    let mut guard = submit_fatal.lock().await;
                                    if guard.is_none() {
                                        *guard = Some((None, code));
                                    }
                                    drop(guard);
                                    submit_stop.store(true, Ordering::Release);
                                    submit_stop_notify.notify_waiters();
                                }
                            }
                            Err(code) if code == "worker_cancelled" => {}
                            Err(code) => {
                                submit_dropped(&model_key, &code);
                                submit_failure_backoff
                                    .lock()
                                    .unwrap()
                                    .record_failure(&model_key, tokio::time::Instant::now());
                                if !fatal_seen && !task_scoped(&code) {
                                    fatal_seen = true;
                                    submit_crash_in_hand.fetch_max(before, Ordering::AcqRel);
                                    let mut guard = submit_fatal.lock().await;
                                    if guard.is_none() {
                                        *guard = Some((Some(lane_index), code));
                                    }
                                    drop(guard);
                                    submit_stop.store(true, Ordering::Release);
                                    submit_stop_notify.notify_waiters();
                                }
                            }
                        }
                        submit_settled_notify.notify_waiters();
                    }
                }
            }
        });

        // 3) Claimer + incremental input prefetcher loop.
        let mut loop_cancel = cancel.clone();
        let mut loop_pause = stop_claiming.clone();
        let guard_cancel = cancel.clone();
        let guard_pause = stop_claiming.clone();
        let mut claim_error: Option<String> = None;
        let mut empty_claims = 0u32;
        let turn = self.turn.clone();
        let turn_over =
            tokio::time::Instant::now() + turn.as_ref().map_or(Duration::ZERO, |t| t.slice);
        // When to ask whether other models wait: at the end of the turn, or sooner when out of work.
        let mut turn_check = turn_over;
        let mut last_turn_check: Option<tokio::time::Instant> = None;
        let mut turn_ended = false;
        loop {
            if *loop_cancel.borrow_and_update()
                || *loop_pause.borrow_and_update()
                || stop_flag.load(Ordering::Acquire)
            {
                break;
            }
            if let Some(turn) = &turn {
                let now = tokio::time::Instant::now();
                if now >= turn_check {
                    last_turn_check = Some(now);
                    turn_check = turn_over.max(now + TURN_CHECK_EVERY);
                    let others_waiting = tokio::select! {
                        biased;
                        _ = wait_stop_or_pause(
                            &mut loop_cancel,
                            &mut loop_pause,
                            &stop_flag,
                            &stop_notify,
                        ) => break,
                        waiting = (turn.others_waiting)() => waiting,
                    };
                    if others_waiting {
                        turn_ended = true;
                        break;
                    }
                }
            }
            if let Some((_, code)) = self.dead_lane() {
                crash_in_hand.fetch_max(in_hand.load(Ordering::Acquire), Ordering::AcqRel);
                claim_error = Some(code);
                stop_flag.store(true, Ordering::Release);
                stop_notify.notify_waiters();
                break;
            }
            let (claim_keys, cooldown_wait) = {
                let guard = model_failure_backoff.lock().unwrap();
                guard.eligible_models(&model_keys, tokio::time::Instant::now())
            };
            if claim_keys.is_empty() {
                if let Some(backoff) = cooldown_wait {
                    tokio::select! {
                        biased;
                        _ = wait_stop_or_pause(
                            &mut loop_cancel,
                            &mut loop_pause,
                            &stop_flag,
                            &stop_notify,
                        ) => break,
                        _ = tokio::time::sleep(backoff) => {}
                    }
                }
                continue;
            }
            let max_in_hand = max_batch.load(Ordering::Acquire).max(1);
            let current_in_hand = in_hand.load(Ordering::Acquire) as usize;
            let remaining = max_in_hand.saturating_sub(current_in_hand);
            if remaining == 0 {
                let notified = settled_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let live_limit = max_batch.load(Ordering::Acquire).max(1);
                if live_limit.saturating_sub(in_hand.load(Ordering::Acquire) as usize) == 0 {
                    tokio::select! {
                        biased;
                        _ = wait_stop_or_pause(
                            &mut loop_cancel,
                            &mut loop_pause,
                            &stop_flag,
                            &stop_notify,
                        ) => break,
                        _ = &mut notified => {}
                        _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
                continue;
            }
            if *loop_cancel.borrow_and_update()
                || *loop_pause.borrow_and_update()
                || stop_flag.load(Ordering::Acquire)
            {
                break;
            }
            let claim_size = remaining.min(16);
            let wait_ms = if current_in_hand > 0 { 0 } else { 2_000 };
            let claim_dispatched = AtomicBool::new(false);
            let live_remaining = || {
                if *guard_cancel.borrow()
                    || *guard_pause.borrow()
                    || stop_flag.load(Ordering::Acquire)
                {
                    return 0;
                }
                let live_limit = max_batch.load(Ordering::Acquire).max(1);
                let live_in_hand = in_hand.load(Ordering::Acquire) as usize;
                live_limit.saturating_sub(live_in_hand)
            };
            let claim_fut = transport.claim_batch_tracked(
                &claim_keys,
                claim_size,
                Some(remaining),
                wait_ms,
                512 * 1024,
                Some(&claim_dispatched),
                Some(&live_remaining),
            );
            tokio::pin!(claim_fut);
            let claimed = tokio::select! {
                biased;
                _ = wait_stop_or_pause(
                    &mut loop_cancel,
                    &mut loop_pause,
                    &stop_flag,
                    &stop_notify,
                ) => {
                    if claim_dispatched.load(Ordering::Acquire) {
                        let hard =
                            *loop_cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire);
                        let deadline = if hard {
                            *cleanup_deadline
                                .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE)
                        } else {
                            tokio::time::Instant::now() + CLAIM_GRACE
                        };
                        let grace = deadline.min(tokio::time::Instant::now() + CLAIM_GRACE);
                        if let Ok(Ok(tasks)) = tokio::time::timeout_at(grace, &mut claim_fut).await {
                            for task in tasks {
                                let fail_deadline = if *loop_cancel.borrow_and_update()
                                    || stop_flag.load(Ordering::Acquire)
                                {
                                    *cleanup_deadline.get_or_init(|| {
                                        tokio::time::Instant::now() + HAND_BACK_GRACE
                                    })
                                } else {
                                    deadline
                                };
                                let _ = bounded_fail_direct(
                                    &transport,
                                    &task,
                                    WorkerFailure::Cancelled,
                                    Some(fail_deadline),
                                )
                                .await;
                            }
                        }
                    }
                    break;
                }
                res = &mut claim_fut => res,
            };
            match claimed {
                Ok(tasks) if tasks.is_empty() => {
                    if !claim_dispatched.load(Ordering::Acquire) {
                        continue;
                    }
                    if let Some((_, code)) = self.dead_lane() {
                        crash_in_hand.fetch_max(in_hand.load(Ordering::Acquire), Ordering::AcqRel);
                        claim_error = Some(code);
                        stop_flag.store(true, Ordering::Release);
                        stop_notify.notify_waiters();
                        break;
                    }
                    if claim_keys.len() == model_keys.len() {
                        empty_claims = empty_claims.saturating_add(1);
                    }
                    if let Some(turn) = &turn {
                        // Out of work: give way now if other models have some, else ask again
                        // after a while.
                        if in_hand.load(Ordering::Acquire) == 0
                            && empty_claims >= turn.idle_claims
                            && last_turn_check.is_none_or(|at| at.elapsed() >= TURN_CHECK_EVERY)
                        {
                            turn_check = tokio::time::Instant::now();
                            empty_claims = 0;
                            continue;
                        }
                    }
                    if in_hand.load(Ordering::Acquire) == 0 {
                        (hooks.on_activity)(None);
                        (hooks.on_state)("waiting-for-work");
                        tokio::select! {
                            biased;
                            _ = wait_stop_or_pause(
                                &mut loop_cancel,
                                &mut loop_pause,
                                &stop_flag,
                                &stop_notify,
                            ) => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    } else {
                        let refill_backoff =
                            Duration::from_secs(1u64 << empty_claims.saturating_sub(1).min(3));
                        let notified = settled_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if in_hand.load(Ordering::Acquire) > 0 {
                            tokio::select! {
                                biased;
                                _ = wait_stop_or_pause(
                                    &mut loop_cancel,
                                    &mut loop_pause,
                                    &stop_flag,
                                    &stop_notify,
                                ) => break,
                                _ = &mut notified => {
                                    empty_claims = 0;
                                }
                                _ = tokio::time::sleep(refill_backoff) => {}
                            }
                        }
                    }
                    continue;
                }
                Ok(tasks) => {
                    empty_claims = 0;
                    (hooks.on_state)("working");
                    let began = Instant::now();
                    let batch_len = tasks.len() as u32;
                    let total = in_hand.fetch_add(batch_len, Ordering::AcqRel) + batch_len;
                    (hooks.on_running)(total);

                    // Validate runtimeOptions BEFORE decoding inline payloads or scheduling grant downloads,
                    // and start leases for EVERY valid task in the batch BEFORE awaiting invalid-task reports.
                    let mut inline_ready = Vec::new();
                    let mut pending = VecDeque::new();
                    let mut invalid_tasks: Vec<(DirectTask, String)> = Vec::new();
                    let mut grant_io_failures: u32 = 0;

                    if stop_flag.load(Ordering::Acquire) || *loop_cancel.borrow_and_update() {
                        let deadline = *cleanup_deadline
                            .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                        for task in tasks {
                            let report = if validate_runtime_options(&task).is_err() {
                                failure_report("worker_runtime_options_invalid")
                            } else {
                                WorkerFailure::Cancelled
                            };
                            let _ = bounded_fail_direct(&transport, &task, report, Some(deadline))
                                .await;
                            let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                            (hooks.on_running)(left);
                            settled_notify.notify_waiters();
                        }
                    } else {
                        for task in tasks {
                            if let Err(code) = validate_runtime_options(&task) {
                                invalid_tasks.push((task, code));
                            } else {
                                let lease = DirectLease::start(transport.clone(), task.clone());
                                if task.input_base64.is_some()
                                    && task.resolve_media_grant().is_none()
                                {
                                    inline_ready.push((task, lease));
                                } else if task.is_interactive() {
                                    pending.push_front((task, lease));
                                } else {
                                    pending.push_back((task, lease));
                                }
                            }
                        }
                        let mut invalid_iter = invalid_tasks.into_iter();
                        while let Some((task, code)) = invalid_iter.next() {
                            if stop_flag.load(Ordering::Acquire) || *loop_cancel.borrow_and_update()
                            {
                                let deadline = *cleanup_deadline
                                    .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                                (hooks.on_dropped)(&task.model_key, &code);
                                let _ = bounded_fail_direct(
                                    &transport,
                                    &task,
                                    failure_report(&code),
                                    Some(deadline),
                                )
                                .await;
                                let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                (hooks.on_running)(left);
                                settled_notify.notify_waiters();
                                for (rem, rem_code) in invalid_iter {
                                    (hooks.on_dropped)(&rem.model_key, &rem_code);
                                    let _ = bounded_fail_direct(
                                        &transport,
                                        &rem,
                                        failure_report(&rem_code),
                                        Some(deadline),
                                    )
                                    .await;
                                    let left =
                                        in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                    (hooks.on_running)(left);
                                    settled_notify.notify_waiters();
                                }
                                break;
                            }
                            (hooks.on_dropped)(&task.model_key, &code);
                            let mut cancel_watch = loop_cancel.clone();
                            let cancelled_mid_report = tokio::select! {
                                biased;
                                _ = wait_stop(&mut cancel_watch, &stop_flag, &stop_notify) => true,
                                _ = bounded_fail_direct(&transport, &task, failure_report(&code), None) => false,
                            };
                            if cancelled_mid_report {
                                let deadline = *cleanup_deadline
                                    .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                                let _ = bounded_fail_direct(
                                    &transport,
                                    &task,
                                    failure_report(&code),
                                    Some(deadline),
                                )
                                .await;
                            }
                            let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                            (hooks.on_running)(left);
                            settled_notify.notify_waiters();
                        }
                    }
                    inline_ready.sort_by_key(|(t, _)| std::cmp::Reverse(t.priority.unwrap_or(0)));

                    // Helper closure isn't needed for async dispatch: process inline tasks first
                    // (0 RTTs) and then stream non-inline downloads incrementally into lanes.
                    let mut downloads = FuturesUnordered::new();
                    let mut inline_iter = inline_ready.into_iter();
                    loop {
                        let next_item = if let Some((task, lease)) = inline_iter.next() {
                            let res = if *loop_cancel.borrow_and_update()
                                || stop_flag.load(Ordering::Acquire)
                            {
                                Err("worker_cancelled".to_owned())
                            } else if let Some(code) = lease.loss() {
                                Err(code)
                            } else {
                                task.decode_inline_input()
                                    .and_then(|opt| {
                                        opt.ok_or_else(|| "worker_input_invalid".to_owned())
                                    })
                                    .map(|bytes| (bytes, None))
                            };
                            Some((task, lease, res))
                        } else {
                            if stop_flag.load(Ordering::Acquire) || *loop_cancel.borrow_and_update()
                            {
                                let deadline = *cleanup_deadline
                                    .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                                while let Some((task, lease)) = pending.pop_front() {
                                    if !lease.loss().as_deref().is_some_and(lease_gone) {
                                        let _ = bounded_fail_direct(
                                            &transport,
                                            &task,
                                            WorkerFailure::Cancelled,
                                            Some(deadline),
                                        )
                                        .await;
                                    }
                                    drop(lease);
                                    let left =
                                        in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                    (hooks.on_running)(left);
                                    settled_notify.notify_waiters();
                                }
                            } else {
                                while downloads.len() < 8 {
                                    let Some((task, mut lease)) = pending.pop_front() else {
                                        break;
                                    };
                                    let t = transport.clone();
                                    let mut dl_cancel = loop_cancel.clone();
                                    let dl_stop_flag = stop_flag.clone();
                                    let dl_stop_notify = stop_notify.clone();
                                    let dl_grants_dir = grants_dir.clone();
                                    let io_backoff = grant_io_failures;
                                    downloads.push(async move {
                                        let res = tokio::select! {
                                            biased;
                                            _ = wait_stop(
                                                &mut dl_cancel,
                                                &dl_stop_flag,
                                                &dl_stop_notify,
                                            ) => Err("worker_cancelled".to_owned()),
                                            code = lease.wait_lost() => Err(code),
                                            res = async {
                                                if task.saved_input().is_some() {
                                                    if io_backoff > 0 {
                                                        tokio::time::sleep(Duration::from_millis(
                                                            500 * u64::from(io_backoff.min(10)),
                                                        ))
                                                        .await;
                                                    }
                                                    if crate::runtime_store::private_directory(&dl_grants_dir).is_err() {
                                                        return Err("worker_input_io_failed".to_owned());
                                                    }
                                                    let path = dl_grants_dir.join(format!(
                                                        "frameleaf-grant-{}.bin",
                                                        uuid::Uuid::new_v4()
                                                    ));
                                                    let temp_guard = Arc::new(TempGrantGuard(Some(path.clone())));
                                                    let verified = t.download_media_grant_to_file(&task, &path).await?;
                                                    let descriptor = serde_json::json!({
                                                        "kind": "media-grant",
                                                        "mediaGrantPath": path.to_string_lossy(),
                                                        "fileSha256": verified.file_sha256,
                                                        "bytes": verified.bytes,
                                                        "mimeType": verified.mime_type,
                                                    })
                                                    .to_string()
                                                    .into_bytes();
                                                    return Ok((descriptor, Some(temp_guard)));
                                                }
                                                t.input_direct(&task).await.map(|b| (b, None))
                                            } => res,
                                        };
                                        (task, lease, res)
                                    });
                                }
                            }
                            downloads.next().await
                        };

                        let Some((task, mut lease, input_res)) = next_item else {
                            break;
                        };
                        if stop_flag.load(Ordering::Acquire) || *loop_cancel.borrow_and_update() {
                            drop(input_res);
                            let deadline = *cleanup_deadline
                                .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                            if !lease.loss().as_deref().is_some_and(lease_gone) {
                                let _ = bounded_fail_direct(
                                    &transport,
                                    &task,
                                    WorkerFailure::Cancelled,
                                    Some(deadline),
                                )
                                .await;
                            }
                            drop(lease);
                            let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                            (hooks.on_running)(left);
                            settled_notify.notify_waiters();
                            continue;
                        }
                        let input_res = match lease.loss() {
                            Some(code) => {
                                drop(input_res);
                                Err(code)
                            }
                            None => input_res,
                        };
                        match input_res {
                            Ok((bytes, temp_file)) => {
                                grant_io_failures = 0;
                                if let Err(code) = validate_runtime_options(&task) {
                                    drop(temp_file);
                                    drop(lease);
                                    (hooks.on_dropped)(&task.model_key, &code);
                                    let _ = bounded_fail_direct(
                                        &transport,
                                        &task,
                                        failure_report(&code),
                                        None,
                                    )
                                    .await;
                                    let left =
                                        in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                    (hooks.on_running)(left);
                                    settled_notify.notify_waiters();
                                    continue;
                                }
                                if let Some(&lane) = self.model_to_lane.get(&task.model_key) {
                                    let sender = if task.is_interactive() {
                                        &priority_txs[lane]
                                    } else {
                                        &lane_txs[lane]
                                    };
                                    let reserved = tokio::select! {
                                        biased;
                                        _ = wait_stop(
                                            &mut loop_cancel,
                                            &stop_flag,
                                            &stop_notify,
                                        ) => Err("worker_cancelled".to_owned()),
                                        code = lease.wait_lost() => Err(code),
                                        permit = sender.reserve() => {
                                            match permit {
                                                Ok(permit) => Ok(permit),
                                                Err(_) => {
                                                    stop_flag.store(true, Ordering::Release);
                                                    stop_notify.notify_waiters();
                                                    Err("worker_cancelled".to_owned())
                                                }
                                            }
                                        }
                                    };
                                    match reserved {
                                        Ok(permit) => {
                                            permit.send(LaneItem {
                                                task,
                                                lease,
                                                input: bytes,
                                                temp_file,
                                                began,
                                            });
                                        }
                                        Err(code) => {
                                            drop(temp_file);
                                            if code == "worker_cancelled" {
                                                let deadline =
                                                    *cleanup_deadline.get_or_init(|| {
                                                        tokio::time::Instant::now()
                                                            + HAND_BACK_GRACE
                                                    });
                                                if !lease.loss().as_deref().is_some_and(lease_gone)
                                                {
                                                    let _ = bounded_fail_direct(
                                                        &transport,
                                                        &task,
                                                        WorkerFailure::Cancelled,
                                                        Some(deadline),
                                                    )
                                                    .await;
                                                }
                                            } else {
                                                (hooks.on_dropped)(&task.model_key, &code);
                                                if !lease_gone(&code) {
                                                    let _ = bounded_fail_direct(
                                                        &transport,
                                                        &task,
                                                        failure_report(&code),
                                                        None,
                                                    )
                                                    .await;
                                                }
                                                if !task_scoped(&code) {
                                                    claim_error.get_or_insert(code);
                                                    stop_flag.store(true, Ordering::Release);
                                                    stop_notify.notify_waiters();
                                                }
                                            }
                                            drop(lease);
                                            let left = in_hand
                                                .fetch_sub(1, Ordering::AcqRel)
                                                .saturating_sub(1);
                                            (hooks.on_running)(left);
                                            settled_notify.notify_waiters();
                                        }
                                    }
                                } else {
                                    drop(temp_file);
                                    drop(lease);
                                    let _ = bounded_fail_direct(
                                        &transport,
                                        &task,
                                        WorkerFailure::ModelUnavailable,
                                        None,
                                    )
                                    .await;
                                    let left =
                                        in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                    (hooks.on_running)(left);
                                    settled_notify.notify_waiters();
                                }
                            }
                            Err(code) if code == "worker_cancelled" => {
                                let deadline = *cleanup_deadline
                                    .get_or_init(|| tokio::time::Instant::now() + HAND_BACK_GRACE);
                                if !lease.loss().as_deref().is_some_and(lease_gone) {
                                    let _ = bounded_fail_direct(
                                        &transport,
                                        &task,
                                        WorkerFailure::Cancelled,
                                        Some(deadline),
                                    )
                                    .await;
                                }
                                drop(lease);
                                let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                (hooks.on_running)(left);
                                settled_notify.notify_waiters();
                            }
                            Err(code) => {
                                if code == "worker_input_io_failed" {
                                    grant_io_failures = grant_io_failures.saturating_add(1);
                                }
                                drop(lease);
                                (hooks.on_dropped)(&task.model_key, &code);
                                if !lease_gone(&code) {
                                    let _ = bounded_fail_direct(
                                        &transport,
                                        &task,
                                        failure_report(&code),
                                        None,
                                    )
                                    .await;
                                }
                                let left = in_hand.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                                (hooks.on_running)(left);
                                settled_notify.notify_waiters();
                                if !task_scoped(&code) {
                                    claim_error.get_or_insert(code);
                                    stop_flag.store(true, Ordering::Release);
                                    stop_notify.notify_waiters();
                                }
                            }
                        }
                    }
                }
                Err(code) if server_unavailable(&code) => {
                    if let Some((_, lane_code)) = self.dead_lane() {
                        crash_in_hand.fetch_max(in_hand.load(Ordering::Acquire), Ordering::AcqRel);
                        claim_error = Some(lane_code);
                        stop_flag.store(true, Ordering::Release);
                        stop_notify.notify_waiters();
                        break;
                    }
                    (hooks.on_state)("reconnecting");
                    tokio::select! {
                        biased;
                        _ = wait_stop_or_pause(
                            &mut loop_cancel,
                            &mut loop_pause,
                            &stop_flag,
                            &stop_notify,
                        ) => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                }
                Err(code) => {
                    claim_error = Some(code);
                    stop_flag.store(true, Ordering::Release);
                    stop_notify.notify_waiters();
                    break;
                }
            }
        }
        // Giving way drains like a pause: what is in hand finishes, nothing new is claimed.
        self.turn_ended = turn_ended;

        // Tear down pipeline cleanly:
        // - On hard cancel / fatal error: wake lanes & submitter so in-flight work stops promptly
        //   under the bounded hand-back deadline.
        // - On user Pause (`stop_claiming` only): leave `stop_flag` unset and close `lane_txs` so
        //   already-admitted predictions and their result submissions finish normally (while still
        //   escalating immediately if hard `cancel` arrives during the drain).
        let hard_stop = *loop_cancel.borrow_and_update() || stop_flag.load(Ordering::Acquire);
        if hard_stop {
            stop_flag.store(true, Ordering::Release);
            stop_notify.notify_waiters();
        }
        drop(lane_txs);
        drop(priority_txs);
        for handle in lane_handles {
            let _ = handle.await;
        }
        let _ = submit_handle.await;
        (hooks.on_activity)(None);
        (hooks.on_running)(0);

        // Check if any lane died unexpectedly.
        for (index, lane) in self.children.iter_mut().enumerate() {
            if !lane.child.is_running().unwrap_or(false) {
                self.failed.get_or_insert(index);
                self.ready_checked = false;
            }
        }
        self.in_hand_at_crash = crash_in_hand.load(Ordering::Acquire);
        if let Some((lane, code)) = fatal.lock().await.take() {
            if let Some(index) = lane {
                if !self.children[index].child.is_running().unwrap_or(false)
                    || matches!(
                        code.as_str(),
                        "runtime_prediction_interrupted" | "runtime_process_stopped"
                    )
                {
                    self.failed = Some(index);
                    self.ready_checked = false;
                }
            }
            return Err(code);
        }
        if let Some(code) = claim_error {
            return Err(code);
        }
        Ok(())
    }
}

/// For tests of what follows a runtime that dies: a real, signed runtime pack whose process
/// ends by itself the moment it is asked to predict.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::native_runtime::VerifiedRuntime;
    use std::{
        fs,
        io::{Read, Write},
        net::TcpListener,
        path::PathBuf,
    };
    pub(crate) struct DyingRuntime {
        root: PathBuf,
        pack: VerifiedRuntime,
        port: u16,
        dies: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }
    impl DyingRuntime {
        pub(crate) fn build() -> Self {
            use ed25519_dalek::{Signer, SigningKey};
            use sha2::{Digest, Sha256};
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("frameleaf-dying-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            for name in ["pack", "cache", "work", "compiler"] {
                fs::create_dir(root.join(name)).unwrap();
            }
            // Passes the start gate, then lives until `<root>/die` appears.
            let source = root.join("compiler/main.rs");
            fs::write(&source, r#"use std::{io::{self,Read},thread,time::Duration};fn main(){let mut gate=[0;23];io::stdin().read_exact(&mut gate).unwrap();let flag=std::path::PathBuf::from(env!("DIE_FLAG"));loop{if flag.exists(){std::process::exit(3);}thread::sleep(Duration::from_millis(5));}}"#).unwrap();
            let name = if cfg!(windows) {
                "python.exe"
            } else {
                "python"
            };
            // Compiled beside the source and copied in: on Windows the compiler also leaves a
            // debug-symbols file next to its output, which the pack's inventory does not list.
            assert!(std::process::Command::new("rustc")
                .env("DIE_FLAG", root.join("die"))
                .arg(&source)
                .arg("-o")
                .arg(root.join("compiler").join(name))
                .status()
                .unwrap()
                .success());
            fs::copy(
                root.join("compiler").join(name),
                root.join("pack").join(name),
            )
            .unwrap();
            let bytes = fs::read(root.join("pack").join(name)).unwrap();
            let raw = serde_json::to_vec(&serde_json::json!({"schemaVersion":1,"protocolVersion":1,"epoch":1,"platform":std::env::consts::OS,"architecture":std::env::consts::ARCH,"provider":"CPUExecutionProvider","python":name,"sourceRevision":"a".repeat(40),"files":{name:{"sha256":format!("{:x}",Sha256::digest(&bytes)),"bytes":bytes.len()}}})).unwrap();
            let key = SigningKey::from_bytes(&[42; 32]);
            let pack = VerifiedRuntime::verify(
                &root.join("pack"),
                &raw,
                &key.sign(&raw).to_bytes(),
                &[key.verifying_key()],
                1,
            )
            .unwrap();
            // What the process would serve: healthy until a prediction arrives, which ends
            // the process and breaks the connection off without an answer.
            let serving = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = serving.local_addr().unwrap().port();
            let flag = root.join("die");
            let dies = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let dying = dies.clone();
            std::thread::spawn(move || {
                for socket in serving.incoming() {
                    let Ok(mut socket) = socket else { break };
                    let mut request = [0; 1024];
                    let read = socket.read(&mut request).unwrap_or(0);
                    if request[..read].starts_with(b"GET") {
                        let _ = socket.write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\npong",
                        );
                    } else if dying.load(std::sync::atomic::Ordering::Acquire) {
                        fs::write(&flag, b"").unwrap();
                    }
                }
            });
            Self {
                root,
                pack,
                port,
                dies,
            }
        }
        /// `true` (the start): its process ends when asked to predict. `false`: only its
        /// answer breaks off, and the process lives on until it is stopped.
        pub(crate) fn dies(&self, dies: bool) {
            self.dies.store(dies, std::sync::atomic::Ordering::Release);
        }
        pub(crate) fn manifest(&self) -> &str {
            self.pack.manifest_sha256()
        }
        /// Start its process anew, bound to this model and qualification.
        pub(crate) fn start(&self, model_key: &str, qualification_id: &str) -> NativePredictor {
            let _ = fs::remove_file(self.root.join("die"));
            let child = self
                .pack
                .start_sidecar(&self.root.join("cache"), &self.root.join("work"), 19990)
                .unwrap();
            let spec = serde_json::json!({"modelKey":model_key,"entries":{},"fixtureKind":"image"});
            NativePredictor {
                children: vec![Lane {
                    child,
                    manifest_sha256: self.manifest().into(),
                    at_once: 2,
                }],
                roles: vec![BoundRole {
                    client: BoundClient::new(self.port, "a".repeat(64), &spec).unwrap(),
                    qualification_id: qualification_id.into(),
                    lane: 0,
                }],
                failed: None,
                ready_checked: false,
            }
        }
        pub(crate) fn kill_now(&self) {
            fs::write(self.root.join("die"), b"").unwrap();
        }
        pub(crate) fn start_direct_on(
            &self,
            model_key: &str,
            sidecar_port: u16,
            at_once: usize,
        ) -> DirectPredictor {
            let _ = fs::remove_file(self.root.join("die"));
            let child = self
                .pack
                .start_sidecar(&self.root.join("cache"), &self.root.join("work"), 19991)
                .unwrap();
            let mut model_to_lane = HashMap::new();
            model_to_lane.insert(model_key.to_owned(), 0);
            DirectPredictor {
                children: vec![Lane {
                    child,
                    manifest_sha256: self.manifest().into(),
                    at_once,
                }],
                clients: vec![DirectLaneClient::new(sidecar_port, "a".repeat(64)).unwrap()],
                model_to_lane,
                failed: None,
                in_hand_at_crash: 0,
                ready_checked: false,
                turn: None,
                turn_ended: false,
            }
        }
    }
    impl Drop for DyingRuntime {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_serving_process_has_time_to_load_its_models() {
        // A single model's check may take 120 seconds; serving loads several before it answers.
        assert!(SERVING_LOAD_DEADLINE >= Duration::from_secs(240));
    }
    #[test]
    fn a_process_is_sent_no_more_predictions_than_it_accepts() {
        // Pre-direct packs: CoreML's device observer refuses a second call; every pack's server a third request.
        assert_eq!(predictions_at_once("CoreMLExecutionProvider", false, 16), 1);
        assert_eq!(predictions_at_once("DmlExecutionProvider", false, 16), 1);
        for provider in [
            "CPUExecutionProvider",
            "CUDAExecutionProvider",
            "OpenVINOExecutionProvider",
        ] {
            assert_eq!(predictions_at_once(provider, false, 1), 1);
            assert_eq!(predictions_at_once(provider, false, 16), 2);
        }
        // Direct-mode packs skip MetalObserver in native_runtime and set uvicorn limit_concurrency=16
        // (rejecting when len(connections) >= 16), so non-DirectML lanes scale up to 14 to stay
        // strictly below uvicorn's 503 threshold with keep-alive headroom.
        assert_eq!(predictions_at_once("DmlExecutionProvider", true, 16), 1);
        for provider in [
            "CoreMLExecutionProvider",
            "CPUExecutionProvider",
            "CUDAExecutionProvider",
            "OpenVINOExecutionProvider",
        ] {
            assert_eq!(predictions_at_once(provider, true, 0), 1);
            assert_eq!(predictions_at_once(provider, true, 8), 8);
            assert_eq!(predictions_at_once(provider, true, 14), 14);
            assert_eq!(predictions_at_once(provider, true, 16), 14);
            assert_eq!(predictions_at_once(provider, true, 32), 14);
        }
    }
    fn now_ms() -> i64 {
        (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
    }
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn worker_loop_can_run_on_the_background_executor() {
        fn check(
            predictor: NativePredictor,
            transport: WorkerTransport,
            qualification: AcceptedQualification,
            cancel: watch::Receiver<bool>,
        ) {
            let future: std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send>> =
                Box::pin(predictor.run(transport, qualification, cancel));
            drop(future);
        }
        let _ = check;
    }

    #[tokio::test]
    async fn worker_loop_runs_serially_and_stops_on_first_failure() {
        let (_sender, mut cancel) = watch::channel(false);
        let mut calls = std::cell::Cell::new(0);
        let result = worker_jobs(
            &mut calls,
            |calls, _| {
                Box::pin(async move {
                    calls.set(calls.get() + 1);
                    if calls.get() == 3 {
                        Err("worker_lease_lost".into())
                    } else {
                        Ok(true)
                    }
                })
            },
            &mut cancel,
        )
        .await;
        assert_eq!(calls.get(), 3);
        assert_eq!(result, Err("worker_lease_lost".into()));
    }

    #[tokio::test]
    async fn worker_loop_cancels_a_pending_claim_and_drops_it() {
        struct Guard<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let (sender, mut cancel) = watch::channel(false);
        let mut dropped = std::sync::atomic::AtomicBool::new(false);
        let run = worker_jobs(
            &mut dropped,
            |dropped, _| {
                let sender = sender.clone();
                Box::pin(async move {
                    let _guard = Guard(dropped);
                    sender.send(true).unwrap();
                    std::future::pending::<Result<bool, String>>().await
                })
            },
            &mut cancel,
        );
        assert_eq!(run.await, Err("worker_cancelled".into()));
        assert!(dropped.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[tokio::test]
    async fn worker_loop_throttles_immediate_empty_responses() {
        let (sender, mut cancel) = watch::channel(false);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let mut state = &calls;
        let run = worker_jobs(
            &mut state,
            |calls, _| {
                Box::pin(async move {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(false)
                })
            },
            &mut cancel,
        );
        tokio::pin!(run);
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut run)
            .await
            .is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        sender.send(true).unwrap();
        assert_eq!(run.await, Err("worker_cancelled".into()));
    }

    #[tokio::test]
    async fn worker_loop_never_claims_after_control_is_closed() {
        let (sender, mut cancel) = watch::channel(false);
        drop(sender);
        let result = worker_jobs(
            &mut (),
            |_, _| Box::pin(async { panic!("claim after owner disappeared") }),
            &mut cancel,
        )
        .await;
        assert_eq!(result, Err("worker_cancelled".into()));
    }

    fn stamp(offset: i64) -> String {
        let d = time::OffsetDateTime::now_utc() + time::Duration::seconds(offset);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            d.year(),
            u8::from(d.month()),
            d.day(),
            d.hour(),
            d.minute(),
            d.second()
        )
    }
    fn task() -> ClaimedTask {
        let config = json!({"clip":{"textual":{"modelName":"fixture"}}}).to_string();
        serde_json::from_value(json!({"id":"d621bd72-ad35-4199-95ab-76300756a38e","taskId":"c39d4385-84f8-4c37-a643-1b98fc12df93","deviceId":"445bc2b6-f4cd-439e-b8bb-7e84d7ee0550","sessionId":"1117c1ca-0495-46e9-b579-f321520c2b1a","authorizationEpoch":1,"generation":1,"modelKey":"fixture-key","configSha256":format!("{:x}",Sha256::digest(config.as_bytes())),"configJson":config,"inputSha256":format!("{:x}",Sha256::digest("été".as_bytes())),"inputKind":"text","maxInputBytes":1024,"expiresAt":stamp(30),"qualificationId":"ff8f1290-3c1d-4695-8696-af493be01fe0","qualificationExpiresAt":stamp(120),"executionDeadline":stamp(60)})).unwrap()
    }
    #[test]
    fn execution_stops_at_qualification_expiry_even_with_a_later_task_deadline() {
        let mut task = task();
        task.qualification_expires_at = stamp(5);
        task.expires_at = stamp(2);
        assert!(execution_duration(&task, now_ms()).unwrap() <= Duration::from_secs(5));
        task.qualification_expires_at = stamp(-1);
        assert!(execution_duration(&task, now_ms()).is_err());
    }

    #[tokio::test]
    async fn an_undelivered_heartbeat_is_retried_while_the_lease_is_held_and_a_refusal_ends_it() {
        let tick = Duration::from_millis(5);
        // Interrupted twice, then delivered: the task is still running afterwards.
        let replies = std::sync::Mutex::new(std::collections::VecDeque::from([
            Err("worker_request_interrupted".to_owned()),
            Err("server_http_503".to_owned()),
            Ok(true),
        ]));
        let lease = hold_lease(
            || {
                let next = replies.lock().unwrap().pop_front();
                async move {
                    match next {
                        Some(reply) => reply,
                        None => std::future::pending().await,
                    }
                }
            },
            || false,
            tick,
            tick,
        );
        assert!(tokio::time::timeout(Duration::from_millis(300), lease)
            .await
            .is_err());
        assert!(replies.lock().unwrap().is_empty());
        // Still undeliverable when the last granted expiry passes: the lease is treated as lost.
        let lost = hold_lease(
            || async { Err("worker_request_interrupted".into()) },
            || true,
            tick,
            tick,
        );
        assert_eq!(lost.await, Err("worker_lease_lost".into()));
        // The server answered and refused: no retry, whatever the local clock says.
        for (reply, expected) in [
            (Ok(false), "worker_lease_lost"),
            (
                Err("worker_session_rejected".to_owned()),
                "worker_session_rejected",
            ),
            (
                Err("worker_policy_changed".to_owned()),
                "worker_policy_changed",
            ),
        ] {
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let refused = hold_lease(
                || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let reply = reply.clone();
                    async move { reply }
                },
                || false,
                tick,
                tick,
            );
            assert_eq!(refused.await, Err(expected.into()));
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }
    #[test]
    fn only_failures_confined_to_one_task_are_dropped_and_a_lost_lease_is_never_reported() {
        for code in [
            "worker_result_refused",
            "worker_lease_refused",
            "worker_lease_lost",
            "worker_input_interrupted",
            "runtime_prediction_refused",
            "server_http_500",
            "server_http_503",
            // A refusal of one task this app has no name for.
            "server_http_404",
            "server_http_410",
            "server_http_422",
        ] {
            assert!(task_scoped(code), "{code}");
        }
        // Three of these in a row and the server withdraws the model: the worker qualifies again.
        for code in [
            "worker_execution_deadline",
            "server_http_400",
            "runtime_process_stopped",
        ] {
            assert!(counts_against_grant(code), "{code}");
        }
        for code in [
            "worker_cancelled",
            // FD-118: a busy runtime is not a failing model.
            "runtime_prediction_overloaded",
            "worker_input_invalid",
            "runtime_prediction_refused",
            "worker_lease_lost",
            "worker_result_refused",
        ] {
            assert!(!counts_against_grant(code), "{code}");
        }
        assert!(may_withdraw_grant("runtime_prediction_overloaded"));
        assert!(may_withdraw_grant("worker_execution_deadline"));
        assert!(!may_withdraw_grant("worker_cancelled"));
        assert!(!may_withdraw_grant("worker_input_invalid"));

        // Per-model failure backoff isolates a failing model without stalling healthy models.
        let mut backoff = ModelFailureBackoff::default();
        let now = tokio::time::Instant::now();
        let keys = vec!["clip:a".to_owned(), "face-eye-score:b".to_owned()];
        backoff.record_failure("face-eye-score:b", now);
        backoff.record_failure("face-eye-score:b", now);
        assert_eq!(backoff.eligible_models(&keys, now).0, keys);
        backoff.record_failure("face-eye-score:b", now);
        let (ready, wait) = backoff.eligible_models(&keys, now);
        assert_eq!(ready, vec!["clip:a".to_owned()]);
        assert_eq!(wait, Some(Duration::from_secs(1)));
        backoff.record_success("face-eye-score:b");
        assert_eq!(backoff.eligible_models(&keys, now).0, keys);
        // What the server hears about a task given up.
        for (code, report) in [
            ("worker_cancelled", "cancelled"),
            ("worker_input_invalid", "input-invalid"),
            ("runtime_prediction_refused", "input-invalid"),
            ("runtime_prediction_overloaded", "cancelled"),
            ("runtime_model_unavailable", "model-unavailable"),
            ("runtime_process_stopped", "model-unavailable"),
            ("runtime_prediction_interrupted", "model-unavailable"),
            ("worker_execution_deadline", "inference-failed"),
            ("server_http_500", "inference-failed"),
        ] {
            let sent = serde_json::to_value(failure_report(code)).unwrap();
            assert_eq!(sent, json!(report), "{code}");
        }
        // These end the association or the process, not one task.
        for code in [
            "worker_session_rejected",
            "worker_policy_changed",
            "worker_cancelled",
            "worker_claim_invalid",
            "worker_task_qualification_changed",
            "runtime_process_stopped",
            "server_http_401",
        ] {
            assert!(!task_scoped(code), "{code}");
        }
        for code in [
            "worker_result_refused",
            "worker_lease_refused",
            "worker_lease_lost",
            "worker_lease_expired",
            "worker_session_rejected",
            "worker_policy_changed",
        ] {
            assert!(lease_gone(code), "{code}");
        }
        assert!(!lease_gone("worker_input_interrupted"));
        assert!(!lease_gone("runtime_prediction_refused"));
        let mut held = task();
        assert!(!lease_expired(&held, Ok(now_ms())));
        held.expires_at = stamp(-1);
        assert!(lease_expired(&held, Ok(now_ms())));
        held.expires_at = "invalid".into();
        assert!(lease_expired(&held, Ok(now_ms())));
    }

    fn client(port: u16) -> BoundClient {
        BoundClient::new(port, "a".repeat(64), &json!({"modelKey":"fixture-key","entries":{"clip":{"textual":{"modelName":"fixture"}}},"fixtureKind":"text"})).unwrap()
    }
    fn read_request(socket: &mut std::net::TcpStream) -> Vec<u8> {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut part = [0; 1024];
            let count = socket.read(&mut part).unwrap();
            assert!(count > 0);
            bytes.extend_from_slice(&part[..count]);
            assert!(bytes.len() <= 65536);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&bytes[..end]);
                let length: usize = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .unwrap()
                    .parse()
                    .unwrap();
                if bytes.len() >= end + 4 + length {
                    return bytes;
                }
            }
        }
    }
    #[test]
    fn refuses_changed_configuration_model_kind_hash_and_deadlines_before_network() {
        tauri::async_runtime::block_on(async {
            let client = client(19998);
            let mut task = task();
            task.model_key = "other".into();
            assert_eq!(
                client
                    .predict(&task, "été".as_bytes(), now_ms())
                    .await
                    .unwrap_err(),
                "worker_model_binding_invalid"
            );
            task = self::task();
            task.config_json = "{}".into();
            assert!(client
                .predict(&task, "été".as_bytes(), now_ms())
                .await
                .is_err());
            task = self::task();
            task.input_kind = InputKind::Image;
            assert!(client
                .predict(&task, "été".as_bytes(), now_ms())
                .await
                .is_err());
            task = self::task();
            assert!(client.predict(&task, b"changed", now_ms()).await.is_err());
            task.expires_at = stamp(-1);
            assert!(client
                .predict(&task, "été".as_bytes(), now_ms())
                .await
                .is_err());
            task = self::task();
            task.execution_deadline = stamp(800);
            assert!(client
                .predict(&task, "été".as_bytes(), now_ms())
                .await
                .is_err());
        });
    }
    #[test]
    fn loopback_prediction_preserves_utf8_configuration_and_private_authentication() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let bytes = read_request(&mut socket);
            let request = String::from_utf8(bytes).unwrap();
            assert!(request.starts_with("POST /predict "));
            assert!(request
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {}", "a".repeat(64))));
            assert!(request.contains("été"));
            assert!(request.contains("fixture"));
            let body = r#"{"clip":"[1,2]"}"#;
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });
        let value = tauri::async_runtime::block_on(client(port).predict(
            &task(),
            "été".as_bytes(),
            now_ms(),
        ))
        .unwrap();
        assert_eq!(value, json!({"clip":"[1,2]"}));
        server.join().unwrap();
    }
    #[test]
    fn cancellation_and_lease_loss_never_return_a_prediction() {
        tauri::async_runtime::block_on(async {
            let (_tx, mut cancel) = tokio::sync::watch::channel(true);
            let result = race_prediction(
                std::future::ready(Ok(1)),
                std::future::pending(),
                &mut cancel,
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.unwrap_err(), "worker_cancelled");
            let (_tx, mut cancel) = tokio::sync::watch::channel(false);
            let result: Result<u8, String> = race_prediction(
                std::future::pending(),
                std::future::ready(Err("worker_lease_lost".into())),
                &mut cancel,
                Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.unwrap_err(), "worker_lease_lost");
            let result: Result<u8, String> = race_prediction(
                std::future::pending(),
                std::future::pending(),
                &mut cancel,
                Duration::ZERO,
            )
            .await;
            assert_eq!(result.unwrap_err(), "worker_execution_deadline");
        });
    }
    #[test]
    fn response_redirects_and_nonobject_results_are_refused() {
        for (status, body, expected) in [
            ("302 Found", "{}".to_owned(), "server_http_302"),
            ("200 OK", "[]".to_owned(), "runtime_prediction_invalid"),
            (
                "200 OK",
                format!("{{\"data\":\"{}\"}}", "a".repeat(4 * 1024 * 1024)),
                "server_response_too_large",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let _ = read_request(&mut socket);
                let _ = write!(socket, "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:1/private\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
            assert_eq!(
                tauri::async_runtime::block_on(client(port).predict(
                    &task(),
                    "été".as_bytes(),
                    now_ms()
                ))
                .unwrap_err(),
                expected
            );
            server.join().unwrap();
        }
    }
    #[test]
    fn cancellation_drops_an_inflight_http_prediction() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut cancel) = tokio::sync::watch::channel(false);
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let _ = read_request(&mut socket);
            tx.send(true).unwrap();
            assert_eq!(
                socket.read(&mut [0; 1]).unwrap(),
                0,
                "cancelled prediction connection remained open"
            );
        });
        tauri::async_runtime::block_on(async {
            let client = client(port);
            let task = task();
            let result = race_prediction(
                client.predict(&task, "été".as_bytes(), now_ms()),
                std::future::pending(),
                &mut cancel,
                Duration::from_secs(10),
            )
            .await;
            assert_eq!(result.unwrap_err(), "worker_cancelled");
        });
        server.join().unwrap();
    }
    #[test]
    fn description_prediction_preserves_bound_entries_and_binary_image() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let input = [0xff, 0, 0x80];
        let entries =
            json!({"image-description-tagging":{"visual":{"modelName":"Qwen3.5-4B","options":{}}}});
        let config = entries.to_string();
        let expected_config = config.clone();
        let result = json!({"image-description-tagging":{"description":"A red square.","people":[],"environment":"","objects":[],"visible_text":[],"context":"","tags":[]}});
        let response = result.to_string();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let bytes = read_request(&mut socket);
            assert!(bytes.windows(input.len()).any(|w| w == input));
            assert!(String::from_utf8_lossy(&bytes).contains("name=\"image\"; filename=\"input\""));
            let request = String::from_utf8_lossy(&bytes);
            assert!(request.contains(&expected_config));
            assert!(request.contains(&format!("authorization: Bearer {}", "a".repeat(64))));
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        });
        let mut task = task();
        task.input_kind = InputKind::Image;
        task.input_sha256 = format!("{:x}", Sha256::digest(input));
        task.config_json = config;
        task.config_sha256 = format!("{:x}", Sha256::digest(task.config_json.as_bytes()));
        let client = BoundClient::new(
            port,
            "a".repeat(64),
            &json!({"modelKey":"fixture-key", "entries":entries, "fixtureKind":"image"}),
        )
        .unwrap();
        assert_eq!(
            tauri::async_runtime::block_on(client.predict(&task, &input, now_ms())).unwrap(),
            result
        );
        server.join().unwrap();
    }
    #[test]
    fn dropping_a_pending_execution_stops_its_owned_process() {
        use crate::native_runtime::VerifiedRuntime;
        use ed25519_dalek::{Signer, SigningKey};
        use std::{
            fs,
            process::Command,
            task::{Context, Poll, Waker},
        };
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-abort-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        for name in ["pack", "cache", "work", "compiler"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let source = root.join("compiler/main.rs");
        fs::write(&source,r#"use std::{io::{self,Read},thread,time::Duration};fn main(){let mut gate=[0;23];io::stdin().read_exact(&mut gate).unwrap();loop{thread::sleep(Duration::from_millis(10));}}"#).unwrap();
        let name = if cfg!(windows) {
            "python.exe"
        } else {
            "python"
        };
        assert!(Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(root.join("compiler").join(name))
            .status()
            .unwrap()
            .success());
        fs::copy(
            root.join("compiler").join(name),
            root.join("pack").join(name),
        )
        .unwrap();
        let bytes = fs::read(root.join("pack").join(name)).unwrap();
        let raw=serde_json::to_vec(&json!({"schemaVersion":1,"protocolVersion":1,"epoch":1,"platform":std::env::consts::OS,"architecture":std::env::consts::ARCH,"provider":"CPUExecutionProvider","python":name,"sourceRevision":"a".repeat(40),"files":{name:{"sha256":format!("{:x}",Sha256::digest(&bytes)),"bytes":bytes.len()}}})).unwrap();
        let key = SigningKey::from_bytes(&[42; 32]);
        let pack = VerifiedRuntime::verify(
            &root.join("pack"),
            &raw,
            &key.sign(&raw).to_bytes(),
            &[key.verifying_key()],
            1,
        )
        .unwrap();
        let child = pack
            .start_sidecar(&root.join("cache"), &root.join("work"), 19998)
            .unwrap();
        let mut predictor = NativePredictor {
            children: vec![Lane {
                child,
                manifest_sha256: pack.manifest_sha256().into(),
                at_once: 2,
            }],
            roles: vec![BoundRole {
                client: client(19998),
                qualification_id: "fixture".into(),
                lane: 0,
            }],
            failed: None,
            ready_checked: false,
        };
        assert!(predictor.is_running().unwrap());
        // FD-52: nothing listens on the port, so the lane is running but not serving yet.
        let lane = pack.manifest_sha256().to_owned();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            // Still not serving at the deadline: that lane failed to start.
            let (_keep, mut never) = watch::channel(false);
            // Named as the runtime's failure, which the worker counts and backs off from.
            assert_eq!(
                predictor.ready(&mut never).await.unwrap_err(),
                "runtime_not_ready"
            );
            assert_eq!(predictor.failed_lane(), Some(lane.as_str()));
            // Cancelled while it is still loading: nothing is blamed (and the old blame is gone).
            let (stop, mut stopping) = watch::channel(false);
            {
                let waiting = predictor.ready(&mut stopping);
                tokio::pin!(waiting);
                assert!(
                    tokio::time::timeout(Duration::from_millis(300), &mut waiting)
                        .await
                        .is_err()
                );
                stop.send(true).unwrap();
                assert_eq!(waiting.await.unwrap_err(), "worker_cancelled");
            }
            assert_eq!(predictor.failed_lane(), None);
            // The wait is dropped (sign-out drops the whole future): nothing is blamed either.
            assert!(
                tokio::time::timeout(Duration::from_millis(300), predictor.ready(&mut never))
                    .await
                    .is_err()
            );
            assert_eq!(predictor.failed_lane(), None);
        });
        // A failed prediction with the process still alive blames no lane.
        predictor.blame_exited(0);
        assert_eq!(predictor.failed_lane(), None);
        // Two lanes: the processor lane fails its first check and then serves; the accelerated
        // lane's check is still pending at the deadline. The accelerated lane is the one blamed.
        {
            let serving = TcpListener::bind("127.0.0.1:0").unwrap();
            let hanging = TcpListener::bind("127.0.0.1:0").unwrap();
            let processor_port = serving.local_addr().unwrap().port();
            let accelerated_port = hanging.local_addr().unwrap().port();
            thread::spawn(move || {
                let mut first = true;
                for socket in serving.incoming() {
                    let Ok(mut socket) = socket else { break };
                    if std::mem::take(&mut first) {
                        continue; // closed without an answer: not serving yet
                    }
                    let mut request = [0; 1024];
                    let _ = socket.read(&mut request);
                    let _ = socket.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\npong",
                    );
                }
            });
            thread::spawn(move || {
                // Accepts and never answers.
                let held: Vec<_> = hanging.incoming().collect();
                drop(held);
            });
            let lane = |port: u16, name: &str| Lane {
                child: pack
                    .start_sidecar(&root.join("cache"), &root.join("work"), port)
                    .unwrap(),
                manifest_sha256: name.into(),
                at_once: 2,
            };
            let role = |port: u16, lane: usize| BoundRole {
                client: client(port),
                qualification_id: format!("fixture-{lane}"),
                lane,
            };
            let mut pair = NativePredictor {
                children: vec![lane(19996, "processor"), lane(19997, "accelerated")],
                roles: vec![role(processor_port, 0), role(accelerated_port, 1)],
                failed: None,
                ready_checked: false,
            };
            runtime.block_on(async {
                let (_keep, mut never) = watch::channel(false);
                assert_eq!(
                    pair.ready(&mut never).await.unwrap_err(),
                    "runtime_not_ready"
                );
            });
            assert_eq!(pair.failed_lane(), Some("accelerated"));
        }
        let (_sender, mut cancel) = watch::channel(false);
        let mut future = Box::pin(worker_jobs(
            &mut predictor,
            |predictor, _| {
                Box::pin(async move {
                    let _active = ActiveExecution {
                        predictor,
                        retain: false,
                    };
                    std::future::pending::<Result<bool, String>>().await
                })
            },
            &mut cancel,
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
        drop(future);
        assert!(!predictor.is_running().unwrap());
        // FD-52: a process that is gone after a failed prediction, or at the next start, is blamed.
        predictor.blame_exited(0);
        assert_eq!(predictor.failed_lane(), Some(lane.as_str()));
        runtime.block_on(async {
            let (_keep, mut never) = watch::channel(false);
            predictor.failed = None;
            assert_eq!(
                predictor.ready(&mut never).await.unwrap_err(),
                "runtime_process_stopped"
            );
        });
        assert_eq!(predictor.failed_lane(), Some(lane.as_str()));
        drop(predictor);
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod direct_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::Mutex,
    };

    fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let mut raw = Vec::new();
        let end = loop {
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).ok().filter(|n| *n > 0)?;
            raw.extend_from_slice(&chunk[..read]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |v| v.trim().parse().unwrap_or(0));
                if raw.len() >= pos + 4 + len {
                    break pos;
                }
            }
        };
        let head = String::from_utf8_lossy(&raw[..end]);
        let mut parts = head.lines().next()?.split(' ');
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        Some((method, path, raw[end + 4..].to_vec()))
    }

    fn write_json(stream: &mut TcpStream, status: u16, body: &str) {
        let _ = write!(
            stream,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
    }

    #[tokio::test]
    async fn a_face_task_runs_without_eye_scores_when_their_model_is_missing_and_busy_is_not_missing(
    ) {
        let (missing, busy) = (
            r#"{"detail":"Model cache is absent, incomplete or changed"}"#,
            r#"{"detail":"ml_worker_busy"}"#,
        );
        let faces = r#"{"facial-recognition":[]}"#;
        for (key, replies, expected) in [
            ("face:a", vec![(503, missing), (200, faces)], Ok(())),
            (
                "face:a",
                vec![(503, missing), (503, missing)],
                Err("runtime_model_unavailable"),
            ),
            (
                "face:a",
                vec![(503, busy)],
                Err("runtime_prediction_overloaded"),
            ),
            // The web server's own refusal is plain text.
            (
                "face:a",
                vec![(503, "Service Unavailable")],
                Err("runtime_prediction_overloaded"),
            ),
            // Eye scores alone are the whole task: nothing is left to run without them.
            (
                "face-eye-score:a",
                vec![(503, missing)],
                Err("runtime_model_unavailable"),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let served = replies.clone();
            let server = std::thread::spawn(move || {
                let mut asked = Vec::new();
                for (status, body) in served {
                    let (mut stream, _) = listener.accept().unwrap();
                    let (_, _, request) = read_http_request(&mut stream).unwrap();
                    asked.push(String::from_utf8_lossy(&request).contains("\"eyeScores\":true"));
                    write!(
                        stream,
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                }
                asked
            });
            let mut task = sample_direct_task("eyes");
            task.model_key = key.into();
            task.runtime_options =
                Some(json!({"minScore": 0.7, "recognition": {"eyeScores": true}}));
            let client = DirectLaneClient::new(port, "a".repeat(64)).unwrap();
            let result = client
                .predict(&task, b"input".to_vec(), Duration::from_secs(5))
                .await;
            assert_eq!(result.map(|_| ()), expected.map_err(str::to_owned), "{key}");
            let asked = server.join().unwrap();
            assert!(asked[0]);
            assert!(asked[1..].iter().all(|eyes| !eyes));
        }
    }
    fn sample_direct_task(id: &str) -> DirectTask {
        let now = OffsetDateTime::now_utc();
        let expires = (now + time::Duration::seconds(60))
            .format(&Rfc3339)
            .unwrap();
        let deadline = (now + time::Duration::seconds(120))
            .format(&Rfc3339)
            .unwrap();
        serde_json::from_value(json!({
            "id": id,
            "taskId": format!("task-{id}"),
            "modelKey": "clip:test",
            "configJson": "{}",
            "inputKind": "image",
            "maxInputBytes": 1024,
            "inputBase64": STANDARD.encode(b"img"),
            "expiresAt": expires,
            "executionDeadline": deadline,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_saved_file_is_named_in_a_field_of_its_own() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let (_, _, body) = read_http_request(&mut stream).unwrap();
                bodies.push(String::from_utf8_lossy(&body).into_owned());
                write_json(&mut stream, 200, r#"{"info":{}}"#);
            }
            bodies
        });
        let client = DirectLaneClient::new(port, "a".repeat(64)).unwrap();
        let mut large = sample_direct_task("large-sound");
        large.input_base64 = None;
        large.input_grant = Some(
            serde_json::from_value(json!({
                "kind": "media-grant",
                "bytes": 17 * 1024 * 1024,
                "fileSha256": "b".repeat(64),
                "mimeType": "audio/wav",
            }))
            .unwrap(),
        );
        assert!(large.saved_input().is_some());
        let mut small = large.clone();
        small.input_grant.as_mut().unwrap().bytes = 1024;
        assert!(small.saved_input().is_none());
        let wait = Duration::from_secs(5);
        client
            .predict_once(&large, b"{}".to_vec(), wait)
            .await
            .unwrap();
        client
            .predict_once(&small, b"sound".to_vec(), wait)
            .await
            .unwrap();
        let bodies = server.join().unwrap();
        assert!(bodies[0].contains("name=\"mediaGrant\""));
        assert!(!bodies[0].contains("name=\"image\""));
        assert!(bodies[1].contains("name=\"image\""));
        assert!(!bodies[1].contains("name=\"mediaGrant\""));
    }

    fn noop_hooks() -> DirectHooks {
        DirectHooks {
            on_state: Arc::new(|_| {}),
            on_activity: Arc::new(|_| {}),
            on_running: Arc::new(|_| {}),
            on_completed: Arc::new(|_, _| {}),
            on_dropped: Arc::new(|_, _| {}),
        }
    }

    #[tokio::test]
    async fn in_flight_complete_direct_honors_shutdown_grace_and_preserves_fast_ack() {
        // Case A: slow result upload (10s) must cut off at the shared 3s shutdown grace when stop arrives.
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = slow_listener.accept() {
                let _ = read_http_request(&mut stream);
                std::thread::sleep(Duration::from_secs(10));
                write_json(&mut stream, 200, r#"{"accepted":true}"#);
            }
        });
        let transport = WorkerTransport::test_direct(&format!("http://{slow_addr}/"), true);
        let task = sample_direct_task("slow-1");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let stop_flag = AtomicBool::new(false);
        let stop_notify = Notify::new();
        let cleanup_deadline = OnceLock::new();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = cancel_tx.send(true);
        });
        let started = Instant::now();
        let result = complete_with_grace(
            &transport,
            &task,
            &json!({"ok": true}),
            None,
            &mut cancel_rx,
            &stop_flag,
            &stop_notify,
            &cleanup_deadline,
            false,
        )
        .await;
        stopper.await.unwrap();
        assert_eq!(result.unwrap_err(), "worker_cancelled");
        assert!(cleanup_deadline.get().is_some());
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(5),
            "expected cutoff near 3s grace, took {elapsed:?}"
        );

        // Case B: acknowledgement arriving before the 3s grace expires is preserved.
        let fast_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fast_addr = fast_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = fast_listener.accept() {
                let _ = read_http_request(&mut stream);
                std::thread::sleep(Duration::from_millis(250));
                write_json(&mut stream, 200, r#"{"accepted":true}"#);
            }
        });
        let transport = WorkerTransport::test_direct(&format!("http://{fast_addr}/"), true);
        let task = sample_direct_task("fast-1");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let stop_flag = AtomicBool::new(false);
        let stop_notify = Notify::new();
        let cleanup_deadline = OnceLock::new();
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = cancel_tx.send(true);
        });
        let result = complete_with_grace(
            &transport,
            &task,
            &json!({"ok": true}),
            None,
            &mut cancel_rx,
            &stop_flag,
            &stop_notify,
            &cleanup_deadline,
            false,
        )
        .await;
        stopper.await.unwrap();
        assert_eq!(result, Ok(true));
        assert!(cleanup_deadline.get().is_some());
    }

    #[tokio::test]
    async fn local_result_validation_rejection_reports_inference_failed_before_releasing_lease() {
        // Sidecar returns a JSON object just under 4 MiB so `predict()` accepts it, but wrapping in
        // `{"result":...}` pushes `complete_direct` over 4 MiB (`worker_result_too_large`).
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        let oversized_body = format!(r#"{{"blob":"{}"}}"#, "x".repeat(4 * 1024 * 1024 - 16));
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path == "/ping" {
                    write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                } else {
                    write_json(&mut stream, 200, &oversized_body);
                }
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
        let recorded_server = recorded.clone();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_on_fail = cancel_tx.clone();
        std::thread::spawn(move || {
            let mut handed = false;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let payload: Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                if path.ends_with("/worker/claim") {
                    if !handed {
                        handed = true;
                        let task = sample_direct_task("oversize-1");
                        let reply = json!({
                            "tasks": [{
                                "id": task.id,
                                "taskId": task.task_id,
                                "modelKey": task.model_key,
                                "configJson": task.config_json,
                                "inputKind": "image",
                                "maxInputBytes": task.max_input_bytes,
                                "inputBase64": task.input_base64,
                                "expiresAt": task.expires_at,
                                "executionDeadline": task.execution_deadline,
                            }]
                        });
                        write_json(&mut stream, 200, &reply.to_string());
                    } else {
                        write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                    }
                } else if path.ends_with("/fail") {
                    let code = payload["code"].as_str().map(str::to_owned);
                    recorded_server
                        .lock()
                        .unwrap()
                        .push(("fail".to_owned(), code));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                    let _ = cancel_on_fail.send(true);
                } else if path.ends_with("/result") {
                    recorded_server
                        .lock()
                        .unwrap()
                        .push(("result".to_owned(), None));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (_pause_tx, pause_rx) = watch::channel(false);
        let result = predictor
            .run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(1)),
                cancel_rx,
                pause_rx,
                noop_hooks(),
            )
            .await;
        let _ = predictor.stop();
        assert!(
            result.is_ok(),
            "local result size rejection must stay task-scoped: {result:?}"
        );
        assert_eq!(
            *recorded.lock().unwrap(),
            vec![("fail".to_owned(), Some("inference-failed".to_owned()))]
        );
    }

    #[tokio::test]
    async fn complete_with_grace_enforces_artifact_file_containment_and_cleans_up_on_timeout() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = tmp.join(format!("frameleaf-art-contain-{}", uuid::Uuid::new_v4()));
        let scratch = root.join("scratch");
        let outside = root.join("outside.bin");
        let inside = scratch.join("artifact.bin");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(&outside, b"secret-outside").unwrap();
        std::fs::write(&inside, b"artifact-bytes").unwrap();
        let _dir_guard = TempGrantDirGuard(root.clone());

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let stop_flag = AtomicBool::new(false);
        let stop_notify = Notify::new();
        let cleanup_deadline = OnceLock::new();
        let transport = WorkerTransport::test_direct("http://127.0.0.1:1/", true);
        let task = sample_direct_task("art-outside");
        let err = complete_with_grace(
            &transport,
            &task,
            &json!({
                "resultKind": "artifact-upload",
                "artifactFile": outside.to_string_lossy(),
            }),
            Some(&scratch),
            &mut cancel_rx,
            &stop_flag,
            &stop_notify,
            &cleanup_deadline,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "worker_result_invalid");
        assert!(outside.exists(), "outside file must not be read or deleted");

        // Contained artifact file is cleaned up even when grace timeout cancels upload.
        let slow = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((_stream, _)) = slow.accept() {
                std::thread::sleep(Duration::from_secs(5));
            }
        });
        let transport = WorkerTransport::test_direct(&format!("http://{slow_addr}/"), true);
        let stopper = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = cancel_tx.send(true);
        });
        let timeout_res = complete_with_grace(
            &transport,
            &task,
            &json!({
                "resultKind": "artifact-upload",
                "artifactFile": inside.to_string_lossy(),
            }),
            Some(&scratch),
            &mut cancel_rx,
            &stop_flag,
            &stop_notify,
            &cleanup_deadline,
            false,
        )
        .await;
        stopper.await.unwrap();
        assert_eq!(timeout_res.unwrap_err(), "worker_cancelled");
        assert!(
            !inside.exists(),
            "artifact file must be removed on upload timeout"
        );
    }

    #[tokio::test]
    async fn shutdown_does_not_start_an_unpolled_or_lock_waiting_batch_claim() {
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let _ = read_http_request(&mut stream);
                write_json(&mut stream, 200, r#"{"status":"ok"}"#);
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let claims = Arc::new(AtomicUsize::new(0));
        let claims_server = claims.clone();
        std::thread::spawn(move || {
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.ends_with("/worker/claim") {
                    claims_server.fetch_add(1, Ordering::AcqRel);
                    write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                } else if path.ends_with("/worker/ready") {
                    // Hold the connection lock briefly so a queued claim waits on the lock.
                    std::thread::sleep(Duration::from_millis(300));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        // 1) Pre-cancelled direct pipeline must never issue a claim.
        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let mut ready_cancel = cancel_rx.clone();
        predictor.wait_ready(&mut ready_cancel).await.unwrap();
        cancel_tx.send(true).unwrap();
        predictor
            .run_pipelined(
                transport.clone(),
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(2)),
                cancel_rx,
                pause_rx,
                noop_hooks(),
            )
            .await
            .unwrap();
        let _ = predictor.stop();
        assert_eq!(claims.load(Ordering::Acquire), 0);

        // 2) A claim queued behind the connection lock stays `dispatched = false` if cancelled.
        let holder = {
            let t = transport.clone();
            tokio::spawn(async move { t.register_ready(&["clip:test".to_owned()]).await })
        };
        tokio::time::sleep(Duration::from_millis(40)).await;
        let dispatched = AtomicBool::new(false);
        {
            let models = vec!["clip:test".to_owned()];
            let claim_fut = transport.claim_batch_tracked(
                &models,
                2,
                Some(2),
                0,
                512 * 1024,
                Some(&dispatched),
                None,
            );
            let _ = tokio::time::timeout(Duration::from_millis(40), claim_fut).await;
        }
        assert!(!dispatched.load(Ordering::Acquire));
        holder.await.unwrap().unwrap();
        assert_eq!(claims.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn early_runtime_options_validation_respects_shared_cancellation_deadline() {
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let _ = read_http_request(&mut stream);
                write_json(&mut stream, 200, r#"{"status":"ok"}"#);
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let (fail_started_tx, fail_started_rx) = tokio::sync::oneshot::channel();
        let fail_tx = Arc::new(Mutex::new(Some(fail_started_tx)));
        std::thread::spawn(move || {
            let mut claimed = false;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.ends_with("/worker/claim") {
                    if !claimed {
                        claimed = true;
                        let tasks: Vec<Value> = (0..4)
                            .map(|i| {
                                let task = sample_direct_task(&format!("rt-{i}"));
                                json!({
                                    "id": task.id,
                                    "taskId": task.task_id,
                                    "modelKey": task.model_key,
                                    "configJson": task.config_json,
                                    "inputKind": "image",
                                    "maxInputBytes": task.max_input_bytes,
                                    "inputBase64": task.input_base64,
                                    "protocolVersion": 3,
                                    "runtimeOptions": { "unexpectedKey": true },
                                    "expiresAt": task.expires_at,
                                    "executionDeadline": task.execution_deadline,
                                })
                            })
                            .collect();
                        write_json(&mut stream, 200, &json!({ "tasks": tasks }).to_string());
                    } else {
                        write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                    }
                } else if path.ends_with("/fail") {
                    if let Some(tx) = fail_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::thread::sleep(Duration::from_secs(3));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let mut ready_cancel = cancel_rx.clone();
        predictor.wait_ready(&mut ready_cancel).await.unwrap();

        let cancel_task = tokio::spawn(async move {
            let _ = fail_started_rx.await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = cancel_tx.send(true);
        });
        let started = Instant::now();
        predictor
            .run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(2)),
                cancel_rx,
                pause_rx,
                noop_hooks(),
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        cancel_task.await.unwrap();
        let _ = predictor.stop();
        assert!(
            elapsed < Duration::from_secs(4),
            "early invalid runtimeOptions cleanup exceeded shared deadline: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn valid_task_lease_starts_before_invalid_sibling_fail_reports_and_lost_lease_cleans_contained_artifact(
    ) {
        // 1. Contained artifact ownership cleans up even when skipped due to lease loss,
        // while outside paths remain strictly untouched.
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let root = tmp.join(format!("frameleaf-lease-loss-art-{}", uuid::Uuid::new_v4()));
        let scratch = root.join("scratch");
        let outside = root.join("outside.bin");
        let inside = scratch.join("orphaned.bin");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(&outside, b"keep-outside").unwrap();
        std::fs::write(&inside, b"clean-inside").unwrap();
        let _dir_guard = TempGrantDirGuard(root.clone());

        let inside_guard = own_contained_artifact(
            &json!({ "resultKind": "artifact-upload", "artifactFile": inside.to_string_lossy() }),
            Some(&scratch),
        );
        assert!(inside_guard.is_ok());
        drop(inside_guard);
        assert!(
            !inside.exists(),
            "contained artifact must be removed when lease loss skips completion"
        );

        let outside_res = own_contained_artifact(
            &json!({ "resultKind": "artifact-upload", "artifactFile": outside.to_string_lossy() }),
            Some(&scratch),
        );
        assert_eq!(outside_res.err().as_deref(), Some("worker_result_invalid"));
        assert!(outside.exists(), "uncontained path must never be removed");

        // 2. Valid task in batch starts lease renewal BEFORE invalid sibling /fail reports finish.
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path == "/ping" {
                    write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"ok":true}"#);
                }
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let hb_before_fail_done = Arc::new(AtomicBool::new(false));
        let fail_finished = Arc::new(AtomicBool::new(false));
        let hb_flag = hb_before_fail_done.clone();
        let fail_flag = fail_finished.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        std::thread::spawn(move || {
            let mut claimed = false;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.ends_with("/worker/claim") {
                    if !claimed {
                        claimed = true;
                        let future_short = (OffsetDateTime::now_utc()
                            + time::Duration::milliseconds(2200))
                        .format(&Rfc3339)
                        .unwrap();
                        let mut bad = sample_direct_task("bad-opts");
                        bad.expires_at = future_short.clone();
                        let mut good = sample_direct_task("good-opts");
                        good.expires_at = future_short;
                        let tasks = vec![
                            json!({
                                "id": bad.id,
                                "taskId": bad.task_id,
                                "modelKey": bad.model_key,
                                "configJson": bad.config_json,
                                "inputKind": "image",
                                "maxInputBytes": bad.max_input_bytes,
                                "inputBase64": bad.input_base64,
                                "protocolVersion": 3,
                                "runtimeOptions": { "unexpectedKey": true },
                                "expiresAt": bad.expires_at,
                                "executionDeadline": bad.execution_deadline,
                            }),
                            json!({
                                "id": good.id,
                                "taskId": good.task_id,
                                "modelKey": good.model_key,
                                "configJson": good.config_json,
                                "inputKind": "image",
                                "maxInputBytes": good.max_input_bytes,
                                "inputBase64": good.input_base64,
                                "protocolVersion": 3,
                                "expiresAt": good.expires_at,
                                "executionDeadline": good.execution_deadline,
                            }),
                        ];
                        write_json(&mut stream, 200, &json!({ "tasks": tasks }).to_string());
                    } else {
                        write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                    }
                } else if path.ends_with("/fail") {
                    let f = fail_flag.clone();
                    std::thread::spawn(move || {
                        use std::io::Write;
                        let body = br#"{"accepted":true}"#;
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.flush();
                        std::thread::sleep(Duration::from_secs(3));
                        f.store(true, Ordering::Release);
                        let _ = stream.write_all(body);
                        let _ = stream.flush();
                    });
                } else if path.ends_with("/heartbeat") {
                    if !fail_flag.load(Ordering::Acquire) {
                        hb_flag.store(true, Ordering::Release);
                        if let Some(tx) = done_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                    let future_60s = (OffsetDateTime::now_utc() + time::Duration::seconds(60))
                        .format(&Rfc3339)
                        .unwrap();
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "accepted": true, "expiresAt": future_60s }).to_string(),
                    );
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let mut ready_cancel = cancel_rx.clone();
        predictor.wait_ready(&mut ready_cancel).await.unwrap();

        let stopper = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), done_rx).await;
            let _ = cancel_tx.send(true);
        });
        predictor
            .run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(2)),
                cancel_rx,
                pause_rx,
                noop_hooks(),
            )
            .await
            .unwrap();
        stopper.await.unwrap();
        let _ = predictor.stop();
        assert!(
            hb_before_fail_done.load(Ordering::Acquire),
            "valid task lease must begin renewing before invalid-sibling /fail reports complete"
        );
    }

    #[tokio::test]
    async fn dead_sidecar_is_detected_while_waiting_for_work_on_empty_batches() {
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let _ = read_http_request(&mut stream);
                write_json(&mut stream, 200, r#"{"status":"ok"}"#);
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let empty_claims = Arc::new(AtomicUsize::new(0));
        let empty_claims_server = empty_claims.clone();
        std::thread::spawn(move || {
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path.ends_with("/worker/claim") {
                    empty_claims_server.fetch_add(1, Ordering::AcqRel);
                    write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = Arc::new(testing::DyingRuntime::build());
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let states = Arc::new(Mutex::new(Vec::<String>::new()));
        let states_hook = states.clone();
        let runtime_killer = runtime.clone();
        let claims_watch = empty_claims.clone();
        let killer = tokio::spawn(async move {
            // Confirm healthy sidecar stays alive across multiple empty claims first.
            while claims_watch.load(Ordering::Acquire) < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            runtime_killer.kill_now();
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            predictor.run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(2)),
                cancel_rx,
                pause_rx,
                DirectHooks {
                    on_state: Arc::new(move |s| states_hook.lock().unwrap().push(s.to_owned())),
                    ..noop_hooks()
                },
            ),
        )
        .await
        .expect("dead sidecar was not detected while waiting for work");
        killer.await.unwrap();
        assert_eq!(result.unwrap_err(), "runtime_process_stopped");
        assert_eq!(predictor.failed_lane(), Some(runtime.manifest()));
        assert!(states
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == "waiting-for-work"));
        let _ = predictor.stop();
    }

    #[tokio::test]
    async fn reduced_live_capacity_limits_subsequent_claims_in_active_pipeline() {
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut predicts = 0usize;
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path == "/ping" {
                    write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                } else {
                    predicts += 1;
                    if predicts <= 2 {
                        write_json(&mut stream, 500, r#"{"error":"oom"}"#);
                    } else {
                        std::thread::sleep(Duration::from_millis(60));
                        write_json(&mut stream, 200, r#"{"ok":true}"#);
                    }
                }
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let seen_claims: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_claims_server = seen_claims.clone();
        std::thread::spawn(move || {
            let mut remaining = 6usize;
            let mut seq = 0usize;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let payload: Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                if path.ends_with("/worker/claim") {
                    let max_tasks = payload["maxTasks"].as_u64().unwrap_or(1);
                    let slots = payload["slots"].as_u64().unwrap_or(0);
                    seen_claims_server.lock().unwrap().push((max_tasks, slots));
                    let grant = (max_tasks as usize).min(remaining);
                    remaining -= grant;
                    let tasks: Vec<Value> = (0..grant)
                        .map(|_| {
                            seq += 1;
                            let task = sample_direct_task(&format!("cap-{seq}"));
                            json!({
                                "id": task.id,
                                "taskId": task.task_id,
                                "modelKey": task.model_key,
                                "configJson": task.config_json,
                                "inputKind": "image",
                                "maxInputBytes": task.max_input_bytes,
                                "inputBase64": task.input_base64,
                                "expiresAt": task.expires_at,
                                "executionDeadline": task.execution_deadline,
                            })
                        })
                        .collect();
                    write_json(&mut stream, 200, &json!({ "tasks": tasks }).to_string());
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 2);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let live_limit = Arc::new(AtomicUsize::new(4));
        let drop_limit = live_limit.clone();
        let refused_count = Arc::new(AtomicUsize::new(0));
        let completed_count = Arc::new(AtomicUsize::new(0));
        let completed_for_hook = completed_count.clone();
        let cancel_on_done = cancel_tx.clone();
        let run_result = tokio::time::timeout(
            Duration::from_secs(10),
            predictor.run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                live_limit.clone(),
                cancel_rx,
                pause_rx,
                DirectHooks {
                    on_completed: Arc::new(move |_, _| {
                        if completed_for_hook.fetch_add(1, Ordering::AcqRel) + 1 >= 4 {
                            let _ = cancel_on_done.send(true);
                        }
                    }),
                    on_dropped: Arc::new(move |_, code| {
                        if code == "runtime_prediction_refused"
                            && refused_count.fetch_add(1, Ordering::AcqRel) + 1 == 2
                        {
                            drop_limit.store(2, Ordering::Release);
                        }
                    }),
                    ..noop_hooks()
                },
            ),
        )
        .await
        .expect("pipeline did not finish");
        let _ = predictor.stop();
        assert_eq!(run_result, Ok(()));
        assert_eq!(live_limit.load(Ordering::Acquire), 2);
        assert_eq!(completed_count.load(Ordering::Acquire), 4);
        let claims = seen_claims.lock().unwrap().clone();
        assert!(claims.len() >= 2, "expected multiple claims: {claims:?}");
        // Initial claim requested 4; once lowered to 2, all subsequent claims respect <= 2.
        assert_eq!(claims[0], (4, 4));
        for &(max_tasks, slots) in &claims[1..] {
            assert!(
                max_tasks <= 2 && slots <= 2,
                "claimer exceeded lowered capacity 2: {claims:?}"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_crash_on_one_lane_reports_model_unavailable_once_and_cancels_sibling() {
        let runtime = Arc::new(testing::DyingRuntime::build());
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let runtime_crash = runtime.clone();
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let barrier = barrier.clone();
                let runtime_crash = runtime_crash.clone();
                std::thread::spawn(move || {
                    let Some((_, path, _)) = read_http_request(&mut stream) else {
                        return;
                    };
                    if path == "/ping" {
                        write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                    } else {
                        // Hold until both concurrent predictions on this lane are in flight,
                        // then crash the sidecar and drop both connections simultaneously.
                        if barrier.wait().is_leader() {
                            runtime_crash.kill_now();
                        }
                    }
                });
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let failures = Arc::new(Mutex::new(Vec::<String>::new()));
        let failures_server = failures.clone();
        std::thread::spawn(move || {
            let mut handed = false;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let payload: Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                if path.ends_with("/worker/claim") {
                    if !handed {
                        handed = true;
                        let tasks: Vec<Value> = ["crash-1", "crash-2"]
                            .into_iter()
                            .map(|id| {
                                let task = sample_direct_task(id);
                                json!({
                                    "id": task.id,
                                    "taskId": task.task_id,
                                    "modelKey": task.model_key,
                                    "configJson": task.config_json,
                                    "inputKind": "image",
                                    "maxInputBytes": task.max_input_bytes,
                                    "inputBase64": task.input_base64,
                                    "expiresAt": task.expires_at,
                                    "executionDeadline": task.execution_deadline,
                                })
                            })
                            .collect();
                        write_json(&mut stream, 200, &json!({ "tasks": tasks }).to_string());
                    } else {
                        write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                    }
                } else if path.ends_with("/fail") {
                    if let Some(code) = payload["code"].as_str() {
                        failures_server.lock().unwrap().push(code.to_owned());
                    }
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 2);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let (_pause_tx, pause_rx) = watch::channel(false);
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            predictor.run_pipelined(
                transport,
                vec!["clip:test".to_owned()],
                Arc::new(AtomicUsize::new(2)),
                cancel_rx,
                pause_rx,
                noop_hooks(),
            ),
        )
        .await
        .expect("pipeline did not finish after crash");
        let _ = predictor.stop();
        assert_eq!(result.unwrap_err(), "runtime_prediction_interrupted");
        assert_eq!(predictor.failed_lane(), Some(runtime.manifest()));
        assert_eq!(
            *failures.lock().unwrap(),
            vec!["model-unavailable".to_owned(), "cancelled".to_owned()]
        );
    }

    #[tokio::test]
    async fn pause_drains_admitted_prediction_cleanly_without_claiming_more_and_escalates_on_cancel(
    ) {
        // Case A: User Pause stops claiming new work while letting an admitted prediction finish
        // and submit its result cleanly.
        let sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let sidecar_port = sidecar.local_addr().unwrap().port();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let finish_rx = Arc::new(Mutex::new(finish_rx));
        std::thread::spawn(move || {
            for socket in sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path == "/ping" {
                    write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                } else {
                    if let Some(tx) = started_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    let _ = finish_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                    write_json(&mut stream, 200, r#"{"ok":true}"#);
                }
            }
        });

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let events = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
        let events_server = events.clone();
        std::thread::spawn(move || {
            let mut seq = 0usize;
            for socket in server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let payload: Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                if path.ends_with("/worker/claim") {
                    seq += 1;
                    events_server
                        .lock()
                        .unwrap()
                        .push(("claim".to_owned(), Some(seq.to_string())));
                    let task = sample_direct_task(&format!("pause-{seq}"));
                    let reply = json!({
                        "tasks": [{
                            "id": task.id,
                            "taskId": task.task_id,
                            "modelKey": task.model_key,
                            "configJson": task.config_json,
                            "inputKind": "image",
                            "maxInputBytes": task.max_input_bytes,
                            "inputBase64": task.input_base64,
                            "expiresAt": task.expires_at,
                            "executionDeadline": task.execution_deadline,
                        }]
                    });
                    write_json(&mut stream, 200, &reply.to_string());
                } else if path.ends_with("/result") {
                    events_server
                        .lock()
                        .unwrap()
                        .push(("result".to_owned(), None));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else if path.ends_with("/fail") {
                    let code = payload["code"].as_str().map(str::to_owned);
                    events_server
                        .lock()
                        .unwrap()
                        .push(("fail".to_owned(), code));
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                }
            }
        });

        let runtime = testing::DyingRuntime::build();
        let mut predictor = runtime.start_direct_on("clip:test", sidecar_port, 1);
        let transport = Arc::new(WorkerTransport::test_direct(
            &format!("http://{server_addr}/"),
            true,
        ));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let (pause_tx, pause_rx) = watch::channel(false);
        let completed = Arc::new(AtomicUsize::new(0));
        let completed_hook = completed.clone();
        let pipeline = tokio::spawn(async move {
            let res = predictor
                .run_pipelined(
                    transport,
                    vec!["clip:test".to_owned()],
                    Arc::new(AtomicUsize::new(1)),
                    cancel_rx,
                    pause_rx,
                    DirectHooks {
                        on_completed: Arc::new(move |_, _| {
                            completed_hook.fetch_add(1, Ordering::AcqRel);
                        }),
                        ..noop_hooks()
                    },
                )
                .await;
            let _ = predictor.stop();
            res
        });

        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("prediction did not start")
            .unwrap();
        // Pause while the prediction is in flight: must wait for it instead of cancelling.
        pause_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !pipeline.is_finished(),
            "pause interrupted in-flight prediction instead of draining it"
        );
        finish_tx.send(()).unwrap();
        let res = tokio::time::timeout(Duration::from_secs(5), pipeline)
            .await
            .expect("paused pipeline did not drain")
            .unwrap();
        assert_eq!(res, Ok(()));
        assert_eq!(completed.load(Ordering::Acquire), 1);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                ("claim".to_owned(), Some("1".to_owned())),
                ("result".to_owned(), None),
            ]
        );

        // Case B: Hard cancel arriving after Pause immediately escalates and hands the task back.
        let slow_sidecar = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_port = slow_sidecar.local_addr().unwrap().port();
        let (slow_started_tx, slow_started_rx) = tokio::sync::oneshot::channel::<()>();
        let slow_started_tx = Arc::new(Mutex::new(Some(slow_started_tx)));
        std::thread::spawn(move || {
            for socket in slow_sidecar.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                if path == "/ping" {
                    write_json(&mut stream, 200, r#"{"status":"ok"}"#);
                } else {
                    if let Some(tx) = slow_started_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::thread::sleep(Duration::from_secs(10));
                    write_json(&mut stream, 200, r#"{"ok":true}"#);
                }
            }
        });

        let esc_server = TcpListener::bind("127.0.0.1:0").unwrap();
        let esc_addr = esc_server.local_addr().unwrap();
        let esc_fails = Arc::new(Mutex::new(Vec::<String>::new()));
        let esc_fails_server = esc_fails.clone();
        std::thread::spawn(move || {
            let mut handed = false;
            for socket in esc_server.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, path, body)) = read_http_request(&mut stream) else {
                    continue;
                };
                let envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let payload: Value = envelope["payload"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                if path.ends_with("/worker/claim") && !handed {
                    handed = true;
                    let task = sample_direct_task("pause-esc-1");
                    let reply = json!({
                        "tasks": [{
                            "id": task.id,
                            "taskId": task.task_id,
                            "modelKey": task.model_key,
                            "configJson": task.config_json,
                            "inputKind": "image",
                            "maxInputBytes": task.max_input_bytes,
                            "inputBase64": task.input_base64,
                            "expiresAt": task.expires_at,
                            "executionDeadline": task.execution_deadline,
                        }]
                    });
                    write_json(&mut stream, 200, &reply.to_string());
                } else if path.ends_with("/fail") {
                    if let Some(code) = payload["code"].as_str() {
                        esc_fails_server.lock().unwrap().push(code.to_owned());
                    }
                    write_json(&mut stream, 200, r#"{"accepted":true}"#);
                } else {
                    write_json(&mut stream, 200, r#"{"tasks":[]}"#);
                }
            }
        });

        let mut predictor2 = runtime.start_direct_on("clip:test", slow_port, 1);
        let transport2 = Arc::new(WorkerTransport::test_direct(
            &format!("http://{esc_addr}/"),
            true,
        ));
        let (cancel_tx2, cancel_rx2) = watch::channel(false);
        let (pause_tx2, pause_rx2) = watch::channel(false);
        let pipeline2 = tokio::spawn(async move {
            let res = predictor2
                .run_pipelined(
                    transport2,
                    vec!["clip:test".to_owned()],
                    Arc::new(AtomicUsize::new(1)),
                    cancel_rx2,
                    pause_rx2,
                    noop_hooks(),
                )
                .await;
            let _ = predictor2.stop();
            res
        });

        tokio::time::timeout(Duration::from_secs(5), slow_started_rx)
            .await
            .expect("slow prediction did not start")
            .unwrap();
        pause_tx2.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!pipeline2.is_finished());
        cancel_tx2.send(true).unwrap();
        let res2 = tokio::time::timeout(Duration::from_secs(3), pipeline2)
            .await
            .expect("hard cancel did not escalate during pause drain")
            .unwrap();
        assert_eq!(res2, Ok(()));
        assert_eq!(*esc_fails.lock().unwrap(), vec!["cancelled".to_owned()]);
    }

    #[tokio::test]
    async fn fd97_wait_ready_detects_crashing_lane_immediately_while_sibling_lane_is_loading() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::fs;
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-fd97-lanes-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        for dir in ["pack-crash", "pack-slow", "cache", "work", "compiler"] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        let bin_name = if cfg!(windows) {
            "python.exe"
        } else {
            "python"
        };
        let crash_src = root.join("compiler/crash.rs");
        fs::write(
            &crash_src,
            r#"use std::io::{self, Read};
fn main() {
    let mut gate = [0u8; 23];
    let _ = io::stdin().read_exact(&mut gate);
    eprintln!("ValueError: native_qwen_inventory_invalid");
    std::process::exit(3);
}"#,
        )
        .unwrap();
        let slow_src = root.join("compiler/slow.rs");
        fs::write(
            &slow_src,
            r#"use std::{io::{self, Read}, thread, time::Duration};
fn main() {
    let mut gate = [0u8; 23];
    let _ = io::stdin().read_exact(&mut gate);
    loop {
        thread::sleep(Duration::from_millis(50));
    }
}"#,
        )
        .unwrap();
        let compile = |src: &Path, dst_dir: &str| {
            let out = root.join("compiler").join(format!("{dst_dir}-{bin_name}"));
            assert!(std::process::Command::new("rustc")
                .arg(src)
                .arg("-o")
                .arg(&out)
                .status()
                .unwrap()
                .success());
            fs::copy(&out, root.join(dst_dir).join(bin_name)).unwrap();
        };
        compile(&crash_src, "pack-crash");
        compile(&slow_src, "pack-slow");

        let key = SigningKey::from_bytes(&[77; 32]);
        let verify_pack = |dir: &str, provider: &str| {
            let bytes = fs::read(root.join(dir).join(bin_name)).unwrap();
            let raw = serde_json::to_vec(&json!({
                "schemaVersion": 1,
                "protocolVersion": 1,
                "epoch": 1,
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "provider": provider,
                "python": bin_name,
                "sourceRevision": "dddddddddddddddddddddddddddddddddddddddd",
                "files": {
                    bin_name: {
                        "sha256": format!("{:x}", Sha256::digest(&bytes)),
                        "bytes": bytes.len()
                    }
                }
            }))
            .unwrap();
            crate::native_runtime::VerifiedRuntime::verify(
                &root.join(dir),
                &raw,
                &key.sign(&raw).to_bytes(),
                &[key.verifying_key()],
                1,
            )
            .unwrap()
        };
        let crash_pack = verify_pack("pack-crash", "CPUExecutionProvider");
        let slow_pack = verify_pack("pack-slow", "CoreMLExecutionProvider");

        // Reserve two distinct unbound loopback ports (nothing listens on either, so slow lane
        // remains "still loading" while crash lane exits immediately with status 3).
        let l0 = TcpListener::bind("127.0.0.1:0").unwrap();
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let (p0, p1) = (
            l0.local_addr().unwrap().port(),
            l1.local_addr().unwrap().port(),
        );
        drop((l0, l1));

        // Case 1: Lane 0 is still loading, Lane 1 crashes immediately -> caught promptly, Lane 1 blamed.
        let c0 = slow_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p0)
            .unwrap();
        let c1 = crash_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p1)
            .unwrap();
        let mut predictor = DirectPredictor {
            clients: vec![
                DirectLaneClient::new(p0, c0.authorization().to_owned()).unwrap(),
                DirectLaneClient::new(p1, c1.authorization().to_owned()).unwrap(),
            ],
            children: vec![
                Lane {
                    child: c0,
                    manifest_sha256: slow_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
                Lane {
                    child: c1,
                    manifest_sha256: crash_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
            ],
            model_to_lane: HashMap::new(),
            failed: None,
            in_hand_at_crash: 0,
            ready_checked: false,
            turn: None,
            turn_ended: false,
        };
        let (_tx, mut cancel_rx) = watch::channel(false);
        let began = Instant::now();
        let res = predictor
            .wait_ready_with_deadline(&mut cancel_rx, Duration::from_secs(15))
            .await;
        assert_eq!(res, Err("runtime_process_stopped".to_owned()));
        assert!(
            began.elapsed() < Duration::from_secs(6),
            "wait_ready stalled behind slow lane instead of detecting crash: {:?}",
            began.elapsed()
        );
        assert_eq!(predictor.failed_lane(), Some(crash_pack.manifest_sha256()));
        let report = predictor.exit_report().expect("missing crash exit_report");
        assert!(report.contains("3"), "unexpected exit status: {report}");
        assert!(
            report.contains("native_qwen_inventory_invalid"),
            "missing stderr detail: {report}"
        );
        assert_eq!(predictor.stop(), Ok(()));
        drop(predictor);

        // Case 2: Lane 0 crashes immediately while Lane 1 is still loading -> blames Lane 0 cleanly.
        let c0 = crash_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p0)
            .unwrap();
        let c1 = slow_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p1)
            .unwrap();
        let mut predictor2 = DirectPredictor {
            clients: vec![
                DirectLaneClient::new(p0, c0.authorization().to_owned()).unwrap(),
                DirectLaneClient::new(p1, c1.authorization().to_owned()).unwrap(),
            ],
            children: vec![
                Lane {
                    child: c0,
                    manifest_sha256: crash_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
                Lane {
                    child: c1,
                    manifest_sha256: slow_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
            ],
            model_to_lane: HashMap::new(),
            failed: None,
            in_hand_at_crash: 0,
            ready_checked: false,
            turn: None,
            turn_ended: false,
        };
        let res2 = predictor2
            .wait_ready_with_deadline(&mut cancel_rx, Duration::from_secs(5))
            .await;
        assert_eq!(res2, Err("runtime_process_stopped".to_owned()));
        assert_eq!(predictor2.failed_lane(), Some(crash_pack.manifest_sha256()));
        let report2 = predictor2.exit_report().expect("missing crash exit_report");
        assert!(report2.contains("native_qwen_inventory_invalid"));
        assert_eq!(predictor2.stop(), Ok(()));
        drop(predictor2);

        // Case 3 (Finding 1): When `self.failed` points to a still-running lane (whose own
        // `exit_report()` is `None`), `DirectPredictor::exit_report()` must return `None` rather
        // than falling back to another lane's stderr.
        let c0 = slow_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p0)
            .unwrap();
        let c1 = crash_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), p1)
            .unwrap();
        let mut predictor3 = DirectPredictor {
            clients: vec![
                DirectLaneClient::new(p0, c0.authorization().to_owned()).unwrap(),
                DirectLaneClient::new(p1, c1.authorization().to_owned()).unwrap(),
            ],
            children: vec![
                Lane {
                    child: c0,
                    manifest_sha256: slow_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
                Lane {
                    child: c1,
                    manifest_sha256: crash_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
            ],
            model_to_lane: HashMap::new(),
            failed: Some(0), // blame still-running lane 0 while lane 1 crashed
            in_hand_at_crash: 0,
            ready_checked: false,
            turn: None,
            turn_ended: false,
        };
        // Wait with a bounded handshake for lane 1 to actually exit so its stderr is drained.
        let exit_wait_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while predictor3.children[1].child.is_running().unwrap_or(true) {
            assert!(
                std::time::Instant::now() < exit_wait_deadline,
                "lane 1 fixture child did not exit within 5s"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            predictor3.exit_report(),
            None,
            "exit_report must stay strictly paired with failed lane 0"
        );
        predictor3.failed = Some(1);
        assert!(predictor3
            .exit_report()
            .is_some_and(|r| r.contains("native_qwen_inventory_invalid")));
        assert_eq!(predictor3.stop(), Ok(()));
        drop(predictor3);

        // Case 4 (Finding 2): Lane 0 passes `/ping`, then exits while Lane 1's `/ping` is in
        // flight -> final post-ping liveness recheck catches Lane 0's exit and blames Lane 0.
        let die_flag = root.join("die-after-ping");
        let die_port_file = root.join("die-ready-port");
        let die_src = root.join("compiler/die_on_flag.rs");
        fs::write(
            &die_src,
            r#"use std::{fs, io::{self, Read}, net::TcpListener, path::PathBuf, thread, time::Duration};
fn main() {
    let mut gate = [0u8; 23];
    let _ = io::stdin().read_exact(&mut gate);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let port_file = PathBuf::from(env!("DIE_PORT_FILE"));
    let _ = fs::write(&port_file, port.to_string());
    let _held = thread::spawn(move || {
        let mut sockets = Vec::new();
        for conn in listener.incoming() {
            if let Ok(s) = conn {
                sockets.push(s);
            }
        }
    });
    let flag = PathBuf::from(env!("DIE_AFTER_PING_FLAG"));
    loop {
        if flag.exists() {
            eprintln!("lane0_exited_during_sibling_ping");
            std::process::exit(3);
        }
        thread::sleep(Duration::from_millis(5));
    }
}"#,
        )
        .unwrap();
        let die_dir = root.join("pack-die");
        fs::create_dir(&die_dir).unwrap();
        let die_out = root.join("compiler").join(format!("pack-die-{bin_name}"));
        assert!(std::process::Command::new("rustc")
            .env("DIE_AFTER_PING_FLAG", &die_flag)
            .env("DIE_PORT_FILE", &die_port_file)
            .arg(&die_src)
            .arg("-o")
            .arg(&die_out)
            .status()
            .unwrap()
            .success());
        fs::copy(&die_out, die_dir.join(bin_name)).unwrap();
        let die_pack = verify_pack("pack-die", "CPUExecutionProvider");

        let ping0 = TcpListener::bind("127.0.0.1:0").unwrap();
        let ping0_port = ping0.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in ping0.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, _, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                write_json(&mut stream, 200, r#"{"status":"ok"}"#);
            }
        });
        let ping1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let ping1_port = ping1.local_addr().unwrap().port();
        let flag_for_ping1 = die_flag.clone();
        let port_file_for_ping1 = die_port_file.clone();
        std::thread::spawn(move || {
            use std::io::Read;
            for socket in ping1.incoming() {
                let Ok(mut stream) = socket else { break };
                let Some((_, _, _)) = read_http_request(&mut stream) else {
                    continue;
                };
                // Wait for lane 0's exit-handshake socket, trigger its exit, then wait for
                // kernel EOF on the held connection before releasing lane 1's 200 response.
                let handshake_deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut held = None;
                while std::time::Instant::now() < handshake_deadline {
                    if let Ok(text) = fs::read_to_string(&port_file_for_ping1) {
                        if let Ok(p) = text.trim().parse::<u16>() {
                            if let Ok(conn) = std::net::TcpStream::connect(("127.0.0.1", p)) {
                                let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                                held = Some(conn);
                                break;
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let _ = fs::write(&flag_for_ping1, b"1");
                if let Some(mut conn) = held {
                    let mut drained = Vec::new();
                    let _ = conn.read_to_end(&mut drained);
                }
                std::thread::sleep(Duration::from_millis(20));
                write_json(&mut stream, 200, r#"{"status":"ok"}"#);
            }
        });
        let c0 = die_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), ping0_port)
            .unwrap();
        let c1 = slow_pack
            .start_sidecar(&root.join("cache"), &root.join("work"), ping1_port)
            .unwrap();
        let mut predictor4 = DirectPredictor {
            clients: vec![
                DirectLaneClient::new(ping0_port, c0.authorization().to_owned()).unwrap(),
                DirectLaneClient::new(ping1_port, c1.authorization().to_owned()).unwrap(),
            ],
            children: vec![
                Lane {
                    child: c0,
                    manifest_sha256: die_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
                Lane {
                    child: c1,
                    manifest_sha256: slow_pack.manifest_sha256().to_owned(),
                    at_once: 1,
                },
            ],
            model_to_lane: HashMap::new(),
            failed: None,
            in_hand_at_crash: 0,
            ready_checked: false,
            turn: None,
            turn_ended: false,
        };
        let res4 = predictor4
            .wait_ready_with_deadline(&mut cancel_rx, Duration::from_secs(5))
            .await;
        assert_eq!(res4, Err("runtime_process_stopped".to_owned()));
        assert_eq!(predictor4.failed_lane(), Some(die_pack.manifest_sha256()));
        assert!(predictor4
            .exit_report()
            .is_some_and(|r| r.contains("lane0_exited_during_sibling_ping")));
        assert_eq!(predictor4.stop(), Ok(()));
        drop(predictor4);

        let _ = fs::remove_dir_all(&root);
    }
}

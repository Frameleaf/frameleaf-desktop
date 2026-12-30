//! Measured per-workload and per-model device throughput (`perHour`, items/hour) observed on this
//! computer from qualification runs and completed inference tasks, persisted locally across
//! restarts so the server and Setup can estimate scan times from real hardware speed.
//!
//! # Measurement contract
//!
//! - **Units:** Every value in `workloadRates` is **whole-device throughput in items completed per
//!   hour on this computer** (clamped to `1..=MAX_PER_HOUR`). The server's
//!   `desktopFleet[].qualifiedWorkloads[].perHour` and Setup's first-scan estimator consume this
//!   rate directly without multiplying by slot concurrency.
//! - **Measured stage:** Every sample times **local inference execution only** — excluding
//!   batch-claim queue wait, input download/decoding/temp-file staging, and result upload:
//!   - Qualification runs record `warmMilliseconds` (ONNX) or the second `qwenExecution.coldMilliseconds`
//!     run (llama.cpp), which time local inference on the qualification fixture.
//!   - Live direct (`native_predictor::run_pipelined`) and legacy (`native_predictor::run_claimed`)
//!     tasks wrap only the local prediction call with [`start_inference`] / [`InferenceGuard`].
//! - **Multi-slot concurrency:** Live inference tracks active slots per key across concurrent lanes.
//!   Each completed wave records `busy_elapsed_ms / completed_items` as the effective device interval
//!   per item (`completed_items / busy_elapsed_hours`), so e.g. 8 concurrent slots each taking 1 s
//!   report 28,800 items/hour rather than a single slot's 3,600 items/hour, while idle gaps between
//!   bursts and failed/cancelled attempts are excluded.
//! - **Keying:** Measurements update both the exact `model_key` (`<workload>:<sha256>`) and its bare
//!   workload prefix (`clip`, `face`, `description`, `ocr`, `transcription`), except CLIP text
//!   queries (`skip_workload_aggregate = true`), which update only their exact model key so fast
//!   text lookups do not skew image-scan throughput.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SCHEMA_VERSION: u32 = 1;
/// Exponential moving average smoothing factor once a workload has warmed past initial samples.
const EMA_ALPHA: f64 = 0.25;
/// Upper bound on a single item duration that still counts as a throughput sample (10 minutes).
const MAX_SAMPLE_MS: f64 = 600_000.0;
/// Floor on effective item duration when converting to items/hour so synthetic sub-ms values never explode.
const MIN_EFFECTIVE_MS: f64 = 1.0;
/// Upper bound on reported items/hour, matching the server's telemetry schema.
pub(crate) const MAX_PER_HOUR: u32 = 1_000_000;
/// Maximum number of persisted / reported keys so state and wire payloads stay bounded.
const MAX_RATE_KEYS: usize = 64;
/// Maximum on-disk file size accepted when loading persisted rates.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// Minimum wall-clock interval between periodic disk flushes during high-throughput bursts.
const PERSIST_MIN_INTERVAL: Duration = Duration::from_secs(10);
/// Flush after this many updates even if the burst is still active.
const PERSIST_EVERY_UPDATES: u32 = 25;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RateEntry {
    pub ema_ms: f64,
    pub samples: u32,
    pub per_hour: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedRates {
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, RateEntry>,
}

/// Convert a positive finite milliseconds-per-item timing into items/hour.
pub(crate) fn ms_to_per_hour(ms: f64) -> Option<u32> {
    if !ms.is_finite() || ms <= 0.0 || ms > MAX_SAMPLE_MS {
        return None;
    }
    let effective = ms.max(MIN_EFFECTIVE_MS);
    let raw = (3_600_000.0 / effective).round();
    if !raw.is_finite() {
        return None;
    }
    Some(raw.clamp(1.0, MAX_PER_HOUR as f64) as u32)
}

/// Extract a representative milliseconds-per-item timing from a qualification report JSON object.
pub(crate) fn qualification_ms(report: &Value) -> Option<f64> {
    if let Some(warm) = report
        .get("warmMilliseconds")
        .and_then(Value::as_f64)
        .filter(|&ms| ms.is_finite() && ms > 0.0 && ms <= MAX_SAMPLE_MS)
    {
        return Some(warm);
    }
    // Description models run through llama.cpp (`qwen-gguf`), which records two cold runs;
    // take the second run when positive, falling back to the first.
    if let Some(runs) = report
        .pointer("/qwenExecution/coldMilliseconds")
        .and_then(Value::as_array)
    {
        let valid: Vec<f64> = runs
            .iter()
            .filter_map(Value::as_f64)
            .filter(|&ms| ms.is_finite() && ms > 0.0 && ms <= MAX_SAMPLE_MS)
            .collect();
        if let Some(&second) = valid.get(1).or_else(|| valid.first()) {
            return Some(second);
        }
    }
    None
}

fn valid_rate_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 256 && key.bytes().all(|b| b.is_ascii_graphic())
}

fn workload_prefix(model_key: &str) -> Option<&str> {
    let prefix = model_key.split(':').next()?;
    valid_rate_key(prefix).then_some(prefix)
}

fn for_each_tracked_key(model_key: &str, skip_workload_aggregate: bool, mut f: impl FnMut(&str)) {
    if !valid_rate_key(model_key) {
        return;
    }
    f(model_key);
    if !skip_workload_aggregate {
        if let Some(workload) = workload_prefix(model_key) {
            if workload != model_key {
                f(workload);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ActiveWindow {
    active: u32,
    peak_active: u32,
    completed: u32,
    busy_since: Instant,
}

/// Rolling EMA store for measured per-model and per-workload device throughput rates.
#[derive(Debug)]
pub(crate) struct WorkloadRateStore {
    path: Option<PathBuf>,
    entries: BTreeMap<String, RateEntry>,
    active_windows: BTreeMap<String, ActiveWindow>,
    dirty_updates: u32,
    last_saved: Option<Instant>,
}

impl Default for WorkloadRateStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl WorkloadRateStore {
    pub(crate) fn in_memory() -> Self {
        Self {
            path: None,
            entries: BTreeMap::new(),
            active_windows: BTreeMap::new(),
            dirty_updates: 0,
            last_saved: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn load(path: PathBuf) -> Self {
        let entries = read_persisted(&path).unwrap_or_default();
        Self {
            path: Some(path),
            entries,
            active_windows: BTreeMap::new(),
            dirty_updates: 0,
            last_saved: None,
        }
    }

    /// Fold one positive finite sample (in milliseconds) into `key`'s rolling EMA.
    /// Returns the updated `perHour` if the sample was accepted.
    pub(crate) fn record_key_ms(&mut self, key: &str, ms: f64) -> Option<u32> {
        if !valid_rate_key(key) {
            return None;
        }
        let initial_per_hour = ms_to_per_hour(ms)?;
        if !self.entries.contains_key(key) && self.entries.len() >= MAX_RATE_KEYS {
            return None;
        }
        let entry = self.entries.entry(key.to_owned()).or_insert(RateEntry {
            ema_ms: ms,
            samples: 0,
            per_hour: initial_per_hour,
        });
        if entry.samples == 0 {
            entry.ema_ms = ms;
            entry.samples = 1;
        } else {
            // Use running mean for the first 3 samples, then steady EMA (`EMA_ALPHA`),
            // so a single slow warm-up item does not skew early estimates for long.
            let next_samples = entry.samples.saturating_add(1);
            let alpha = EMA_ALPHA.max(1.0 / (next_samples as f64));
            entry.ema_ms = alpha * ms + (1.0 - alpha) * entry.ema_ms;
            entry.samples = next_samples;
        }
        let per_hour = ms_to_per_hour(entry.ema_ms)?;
        entry.per_hour = per_hour;
        self.dirty_updates = self.dirty_updates.saturating_add(1);
        Some(per_hour)
    }

    /// Record a measurement for `model_key`, and also fold it into the bare workload key
    /// (`model_key`'s prefix before `:`) unless `skip_workload_aggregate` is set (used for
    /// CLIP text queries so sub-10ms text queries do not skew photo-scan throughput).
    pub(crate) fn record_sample(
        &mut self,
        model_key: &str,
        ms: f64,
        skip_workload_aggregate: bool,
        flush_now: bool,
    ) -> Option<u32> {
        let is_first = !self.entries.contains_key(model_key);
        let rate = self.record_key_ms(model_key, ms)?;
        if !skip_workload_aggregate {
            if let Some(workload) = workload_prefix(model_key) {
                if workload != model_key {
                    let _ = self.record_key_ms(workload, ms);
                }
            }
        }
        self.maybe_persist(is_first, flush_now, Instant::now());
        Some(rate)
    }

    /// Mark one local inference call as in flight for `model_key` (and its bare workload key unless
    /// `skip_workload_aggregate` is set).
    pub(crate) fn begin_inference_at(
        &mut self,
        model_key: &str,
        skip_workload_aggregate: bool,
        now: Instant,
    ) {
        for_each_tracked_key(model_key, skip_workload_aggregate, |key| {
            let window = self
                .active_windows
                .entry(key.to_owned())
                .or_insert(ActiveWindow {
                    active: 0,
                    peak_active: 0,
                    completed: 0,
                    busy_since: now,
                });
            window.active = window.active.saturating_add(1);
            window.peak_active = window.peak_active.max(window.active);
        });
    }

    /// Mark one local inference call as finished. Completed waves fold `busy_elapsed_ms / completed`
    /// into the EMA so concurrent slots report true whole-device throughput in items/hour.
    pub(crate) fn finish_inference_at(
        &mut self,
        model_key: &str,
        skip_workload_aggregate: bool,
        succeeded: bool,
        now: Instant,
    ) {
        let mut recorded_any = false;
        let mut any_first = false;
        for_each_tracked_key(model_key, skip_workload_aggregate, |key| {
            let Some(window) = self.active_windows.get_mut(key) else {
                return;
            };
            window.active = window.active.saturating_sub(1);
            if succeeded {
                window.completed = window.completed.saturating_add(1);
            }
            let close_window = window.active == 0 || window.completed >= window.peak_active.max(1);
            if !close_window {
                return;
            }
            let completed = window.completed;
            let elapsed_ms = now
                .saturating_duration_since(window.busy_since)
                .as_secs_f64()
                * 1000.0;
            let still_active = window.active;
            if still_active == 0 {
                self.active_windows.remove(key);
            } else {
                window.busy_since = now;
                window.completed = 0;
                window.peak_active = still_active;
            }
            if completed > 0 {
                let effective_ms = elapsed_ms / (completed as f64);
                let is_first = !self.entries.contains_key(key);
                if self.record_key_ms(key, effective_ms).is_some() {
                    recorded_any = true;
                    any_first |= is_first;
                }
            }
        });
        if recorded_any {
            self.maybe_persist(any_first, false, now);
        }
    }

    fn maybe_persist(&mut self, is_first: bool, flush_now: bool, now: Instant) {
        let due = flush_now
            || is_first
            || self.dirty_updates >= PERSIST_EVERY_UPDATES
            || self
                .last_saved
                .is_none_or(|saved| now.saturating_duration_since(saved) >= PERSIST_MIN_INTERVAL);
        if due {
            self.save_at(now);
        }
    }

    /// Record a qualification fixture report's timing and persist immediately.
    pub(crate) fn record_qualification(
        &mut self,
        model_key: &str,
        report: &Value,
        skip_workload_aggregate: bool,
    ) -> Option<u32> {
        let ms = qualification_ms(report)?;
        self.record_sample(model_key, ms, skip_workload_aggregate, true)
    }

    /// Snapshot of all valid measured `perHour` rates suitable for `DesktopHardwareProfile`.
    pub(crate) fn snapshot(&self) -> BTreeMap<String, u32> {
        self.entries
            .iter()
            .filter(|(k, v)| valid_rate_key(k) && v.per_hour > 0 && v.per_hour <= MAX_PER_HOUR)
            .take(MAX_RATE_KEYS)
            .map(|(k, v)| (k.clone(), v.per_hour))
            .collect()
    }

    /// Persist the current rate table atomically to disk when backed by a file path.
    pub(crate) fn save(&mut self) {
        self.save_at(Instant::now());
    }

    fn save_at(&mut self, now: Instant) {
        let Some(ref path) = self.path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let persisted = PersistedRates {
            schema_version: SCHEMA_VERSION,
            entries: self.entries.clone(),
        };
        let Ok(raw) = serde_json::to_vec(&persisted) else {
            return;
        };
        let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        if std::fs::write(&temporary, raw).is_ok() && std::fs::rename(&temporary, path).is_ok() {
            self.dirty_updates = 0;
            self.last_saved = Some(now);
        } else {
            let _ = std::fs::remove_file(temporary);
        }
    }
}

fn read_persisted(path: &Path) -> Option<BTreeMap<String, RateEntry>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    let parsed: PersistedRates = serde_json::from_slice(&raw).ok()?;
    if parsed.schema_version != SCHEMA_VERSION {
        return None;
    }
    let mut cleaned = BTreeMap::new();
    for (key, mut entry) in parsed.entries {
        if cleaned.len() >= MAX_RATE_KEYS || !valid_rate_key(&key) {
            continue;
        }
        let Some(recomputed) = ms_to_per_hour(entry.ema_ms) else {
            continue;
        };
        if entry.samples == 0 {
            entry.samples = 1;
        }
        entry.per_hour = recomputed;
        cleaned.insert(key, entry);
    }
    Some(cleaned)
}

/// Whether the measured rates changed enough since the last telemetry push to warrant
/// refreshing the server promptly (first rate for any key, or >= 15% change on any key).
pub(crate) fn rates_meaningfully_changed(
    previous: &BTreeMap<String, u32>,
    current: &BTreeMap<String, u32>,
) -> bool {
    if current.is_empty() {
        return false;
    }
    for (key, &now) in current {
        match previous.get(key) {
            None => return true,
            Some(&0) => return true,
            Some(&before) => {
                let diff = (now as f64 - before as f64).abs();
                if diff / (before as f64) >= 0.15 {
                    return true;
                }
            }
        }
    }
    false
}

static STORE: OnceLock<Mutex<WorkloadRateStore>> = OnceLock::new();

fn global_store() -> &'static Mutex<WorkloadRateStore> {
    STORE.get_or_init(|| Mutex::new(WorkloadRateStore::in_memory()))
}

/// Bind the global store to `data_dir/workload-rates.json`, loading any persisted entries
/// and keeping any measurements already taken earlier in this process.
pub(crate) fn init(data_dir: &Path) {
    let path = data_dir.join("workload-rates.json");
    let mut guard = global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.path.as_deref() == Some(path.as_path()) {
        return;
    }
    let loaded = read_persisted(&path).unwrap_or_default();
    let in_memory = std::mem::take(&mut guard.entries);
    guard.entries = loaded;
    for (key, entry) in in_memory {
        if guard.entries.len() < MAX_RATE_KEYS || guard.entries.contains_key(&key) {
            guard.entries.insert(key, entry);
        }
    }
    guard.path = Some(path);
}

/// RAII guard timing one in-flight local inference call for whole-device throughput accounting.
///
/// Call [`InferenceGuard::complete`] when inference succeeds. Dropping the guard without calling
/// `complete` releases the active slot without counting a completion (failures, timeouts, cancels).
pub(crate) struct InferenceGuard {
    model_key: String,
    skip_workload_aggregate: bool,
    active: bool,
}

impl InferenceGuard {
    pub(crate) fn complete(mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut guard = global_store()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.finish_inference_at(
            &self.model_key,
            self.skip_workload_aggregate,
            true,
            Instant::now(),
        );
    }
}

impl Drop for InferenceGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut guard = global_store()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.finish_inference_at(
            &self.model_key,
            self.skip_workload_aggregate,
            false,
            Instant::now(),
        );
    }
}

pub(crate) fn start_inference(model_key: &str, skip_workload_aggregate: bool) -> InferenceGuard {
    if !valid_rate_key(model_key) {
        return InferenceGuard {
            model_key: String::new(),
            skip_workload_aggregate,
            active: false,
        };
    }
    let mut guard = global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.begin_inference_at(model_key, skip_workload_aggregate, Instant::now());
    InferenceGuard {
        model_key: model_key.to_owned(),
        skip_workload_aggregate,
        active: true,
    }
}

pub(crate) fn record_qualification(model_key: &str, report: &Value, skip_workload_aggregate: bool) {
    let mut guard = global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = guard.record_qualification(model_key, report, skip_workload_aggregate);
}

pub(crate) fn flush() {
    let mut guard = global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.dirty_updates > 0 {
        guard.save();
    }
}

pub(crate) fn snapshot() -> BTreeMap<String, u32> {
    global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "frameleaf-workload-rates-{label}-{}.json",
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn converts_milliseconds_to_items_per_hour_with_safe_bounds() {
        assert_eq!(ms_to_per_hour(1000.0), Some(3_600));
        assert_eq!(ms_to_per_hour(250.0), Some(14_400));
        assert_eq!(ms_to_per_hour(400.0), Some(9_000));
        assert_eq!(ms_to_per_hour(0.05), Some(MAX_PER_HOUR));
        assert_eq!(ms_to_per_hour(0.0), None);
        assert_eq!(ms_to_per_hour(-5.0), None);
        assert_eq!(ms_to_per_hour(f64::NAN), None);
        assert_eq!(ms_to_per_hour(f64::INFINITY), None);
        assert_eq!(ms_to_per_hour(MAX_SAMPLE_MS + 1.0), None);
    }

    #[test]
    fn extracts_qualification_timing_from_onnx_and_qwen_reports() {
        let onnx = json!({ "warmMilliseconds": 180.0, "coldMilliseconds": 900.0 });
        assert_eq!(qualification_ms(&onnx), Some(180.0));

        let qwen = json!({
            "engine": "qwen-gguf",
            "qwenExecution": { "coldMilliseconds": [4200.0, 2400.0] }
        });
        assert_eq!(qualification_ms(&qwen), Some(2400.0));

        assert_eq!(qualification_ms(&json!({})), None);
        assert_eq!(qualification_ms(&json!({ "warmMilliseconds": 0.0 })), None);
    }

    #[test]
    fn smooths_samples_with_initial_mean_then_ema() {
        let mut store = WorkloadRateStore::in_memory();
        // Sample 1: 1000 ms -> 3600/h
        assert_eq!(store.record_key_ms("clip", 1000.0), Some(3_600));
        // Sample 2: 500 ms -> exact average = 750 ms -> 4800/h
        assert_eq!(store.record_key_ms("clip", 500.0), Some(4_800));
        // Sample 3: 750 ms -> exact average = 750 ms -> 4800/h
        assert_eq!(store.record_key_ms("clip", 750.0), Some(4_800));
        // Sample 4: 350 ms -> EMA(0.25) = 0.25*350 + 0.75*750 = 650 ms -> 5538/h
        assert_eq!(store.record_key_ms("clip", 350.0), Some(5_538));
        assert_eq!(store.entries["clip"].samples, 4);
    }

    #[test]
    fn records_model_key_and_workload_aggregate_while_skipping_clip_text_aggregate() {
        let mut store = WorkloadRateStore::in_memory();
        let image_key = format!("clip:{}", "a".repeat(64));
        let text_key = format!("clip:{}", "b".repeat(64));

        // Text query should only update its exact model key, not the bare `clip` aggregate.
        assert_eq!(
            store.record_sample(&text_key, 10.0, true, false),
            Some(360_000)
        );
        assert!(store.snapshot().contains_key(&text_key));
        assert!(!store.snapshot().contains_key("clip"));

        // Image embedding updates both its exact model key and the bare `clip` workload rate.
        assert_eq!(
            store.record_sample(&image_key, 400.0, false, false),
            Some(9_000)
        );
        assert_eq!(store.snapshot().get(&image_key), Some(&9_000));
        assert_eq!(store.snapshot().get("clip"), Some(&9_000));
    }

    #[test]
    fn persists_and_reloads_rates_cleanly_across_restarts() {
        let path = temp_path("persist");
        {
            let mut store = WorkloadRateStore::load(path.clone());
            let key = format!("face:{}", "c".repeat(64));
            let report = json!({ "warmMilliseconds": 200.0 });
            assert_eq!(
                store.record_qualification(&key, &report, false),
                Some(18_000)
            );
            assert_eq!(store.record_sample(&key, 600.0, false, true), Some(9_000));
        }
        let reloaded = WorkloadRateStore::load(path.clone());
        let snap = reloaded.snapshot();
        assert_eq!(snap.get("face"), Some(&9_000));
        assert_eq!(snap.get(&format!("face:{}", "c".repeat(64))), Some(&9_000));

        // Corrupt / wrong-schema files fall back cleanly to empty without crashing.
        std::fs::write(&path, b"{not json").unwrap();
        assert!(WorkloadRateStore::load(path.clone()).snapshot().is_empty());
        std::fs::write(&path, br#"{"schemaVersion":99,"entries":{}}"#).unwrap();
        assert!(WorkloadRateStore::load(path.clone()).snapshot().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn detects_meaningful_rate_changes_for_telemetry_refresh() {
        let mut prev = BTreeMap::new();
        let mut cur = BTreeMap::new();
        assert!(!rates_meaningfully_changed(&prev, &cur));

        // First measurement triggers refresh.
        cur.insert("clip".to_owned(), 8000);
        assert!(rates_meaningfully_changed(&prev, &cur));

        // Small jitter (< 15%) does not trigger extra traffic.
        prev.insert("clip".to_owned(), 8000);
        cur.insert("clip".to_owned(), 8500);
        assert!(!rates_meaningfully_changed(&prev, &cur));

        // Significant shift (>= 15%) triggers refresh.
        cur.insert("clip".to_owned(), 9500);
        assert!(rates_meaningfully_changed(&prev, &cur));
    }

    #[test]
    fn concurrent_inference_slots_report_device_throughput_not_single_slot_rate() {
        let mut store = WorkloadRateStore::in_memory();
        let key = format!("clip:{}", "d".repeat(64));
        let t0 = Instant::now();

        // Eight concurrent slots each taking 1,000 ms complete 28,800 items/hour on the device,
        // not a single slot's 3,600 items/hour.
        for _ in 0..8 {
            store.begin_inference_at(&key, false, t0);
        }
        let t1 = t0 + Duration::from_secs(1);
        for _ in 0..8 {
            store.finish_inference_at(&key, false, true, t1);
        }

        let snap = store.snapshot();
        assert_eq!(snap.get(&key), Some(&28_800));
        assert_eq!(snap.get("clip"), Some(&28_800));
        assert!(store.active_windows.is_empty());
    }

    #[test]
    fn sustained_multi_slot_pipeline_emits_steady_windows_and_excludes_idle_gaps() {
        let mut store = WorkloadRateStore::in_memory();
        let key = format!("face:{}", "e".repeat(64));
        let t0 = Instant::now();

        // 4 concurrent slots start together and refill each freed slot as tasks complete so
        // active concurrency stays at 4 without ever dropping to 0.
        for _ in 0..4 {
            store.begin_inference_at(&key, false, t0);
        }
        let t1 = t0 + Duration::from_secs(1);
        for _ in 0..4 {
            store.finish_inference_at(&key, false, true, t1);
            store.begin_inference_at(&key, false, t1);
        }
        assert_eq!(store.snapshot().get("face"), Some(&14_400));

        // Second steady wave completes 1 second later and drains to idle.
        let t2 = t1 + Duration::from_secs(1);
        for _ in 0..4 {
            store.finish_inference_at(&key, false, true, t2);
        }
        assert_eq!(store.snapshot().get("face"), Some(&14_400));
        assert!(store.active_windows.is_empty());

        // A 5-minute idle gap before the next 4-slot wave does not dilute measured throughput.
        let t3 = t2 + Duration::from_secs(300);
        for _ in 0..4 {
            store.begin_inference_at(&key, false, t3);
        }
        let t4 = t3 + Duration::from_secs(1);
        for _ in 0..4 {
            store.finish_inference_at(&key, false, true, t4);
        }
        assert_eq!(store.snapshot().get("face"), Some(&14_400));
    }

    #[test]
    fn failed_or_cancelled_inference_never_inflates_throughput() {
        let mut store = WorkloadRateStore::in_memory();
        let key = format!("ocr:{}", "f".repeat(64));
        let t0 = Instant::now();

        // Single failed task records nothing and clears its active window.
        store.begin_inference_at(&key, false, t0);
        store.finish_inference_at(&key, false, false, t0 + Duration::from_secs(1));
        assert!(store.snapshot().is_empty());
        assert!(store.active_windows.is_empty());

        // 7 of 8 concurrent tasks succeed in 1 second -> 7 items/sec = 25,200 items/hour.
        let t1 = t0 + Duration::from_secs(2);
        for _ in 0..8 {
            store.begin_inference_at(&key, false, t1);
        }
        let t2 = t1 + Duration::from_secs(1);
        for _ in 0..7 {
            store.finish_inference_at(&key, false, true, t2);
        }
        store.finish_inference_at(&key, false, false, t2);
        assert_eq!(store.snapshot().get("ocr"), Some(&25_200));
        assert!(store.active_windows.is_empty());
    }

    #[test]
    fn clip_text_and_image_active_windows_stay_isolated() {
        let mut store = WorkloadRateStore::in_memory();
        let image_key = format!("clip:{}", "1".repeat(64));
        let text_key = format!("clip:{}", "2".repeat(64));
        let t0 = Instant::now();

        store.begin_inference_at(&image_key, false, t0);
        store.begin_inference_at(&text_key, true, t0);
        // Fast text query finishes in 10 ms while image embedding takes 500 ms.
        store.finish_inference_at(&text_key, true, true, t0 + Duration::from_millis(10));
        assert_eq!(store.snapshot().get(&text_key), Some(&360_000));
        assert!(!store.snapshot().contains_key("clip"));

        store.finish_inference_at(&image_key, false, true, t0 + Duration::from_millis(500));
        assert_eq!(store.snapshot().get(&image_key), Some(&7_200));
        assert_eq!(store.snapshot().get("clip"), Some(&7_200));
    }

    #[test]
    fn deferred_persistence_waits_for_flush_between_recent_waves() {
        let path = temp_path("deferred");
        let key = format!("clip:{}", "9".repeat(64));
        let t0 = Instant::now();
        {
            let mut store = WorkloadRateStore::load(path.clone());
            // First wave persists immediately because the key is new.
            store.begin_inference_at(&key, false, t0);
            store.finish_inference_at(&key, false, true, t0 + Duration::from_millis(500));
            assert_eq!(store.dirty_updates, 0);

            // Second wave 1 second later stays deferred in memory (not written on every task).
            let t1 = t0 + Duration::from_secs(1);
            store.begin_inference_at(&key, false, t1);
            store.finish_inference_at(&key, false, true, t1 + Duration::from_millis(250));
            assert!(store.dirty_updates > 0);

            let on_disk_before_flush = WorkloadRateStore::load(path.clone()).snapshot();
            assert_eq!(on_disk_before_flush.get("clip"), Some(&7_200));

            // Flushing on worker stop persists the updated rolling estimate (375 ms -> 9,600/h).
            store.save();
            assert_eq!(store.dirty_updates, 0);
        }
        let reloaded = WorkloadRateStore::load(path.clone()).snapshot();
        assert_eq!(reloaded.get("clip"), Some(&9_600));
        let _ = std::fs::remove_file(path);
    }
}

//! Measured per-workload and per-model throughput (`perHour`, items/hour) observed on this
//! computer from qualification runs and completed inference tasks, persisted locally across
//! restarts so the server and Setup can estimate scan times from real hardware speed.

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

/// Rolling EMA store for measured per-model and per-workload throughput rates.
#[derive(Debug)]
pub(crate) struct WorkloadRateStore {
    path: Option<PathBuf>,
    entries: BTreeMap<String, RateEntry>,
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
        let due = flush_now
            || is_first
            || self.dirty_updates >= PERSIST_EVERY_UPDATES
            || self
                .last_saved
                .is_none_or(|saved| saved.elapsed() >= PERSIST_MIN_INTERVAL);
        if due {
            self.save();
        }
        Some(rate)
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
            self.last_saved = Some(Instant::now());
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
            Some(&before) if before == 0 => return true,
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

pub(crate) fn record_task(model_key: &str, took: Duration, skip_workload_aggregate: bool) {
    let ms = took.as_secs_f64() * 1000.0;
    let mut guard = global_store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = guard.record_sample(model_key, ms, skip_workload_aggregate, false);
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
}

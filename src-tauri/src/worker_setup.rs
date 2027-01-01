use crate::{
    connection::SavedConnection,
    model_cache::{check_cancel, CacheProgress},
};
use serde::Serialize;
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Clone, Default, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SetupStatus {
    pub state: String,
    pub code: Option<String>,
    pub control: crate::worker_control::WorkerControl,
    pub workloads: Vec<WorkloadStatus>,
    pub active_workload: Option<String>,
    pub models: Option<ModelProgress>,
    /// Tasks finished since the worker last started; read-only, for the status display.
    pub completed_tasks: u64,
    /// FD-52: the provider each workload runs on, and why when the processor stands in.
    pub providers: Vec<crate::provider_selection::WorkloadProvider>,
    /// What the AI runtime process said when it last ended by itself: its exit status and the
    /// last lines of its error output. Shown under the stop reason; cleared by a finished task.
    pub detail: Option<String>,
    /// How many tasks this computer runs at once, when the server lets it hold several.
    pub concurrent_tasks: u32,
    /// What sets `concurrent_tasks` (`concurrent_limit`), for the status display.
    pub concurrent_limit: Option<String>,
    /// Tasks in hand right now.
    pub running_tasks: u32,
    /// Tasks finished in the last few minutes, and over how many seconds, for the pace shown.
    pub pace: Option<Pace>,
    /// From claiming the last finished task to the server accepting its result.
    pub last_task_ms: Option<u64>,
    /// The most this computer runs at once since it ran short of memory doing more. Kept for
    /// as long as AI processing runs, across restarts of its setup.
    #[serde(skip)]
    pub(crate) capacity_ceiling: Option<u32>,
    /// When the tasks behind `pace` finished.
    #[serde(skip)]
    pub(crate) finished_at: std::collections::VecDeque<std::time::Instant>,
}
#[derive(Clone, Copy, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Pace {
    pub(crate) tasks: u32,
    pub(crate) seconds: u32,
}
/// How far back the pace looks.
const PACE_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Tasks finished within `PACE_WINDOW` of `now`, over at least a minute, so a first task or
/// two do not read as a burst.
fn pace(
    finished_at: &mut std::collections::VecDeque<std::time::Instant>,
    now: std::time::Instant,
) -> Option<Pace> {
    while finished_at
        .front()
        .is_some_and(|at| now.duration_since(*at) > PACE_WINDOW)
    {
        finished_at.pop_front();
    }
    let oldest = *finished_at.front()?;
    Some(Pace {
        tasks: finished_at.len() as u32,
        seconds: now
            .duration_since(oldest)
            .as_secs()
            .clamp(60, PACE_WINDOW.as_secs()) as u32,
    })
}
#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ModelProgress {
    total_bytes: u64,
    verified_bytes: u64,
    download: Option<ModelDownload>,
}
#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ModelDownload {
    received_bytes: u64,
    total_bytes: u64,
}
#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkloadStatus {
    pub workload: String,
    pub state: String,
    pub model_names: Vec<String>,
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_total_memory_bytes: Option<u64>,
}
#[derive(Clone)]
struct Progress {
    user_paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
    status: Arc<Mutex<SetupStatus>>,
    notify: Arc<dyn Fn(SetupStatus) + Send + Sync>,
}
impl Progress {
    fn set(&self, state: &str, code: Option<String>) {
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        let mut current = self.status.lock().unwrap();
        let paused = self.user_paused.load(Ordering::Acquire);
        // Do not overwrite an explicit user pause (`pausing` or `paused`) with transient worker states.
        if paused
            && matches!(current.state.as_str(), "pausing" | "paused")
            && state != "paused"
            && state != "stopped"
        {
            return;
        }
        // Keep active_workload and running_tasks intact when already in "working" (e.g. batch refill).
        let keep_running = current.state == "working" && state == "working";
        let status = SetupStatus {
            state: state.into(),
            code,
            control: if paused {
                crate::worker_control::WorkerControl::Paused
            } else {
                crate::worker_control::WorkerControl::Running
            },
            workloads: current.workloads.clone(),
            active_workload: if keep_running {
                current.active_workload.clone()
            } else {
                None
            },
            models: current.models.clone().map(|mut models| {
                models.download = None;
                models
            }),
            completed_tasks: current.completed_tasks,
            providers: current.providers.clone(),
            detail: current.detail.clone(),
            concurrent_tasks: current.concurrent_tasks,
            concurrent_limit: current.concurrent_limit.clone(),
            running_tasks: if keep_running {
                current.running_tasks
            } else {
                0
            },
            pace: current.pace,
            last_task_ms: current.last_task_ms,
            capacity_ceiling: current.capacity_ceiling,
            finished_at: current.finished_at.clone(),
        };
        if *current == status {
            return;
        }
        *current = status.clone();
        drop(current);
        (self.notify)(status);
    }
    fn update(&self, update: impl FnOnce(&mut SetupStatus)) {
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        let mut status = self.status.lock().unwrap();
        let previous = status.clone();
        update(&mut status);
        if *status != previous {
            let snapshot = status.clone();
            drop(status);
            (self.notify)(snapshot);
        }
    }
    /// A task finished; `took` is from its claim to the server accepting its result.
    fn completed(&self, took: Option<Duration>) {
        let now = std::time::Instant::now();
        self.update(|status| {
            status.completed_tasks += 1;
            status.detail = None;
            status.finished_at.push_back(now);
            status.pace = pace(&mut status.finished_at, now);
            if let Some(took) = took {
                status.last_task_ms = Some(u64::try_from(took.as_millis()).unwrap_or(u64::MAX));
            }
        });
    }
    fn running(&self, tasks: u32) {
        self.update(|status| status.running_tasks = tasks);
    }
    /// Keep, and log, why the runtime process ended.
    fn crashed(&self, report: Option<String>) {
        let Some(report) = report else { return };
        eprintln!("worker_runtime_exited: {report}");
        self.update(|status| status.detail = Some(report));
    }
    fn capacity_ceiling(&self) -> Option<u32> {
        self.status.lock().unwrap().capacity_ceiling
    }
    /// Run no more than this many tasks at once from now on.
    fn lower_capacity(&self, ceiling: u32) {
        self.update(|status| {
            let ceiling = ceiling.max(1);
            status.capacity_ceiling =
                Some(status.capacity_ceiling.map_or(ceiling, |c| c.min(ceiling)));
            if status.concurrent_tasks > ceiling {
                status.concurrent_tasks = ceiling;
                status.concurrent_limit = Some("memory-shortfall".into());
            }
        });
    }
    /// One more at once than it last ran short at, after a long run of tasks without trouble.
    fn raise_capacity(&self) {
        self.update(|status| {
            status.capacity_ceiling = status.capacity_ceiling.map(|ceiling| ceiling + 1);
        });
    }
    fn running_at_once(&self, tasks: u32, limit: &str) {
        self.update(|status| {
            status.concurrent_tasks = tasks;
            status.concurrent_limit = Some(limit.into());
        });
    }
    fn completed_tasks(&self) -> u64 {
        self.status.lock().unwrap().completed_tasks
    }
    fn active(&self, workload: Option<&str>) {
        self.update(|status| status.active_workload = workload.map(str::to_owned));
    }
    fn cache_progress(&self, event: CacheProgress) {
        self.update(|status| {
            let Some(models) = &mut status.models else {
                return;
            };
            match event {
                CacheProgress::Verified(bytes) => {
                    models.verified_bytes += bytes;
                    models.download = None;
                }
                CacheProgress::Download { received, total } => {
                    models.download = Some(ModelDownload {
                        received_bytes: received,
                        total_bytes: total,
                    });
                }
            }
        });
    }
    /// A download that starts over reports its verified files again: take the first count back.
    fn uncredit(&self, bytes: u64) {
        self.update(|status| {
            if let Some(models) = &mut status.models {
                models.verified_bytes = models.verified_bytes.saturating_sub(bytes);
                models.download = None;
            }
        });
    }
    fn workloads(&self, workloads: Vec<WorkloadStatus>) {
        self.update(|status| status.workloads = workloads);
    }
    fn workload(&self, workload: &str, state: &str, code: Option<String>) {
        // Changed in place under the status lock: two updates at once never write back a
        // list one of them read earlier.
        self.update(|status| {
            if let Some(item) = status
                .workloads
                .iter_mut()
                .find(|item| key_workload(&item.workload) == workload)
            {
                item.state = state.into();
                item.code = code;
            }
        });
    }
    fn workload_insufficient_memory(
        &self,
        workload: &str,
        required_memory_bytes: u64,
        device_memory_bytes: u64,
        device_total_memory_bytes: Option<u64>,
    ) {
        self.update(|status| {
            if let Some(item) = status
                .workloads
                .iter_mut()
                .find(|item| key_workload(&item.workload) == workload)
            {
                item.state = "unsupported".into();
                item.code = Some("workload_hardware_memory_exceeded".into());
                item.reason = Some("insufficient-memory".into());
                item.required_memory_bytes = Some(required_memory_bytes);
                item.device_memory_bytes = Some(device_memory_bytes);
                item.device_total_memory_bytes = device_total_memory_bytes;
            }
        });
    }
}
struct Running {
    cancel: Arc<AtomicBool>,
    wake: Arc<tokio::sync::Notify>,
    task: tauri::async_runtime::JoinHandle<()>,
}
#[derive(Default)]
pub(crate) struct WorkerSetup {
    user_paused: Arc<AtomicBool>,
    pause_wake: Arc<tokio::sync::Notify>,
    running: tokio::sync::Mutex<Option<Running>>,
    status: Arc<Mutex<SetupStatus>>,
}
impl WorkerSetup {
    pub fn status(&self) -> SetupStatus {
        self.status.lock().unwrap().clone()
    }
    /// A worker task is running and has not given up: it keeps its own session current.
    pub(crate) async fn running(&self) -> bool {
        !self.parked()
            && self
                .running
                .lock()
                .await
                .as_ref()
                .is_some_and(|running| !running.task.inner().is_finished())
    }
    /// The worker gave up and waits for Retry Setup. The saved session may be one the server has
    /// fenced since, so a retry starts from a newly issued session instead of replaying it.
    fn parked(&self) -> bool {
        self.status.lock().unwrap().state == "setup-needs-attention"
    }
    pub fn pause(&self) -> SetupStatus {
        self.user_paused.store(true, Ordering::Release);
        self.pause_wake.notify_waiters();
        let mut status = self.status.lock().unwrap();
        status.control = crate::worker_control::WorkerControl::Paused;
        status.state = if matches!(
            status.state.as_str(),
            "working" | "preparing-runtime" | "preparing-models" | "qualifying" | "starting-worker"
        ) {
            "pausing".into()
        } else {
            "paused".into()
        };
        status.code = Some("user_paused".into());
        status.clone()
    }
    pub async fn hold(&self, control: crate::worker_control::WorkerControl) -> SetupStatus {
        self.stop().await;
        self.user_paused.store(
            control == crate::worker_control::WorkerControl::Paused,
            Ordering::Release,
        );
        let status = SetupStatus {
            state: if control == crate::worker_control::WorkerControl::Paused {
                "paused"
            } else {
                "stopped"
            }
            .into(),
            code: None,
            control,
            ..SetupStatus::default()
        };
        *self.status.lock().unwrap() = status.clone();
        status
    }
    async fn start_work<F, Fut>(&self, notify: Arc<dyn Fn(SetupStatus) + Send + Sync>, work: F)
    where
        F: FnOnce(Progress) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let mut running = self.running.lock().await;
        if let Some(previous) = running.take() {
            previous.cancel.store(true, Ordering::Release);
            previous.wake.notify_waiters();
            let _ = previous.task.await;
        }
        self.user_paused.store(false, Ordering::Release);
        self.pause_wake.notify_waiters();
        let cancel = Arc::new(AtomicBool::new(false));
        let wake = self.pause_wake.clone();
        let progress = Progress {
            user_paused: self.user_paused.clone(),
            cancelled: cancel.clone(),
            wake: wake.clone(),
            status: self.status.clone(),
            notify,
        };
        let task = tauri::async_runtime::spawn(async move {
            match work(progress.clone()).await {
                Ok(()) => progress.set("qualified", None),
                Err(code) => {
                    let state = match code.as_str() {
                        "model_download_permission_required" => "model-download-required",
                        // Server configuration, not a fault here: retrying cannot change it.
                        "worker_no_eligible_workloads" | "server_update_required" => {
                            "no-eligible-work"
                        }
                        _ => "setup-needs-attention",
                    };
                    let safe = if code.len() <= 128
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        code
                    } else {
                        "worker_setup_failed".into()
                    };
                    progress.set(state, Some(safe));
                }
            }
        });
        *running = Some(Running { cancel, wake, task });
    }
    pub async fn stop(&self) {
        let mut running = self.running.lock().await;
        if let Some(previous) = running.take() {
            previous.cancel.store(true, Ordering::Release);
            previous.wake.notify_waiters();
            let _ = previous.task.await;
        }
        *self.status.lock().unwrap() = SetupStatus::default();
    }
    pub async fn start(
        &self,
        saved: SavedConnection,
        paths: SetupPaths,
        allow_download: bool,
        notify: Arc<dyn Fn(SetupStatus) + Send + Sync>,
    ) {
        let fresh = self.parked();
        if fresh {
            // FD-64: Retry Setup also tries a GPU provider that was remembered as failed.
            crate::provider_selection::forget(&paths.data);
        }
        self.start_work(notify, move |progress| async move {
            let server = saved.server.clone();
            supervise(
                &progress,
                fresh,
                |refresh| {
                    let saved = saved.clone();
                    let paths = paths.clone();
                    let progress = progress.clone();
                    async move {
                        // No session saved: the connection check could not get one (AI
                        // processing off, away from home, server busy). Ask here, where a
                        // refusal is named, waited out and asked again.
                        if refresh || !session_saved(&saved) {
                            refresh_session(&saved).await?;
                            check_cancel(&progress.cancelled)?;
                        }
                        prepare(saved, paths, allow_download, progress).await
                    }
                },
                || {
                    let server = server.clone();
                    async move {
                        tauri::async_runtime::spawn_blocking(move || network_route(&server))
                            .await
                            .ok()
                            .flatten()
                    }
                },
                ROUTE_POLL,
            )
            .await
        })
        .await;
    }
}

fn session_saved(saved: &SavedConnection) -> bool {
    matches!(
        crate::credentials::load::<crate::worker::SavedWorker>("worker-session"),
        Ok(Some(worker)) if worker.server_id == saved.server_id
            && worker.account_id == saved.account_id
            && Some(&worker.device_id) == saved.device_id.as_ref()
    )
}

const NO_WORK_RECHECK: Duration = Duration::from_secs(5 * 60);
/// How often a working computer asks the server which models its tasks use now.
const MODEL_RECHECK: Duration = Duration::from_secs(5 * 60);
/// How long until a task the server refused here (not the model: the library's index, say) is
/// offered again. While an administrator's change of the search model is still being applied
/// on the server the wait is short; a library built with another model is a long one.
fn refused_task_retry(code: &str) -> Duration {
    let code = code.strip_prefix("workload_").unwrap_or(code);
    if code == "desktop_qualification_hold" {
        // The server's hold lasts five minutes.
        return Duration::from_secs(5 * 60 + 30);
    }
    Duration::from_secs(
        if matches!(
            code,
            "desktop_clip_index_changed" | "desktop_clip_index_dimensions"
        ) {
            2 * 60
        } else {
            30 * 60
        },
    )
}
/// A refusal by the server of one task, as `first_failure` reports it when every task was
/// refused (the `workload_` taken off). This app's own `desktop_…` codes (an unsupported
/// protocol, a missing enrolment) are not among them and stop the worker with their own words.
fn server_task_refusal(code: &str) -> bool {
    code.starts_with("desktop_clip_")
        || code.starts_with("desktop_model_profile_")
        || matches!(
            code,
            "desktop_pool_model_unavailable"
                | "desktop_face_profile_unavailable"
                | "desktop_qualification_hold"
        )
}
/// A refusal the processor would meet just the same (the model is held back, the library's
/// index is another model's): the task waits where it is, on the provider it had.
fn provider_independent(code: &str) -> bool {
    let code = code.strip_prefix("workload_").unwrap_or(code);
    // Not a profile the server lacks for this provider: the processor's may exist.
    code == "desktop_qualification_hold"
        || code.starts_with("desktop_clip_index_")
        || code == "desktop_clip_space_unavailable"
}
/// FD-31: the inventory names the enrichment work a desktop does `enrichment`; its model keys,
/// profiles and tasks call it `description`, the only enrichment a desktop runs.
/// Valid canonical v3 workload keys accepted in `/api/desktop/worker/models` (`SPEC.md` §2.2.B).
pub(crate) fn valid_v3_inventory_workload(workload: &str) -> bool {
    matches!(
        workload,
        "clip"
            | "ocr"
            | "face"
            | "enrichment"
            | "description"
            | "face-eye-score"
            | "animal-detect"
            | "animal-embed"
            | "nsfw-detection"
            | "inpaint"
            | "scan-split"
            | "video-moment-captions"
            | "subject-matte"
            | "voice-cleanup"
            | "music-gen"
            | "speech-transcribe"
            | "speech-translate"
            | "assistant-plan"
            | "restoration-faithful"
            | "restoration-creative"
            | "photo-repair"
            | "colourise"
            | "interpolation"
            | "generative-edit"
            | "semantic-mask"
            | "object-removal"
    )
}

pub(crate) fn key_workload(inventory: &str) -> &str {
    if inventory == "enrichment" {
        "description"
    } else {
        inventory
    }
}
/// When the server refused this task, kept under its key name (`description` for the `enrichment` row).
fn refused_since<'a>(
    refused_at: &'a std::collections::BTreeMap<String, tokio::time::Instant>,
    item: &WorkloadStatus,
) -> Option<&'a tokio::time::Instant> {
    refused_at.get(key_workload(&item.workload))
}
fn inventory_workload_entries(inventory: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    let is_v3 = inventory["v3ProtocolVersion"] == 3 || inventory["protocolVersion"] == 3;
    if is_v3 {
        inventory["v3Workloads"]
            .as_array()
            .or_else(|| inventory["workloads"].as_array())
    } else {
        inventory["workloads"].as_array()
    }
}
/// How many tasks of each kind the server lets one computer run at once (`concurrency` in the
/// `/models` reply, from the administrator's Jobs setting). One where the reply does not say.
pub(crate) fn inventory_concurrency(
    inventory: &serde_json::Value,
) -> std::collections::BTreeMap<String, u32> {
    inventory_workload_entries(inventory)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let limit = entry["concurrency"].as_u64().unwrap_or(1).clamp(1, 64) as u32;
            Some((key_workload(entry["workload"].as_str()?).to_owned(), limit))
        })
        .collect()
}
/// The workloads offered only to the graphics side of this computer, and how to ask about them:
/// the question about the processor's models does not say their limits.
#[derive(Clone)]
struct GpuOnly {
    source: String,
    provider: String,
    workloads: std::collections::BTreeSet<String>,
}
impl GpuOnly {
    /// From the plan's groups: one for each provider with workloads the processor has not.
    fn of(plan: &crate::provider_selection::Plan) -> Vec<Self> {
        let mut found: Vec<Self> = Vec::new();
        for group in plan.sources() {
            let first = &group[0];
            let workload = first.model_key().split(':').next().unwrap_or_default();
            if plan.cpu_group(workload).is_some() {
                continue;
            }
            match found.iter_mut().find(|at| at.provider == first.provider()) {
                Some(at) => at.workloads.insert(workload.to_owned()),
                None => {
                    found.push(Self {
                        source: first.runtime_source_revision().to_owned(),
                        provider: first.provider().to_owned(),
                        workloads: [workload.to_owned()].into(),
                    });
                    true
                }
            };
        }
        found
    }
}
/// Take the limits and progress rows of the graphics-only workloads from `offered`, for its own
/// provider's workloads only: each graphics runtime is told about every workload, also those
/// another one runs.
fn apply_offer(
    gpu_only: &[GpuOnly],
    offered: &crate::provider_selection::Offered,
    limits: &mut std::collections::BTreeMap<String, u32>,
    shown: &mut [WorkloadStatus],
) {
    let own = gpu_only
        .iter()
        .filter(|only| offered.is_about(&only.provider));
    for workload in own.flat_map(|only| &only.workloads) {
        if let Some(limit) = offered.limits.get(workload) {
            limits.insert(workload.clone(), *limit);
        }
        let same = |row: &WorkloadStatus| key_workload(&row.workload) == workload;
        let shown = shown.iter_mut().find(|row| same(row));
        if let (Some(shown), Some(row)) = (shown, offered.rows.iter().find(|row| same(row))) {
            *shown = row.clone();
        }
    }
}
/// The limits in `latest`, the reply about the processor's models, with those of the graphics-only
/// workloads asked for as well. A question that fails leaves what was known (`before`).
async fn current_limits(
    worker: &crate::ml_transport::WorkerTransport,
    hardware_profile: Option<&crate::hardware_profile::DesktopHardwareProfile>,
    gpu_only: &[GpuOnly],
    latest: &serde_json::Value,
    before: &std::collections::BTreeMap<String, u32>,
) -> std::collections::BTreeMap<String, u32> {
    let mut limits = inventory_concurrency(latest);
    for only in gpu_only {
        let asked = worker
            .model_inventory_v3(&only.source, &only.provider, hardware_profile)
            .await
            .map(|inventory| inventory_concurrency(&inventory))
            .unwrap_or_default();
        for workload in &only.workloads {
            if let Some(limit) = asked.get(workload).or_else(|| before.get(workload)) {
                limits.insert(workload.clone(), *limit);
            }
        }
    }
    limits
}
/// Maximum speed (the switch on the AI processing page): set by the person, who would rather
/// finish sooner than keep this computer responsive.
pub(crate) fn max_speed_file(data: &std::path::Path) -> PathBuf {
    data.join("max-speed")
}
/// Create the worker's data directory, and any missing parent, private to this user: worker
/// setup refuses one anyone else can read.
pub(crate) fn private_data_directory(data: &Path) -> Result<(), String> {
    use crate::runtime_store::private_directory;
    let mut missing = Vec::new();
    let mut parent = data;
    while std::fs::symlink_metadata(parent).is_err() {
        missing.push(parent.to_path_buf());
        parent = parent.parent().ok_or("app_data_directory_unavailable")?;
    }
    crate::native_runtime::absolute_directory(parent)?;
    for directory in missing.iter().rev() {
        private_directory(directory)?;
    }
    private_directory(data)
}
/// The most tasks this computer runs at once, under any setting (`max_speed_limit` is the
/// highest). `STOP_GRACE` and `QUIT_GRACE` give that many leases time to be handed back.
const MOST_AT_ONCE: u32 = 16;
/// How long a stop waits for every lease in hand to be handed back, one request each. Taken
/// for the most there could be, since the number at once can rise while working: it is only
/// a limit, and a stop that hands them back sooner ends sooner.
const STOP_GRACE: Duration = Duration::from_secs(LEASE_RETURN.as_secs() + MOST_AT_ONCE as u64 - 1);
/// `local_limit` under Maximum speed: no guess from free memory, and the device's limits
/// raised: sixteen on a graphics card or neural engine, every core on the processor (four
/// threads to a task). Running short still lowers it (`Progress::lower_capacity`).
fn max_speed_limit(accelerated: bool, cores: usize) -> (u32, &'static str) {
    let tasks = if accelerated {
        MOST_AT_ONCE
    } else {
        ((cores / 4).max(1) as u32).min(MOST_AT_ONCE)
    };
    (tasks, "max-speed")
}
/// How many tasks this computer can work on at once, whatever the server would allow.
///
/// - Memory: beside the loaded models (`model_memory`), each task in hand needs working memory
///   of its own, taken as a quarter of the models' and at least 256 MB. What is free now, less
///   the models, says how many fit. Unknown free memory is one task.
/// - The device: a graphics card or neural engine works on several inputs at once, up to
///   eight here. The processor already gives each task four threads, so one task, or two on a
///   computer with eight cores or more.
///
/// It is a starting point, not a promise: a graphics card's own memory is not something this
/// app can read, so running short while working lowers it (`Progress::lower_capacity`).
///
/// Also which of the two sets it: `memory`, or the device (`graphics` or `processor`).
/// What one workload's models need (FD-100): whether they sit on a graphics card's own memory,
/// how much they take there (models sharing a download are loaded once), and the most that memory
/// holds for them.
fn wave_need(
    group: &[crate::model_catalogue::ApprovedProfile],
    hardware_profile: &crate::hardware_profile::DesktopHardwareProfile,
) -> (bool, u64, Option<u64>) {
    let provider = group
        .iter()
        .map(|profile| profile.provider())
        .find(|provider| *provider != crate::provider_selection::CPU)
        .unwrap_or(crate::provider_selection::CPU);
    let mut by_cache = std::collections::BTreeMap::new();
    for profile in group {
        let need = by_cache.entry(profile.cache_identity()).or_insert(0u64);
        *need = (*need).max(profile.minimum_memory());
    }
    (
        hardware_profile
            .discrete_gpu_vram_for_provider(provider)
            .is_some(),
        by_cache.values().sum(),
        hardware_profile.usable_memory_bytes(provider),
    )
}

/// Whether `sets` fit in memory together: on each graphics card's own memory and in the
/// computer's, what they need adds up to no more than the smallest budget there. An unknown budget
/// never holds work back.
fn fits_together(needs: &[(bool, u64, Option<u64>)]) -> bool {
    [true, false].into_iter().all(|on_card| {
        let pool: Vec<_> = needs.iter().filter(|need| need.0 == on_card).collect();
        let total: u64 = pool.iter().map(|need| need.1).sum();
        pool.iter()
            .filter_map(|need| need.2)
            .min()
            .is_none_or(|budget| total <= budget)
    })
}

/// FD-107: whether a Studio export here fits in memory beside the models that need `needs`.
fn fits_beside_export(
    mut needs: Vec<(bool, u64, Option<u64>)>,
    hardware_profile: &crate::hardware_profile::DesktopHardwareProfile,
) -> bool {
    needs.push(export_need(hardware_profile));
    fits_together(&needs)
}

/// What a Studio export here needs, counted as `wave_need` counts models.
fn export_need(
    hardware_profile: &crate::hardware_profile::DesktopHardwareProfile,
) -> (bool, u64, Option<u64>) {
    // ponytail: an export's own use of a graphics card's memory is not counted; nothing reports it.
    (
        false,
        crate::studio_renderer::working_memory(hardware_profile.system_memory_bytes).unwrap_or(0),
        hardware_profile.usable_memory_bytes(crate::provider_selection::CPU),
    )
}

/// FD-100: which workloads are loaded together, in the order the server offered them. All of
/// them when they fit; otherwise as many as fit in each set, each set put away before the next is
/// loaded. Every change of set starts the runtime again, so there are as few sets as possible,
/// but a set is not filled to the brim: memory for `tasks` at once stays free beside its models
/// (`task_need`), or they would work on one task at a time. A model that leaves less than that
/// free is loaded alone, and models that all fit are never split: they are loaded once and no set
/// is ever changed. `beside` is what else is in memory the whole time (a Studio export).
fn memory_waves(
    needs: &[(bool, u64, Option<u64>)],
    tasks: u64,
    beside: Option<(bool, u64, Option<u64>)>,
) -> Vec<Vec<usize>> {
    if fits_together(&needs.iter().copied().chain(beside).collect::<Vec<_>>()) {
        return vec![(0..needs.len()).collect()];
    }
    let mut left: Vec<usize> = (0..needs.len()).collect();
    let mut waves = Vec::new();
    while !left.is_empty() {
        let mut set = vec![left.remove(0)];
        left.retain(|&other| {
            let mut together: Vec<_> = set.iter().chain([&other]).map(|&at| needs[at]).collect();
            let largest = together.iter().map(|need| need.1).max().unwrap_or(0);
            let room = tasks * task_need(largest);
            together.extend([(true, room, None), (false, room, None)]);
            together.extend(beside);
            let fits = fits_together(&together);
            if fits {
                set.push(other);
            }
            !fits
        });
        waves.push(set);
    }
    waves
}

/// The set to load after `current`: the next one round from it with work waiting, so none waits
/// forever; the next in turn when no set has any (or the server cannot say).
fn next_wave(has_work: &[bool], current: usize) -> usize {
    let count = has_work.len().max(1);
    (1..=count)
        .map(|step| (current + step) % count)
        .find(|&index| has_work.get(index) == Some(&true))
        .unwrap_or((current + 1) % count)
}

/// The set to load while a Studio export runs: `current` if it fits beside the export, else the
/// next one round from it that does and has work waiting; `current` when there is none.
fn wave_beside_export(fits: &[bool], has_work: &[bool], current: usize) -> usize {
    (0..fits.len())
        .map(|step| (current + step) % fits.len())
        .find(|&index| fits[index] && (index == current || has_work.get(index) == Some(&true)))
        .unwrap_or(current)
}

/// The set to load when a turn ends. The first `whole` sets are the ordinary ones; those after
/// them are smaller, for while a Studio export runs. During an export: the next one round that
/// fits beside it and has work, else `current`. Otherwise the next ordinary one.
fn next_set(
    has_work: &[bool],
    fits: &[bool],
    whole: usize,
    current: usize,
    exporting: bool,
) -> usize {
    if !exporting || !fits.contains(&true) {
        return next_wave(&has_work[..whole], current);
    }
    let ready: Vec<bool> = std::iter::zip(has_work, fits)
        .map(|(work, fits)| *work && *fits)
        .collect();
    match ready.contains(&true) {
        true => next_wave(&ready, current),
        false => current,
    }
}

/// For each set of models, whether the server has tasks waiting for any of them (every set,
/// when it cannot say).
fn waves_with_work(
    waves: &[Vec<usize>],
    groups: &[Vec<crate::model_catalogue::ApprovedProfile>],
    pending: Option<&std::collections::BTreeMap<String, u64>>,
) -> Vec<bool> {
    waves
        .iter()
        .map(|set| {
            set.iter().flat_map(|&index| &groups[index]).any(|profile| {
                pending.is_none_or(|pending| {
                    // Left out of the answer: the server is not giving it work now.
                    pending
                        .get(profile.model_key())
                        .is_some_and(|&count| count > 0)
                })
            })
        })
        .collect()
}

/// How long one set of models keeps the computer while others have work.
const WAVE_SLICE: Duration = Duration::from_secs(10 * 60);

/// How many times in a row a set finds no work before it asks whether the others have any: 3
/// (some ten seconds), or 150 (several minutes, at one to three seconds each) once every set has
/// been loaded in turn without a single task. A server that cannot say which models have work
/// would otherwise have an idle computer load models for ever.
fn idle_claims(sets_without_a_task: usize, sets: usize) -> u32 {
    if sets_without_a_task < sets {
        3
    } else {
        150
    }
}

fn wave_turn(
    worker: Arc<crate::ml_transport::WorkerTransport>,
    others: impl Fn() -> Vec<String> + Send + Sync + 'static,
    idle_claims: u32,
) -> crate::native_predictor::WaveTurn {
    let failures = Arc::new(std::sync::atomic::AtomicU32::new(0));
    crate::native_predictor::WaveTurn {
        idle_claims,
        slice: WAVE_SLICE,
        others_waiting: Arc::new(move || {
            let (worker, others, failures) = (worker.clone(), others(), failures.clone());
            Box::pin(async move {
                !others.is_empty() && others_waiting(worker.pending(&others).await, &failures)
            })
        }),
    }
}

/// Whether other models have work. A server without the answer (404, 405) means take turns
/// anyway, and so do three failures in a row: one alone is not worth loading models again for.
fn others_waiting(
    answer: Result<std::collections::BTreeMap<String, u64>, String>,
    failures: &std::sync::atomic::AtomicU32,
) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    match answer {
        Ok(pending) => {
            failures.store(0, Relaxed);
            // No counts at all: the server is holding every one of them back, so no work.
            pending.values().any(|&count| count > 0)
        }
        Err(code) => {
            matches!(code.as_str(), "server_http_404" | "server_http_405")
                || failures.fetch_add(1, Relaxed) >= 2
        }
    }
}

/// llama.cpp loads its model with the first task, not when the runtime starts, so one the graphics
/// card cannot run is only noticed by the tasks it refuses. `refusals` counts those in a row for
/// each model, until it finishes one (`LLAMA_WORKS`). Whether it is to leave the graphics card.
fn llama_cannot_run(
    refusals: &mut std::collections::BTreeMap<String, u32>,
    model_key: &str,
    code: &str,
) -> bool {
    let count = refusals.entry(model_key.to_owned()).or_default();
    if *count == LLAMA_WORKS || code != "runtime_prediction_refused" {
        return false;
    }
    *count += 1;
    *count >= 3
}
const LLAMA_WORKS: u32 = u32::MAX;

/// Memory left for the tasks once these models are loaded, and what the largest of them takes.
/// Those on a graphics card with its own memory fill that, the others the computer's; there is
/// only as much for a task as where there is least.
fn task_memory<'a>(
    models: impl Iterator<Item = &'a crate::model_catalogue::ApprovedProfile>,
    free_memory: Option<u64>,
    hardware_profile: &crate::hardware_profile::DesktopHardwareProfile,
) -> (Option<u64>, u64) {
    // Profiles that share a cache are one model.
    let mut needs = std::collections::BTreeMap::new();
    for profile in models {
        let card = hardware_profile.discrete_gpu_vram_for_provider(profile.provider());
        let need = needs.entry(profile.cache_identity()).or_insert((card, 0));
        need.1 = need.1.max(profile.minimum_memory());
    }
    let (mut card, mut on_card, mut beside) = (None, 0u64, 0u64);
    for (vram, need) in needs.values() {
        match vram {
            Some(vram) => {
                card = Some(*vram);
                on_card += need;
            }
            None => beside += need,
        }
    }
    let left = free_memory.map(|free| {
        let left = free.saturating_sub(beside);
        card.map_or(left, |vram| left.min(vram.saturating_sub(on_card)))
    });
    (left, needs.values().map(|need| need.1).max().unwrap_or(0))
}
/// The working memory one task in hand takes beside loaded models, the largest of which needs
/// `model_memory`.
fn task_need(model_memory: u64) -> u64 {
    (model_memory / 4).max(256 * 1024 * 1024)
}
/// How many tasks at once a set of models leaves memory for (`memory_waves`).
// ponytail: a guess between reloading less and working wider; raise it if measured tasks per
// minute on a 32 GB Mac say so.
fn tasks_with_room(several_leases: bool, accelerated: bool) -> u64 {
    match (several_leases, accelerated) {
        (false, _) => 0,
        (true, false) => 2,
        (true, true) => 4,
    }
}
fn local_limit(
    accelerated: bool,
    cores: usize,
    memory_left: Option<u64>,
    model_memory: u64,
) -> (u32, &'static str) {
    let by_memory = memory_left.map_or(1, |left| left / task_need(model_memory));
    let (by_device, device) = if accelerated {
        (8, "graphics")
    } else {
        ((cores / 4).clamp(1, 2) as u64, "processor")
    };
    let tasks = by_memory.clamp(1, by_device) as u32;
    (
        tasks,
        if by_memory < by_device {
            "memory"
        } else {
            device
        },
    )
}
/// What the server's Jobs settings allow for the tasks that are ready.
fn server_allows(
    limits: &std::collections::BTreeMap<String, u32>,
    ready: &std::collections::BTreeSet<String>,
) -> u32 {
    ready
        .iter()
        .map(|workload| limits.get(workload).copied().unwrap_or(1))
        .sum()
}
/// How many tasks to run at once: what the server allows for the tasks that are ready, what
/// this computer can take, and no more than it managed since it last ran short of memory.
fn concurrent_tasks(
    limits: &std::collections::BTreeMap<String, u32>,
    ready: &std::collections::BTreeSet<String>,
    local: u32,
    ceiling: Option<u32>,
) -> u32 {
    server_allows(limits, ready)
        .min(local)
        .min(ceiling.unwrap_or(u32::MAX))
        .max(1)
}
/// What sets the number `concurrent_tasks` gives, for the status display: `one-at-a-time`
/// (the server lets a desktop hold one lease), `memory-shortfall`, `server`, or the local
/// limit `local_limit` named.
fn concurrent_limit(
    several_leases: bool,
    limits: &std::collections::BTreeMap<String, u32>,
    ready: &std::collections::BTreeSet<String>,
    (local, local_reason): (u32, &'static str),
    ceiling: Option<u32>,
) -> &'static str {
    if !several_leases {
        return "one-at-a-time";
    }
    let allowed = server_allows(limits, ready);
    if ceiling.is_some_and(|ceiling| ceiling < allowed.min(local)) {
        "memory-shortfall"
    } else if allowed <= local {
        "server"
    } else {
        local_reason
    }
}
/// What a runtime that ended or stopped answering means for how the work goes on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum AfterCrash {
    /// Several tasks were in hand: most likely memory. This many at once, on the same runtime.
    Fewer(u32),
    /// One task in hand on a graphics card or neural engine: the same runtime again, after a
    /// wait that grows with each crash in a row.
    Again(u32),
    /// One task in hand on the processor after a step down: its runtime once more, at once.
    Once,
    /// The runtime itself is failing: the processor takes its work, or the crash is counted.
    Failing,
}
/// A graphics card or neural engine keeps its work until its runtime has ended this many times
/// in a row with one task in hand and no task finished in between (owner decision: one crash
/// at a single task never moves the work to the processor).
const CRASHES_AT_ONE: u32 = 3;
/// This many tasks finished in a row, with none refused and no crash, lets one more run at
/// once again after a step down.
const CLEAN_RUN: u32 = 50;
/// The processor's own runtime, at one task at a time after stepping down, is started once
/// more before it is treated as failing (as it always was).
const PROCESSOR_CRASHES_AT_ONE: u32 = 2;
/// The runtime a finished task ran on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum RanOn {
    Processor,
    /// The graphics card's or neural engine's own runtime.
    Accelerated,
    /// The Pro GPU pack, whose crashes are counted apart.
    ProGpu,
}
fn ran_on(
    model: &str,
    accelerated: &std::collections::BTreeSet<String>,
    pro_gpu: &std::collections::BTreeSet<String>,
) -> RanOn {
    if pro_gpu.contains(model) {
        RanOn::ProGpu
    } else if accelerated.contains(model) {
        RanOn::Accelerated
    } else {
        RanOn::Processor
    }
}
/// How the runtime has fared since AI processing started, for how many tasks to run at once
/// and whether a graphics card keeps the work.
#[derive(Default)]
struct RuntimeTrouble {
    at_one: u32,
    processor_at_one: u32,
    clean: u32,
    clean_accelerated: u32,
}
impl RuntimeTrouble {
    /// `in_hand`: the tasks the runtime was working on when it ended. `accelerated`: the
    /// runtime that ended is the graphics card's or neural engine's, and how it ended counts
    /// as a crash (with nothing in hand: its process was found gone, not merely slow to
    /// start). `stepped_down`: fewer tasks are already run at once than this computer was
    /// first taken to manage. The processor's own runtime has no other device to fall back
    /// to: beyond the one more go after a step down, its crashes are counted across restarts
    /// of the setup (`CRASH_LIMIT`), as they always were.
    fn crashed(&mut self, in_hand: u32, accelerated: bool, stepped_down: bool) -> AfterCrash {
        self.clean = 0;
        // The processor's runtime crashing says nothing about the graphics card's recovery.
        if accelerated {
            self.clean_accelerated = 0;
        }
        match in_hand {
            // With its one task, or found gone between tasks: the graphics card keeps the
            // work until the third in a row.
            0 | 1 if accelerated => {
                self.at_one += 1;
                match self.at_one < CRASHES_AT_ONE {
                    true => AfterCrash::Again(self.at_one),
                    false => {
                        self.at_one = 0;
                        AfterCrash::Failing
                    }
                }
            }
            // It did not start: never a matter of memory.
            0 => AfterCrash::Failing,
            1 if stepped_down => {
                self.processor_at_one += 1;
                match self.processor_at_one < PROCESSOR_CRASHES_AT_ONE {
                    true => AfterCrash::Once,
                    false => AfterCrash::Failing,
                }
            }
            1 => AfterCrash::Failing,
            several => AfterCrash::Fewer(several / 2),
        }
    }
    /// A task was dropped; `accelerated`: on the graphics card's or neural engine's runtime.
    /// The run of finished tasks starts again.
    fn refused(&mut self, accelerated: bool) {
        self.clean = 0;
        if accelerated {
            self.clean_accelerated = 0;
        }
    }
    /// A task finished on the runtime `ran_on`.
    /// First `true` after a long run of tasks without trouble: one more may run at once.
    /// Second `true` after as long a run on the accelerated runtime: it has recovered from
    /// its crashes. Only its own tasks say so, and only they end a row of its crashes: the
    /// processor finishing other work beside it says nothing about the graphics card, and the
    /// Pro GPU pack says nothing about either.
    fn completed(&mut self, ran_on: RanOn) -> (bool, bool) {
        self.clean += 1;
        let raise = self.clean >= CLEAN_RUN;
        if raise {
            self.clean = 0;
        }
        match ran_on {
            RanOn::Accelerated => {
                self.at_one = 0;
                self.clean_accelerated += 1;
            }
            RanOn::Processor => self.processor_at_one = 0,
            RanOn::ProGpu => {}
        }
        let recovered = self.clean_accelerated >= CLEAN_RUN;
        if recovered {
            self.clean_accelerated = 0;
        }
        (raise, recovered)
    }
}
/// What follows a pool that ended by itself.
#[derive(Debug, PartialEq)]
pub(crate) enum AfterPool {
    /// The accelerated runtime crashed out: its work has moved to the processor and it rests.
    CrashedOut,
    /// The server may have withdrawn a model: qualify again.
    Requalify,
    Carry,
}
/// The crash-out is decided before qualifying again, which the same failures can ask for at
/// the same moment: otherwise the runtime would neither fall back nor rest. `lane`: the
/// runtime whose process ended.
pub(crate) fn after_pool(
    plan: &mut crate::provider_selection::Plan,
    crash: Option<AfterCrash>,
    dropped: Option<&str>,
    lane: Option<&str>,
    requalify: bool,
) -> AfterPool {
    if let (Some(AfterCrash::Failing), Some(code), Some(lane)) = (crash, dropped, lane) {
        if plan.demote_runtime(lane, &crashed_out(crash, code.to_owned())) {
            return AfterPool::CrashedOut;
        }
    }
    match requalify {
        true => AfterPool::Requalify,
        false => AfterPool::Carry,
    }
}
/// The reason work leaves the accelerated runtime. Its process died under a task that was
/// dropped for a reason of its own (a deadline, say), for the third time in a row: that is
/// the runtime crashing out, so it rests and is tried again later, and the tray and the AI
/// page say so. A task handed back or short of memory keeps its own reason.
fn crashed_out(crash: Option<AfterCrash>, code: String) -> String {
    let own = code.ends_with("_cancelled")
        || code.starts_with("resource_")
        || code == "runtime_not_ready"
        || crate::provider_selection::crashed(&code);
    match crash {
        Some(AfterCrash::Failing) if !own => "runtime_process_stopped".into(),
        _ => code,
    }
}
/// The tasks in hand, counted as the pool claims and settles them. A task that ends the pool
/// with its failure is never settled and stays counted: after a crash this is how many the
/// runtime was working on.
#[derive(Default)]
struct InHand {
    now: std::sync::atomic::AtomicU32,
    /// How many were in hand when a task was last dropped, until a task is claimed or
    /// finished again. While a crash is being reported another task in hand can be dropped
    /// for a reason of its own (its deadline): it was still one of the tasks the runtime
    /// was working on when it ended.
    at_drop: std::sync::atomic::AtomicU32,
}
impl InHand {
    fn claimed(&self) {
        self.now.fetch_add(1, Ordering::AcqRel);
        self.at_drop.store(0, Ordering::Release);
    }
    fn settled(&self, task: &crate::native_predictor::TaskStep) {
        if task.model.is_none() {
            return;
        }
        let before = self.now.fetch_sub(1, Ordering::AcqRel);
        match task.step {
            crate::native_predictor::Step::Dropped(_) => {
                self.at_drop.fetch_max(before, Ordering::AcqRel);
            }
            _ => self.at_drop.store(0, Ordering::Release),
        }
    }
    fn count(&self) -> u32 {
        self.now
            .load(Ordering::Acquire)
            .max(self.at_drop.load(Ordering::Acquire))
    }
    /// Tasks in hand right now, for the status display.
    fn now(&self) -> u32 {
        self.now.load(Ordering::Acquire)
    }
}
/// The pool ended because the runtime ended or stopped answering: what comes next, with the
/// number to run at once already lowered when it was a matter of memory.
fn after_crash(
    trouble: &mut RuntimeTrouble,
    progress: &Progress,
    in_hand: u32,
    accelerated: bool,
) -> AfterCrash {
    let stepped_down = progress.capacity_ceiling().is_some();
    let after = trouble.crashed(in_hand, accelerated, stepped_down);
    if let AfterCrash::Fewer(fewer) = after {
        progress.lower_capacity(fewer);
    }
    after
}
/// Whether a long run of the accelerated runtime's own tasks, finished in this pool, still
/// counts as its recovery. Not when that runtime crashed in the same pool: the pool finishes
/// the tasks still in hand before it ends, so a task can be counted after the crash it
/// followed, and the crash must win.
fn keeps_recovery(recovered: bool, crash: Option<AfterCrash>, accelerated: bool) -> bool {
    recovered && !(accelerated && crash.is_some())
}
/// What a pool that has ended says about the runtime, if it was the runtime that ended.
/// `completed`: how the pool ended. `dropped`: the code of a task dropped in it. `in_hand`:
/// the tasks the runtime was working on. `lane`: the runtime whose process is gone
/// (`NativePredictor::failed_lane`).
fn judge(
    trouble: &mut RuntimeTrouble,
    progress: &Progress,
    plan: &crate::provider_selection::Plan,
    completed: &Result<(), String>,
    dropped: Option<&str>,
    in_hand: u32,
    lane: Option<&str>,
) -> Option<AfterCrash> {
    // The graphics card's or neural engine's own runtime is the one that ended.
    let accelerated = lane.is_some_and(|lane| plan.accelerates(lane));
    match completed {
        // With nothing in hand only a process found gone is its crash: one that did not
        // answer in time has not started, which is handled as it always was.
        Err(reason) if runtime_crash(reason) => {
            let counts = in_hand > 0 || crate::provider_selection::crashed(reason);
            Some(after_crash(
                trouble,
                progress,
                in_hand,
                accelerated && counts,
            ))
        }
        // Its process died under a task that was dropped for a reason of its own.
        // Judged by the tasks it was working on, as any crash.
        Ok(()) if dropped.is_some() && accelerated => {
            Some(after_crash(trouble, progress, in_hand.max(1), true))
        }
        _ => None,
    }
}
/// The server withdraws a model from this computer after this many failed tasks in a row
/// (`native_predictor::counts_against_grant`) and then leases it nothing for that model.
const GRANT_STRIKES: u32 = 3;
/// The server's count, kept the way the server keeps it: for each model, the failed tasks in a
/// row since that model's last result.
#[derive(Default)]
struct GrantStrikes(std::collections::BTreeMap<String, u32>);
impl GrantStrikes {
    fn completed(&mut self, model: Option<&str>) {
        if let Some(model) = model {
            self.0.remove(model);
        }
    }
    /// Whether the server has now withdrawn this model, so it must be qualified again.
    fn failed(&mut self, model: Option<&str>, code: &str) -> bool {
        let Some(model) = model else { return false };
        if !crate::native_predictor::counts_against_grant(code) {
            return false;
        }
        let strikes = self.0.entry(model.to_owned()).or_default();
        *strikes += 1;
        if *strikes < GRANT_STRIKES {
            return false;
        }
        self.0.remove(model);
        true
    }
}
/// How many times a challenge the server refuses the same way every time is asked for again.
const CHALLENGE_REJECTED_LIMIT: u32 = 3;
/// How long a stop waits for the held lease to be handed back to the server.
const LEASE_RETURN: Duration = Duration::from_secs(3);
/// How long quitting the app waits for the worker to stop and hand its leases back: a stop's
/// own wait, and a moment for the runtime to end.
pub(crate) const QUIT_GRACE: Duration = Duration::from_secs(STOP_GRACE.as_secs() + 1);
/// The AI runtime ending by itself this many times in a row, with no task finished in between,
/// stops the worker with `runtime_crash_loop`.
const CRASH_LIMIT: u32 = 3;
const POLICY_RECHECK: Duration = Duration::from_secs(5 * 60);
const ROUTE_POLL: Duration = Duration::from_secs(5);

/// Keep the worker going across everything the server may change under it: lost connections and
/// fenced sessions reconnect, and refusals an administrator or the network can lift are waited out.
async fn supervise<F, Fut, R, RFut>(
    progress: &Progress,
    mut fresh: bool,
    mut attempt: F,
    mut route: R,
    route_poll: Duration,
) -> Result<(), String>
where
    F: FnMut(bool) -> Fut,
    Fut: Future<Output = Result<(), String>>,
    R: FnMut() -> RFut,
    RFut: Future<Output = Option<std::net::IpAddr>>,
{
    loop {
        let result = reconnect(progress, fresh, &mut attempt).await;
        fresh = false;
        match result {
            // The server refused every task for a reason of its own (`first_failure` took the
            // `workload_` off): nothing here is broken. Wait and offer again.
            Err(code) if server_task_refusal(&code) => {
                let wait = refused_task_retry(&code);
                progress.set("paused", Some(code));
                recheck_after(progress, wait).await?;
            }
            // The server refused this computer's timestamp. Each attempt reads the server's
            // clock again (`Capabilities::clock_skew_ms`), and the person may correct theirs.
            Err(code) if code == "clock_invalid" => {
                progress.set("paused", Some(code));
                recheck_after(progress, POLICY_RECHECK).await?;
            }
            // An administrator can assign work, or update the server, at any time: ask again later.
            Err(code)
                if matches!(
                    code.as_str(),
                    "worker_no_eligible_workloads" | "server_update_required"
                ) =>
            {
                progress.set("no-eligible-work", Some(code));
                recheck_after(progress, NO_WORK_RECHECK).await?;
            }
            // The server will not use this computer for now: its owner turned helping off, or
            // this computer left the home network. Either can change without anyone opening the app.
            Err(code)
                if matches!(
                    code.as_str(),
                    "worker_policy_required" | "worker_lan_required"
                ) =>
            {
                progress.set("paused", Some(code));
                recheck_after_or_route_change(progress, POLICY_RECHECK, &mut route, route_poll)
                    .await?;
            }
            result => return result,
        }
    }
}

/// Wait out the period, and any user pause beyond it; Stop or a new start cancels the wait.
async fn recheck_after(progress: &Progress, period: Duration) -> Result<(), String> {
    recheck_after_or_route_change(progress, period, &mut || async { None }, Duration::MAX).await
}

/// As `recheck_after`, ended early when the route to the server changes (another network, a VPN).
async fn recheck_after_or_route_change<R, RFut>(
    progress: &Progress,
    period: Duration,
    route: &mut R,
    poll: Duration,
) -> Result<(), String>
where
    R: FnMut() -> RFut,
    RFut: Future<Output = Option<std::net::IpAddr>>,
{
    let started = tokio::time::Instant::now();
    let initial = route().await;
    let mut polled = tokio::time::Instant::now();
    while started.elapsed() < period || progress.user_paused.load(Ordering::Acquire) {
        check_cancel(&progress.cancelled)?;
        tokio::time::sleep(Duration::from_millis(250).min(poll)).await;
        if polled.elapsed() >= poll && !progress.user_paused.load(Ordering::Acquire) {
            polled = tokio::time::Instant::now();
            if route().await != initial {
                break;
            }
        }
    }
    check_cancel(&progress.cancelled)
}

/// The local address this computer would use to reach the server. It changes when the network
/// does; nothing is sent to find it.
fn network_route(server: &str) -> Option<std::net::IpAddr> {
    let target = crate::connection::normalize_server(server)
        .ok()?
        .socket_addrs(|| None)
        .ok()?
        .into_iter()
        .next()?;
    let socket = std::net::UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .ok()?;
    socket.connect(target).ok()?;
    socket.local_addr().ok().map(|address| address.ip())
}

pub(crate) fn bundled_runtime(resources: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(prefix) = resources
        .parent()
        .filter(|parent| parent.file_name() == Some(std::ffi::OsStr::new("lib")))
        .and_then(Path::parent)
    {
        let shared = prefix.join("share/Frameleaf/native-runtime");
        if shared.exists() {
            return shared;
        }
    }
    resources.join("native-runtime")
}

#[derive(Clone)]
pub(crate) struct SetupPaths {
    pub data: PathBuf,
    pub bundle: PathBuf,
    pub app_version: String,
}
async fn cancellable<T>(
    future: impl Future<Output = Result<T, String>>,
    cancel: &AtomicBool,
) -> Result<T, String> {
    check_cancel(cancel)?;
    tokio::select! {
        result = future => result,
        _ = async { loop { if cancel.load(Ordering::Acquire) { break; } tokio::time::sleep(Duration::from_millis(50)).await; } } => Err("worker_setup_cancelled".into())
    }
}
/// The wait before a runtime that crashed is started again on the same device: longer with
/// each crash in a row. A stop ends the wait.
async fn restart_wait(crashes: u32, cancel: &AtomicBool) -> Result<(), String> {
    let wait = reconnect_delay(crashes, rand::random());
    hold_off(Some(tokio::time::Instant::now() + wait), cancel).await
}
/// With nothing qualified while the accelerated runtime rests: how long to wait before setting
/// up again. The rest's end, or sooner when the server offers the refused work again before
/// it (a hold of five minutes, say). `None`: not resting, which is handled as it always was.
fn empty_wait(rest: Option<Duration>, failure: &str) -> Option<Duration> {
    let refused = server_task_refusal(failure).then(|| refused_task_retry(failure));
    rest.map(|rest| refused.map_or(rest, |refused| refused.min(rest)))
}
/// How long the accelerated runtime's rest still has to run, if it is resting.
fn rest_left(ends: Option<std::time::Instant>) -> Option<Duration> {
    ends.map(|due| due.saturating_duration_since(std::time::Instant::now()))
}
/// Wait out what is left of a pause before the next claim; a stop ends the wait.
async fn hold_off(until: Option<tokio::time::Instant>, cancel: &AtomicBool) -> Result<(), String> {
    let Some(until) = until else { return Ok(()) };
    cancellable(
        async {
            tokio::time::sleep_until(until).await;
            Ok(())
        },
        cancel,
    )
    .await
}
async fn wait_for_user<F: Future<Output = Result<(), String>>>(
    progress: &Progress,
    mut maintain: impl FnMut() -> F,
) -> Result<(), String> {
    while progress.user_paused.load(Ordering::Acquire) {
        check_cancel(&progress.cancelled)?;
        progress.set("paused", Some("user_paused".into()));
        maintain().await?;
        cancellable(
            async {
                tokio::select! {
                    _ = progress.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                Ok(())
            },
            &progress.cancelled,
        )
        .await?;
    }
    check_cancel(&progress.cancelled)
}
async fn wait_for_capacity_with<F: Future<Output = Result<(), String>>>(
    progress: &Progress,
    mut maintain: impl FnMut() -> F,
    sample: fn() -> crate::resource_policy::Snapshot,
) -> Result<(), String> {
    loop {
        wait_for_user(progress, &mut maintain).await?;
        check_cancel(&progress.cancelled)?;
        maintain().await?;
        let status = tauri::async_runtime::spawn_blocking(sample)
            .await
            .map_err(|_| "resource_status_unavailable")?;
        check_cancel(&progress.cancelled)?;
        let Some(reason) = status.refusal_for_models() else {
            return Ok(());
        };
        progress.set("paused", Some(reason.into()));
        cancellable(
            async {
                tokio::select! {
                    _ = progress.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                Ok(())
            },
            &progress.cancelled,
        )
        .await?;
    }
}
async fn wait_for_capacity<F: Future<Output = Result<(), String>>>(
    progress: &Progress,
    maintain: impl FnMut() -> F,
) -> Result<(), String> {
    wait_for_capacity_with(progress, maintain, crate::resource_policy::sample_fast).await
}
#[allow(dead_code)]
pub(crate) fn wake_gap(previous: std::time::SystemTime, current: std::time::SystemTime) -> bool {
    current
        .duration_since(previous)
        .map_or(true, |gap| gap > Duration::from_secs(30))
}
fn wake_gap_clock(
    prev_wall: std::time::SystemTime,
    prev_mono: std::time::Instant,
    now_wall: std::time::SystemTime,
    now_mono: std::time::Instant,
) -> bool {
    let mono = now_mono.saturating_duration_since(prev_mono);
    match now_wall.duration_since(prev_wall) {
        // Only treat significant forward wall-clock jumps beyond monotonic elapsed time as sleep/resume.
        // Ignore minor backward NTP clock adjustments so NTP sync never kills running sidecars.
        Ok(wall) => wall.saturating_sub(mono) > Duration::from_secs(30),
        Err(back) => back.duration() > Duration::from_secs(120),
    }
}
#[derive(Clone)]
pub(crate) struct WakeClock(Arc<Mutex<(std::time::SystemTime, std::time::Instant)>>);
impl WakeClock {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new((
            std::time::SystemTime::now(),
            std::time::Instant::now(),
        ))))
    }
    pub(crate) fn observe(&self, current: std::time::SystemTime) -> bool {
        let now_mono = std::time::Instant::now();
        let mut previous = self.0.lock().unwrap();
        let resumed = wake_gap_clock(previous.0, previous.1, current, now_mono);
        *previous = (current, now_mono);
        resumed
    }
}
const TASK_FAILURE_LIMIT: u32 = 5;
/// One bad task is dropped and the next is claimed. A run of them slows the claims down and,
/// from the limit on, shows why; it never stops the worker, because each is a different task or
/// a server that will recover.
#[derive(Default)]
struct TaskFailures(u32);
impl TaskFailures {
    fn completed(&mut self) {
        self.0 = 0;
    }
    /// The pause before the next claim, and whether the run is long enough to show its reason.
    fn dropped(&mut self) -> (Duration, bool) {
        self.0 = self.0.saturating_add(1);
        (
            reconnect_delay(self.0, rand::random()),
            self.0 >= TASK_FAILURE_LIMIT,
        )
    }
}
fn reconnect_delay(attempt: u32, entropy: u64) -> Duration {
    let base = (1u64 << attempt.min(5)).min(30) * 1000;
    Duration::from_millis(base + entropy % (base + 1))
}
pub(crate) fn retryable(error: &str) -> bool {
    matches!(
        error,
        "worker_request_interrupted"
            | "server_response_interrupted"
            | "server_unreachable_or_certificate_invalid"
            | "worker_session_setup_interrupted"
            | "model_download_unavailable"
            | "model_download_interrupted"
            | "worker_session_renewal_required"
            // The server ended this worker session (a household change fences the device) or the
            // policy the work ran under: a newly issued session and qualification carry on. If the
            // device itself is refused, issuing that session fails and the worker stops there.
            | "worker_session_rejected"
            | "worker_policy_changed"
            | "worker_lease_expired"
            | "worker_lease_lost"
            | "worker_execution_deadline"
            | "runtime_process_stopped"
            | "runtime_not_ready"
            | "runtime_prediction_interrupted"
            // The server no longer holds the challenge or qualification: qualify again.
            | "worker_qualification_restart"
            | "worker_challenge_busy"
            | "server_http_408"
            | "server_http_429" // A failing or busy server, or a proxy in front of it, recovers by itself: 500 like 503.
    ) || error.starts_with("server_http_5")
}
/// The AI runtime process ended or stopped answering while it was serving.
fn runtime_crash(error: &str) -> bool {
    matches!(
        error,
        "runtime_process_stopped" | "runtime_prediction_interrupted" | "runtime_not_ready"
    )
}
async fn reconnect<F: FnMut(bool) -> Fut, Fut: Future<Output = Result<(), String>>>(
    progress: &Progress,
    mut refresh: bool,
    mut attempt: F,
) -> Result<(), String> {
    let mut retries = 0u32;
    // Kept here, across every restart of the setup: counted inside it, a runtime that dies
    // every time would be set up again for ever, a few seconds apart.
    let mut crashes = 0u32;
    loop {
        wait_for_user(progress, || async { Ok(()) }).await?;
        let finished = progress.completed_tasks();
        let error = match attempt(refresh).await {
            Ok(()) => return Ok(()),
            // The server changed which models its tasks use: set up again with them, now.
            Err(error) if error == "worker_models_changed" => {
                check_cancel(&progress.cancelled)?;
                (refresh, retries, crashes) = (false, 0, 0);
                continue;
            }
            Err(error) if retryable(&error) => error,
            Err(error) => return Err(error),
        };
        check_cancel(&progress.cancelled)?;
        let worked = progress.completed_tasks() > finished;
        if worked {
            // A task finished: the run of crashes ended, whatever stopped this attempt.
            crashes = 0;
        }
        let delay = if runtime_crash(&error) {
            crashes += 1;
            if crashes >= CRASH_LIMIT {
                return Err("runtime_crash_loop".into());
            }
            // Nor is a new session asked for: one issued for an earlier fault is saved.
            refresh = false;
            // The session is not at fault: the same one sets up again, after a longer wait.
            reconnect_delay(crashes, rand::random())
        } else {
            if worked
                // "working" is announced before the server has answered a claim; an answered
                // claim with no task leaves "waiting-for-work".
                || progress.status.lock().unwrap().state == "waiting-for-work"
            {
                retries = 0;
            }
            refresh = true;
            let delay = reconnect_delay(retries, rand::random());
            retries = retries.saturating_add(1);
            delay
        };
        progress.set("reconnecting", Some(error));
        cancellable(
            async {
                tokio::time::sleep(delay).await;
                Ok(())
            },
            &progress.cancelled,
        )
        .await?;
    }
}
async fn refresh_session(saved: &SavedConnection) -> Result<(), String> {
    let client = crate::transport::client()?;
    let capabilities = crate::transport::capabilities(&client, saved)
        .await?
        .ok_or("desktop_protocol_unsupported")?;
    if !capabilities.features.worker_session {
        return Err("desktop_worker_session_unavailable".into());
    }
    // Issue rechecks the existing device and photo session; recovery must never re-enroll a revoked device.
    let worker = crate::transport::issue_worker_session(&client, saved, &capabilities).await?;
    crate::credentials::save("worker-session", &worker)
}
/// FD-64: what stopped a qualification or a measurement, if anything. `Ok` is a pause for power,
/// memory or sleep, to wait out and qualify again; `Err` ends the preparation with that code.
fn interruption(resumed: bool, interrupted: Option<String>) -> Option<Result<String, String>> {
    if resumed {
        return Some(Ok("system_resumed".into()));
    }
    let reason = interrupted?;
    Some(match reason.strip_prefix("resource_") {
        Some(pause) => Ok(pause.into()),
        None => Err(reason),
    })
}
/// Watches work whose models are already loaded: the memory floor was applied when it was admitted.
async fn resource_loss(clock: &WakeClock) -> String {
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        if clock.observe(std::time::SystemTime::now()) {
            return "system_resumed".into();
        }
        match tauri::async_runtime::spawn_blocking(crate::resource_policy::sample_fast).await {
            Ok(status) => {
                if let Some(reason) = status.refusal_for_models() {
                    return reason.into();
                }
            }
            Err(_) => return "status_unavailable".into(),
        }
    }
}
/// Where a model's qualification is kept on this computer: its test is run once per install.
fn qualification_file(
    paths: &SetupPaths,
    profile: &crate::model_catalogue::ApprovedProfile,
) -> PathBuf {
    use sha2::{Digest, Sha256};
    let name = Sha256::digest(format!("{}\n{}", profile.model_key(), profile.provider()));
    paths
        .data
        .join("qualifications")
        .join(format!("{name:x}.json"))
}
/// Best effort: a qualification that could not be kept is simply made again at the next start.
fn keep_qualification(
    paths: &SetupPaths,
    profile: &crate::model_catalogue::ApprovedProfile,
    id: &str,
    qualified: &crate::native_runtime::QualifiedRuntime,
) {
    let file = qualification_file(paths, profile);
    let record = serde_json::json!({ "id": id, "proof": qualified.stored() });
    let _ = file.parent().map(std::fs::create_dir_all);
    let _ = std::fs::write(file, record.to_string());
}
/// The model's test, passed earlier on this computer with this runtime, carried on with no new
/// test where the server still holds it. `None`: the model is tested (again).
async fn carried_qualification(
    worker: &crate::ml_transport::WorkerTransport,
    paths: &SetupPaths,
    profile: &crate::model_catalogue::ApprovedProfile,
    manifest_sha256: &str,
    cancelled: &AtomicBool,
) -> Result<
    Option<(
        crate::native_runtime::QualifiedRuntime,
        crate::ml_transport::AcceptedQualification,
    )>,
    String,
> {
    let kept = std::fs::read(qualification_file(paths, profile))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let Some((id, proof)) = kept.as_ref().and_then(|kept| {
        let proof = crate::native_runtime::QualifiedRuntime::from_stored(&kept["proof"])?;
        (proof.manifest_sha256() == manifest_sha256).then_some((kept["id"].as_str()?, proof))
    }) else {
        return Ok(None);
    };
    match cancellable(worker.renew_qualification(profile, &proof, id), cancelled).await {
        Ok(accepted) => Ok(Some((proof, accepted))),
        Err(code) if code == "worker_setup_cancelled" => Err(code),
        Err(_) => Ok(None),
    }
}
/// The server lets a qualification stand for an hour, and nothing it proved (this runtime, this
/// model, this computer) has changed by then. So each loaded model answers a new challenge in a
/// process of its own while the serving processes keep their models, and the work carries on
/// under the new grants. `None`: something was in the way (no memory for a second copy, a
/// refusal, a pause); the caller then sets everything up again, as it always did.
// ponytail: runs between tasks, so work waits for the checks. Running them beside the tasks
// needs the old grant kept until the new one is in, which the server does not do yet.
async fn renew_loaded(
    worker: &crate::ml_transport::WorkerTransport,
    mut installed: crate::provider_selection::Runtimes,
    profiles: &[crate::model_catalogue::ApprovedProfile],
    caches: &[PathBuf],
    paths: &SetupPaths,
    progress: &Progress,
) -> Result<
    (
        crate::provider_selection::Runtimes,
        Option<
            Vec<(
                crate::native_runtime::QualifiedRuntime,
                crate::ml_transport::AcceptedQualification,
            )>,
        >,
    ),
    String,
> {
    // A refusal here is left to the full setup, which knows what each one means.
    macro_rules! asked {
        ($request:expr) => {
            match cancellable($request, &progress.cancelled).await {
                Ok(value) => value,
                Err(code) if code == "worker_setup_cancelled" => return Err(code),
                Err(_) => return Ok((installed, None)),
            }
        };
    }
    progress.set("qualifying", None);
    let mut fresh = Vec::new();
    for (profile, cache) in profiles.iter().zip(caches) {
        let room = tauri::async_runtime::spawn_blocking(crate::resource_policy::sample)
            .await
            .is_ok_and(|status| status.refusal(profile.minimum_memory()).is_none());
        let Some(attestation) = installed
            .attestation(profile.provider())
            .ok()
            .filter(|_| room)
        else {
            return Ok((installed, None));
        };
        let challenge = asked!(worker.request_qualification(
            profile,
            attestation,
            &uuid::Uuid::new_v4().to_string()
        ));
        let (spec, fixture) = (
            challenge.specification().to_vec(),
            challenge.fixture().to_vec(),
        );
        let (scratch, provider, cache) = (
            paths.data.join("scratch"),
            profile.provider().to_owned(),
            cache.clone(),
        );
        let clock = WakeClock::new();
        let ((runtime, qualified), interrupted) = monitored_preparation(
            move |cancel| {
                let qualified =
                    installed.qualify(&provider, &cache, &scratch, &spec, &fixture, &cancel);
                (installed, qualified)
            },
            async { resource_loss(&clock).await },
            || worker.maintain_session(),
            &progress.cancelled,
        )
        .await?;
        installed = runtime;
        check_cancel(&progress.cancelled)?;
        let (Ok(qualified), None, false) = (
            qualified,
            interrupted,
            clock.observe(std::time::SystemTime::now()),
        ) else {
            return Ok((installed, None));
        };
        if !asked!(worker.submit_qualification(&challenge, &qualified)) {
            return Ok((installed, None));
        }
        let accepted =
            asked!(worker.read_accepted_qualification(profile, &qualified, challenge.id()));
        if let (Ok(runtime), Ok(now)) = (installed.runtime(profile.provider()), worker.now()) {
            let _ = accepted.write_evidence(
                &paths.data.join("qualification-evidence"),
                &paths.app_version,
                profile,
                runtime,
                &qualified,
                now,
            );
        }
        keep_qualification(paths, profile, accepted.id(), &qualified);
        crate::workload_rates::record_qualification(
            profile.model_key(),
            qualified.report(),
            is_clip_text_profile(profile),
        );
        fresh.push((qualified, accepted));
    }
    Ok((installed, Some(fresh)))
}
async fn maintained<T, F: Future<Output = Result<(), String>>>(
    work: impl Future<Output = Result<T, String>>,
    interrupt: impl Future<Output = String>,
    mut maintain: impl FnMut() -> F,
    cancelled: &AtomicBool,
) -> Result<T, String> {
    tokio::pin!(work, interrupt);
    loop {
        check_cancel(cancelled)?;
        // A renewal can rotate the server token; finish saving it even if work or sign-out completes.
        maintain().await?;
        check_cancel(cancelled)?;
        let completed = cancellable(
            async {
                Ok(tokio::select! {
                    biased;
                    result = &mut work => Some(result),
                    reason = &mut interrupt => Some(Err(reason)),
                    _ = tokio::time::sleep(Duration::from_secs(30)) => None,
                })
            },
            cancelled,
        )
        .await?;
        if let Some(result) = completed {
            return result;
        }
    }
}
async fn download_network_loss<F: Future<Output = Option<bool>>>(mut sample: impl FnMut() -> F) {
    loop {
        if sample().await != Some(true) {
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
/// `paused` ends the download with `user_paused`: what was received stays on disk and the
/// download continues from there when the person resumes.
async fn acquisition<T, F: Future<Output = Result<(), String>>>(
    work: impl Future<Output = Result<T, String>>,
    explicit_permission: bool,
    maintain: impl FnMut() -> F,
    network_loss: impl Future<Output = ()>,
    paused: impl Future<Output = ()>,
    cancelled: &AtomicBool,
) -> Result<T, String> {
    maintained(
        work,
        async {
            tokio::select! {
                _ = paused => "user_paused".into(),
                _ = async {
                    if explicit_permission {
                        std::future::pending::<()>().await;
                    }
                    network_loss.await;
                } => "model_download_permission_required".into(),
            }
        },
        maintain,
        cancelled,
    )
    .await
}
/// Ends a task with its owner, at its next wait.
struct AbortOnDrop(tauri::async_runtime::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// Models so large, and needed so rarely, that the other tasks start without them.
fn fetched_beside_work(profile: &crate::model_catalogue::ApprovedProfile) -> bool {
    let workload = profile.model_key().split(':').next().unwrap_or_default();
    workload == "description" || crate::provider_selection::pro_gpu_workload(workload)
}
/// Download models while other tasks work (`fetch` gets one). A pause keeps what was received and
/// carries on from there. One that fails is put in `failed` with its reason and the rest go on; a
/// network that turns metered ends them all unless the person allowed the download, and so does a
/// stop. Returns whether to set up again with what arrived.
async fn fetch_later<F: Future<Output = Result<(), String>>>(
    profiles: &[crate::model_catalogue::ApprovedProfile],
    explicit_permission: bool,
    progress: &Progress,
    failed: &Mutex<std::collections::BTreeMap<String, String>>,
    fetch: impl Fn(crate::model_catalogue::ApprovedProfile) -> F,
) -> bool {
    // Held across both, so the reason and its status change as one.
    let give_up = |profile: &crate::model_catalogue::ApprovedProfile, code: &str| {
        let mut failed = failed.lock().unwrap();
        failed.insert(profile.model_key().to_owned(), code.to_owned());
        let workload = profile.model_key().split(':').next().unwrap_or_default();
        progress.workload(workload, "unavailable", Some(code.to_owned()));
    };
    let mut arrived = false;
    for (index, profile) in profiles.iter().enumerate() {
        loop {
            while progress.user_paused.load(Ordering::Acquire) {
                if check_cancel(&progress.cancelled).is_err() {
                    return false;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let metered = async {
                if explicit_permission {
                    std::future::pending::<()>().await;
                }
                download_network_loss(|| async {
                    tauri::async_runtime::spawn_blocking(crate::resource_policy::sample_fast)
                        .await
                        .ok()
                        .and_then(|status| status.unmetered)
                })
                .await
            };
            tokio::select! {
                fetched = fetch(profile.clone()) => {
                    if check_cancel(&progress.cancelled).is_err() {
                        return false;
                    }
                    match fetched {
                        Ok(()) => arrived = true,
                        Err(code) => give_up(profile, &code),
                    }
                    break;
                }
                () = flag_set(&progress.user_paused) => {}
                () = metered => {
                    // Setting up again now would stop the working tasks to ask for the
                    // permission: what arrived is used from the next setup on.
                    for profile in &profiles[index..] {
                        give_up(profile, "model_download_permission_required");
                    }
                    return false;
                }
            }
        }
    }
    arrived
}
async fn flag_set(flag: &AtomicBool) {
    while !flag.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn wait_cancelled(progress: &Progress) {
    loop {
        let notified = progress.wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if progress.cancelled.load(Ordering::Acquire) {
            return;
        }
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}
async fn wait_watch_true(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
/// What the server last said about its Jobs setting, and when it was last asked. Kept across the
/// sets of models a computer loads in turn, each of which may be shorter than `MODEL_RECHECK`.
struct ServerLimits {
    checked: std::time::Instant,
    limits: std::collections::BTreeMap<String, u32>,
}
/// The server's hold on a model it withdrew lasts five minutes.
const GRANT_HOLD: Duration = Duration::from_secs(5 * 60 + 30);
/// FD-118: when to offer the ready models again. The server withdraws a model after failed tasks
/// and leases nothing for it until it is offered after the hold; nothing tells this computer.
/// Holds the first and the latest sign that a model may be gone since they were last offered.
#[derive(Default)]
struct Regrant(Option<(std::time::Instant, std::time::Instant)>);
impl Regrant {
    /// A model was not granted, or a task failed in a way the server counts against its model.
    fn doubt(&mut self, now: std::time::Instant) {
        self.0 = Some((self.0.map_or(now, |(first, _)| first), now));
    }
    fn due(&self, now: std::time::Instant) -> bool {
        self.0
            .is_some_and(|(first, _)| now.duration_since(first) >= GRANT_HOLD)
    }
    /// The models are being offered now. What failed within the hold may still be held back.
    fn offered(&mut self, now: std::time::Instant) {
        self.0 = self
            .0
            .filter(|(_, last)| now.duration_since(*last) < GRANT_HOLD)
            .map(|(_, last)| (last, last));
    }
}
#[derive(Clone, Default)]
struct ReadyOffer {
    model_keys: Vec<String>,
    providers: Vec<String>,
    hardware: Option<crate::hardware_profile::DesktopHardwareProfile>,
    regrant: Arc<Mutex<Regrant>>,
}
struct FlushWorkloadRatesOnDrop;

impl Drop for FlushWorkloadRatesOnDrop {
    fn drop(&mut self) {
        crate::workload_rates::flush();
    }
}

fn is_clip_text_profile(profile: &crate::model_catalogue::ApprovedProfile) -> bool {
    profile.model_key().starts_with("clip:") && profile.fixture_kind() == Some("text")
}

impl ReadyOffer {
    async fn again(
        &self,
        worker: &crate::ml_transport::WorkerTransport,
    ) -> (Option<std::collections::BTreeMap<String, u32>>, bool) {
        let now = std::time::Instant::now();
        self.regrant.lock().unwrap().offered(now);
        let hardware = if worker.is_protocol_v3().await {
            self.hardware
                .as_ref()
                .map(|profile| profile.clone().with_current_rates())
        } else {
            None
        };
        let sent_rates = hardware
            .as_ref()
            .map(|profile| profile.workload_rates.clone());
        let missing = worker
            .register_ready_v3(
                &self.model_keys,
                Some(&self.providers),
                hardware.as_ref(),
                None,
            )
            .await;
        if !matches!(missing, Ok(Some(ref missing)) if missing.is_empty()) {
            self.regrant.lock().unwrap().doubt(now);
        }
        (sent_rates, matches!(missing, Ok(Some(_))))
    }
}
struct DirectWatchConfig {
    ready_offer: ReadyOffer,
    progress: Progress,
    worker: Arc<crate::ml_transport::WorkerTransport>,
    fetched: Arc<AtomicBool>,
    rest_ends: Option<std::time::Instant>,
    source: String,
    provider: String,
    signature: Vec<(String, String, Vec<String>)>,
    /// Asked with, as `signature` was: the server leaves out models that do not fit.
    hardware_profile: Option<crate::hardware_profile::DesktopHardwareProfile>,
    model_recheck: Duration,
    server_limits: Arc<Mutex<ServerLimits>>,
    gpu_only: Vec<GpuOnly>,
    /// Follow the limits just stored in `server_limits`.
    on_limits: Arc<dyn Fn() + Send + Sync>,
    sample_fast: fn() -> crate::resource_policy::Snapshot,
}
struct DirectWatch {
    cancel_rx: tokio::sync::watch::Receiver<bool>,
    pause_rx: tokio::sync::watch::Receiver<bool>,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    watcher_stop_tx: tokio::sync::watch::Sender<bool>,
    stop_reason: Arc<Mutex<Option<String>>>,
    restart_models: Arc<AtomicBool>,
    monitor: tokio::task::JoinHandle<()>,
    watcher: tokio::task::JoinHandle<()>,
}
impl DirectWatch {
    fn spawn(config: DirectWatchConfig) -> Self {
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let (pause_tx, pause_rx) = tokio::sync::watch::channel(false);
        let (watcher_stop_tx, watcher_stop_rx) = tokio::sync::watch::channel(false);
        let stop_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let restart_models = Arc::new(AtomicBool::new(false));

        // Dedicated stop/pause monitor: completely independent of inventory refresh,
        // token renewal, or resource sampling so sign-out/shutdown/pause wake the
        // predictor immediately even if `/models` or renewal is in flight.
        let mon_progress = config.progress.clone();
        let mon_cancel_tx = cancel_tx.clone();
        let mon_pause_tx = pause_tx.clone();
        let mon_reason = stop_reason.clone();
        let mut mon_stop_rx = watcher_stop_rx.clone();
        let monitor = tokio::spawn(async move {
            let mut pause_sent = false;
            loop {
                let notified = mon_progress.wake.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if *mon_stop_rx.borrow_and_update() {
                    break;
                }
                if mon_progress.cancelled.load(Ordering::Acquire) {
                    let _ = mon_cancel_tx.send(true);
                    break;
                }
                if !pause_sent && mon_progress.user_paused.load(Ordering::Acquire) {
                    mon_reason
                        .lock()
                        .unwrap()
                        .get_or_insert_with(|| "user_paused".into());
                    let _ = mon_pause_tx.send(true);
                    pause_sent = true;
                }
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut mon_stop_rx) => break,
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        });

        let watch_progress = config.progress;
        let watch_clock = WakeClock::new();
        let watch_tx = cancel_tx.clone();
        let watch_worker = config.worker;
        let watch_fetched = config.fetched;
        let watch_rest_ends = config.rest_ends;
        let watch_source = config.source;
        let watch_provider = config.provider;
        let watch_signature = config.signature;
        let watch_hardware = config.hardware_profile;
        let watch_reason = stop_reason.clone();
        let watch_restart = restart_models.clone();
        let model_recheck = config.model_recheck;
        let server_limits = config.server_limits;
        let gpu_only = config.gpu_only;
        let on_limits = config.on_limits;
        let sample_fast = config.sample_fast;
        let ready_offer = config.ready_offer;
        let mut last_reported_rates = ready_offer
            .hardware
            .as_ref()
            .map(|profile| profile.workload_rates.clone())
            .unwrap_or_default();
        let mut last_rate_push = std::time::Instant::now();
        let mut last_rate_attempt: Option<std::time::Instant> = None;
        let mut watch_stop_rx = watcher_stop_rx;
        let watcher = tokio::spawn(async move {
            loop {
                if *watch_stop_rx.borrow_and_update()
                    || watch_progress.cancelled.load(Ordering::Acquire)
                {
                    if watch_progress.cancelled.load(Ordering::Acquire) {
                        let _ = watch_tx.send(true);
                    }
                    break;
                }
                if watch_clock.observe(std::time::SystemTime::now()) {
                    watch_reason
                        .lock()
                        .unwrap()
                        .get_or_insert_with(|| "system_resumed".into());
                    let _ = watch_tx.send(true);
                    break;
                }
                let paused = watch_progress.user_paused.load(Ordering::Acquire);
                if !paused
                    && (watch_fetched.load(Ordering::Acquire)
                        || watch_rest_ends.is_some_and(|due| std::time::Instant::now() >= due))
                {
                    watch_restart.store(true, Ordering::Release);
                    let _ = watch_tx.send(true);
                    break;
                }
                if let Ok(status) = tokio::task::spawn_blocking(sample_fast).await {
                    if let Some(reason) = status.refusal_for_models() {
                        watch_reason
                            .lock()
                            .unwrap()
                            .get_or_insert_with(|| reason.into());
                        let _ = watch_tx.send(true);
                        break;
                    }
                }
                if *watch_stop_rx.borrow_and_update()
                    || watch_progress.cancelled.load(Ordering::Acquire)
                {
                    if watch_progress.cancelled.load(Ordering::Acquire) {
                        let _ = watch_tx.send(true);
                    }
                    break;
                }
                if !watch_progress.user_paused.load(Ordering::Acquire)
                    && server_limits.lock().unwrap().checked.elapsed() >= model_recheck
                {
                    server_limits.lock().unwrap().checked = std::time::Instant::now();
                    // `maintain_session` runs its actual checkpoint inside a detached spawn
                    // (`ensure_current_owned`), so cancelling the await here does not interrupt
                    // a token rotation in flight while keeping shutdown immediate.
                    let maintained = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut watch_stop_rx) => break,
                        _ = wait_cancelled(&watch_progress) => {
                            let _ = watch_tx.send(true);
                            break;
                        }
                        res = watch_worker.maintain_session() => res,
                    };
                    let _ = maintained;
                    if *watch_stop_rx.borrow_and_update()
                        || watch_progress.cancelled.load(Ordering::Acquire)
                    {
                        if watch_progress.cancelled.load(Ordering::Acquire) {
                            let _ = watch_tx.send(true);
                        }
                        break;
                    }
                    let inventory = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut watch_stop_rx) => break,
                        _ = wait_cancelled(&watch_progress) => {
                            let _ = watch_tx.send(true);
                            break;
                        }
                        res = async {
                            let refreshed = watch_hardware
                                .as_ref()
                                .map(|profile| profile.clone().with_current_rates());
                            let hardware = refreshed.as_ref();
                            let latest = watch_worker
                                .model_inventory_v3(&watch_source, &watch_provider, hardware)
                                .await?;
                            if let Some(ref hw) = refreshed {
                                last_reported_rates = hw.workload_rates.clone();
                                last_rate_push = std::time::Instant::now();
                                last_rate_attempt = None;
                            }
                            let before = server_limits.lock().unwrap().limits.clone();
                            let limits =
                                current_limits(&watch_worker, hardware, &gpu_only, &latest, &before)
                                    .await;
                            Ok::<_, String>((latest, limits))
                        } => res,
                    };
                    if let Ok((latest, limits)) = inventory {
                        if inventory_signature(&latest) != watch_signature {
                            watch_restart.store(true, Ordering::Release);
                            let _ = watch_tx.send(true);
                            break;
                        }
                        server_limits.lock().unwrap().limits = limits;
                        on_limits();
                    }
                }
                let now = std::time::Instant::now();
                let current_rates = crate::workload_rates::snapshot();
                let rates_due = !watch_progress.user_paused.load(Ordering::Acquire)
                    && ready_offer.hardware.is_some()
                    && watch_worker.is_protocol_v3().await
                    && crate::workload_rates::rates_meaningfully_changed(
                        &last_reported_rates,
                        &current_rates,
                    )
                    && last_rate_attempt
                        .is_none_or(|attempt| attempt.elapsed() >= Duration::from_secs(30))
                    && (last_reported_rates.is_empty()
                        || last_rate_push.elapsed() >= Duration::from_secs(30));
                if !watch_progress.user_paused.load(Ordering::Acquire)
                    && (ready_offer.regrant.lock().unwrap().due(now) || rates_due)
                {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut watch_stop_rx) => break,
                        _ = wait_cancelled(&watch_progress) => {
                            let _ = watch_tx.send(true);
                            break;
                        }
                        (sent_rates, delivered) = ready_offer.again(&watch_worker) => {
                            let settled_at = std::time::Instant::now();
                            last_rate_attempt = Some(settled_at);
                            if delivered {
                                if let Some(rates) = sent_rates {
                                    last_reported_rates = rates;
                                    last_rate_push = settled_at;
                                }
                            }
                        }
                    }
                }
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut watch_stop_rx) => break,
                    _ = wait_cancelled(&watch_progress) => {
                        let _ = watch_tx.send(true);
                        break;
                    }
                    _ = watch_progress.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        });

        Self {
            cancel_rx,
            pause_rx,
            cancel_tx,
            watcher_stop_tx,
            stop_reason,
            restart_models,
            monitor,
            watcher,
        }
    }

    async fn finish(self) -> (Option<String>, bool) {
        let _ = self.cancel_tx.send(true);
        let _ = self.watcher_stop_tx.send(true);
        let _ = self.monitor.await;
        let _ = self.watcher.await;
        let reason = self.stop_reason.lock().unwrap().take();
        let restart = self.restart_models.load(Ordering::Acquire);
        (reason, restart)
    }
}
/// Why work that holds a lease must stop now: Stop, sign-out or quit; a pause for power or
/// network; the computer waking from sleep.
async fn lease_interruption(progress: &Progress, clock: &WakeClock) -> String {
    tokio::select! {
        reason = resource_loss(clock) => format!("resource_{reason}"),
        _ = flag_set(&progress.cancelled) => "worker_setup_cancelled".into(),
    }
}
/// Run one step of work (a claim and its task). When `interrupt` says to stop first, signal
/// `stop` and give the step `grace` to hand its lease back (`fail` with `cancelled`) before it
/// is dropped: the server gives the task to another computer at once instead of waiting for the
/// lease to run out.
async fn returning_lease<T>(
    step: impl Future<Output = Result<T, String>>,
    interrupt: impl Future<Output = String>,
    stop: &tokio::sync::watch::Sender<bool>,
    grace: Duration,
) -> Result<T, String> {
    tokio::pin!(step);
    tokio::select! {
        biased;
        result = &mut step => result,
        reason = interrupt => {
            let _ = stop.send(true);
            let _ = tokio::time::timeout(grace, &mut step).await;
            Err(reason)
        }
    }
}
/// What `/models` says each task runs: its state and model keys, or the names of models the
/// processor cannot run, which the graphics card may. Two replies with the same signature need
/// the same models on this computer.
fn inventory_signature(inventory: &serde_json::Value) -> Vec<(String, String, Vec<String>)> {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let mut signature: Vec<_> = inventory_workload_entries(inventory)
        .into_iter()
        .flatten()
        .map(|entry| {
            let models = match entry["state"] == "unsupported" {
                true => &entry["modelNames"],
                false => &entry["modelKeys"],
            };
            let models = models.as_array().into_iter().flatten();
            (
                text(&entry["workload"]),
                text(&entry["state"]),
                models.map(text).collect(),
            )
        })
        .collect();
    signature.sort();
    signature
}
/// What to do about a refusal while qualifying one model.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// The server's bookkeeping, or a challenge it no longer holds: ask for a new challenge for
    /// this model after a pause.
    Again,
    /// The task's model may have changed on the server: read `/models` again.
    Models,
    /// The server does not take this provider's result: use the processor.
    Processor,
    /// This task can't be done here now; the others carry on.
    Task,
    /// Nothing on this computer can change it.
    Stop,
}
fn refusal(code: &str, provider: &str) -> Refusal {
    if matches!(
        code,
        "worker_challenge_busy" | "worker_qualification_restart" | "worker_challenge_rejected"
    ) {
        return Refusal::Again;
    }
    if matches!(
        code,
        "workload_desktop_model_profile_unavailable"
            | "workload_desktop_model_profile_changed"
            | "workload_desktop_pool_model_unavailable"
            | "workload_desktop_clip_profile_unavailable"
            | "workload_desktop_face_profile_unavailable"
    ) {
        return Refusal::Models;
    }
    if code.starts_with("workload_") {
        return Refusal::Task;
    }
    // The server refused what a GPU runtime sent (its attestation, its report). The processor
    // runtime is a different signed runtime with its own report: try that before giving up.
    let about_the_runtime = matches!(
        code,
        "worker_runtime_unsigned"
            | "worker_qualification_report_refused"
            | "worker_qualification_refused"
            | "worker_challenge_invalid"
            | "worker_qualification_invalid"
    ) || code.starts_with("server_http_4");
    if about_the_runtime && provider != crate::provider_selection::CPU {
        return Refusal::Processor;
    }
    Refusal::Stop
}
async fn monitored_preparation<T: Send + 'static, F: Future<Output = Result<(), String>>>(
    work: impl FnOnce(Arc<AtomicBool>) -> T + Send + 'static,
    interrupt: impl Future<Output = String>,
    maintain: impl FnMut() -> F,
    cancelled: &AtomicBool,
) -> Result<(T, Option<String>), String> {
    check_cancel(cancelled)?;
    let stop = Arc::new(AtomicBool::new(false));
    let request = stop.clone();
    let mut task = tauri::async_runtime::spawn_blocking(move || work(request));
    let reason = match maintained(
        async { Ok((&mut task).await) },
        interrupt,
        maintain,
        cancelled,
    )
    .await
    {
        Ok(result) => {
            return result
                .map(|value| (value, None))
                .map_err(|_| "runtime_qualification_failed".into())
        }
        Err(reason) => Some(reason),
    };
    stop.store(true, Ordering::Release);
    // Dropping a blocking task leaves it running; join before resuming or signing out.
    let value = task.await.map_err(|_| "runtime_qualification_failed")?;
    Ok((value, reason))
}
/// A model file that could not be written, on a volume with less free space than the model
/// needs, is a full disk: say so instead of a general write failure.
fn disk_shortfall(code: String, models: &Path, needed: u64) -> String {
    let write_failed = matches!(
        code.as_str(),
        "model_file_create_failed"
            | "model_file_write_failed"
            | "model_file_publish_failed"
            | "model_cache_publish_failed"
    );
    if write_failed && crate::host_storage::available_bytes(models).is_ok_and(|free| free < needed)
    {
        return "model_disk_space_insufficient".into();
    }
    code
}

/// Why no workload qualified: the first one's reason, or the general code when none was given.
///
/// A refusal by the server that passes by itself comes before any other reason: the worker
/// then waits and offers that task again, instead of stopping over another task's fault and
/// never coming back for it.
fn first_failure(workloads: &[WorkloadStatus]) -> String {
    let codes: Vec<&str> = workloads
        .iter()
        .filter(|item| item.state == "unavailable")
        .filter_map(|item| item.code.as_deref())
        .map(|code| code.strip_prefix("workload_").unwrap_or(code))
        .collect();
    // Of several such refusals, the one offered again soonest: each task is tried when its own
    // wait is over, not when the longest one is.
    codes
        .iter()
        .filter(|code| server_task_refusal(code))
        .min_by_key(|code| refused_task_retry(code))
        .or(codes.first())
        .map_or_else(
            || "worker_no_qualified_workloads".into(),
            |code| (*code).into(),
        )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HardwareMemoryShortfall {
    required_memory_bytes: u64,
    device_memory_bytes: u64,
    device_total_memory_bytes: Option<u64>,
}

/// Static hardware-spec defense-in-depth: returns `Some(shortfall)` when any profile in `group`
/// requires more memory than this computer's static usable hardware spec for that profile's
/// provider. Never depends on transient OS free-RAM readings.
fn group_hardware_memory_shortfall(
    group: &[crate::model_catalogue::ApprovedProfile],
    hardware_profile: &crate::hardware_profile::DesktopHardwareProfile,
) -> Option<HardwareMemoryShortfall> {
    let mut worst: Option<HardwareMemoryShortfall> = None;
    for profile in group {
        let required = profile.minimum_memory();
        let Some(usable) = hardware_profile.usable_memory_bytes(profile.provider()) else {
            continue;
        };
        if usable < required {
            let candidate = HardwareMemoryShortfall {
                required_memory_bytes: required,
                device_memory_bytes: usable,
                device_total_memory_bytes: hardware_profile
                    .total_memory_bytes_for_provider(profile.provider()),
            };
            if worst.is_none_or(|existing| required > existing.required_memory_bytes) {
                worst = Some(candidate);
            }
        }
    }
    worst
}

pub(crate) fn inventory_profiles(
    value: &serde_json::Value,
    source: &str,
    provider: &str,
) -> Result<
    (
        Vec<Vec<crate::model_catalogue::ApprovedProfile>>,
        Vec<WorkloadStatus>,
    ),
    String,
> {
    use serde::Deserialize;
    // A newer server may add fields to the reply or to a task's entry: they are ignored. The
    // profiles themselves are hashed into their model keys and stay strict (`model_catalogue`).
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Inventory {
        protocol_version: u32,
        #[serde(default)]
        v3_protocol_version: Option<u8>,
        provider: String,
        #[serde(default)]
        v3_provider: Option<String>,
        runtime_source_revision: String,
        workloads: Vec<Entry>,
        #[serde(default)]
        v3_workloads: Option<Vec<Entry>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Entry {
        workload: String,
        state: String,
        model_names: Vec<String>,
        model_keys: Vec<String>,
        /// The server's catalogue profile of each model key, in the same order.
        #[serde(default)]
        profiles: Vec<serde_json::Value>,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        required_memory_bytes: Option<u64>,
        #[serde(default)]
        device_memory_bytes: Option<u64>,
        #[serde(default)]
        device_total_memory_bytes: Option<u64>,
    }
    let invalid = || "worker_model_inventory_invalid".to_string();
    let inventory: Inventory = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
    let is_v3 = inventory.v3_protocol_version == Some(3) || inventory.protocol_version == 3;
    let entries = if is_v3 {
        inventory.v3_workloads.unwrap_or(inventory.workloads)
    } else {
        inventory.workloads
    };
    let provider_matches = if is_v3 {
        inventory
            .v3_provider
            .as_deref()
            .unwrap_or(&inventory.provider)
            == provider
    } else {
        inventory.provider == provider
    };
    if !matches!(inventory.protocol_version, 2 | 3)
        || (inventory.v3_protocol_version.is_some() && inventory.v3_protocol_version != Some(3))
        || !provider_matches
        || inventory.runtime_source_revision != source
        || (!is_v3 && entries.len() != 4)
        || (is_v3 && (entries.is_empty() || entries.len() > 32))
    {
        return Err(invalid());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut groups = Vec::new();
    let mut statuses = Vec::new();
    for entry in entries {
        let valid_workload = if is_v3 {
            valid_v3_inventory_workload(&entry.workload)
        } else {
            ["clip", "ocr", "face", "enrichment"].contains(&entry.workload.as_str())
        };
        let max_models = if is_v3 { 32 } else { 8 };
        if !valid_workload
            || !seen.insert(entry.workload.clone())
            || ![
                "eligible",
                "disabled",
                "pinned",
                "legacy",
                "unavailable",
                "unsupported",
                "pro-gpu-required",
            ]
            .contains(&entry.state.as_str())
            || entry.model_names.len() > max_models
            || entry.profiles.len() > max_models
            || entry
                .model_names
                .iter()
                .any(|name| name.is_empty() || name.len() > 2048)
        {
            return Err(invalid());
        }
        let state = entry.state;
        if state == "eligible" {
            let prefix = key_workload(&entry.workload);
            if is_v3 {
                if entry.model_keys.is_empty() || entry.model_keys.len() > 32 {
                    return Err(invalid());
                }
            } else {
                let expected = match entry.workload.as_str() {
                    "clip" => 3,
                    "ocr" | "face" | "enrichment" => 1,
                    _ => return Err(invalid()),
                };
                if entry.model_keys.len() != expected {
                    return Err(invalid());
                }
            }
            if entry
                .model_keys
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != entry.model_keys.len()
                || entry.model_keys.iter().any(|key| {
                    !key.starts_with(&(prefix.to_owned() + ":"))
                        || key.len() != prefix.len() + 65
                        || !key[prefix.len() + 1..]
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
            {
                return Err(invalid());
            }
            groups.push(crate::model_catalogue::served_group(
                prefix,
                &entry.model_keys,
                &entry.profiles,
                source,
                provider,
            )?);
        } else if !entry.model_keys.is_empty() || !entry.profiles.is_empty() {
            return Err(invalid());
        }
        // Legacy v2 routing states ("legacy" / "unavailable" without a structured reason) come
        // from servers older than desktop auto-setup. "pinned" means the workload runs on the
        // server rather than on computers, not that the server needs an update.
        let code =
            if state == "unsupported" && entry.reason.as_deref() == Some("insufficient-memory") {
                Some("workload_hardware_memory_exceeded".to_string())
            } else if !is_v3
                && entry.reason.is_none()
                && matches!(state.as_str(), "legacy" | "unavailable")
            {
                Some("server_update_required".to_string())
            } else {
                None
            };
        statuses.push(WorkloadStatus {
            workload: entry.workload,
            state,
            model_names: entry.model_names,
            code,
            reason: entry.reason,
            required_memory_bytes: entry.required_memory_bytes,
            device_memory_bytes: entry.device_memory_bytes,
            device_total_memory_bytes: entry.device_total_memory_bytes,
        });
    }
    Ok((groups, statuses))
}

/// Whether the app's bundled runtime should replace the active one. The bundle is only read here,
/// not trusted: activation verifies its signature and refuses a reused or rolled-back epoch, so a
/// rebuilt runtime that kept its epoch fails visibly instead of leaving the old runtime running.
pub(crate) fn bundle_supersedes(active_sha256: &str, active_epoch: u64, manifest: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    if format!("{:x}", Sha256::digest(manifest)) == active_sha256 {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(manifest)
        .ok()
        .and_then(|value| value.get("epoch")?.as_u64())
        .is_none_or(|epoch| epoch >= active_epoch)
}

/// The two macOS floors the release checks enforce (`tools/check_macos_minimum.py`), read at
/// build time so the app and the checks cannot disagree.
const MACOS_MINIMUMS: &str = include_str!("../../packaging/macos/minimum-versions.json");
fn os_version(text: &str) -> Option<(u64, u64)> {
    let mut parts = text.trim().split('.').map(|part| part.parse::<u64>().ok());
    Some((parts.next()??, parts.next().unwrap_or(Some(0))?))
}
/// The oldest macOS the AI runtime pack runs on. The app itself runs on older ones.
fn ai_runtime_macos_floor() -> Option<(u64, u64)> {
    serde_json::from_str::<serde_json::Value>(MACOS_MINIMUMS)
        .ok()?
        .get("aiRuntime")?
        .as_str()
        .and_then(os_version)
}
/// The macOS this app is running on; `None` on other systems or when it cannot be read.
fn running_macos() -> Option<(u64, u64)> {
    #[cfg(target_os = "macos")]
    {
        let mut text = [0u8; 32];
        let mut length = text.len();
        // SAFETY: the name is NUL-terminated and `length` is the size of `text`, which the
        // kernel fills with at most that many bytes and reports back in `length`.
        let read = unsafe {
            libc::sysctlbyname(
                c"kern.osproductversion".as_ptr(),
                text.as_mut_ptr().cast(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        } == 0;
        let text = text.get(..length).filter(|_| read)?;
        os_version(std::str::from_utf8(text).ok()?.trim_end_matches('\0'))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}
/// Refuse AI processing on a macOS older than the runtime pack needs, where the runtime would
/// only fail to load. FD-64: on macOS a version or a floor that cannot be read is not known to
/// be supported, so nothing is installed or downloaded; other systems have no such floor.
fn runtime_os_supported(
    os: &str,
    running: Option<(u64, u64)>,
    floor: Option<(u64, u64)>,
) -> Result<(), String> {
    if os != "macos" {
        return Ok(());
    }
    match (running, floor) {
        (Some(running), Some(floor)) if running >= floor => Ok(()),
        (Some(_), Some(_)) => Err("runtime_os_unsupported".into()),
        _ => Err("runtime_os_unknown".into()),
    }
}

async fn prepare(
    saved: SavedConnection,
    paths: SetupPaths,
    allow_download: bool,
    progress: Progress,
) -> Result<(), String> {
    let os_supported = runtime_os_supported(
        std::env::consts::OS,
        running_macos(),
        ai_runtime_macos_floor(),
    );
    prepare_on(os_supported, saved, paths, allow_download, progress).await
}
async fn prepare_on(
    os_supported: Result<(), String>,
    saved: SavedConnection,
    paths: SetupPaths,
    allow_download: bool,
    progress: Progress,
) -> Result<(), String> {
    use crate::{
        ml_transport::WorkerTransport,
        release_policy::open_runtime_store,
        runtime_store::{private_directory, read_bounded},
        transport,
    };
    // Before anything is created, installed, downloaded or started.
    os_supported?;
    progress.update(|status| status.models = None);
    progress.set("preparing-runtime", None);
    let mut timing = crate::startup_timing::StartupTiming::new();
    let runtime_began = std::time::Instant::now();
    let cancelled = progress.cancelled.clone();
    let (data, bundle) = (paths.data.clone(), paths.bundle.clone());
    let (installed, attestation) = tauri::async_runtime::spawn_blocking(move || {
        check_cancel(&cancelled)?;
        private_data_directory(&data)?;
        private_directory(&data.join("models"))?;
        private_directory(&data.join("scratch"))?;
        if !bundle.exists()
            && matches!(std::fs::symlink_metadata(data.join("runtimes/active.json")), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Err("runtime_pack_unavailable".into());
        }
        let store = open_runtime_store(&data.join("runtimes"))?;
        // An installed runtime that no longer verifies (a file changed or went missing) is
        // rebuilt from the app's signed bundle below, instead of failing the same way for ever.
        let active = match store.load_active_fast() {
            Ok(active) => active,
            Err(_) if bundle.exists() => None,
            Err(code) => return Err(code),
        };
        let bundled = if bundle.exists() {
            Some(read_bounded(&bundle.join("manifest.json"), 8 * 1024 * 1024)?)
        } else {
            None
        };
        // An app update ships a new runtime: activate it, or the old runtime keeps running forever.
        // An older bundle (the app was downgraded) leaves the newer active runtime in place.
        let install = match (&active, &bundled) {
            (None, Some(_)) => true,
            (Some(active), Some(manifest)) => bundle_supersedes(active.manifest_sha256(), active.epoch(), manifest),
            _ => false,
        };
        let installed = match (active, bundled) {
            (Some(value), _) if !install => value,
            (active, Some(manifest)) => {
                // Release the shared lease first: activation takes the store's exclusive lock.
                drop(active);
                let signature: [u8; 64] = read_bounded(&bundle.join("manifest.sig"), 64)?
                    .try_into()
                    .map_err(|_| "runtime_signature_invalid")?;
                store.install_and_activate(&bundle.join("payload"), &manifest, &signature)?;
                store.load_active_fast()?.ok_or("runtime_activation_failed")?
            }
            (_, None) => return Err("runtime_pack_unavailable".into()),
        };
        check_cancel(&cancelled)?;
        let attestation = store.attestation_fast(&installed)?;
        Ok::<_, String>((installed, attestation))
    })
    .await
    .map_err(|_| "runtime_preparation_failed")??;
    timing.phase("runtime_verification", runtime_began);
    let client = transport::client()?;
    let caps = cancellable(
        transport::capabilities(&client, &saved),
        &progress.cancelled,
    )
    .await?
    .ok_or("desktop_protocol_unsupported")?;
    if !caps.features.worker_session {
        return Err("desktop_worker_session_unavailable".into());
    }
    // This computer runs only the server's catalogue, which servers before desktop auto-setup don't send.
    if !caps.features.worker_auto_setup {
        return Err("server_update_required".into());
    }
    let several_leases = caps.features.worker_concurrent_leases;
    let worker = Arc::new(
        WorkerTransport::load(&saved)?
            .with_clock_skew(caps.clock_skew_ms)
            .with_withdrawal_notice(caps.features.worker_withdrawal_notice)
            .with_concurrent_leases(several_leases)
            .with_protocol_v3(caps.worker_protocol_v3),
    );
    // FL-1760: video conversions run beside the AI work on the same signed connection, and are
    // handed back before this returns, because the next setup loads a new one.
    let ended = AtomicBool::new(false);
    let signals = crate::transcode_runner::Signals {
        cancelled: &progress.cancelled,
        paused: &progress.user_paused,
        ended: &ended,
    };
    let render_signals = crate::render_worker::RenderSignals {
        cancelled: &progress.cancelled,
        paused: &progress.user_paused,
        ended: &ended,
    };
    // The first look at the pack checks its files; later ones are answered from it.
    let (bundle, data) = (paths.bundle.clone(), paths.data.clone());
    let pro_gpu_status = tauri::async_runtime::spawn_blocking(move || {
        crate::accelerated_pack::pro_gpu_status(
            &bundle,
            &data,
            std::env::consts::OS,
            std::env::consts::ARCH,
            &crate::provider_selection::Host,
        )
    })
    .await
    .unwrap_or_default();
    crate::hardware_profile::register_worker_paths(paths.bundle.clone(), paths.data.clone());
    crate::hardware_profile::register_active_engines(
        vec![installed.provider().to_owned()],
        u32::try_from(installed.epoch()).ok(),
    );
    let render_hw_profile =
        crate::hardware_profile::probe_live(crate::hardware_profile::HardwareContext {
            installed_engines: vec![installed.provider().to_owned()],
            pro_gpu_pack: Some(pro_gpu_status),
            runtime_epoch: u32::try_from(installed.epoch()).ok(),
            catalogue_epoch: None,
            workload_rates: Default::default(),
        });
    let render_admission_enabled = caps.render_admission;
    let pack_ffmpeg = installed.ffmpeg();
    crate::resource_policy::models_fit_beside_export(false);
    // FD-107: in the app itself, whichever runtime pack is in use. Without it, or on a computer
    // with too little memory for an export, the server is never asked for one.
    let studio_memory =
        crate::studio_renderer::working_memory(render_hw_profile.system_memory_bytes);
    let studio_renderer = match studio_memory.filter(|_| render_admission_enabled) {
        Some(memory) => {
            let bundle = paths.bundle.clone();
            tauri::async_runtime::spawn_blocking(move || {
                crate::studio_renderer::Renderer::locate(&bundle)
            })
            .await
            .ok()
            .flatten()
            .map(|renderer| (renderer, memory))
        }
        None => None,
    };
    let render_turn = tokio::sync::Mutex::new(());
    let (outcome, (), (), ()) = tokio::join!(
        async {
            let outcome = serve(
                worker.clone(),
                several_leases,
                installed,
                attestation,
                paths.clone(),
                allow_download,
                progress.clone(),
                timing,
            )
            .await;
            ended.store(true, Ordering::Release);
            outcome
        },
        crate::transcode_runner::run(&worker, &paths.data, pack_ffmpeg, signals),
        async {
            if render_admission_enabled {
                crate::render_worker::run(
                    &worker,
                    &paths.data,
                    render_hw_profile,
                    &render_turn,
                    render_signals,
                )
                .await;
            }
        },
        async {
            if let Some((renderer, memory)) = studio_renderer {
                crate::studio_renderer::run(
                    &worker,
                    &paths.data,
                    renderer,
                    memory,
                    &render_turn,
                    render_signals,
                )
                .await;
            }
        },
    );
    outcome
}
/// Defense-in-depth: an older runtime pack whose `native_runtime.py` rejects `--spec` without
/// `--qualification-report` exits immediately with `native_binding_pair_required`. Fall back to
/// the qualification loop rather than demoting GPUs or failing setup.
fn exit_report_requires_qualification(report: Option<&str>) -> bool {
    report.is_some_and(|detail| detail.contains("native_binding_pair_required"))
}

/// FD-97: Bounds on startup workload isolation probing so a crashing lane never stalls startup.
const STARTUP_ISOLATION_MAX_PROBES: usize = 16;
const STARTUP_PROBE_DEADLINE: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    Duration::from_secs(45)
};
const STARTUP_ISOLATION_BUDGET: Duration = if cfg!(test) {
    Duration::from_secs(10)
} else {
    Duration::from_secs(120)
};
const STARTUP_TRANSIENT_RETRY_LIMIT: u32 = 1;
const STARTUP_UNRESOLVED_RETRY_LIMIT: u32 = 1;
const PROBE_RESOURCE_POLL: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(1)
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct StartupGroupMeta {
    workload: String,
    model_names: Vec<String>,
    engines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProbeInterrupt {
    Cancelled,
    Paused(String),
    Fatal(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StartupProbeOutcome {
    Healthy,
    Failed {
        code: String,
        exit_report: Option<String>,
    },
    /// Probe hit the short `STARTUP_PROBE_DEADLINE` (or remaining isolation budget) while the
    /// sidecar was still alive and loading; not a confirmed workload failure.
    Inconclusive {
        code: String,
    },
    Interrupted(ProbeInterrupt),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct IsolationResult {
    /// Workloads reproducibly confirmed to fail startup (or dropped as the lower-priority side of
    /// a confirmed combination failure).
    confirmed: Vec<(String, String)>,
    /// Workloads whose startup could not be confirmed within the short probe deadline or probe
    /// budget. Kept eligible for normal-deadline follow-up / recovery instead of permanent
    /// quarantine.
    unresolved: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DirectStartupAction {
    /// Confirmed failing workload(s) (or persistently wedged non-sole lane) were quarantined;
    /// rebuild `direct_groups` / `model_keys` and re-register only healthy workloads.
    RestartDirect,
    /// Transient or first-pass inconclusive failure; retry normal full-deadline startup.
    RetryNormal,
    /// No healthy lane remains or retries exhausted on the sole lane; surface error.
    Fail(String),
}

fn is_core_workload(workload: &str) -> bool {
    matches!(workload, "clip" | "ocr" | "face")
}

fn startup_group_meta(group: &[crate::model_catalogue::ApprovedProfile]) -> StartupGroupMeta {
    let workload = group
        .first()
        .and_then(|profile| profile.model_key().split(':').next())
        .unwrap_or("")
        .to_owned();
    let model_names = group
        .iter()
        .map(|profile| profile.model_name().to_owned())
        .collect();
    let engines = group
        .iter()
        .filter_map(|profile| profile.engine().map(str::to_owned))
        .collect();
    StartupGroupMeta {
        workload,
        model_names,
        engines,
    }
}

/// Token-bounded ASCII case-insensitive substring check (`qwen` matches `native_qwen_inventory_invalid`,
/// while `face` does not falsely match `interface`).
fn contains_token(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(needle_lower) {
        let start = offset + pos;
        let end = start + needle_lower.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

/// Partition `indices` (len >= 2) into `(keep_first, drop_first)` so suspect/optional groups are
/// isolated in the fewest probes while core workloads survive combination failures.
fn partition_for_isolation<T>(
    items: &[T],
    indices: &[usize],
    meta: &impl Fn(&T) -> StartupGroupMeta,
    exit_report: Option<&str>,
) -> (Vec<usize>, Vec<usize>) {
    if let Some(report) = exit_report {
        let report_lower = report.to_ascii_lowercase();
        let mut suspects = Vec::new();
        let mut non_suspects = Vec::new();
        for &idx in indices {
            let info = meta(&items[idx]);
            let engine_hint = (contains_token(&report_lower, "qwen")
                && (info.engines.iter().any(|e| e == "qwen-gguf")
                    || info
                        .model_names
                        .iter()
                        .any(|n| n.to_ascii_lowercase().contains("qwen"))))
                || (contains_token(&report_lower, "whisper")
                    && info.engines.iter().any(|e| e == "whisper"))
                || (contains_token(&report_lower, "ctranslate")
                    && info.engines.iter().any(|e| e == "ctranslate2"))
                || (contains_token(&report_lower, "torch")
                    && info.engines.iter().any(|e| e == "torch"));
            let name_hint = contains_token(&report_lower, &info.workload.to_ascii_lowercase())
                || info.model_names.iter().any(|name| {
                    let lower = name.to_ascii_lowercase();
                    lower.len() >= 4 && contains_token(&report_lower, &lower)
                });
            if engine_hint || name_hint {
                suspects.push(idx);
            } else {
                non_suspects.push(idx);
            }
        }
        if !suspects.is_empty() && !non_suspects.is_empty() {
            return (non_suspects, suspects);
        }
    }
    let mut core = Vec::new();
    let mut optional = Vec::new();
    for &idx in indices {
        if is_core_workload(&meta(&items[idx]).workload) {
            core.push(idx);
        } else {
            optional.push(idx);
        }
    }
    if !core.is_empty() && !optional.is_empty() {
        return (core, optional);
    }
    let mid = indices.len() / 2;
    (indices[..mid].to_vec(), indices[mid..].to_vec())
}

/// Check cancel, user pause, and battery/metered resource policy before or after a probe step.
async fn check_probe_gate(
    progress: &Progress,
    sample_fast: fn() -> crate::resource_policy::Snapshot,
) -> Option<ProbeInterrupt> {
    if progress.cancelled.load(Ordering::Acquire) {
        return Some(ProbeInterrupt::Cancelled);
    }
    if progress.user_paused.load(Ordering::Acquire) {
        return Some(ProbeInterrupt::Paused("user_paused".into()));
    }
    if let Ok(status) = tauri::async_runtime::spawn_blocking(sample_fast).await {
        if let Some(reason) = status.refusal_for_models() {
            return Some(ProbeInterrupt::Paused(reason.into()));
        }
    }
    if progress.cancelled.load(Ordering::Acquire) {
        return Some(ProbeInterrupt::Cancelled);
    }
    if progress.user_paused.load(Ordering::Acquire) {
        return Some(ProbeInterrupt::Paused("user_paused".into()));
    }
    None
}

async fn wait_resource_refusal(
    sample_fast: fn() -> crate::resource_policy::Snapshot,
) -> &'static str {
    loop {
        if let Ok(status) = tauri::async_runtime::spawn_blocking(sample_fast).await {
            if let Some(reason) = status.refusal_for_models() {
                return reason;
            }
        }
        tokio::time::sleep(PROBE_RESOURCE_POLL).await;
    }
}

fn core_workload_count<T>(
    items: &[T],
    indices: &[usize],
    meta: &impl Fn(&T) -> StartupGroupMeta,
) -> usize {
    indices
        .iter()
        .filter(|&&idx| is_core_workload(&meta(&items[idx]).workload))
        .count()
}

/// FD-97: Isolate failing workload group(s) on a lane whose startup just failed.
/// Distinguishes confirmed reproducible failures from inconclusive/budget-exhausted groups so
/// transient blips and slow loaders are never permanently quarantined. Uses a single absolute
/// `isolation_deadline` and passes the remaining budget to each probe.
async fn isolate_failed_groups<T, F, Fut>(
    items: &[T],
    meta: impl Fn(&T) -> StartupGroupMeta,
    initial_code: &str,
    initial_exit_report: Option<&str>,
    max_probes: usize,
    budget: Duration,
    mut probe: F,
) -> Result<IsolationResult, ProbeInterrupt>
where
    F: FnMut(&[usize], std::time::Instant) -> Fut,
    Fut: Future<Output = StartupProbeOutcome>,
{
    struct FailedSlice {
        indices: Vec<usize>,
        code: String,
        exit_report: Option<String>,
        verified_failed: bool,
    }
    if items.is_empty() {
        return Ok(IsolationResult::default());
    }
    let mut stack = vec![FailedSlice {
        indices: (0..items.len()).collect(),
        code: initial_code.to_owned(),
        exit_report: initial_exit_report.map(str::to_owned),
        verified_failed: false,
    }];
    let mut outcome = IsolationResult::default();
    let mut probes_used = 0usize;
    let isolation_deadline = std::time::Instant::now() + budget;
    let has_budget = || {
        isolation_deadline
            .checked_duration_since(std::time::Instant::now())
            .is_some_and(|remaining| !remaining.is_zero())
    };
    let push_workloads = |target: &mut Vec<(String, String)>, indices: &[usize], code: &str| {
        for &idx in indices {
            let workload = meta(&items[idx]).workload;
            if !workload.is_empty() {
                target.push((workload, code.to_owned()));
            }
        }
    };

    while let Some(slice) = stack.pop() {
        if slice.indices.len() == 1 {
            if slice.verified_failed {
                push_workloads(&mut outcome.confirmed, &slice.indices, &slice.code);
            } else if probes_used < max_probes && has_budget() {
                // Confirm a singleton lane's failure once before quarantining so a transient
                // startup glitch is retried instead of permanently quarantined.
                probes_used += 1;
                match probe(&slice.indices, isolation_deadline).await {
                    StartupProbeOutcome::Interrupted(reason) => return Err(reason),
                    StartupProbeOutcome::Healthy => {}
                    StartupProbeOutcome::Failed { code, .. } => {
                        push_workloads(&mut outcome.confirmed, &slice.indices, &code);
                    }
                    StartupProbeOutcome::Inconclusive { code } => {
                        push_workloads(&mut outcome.unresolved, &slice.indices, &code);
                    }
                }
            } else {
                push_workloads(&mut outcome.unresolved, &slice.indices, &slice.code);
            }
            continue;
        }
        if probes_used >= max_probes || !has_budget() {
            push_workloads(&mut outcome.unresolved, &slice.indices, &slice.code);
            continue;
        }
        let (keep, drop_first) =
            partition_for_isolation(items, &slice.indices, &meta, slice.exit_report.as_deref());
        probes_used += 1;
        match probe(&keep, isolation_deadline).await {
            StartupProbeOutcome::Interrupted(reason) => return Err(reason),
            StartupProbeOutcome::Healthy => {
                if probes_used >= max_probes || !has_budget() {
                    push_workloads(&mut outcome.unresolved, &drop_first, &slice.code);
                    continue;
                }
                probes_used += 1;
                match probe(&drop_first, isolation_deadline).await {
                    StartupProbeOutcome::Interrupted(reason) => return Err(reason),
                    StartupProbeOutcome::Healthy => {
                        // Both halves start independently: re-probe the full failed set once to
                        // distinguish a transient glitch from a real combination incompatibility.
                        if probes_used >= max_probes || !has_budget() {
                            push_workloads(&mut outcome.unresolved, &slice.indices, &slice.code);
                            continue;
                        }
                        probes_used += 1;
                        match probe(&slice.indices, isolation_deadline).await {
                            StartupProbeOutcome::Interrupted(reason) => return Err(reason),
                            StartupProbeOutcome::Healthy => {
                                // Transient startup glitch: full set now starts cleanly.
                            }
                            StartupProbeOutcome::Inconclusive { code } => {
                                push_workloads(&mut outcome.unresolved, &slice.indices, &code);
                            }
                            StartupProbeOutcome::Failed { code, .. } => {
                                // Confirmed combination failure: retain the higher-priority core
                                // subset, then greedily test adding each workload from the other
                                // side so one incompatible workload never drops a whole half.
                                let keep_core = core_workload_count(items, &keep, &meta);
                                let drop_core = core_workload_count(items, &drop_first, &meta);
                                let (mut accepted, others) = if drop_core > keep_core {
                                    (drop_first, keep)
                                } else {
                                    (keep, drop_first)
                                };
                                if others.len() == 1 {
                                    push_workloads(&mut outcome.confirmed, &others, &code);
                                } else {
                                    for idx in others {
                                        if probes_used >= max_probes || !has_budget() {
                                            push_workloads(&mut outcome.unresolved, &[idx], &code);
                                            continue;
                                        }
                                        let mut candidate = accepted.clone();
                                        candidate.push(idx);
                                        probes_used += 1;
                                        match probe(&candidate, isolation_deadline).await {
                                            StartupProbeOutcome::Interrupted(reason) => {
                                                return Err(reason);
                                            }
                                            StartupProbeOutcome::Healthy => {
                                                accepted.push(idx);
                                            }
                                            StartupProbeOutcome::Failed {
                                                code: item_code, ..
                                            } => {
                                                push_workloads(
                                                    &mut outcome.confirmed,
                                                    &[idx],
                                                    &item_code,
                                                );
                                            }
                                            StartupProbeOutcome::Inconclusive {
                                                code: item_code,
                                            } => {
                                                push_workloads(
                                                    &mut outcome.unresolved,
                                                    &[idx],
                                                    &item_code,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    StartupProbeOutcome::Failed { code, exit_report } => {
                        let verified_failed = drop_first.len() == 1;
                        stack.push(FailedSlice {
                            indices: drop_first,
                            code,
                            exit_report,
                            verified_failed,
                        });
                    }
                    StartupProbeOutcome::Inconclusive { code } => {
                        push_workloads(&mut outcome.unresolved, &drop_first, &code);
                    }
                }
            }
            StartupProbeOutcome::Inconclusive { code: keep_code } => {
                // `keep` hit the short probe timeout while still loading: leave it unresolved
                // rather than quarantining, and still probe `drop_first` so fast-crashing culprits
                // (e.g. Qwen inventory crashes) are still isolated promptly.
                push_workloads(&mut outcome.unresolved, &keep, &keep_code);
                if probes_used < max_probes && has_budget() {
                    probes_used += 1;
                    match probe(&drop_first, isolation_deadline).await {
                        StartupProbeOutcome::Interrupted(reason) => return Err(reason),
                        StartupProbeOutcome::Healthy => {}
                        StartupProbeOutcome::Failed { code, exit_report } => {
                            let verified_failed = drop_first.len() == 1;
                            stack.push(FailedSlice {
                                indices: drop_first,
                                code,
                                exit_report,
                                verified_failed,
                            });
                        }
                        StartupProbeOutcome::Inconclusive { code } => {
                            push_workloads(&mut outcome.unresolved, &drop_first, &code);
                        }
                    }
                } else {
                    push_workloads(&mut outcome.unresolved, &drop_first, &slice.code);
                }
            }
            StartupProbeOutcome::Failed {
                code: keep_code,
                exit_report: keep_report,
            } => {
                if probes_used < max_probes && has_budget() {
                    probes_used += 1;
                    match probe(&drop_first, isolation_deadline).await {
                        StartupProbeOutcome::Interrupted(reason) => return Err(reason),
                        StartupProbeOutcome::Healthy => {}
                        StartupProbeOutcome::Failed {
                            code: drop_code,
                            exit_report: drop_report,
                        } => {
                            let verified_failed = drop_first.len() == 1;
                            stack.push(FailedSlice {
                                indices: drop_first,
                                code: drop_code,
                                exit_report: drop_report,
                                verified_failed,
                            });
                        }
                        StartupProbeOutcome::Inconclusive { code: drop_code } => {
                            push_workloads(&mut outcome.unresolved, &drop_first, &drop_code);
                        }
                    }
                } else {
                    push_workloads(&mut outcome.unresolved, &drop_first, &slice.code);
                }
                let verified_failed = keep.len() == 1;
                stack.push(FailedSlice {
                    indices: keep,
                    code: keep_code,
                    exit_report: keep_report,
                    verified_failed,
                });
            }
        }
    }
    Ok(outcome)
}

/// Apply an `IsolationResult` to `startup_quarantined` and `progress`, deciding whether to
/// rebuild & restart direct mode, retry normal full-deadline startup, or fail out.
#[allow(clippy::too_many_arguments)]
fn resolve_direct_startup_isolation(
    isolation: IsolationResult,
    lane_workloads: &[String],
    total_direct_groups: usize,
    failure_code: &str,
    startup_quarantined: &mut std::collections::BTreeMap<String, String>,
    startup_transient_retries: &mut u32,
    startup_unresolved_retries: &mut u32,
    progress: &Progress,
) -> DirectStartupAction {
    if !isolation.confirmed.is_empty() {
        *startup_transient_retries = 0;
        *startup_unresolved_retries = 0;
        for (workload, reason) in isolation.confirmed {
            progress.workload(&workload, "unavailable", Some(reason.clone()));
            startup_quarantined.insert(workload, reason);
        }
        return DirectStartupAction::RestartDirect;
    }
    let has_other_lane = lane_workloads.len() < total_direct_groups;
    if !isolation.unresolved.is_empty() {
        if *startup_unresolved_retries < STARTUP_UNRESOLVED_RETRY_LIMIT {
            *startup_unresolved_retries += 1;
            return DirectStartupAction::RetryNormal;
        }
        let unresolved_set: std::collections::BTreeSet<&str> = isolation
            .unresolved
            .iter()
            .map(|(workload, _)| workload.as_str())
            .collect();
        let has_surviving_workload = has_other_lane
            || lane_workloads
                .iter()
                .any(|workload| !unresolved_set.contains(workload.as_str()));
        if has_surviving_workload {
            *startup_unresolved_retries = 0;
            for (workload, reason) in isolation.unresolved {
                progress.workload(&workload, "unavailable", Some(reason.clone()));
                startup_quarantined.insert(workload, reason);
            }
            return DirectStartupAction::RestartDirect;
        }
        return DirectStartupAction::Fail(failure_code.to_owned());
    }
    // Neither confirmed nor unresolved: confirmation probe succeeded (transient startup failure).
    if *startup_transient_retries < STARTUP_TRANSIENT_RETRY_LIMIT {
        *startup_transient_retries += 1;
        return DirectStartupAction::RetryNormal;
    }
    if has_other_lane && !lane_workloads.is_empty() {
        *startup_transient_retries = 0;
        for workload in lane_workloads {
            progress.workload(workload, "unavailable", Some(failure_code.to_owned()));
            startup_quarantined.insert(workload.clone(), failure_code.to_owned());
        }
        return DirectStartupAction::RestartDirect;
    }
    DirectStartupAction::Fail(failure_code.to_owned())
}

/// The same for the graphics card's or neural engine's runtime: the models it does not start with
/// move to the processor, if that can run them, and the others stay where they are. When it
/// started with none of them the runtime itself is at fault, and they all move.
fn resolve_accelerated_start(
    isolation: IsolationResult,
    lane_workloads: &[String],
    plan: &mut crate::provider_selection::Plan,
    lane: &str,
    failure_code: &str,
    startup_transient_retries: &mut u32,
    startup_unresolved_retries: &mut u32,
) -> DirectStartupAction {
    let mut failed = isolation.confirmed;
    if failed.is_empty() {
        let (retries, limit) = match isolation.unresolved.is_empty() {
            true => (
                &mut *startup_transient_retries,
                STARTUP_TRANSIENT_RETRY_LIMIT,
            ),
            false => (
                &mut *startup_unresolved_retries,
                STARTUP_UNRESOLVED_RETRY_LIMIT,
            ),
        };
        if *retries < limit {
            *retries += 1;
            return DirectStartupAction::RetryNormal;
        }
        failed = match isolation.unresolved.is_empty() {
            true => lane_workloads
                .iter()
                .map(|workload| (workload.clone(), failure_code.to_owned()))
                .collect(),
            false => isolation.unresolved,
        };
    } else if failed.len() + isolation.unresolved.len() >= lane_workloads.len() {
        failed.extend(isolation.unresolved);
    }
    *startup_transient_retries = 0;
    *startup_unresolved_retries = 0;
    match plan.demote_workloads(lane, failed) {
        true => DirectStartupAction::RestartDirect,
        false => DirectStartupAction::Fail(failure_code.to_owned()),
    }
}

/// A runtime did not start: find the models at fault and go on without them.
#[allow(clippy::too_many_arguments)]
async fn after_failed_start(
    installed: crate::provider_selection::Runtimes,
    plan: &mut crate::provider_selection::Plan,
    lane: &str,
    wave_groups: &[Vec<crate::model_catalogue::ApprovedProfile>],
    total_direct_groups: usize,
    cache: &Path,
    scratch: &Path,
    code: &str,
    exit_report: Option<&str>,
    startup_quarantined: &mut std::collections::BTreeMap<String, String>,
    startup_transient_retries: &mut u32,
    startup_unresolved_retries: &mut u32,
    progress: &Progress,
) -> Result<(crate::provider_selection::Runtimes, DirectStartupAction), String> {
    let lane_groups = installed.groups_for_lane(lane, wave_groups);
    if lane_groups.is_empty() {
        return Err(code.to_owned());
    }
    let lane_workloads: Vec<String> = lane_groups
        .iter()
        .filter_map(|group| group[0].model_key().split(':').next().map(str::to_owned))
        .collect();
    let accelerated = installed.cpu().manifest_sha256() != lane;
    let isolated = isolate_failed_direct_lane(
        installed,
        &lane_groups,
        cache,
        scratch,
        code,
        exit_report,
        progress,
    )
    .await;
    let (installed, interrupt) = match isolated {
        DirectIsolationOutcome::Done(installed, isolation) => {
            match check_probe_gate(progress, crate::resource_policy::sample_fast).await {
                Some(interrupt) => (Some(installed), interrupt),
                None if accelerated => {
                    let action = resolve_accelerated_start(
                        isolation,
                        &lane_workloads,
                        plan,
                        lane,
                        code,
                        startup_transient_retries,
                        startup_unresolved_retries,
                    );
                    return Ok((installed, action));
                }
                None => {
                    let action = resolve_direct_startup_isolation(
                        isolation,
                        &lane_workloads,
                        total_direct_groups,
                        code,
                        startup_quarantined,
                        startup_transient_retries,
                        startup_unresolved_retries,
                        progress,
                    );
                    return Ok((installed, action));
                }
            }
        }
        DirectIsolationOutcome::Interrupted(installed, interrupt) => (installed, interrupt),
    };
    match (interrupt, installed) {
        (ProbeInterrupt::Cancelled, _) => Err("worker_setup_cancelled".into()),
        (ProbeInterrupt::Paused(reason), Some(installed)) => {
            progress.set("paused", Some(reason));
            Ok((installed, DirectStartupAction::RetryNormal))
        }
        (ProbeInterrupt::Paused(_), None) => Err("runtime_start_failed".into()),
        (ProbeInterrupt::Fatal(code), _) => Err(code),
    }
}

enum DirectIsolationOutcome {
    Done(crate::provider_selection::Runtimes, IsolationResult),
    Interrupted(Option<crate::provider_selection::Runtimes>, ProbeInterrupt),
}

/// Probe subsets on a single failed direct lane to isolate its failing workload(s).
async fn isolate_failed_direct_lane(
    installed: crate::provider_selection::Runtimes,
    lane_groups: &[Vec<crate::model_catalogue::ApprovedProfile>],
    cache: &Path,
    scratch: &Path,
    initial_code: &str,
    initial_exit_report: Option<&str>,
    progress: &Progress,
) -> DirectIsolationOutcome {
    isolate_failed_direct_lane_with(
        installed,
        lane_groups,
        cache,
        scratch,
        initial_code,
        initial_exit_report,
        progress,
        STARTUP_ISOLATION_MAX_PROBES,
        STARTUP_PROBE_DEADLINE,
        STARTUP_ISOLATION_BUDGET,
        crate::resource_policy::sample_fast,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn isolate_failed_direct_lane_with(
    installed: crate::provider_selection::Runtimes,
    lane_groups: &[Vec<crate::model_catalogue::ApprovedProfile>],
    cache: &Path,
    scratch: &Path,
    initial_code: &str,
    initial_exit_report: Option<&str>,
    progress: &Progress,
    max_probes: usize,
    probe_deadline_cap: Duration,
    budget: Duration,
    sample_fast: fn() -> crate::resource_policy::Snapshot,
) -> DirectIsolationOutcome {
    if let Some(interrupt) = check_probe_gate(progress, sample_fast).await {
        return DirectIsolationOutcome::Interrupted(Some(installed), interrupt);
    }
    let installed_slot = Arc::new(tokio::sync::Mutex::new(Some(installed)));
    let result = isolate_failed_groups(
        lane_groups,
        |group| startup_group_meta(group),
        initial_code,
        initial_exit_report,
        max_probes,
        budget,
        |indices, isolation_deadline| {
            let subset: Vec<Vec<crate::model_catalogue::ApprovedProfile>> =
                indices.iter().map(|&i| lane_groups[i].clone()).collect();
            let cache_path = cache.to_path_buf();
            let scratch_path = scratch.to_path_buf();
            let progress = progress.clone();
            let slot = installed_slot.clone();
            async move {
                if let Some(interrupt) = check_probe_gate(&progress, sample_fast).await {
                    return StartupProbeOutcome::Interrupted(interrupt);
                }
                if isolation_deadline
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                    .is_none()
                {
                    return StartupProbeOutcome::Inconclusive {
                        code: "runtime_not_ready".into(),
                    };
                }
                let Some(rt) = slot.lock().await.take() else {
                    return StartupProbeOutcome::Interrupted(ProbeInterrupt::Fatal(
                        "runtime_start_failed".into(),
                    ));
                };
                let started = match tauri::async_runtime::spawn_blocking(move || {
                    let res = rt.start_direct(&subset, &cache_path, &scratch_path, 1);
                    (rt, res)
                })
                .await
                {
                    Ok((rt, res)) => {
                        *slot.lock().await = Some(rt);
                        res
                    }
                    Err(_) => {
                        return StartupProbeOutcome::Interrupted(ProbeInterrupt::Fatal(
                            "runtime_start_failed".into(),
                        ));
                    }
                };
                // Recheck cancel, pause, and resource policy right after the blocking launch
                // settles (whether Ok or Err), stopping any started sidecar before returning.
                if let Some(interrupt) = check_probe_gate(&progress, sample_fast).await {
                    if let Ok(mut probe_predictor) = started {
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            let _ = probe_predictor.stop();
                            drop(probe_predictor);
                        })
                        .await;
                    }
                    return StartupProbeOutcome::Interrupted(interrupt);
                }
                let mut probe_predictor = match started {
                    Ok(predictor) => predictor,
                    Err((_, probe_code)) => {
                        return StartupProbeOutcome::Failed {
                            code: probe_code,
                            exit_report: None,
                        };
                    }
                };
                let Some(remaining_after_launch) = isolation_deadline
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                else {
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        let _ = probe_predictor.stop();
                        drop(probe_predictor);
                    })
                    .await;
                    return StartupProbeOutcome::Inconclusive {
                        code: "runtime_not_ready".into(),
                    };
                };
                let probe_deadline = probe_deadline_cap.min(remaining_after_launch);
                let (probe_cancel_tx, mut probe_cancel_rx) = tokio::sync::watch::channel(false);
                let interrupt_reason: Arc<Mutex<Option<ProbeInterrupt>>> =
                    Arc::new(Mutex::new(None));
                let cancel_progress = progress.clone();
                let cancel_reason = interrupt_reason.clone();
                let cancel_task = tokio::spawn(async move {
                    let reason = tokio::select! {
                        biased;
                        _ = wait_cancelled(&cancel_progress) => ProbeInterrupt::Cancelled,
                        _ = flag_set(&cancel_progress.user_paused) => {
                            ProbeInterrupt::Paused("user_paused".into())
                        }
                        res = wait_resource_refusal(sample_fast) => {
                            ProbeInterrupt::Paused(res.into())
                        }
                    };
                    *cancel_reason.lock().unwrap() = Some(reason);
                    let _ = probe_cancel_tx.send(true);
                });
                let ready_res = probe_predictor
                    .wait_ready_with_deadline(&mut probe_cancel_rx, probe_deadline)
                    .await;
                cancel_task.abort();
                let ready_failed = ready_res.is_err();
                let probe_exit_report = tauri::async_runtime::spawn_blocking(move || {
                    let report = if ready_failed {
                        probe_predictor.exit_report()
                    } else {
                        None
                    };
                    let _ = probe_predictor.stop();
                    drop(probe_predictor);
                    report
                })
                .await
                .unwrap_or(None);
                if let Some(ref report) = probe_exit_report {
                    eprintln!("worker_runtime_probe_exited: {report}");
                }
                if progress.cancelled.load(Ordering::Acquire) {
                    return StartupProbeOutcome::Interrupted(ProbeInterrupt::Cancelled);
                }
                if let Some(reason) = interrupt_reason.lock().unwrap().take() {
                    return StartupProbeOutcome::Interrupted(reason);
                }
                if let Some(interrupt) = check_probe_gate(&progress, sample_fast).await {
                    return StartupProbeOutcome::Interrupted(interrupt);
                }
                match ready_res {
                    Ok(()) => StartupProbeOutcome::Healthy,
                    Err(probe_code) if probe_code == "runtime_not_ready" => {
                        StartupProbeOutcome::Inconclusive { code: probe_code }
                    }
                    Err(probe_code) => StartupProbeOutcome::Failed {
                        code: probe_code,
                        exit_report: probe_exit_report,
                    },
                }
            }
        },
    )
    .await;
    let remaining = installed_slot.lock().await.take();
    if let Some(interrupt) = check_probe_gate(progress, sample_fast).await {
        return DirectIsolationOutcome::Interrupted(remaining, interrupt);
    }
    match result {
        Ok(isolation) => match remaining {
            Some(rt) => DirectIsolationOutcome::Done(rt, isolation),
            None => DirectIsolationOutcome::Interrupted(
                None,
                ProbeInterrupt::Fatal("runtime_start_failed".into()),
            ),
        },
        Err(interrupt) => DirectIsolationOutcome::Interrupted(remaining, interrupt),
    }
}

/// The AI work of one setup, from its models to its tasks.
#[allow(clippy::too_many_arguments)]
async fn serve(
    worker: Arc<crate::ml_transport::WorkerTransport>,
    several_leases: bool,
    installed: crate::runtime_store::InstalledRuntime,
    attestation: crate::runtime_store::RuntimeAttestation,
    paths: SetupPaths,
    allow_download: bool,
    progress: Progress,
    mut timing: crate::startup_timing::StartupTiming,
) -> Result<(), String> {
    use crate::native_predictor::Step;
    let (source, provider) = (
        installed.source_revision().to_owned(),
        installed.provider().to_owned(),
    );
    let pro_gpu_status = crate::accelerated_pack::pro_gpu_status(
        &paths.bundle,
        &paths.data,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &crate::provider_selection::Host,
    );
    let hw_context = crate::hardware_profile::HardwareContext {
        installed_engines: vec![provider.clone()],
        pro_gpu_pack: Some(pro_gpu_status),
        runtime_epoch: u32::try_from(installed.epoch()).ok(),
        catalogue_epoch: None,
        workload_rates: Default::default(),
    };
    let hardware_profile = crate::hardware_profile::probe_live(hw_context);
    let inventory = cancellable(
        worker.model_inventory_v3(&source, &provider, Some(&hardware_profile)),
        &progress.cancelled,
    )
    .await?;
    // The server decides which models run here, and may change its mind at any time: asked
    // again while working, a different answer sets this computer up again with the new models.
    let signature = inventory_signature(&inventory);
    // How many tasks of each kind the server lets this computer run at once.
    let mut limits = inventory_concurrency(&inventory);
    // A question that fails changes nothing; the claims report a server in trouble.
    let latest_inventory = || async {
        let refreshed = hardware_profile.clone().with_current_rates();
        worker
            .model_inventory_v3(&source, &provider, Some(&refreshed))
            .await
            .ok()
    };
    let models_changed = || async {
        latest_inventory()
            .await
            .is_some_and(|value| inventory_signature(&value) != signature)
    };
    let mut models_checked = std::time::Instant::now();
    let (groups, statuses) = inventory_profiles(
        &inventory,
        installed.source_revision(),
        installed.provider(),
    )?;
    progress.workloads(statuses);
    // FD-52: an accelerated runtime beside the processor one, where the app ships one this
    // computer can use. Any fault on that side leaves every workload on the processor.
    let (accelerated, pro_gpu, mut plan, offered) =
        crate::provider_selection::open(&paths, &installed, &worker, groups).await?;
    if plan.is_empty() {
        // The server offers every enabled task it can: none means none is turned on for computers.
        return Err("worker_no_eligible_workloads".into());
    }
    // Models too big for the processor, or never made for it, that the graphics card can run.
    let gpu_only = GpuOnly::of(&plan);
    for offered in &offered {
        progress.update(|status| {
            apply_offer(&gpu_only, offered, &mut limits, &mut status.workloads);
        });
    }
    let mut installed =
        crate::provider_selection::Runtimes::new(installed, attestation, accelerated, pro_gpu);
    // FD-95: static hardware-spec defense-in-depth BEFORE downloading models so Desktop never
    // downloads a model that exceeds this computer's static usable memory spec (even against an
    // older server that did not filter by hardware profile). When an accelerated GPU twin exceeds
    // VRAM but the CPU twin fits system RAM, demote to CPU rather than dropping the workload.
    let planned_groups = plan.groups();
    let mut hardware_unsupported_workloads = std::collections::BTreeSet::<String>::new();
    for group in &planned_groups {
        let Some(workload) = group
            .first()
            .and_then(|profile| profile.model_key().split(':').next())
        else {
            continue;
        };
        if let Some(shortfall) = group_hardware_memory_shortfall(group, &hardware_profile) {
            let accelerated_group = group
                .iter()
                .any(|profile| profile.provider() != crate::provider_selection::CPU);
            if accelerated_group
                && plan.cpu_group(workload).is_some_and(|cpu_group| {
                    group_hardware_memory_shortfall(cpu_group, &hardware_profile).is_none()
                })
            {
                plan.demote(workload, "workload_hardware_memory_exceeded", false);
                continue;
            }
            hardware_unsupported_workloads.insert(workload.to_owned());
            progress.workload_insufficient_memory(
                workload,
                shortfall.required_memory_bytes,
                shortfall.device_memory_bytes,
                shortfall.device_total_memory_bytes,
            );
        }
    }
    if !planned_groups.is_empty() && hardware_unsupported_workloads.len() == planned_groups.len() {
        return Err("worker_no_eligible_workloads".into());
    }
    let profiles: Vec<_> = plan.sources().into_iter().flatten().collect();
    let network = tauri::async_runtime::spawn_blocking(crate::resource_policy::sample_fast)
        .await
        .map_err(|_| "resource_status_unavailable")?;
    let explicit_permission = allow_download;
    let allow_download = explicit_permission || network.unmetered == Some(true);
    let mut counted = std::collections::BTreeSet::new();
    let total_bytes = profiles
        .iter()
        .filter(|profile| {
            let workload = profile.model_key().split(':').next().unwrap_or("");
            !hardware_unsupported_workloads.contains(workload)
        })
        .filter(|profile| counted.insert(profile.cache_identity()))
        .map(|profile| profile.cache_bytes())
        .sum();
    progress.update(|status| {
        status.models = Some(ModelProgress {
            total_bytes,
            verified_bytes: 0,
            download: None,
        })
    });
    progress.set("preparing-models", None);
    // Models come from Frameleaf's Hugging Face organisation, not the person's server.
    let models_client = crate::model_cache::client()?;
    // Deduplicate cache acquisition by `(task, model_name, revision)` so CLIP's 3 profiles
    // sharing one snapshot are checked once instead of 3x, and skip directory walks / receipt
    // hashing when model files already exist with matching sizes.
    let models_began = std::time::Instant::now();
    let mut prepared_by_id: std::collections::HashMap<(String, String, String), PathBuf> =
        std::collections::HashMap::new();
    let mut caches = Vec::with_capacity(profiles.len());
    let mut unprepared = std::collections::BTreeMap::<String, String>::new();
    // FD-31: the description models are large and optional. Where other tasks can start without
    // them they are fetched beside the work (`fetch_later`), not ahead of it.
    let mut later = Vec::new();
    let others = profiles.iter().any(|profile| {
        let workload = profile.model_key().split(':').next().unwrap_or("");
        !hardware_unsupported_workloads.contains(workload) && !fetched_beside_work(profile)
    });
    for profile in &profiles {
        let profile_workload = profile.model_key().split(':').next().unwrap_or("");
        if hardware_unsupported_workloads.contains(profile_workload) {
            caches.push(None);
            continue;
        }
        let (task, name, rev) = profile.cache_identity();
        let cache_key = (task.to_owned(), name.to_owned(), rev.to_owned());
        if let Some(existing) = prepared_by_id.get(&cache_key) {
            caches.push(Some(existing.clone()));
            continue;
        }
        if others
            && allow_download
            && fetched_beside_work(profile)
            && profile
                .prepare_cache_fast(
                    &paths.data.join("models"),
                    &models_client,
                    &progress.cancelled,
                    false,
                    |_| {},
                )
                .await
                .is_err()
        {
            check_cancel(&progress.cancelled)?;
            unprepared.insert(
                profile.model_key().to_owned(),
                "workload_model_downloading".into(),
            );
            later.push(profile.clone());
            caches.push(None);
            continue;
        }
        let cache = loop {
            wait_for_user(&progress, || worker.maintain_session()).await?;
            progress.set("preparing-models", None);
            let credited = std::sync::atomic::AtomicU64::new(0);
            let result = acquisition(
                profile.prepare_cache_fast(
                    &paths.data.join("models"),
                    &models_client,
                    &progress.cancelled,
                    allow_download,
                    |event| {
                        if let CacheProgress::Verified(bytes) = &event {
                            credited.fetch_add(*bytes, Ordering::AcqRel);
                        }
                        progress.cache_progress(event);
                    },
                ),
                explicit_permission,
                || worker.maintain_session(),
                download_network_loss(|| async {
                    tauri::async_runtime::spawn_blocking(crate::resource_policy::sample_fast)
                        .await
                        .ok()
                        .and_then(|status| status.unmetered)
                }),
                flag_set(&progress.user_paused),
                &progress.cancelled,
            )
            .await;
            match result {
                // Paused in the middle of a file: wait, then carry on from what was received.
                Err(code) if code == "user_paused" => {
                    progress.uncredit(credited.load(Ordering::Acquire));
                }
                result => break result,
            }
        }
        .map_err(|code| disk_shortfall(code, &paths.data.join("models"), profile.cache_bytes()));
        match cache {
            Ok(cache) => {
                prepared_by_id.insert(cache_key, cache.clone());
                caches.push(Some(cache));
            }
            // FD-31: descriptions and optional v3 workloads never block core tasks from starting
            // when their model cannot be downloaded (e.g. unmirrored/unavailable, disk or network).
            Err(code)
                if profile.model_key().starts_with("description:")
                    || (!matches!(
                        profile.model_key().split(':').next().unwrap_or(""),
                        "clip" | "ocr" | "face"
                    ) && !matches!(
                        code.as_str(),
                        "worker_setup_cancelled" | "model_download_permission_required"
                    )) =>
            {
                check_cancel(&progress.cancelled)?;
                let workload = profile
                    .model_key()
                    .split(':')
                    .next()
                    .unwrap_or("description");
                if allow_download
                    && matches!(
                        code.as_str(),
                        "model_download_unavailable" | "model_download_interrupted"
                    )
                {
                    unprepared.insert(
                        profile.model_key().to_owned(),
                        "workload_model_downloading".into(),
                    );
                    later.push(profile.clone());
                } else {
                    progress.workload(workload, "unavailable", Some(code.clone()));
                    unprepared.insert(profile.model_key().to_owned(), code);
                }
                caches.push(None);
            }
            Err(code) => return Err(code),
        }
    }
    // Set once the models left for later are in: everything is then set up again with them.
    let fetched = Arc::new(AtomicBool::new(false));
    // Why a download beside the work failed, by model key, shown in place of "downloading".
    let fetch_failed = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let mut fetching = (!later.is_empty()).then(|| {
        let (root, client, progress, fetched) = (
            paths.data.join("models"),
            models_client.clone(),
            progress.clone(),
            fetched.clone(),
        );
        let fetch_failed = fetch_failed.clone();
        AbortOnDrop(tauri::async_runtime::spawn(async move {
            let fetch = |profile: crate::model_catalogue::ApprovedProfile| {
                let (root, client, cancelled) =
                    (root.clone(), client.clone(), progress.cancelled.clone());
                async move {
                    profile
                        .prepare_cache_fast(&root, &client, &cancelled, true, |_| {})
                        .await
                        .map(drop)
                        .map_err(|code| disk_shortfall(code, &root, profile.cache_bytes()))
                }
            };
            if fetch_later(&later, explicit_permission, &progress, &fetch_failed, fetch).await {
                fetched.store(true, Ordering::Release);
            }
        }))
    });
    // Includes any download: a launch with nothing to fetch measures verification alone.
    timing.phase("model_files", models_began);
    let mut failures = TaskFailures::default();
    let mut refusals = 0u32;
    let mut strikes = GrantStrikes::default();
    // The graphics card's crashes in a row, and its own tasks finished in a row, are kept
    // with the plan's records, so a setup that starts again in between (a lost session, say)
    // does not start those counts again.
    let (at_one, clean_accelerated) = plan.crash_record();
    let mut trouble = RuntimeTrouble {
        at_one,
        clean_accelerated,
        ..Default::default()
    };
    // When the server refused each task, for offering it again that long after the refusal
    // (not that long after this setup began, which the downloads and checks may outlast).
    let mut refused_at = std::collections::BTreeMap::<String, tokio::time::Instant>::new();

    // FD-97: workloads that failed direct sidecar startup are quarantined for this run so healthy
    // lanes and workloads keep serving instead of aborting the whole worker.
    let mut startup_quarantined = std::collections::BTreeMap::<String, String>::new();
    let mut startup_transient_retries = 0u32;
    let mut startup_unresolved_retries = 0u32;
    let mut pro_gpu_crashes = 0u32;
    let llama_refusals = Arc::new(Mutex::new(std::collections::BTreeMap::new()));

    // Production direct workflow: register ready models directly on the server and launch
    // pipelined multi-lane sidecar(s) with ZERO qualification challenges, ZERO benchmarks, and
    // ZERO hourly re-verification. Falls back to the legacy qualification loop when the installed
    // runtime pack does not support direct startup (`--spec` without `--qualification-report`),
    // or when talking to an older server that does not expose `/api/desktop/worker/ready` (404/405).
    'direct: while installed.supports_direct_mode() {
        let groups = plan.groups();
        progress.update(|status| status.providers = plan.providers());
        for workload in plan.stranded() {
            progress.workload(
                workload,
                "unavailable",
                Some("runtime_gpu_model_failed".into()),
            );
        }
        let mut direct_groups = Vec::new();
        let mut direct_profiles = Vec::new();
        let mut direct_caches = Vec::new();
        'group: for group in &groups {
            let workload = group[0]
                .model_key()
                .split(':')
                .next()
                .ok_or("worker_model_inventory_invalid")?;
            if let Some(code) = startup_quarantined.get(workload) {
                progress.workload(workload, "unavailable", Some(code.clone()));
                continue 'group;
            }
            if let Some(shortfall) = group_hardware_memory_shortfall(group, &hardware_profile) {
                let accelerated_group = group
                    .iter()
                    .any(|profile| profile.provider() != crate::provider_selection::CPU);
                if accelerated_group
                    && plan.cpu_group(workload).is_some_and(|cpu_group| {
                        group_hardware_memory_shortfall(cpu_group, &hardware_profile).is_none()
                    })
                    && plan.demote(workload, "workload_hardware_memory_exceeded", false)
                {
                    continue 'direct;
                }
                progress.workload_insufficient_memory(
                    workload,
                    shortfall.required_memory_bytes,
                    shortfall.device_memory_bytes,
                    shortfall.device_total_memory_bytes,
                );
                continue 'group;
            }
            if hardware_unsupported_workloads.contains(workload) {
                continue 'group;
            }
            let mut group_caches = Vec::with_capacity(group.len());
            for profile in group {
                let index = profiles
                    .iter()
                    .position(|item| item.model_key() == profile.model_key())
                    .ok_or("worker_model_binding_invalid")?;
                let Some(cache) = caches[index].clone() else {
                    let mut code = unprepared.get(profile.model_key()).cloned();
                    let failed = fetch_failed.lock().unwrap();
                    if code.as_deref() == Some("workload_model_downloading") {
                        code = failed.get(profile.model_key()).cloned().or(code);
                    }
                    progress.workload(workload, "unavailable", code);
                    drop(failed);
                    continue 'group;
                };
                group_caches.push(cache);
            }
            direct_groups.push(group.clone());
            direct_profiles.extend(group.iter().cloned());
            direct_caches.extend(group_caches);
        }
        if direct_profiles.is_empty() {
            if let Some(mut task) = fetching.take() {
                progress.set("preparing-models", None);
                cancellable(
                    async {
                        let _ = (&mut task.0).await;
                        Ok(())
                    },
                    &progress.cancelled,
                )
                .await?;
                if fetched.load(Ordering::Acquire) {
                    return Err("worker_models_changed".into());
                }
            }
            let failure = first_failure(&progress.status.lock().unwrap().workloads);
            if let Some(wait) = empty_wait(rest_left(plan.rest_ends()), &failure) {
                progress.set("reconnecting", Some(failure));
                hold_off(
                    Some(tokio::time::Instant::now() + wait),
                    &progress.cancelled,
                )
                .await?;
                return Err("worker_models_changed".into());
            }
            return Err(failure);
        }
        let model_keys: Vec<String> = direct_profiles
            .iter()
            .map(|profile| profile.model_key().to_owned())
            .collect();
        let providers: Vec<String> = direct_profiles
            .iter()
            .map(|profile| profile.provider().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        // The engines these models run on, not only the processor one the setup began with: the
        // server judges a graphics card's models by them, here and in every later renewal.
        let ready_profile = crate::hardware_profile::DesktopHardwareProfile {
            installed_engines: providers.clone(),
            ..hardware_profile.clone()
        }
        .with_current_rates();
        crate::hardware_profile::register_active_engines(
            providers.clone(),
            hardware_profile.runtime_epoch,
        );
        // FD-100: the models this computer cannot hold all at once are loaded a set at a time.
        let needs: Vec<_> = direct_groups
            .iter()
            .map(|group| wave_need(group, &hardware_profile))
            .collect();
        let room = tasks_with_room(
            several_leases,
            providers
                .iter()
                .any(|provider| provider != crate::provider_selection::CPU),
        );
        let mut waves = memory_waves(&needs, room, None);
        let whole = waves.len();
        let beside_export = |set: &[usize]| {
            fits_beside_export(
                set.iter().map(|&index| needs[index]).collect(),
                &hardware_profile,
            )
        };
        // FD-107: models in a set too large to stay beside a Studio export get smaller ones, used
        // only while an export runs, so AI work goes on with whatever fits.
        let crowded: Vec<usize> = waves
            .iter()
            .filter(|set| !beside_export(set))
            .flatten()
            .copied()
            .collect();
        let smaller = memory_waves(
            &crowded.iter().map(|&at| needs[at]).collect::<Vec<_>>(),
            room,
            Some(export_need(&hardware_profile)),
        );
        waves.extend(
            smaller
                .into_iter()
                .map(|set| set.into_iter().map(|at| crowded[at]).collect::<Vec<_>>())
                .filter(|set| !set.is_empty() && beside_export(set)),
        );
        let fits: Vec<bool> = waves.iter().map(|set| beside_export(set)).collect();
        let fitting_keys: std::collections::BTreeSet<String> = std::iter::zip(&waves, &fits)
            .filter(|(_, fits)| **fits)
            .flat_map(|(set, _)| set)
            .flat_map(|&index| &direct_groups[index])
            .map(|profile| profile.model_key().to_owned())
            .collect();
        // The first set loaded is the first the server has work for.
        let mut wave = 0usize;
        let mut sets_without_a_task = 0usize;
        if whole > 1 {
            if let Ok(pending) = worker.pending(&model_keys).await {
                let has_work = waves_with_work(&waves[..whole], &direct_groups, Some(&pending));
                wave = next_wave(&has_work, whole - 1);
            }
        }
        // Every model this computer can run is offered, loaded or not: work for a set that is not
        // loaded waits on the server until its turn. Work for a model nobody offers goes elsewhere,
        // or fails where nothing else can run it.
        let ready_offer = ReadyOffer {
            model_keys: model_keys.clone(),
            providers: providers.clone(),
            hardware: Some(ready_profile.clone()),
            regrant: Default::default(),
        };
        match cancellable(
            worker.register_ready_v3(&model_keys, Some(&providers), Some(&ready_profile), None),
            &progress.cancelled,
        )
        .await
        {
            Ok(Some(missing)) => {
                if !missing.is_empty() {
                    let mut regrant = ready_offer.regrant.lock().unwrap();
                    regrant.doubt(std::time::Instant::now());
                }
            }
            Ok(None) => return Err("worker_models_unavailable".into()),
            Err(code) if matches!(code.as_str(), "server_http_404" | "server_http_405") => {
                break 'direct;
            }
            Err(code) => return Err(code),
        }
        if worker.is_protocol_v3().await {
            let _ = worker.resume(Some(&model_keys), Some(&ready_profile)).await;
        }
        let _flush_workload_rates = FlushWorkloadRatesOnDrop;
        let combined = paths.data.join("model-sets");
        let cancelled = progress.cancelled.clone();
        let cache = tauri::async_runtime::spawn_blocking(move || {
            crate::model_catalogue::shared_cache(
                &direct_profiles,
                &direct_caches,
                &combined,
                &cancelled,
            )
        })
        .await
        .map_err(|_| "worker_cache_publish_failed")??;
        let models_dir = paths.data.join("models");
        let referenced = profiles
            .iter()
            .map(|profile| profile.cache_identity().2.to_owned())
            .collect();
        let (data_dir, bundle_dir, set_dir) =
            (paths.data.clone(), paths.bundle.clone(), cache.clone());
        let active_runtime = installed.cpu().manifest_sha256().to_owned();
        let accelerated_runtime = installed
            .accelerated()
            .map(|runtime| runtime.manifest_sha256().to_owned());
        let pro_gpu_runtime = installed
            .pro_gpu()
            .map(|runtime| runtime.manifest_sha256().to_owned());
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let now = std::time::SystemTime::now();
            let _ = crate::model_cache::prune(&models_dir, &referenced, now);
            let ort_cache = data_dir.join("ort-cache");
            if let Ok(entries) = std::fs::read_dir(&ort_cache) {
                let cpu_prefix = &active_runtime[..active_runtime.len().min(16)];
                let accel_prefix = accelerated_runtime
                    .as_deref()
                    .map(|sha| &sha[..sha.len().min(16)]);
                let pro_gpu_prefix = pro_gpu_runtime
                    .as_deref()
                    .map(|sha| &sha[..sha.len().min(16)]);
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let keep = name.to_str().is_some_and(|s| {
                        s == cpu_prefix || accel_prefix == Some(s) || pro_gpu_prefix == Some(s)
                    });
                    if !keep {
                        let _ = std::fs::remove_dir_all(entry.path());
                    }
                }
            }
            if let Some(active) = accelerated_runtime {
                crate::provider_selection::reclaim_superseded(&data_dir, &bundle_dir, &active);
            }
            if let Some(active) = pro_gpu_runtime {
                crate::provider_selection::reclaim_superseded_pro_gpu(&data_dir, &active);
            }
            crate::release_policy::reclaim_superseded(
                &data_dir,
                &bundle_dir,
                &active_runtime,
                &set_dir,
                now,
            );
        })
        .await;
        let server_limits = Arc::new(Mutex::new(ServerLimits {
            checked: models_checked,
            limits: limits.clone(),
        }));
        loop {
            crate::resource_policy::models_fit_beside_export(fits[wave]);
            // Looked at again for as long as it waits: work for a set that fits may come later.
            let chosen = AtomicUsize::new(wave);
            wait_for_capacity(&progress, || async {
                worker.maintain_session().await?;
                let current = chosen.load(Ordering::Acquire);
                if !fits[current]
                    && fits.contains(&true)
                    && crate::resource_policy::studio_export_running()
                {
                    if let Ok(pending) = worker.pending(&model_keys).await {
                        let has_work = waves_with_work(&waves, &direct_groups, Some(&pending));
                        let next = wave_beside_export(&fits, &has_work, current);
                        chosen.store(next, Ordering::Release);
                        crate::resource_policy::models_fit_beside_export(fits[next]);
                    }
                }
                Ok(())
            })
            .await?;
            wave = chosen.into_inner();
            progress.set("starting-worker", None);
            let wave_groups: Vec<_> = waves[wave]
                .iter()
                .map(|&index| direct_groups[index].clone())
                .collect();
            let wave_keys: Vec<String> = wave_groups
                .iter()
                .flatten()
                .map(|profile| profile.model_key().to_owned())
                .collect();
            // Only the loaded models count towards how many tasks run at once.
            let ready: std::collections::BTreeSet<String> = wave_keys
                .iter()
                .filter_map(|key| key.split(':').next().map(str::to_owned))
                .collect();
            let accelerated = wave_groups
                .iter()
                .flatten()
                .any(|profile| profile.provider() != crate::provider_selection::CPU);
            // FD-81: Maximum speed and memory-aware concurrency limits apply in direct mode too.
            let free_memory = tauri::async_runtime::spawn_blocking(crate::resource_policy::sample)
                .await
                .ok()
                .and_then(|status| status.available_memory);
            let (memory_left, max_model_memory) =
                task_memory(wave_groups.iter().flatten(), free_memory, &hardware_profile);
            let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
            let local_limits = if max_speed_file(&paths.data).exists() {
                max_speed_limit(accelerated, cores)
            } else {
                local_limit(accelerated, cores, memory_left, max_model_memory)
            };
            let local = local_limits.0;
            let live_at_once = Arc::new(AtomicUsize::new(1));
            // Again whenever the server's limits or this computer's capacity change.
            let follow_limits: Arc<dyn Fn() + Send + Sync> = {
                let (server_limits, live_at_once, progress) = (
                    server_limits.clone(),
                    live_at_once.clone(),
                    progress.clone(),
                );
                Arc::new(move || {
                    // Held to the end, so that running short meanwhile is not undone.
                    let server = server_limits.lock().unwrap();
                    let ceiling = progress.capacity_ceiling();
                    let tasks = match several_leases {
                        true => concurrent_tasks(&server.limits, &ready, local, ceiling),
                        false => 1,
                    };
                    live_at_once.store(tasks as usize, Ordering::Release);
                    progress.running_at_once(
                        tasks,
                        concurrent_limit(
                            several_leases,
                            &server.limits,
                            &ready,
                            local_limits,
                            ceiling,
                        ),
                    );
                })
            };
            follow_limits();
            let threads = match several_leases {
                true => local.clamp(1, MOST_AT_ONCE),
                false => 1,
            };
            let scratch = paths.data.join("scratch");
            let cache_for_start = cache.clone();
            let groups_for_start = wave_groups.clone();
            let start_began = std::time::Instant::now();
            let started = tauri::async_runtime::spawn_blocking(move || {
                let res =
                    installed.start_direct(&groups_for_start, &cache_for_start, &scratch, threads);
                (installed, res)
            })
            .await
            .map_err(|_| "runtime_start_failed")?;
            installed = started.0;
            let mut predictor = match started.1 {
                Ok(mut predictor) => {
                    if let Some(interrupt) =
                        check_probe_gate(&progress, crate::resource_policy::sample_fast).await
                    {
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            let _ = predictor.stop();
                            drop(predictor);
                        })
                        .await;
                        match interrupt {
                            ProbeInterrupt::Cancelled => {
                                return Err("worker_setup_cancelled".into());
                            }
                            ProbeInterrupt::Paused(reason) => {
                                progress.set("paused", Some(reason));
                                continue;
                            }
                            ProbeInterrupt::Fatal(code) => return Err(code),
                        }
                    }
                    predictor
                }
                Err((failed_manifest, code)) => {
                    if let Some(interrupt) =
                        check_probe_gate(&progress, crate::resource_policy::sample_fast).await
                    {
                        match interrupt {
                            ProbeInterrupt::Cancelled => {
                                return Err("worker_setup_cancelled".into());
                            }
                            ProbeInterrupt::Paused(reason) => {
                                progress.set("paused", Some(reason));
                                continue;
                            }
                            ProbeInterrupt::Fatal(err) => return Err(err),
                        }
                    }
                    let Some(lane) = failed_manifest.as_deref() else {
                        return Err(code);
                    };
                    let (runtimes, action) = after_failed_start(
                        installed,
                        &mut plan,
                        lane,
                        &wave_groups,
                        direct_groups.len(),
                        &cache,
                        &paths.data.join("scratch"),
                        &code,
                        None,
                        &mut startup_quarantined,
                        &mut startup_transient_retries,
                        &mut startup_unresolved_retries,
                        &progress,
                    )
                    .await?;
                    installed = runtimes;
                    match action {
                        DirectStartupAction::RestartDirect => continue 'direct,
                        DirectStartupAction::RetryNormal => continue,
                        DirectStartupAction::Fail(code) => return Err(code),
                    }
                }
            };
            let watch = DirectWatch::spawn(DirectWatchConfig {
                ready_offer: ready_offer.clone(),
                progress: progress.clone(),
                worker: worker.clone(),
                fetched: fetched.clone(),
                rest_ends: plan.rest_ends(),
                source: source.clone(),
                provider: provider.clone(),
                signature: signature.clone(),
                hardware_profile: Some(hardware_profile.clone()),
                model_recheck: MODEL_RECHECK,
                server_limits: server_limits.clone(),
                gpu_only: gpu_only.clone(),
                on_limits: follow_limits.clone(),
                sample_fast: crate::resource_policy::sample_fast,
            });
            let mut ready_cancel = watch.cancel_rx.clone();
            let mut ready_pause = watch.pause_rx.clone();
            let ready_outcome = tokio::select! {
                biased;
                _ = wait_watch_true(&mut ready_pause) => Ok(false),
                res = predictor.wait_ready(&mut ready_cancel) => res.map(|()| true),
            };
            match ready_outcome {
                Ok(true) => {
                    startup_transient_retries = 0;
                    startup_unresolved_retries = 0;
                }
                Ok(false) => {
                    let (stop_reason, restart_models) = watch.finish().await;
                    crate::workload_rates::flush();
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        let _ = predictor.stop();
                        drop(predictor);
                    })
                    .await;
                    check_cancel(&progress.cancelled)?;
                    if restart_models {
                        return Err("worker_models_changed".into());
                    }
                    if let Some(reason) = stop_reason {
                        progress.set("paused", Some(reason));
                    }
                    continue;
                }
                Err(code) => {
                    let (stop_reason, restart_models) = watch.finish().await;
                    crate::workload_rates::flush();
                    let (exit_report, failed_lane) =
                        tauri::async_runtime::spawn_blocking(move || {
                            let exit_report = predictor.exit_report();
                            let failed_lane = predictor.failed_lane().map(str::to_owned);
                            let _ = predictor.stop();
                            drop(predictor);
                            (exit_report, failed_lane)
                        })
                        .await
                        .unwrap_or((None, None));
                    check_cancel(&progress.cancelled)?;
                    if exit_report_requires_qualification(exit_report.as_deref()) {
                        break 'direct;
                    }
                    if restart_models {
                        return Err("worker_models_changed".into());
                    }
                    if let Some(reason) = stop_reason {
                        progress.set("paused", Some(reason));
                        continue;
                    }
                    if code == "worker_cancelled" {
                        continue;
                    }
                    if let Some(interrupt) =
                        check_probe_gate(&progress, crate::resource_policy::sample_fast).await
                    {
                        match interrupt {
                            ProbeInterrupt::Cancelled => {
                                return Err("worker_setup_cancelled".into());
                            }
                            ProbeInterrupt::Paused(reason) => {
                                progress.set("paused", Some(reason));
                                continue;
                            }
                            ProbeInterrupt::Fatal(err) => return Err(err),
                        }
                    }
                    progress.crashed(exit_report.clone());
                    let Some(lane) = failed_lane.as_deref() else {
                        return Err(code);
                    };
                    let (runtimes, action) = after_failed_start(
                        installed,
                        &mut plan,
                        lane,
                        &wave_groups,
                        direct_groups.len(),
                        &cache,
                        &paths.data.join("scratch"),
                        &code,
                        exit_report.as_deref(),
                        &mut startup_quarantined,
                        &mut startup_transient_retries,
                        &mut startup_unresolved_retries,
                        &progress,
                    )
                    .await?;
                    installed = runtimes;
                    match action {
                        DirectStartupAction::RestartDirect => continue 'direct,
                        DirectStartupAction::RetryNormal => continue,
                        DirectStartupAction::Fail(code) => return Err(code),
                    }
                }
            }
            timing.phase("runtime_start", start_began);
            let (timing_data, timing_report) =
                (paths.data.clone(), timing.report(&paths.app_version));
            tauri::async_runtime::spawn_blocking(move || {
                crate::startup_timing::save(&timing_data, &timing_report)
            });
            for group in &direct_groups {
                if let Some(workload) = group[0].model_key().split(':').next() {
                    progress.workload(workload, "ready", None);
                }
            }
            struct DirectTroubleState {
                trouble: RuntimeTrouble,
                recovered: bool,
                dropped: Option<String>,
                refused_in_a_row: u32,
                /// The workload of a model its graphics card cannot run (`llama_cannot_run`).
                unusable: Option<String>,
            }
            let state_progress = progress.clone();
            let activity_progress = progress.clone();
            let running_progress = progress.clone();
            let completed_progress = progress.clone();
            let dropped_progress = progress.clone();
            let accelerated_models = Arc::new(plan.accelerated_models());
            let direct_trouble = Arc::new(Mutex::new(DirectTroubleState {
                trouble: RuntimeTrouble {
                    at_one: trouble.at_one,
                    processor_at_one: trouble.processor_at_one,
                    clean: trouble.clean,
                    clean_accelerated: trouble.clean_accelerated,
                },
                recovered: false,
                dropped: None,
                refused_in_a_row: 0,
                unusable: None,
            }));
            let llama_on_card: std::collections::BTreeSet<String> = wave_groups
                .iter()
                .flatten()
                .filter(|profile| {
                    profile.engine() == Some("qwen-gguf")
                        && profile.provider() != crate::provider_selection::CPU
                })
                .map(|profile| profile.model_key().to_owned())
                .collect();
            let (completed_llama, dropped_llama) = (llama_on_card.clone(), llama_on_card);
            let (completed_refusals, dropped_refusals) =
                (llama_refusals.clone(), llama_refusals.clone());
            let give_up = watch.cancel_tx.clone();
            let dropped_at_once = live_at_once.clone();
            let dropped_limits = server_limits.clone();
            let completed_trouble = direct_trouble.clone();
            let completed_accel = accelerated_models.clone();
            let completed_pro_gpu = plan.pro_gpu_models();
            let dropped_trouble = direct_trouble.clone();
            let dropped_accel = accelerated_models.clone();
            let dropped_regrant = ready_offer.regrant.clone();
            let mut resume_interrupted = false;
            if worker.is_protocol_v3().await {
                // Wake deferred server jobs for this wave right as the runtime becomes warm
                // (including single-wave machines where CoreML/runtime startup exceeds the server's
                // unclaimed window), while staying immediately interruptible on cancel or pause.
                let mut resume_cancel = watch.cancel_rx.clone();
                let mut resume_pause = watch.pause_rx.clone();
                let resume_profile = ready_profile.clone().with_current_rates();
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut resume_cancel) => {
                        resume_interrupted = true;
                    }
                    _ = wait_watch_true(&mut resume_pause) => {
                        resume_interrupted = true;
                    }
                    _ = worker.resume(Some(&wave_keys), Some(&resume_profile)) => {}
                }
            }
            let completed_before = progress.completed_tasks();
            let run_result = if resume_interrupted {
                Ok(())
            } else {
                progress.set("working", None);
                let sets = if wave < whole { whole } else { waves.len() };
                predictor.set_turn((sets > 1).then(|| {
                    let others: Vec<String> = model_keys
                        .iter()
                        .filter(|key| !wave_keys.contains(key))
                        .cloned()
                        .collect();
                    let fitting_keys = fitting_keys.clone();
                    wave_turn(
                        worker.clone(),
                        // Asked each time: a Studio export may start or end meanwhile, and models
                        // that cannot be loaded beside one are not worth a change of set.
                        move || {
                            let exporting = crate::resource_policy::studio_export_running();
                            others
                                .iter()
                                .filter(|key| !exporting || fitting_keys.contains(*key))
                                .cloned()
                                .collect()
                        },
                        idle_claims(sets_without_a_task, sets),
                    )
                }));
                predictor
                    .run_pipelined(
                        worker.clone(),
                        wave_keys.clone(),
                        live_at_once,
                        watch.cancel_rx.clone(),
                        watch.pause_rx.clone(),
                        crate::native_predictor::DirectHooks {
                            on_state: Arc::new(move |state| state_progress.set(state, None)),
                            on_activity: Arc::new(move |workload| {
                                activity_progress.active(workload)
                            }),
                            on_running: Arc::new(move |count| running_progress.running(count)),
                            on_completed: Arc::new(move |model_key, took| {
                                completed_progress.completed(Some(took));
                                if completed_llama.contains(model_key) {
                                    completed_refusals
                                        .lock()
                                        .unwrap()
                                        .insert(model_key.to_owned(), LLAMA_WORKS);
                                }
                                let ran_on =
                                    ran_on(model_key, &completed_accel, &completed_pro_gpu);
                                let mut state = completed_trouble.lock().unwrap();
                                state.refused_in_a_row = 0;
                                let (clean, well) = state.trouble.completed(ran_on);
                                state.recovered |= well;
                                if clean && completed_progress.capacity_ceiling().is_some() {
                                    completed_progress.raise_capacity();
                                    follow_limits();
                                }
                            }),
                            on_dropped: Arc::new(move |model_key, code| {
                                if crate::native_predictor::may_withdraw_grant(code) {
                                    let now = std::time::Instant::now();
                                    dropped_regrant.lock().unwrap().doubt(now);
                                }
                                let on_accel = dropped_accel.contains(model_key);
                                let mut state = dropped_trouble.lock().unwrap();
                                state.trouble.refused(on_accel);
                                state.dropped = Some(code.to_owned());
                                if dropped_llama.contains(model_key)
                                    && llama_cannot_run(
                                        &mut dropped_refusals.lock().unwrap(),
                                        model_key,
                                        code,
                                    )
                                {
                                    state.unusable = model_key.split(':').next().map(str::to_owned);
                                    let _ = give_up.send(true);
                                }
                                state.refused_in_a_row = match code {
                                    "runtime_prediction_refused" => state.refused_in_a_row + 1,
                                    _ => 0,
                                };
                                let _following = dropped_limits.lock().unwrap();
                                let current = dropped_at_once.load(Ordering::Acquire) as u32;
                                if state.refused_in_a_row >= 2 && current > 1 {
                                    state.refused_in_a_row = 0;
                                    let fewer = (current / 2).max(1);
                                    dropped_at_once.store(fewer as usize, Ordering::Release);
                                    dropped_progress.lower_capacity(fewer);
                                }
                            }),
                        },
                    )
                    .await
            };
            let (stop_reason, restart_models) = watch.finish().await;
            crate::workload_rates::flush();
            let turn_ended = predictor.turn_ended();
            let (exit_report, failed_lane, in_hand_at_crash) =
                tauri::async_runtime::spawn_blocking(move || {
                    let exit_report = predictor.exit_report();
                    let failed_lane = predictor.failed_lane().map(str::to_owned);
                    let in_hand_at_crash = predictor.in_hand_at_crash();
                    let _ = predictor.stop();
                    drop(predictor);
                    (exit_report, failed_lane, in_hand_at_crash)
                })
                .await
                .unwrap_or((None, None, 0));
            progress.active(None);
            progress.running(0);
            if exit_report_requires_qualification(exit_report.as_deref()) {
                break 'direct;
            }
            let (recovered, last_dropped, unusable) = {
                let mut state = direct_trouble.lock().unwrap();
                trouble.at_one = state.trouble.at_one;
                trouble.processor_at_one = state.trouble.processor_at_one;
                trouble.clean = state.trouble.clean;
                trouble.clean_accelerated = state.trouble.clean_accelerated;
                let unusable = state.unusable.take();
                (state.recovered, state.dropped.take(), unusable)
            };
            let accelerated_ended = failed_lane
                .as_deref()
                .is_some_and(|lane| plan.accelerates(lane));
            let pro_gpu_ended = installed
                .pro_gpu()
                .is_some_and(|runtime| failed_lane.as_deref() == Some(runtime.manifest_sha256()));
            let crash = if pro_gpu_ended {
                // Counted apart, so its crashes never slow or stop the other runtimes' work.
                // ponytail: three in this whole run, however far apart; reset on a finished
                // task if that proves too strict
                pro_gpu_crashes += 1;
                Some(match pro_gpu_crashes < CRASH_LIMIT {
                    true => AfterCrash::Once,
                    false => AfterCrash::Failing,
                })
            } else {
                judge(
                    &mut trouble,
                    &progress,
                    &plan,
                    &run_result,
                    last_dropped.as_deref(),
                    in_hand_at_crash,
                    failed_lane.as_deref(),
                )
            };
            if keeps_recovery(recovered, crash, accelerated_ended) {
                plan.recovered();
            }
            plan.set_crash_record((trouble.at_one, trouble.clean_accelerated));
            check_cancel(&progress.cancelled)?;
            if progress.completed_tasks() > completed_before || last_dropped.is_some() {
                sets_without_a_task = 0;
            } else if turn_ended {
                sets_without_a_task += 1;
            }
            // Process a GPU crash-out or non-retryable session error BEFORE returning/continuing
            // on concurrent `restart_models` or `stop_reason` so demotion is never lost after
            // `judge()` already reset `trouble.at_one`.
            if let (Some(AfterCrash::Failing), Some(lane)) = (crash, failed_lane.as_deref()) {
                let code = crashed_out(
                    crash,
                    run_result
                        .as_ref()
                        .err()
                        .cloned()
                        .or_else(|| last_dropped.clone())
                        .unwrap_or_else(|| "runtime_process_stopped".into()),
                );
                if plan.demote_runtime(lane, &code) {
                    progress.crashed(exit_report);
                    if let Some(reason) = stop_reason {
                        progress.set("paused", Some(reason));
                    }
                    continue 'direct;
                }
            }
            if let Err(ref code) = run_result {
                if matches!(
                    code.as_str(),
                    "worker_session_rejected"
                        | "worker_session_renewal_required"
                        | "worker_association_changed"
                        | "worker_device_refused"
                        | "worker_sign_in_required"
                        | "server_http_401"
                        | "server_http_403"
                ) {
                    return Err(code.clone());
                }
            }
            if restart_models {
                return Err("worker_models_changed".into());
            }
            let unusable = unusable.is_some_and(|workload| {
                plan.demote(&workload, "runtime_provider_unavailable", false)
            });
            if let Some(reason) = stop_reason {
                progress.set("paused", Some(reason));
                if unusable {
                    continue 'direct;
                }
                continue;
            }
            if unusable {
                continue 'direct;
            }
            match run_result {
                Ok(()) => {
                    if turn_ended {
                        // These models are put away; the next set with work takes their place.
                        let pending = worker.pending(&model_keys).await.ok();
                        wave = next_set(
                            &waves_with_work(&waves, &direct_groups, pending.as_ref()),
                            &fits,
                            whole,
                            wave,
                            crate::resource_policy::studio_export_running(),
                        );
                    }
                    if let Some(AfterCrash::Again(_) | AfterCrash::Fewer(_)) = crash {
                        progress.crashed(exit_report);
                        if let Some(AfterCrash::Again(crashes)) = crash {
                            restart_wait(crashes, &progress.cancelled).await?;
                        }
                        continue;
                    }
                    if let (Some(AfterCrash::Failing), Some(lane)) = (crash, failed_lane.as_deref())
                    {
                        let code = crashed_out(
                            crash,
                            last_dropped.unwrap_or_else(|| "runtime_process_stopped".into()),
                        );
                        if plan.demote_runtime(lane, &code) {
                            progress.crashed(exit_report);
                            continue 'direct;
                        }
                    }
                    continue;
                }
                Err(_)
                    if matches!(
                        crash,
                        Some(AfterCrash::Fewer(_) | AfterCrash::Again(_) | AfterCrash::Once)
                    ) =>
                {
                    progress.crashed(exit_report);
                    if let Some(AfterCrash::Again(crashes)) = crash {
                        restart_wait(crashes, &progress.cancelled).await?;
                    }
                    continue;
                }
                Err(code) => {
                    progress.crashed(exit_report);
                    let code = crashed_out(crash, code);
                    if failed_lane
                        .as_deref()
                        .is_some_and(|lane| plan.demote_runtime(lane, &code))
                    {
                        continue 'direct;
                    }
                    return Err(code);
                }
            }
        }
    }

    // These are not the models the last set loaded directly was measured for.
    crate::resource_policy::models_fit_beside_export(false);
    // Checked one by one, a runtime takes models under its own provider's name only.
    for group in plan.groups() {
        let own = |runtime: &crate::runtime_store::InstalledRuntime| {
            runtime.provider() == group[0].provider()
        };
        if !own(installed.cpu()) && !installed.accelerated().is_some_and(own) {
            let workload = group[0].model_key().split(':').next().unwrap_or_default();
            plan.demote(workload, "runtime_provider_unavailable", false);
        }
    }

    'qualification: loop {
        refused_at.clear();
        let pass_started = tokio::time::Instant::now();
        // The provider chosen for each workload; a failed provider is demoted and this restarts.
        let groups = plan.groups();
        progress.update(|status| status.providers = plan.providers());
        for workload in plan.stranded() {
            progress.workload(
                workload,
                "unavailable",
                Some("runtime_gpu_model_failed".into()),
            );
        }
        let mut prepared = Vec::new();
        let mut accepted_profiles = Vec::new();
        let mut accepted_caches = Vec::new();
        'workload: for group in &groups {
            let workload = group[0]
                .model_key()
                .split(':')
                .next()
                .ok_or("worker_model_inventory_invalid")?;
            if let Some(code) = startup_quarantined.get(workload) {
                progress.workload(workload, "unavailable", Some(code.clone()));
                continue 'workload;
            }
            if let Some(shortfall) = group_hardware_memory_shortfall(group, &hardware_profile) {
                let accelerated_group = group
                    .iter()
                    .any(|profile| profile.provider() != crate::provider_selection::CPU);
                if accelerated_group
                    && plan.cpu_group(workload).is_some_and(|cpu_group| {
                        group_hardware_memory_shortfall(cpu_group, &hardware_profile).is_none()
                    })
                    && plan.demote(workload, "workload_hardware_memory_exceeded", false)
                {
                    continue 'qualification;
                }
                progress.workload_insufficient_memory(
                    workload,
                    shortfall.required_memory_bytes,
                    shortfall.device_memory_bytes,
                    shortfall.device_total_memory_bytes,
                );
                continue 'workload;
            }
            if hardware_unsupported_workloads.contains(workload) {
                continue 'workload;
            }
            progress.workload(workload, "qualifying", None);
            let mut group_prepared = Vec::new();
            let mut group_caches = Vec::new();
            for profile in group {
                let index = profiles
                    .iter()
                    .position(|item| item.model_key() == profile.model_key())
                    .ok_or("worker_model_binding_invalid")?;
                let Some(cache) = caches[index].clone() else {
                    // Its model could not be prepared (above).
                    let mut code = unprepared.get(profile.model_key()).cloned();
                    // Read and shown under the same lock the download reports its failure
                    // under, so "downloading" never replaces a reason that just arrived.
                    let failed = fetch_failed.lock().unwrap();
                    if code.as_deref() == Some("workload_model_downloading") {
                        code = failed.get(profile.model_key()).cloned().or(code);
                    }
                    progress.workload(workload, "unavailable", code);
                    drop(failed);
                    continue 'workload;
                };
                group_caches.push(cache);
                // One model's qualification, from a new challenge to the accepted record. A
                // refusal the server clears by itself starts this model again, not the others.
                let mut rejected = 0u32;
                let mut carry_tried = false;
                let (qualified, accepted, newly_qualified) = 'attempt: loop {
                    let cache = group_caches[group_caches.len() - 1].clone();
                    check_cancel(&progress.cancelled)?;
                    wait_for_capacity(&progress, || worker.maintain_session()).await?;
                    progress.set("qualifying", None);
                    // What a refusal from the server means for this model, task and provider.
                    macro_rules! refused {
                        ($code:expr) => {{
                            let code: String = $code;
                            if retryable(&code)
                                && code != "worker_qualification_restart"
                                && code != "worker_challenge_busy"
                            {
                                return Err(code);
                            }
                            if code == "worker_challenge_rejected" {
                                rejected += 1;
                            }
                            match refusal(&code, profile.provider()) {
                                Refusal::Again if rejected < CHALLENGE_REJECTED_LIMIT => {
                                    refusals = refusals.saturating_add(1);
                                    let delay = reconnect_delay(refusals, rand::random());
                                    // Say why this computer is waiting.
                                    progress.set("reconnecting", Some(code));
                                    cancellable(
                                        async {
                                            tokio::time::sleep(delay).await;
                                            Ok(())
                                        },
                                        &progress.cancelled,
                                    )
                                    .await?;
                                    continue 'attempt;
                                }
                                Refusal::Models if models_changed().await => {
                                    return Err("worker_models_changed".into());
                                }
                                // A task only the graphics card can do has no processor to
                                // go to: what passes by itself is waited out below.
                                refusal @ (Refusal::Again
                                | Refusal::Models
                                | Refusal::Task
                                | Refusal::Processor)
                                    if !provider_independent(&code)
                                        && (refusal == Refusal::Processor
                                            || plan.cpu_group(workload).is_some())
                                        && plan.demote(workload, &code, false) =>
                                {
                                    continue 'qualification;
                                }
                                Refusal::Again | Refusal::Models | Refusal::Task => {
                                    refused_at
                                        .insert(workload.to_owned(), tokio::time::Instant::now());
                                    progress.workload(workload, "unavailable", Some(code));
                                    continue 'workload;
                                }
                                Refusal::Processor | Refusal::Stop => return Err(code),
                            }
                        }};
                    }
                    // Tested here before, with this runtime: carried on, not tested again.
                    if !std::mem::replace(&mut carry_tried, true) {
                        let manifest = installed.runtime(profile.provider())?.manifest_sha256();
                        if let Some((carried_qualified, carried_accepted)) = carried_qualification(
                            &worker,
                            &paths,
                            profile,
                            manifest,
                            &progress.cancelled,
                        )
                        .await?
                        {
                            break (carried_qualified, carried_accepted, false);
                        }
                    }
                    let challenge = match cancellable(
                        worker.request_qualification(
                            profile,
                            installed.attestation(profile.provider())?,
                            &uuid::Uuid::new_v4().to_string(),
                        ),
                        &progress.cancelled,
                    )
                    .await
                    {
                        Ok(value) => value,
                        Err(code) if code == "worker_setup_cancelled" => return Err(code),
                        Err(code) => refused!(code),
                    };
                    let spec = challenge.specification().to_vec();
                    let fixture = challenge.fixture().to_vec();
                    let scratch = paths.data.join("scratch");
                    let provider = profile.provider().to_owned();
                    let test_name = format!("model_test:{workload}:{provider}");
                    let test_began = std::time::Instant::now();
                    let clock = WakeClock::new();
                    let ((runtime, qualified), interrupted) = monitored_preparation(
                        move |cancel| {
                            let qualified = installed
                                .qualify(&provider, &cache, &scratch, &spec, &fixture, &cancel);
                            (installed, qualified)
                        },
                        async { format!("resource_{}", resource_loss(&clock).await) },
                        || worker.maintain_session(),
                        &progress.cancelled,
                    )
                    .await?;
                    timing.phase(test_name, test_began);
                    installed = runtime;
                    check_cancel(&progress.cancelled)?;
                    if clock.observe(std::time::SystemTime::now()) {
                        progress.set("paused", Some("system_resumed".into()));
                        continue 'qualification;
                    }
                    if let Some(reason) = interrupted {
                        if let Some(reason) = reason.strip_prefix("resource_") {
                            progress.set("paused", Some(reason.into()));
                            continue 'qualification;
                        }
                        return Err(reason);
                    }
                    let qualified = match qualified {
                        Ok(value) => value,
                        Err(code)
                            if matches!(
                                code.as_str(),
                                "runtime_qualification_failed"
                                    | "runtime_qualification_timeout"
                                    | "runtime_qualification_report_invalid"
                                    | "runtime_output_mismatch"
                                    | "runtime_out_of_memory"
                                    | "runtime_model_missing"
                                    | "runtime_provider_unavailable"
                                    // FD-31: a runtime without llama.cpp cannot describe; the rest still runs
                                    | "runtime_qwen_binary_unavailable"
                            ) =>
                        {
                            // Memory another program held, or a slow moment, is not remembered
                            // against the GPU for the whole runtime epoch.
                            let remember = !crate::provider_selection::passing(&code);
                            if plan.demote(workload, &code, remember) {
                                continue 'qualification;
                            }
                            progress.workload(workload, "unavailable", Some(code));
                            continue 'workload;
                        }
                        Err(code) => return Err(code),
                    };
                    match cancellable(
                        worker.submit_qualification(&challenge, &qualified),
                        &progress.cancelled,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            if plan.demote(workload, "worker_qualification_refused", false) {
                                continue 'qualification;
                            }
                            progress.workload(
                                workload,
                                "unavailable",
                                Some("worker_qualification_refused".into()),
                            );
                            continue 'workload;
                        }
                        Err(code) if code == "worker_setup_cancelled" => return Err(code),
                        Err(code) => refused!(code),
                    }
                    let accepted = match cancellable(
                        worker.read_accepted_qualification(profile, &qualified, challenge.id()),
                        &progress.cancelled,
                    )
                    .await
                    {
                        Ok(value) => value,
                        Err(code) if code == "worker_setup_cancelled" => return Err(code),
                        Err(code) => refused!(code),
                    };
                    break (qualified, accepted, true);
                };
                check_cancel(&progress.cancelled)?;
                if let Err(code) = installed.runtime(profile.provider()).and_then(|runtime| {
                    accepted.write_evidence(
                        &paths.data.join("qualification-evidence"),
                        &paths.app_version,
                        profile,
                        runtime,
                        &qualified,
                        worker.now()?,
                    )
                }) {
                    eprintln!("worker_qualification_evidence_failed: {code}");
                }
                keep_qualification(&paths, profile, accepted.id(), &qualified);
                if newly_qualified {
                    crate::workload_rates::record_qualification(
                        profile.model_key(),
                        qualified.report(),
                        is_clip_text_profile(profile),
                    );
                }
                group_prepared.push((qualified, accepted));
            }
            // FD-56: an accelerated provider keeps a workload only where it measured faster than
            // the processor here. Measured once per runtime epoch, on the same fixtures, without
            // the server; anything that stops the measurement leaves the processor in charge.
            if plan.unmeasured(workload) {
                let accelerated_ms = crate::provider_selection::warm_milliseconds(
                    group_prepared
                        .iter()
                        .map(|(qualified, _)| qualified.report()),
                );
                let twins: Vec<_> = plan
                    .cpu_group(workload)
                    .into_iter()
                    .flatten()
                    .filter_map(|profile| {
                        let index = profiles
                            .iter()
                            .position(|item| item.model_key() == profile.model_key())?;
                        Some((profile.clone(), caches[index].clone()?))
                    })
                    .collect();
                let scratch = paths.data.join("scratch");
                let comparison_began = std::time::Instant::now();
                let clock = WakeClock::new();
                let ((runtime, cpu_ms), interrupted) = monitored_preparation(
                    move |cancel| {
                        let mut qualified = Vec::new();
                        for (profile, cache) in &twins {
                            let measured = profile
                                .challenge(&uuid::Uuid::new_v4().to_string())
                                .and_then(|(spec, fixture)| {
                                    installed.qualify(
                                        crate::provider_selection::CPU,
                                        cache,
                                        &scratch,
                                        &spec,
                                        &fixture,
                                        &cancel,
                                    )
                                });
                            match measured {
                                Ok(value) => qualified.push(value),
                                Err(_) => return (installed, None),
                            }
                        }
                        let total = crate::provider_selection::warm_milliseconds(
                            qualified.iter().map(|value| value.report()),
                        );
                        (installed, total)
                    },
                    async { format!("resource_{}", resource_loss(&clock).await) },
                    || worker.maintain_session(),
                    &progress.cancelled,
                )
                .await?;
                timing.phase(format!("gpu_comparison:{workload}"), comparison_began);
                installed = runtime;
                check_cancel(&progress.cancelled)?;
                // FD-64: a pause for power, memory or sleep measured nothing. Wait it out and
                // qualify again, as above, instead of giving the workload to the processor.
                if let Some(stopped) =
                    interruption(clock.observe(std::time::SystemTime::now()), interrupted)
                {
                    progress.set("paused", Some(stopped?));
                    continue 'qualification;
                }
                if plan.measured(workload, accelerated_ms, cpu_ms) {
                    continue 'qualification;
                }
            }
            prepared.extend(group_prepared);
            accepted_profiles.extend(group.iter().cloned());
            accepted_caches.extend(group_caches);
            progress.workload(workload, "ready", None);
        }
        if prepared.is_empty() {
            // Nothing else can work, so the description models still downloading are the only
            // ones left to try: wait for them here, then set up again with them.
            if let Some(mut task) = fetching.take() {
                progress.set("preparing-models", None);
                // Stop and sign-out do not wait for a stalled download: dropping the task ends it.
                cancellable(
                    async {
                        let _ = (&mut task.0).await;
                        Ok(())
                    },
                    &progress.cancelled,
                )
                .await?;
                if fetched.load(Ordering::Acquire) {
                    return Err("worker_models_changed".into());
                }
            }
            // The server offered work but none qualified here: say why (wrong answer, out of
            // memory, server refusal…), a fault Retry Setup can clear, not a server setting.
            let failure = first_failure(&progress.status.lock().unwrap().workloads);
            // A graphics card resting after crashes is still owed its next try: wait for
            // it with the reason shown, then set up again, instead of stopping for good.
            if let Some(wait) = empty_wait(rest_left(plan.rest_ends()), &failure) {
                progress.set("reconnecting", Some(failure));
                hold_off(
                    Some(tokio::time::Instant::now() + wait),
                    &progress.cancelled,
                )
                .await?;
                return Err("worker_models_changed".into());
            }
            return Err(failure);
        }
        // For choosing how many tasks to run at once: which tasks are ready, and whether any
        // runs on a graphics card or neural engine.
        let ready: std::collections::BTreeSet<String> = accepted_profiles
            .iter()
            .filter_map(|profile| profile.model_key().split(':').next().map(str::to_owned))
            .collect();
        let accelerated = accepted_profiles
            .iter()
            .any(|profile| profile.provider() != crate::provider_selection::CPU);
        let combined = paths.data.join("model-sets");
        let cancelled = progress.cancelled.clone();
        // For qualifying again later with the models still loaded (`renew_loaded`).
        let (loaded_profiles, loaded_caches) = (accepted_profiles.clone(), accepted_caches.clone());
        let models = accepted_profiles.clone();
        let cache = tauri::async_runtime::spawn_blocking(move || {
            crate::model_catalogue::shared_cache(
                &accepted_profiles,
                &accepted_caches,
                &combined,
                &cancelled,
            )
        })
        .await
        .map_err(|_| "worker_cache_publish_failed")??;
        // Best effort: reclaim superseded model revisions and abandoned staging.
        let model_caches = paths.data.join("models");
        let referenced = profiles
            .iter()
            .map(|profile| profile.cache_identity().2.to_owned())
            .collect();
        // FD-52: and runtime packs, combined model sets and scratch nothing can use any more.
        let (data, bundle, set) = (paths.data.clone(), paths.bundle.clone(), cache.clone());
        let active_runtime = installed.cpu().manifest_sha256().to_owned();
        let accelerated_runtime = installed
            .accelerated()
            .map(|runtime| runtime.manifest_sha256().to_owned());
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let now = std::time::SystemTime::now();
            let _ = crate::model_cache::prune(&model_caches, &referenced, now);
            if let Some(active) = accelerated_runtime {
                crate::provider_selection::reclaim_superseded(&data, &bundle, &active);
            }
            crate::release_policy::reclaim_superseded(&data, &bundle, &active_runtime, &set, now)
        })
        .await;
        // How long this pass took, from the first challenge to here.
        let pass_took = pass_started.elapsed();
        loop {
            wait_for_capacity(&progress, || worker.maintain_session()).await?;
            let now = worker.now()?;
            if prepared
                .iter()
                .any(|(proof, accepted)| accepted.validate_runtime(proof, now + 60_000).is_err())
            {
                continue 'qualification;
            }
            progress.set("starting-worker", None);
            // One task at a time unless the server lets a desktop hold several leases. Then:
            // as many as the server's Jobs setting allows and this computer can take.
            let free_memory = tauri::async_runtime::spawn_blocking(crate::resource_policy::sample)
                .await
                .ok()
                .and_then(|status| status.available_memory);
            let (memory_left, max_model_memory) =
                task_memory(models.iter(), free_memory, &hardware_profile);
            let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
            let local_limits = if max_speed_file(&paths.data).exists() {
                max_speed_limit(accelerated, cores)
            } else {
                local_limit(accelerated, cores, memory_left, max_model_memory)
            };
            let local = local_limits.0;
            let mut at_once = match several_leases {
                true => concurrent_tasks(&limits, &ready, local, progress.capacity_ceiling()),
                false => 1,
            };
            let limit_now = |limits: &std::collections::BTreeMap<String, u32>| {
                concurrent_limit(
                    several_leases,
                    limits,
                    &ready,
                    local_limits,
                    progress.capacity_ceiling(),
                )
            };
            progress.running_at_once(at_once, limit_now(&limits));
            // The process is started able to serve as many requests at once as this computer
            // could ever take, so a higher Jobs setting takes effect with the next claim.
            let threads = match several_leases {
                true => local,
                false => 1,
            };
            let scratch = paths.data.join("scratch");
            let cache = cache.clone();
            let start_began = std::time::Instant::now();
            let (runtime, proofs, mut predictor) =
                tauri::async_runtime::spawn_blocking(move || {
                    let reservation =
                        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                            .map_err(|_| "runtime_port_unavailable")?;
                    let port = reservation
                        .local_addr()
                        .map_err(|_| "runtime_port_unavailable")?
                        .port();
                    drop(reservation);
                    let bindings: Vec<_> = prepared
                        .iter()
                        .map(|(proof, accepted)| (proof, accepted))
                        .collect();
                    let predictor =
                        installed.start(&bindings, &cache, &scratch, port, now, threads)?;
                    Ok::<_, String>((installed, prepared, predictor))
                })
                .await
                .map_err(|_| "runtime_start_failed")??;
            installed = runtime;
            prepared = proofs;
            timing.phase("runtime_start", start_began);
            let (timing_data, timing_report) =
                (paths.data.clone(), timing.report(&paths.app_version));
            let _ = tauri::async_runtime::spawn_blocking(move || {
                crate::startup_timing::save(&timing_data, &timing_report)
            })
            .await;
            check_cancel(&progress.cancelled)?;
            // The tasks that are ready get at least as long to work as it took to get here,
            // before a refused task is offered again and everything is checked once more:
            // however long the checks take, work is never starved by retries.
            let work_due = tokio::time::Instant::now() + pass_took.max(Duration::from_secs(120));
            // Signalled to make the step in hand give its lease back before it is dropped.
            let (stop, mut cancel) = tokio::sync::watch::channel(false);
            let clock = WakeClock::new();
            let _flush_workload_rates = FlushWorkloadRatesOnDrop;
            loop {
                worker.maintain_session().await?;
                let resources =
                    tauri::async_runtime::spawn_blocking(crate::resource_policy::sample_fast)
                        .await
                        .map_err(|_| "resource_status_unavailable")?;
                check_cancel(&progress.cancelled)?;
                if clock.observe(std::time::SystemTime::now()) {
                    predictor.stop()?;
                    progress.set("paused", Some("system_resumed".into()));
                    continue 'qualification;
                }
                if progress.user_paused.load(Ordering::Acquire) {
                    predictor.stop()?;
                    progress.set("paused", Some("user_paused".into()));
                    break;
                }
                // The models are loaded: only power and network can refuse now. Memory was checked
                // at admission, and this process's own models must not count against its floor.
                if let Some(reason) = resources.refusal_for_models() {
                    // Release model memory before waiting, otherwise the warm process can prevent recovery.
                    predictor.stop()?;
                    progress.set("paused", Some(reason.into()));
                    break;
                }
                let now = worker.now()?;
                if prepared.iter().any(|(proof, accepted)| {
                    accepted.validate_runtime(proof, now + 60_000).is_err()
                }) {
                    // The server's hour is up: each qualification is carried on, with no test
                    // and nothing unloaded.
                    let mut carried = Vec::new();
                    for ((proof, accepted), profile) in prepared.iter().zip(&loaded_profiles) {
                        match cancellable(
                            worker.renew_qualification(profile, proof, accepted.id()),
                            &progress.cancelled,
                        )
                        .await
                        {
                            Ok(accepted) => carried.push(accepted),
                            Err(code) if code == "worker_setup_cancelled" => return Err(code),
                            Err(_) => break,
                        }
                    }
                    if carried.len() == prepared.len() {
                        for ((_, accepted), carried) in prepared.iter_mut().zip(carried) {
                            *accepted = carried;
                        }
                        continue;
                    }
                    // A server from before that: the models stay loaded while each answers a
                    // new challenge; only where that cannot be done is everything set up again.
                    let (runtime, renewed) = renew_loaded(
                        &worker,
                        installed,
                        &loaded_profiles,
                        &loaded_caches,
                        &paths,
                        &progress,
                    )
                    .await?;
                    installed = runtime;
                    match renewed.filter(|_| predictor.is_running().unwrap_or(false)) {
                        Some(fresh)
                            if predictor
                                .rebind(fresh.iter().map(|(_, accepted)| accepted))
                                .is_ok() =>
                        {
                            prepared = fresh
                        }
                        _ => continue 'qualification,
                    }
                }
                // A task the server refused for a reason of its own is offered again in time.
                let offer_again = progress
                    .status
                    .lock()
                    .unwrap()
                    .workloads
                    .iter()
                    .filter(|item| item.state == "unavailable")
                    .filter_map(|item| {
                        Some((refused_since(&refused_at, item)?, item.code.as_deref()?))
                    })
                    .any(|(at, code)| {
                        code.starts_with("workload_") && at.elapsed() >= refused_task_retry(code)
                    });
                if offer_again && tokio::time::Instant::now() >= work_due {
                    predictor.stop()?;
                    return Err("worker_models_changed".into());
                }
                // A graphics card or neural engine that rested after crashes is tried again:
                // set up again, and the plan made then gives it its work back. The same for
                // models fetched beside the work, which can now be used.
                if fetched.load(Ordering::Acquire)
                    || plan
                        .rest_ends()
                        .is_some_and(|due| std::time::Instant::now() >= due)
                {
                    predictor.stop()?;
                    return Err("worker_models_changed".into());
                }
                // The server may have changed a task's model, or turned a task on or off.
                if models_checked.elapsed() >= MODEL_RECHECK {
                    models_checked = std::time::Instant::now();
                    if let Some(latest) = latest_inventory().await {
                        if inventory_signature(&latest) != signature {
                            predictor.stop()?;
                            return Err("worker_models_changed".into());
                        }
                        // The administrator's Jobs setting is followed without setting up
                        // again: the next claim asks for what it allows now.
                        limits = current_limits(
                            &worker,
                            Some(&hardware_profile),
                            &gpu_only,
                            &latest,
                            &limits,
                        )
                        .await;
                        if several_leases {
                            at_once = concurrent_tasks(
                                &limits,
                                &ready,
                                local,
                                progress.capacity_ceiling(),
                            );
                            progress.running_at_once(at_once, limit_now(&limits));
                        }
                    }
                }
                progress.set("working", None);
                let accepted: Vec<_> = prepared.iter().map(|(_, accepted)| accepted).collect();
                // How many tasks to have in hand, which a memory shortfall lowers as it goes.
                let at_once_now = std::sync::atomic::AtomicU32::new(at_once);
                let slots = || several_leases.then(|| at_once_now.load(Ordering::Acquire));
                // The pool works on, refilling as tasks finish, until this loop is needed:
                // a pause, the next look at the server's models, a refused task due to be
                // offered again, or the qualifications nearing their end. It then finishes
                // what is in hand and hands back.
                // Set when this loop is needed for the session or the server's models.
                let upkeep_due = AtomicBool::new(false);
                let offer_due = progress
                    .status
                    .lock()
                    .unwrap()
                    .workloads
                    .iter()
                    .filter(|item| item.state == "unavailable")
                    .filter_map(|item| {
                        Some((refused_since(&refused_at, item)?, item.code.as_deref()?))
                    })
                    .filter(|(_, code)| code.starts_with("workload_"))
                    .map(|(at, code)| (*at + refused_task_retry(code)).max(work_due))
                    .min();
                let rest_ends = plan.rest_ends();
                let keep_claiming = || {
                    !progress.user_paused.load(Ordering::Acquire)
                        && !upkeep_due.load(Ordering::Acquire)
                        && !fetched.load(Ordering::Acquire)
                        && rest_ends.is_none_or(|due| std::time::Instant::now() < due)
                        && offer_due.is_none_or(|due| tokio::time::Instant::now() < due)
                        && worker.now().is_ok_and(|now| {
                            prepared.iter().all(|(proof, accepted)| {
                                accepted.validate_runtime(proof, now + 60_000).is_ok()
                            })
                        })
                };
                let pool = crate::native_predictor::Pool {
                    slots: &slots,
                    keep_claiming: &keep_claiming,
                    abandon: &|| {},
                };
                let mut requalify = false;
                let mut refused_in_a_row = 0u32;
                let mut dropped: Option<String> = None;
                // Until when the next claim is held off after a dropped task. The pool waits
                // it out itself, except where it ends first because the runtime was stopped.
                let mut held_off: Option<tokio::time::Instant> = None;
                let mut unclaimed: Option<Step> = None;
                // The tasks in hand. One that ends the pool with its failure stays counted:
                // after a crash this is how many the runtime was working on.
                let in_hand = InHand::default();
                let mut recovered = false;
                // The models the graphics card or neural engine is working on in this plan.
                let accelerated_models = plan.accelerated_models();
                let pro_gpu_models = plan.pro_gpu_models();
                let (limits_now, ready_now) = (&limits, &ready);
                let mut on_task = |task: crate::native_predictor::TaskStep| match task.step {
                    Step::Completed => {
                        failures.completed();
                        held_off = None;
                        strikes.completed(task.model.as_deref());
                        progress.completed(task.took);
                        refused_in_a_row = 0;
                        // A long run without trouble: one more at once than it last ran
                        // short at, up to what the server allows and this computer can take.
                        let ran_on = ran_on(
                            task.model.as_deref().unwrap_or_default(),
                            &accelerated_models,
                            &pro_gpu_models,
                        );
                        let (clean, well) = trouble.completed(ran_on);
                        recovered |= well;
                        if clean && progress.capacity_ceiling().is_some() {
                            progress.raise_capacity();
                            let more = concurrent_tasks(
                                limits_now,
                                ready_now,
                                local,
                                progress.capacity_ceiling(),
                            );
                            at_once_now.store(more, Ordering::Release);
                            progress.running_at_once(more, limit_now(limits_now));
                        }
                        Some(Duration::ZERO)
                    }
                    Step::Dropped(code) => {
                        let on_accelerated = task
                            .model
                            .as_deref()
                            .is_some_and(|model| accelerated_models.contains(model));
                        trouble.refused(on_accelerated);
                        // The model refused two tasks running with others: most likely too
                        // many for this computer's memory. Half as many from here on.
                        let running = at_once_now.load(Ordering::Acquire);
                        refused_in_a_row = match code.as_str() {
                            "runtime_prediction_refused" => refused_in_a_row + 1,
                            _ => 0,
                        };
                        if refused_in_a_row >= 2 && running > 1 {
                            refused_in_a_row = 0;
                            let fewer = (running / 2).max(1);
                            at_once_now.store(fewer, Ordering::Release);
                            progress.lower_capacity(fewer);
                        }
                        // By now the server has withdrawn the model and will lease nothing
                        // for it: stop claiming and qualify again, which grants it again.
                        // Only a failure the server acknowledged was counted there.
                        requalify |= task.reported && strikes.failed(task.model.as_deref(), &code);
                        dropped = Some(code);
                        let pause = failures.dropped().0;
                        held_off = Some(tokio::time::Instant::now() + pause);
                        (!requalify).then_some(pause)
                    }
                    step @ (Step::Idle | Step::Busy(_)) => {
                        unclaimed = Some(step);
                        None
                    }
                };
                let on_step = |task: crate::native_predictor::TaskStep| {
                    in_hand.settled(&task);
                    progress.running(in_hand.now());
                    on_task(task)
                };
                // Beside the tasks, every few minutes: the session is kept and the server is
                // asked about its models and its Jobs setting, which is followed with the next
                // claim. The tasks in hand are finished and handed back only when the models
                // changed or the session is in trouble, for this loop to deal with.
                let latest_limits = std::sync::Mutex::new(None);
                // Set while a request that can change the server's token is in flight.
                let renewing = AtomicBool::new(false);
                let upkeep = async {
                    let mut wait = MODEL_RECHECK.saturating_sub(models_checked.elapsed());
                    loop {
                        tokio::time::sleep(wait).await;
                        wait = MODEL_RECHECK;
                        renewing.store(true, Ordering::Release);
                        let kept = worker.maintain_session().await.is_ok();
                        let latest = match kept {
                            true => latest_inventory().await,
                            false => None,
                        };
                        renewing.store(false, Ordering::Release);
                        if !kept {
                            break;
                        }
                        let Some(latest) = latest else {
                            continue;
                        };
                        if inventory_signature(&latest) != signature {
                            break;
                        }
                        let allowed = current_limits(
                            &worker,
                            Some(&hardware_profile),
                            &gpu_only,
                            &latest,
                            limits_now,
                        )
                        .await;
                        if several_leases {
                            let tasks = concurrent_tasks(
                                &allowed,
                                ready_now,
                                local,
                                progress.capacity_ceiling(),
                            );
                            at_once_now.store(tasks, Ordering::Release);
                            progress.running_at_once(tasks, limit_now(&allowed));
                        }
                        *latest_limits.lock().unwrap() = Some((std::time::Instant::now(), allowed));
                    }
                    upkeep_due.store(true, Ordering::Release);
                    std::future::pending::<()>().await
                };
                let completed = returning_lease(
                    predictor.work(
                        &worker,
                        &accepted,
                        &mut cancel,
                        &pool,
                        |workload| {
                            in_hand.claimed();
                            progress.running(in_hand.now());
                            progress.active(Some(workload))
                        },
                        on_step,
                    ),
                    lease_interruption(&progress, &clock),
                    &stop,
                    STOP_GRACE,
                );
                let completed = {
                    tokio::pin!(upkeep);
                    let completed = tokio::select! {
                        completed = completed => completed,
                        () = &mut upkeep => unreachable!(),
                    };
                    // A renewal already sent may have changed the server's token: it is seen
                    // through, so the new token is saved before anything else is asked.
                    while renewing.load(Ordering::Acquire) {
                        tokio::select! {
                            () = &mut upkeep => unreachable!(),
                            () = tokio::time::sleep(Duration::from_millis(20)) => {}
                        }
                    }
                    completed
                };
                crate::workload_rates::flush();
                if let Some((checked, allowed)) = latest_limits.into_inner().unwrap() {
                    (models_checked, limits) = (checked, allowed);
                }
                progress.active(None);
                progress.running(0);
                let running = at_once_now.load(Ordering::Acquire);
                at_once = running;
                // A runtime that ended or stopped answering: what it means depends on how
                // many tasks it was working on, not on how many it was allowed.
                let accelerated_ended = predictor
                    .failed_lane()
                    .is_some_and(|lane| plan.accelerates(lane));
                let crash = judge(
                    &mut trouble,
                    &progress,
                    &plan,
                    &completed,
                    dropped.as_deref(),
                    in_hand.count(),
                    predictor.failed_lane(),
                );
                if keeps_recovery(recovered, crash, accelerated_ended) {
                    plan.recovered();
                }
                plan.set_crash_record((trouble.at_one, trouble.clean_accelerated));
                match completed {
                    Ok(()) => {
                        // The accelerated runtime crashed out. Decided before qualifying
                        // again, which the same failures can ask for: its work moves to the
                        // processor and it rests, and the setup that follows qualifies anew.
                        let lane = predictor.failed_lane().map(str::to_owned);
                        match after_pool(
                            &mut plan,
                            crash,
                            dropped.as_deref(),
                            lane.as_deref(),
                            requalify,
                        ) {
                            AfterPool::CrashedOut => {
                                progress.crashed(predictor.exit_report());
                                predictor.stop()?;
                                continue 'qualification;
                            }
                            AfterPool::Requalify => {
                                // Its process died as well: the wait before it is started
                                // again is kept.
                                if let Some(AfterCrash::Again(_)) = crash {
                                    progress.crashed(predictor.exit_report());
                                }
                                predictor.stop()?;
                                if let Some(AfterCrash::Again(crashes)) = crash {
                                    restart_wait(crashes, &progress.cancelled).await?;
                                }
                                continue 'qualification;
                            }
                            AfterPool::Carry => {}
                        }
                        if let Some(code) = dropped {
                            // FD-52: the accelerated runtime's process died while inferring: its
                            // workloads move to the processor instead of crashing on every restart.
                            let lane = predictor.failed_lane().map(str::to_owned);
                            let code = crashed_out(crash, code);
                            if let Some(AfterCrash::Again(_) | AfterCrash::Fewer(_)) = crash {
                                // The graphics card keeps the work: its runtime is started
                                // again, after a wait with one task in hand, or at once
                                // with fewer at a time. Only a failing runtime moves.
                                progress.crashed(predictor.exit_report());
                                predictor.stop()?;
                                if let Some(AfterCrash::Again(crashes)) = crash {
                                    restart_wait(crashes, &progress.cancelled).await?;
                                }
                                break;
                            }
                            if lane.is_some_and(|lane| plan.demote_runtime(&lane, &code)) {
                                progress.crashed(predictor.exit_report());
                                predictor.stop()?;
                                continue 'qualification;
                            }
                            if !predictor.is_running()? {
                                // Inference was cut short: load the models again before the
                                // next claim, which is still held off as after any dropped task.
                                hold_off(held_off, &progress.cancelled).await?;
                                break;
                            }
                        }
                        let pause = match unclaimed {
                            Some(Step::Busy(code)) => {
                                let (delay, show) = failures.dropped();
                                if show {
                                    // A long run of server errors: say why while waiting.
                                    progress.set("reconnecting", Some(code));
                                }
                                Some(delay)
                            }
                            Some(_) => {
                                progress.set("waiting-for-work", None);
                                Some(Duration::from_secs(1))
                            }
                            None => None,
                        };
                        if let Some(pause) = pause {
                            cancellable(
                                async {
                                    tokio::time::sleep(pause).await;
                                    Ok(())
                                },
                                &progress.cancelled,
                            )
                            .await?;
                        }
                    }
                    // With several tasks in hand the likeliest cause is memory, not the
                    // device: half as many on the same runtime, halved again each time down
                    // to one. With one task in hand a graphics card or neural engine keeps
                    // the work: its runtime is started again after a wait, and only the third
                    // crash in a row with no task finished in between is a failing runtime
                    // (FD-52 below). So is one that did not start.
                    Err(_)
                        if matches!(
                            crash,
                            Some(AfterCrash::Fewer(_) | AfterCrash::Again(_) | AfterCrash::Once)
                        ) =>
                    {
                        check_cancel(&progress.cancelled)?;
                        progress.crashed(predictor.exit_report());
                        predictor.stop()?;
                        if let Some(AfterCrash::Again(crashes)) = crash {
                            restart_wait(crashes, &progress.cancelled).await?;
                        }
                        break;
                    }
                    Err(reason) if reason.starts_with("resource_") => {
                        predictor.stop()?;
                        progress.set("paused", Some(reason[9..].into()));
                        if reason == "resource_system_resumed" {
                            continue 'qualification;
                        }
                        break;
                    }
                    // The server withdrew a model from this computer (its count of failed
                    // tasks outlives this setup's). Qualify again: the withdrawn model is
                    // held back and set aside, the others go back to work.
                    Err(reason) if reason == "worker_model_withdrawn" => {
                        predictor.stop()?;
                        strikes = GrantStrikes::default();
                        continue 'qualification;
                    }
                    Err(reason) => {
                        // FD-52: the accelerated runtime's process did not serve: use the
                        // processor for its workloads instead of failing the worker. A stop
                        // or sign-out while it was starting is not a provider failure.
                        check_cancel(&progress.cancelled)?;
                        // Why the process ended, for the page and the log, before it is cleared.
                        progress.crashed(predictor.exit_report());
                        let lane = predictor.failed_lane().map(str::to_owned);
                        if lane.is_some_and(|lane| plan.demote_runtime(&lane, &reason)) {
                            predictor.stop()?;
                            continue 'qualification;
                        }
                        return Err(reason);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn bundled_runtime_keeps_legacy_and_development_resource_locations() {
        let resources = std::env::temp_dir().join("frameleaf-synthetic-resources");
        assert_eq!(
            bundled_runtime(&resources),
            resources.join("native-runtime")
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_bundled_runtime_uses_the_immutable_shared_payload_and_legacy_fallback() {
        let root =
            std::env::temp_dir().join(format!("frameleaf-resources-{}", uuid::Uuid::new_v4()));
        let resources = root.join("usr/lib/Frameleaf");
        let shared = root.join("usr/share/Frameleaf/native-runtime");
        std::fs::create_dir_all(&resources).unwrap();
        assert_eq!(
            bundled_runtime(&resources),
            resources.join("native-runtime")
        );
        std::fs::create_dir_all(&shared).unwrap();
        assert_eq!(bundled_runtime(&resources), shared);
        assert_eq!(
            bundled_runtime(&root.join("debug")),
            root.join("debug/native-runtime")
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn finished_tasks_are_counted_and_survive_state_changes() {
        let progress = Progress {
            user_paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::new(Mutex::new(SetupStatus::default())),
            notify: Arc::new(|_| {}),
        };
        progress.set("working", None);
        progress.running(2);
        progress.completed(None);
        progress.completed(Some(Duration::from_millis(820)));
        progress.set("waiting-for-work", None);
        progress.set("paused", Some("memory_low".into()));
        let status = progress.status.lock().unwrap().clone();
        assert_eq!(status.completed_tasks, 2);
        let shown = serde_json::to_value(&status).unwrap();
        assert_eq!(shown["completedTasks"], serde_json::json!(2));
        // The pace and the last task's time stay; a new state has no task in hand.
        assert_eq!(
            shown["pace"],
            serde_json::json!({"tasks": 2, "seconds": 60})
        );
        assert_eq!(shown["lastTaskMs"], serde_json::json!(820));
        assert_eq!(shown["runningTasks"], serde_json::json!(0));
    }
    #[test]
    fn the_pace_counts_the_last_five_minutes_over_at_least_one() {
        let start = std::time::Instant::now();
        let mut finished = std::collections::VecDeque::new();
        assert_eq!(pace(&mut finished, start), None);
        for second in [0, 30, 90, 200] {
            finished.push_back(start + Duration::from_secs(second));
        }
        // Four in 200 seconds.
        let now = start + Duration::from_secs(200);
        assert_eq!(
            pace(&mut finished, now),
            Some(Pace {
                tasks: 4,
                seconds: 200
            })
        );
        // Six minutes on, the first two are older than the window and leave it.
        let later = start + Duration::from_secs(360);
        assert_eq!(
            pace(&mut finished, later),
            Some(Pace {
                tasks: 2,
                seconds: 270
            })
        );
        assert_eq!(finished.len(), 2);
        // Close together, they still count over a whole minute.
        let mut burst = std::collections::VecDeque::from([start, start + Duration::from_secs(5)]);
        assert_eq!(
            pace(&mut burst, start + Duration::from_secs(5)),
            Some(Pace {
                tasks: 2,
                seconds: 60
            })
        );
    }
    #[test]
    fn global_progress_preserves_independent_workload_results() {
        let progress = Progress {
            user_paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::new(Mutex::new(SetupStatus::default())),
            notify: Arc::new(|_| {}),
        };
        progress.workloads(vec![
            WorkloadStatus {
                workload: "ocr".into(),
                state: "ready".into(),
                model_names: vec!["PP-OCRv5_mobile".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
            WorkloadStatus {
                workload: "face".into(),
                state: "eligible".into(),
                model_names: vec!["buffalo_l".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
        ]);
        progress.workload(
            "face",
            "unavailable",
            Some("workload_desktop_nas_face_producer_unavailable".into()),
        );
        progress.set("working", None);
        let status = progress.status.lock().unwrap().clone();
        assert_eq!(status.workloads[0].state, "ready");
        assert_eq!(status.workloads[1].state, "unavailable");
        progress.cancelled.store(true, Ordering::Release);
        progress.workload("face", "ready", None);
        assert_eq!(*progress.status.lock().unwrap(), status);
    }
    fn inventory_fixture() -> serde_json::Value {
        inventory_fixture_with("ViT-B-16-SigLIP-384__webli")
    }
    fn inventory_fixture_with(clip_model: &str) -> serde_json::Value {
        let catalogue = crate::model_catalogue::hydrate_catalogue_json(include_str!(
            "../../runtime/model-catalogue.json"
        ))
        .unwrap();
        let workloads = ["clip", "ocr", "face", "enrichment"].map(|workload| {
            let profiles: Vec<_> = catalogue["profiles"].as_array().unwrap().iter().filter(|p|
                p["workload"] == workload && p["spec"]["provider"] == "CPUExecutionProvider" &&
                p["runtimeSourceRevision"] == "25b22c16e47a27a2eb50017d838497abce850d11").collect();
            // one model per workload, as one server config selects one: the release default, or `clip_model`
            let default = if workload == "clip" {
                Some(serde_json::json!(clip_model))
            } else {
                profiles.first().map(|p| p["modelName"].clone())
            };
            let profiles: Vec<_> = profiles.into_iter().filter(|p| Some(&p["modelName"]) == default.as_ref()).collect();
            serde_json::json!({"workload":workload,"state":if workload == "enrichment" {"unsupported"} else {"eligible"},
                "modelNames":profiles.first().map(|p| vec![p["modelName"].clone()]).unwrap_or_default(),
                "modelKeys":profiles.iter().map(|p|p["modelKey"].clone()).collect::<Vec<_>>(),
                // protocol 2: the server's own profile for each key
                "profiles":if workload == "enrichment" {vec![]} else {profiles.into_iter().cloned().collect::<Vec<_>>()}})
        });
        serde_json::json!({"protocolVersion":2,"provider":"CPUExecutionProvider",
            "runtimeSourceRevision":"25b22c16e47a27a2eb50017d838497abce850d11","workloads":workloads})
    }
    #[test]
    fn inventory_keeps_eligible_workloads_when_another_is_pinned_or_unknown() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let mut value = inventory_fixture();
        value["workloads"][2]["state"] = serde_json::json!("pinned");
        value["workloads"][2]["modelKeys"] = serde_json::json!([]);
        value["workloads"][2]["profiles"] = serde_json::json!([]);
        let (groups, statuses) =
            inventory_profiles(&value, source, "CPUExecutionProvider").unwrap();
        assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), vec![3, 1]);
        assert_eq!(statuses[2].state, "pinned");
        // FD-95: `pinned` means "runs on your server / not set to run on computers", never
        // `server_update_required`.
        assert_eq!(statuses[2].code, None);
        assert_eq!(statuses[0].code, None);

        // Legacy v2 `legacy` / `unavailable` without a structured reason still report
        // `server_update_required`.
        let mut legacy_v2 = inventory_fixture();
        legacy_v2["workloads"][2]["state"] = serde_json::json!("legacy");
        legacy_v2["workloads"][2]["modelKeys"] = serde_json::json!([]);
        legacy_v2["workloads"][2]["profiles"] = serde_json::json!([]);
        let (_, legacy_statuses) =
            inventory_profiles(&legacy_v2, source, "CPUExecutionProvider").unwrap();
        assert_eq!(
            legacy_statuses[2].code.as_deref(),
            Some("server_update_required")
        );

        // A key the server's own profile does not carry, or a profile for another provider, is refused:
        // the desktop runs exactly what the server sent.
        assert!(inventory_profiles(&value, source, "CUDAExecutionProvider").is_err());
        value["workloads"][1]["modelKeys"][0] =
            serde_json::json!(format!("ocr:{}", "0".repeat(64)));
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
        // Protocol 1 (no profiles) comes only from older servers.
        let mut old = inventory_fixture();
        old["protocolVersion"] = serde_json::json!(1);
        assert!(inventory_profiles(&old, source, "CPUExecutionProvider").is_err());
    }
    #[test]
    fn fd31_an_eligible_enrichment_entry_is_a_description_group() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let mut profile: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/description-profile.json"))
                .unwrap();
        profile["runtimeSourceRevision"] = serde_json::json!(source);
        let mut value = inventory_fixture();
        value["workloads"][3] = serde_json::json!({"workload":"enrichment","state":"eligible",
            "modelNames":["Qwen/Qwen2.5-VL-7B-Instruct"],"modelKeys":[profile["modelKey"]],"profiles":[profile]});
        let (groups, statuses) =
            inventory_profiles(&value, source, "CPUExecutionProvider").unwrap();
        assert_eq!(
            groups.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![3, 1, 1, 1]
        );
        assert!(groups[3][0].model_key().starts_with("description:"));
        // the row keeps the server's name; progress and limits find it by the key's
        assert_eq!(statuses[3].workload, "enrichment");
        assert_eq!(key_workload("enrichment"), "description");
        assert_eq!(inventory_concurrency(&value).get("description"), Some(&1));
        // an enrichment key that is not a description, or two of them, is refused
        let mut other = value.clone();
        other["workloads"][3]["modelKeys"][0] =
            serde_json::json!(format!("enrichment:{}", "0".repeat(64)));
        assert!(inventory_profiles(&other, source, "CPUExecutionProvider").is_err());
        let mut two = value.clone();
        two["workloads"][3]["modelKeys"] =
            serde_json::json!([profile["modelKey"], profile["modelKey"]]);
        assert!(inventory_profiles(&two, source, "CPUExecutionProvider").is_err());
    }
    #[test]
    fn a_refused_description_is_found_by_its_enrichment_row() {
        let at = tokio::time::Instant::now();
        let refused = std::collections::BTreeMap::from([("description".to_string(), at)]);
        let row = |workload: &str| WorkloadStatus {
            workload: workload.into(),
            state: "unavailable".into(),
            model_names: vec![],
            code: Some("workload_desktop_qualification_hold".into()),
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        // descriptions refused while text recognition stays ready: the hold still ends for descriptions
        assert_eq!(refused_since(&refused, &row("enrichment")), Some(&at));
        assert_eq!(refused_since(&refused, &row("ocr")), None);
    }
    #[test]
    fn reports_the_first_specific_reason_nothing_qualified() {
        let status = |workload: &str, state: &str, code: Option<&str>| WorkloadStatus {
            workload: workload.into(),
            state: state.into(),
            model_names: vec![],
            code: code.map(Into::into),
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        assert_eq!(
            first_failure(&[
                status("clip", "disabled", None),
                status("ocr", "unavailable", Some("runtime_out_of_memory")),
                status("face", "unavailable", Some("runtime_output_mismatch")),
            ]),
            "runtime_out_of_memory"
        );
        assert_eq!(
            first_failure(&[status(
                "clip",
                "unavailable",
                Some("workload_server_update_required")
            )]),
            "server_update_required"
        );
        assert_eq!(
            first_failure(&[status("clip", "unavailable", None)]),
            "worker_no_qualified_workloads"
        );
    }
    #[test]
    fn names_a_full_disk_when_a_model_file_cannot_be_written() {
        let models = std::env::temp_dir().canonicalize().unwrap();
        for (code, needed, expected) in [
            (
                "model_file_write_failed",
                u64::MAX,
                "model_disk_space_insufficient",
            ),
            ("model_file_write_failed", 0, "model_file_write_failed"),
            (
                "model_download_interrupted",
                u64::MAX,
                "model_download_interrupted",
            ),
        ] {
            assert_eq!(disk_shortfall(code.into(), &models, needed), expected);
        }
    }
    #[test]
    fn inventory_runs_each_clip_model_the_server_selects_and_refuses_mismatched_keys() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let models = ["ViT-B-32__openai", "ViT-SO400M-16-SigLIP2-384__webli"];
        for model in models {
            let value = inventory_fixture_with(model);
            let keys = value["workloads"][0]["modelKeys"].clone();
            assert_eq!(keys.as_array().unwrap().len(), 3);
            let (groups, _) = inventory_profiles(&value, source, "CPUExecutionProvider").unwrap();
            let mut selected: Vec<_> = groups[0].iter().map(|p| p.model_key().to_owned()).collect();
            let mut expected: Vec<_> = keys
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap().to_owned())
                .collect();
            selected.sort();
            expected.sort();
            assert_eq!(selected, expected);
        }
        // A key that does not match the profile the server sent beside it is refused, not guessed at.
        let mut value = inventory_fixture_with(models[0]);
        value["workloads"][0]["modelKeys"][0] =
            inventory_fixture_with(models[1])["workloads"][0]["modelKeys"][0].clone();
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
    }
    #[test]
    fn inventory_rejects_partial_clip_groups_and_invalid_authority_shapes() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let mut value = inventory_fixture();
        value["workloads"][0]["modelKeys"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
        // A field this app does not know is never used, wherever it claims to point; the same
        // field inside a profile is refused (the profile is hashed into its key).
        let mut value = inventory_fixture();
        value["workloads"][0]["url"] = serde_json::json!("https://untrusted");
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_ok());
        value["workloads"][0]["profiles"][0]["url"] = serde_json::json!("https://untrusted");
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
        let mut value = inventory_fixture();
        value["workloads"][2] = value["workloads"][1].clone();
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
    }
    #[tokio::test]
    async fn reconnect_retries_a_dropped_http_connection_and_requires_reauthorization() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = [0; 4096];
                assert!(stream.read(&mut request).unwrap() > 0);
                if attempt == 1 {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                }
            }
        });
        let progress = Progress {
            user_paused: Arc::default(),
            cancelled: Arc::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::default(),
            notify: Arc::new(|_| {}),
        };
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let client = crate::transport::client().unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            reconnect(&progress, false, |refresh| {
                let number = attempts.fetch_add(1, Ordering::AcqRel);
                assert_eq!(refresh, number != 0);
                let request = client.get(&url);
                async move {
                    request
                        .send()
                        .await
                        .map(|_| ())
                        .map_err(|_| "worker_request_interrupted".into())
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        server.join().unwrap();
        assert_eq!(attempts.load(Ordering::Acquire), 2);
    }
    #[tokio::test]
    async fn a_fenced_worker_session_is_reissued_but_a_refused_device_or_identity_is_not_retried() {
        let progress = Progress {
            user_paused: Arc::default(),
            cancelled: Arc::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::default(),
            notify: Arc::new(|_| {}),
        };
        // The server ended the session or the policy mid-loop: issue a new session and carry on.
        for error in ["worker_session_rejected", "worker_policy_changed"] {
            let refreshes = std::sync::Mutex::new(Vec::new());
            tokio::time::timeout(
                Duration::from_secs(5),
                reconnect(&progress, false, |refresh| {
                    refreshes.lock().unwrap().push(refresh);
                    async move {
                        if refresh {
                            Ok(())
                        } else {
                            Err(error.into())
                        }
                    }
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(*refreshes.lock().unwrap(), [false, true], "{error}");
        }
        // Issuing the session is what proves the device: when that is refused, nothing is retried.
        for error in [
            "server_http_401",
            "server_http_403",
            "server_identity_changed",
            "account_identity_changed",
            "worker_association_changed",
            "worker_qualification_refused",
            "runtime_signature_invalid",
            "server_model_not_supported",
        ] {
            let attempts = std::sync::atomic::AtomicUsize::new(0);
            let result = reconnect(&progress, false, |_| {
                attempts.fetch_add(1, Ordering::AcqRel);
                async { Err(error.into()) }
            })
            .await;
            assert_eq!(result.unwrap_err(), error);
            assert_eq!(attempts.load(Ordering::Acquire), 1);
        }
    }
    #[tokio::test]
    async fn stopping_reconnect_backoff_prevents_late_attempts() {
        let setup = WorkerSetup::default();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts = count.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |value| {
                    let _ = tx.send(value);
                }),
                move |progress| async move {
                    reconnect(&progress, false, |_| {
                        attempts.fetch_add(1, Ordering::AcqRel);
                        async { Err("worker_request_interrupted".into()) }
                    })
                    .await
                },
            )
            .await;
        assert_eq!(rx.recv().await.unwrap().state, "reconnecting");
        setup.stop().await;
        assert_eq!(count.load(Ordering::Acquire), 1);
    }
    #[tokio::test]
    async fn pausing_reconnect_prevents_reauthorization_after_backoff() {
        let setup = WorkerSetup::default();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts = count.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |value| {
                    let _ = tx.send(value);
                }),
                move |progress| async move {
                    reconnect(&progress, false, |_| {
                        attempts.fetch_add(1, Ordering::AcqRel);
                        async { Err("worker_request_interrupted".into()) }
                    })
                    .await
                },
            )
            .await;
        assert_eq!(rx.recv().await.unwrap().state, "reconnecting");
        setup.pause();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        setup.stop().await;
        assert_eq!(count.load(Ordering::Acquire), 1);
    }
    #[test]
    fn wake_observation_survives_completed_futures_and_is_shared_with_the_claim_gate() {
        let clock = WakeClock::new();
        let gate = clock.clone();
        let before = clock.0.lock().unwrap().0;
        assert!(!clock.observe(before + Duration::from_secs(5)));
        assert!(!gate.observe(before + Duration::from_secs(10)));
        assert!(gate.observe(before + Duration::from_secs(41)));
        assert!(!clock.observe(before + Duration::from_secs(46)));
    }
    #[test]
    fn reconnect_backoff_is_jittered_bounded_and_wake_gaps_invalidate_work() {
        for attempt in [0, 1, 4, 5, 20, u32::MAX] {
            let a = reconnect_delay(attempt, 0);
            let b = reconnect_delay(attempt, u64::MAX);
            assert!(a >= Duration::from_secs(1) && b >= Duration::from_secs(1));
            assert!(a <= Duration::from_secs(60) && b <= Duration::from_secs(60));
            assert_ne!(a, b);
        }
        let now = std::time::UNIX_EPOCH + Duration::from_secs(1000);
        assert!(!wake_gap(now, now + Duration::from_secs(5)));
        assert!(wake_gap(now, now + Duration::from_secs(31)));
        assert!(wake_gap(now, now - Duration::from_secs(1)));
    }
    #[tokio::test]
    async fn user_pause_drains_current_work_and_prevents_the_next_task() {
        let setup = WorkerSetup::default();
        let jobs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = jobs.clone();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (finish_tx, finish) = tokio::sync::oneshot::channel();
        let (status_tx, mut status) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |value| {
                    let _ = status_tx.send(value);
                }),
                move |progress| async move {
                    progress.set("working", None);
                    started_tx.send(()).unwrap();
                    finish.await.unwrap();
                    assert!(
                        !progress.cancelled.load(Ordering::Acquire),
                        "pause must drain rather than cancel"
                    );
                    count.fetch_add(1, Ordering::AcqRel);
                    wait_for_user(&progress, || async { Ok(()) }).await?;
                    count.fetch_add(1, Ordering::AcqRel);
                    Ok(())
                },
            )
            .await;
        started.await.unwrap();
        assert_eq!(status.recv().await.unwrap().state, "working");
        assert_eq!(
            setup.pause().control,
            crate::worker_control::WorkerControl::Paused
        );
        finish_tx.send(()).unwrap();
        let paused = tokio::time::timeout(Duration::from_secs(2), status.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(paused.state, "paused");
        assert_eq!(jobs.load(Ordering::Acquire), 1);
        setup
            .hold(crate::worker_control::WorkerControl::Stopped)
            .await;
        assert_eq!(setup.status().state, "stopped");
        assert_eq!(jobs.load(Ordering::Acquire), 1);
        let (resumed_tx, resumed) = tokio::sync::oneshot::channel();
        setup
            .start_work(Arc::new(|_| {}), move |progress| async move {
                wait_for_user(&progress, || async { Ok(()) }).await?;
                resumed_tx.send(()).unwrap();
                Ok(())
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), resumed)
            .await
            .unwrap()
            .unwrap();
        setup.stop().await;
    }
    #[tokio::test]
    async fn completed_acquisition_waits_for_inflight_token_rotation_checkpoint() {
        for sign_out in [false, true] {
            let cancelled = Arc::new(AtomicBool::new(false));
            let request = cancelled.clone();
            let (entered_tx, entered) = tokio::sync::oneshot::channel();
            let (work_tx, work) = tokio::sync::oneshot::channel();
            let (release_tx, release) = tokio::sync::oneshot::channel();
            let saved = Arc::new(AtomicBool::new(false));
            let checkpoint = saved.clone();
            let task = tokio::spawn(async move {
                let mut entered_tx = Some(entered_tx);
                let mut release = Some(release);
                acquisition(
                    async {
                        work.await.unwrap();
                        Ok(42)
                    },
                    false,
                    || {
                        let entered_tx = entered_tx.take().unwrap();
                        let release = release.take().unwrap();
                        let checkpoint = checkpoint.clone();
                        async move {
                            entered_tx.send(()).unwrap();
                            release.await.unwrap();
                            checkpoint.store(true, Ordering::Release);
                            Ok(())
                        }
                    },
                    std::future::pending(),
                    std::future::pending(),
                    &cancelled,
                )
                .await
            });
            entered.await.unwrap();
            work_tx.send(()).unwrap();
            if sign_out {
                request.store(true, Ordering::Release);
            }
            tokio::task::yield_now().await;
            assert!(
                !task.is_finished(),
                "finishing a download must not discard an in-flight token rotation"
            );
            release_tx.send(()).unwrap();
            let result = task.await.unwrap();
            if sign_out {
                assert_eq!(result.unwrap_err(), "worker_setup_cancelled");
            } else {
                assert_eq!(result.unwrap(), 42);
            }
            assert!(saved.load(Ordering::Acquire));
        }
    }
    #[tokio::test]
    async fn interrupted_http_acquisition_never_publishes_partial_weights() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-acquire-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("model.onnx");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/model", listener.local_addr().unwrap());
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let (stop_tx, stop) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nwei")
                .unwrap();
            started_tx.send(()).unwrap();
            let _ = stop.recv_timeout(Duration::from_secs(10));
        });
        let client = crate::transport::client().unwrap();
        let cancel = AtomicBool::new(false);
        let result = acquisition(
            crate::model_cache::acquire_file(
                &client,
                &url,
                &path,
                7,
                "0000000000000000000000000000000000000000000000000000000000000000",
                &cancel,
            ),
            false,
            || async { Ok(()) },
            async {
                started.await.unwrap();
                let samples = std::sync::atomic::AtomicUsize::new(0);
                download_network_loss(|| {
                    let unmetered = samples.fetch_add(1, Ordering::AcqRel) == 0;
                    async move { Some(unmetered) }
                })
                .await;
                assert_eq!(samples.load(Ordering::Acquire), 2);
            },
            std::future::pending(),
            &cancel,
        )
        .await;
        let _ = stop_tx.send(());
        server.join().unwrap();
        let files: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(result.unwrap_err(), "model_download_permission_required");
        // FD-39: the partial is kept for a Range resume; it is never published unverified.
        assert_eq!(
            files,
            [format!(".download-{}", "0".repeat(64)).as_str()],
            "interrupted model must leave only its resumable partial"
        );
    }
    #[tokio::test]
    async fn explicit_download_permission_does_not_bypass_worker_revocation() {
        let result: Result<(), String> = acquisition(
            std::future::pending(),
            true,
            || async { Err("worker_session_revoked".into()) },
            async {},
            std::future::pending(),
            &AtomicBool::new(false),
        )
        .await;
        assert_eq!(result.unwrap_err(), "worker_session_revoked");
        assert_eq!(
            acquisition(
                async { Ok(42) },
                true,
                || async { Ok(()) },
                async {},
                std::future::pending(),
                &AtomicBool::new(false)
            )
            .await
            .unwrap(),
            42
        );
    }
    #[tokio::test]
    async fn verified_cached_weights_do_not_require_network_permission() {
        use sha2::{Digest, Sha256};
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-offline-cache-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("model.onnx");
        std::fs::write(&path, b"weights").unwrap();
        let hash = format!("{:x}", Sha256::digest(b"weights"));
        let cancel = AtomicBool::new(false);
        let client = crate::transport::client().unwrap();
        let result = acquisition(
            crate::model_cache::acquire_file(
                &client,
                "http://127.0.0.1:1",
                &path,
                7,
                &hash,
                &cancel,
            ),
            false,
            || async { Ok(()) },
            async {},
            std::future::pending(),
            &cancel,
        )
        .await;
        std::fs::remove_dir_all(root).unwrap();
        result.unwrap();
    }
    #[tokio::test]
    async fn automatic_download_waits_for_permission_on_unknown_or_metered_network() {
        for state in [None, Some(false)] {
            tokio::time::timeout(
                Duration::from_secs(1),
                download_network_loss(|| async { state }),
            )
            .await
            .unwrap();
        }
    }
    #[tokio::test]
    async fn interrupted_preparation_is_joined_before_returning_owned_runtime() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cleaned = Arc::new(AtomicBool::new(false));
        let proof = cleaned.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (owned, reason) = monitored_preparation(
            move |stop| {
                tx.send(()).unwrap();
                while !stop.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                proof.store(true, Ordering::Release);
                42
            },
            async {
                rx.await.unwrap();
                "resource_on_battery".into()
            },
            || async { Ok(()) },
            &cancelled,
        )
        .await
        .unwrap();
        assert_eq!(owned, 42);
        assert_eq!(reason.as_deref(), Some("resource_on_battery"));
        assert!(cleaned.load(Ordering::Acquire));
    }
    #[tokio::test]
    async fn sign_out_joins_preparation_even_when_the_monitor_is_waiting() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let request = cancelled.clone();
        let cleaned = Arc::new(AtomicBool::new(false));
        let proof = cleaned.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let trigger = tokio::spawn(async move {
            rx.await.unwrap();
            request.store(true, Ordering::Release);
        });
        let (_, reason) = monitored_preparation(
            move |stop| {
                tx.send(()).unwrap();
                while !stop.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                proof.store(true, Ordering::Release);
            },
            std::future::pending(),
            || async { Ok(()) },
            &cancelled,
        )
        .await
        .unwrap();
        trigger.await.unwrap();
        assert_eq!(reason.as_deref(), Some("worker_setup_cancelled"));
        assert!(cleaned.load(Ordering::Acquire));
    }
    #[tokio::test]
    async fn preparation_maintenance_failure_interrupts_work() {
        assert_eq!(
            maintained::<(), _>(
                std::future::pending(),
                std::future::pending(),
                || async { Err("worker_session_revoked".into()) },
                &AtomicBool::new(false)
            )
            .await
            .unwrap_err(),
            "worker_session_revoked"
        );
    }
    #[tokio::test]
    async fn resource_refusal_prevents_work_and_remains_cancellable() {
        let on_battery = || crate::resource_policy::Snapshot {
            external_power: Some(false),
            unmetered: Some(true),
            available_memory: Some(32 * 1024 * 1024 * 1024),
        };
        let setup = WorkerSetup::default();
        let touched = Arc::new(AtomicBool::new(false));
        let proof = touched.clone();
        let renewals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let renewed = renewals.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |status| {
                    let _ = tx.send(status);
                }),
                move |progress| async move {
                    wait_for_capacity_with(
                        &progress,
                        || async {
                            renewed.fetch_add(1, Ordering::AcqRel);
                            Ok(())
                        },
                        on_battery,
                    )
                    .await?;
                    proof.store(true, Ordering::Release);
                    Ok(())
                },
            )
            .await;
        let status = tokio::time::timeout(Duration::from_secs(7), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "paused");
        assert_eq!(status.code.as_deref(), Some("on_battery"));
        setup.stop().await;
        assert!(!touched.load(Ordering::Acquire));
        assert!(renewals.load(Ordering::Acquire) > 0);
        assert_eq!(setup.status(), SetupStatus::default());

        // FD-95: transient low/unknown free RAM NEVER blocks or pauses wait_for_capacity.
        for sample in [
            (|| crate::resource_policy::Snapshot {
                external_power: Some(true),
                unmetered: Some(true),
                available_memory: Some(0),
            }) as fn() -> crate::resource_policy::Snapshot,
            (|| crate::resource_policy::Snapshot {
                external_power: Some(true),
                unmetered: Some(true),
                available_memory: None,
            }) as fn() -> crate::resource_policy::Snapshot,
        ] {
            let progress = quiet();
            let result = wait_for_capacity_with(&progress, || async { Ok(()) }, sample).await;
            assert_eq!(result, Ok(()));
            assert_ne!(progress.status.lock().unwrap().state, "paused");
        }
    }
    #[test]
    fn the_ai_runtime_floor_is_the_declared_one_and_only_an_older_macos_is_refused() {
        let declared: serde_json::Value = serde_json::from_str(MACOS_MINIMUMS).unwrap();
        let floor = ai_runtime_macos_floor().expect("aiRuntime is declared as major.minor");
        assert_eq!(
            format!("{}.{}", floor.0, floor.1),
            declared["aiRuntime"].as_str().unwrap()
        );
        assert!(floor > os_version(declared["app"].as_str().unwrap()).unwrap());
        assert_eq!(os_version("15.6.1"), Some((15, 6)));
        assert_eq!(os_version("26\n"), Some((26, 0)));
        assert_eq!(os_version("fifteen"), None);
        let refused = Err("runtime_os_unsupported".to_string());
        assert_eq!(
            runtime_os_supported("macos", Some((floor.0 - 1, 9)), Some(floor)),
            refused
        );
        assert_eq!(
            runtime_os_supported("macos", Some((11, 0)), Some(floor)),
            refused
        );
        assert_eq!(
            runtime_os_supported("macos", Some(floor), Some(floor)),
            Ok(())
        );
        assert_eq!(
            runtime_os_supported("macos", Some((floor.0 + 1, 0)), Some(floor)),
            Ok(())
        );
        // FD-64: on macOS a version or a floor that could not be read is not known to be
        // supported, so setup stops with its own code instead of installing on a guess.
        let unknown = Err("runtime_os_unknown".to_string());
        assert_eq!(runtime_os_supported("macos", None, Some(floor)), unknown);
        assert_eq!(runtime_os_supported("macos", Some((26, 0)), None), unknown);
        assert_eq!(runtime_os_supported("macos", None, None), unknown);
        // Other systems have no such floor, whatever is or is not read there.
        for os in ["windows", "linux"] {
            assert_eq!(runtime_os_supported(os, None, Some(floor)), Ok(()));
            assert_eq!(runtime_os_supported(os, None, None), Ok(()));
            assert_eq!(runtime_os_supported(os, Some((11, 0)), Some(floor)), Ok(()));
        }
        // The Mac this suite runs on is read and decided, never unknown.
        #[cfg(target_os = "macos")]
        assert_ne!(
            runtime_os_supported("macos", running_macos(), ai_runtime_macos_floor()),
            unknown
        );
        assert!(!retryable("runtime_os_unknown"));
        #[cfg(target_os = "macos")]
        assert!(running_macos().is_some_and(|version| version >= (11, 0)));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(running_macos(), None);
        // It stops for the person: the worker never retries it by itself.
        assert!(!retryable("runtime_os_unsupported"));
    }
    #[tokio::test]
    async fn an_older_macos_stops_ai_setup_before_anything_is_created_or_started() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-setup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let data = root.join("app");
        let status = Arc::new(Mutex::new(SetupStatus::default()));
        let progress = Progress {
            user_paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: status.clone(),
            notify: Arc::new(|_| {}),
        };
        let saved = SavedConnection {
            server: "https://127.0.0.1:1".into(),
            server_id: "test".into(),
            account_id: uuid::Uuid::new_v4().to_string(),
            name: "Test".into(),
            token: "synthetic".into(),
            device_name: "Test".into(),
            mode: "client-worker".into(),
            device_id: Some(uuid::Uuid::new_v4().to_string()),
            network: None,
            signed_in_at: None,
        };
        // An older macOS, and (FD-64) one whose version could not be read.
        for (running, code) in [
            (Some((11, 0)), "runtime_os_unsupported"),
            (None, "runtime_os_unknown"),
        ] {
            let result = prepare_on(
                runtime_os_supported("macos", running, ai_runtime_macos_floor()),
                saved.clone(),
                SetupPaths {
                    data: data.clone(),
                    bundle: root.join("absent"),
                    app_version: "test".into(),
                },
                true,
                progress.clone(),
            )
            .await;
            assert_eq!(result.unwrap_err(), code);
            assert!(!data.exists(), "nothing is prepared on such a macOS");
            assert_eq!(*status.lock().unwrap(), SetupStatus::default());
        }
        std::fs::remove_dir_all(&root).unwrap();
        // The worker reports it as a state that waits for the person, with its own code.
        let setup = WorkerSetup::default();
        setup
            .start_work(Arc::new(|_| {}), |_| async {
                Err("runtime_os_unsupported".into())
            })
            .await;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while setup.status().code.is_none() {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = setup.status();
        assert_eq!(status.state, "setup-needs-attention");
        assert_eq!(status.code.as_deref(), Some("runtime_os_unsupported"));
    }
    #[test]
    fn a_pause_during_qualification_or_timing_is_waited_out_and_never_decides_the_provider() {
        // Nothing stopped it: the measurement stands.
        assert_eq!(interruption(false, None), None);
        // Battery, memory or sleep: pause with that reason and qualify again.
        for reason in [
            "on_battery",
            "memory_low",
            "system_resumed",
            "status_unavailable",
        ] {
            assert_eq!(
                interruption(false, Some(format!("resource_{reason}"))),
                Some(Ok(reason.to_owned()))
            );
        }
        // The computer slept, whether or not the watcher saw it first.
        assert_eq!(interruption(true, None), Some(Ok("system_resumed".into())));
        assert_eq!(
            interruption(true, Some("resource_on_battery".into())),
            Some(Ok("system_resumed".into()))
        );
        // Anything else (the session could not be kept current) ends the preparation with its
        // own code, which the worker reconnects after where it can.
        assert_eq!(
            interruption(false, Some("worker_request_interrupted".into())),
            Some(Err("worker_request_interrupted".into()))
        );
        // The timing uses it: an interrupted measurement is no longer "speed unknown".
        let source = include_str!("worker_setup.rs");
        let production = &source[..source.find("mod tests {").unwrap()];
        let timing = &production[production.find("if plan.unmeasured(workload)").unwrap()..];
        let settled = timing.find("plan.measured(workload").unwrap();
        assert!(timing[..settled].contains("interruption("));
        assert!(timing[..settled].contains("continue 'qualification"));
    }
    #[tokio::test]
    async fn retry_setup_forgets_remembered_provider_failures_and_an_ordinary_start_keeps_them() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-setup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let record = root.join("provider-failures.json");
        let saved = SavedConnection {
            server: "https://127.0.0.1:1".into(),
            server_id: "test".into(),
            account_id: uuid::Uuid::new_v4().to_string(),
            name: "Test".into(),
            token: "synthetic".into(),
            device_name: "Test".into(),
            mode: "client-worker".into(),
            device_id: Some(uuid::Uuid::new_v4().to_string()),
            network: None,
            signed_in_at: None,
        };
        let paths = SetupPaths {
            data: root.clone(),
            bundle: root.join("absent"),
            app_version: "test".into(),
        };
        let setup = WorkerSetup::default();
        // The worker starting by itself keeps what it remembered.
        std::fs::write(&record, b"{}").unwrap();
        setup
            .start(saved.clone(), paths.clone(), false, Arc::new(|_| {}))
            .await;
        setup.stop().await;
        assert!(record.exists());
        // Parked, waiting for the person: Retry Setup forgets it before anything else runs.
        setup.status.lock().unwrap().state = "setup-needs-attention".into();
        setup.start(saved, paths, false, Arc::new(|_| {})).await;
        let forgotten = !record.exists();
        setup.stop().await;
        std::fs::remove_dir_all(&root).unwrap();
        assert!(forgotten);
    }
    #[tokio::test]
    async fn fresh_nested_app_directory_reports_missing_pack_without_touching_server_credentials() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-setup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let data = root.join("new-parent/app");
        let progress = Progress {
            user_paused: Arc::new(AtomicBool::new(false)),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::new(Mutex::new(SetupStatus::default())),
            notify: Arc::new(|_| {}),
        };
        let saved = SavedConnection {
            server: "https://127.0.0.1:1".into(),
            server_id: "test".into(),
            account_id: uuid::Uuid::new_v4().to_string(),
            name: "Test".into(),
            token: "synthetic".into(),
            device_name: "Test".into(),
            mode: "client-worker".into(),
            device_id: Some(uuid::Uuid::new_v4().to_string()),
            network: None,
            signed_in_at: None,
        };
        // Not the macOS this suite happens to run on: an older one is refused before the pack.
        let result = prepare_on(
            Ok(()),
            saved,
            SetupPaths {
                data: data.clone(),
                bundle: root.join("absent"),
                app_version: "test".into(),
            },
            false,
            progress,
        )
        .await;
        let active = data.join("runtimes/active.json").exists();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(result.unwrap_err(), "runtime_pack_unavailable");
        assert!(!active);
    }
    #[tokio::test]
    async fn sign_out_waits_for_preparation_cleanup_and_prevents_late_status() {
        let setup = WorkerSetup::default();
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let cleaned = Arc::new(AtomicBool::new(false));
        let proof = cleaned.clone();
        setup
            .start_work(Arc::new(|_| {}), move |progress| async move {
                progress.set("downloading-models", None);
                started_tx.send(()).unwrap();
                while !progress.cancelled.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                proof.store(true, Ordering::Release);
                progress.set("qualified", None);
                Ok(())
            })
            .await;
        tokio::time::timeout(Duration::from_secs(2), started)
            .await
            .expect("setup did not start")
            .unwrap();
        assert_eq!(setup.status().state, "downloading-models");
        setup.stop().await;
        assert!(cleaned.load(Ordering::Acquire));
        assert_eq!(setup.status(), SetupStatus::default());
    }
    #[tokio::test]
    async fn failed_preparation_is_visible_without_claiming_processing() {
        let setup = WorkerSetup::default();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |status| {
                    let _ = tx.send(status);
                }),
                |_| async { Err("runtime_pack_unavailable".into()) },
            )
            .await;
        let status = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "setup-needs-attention");
        assert_eq!(status.code.as_deref(), Some("runtime_pack_unavailable"));
        setup.stop().await;
    }
    #[tokio::test]
    async fn the_no_work_recheck_waits_out_pauses_and_stops_on_cancel() {
        let progress = Progress {
            user_paused: Arc::new(AtomicBool::new(true)),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::new(Mutex::new(SetupStatus::default())),
            notify: Arc::new(|_| {}),
        };
        // Paused: the recheck holds past its period until resumed.
        let held = tokio::time::timeout(
            Duration::from_millis(600),
            recheck_after(&progress, Duration::ZERO),
        )
        .await;
        assert!(held.is_err());
        progress.user_paused.store(false, Ordering::Release);
        assert!(recheck_after(&progress, Duration::ZERO).await.is_ok());
        progress.cancelled.store(true, Ordering::Release);
        assert_eq!(
            recheck_after(&progress, Duration::from_secs(60)).await,
            Err("worker_setup_cancelled".into())
        );
    }
    #[test]
    fn an_updated_app_replaces_the_active_runtime_but_a_downgrade_does_not() {
        use sha2::{Digest, Sha256};
        let active = br#"{"epoch":6,"sourceRevision":"old"}"#;
        let active_sha = format!("{:x}", Sha256::digest(active));
        assert!(!bundle_supersedes(&active_sha, 6, active));
        assert!(bundle_supersedes(&active_sha, 6, br#"{"epoch":7}"#));
        // Same epoch, new bytes: the bundled runtime is installed.
        assert!(bundle_supersedes(
            &active_sha,
            6,
            br#"{"epoch":6,"sourceRevision":"new"}"#
        ));
        assert!(!bundle_supersedes(&active_sha, 6, br#"{"epoch":5}"#));
        assert!(bundle_supersedes(&active_sha, 6, b"not json"));
    }
    #[tokio::test]
    async fn no_eligible_workloads_is_reported_as_server_configuration() {
        let setup = WorkerSetup::default();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |status| {
                    let _ = tx.send(status);
                }),
                |_| async { Err("worker_no_eligible_workloads".into()) },
            )
            .await;
        let status = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "no-eligible-work");
        setup.stop().await;

        // Offered work that failed to qualify here stays a retryable setup fault.
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |status| {
                    let _ = tx.send(status);
                }),
                |_| async { Err("worker_no_qualified_workloads".into()) },
            )
            .await;
        let status = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.state, "setup-needs-attention");
        setup.stop().await;
    }

    // ---- FD-38: the worker against a server that fences sessions, changes policy and refuses tasks.
    use crate::ml_transport::{
        household_tests::{Device, FakeServer},
        WorkerTransport,
    };
    use crate::native_predictor::{step_with, Step};
    use std::sync::atomic::AtomicUsize;
    type SavedSession = tokio::sync::Mutex<Option<WorkerTransport>>;

    fn quiet() -> Progress {
        Progress {
            user_paused: Arc::default(),
            cancelled: Arc::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
            status: Arc::default(),
            notify: Arc::new(|_| {}),
        }
    }
    /// What `prepare` does once the runtime is ready, with the local model replaced: use the saved
    /// session or issue a new one, qualify under it, then claim and work until `done`.
    async fn work(
        server: &FakeServer,
        device: &Device,
        saved: &SavedSession,
        refresh: bool,
        predicting: &dyn Fn(),
        done: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let mut saved = saved.lock().await;
        if refresh || saved.is_none() {
            *saved = Some(server.session(device).await?);
        }
        let worker = saved.as_ref().unwrap();
        let qualification = server.qualification(worker).await;
        let (_sender, mut cancel) = tokio::sync::watch::channel(false);
        let mut failures = TaskFailures::default();
        while !done() {
            let step = step_with(worker, &[&qualification], &mut cancel, |_| async {
                predicting();
                Ok(serde_json::json!({}))
            })
            .await?;
            match step {
                Step::Completed => failures.completed(),
                Step::Dropped(_) | Step::Busy(_) => drop(failures.dropped()),
                Step::Idle => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        Ok(())
    }
    /// The supervised worker for one device; returns its outcome and each attempt's `refresh`.
    async fn run(
        server: &FakeServer,
        device: &Device,
        saved: &SavedSession,
        fresh: bool,
        predicting: &dyn Fn(),
        done: &dyn Fn() -> bool,
    ) -> (Result<(), String>, Vec<bool>) {
        let refreshes = Mutex::new(Vec::new());
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            supervise(
                &quiet(),
                fresh,
                |refresh| {
                    refreshes.lock().unwrap().push(refresh);
                    work(server, device, saved, refresh, predicting, done)
                },
                || async { None },
                ROUTE_POLL,
            ),
        )
        .await
        .expect("the worker stalled");
        (result, refreshes.into_inner().unwrap())
    }

    #[tokio::test]
    async fn a_session_fenced_in_the_middle_of_a_task_is_reissued_and_work_continues() {
        let server = FakeServer::start();
        let device = server.enrol();
        let saved = SavedSession::default();
        server.queue(&device, 3);
        let predictions = AtomicUsize::new(0);
        let (result, refreshes) = run(
            &server,
            &device,
            &saved,
            false,
            // The administrator changes this computer's household setting during its second task.
            &|| {
                if predictions.fetch_add(1, Ordering::AcqRel) == 1 {
                    server.toggle_household(&device);
                }
            },
            &|| server.completed(&device) == 2,
        )
        .await;
        assert_eq!(result, Ok(()));
        assert_eq!(refreshes, [false, true]);
        assert_eq!(server.sessions_issued(&device), 2);
        // The fenced task's result never passed the door and no failure was reported for it.
        assert_eq!(server.reports(&device), ["result", "result"]);
    }

    #[tokio::test]
    async fn a_household_change_on_one_computer_does_not_stop_another() {
        let server = FakeServer::start();
        let (a, b) = (server.enrol(), server.enrol());
        let (saved_a, saved_b) = (SavedSession::default(), SavedSession::default());
        for (device, saved) in [(&a, &saved_a), (&b, &saved_b)] {
            server.queue(device, 1);
            let done = || server.completed(device) == 1;
            let (result, refreshes) = run(&server, device, saved, false, &|| {}, &done).await;
            assert_eq!((result, refreshes), (Ok(()), vec![false]));
        }

        // The administrator toggles A while B is in the middle of a task.
        server.queue(&b, 2);
        let predictions = AtomicUsize::new(0);
        let (result, refreshes) = run(
            &server,
            &b,
            &saved_b,
            false,
            &|| {
                if predictions.fetch_add(1, Ordering::AcqRel) == 0 {
                    server.toggle_household(&a);
                }
            },
            &|| server.completed(&b) == 2,
        )
        .await;
        // B's task lost the policy revision it ran under: the server refused that result, B
        // reported no failure for it, refreshed its authority and finished the next task.
        assert_eq!(result, Ok(()));
        assert_eq!(refreshes, [false, true]);
        assert_eq!(server.reports(&b), ["result", "result", "result"]);

        // A itself was fenced: its saved session is refused, a new one is issued and it carries on.
        server.queue(&a, 1);
        let done = || server.completed(&a) == 2;
        let (result, refreshes) = run(&server, &a, &saved_a, false, &|| {}, &done).await;
        assert_eq!((result, refreshes), (Ok(()), vec![false, true]));
        assert_eq!(server.sessions_issued(&a), 2);
    }

    #[tokio::test]
    async fn a_failed_or_refused_task_is_dropped_and_the_next_one_is_claimed() {
        let server = FakeServer::start();
        let device = server.enrol();
        let saved = SavedSession::default();
        server.queue(&device, 3);
        // The first task's input fails on the server; the second's result is refused (cancelled job).
        server.respond_next(&device, "/input", 500, serde_json::json!({}));
        server.respond_next(
            &device,
            "/result",
            200,
            serde_json::json!({"accepted":false}),
        );
        let done = || server.completed(&device) == 1;
        let (result, refreshes) = run(&server, &device, &saved, false, &|| {}, &done).await;
        assert_eq!(result, Ok(()));
        // No reconnect and no new session: the same association claimed the third task.
        assert_eq!(refreshes, [false]);
        assert_eq!(server.sessions_issued(&device), 1);
        // The held lease was failed back to the server; the refused one heard nothing more.
        assert_eq!(server.reports(&device), ["fail", "result"]);
    }

    #[tokio::test]
    async fn failed_tasks_in_a_row_slow_the_claims_down_and_never_stop_the_worker() {
        let mut failures = TaskFailures::default();
        for round in 1..=3 * TASK_FAILURE_LIMIT {
            let (delay, show) = failures.dropped();
            assert!(delay >= Duration::from_secs(1) && delay <= Duration::from_secs(64));
            // From the limit on, the reason is shown while waiting.
            assert_eq!(show, round >= TASK_FAILURE_LIMIT);
        }
        failures.completed();
        assert!(!failures.dropped().1);

        // Six refused results in a row: each is a different task, and the seventh is done.
        let server = FakeServer::start();
        let device = server.enrol();
        let saved = SavedSession::default();
        server.queue(&device, 7);
        for _ in 0..6 {
            server.respond_next(
                &device,
                "/result",
                200,
                serde_json::json!({"accepted":false}),
            );
        }
        let done = || server.completed(&device) == 1;
        let (result, refreshes) = run(&server, &device, &saved, false, &|| {}, &done).await;
        assert_eq!(result, Ok(()));
        assert_eq!(refreshes, [false]);
    }

    #[tokio::test]
    async fn a_failing_server_and_an_unknown_refusal_of_one_task_never_stop_the_worker() {
        // 500 is a server in trouble, like 503: retried, whatever it is asked.
        for code in ["server_http_500", "server_http_503", "server_http_520"] {
            assert!(retryable(code), "{code}");
        }
        for code in ["worker_challenge_busy", "worker_qualification_restart"] {
            assert!(retryable(code), "{code}");
        }
        assert!(!retryable("server_http_400"));

        let server = FakeServer::start();
        let device = server.enrol();
        let saved = SavedSession::default();
        server.queue(&device, 2);
        // The claim fails six times over, then a task's input is refused with a status this app
        // has never heard of, then the next task is done: same session throughout.
        for _ in 0..6 {
            server.respond_next(&device, "/claim", 500, serde_json::json!({}));
        }
        server.respond_next(
            &device,
            "/input",
            418,
            serde_json::json!({"message":"teapot"}),
        );
        let done = || server.completed(&device) == 1;
        let (result, refreshes) = run(&server, &device, &saved, false, &|| {}, &done).await;
        assert_eq!(result, Ok(()));
        assert_eq!(refreshes, [false]);
        assert_eq!(server.sessions_issued(&device), 1);
        // The refused task was handed back; the other was done.
        assert_eq!(server.reports(&device), ["fail", "result"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_that_keeps_dying_stops_the_worker_instead_of_being_set_up_for_ever() {
        for error in ["runtime_process_stopped", "runtime_prediction_interrupted"] {
            let progress = quiet();
            let attempts = AtomicUsize::new(0);
            let result = reconnect(&progress, false, |refresh| {
                attempts.fetch_add(1, Ordering::AcqRel);
                // The session is not at fault: no new one is asked for.
                assert!(!refresh);
                // As the real setup: "working" is announced before the runtime has served.
                progress.set("working", None);
                async move { Err(error.into()) }
            })
            .await;
            assert_eq!(result, Err("runtime_crash_loop".into()), "{error}");
            assert_eq!(attempts.load(Ordering::Acquire), CRASH_LIMIT as usize);
        }
        // A task finished since the last crash: the run of crashes starts again from one.
        let progress = quiet();
        let attempts = AtomicUsize::new(0);
        let result = reconnect(&progress, false, |_| {
            if attempts.fetch_add(1, Ordering::AcqRel) == 2 {
                progress.completed(None);
            }
            async { Err("runtime_process_stopped".into()) }
        })
        .await;
        assert_eq!(result, Err("runtime_crash_loop".into()));
        assert_eq!(attempts.load(Ordering::Acquire), 5);
    }

    #[tokio::test]
    async fn a_model_change_on_the_server_sets_up_again_at_once_with_the_same_session() {
        let progress = quiet();
        let refreshes = Mutex::new(Vec::new());
        let started = std::time::Instant::now();
        reconnect(&progress, false, |refresh| {
            let mut seen = refreshes.lock().unwrap();
            seen.push(refresh);
            let first = seen.len() == 1;
            async move {
                if first {
                    Err("worker_models_changed".into())
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(*refreshes.lock().unwrap(), [false, false]);
        // No backoff, and nothing shown as a fault.
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(progress.status.lock().unwrap().state, "");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_of_every_task_by_the_server_is_waited_out_and_offered_again() {
        // The search model is being changed on the server: minutes, not a stop.
        assert_eq!(
            refused_task_retry("workload_desktop_clip_index_changed"),
            Duration::from_secs(120)
        );
        assert_eq!(
            refused_task_retry("desktop_clip_index_dimensions"),
            Duration::from_secs(120)
        );
        assert_eq!(
            refused_task_retry("workload_desktop_clip_index_incompatible"),
            Duration::from_secs(1800)
        );
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let seen = statuses.clone();
        let progress = Progress {
            notify: Arc::new(move |status: SetupStatus| {
                seen.lock().unwrap().push((status.state, status.code))
            }),
            ..quiet()
        };
        let attempts = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        let result = supervise(
            &progress,
            false,
            |_| {
                let first = attempts.fetch_add(1, Ordering::AcqRel) == 0;
                async move {
                    if first {
                        // What `first_failure` reports when the only task was refused.
                        Err("desktop_clip_index_changed".into())
                    } else {
                        Ok(())
                    }
                }
            },
            || async { None },
            ROUTE_POLL,
        )
        .await;
        assert_eq!(result, Ok(()));
        assert_eq!(attempts.load(Ordering::Acquire), 2);
        assert!(started.elapsed() >= Duration::from_secs(120));
        assert_eq!(
            *statuses.lock().unwrap(),
            [(
                "paused".to_owned(),
                Some("desktop_clip_index_changed".to_owned())
            )]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_that_never_answers_or_a_server_that_keeps_failing_is_backed_off() {
        // The runtime starts and never becomes healthy: counted like a crash, then stopped.
        let progress = quiet();
        let attempts = AtomicUsize::new(0);
        let result = reconnect(&progress, false, |refresh| {
            attempts.fetch_add(1, Ordering::AcqRel);
            assert!(!refresh);
            progress.set("working", None);
            async { Err("runtime_not_ready".into()) }
        })
        .await;
        assert_eq!(result, Err("runtime_crash_loop".into()));
        assert_eq!(attempts.load(Ordering::Acquire), CRASH_LIMIT as usize);

        // "working" is announced before the server has answered anything: it does not make the
        // next wait short again. Five failures in a row wait 1-2, 2-4, 4-8, 8-16 and 16-32 s.
        let progress = quiet();
        let attempts = AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        reconnect(&progress, false, |_| {
            let failing = attempts.fetch_add(1, Ordering::AcqRel) < 5;
            progress.set("working", None);
            async move {
                match failing {
                    true => Err("server_http_503".into()),
                    false => Ok(()),
                }
            }
        })
        .await
        .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(31));
    }

    #[tokio::test(start_paused = true)]
    async fn a_finished_task_ends_the_run_of_crashes_and_a_crash_asks_for_no_new_session() {
        // Two crashes, then an attempt that finishes a task and loses the connection, then a
        // crash: that is one crash since the last finished task, not three.
        let progress = quiet();
        let attempts = AtomicUsize::new(0);
        let refreshes = Mutex::new(Vec::new());
        let result = reconnect(&progress, false, |refresh| {
            refreshes.lock().unwrap().push(refresh);
            let attempt = attempts.fetch_add(1, Ordering::AcqRel);
            if attempt == 2 {
                progress.completed(None);
            }
            async move {
                match attempt {
                    0 | 1 | 3 => Err("runtime_process_stopped".into()),
                    2 => Err("worker_request_interrupted".into()),
                    _ => Ok(()),
                }
            }
        })
        .await;
        assert_eq!(result, Ok(()));
        // The lost connection asks for a new session once; the crash after it does not ask again.
        assert_eq!(
            *refreshes.lock().unwrap(),
            [false, false, false, true, false]
        );
    }

    #[test]
    fn a_refusal_that_passes_by_itself_outranks_another_tasks_fault() {
        let status = |workload: &str, code: &str| WorkloadStatus {
            workload: workload.into(),
            state: "unavailable".into(),
            model_names: vec![],
            code: Some(code.into()),
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        // Smart search failed its check here; text recognition is only held back for five
        // minutes. Stopping over the first would never offer the second again.
        assert_eq!(
            first_failure(&[
                status("clip", "runtime_output_mismatch"),
                status("ocr", "workload_desktop_qualification_hold"),
            ]),
            "desktop_qualification_hold"
        );
        assert!(server_task_refusal("desktop_qualification_hold"));
        // Smart search is refused for 30 minutes and text recognition held for 5½: the wait
        // is the shorter one, whatever order the tasks come in.
        for order in [["clip", "ocr"], ["ocr", "clip"]] {
            let code = |task: &str| match task {
                "clip" => "workload_desktop_clip_index_incompatible",
                _ => "workload_desktop_qualification_hold",
            };
            assert_eq!(
                first_failure(&[
                    status(order[0], code(order[0])),
                    status(order[1], code(order[1]))
                ]),
                "desktop_qualification_hold"
            );
        }
    }

    #[tokio::test]
    async fn several_tasks_run_at_once_and_each_free_slot_is_refilled_at_once() {
        use crate::native_predictor::pool_with;
        let server = FakeServer::start();
        server.offer_concurrent_leases(3);
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 5);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let (running, most, started) = (
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        );
        let (slow_running, refilled) = (AtomicBool::new(false), AtomicBool::new(false));
        // The first task is held until both replacements have started; the second and third
        // are held until all three are at work.
        let (slow, quick) = (
            tokio::sync::Semaphore::new(0),
            tokio::sync::Semaphore::new(0),
        );
        let quals = [&qualification];
        let work = pool_with(&worker, &quals, &mut cancel, Some(3), |_| async {
            let now = running.fetch_add(1, Ordering::AcqRel) + 1;
            most.fetch_max(now, Ordering::AcqRel);
            match started.fetch_add(1, Ordering::AcqRel) {
                0 => {
                    slow_running.store(true, Ordering::Release);
                    slow.acquire().await.unwrap().forget();
                    slow_running.store(false, Ordering::Release);
                }
                order @ 1..=2 => {
                    if order == 2 {
                        quick.add_permits(2);
                    }
                    quick.acquire().await.unwrap().forget();
                }
                // A fourth and fifth task started while the slow one was still at work.
                order => {
                    if slow_running.load(Ordering::Acquire) {
                        refilled.store(true, Ordering::Release);
                    }
                    if order == 4 {
                        slow.add_permits(1);
                    }
                }
            }
            running.fetch_sub(1, Ordering::AcqRel);
            Ok(serde_json::json!({}))
        });
        let steps = tokio::time::timeout(Duration::from_secs(20), work)
            .await
            .expect("a free place was not refilled")
            .unwrap();
        // Room for three: never more than three at once, and all five done.
        assert_eq!(steps, [const { Step::Completed }; 5]);
        assert_eq!(most.load(Ordering::Acquire), 3);
        assert_eq!(server.completed(&device), 5);
        // The slow task did not hold the other slots up: they were refilled as they emptied.
        assert!(refilled.load(Ordering::Acquire));
        // The first claim waits for work; the ones made with tasks in hand do not hold the
        // line, and every one says how much room there is.
        let (slots, waits) = server.claims();
        assert_eq!(slots[..3], [3, 2, 1]);
        assert_eq!(waits[..3], [20_000, 0, 0]);
        assert!(
            waits[3..waits.len() - 1].iter().all(|wait| *wait == 0),
            "{waits:?}"
        );

        // One task the model refuses is that task's outcome only: the others are done.
        server.queue(&device, 2);
        let turn = AtomicUsize::new(0);
        let steps = pool_with(&worker, &[&qualification], &mut cancel, Some(3), |_| {
            let refused = turn.fetch_add(1, Ordering::AcqRel) == 0;
            async move {
                match refused {
                    true => Err("runtime_prediction_refused".into()),
                    false => Ok(serde_json::json!({})),
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(
            steps
                .iter()
                .filter(|step| **step == Step::Completed)
                .count(),
            1
        );
        assert_eq!(server.failures(), ["input-invalid"]);
        assert_eq!(server.completed(&device), 6);
    }

    #[tokio::test]
    async fn a_refused_input_keeps_the_runtime_and_the_next_claim_waits_out_the_backoff() {
        use crate::native_predictor::{run_pool, Pool, TaskStep};
        let server = FakeServer::start();
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 2);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let (stopped, predictions) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let dropped_at = std::sync::Mutex::new(None);
        let waited = std::sync::Mutex::new(None);
        let pool = Pool {
            slots: &|| None,
            keep_claiming: &|| true,
            abandon: &|| {
                stopped.fetch_add(1, Ordering::AcqRel);
            },
        };
        let mut reported = Vec::new();
        let on_step = |task: TaskStep| {
            if let Step::Dropped(_) = task.step {
                reported.push(task.reported);
                *dropped_at.lock().unwrap() = Some(std::time::Instant::now());
                return Some(Duration::from_millis(300));
            }
            Some(Duration::ZERO)
        };
        let predict = |_, _, _| async {
            if predictions.fetch_add(1, Ordering::AcqRel) == 0 {
                return Err("runtime_prediction_refused".to_string());
            }
            *waited.lock().unwrap() = dropped_at.lock().unwrap().map(|at| at.elapsed());
            Ok(serde_json::json!({}))
        };
        let quals = [&qualification];
        run_pool(
            &worker,
            &quals,
            &mut cancel,
            &pool,
            |_| {},
            on_step,
            predict,
        )
        .await
        .unwrap();
        // The model answered: its process is left serving, and the server acknowledged the report.
        assert_eq!(stopped.load(Ordering::Acquire), 0);
        assert_eq!(server.failures(), ["input-invalid"]);
        assert_eq!(reported, [true]);
        // The only task in hand was dropped: the pool held the next claim off itself.
        assert!(waited.lock().unwrap().unwrap() >= Duration::from_millis(300));
        assert_eq!(server.completed(&device), 1);
    }

    #[tokio::test]
    async fn a_claim_held_off_stays_held_off_when_the_runtime_must_be_loaded_again() {
        // The pool ended early (the runtime was stopped under the dropped task): what is left
        // of the pause is waited before the models are loaded and the next claim is made.
        let cancel = AtomicBool::new(false);
        let (start, pause) = (tokio::time::Instant::now(), Duration::from_millis(200));
        hold_off(Some(start + pause), &cancel).await.unwrap();
        assert!(start.elapsed() >= pause);
        // Nothing held off, or the pause already over: no wait.
        let again = tokio::time::Instant::now();
        hold_off(None, &cancel).await.unwrap();
        hold_off(Some(start), &cancel).await.unwrap();
        assert!(again.elapsed() < pause);
        // A stop ends the wait.
        cancel.store(true, Ordering::Release);
        let far = tokio::time::Instant::now() + Duration::from_secs(60);
        assert_eq!(
            hold_off(Some(far), &cancel).await,
            Err("worker_setup_cancelled".into())
        );
    }

    #[tokio::test]
    async fn a_lease_that_arrives_after_claiming_stopped_is_handed_straight_back() {
        use crate::native_predictor::{run_pool, Pool, TaskStep};
        let server = FakeServer::start();
        server.offer_concurrent_leases(2);
        // A slow link: a claim for more room is still on its way when the first task ends.
        server.slow_claims(Duration::from_millis(400));
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let pool = Pool {
            slots: &|| Some(2),
            keep_claiming: &|| true,
            abandon: &|| {},
        };
        let predictions = AtomicUsize::new(0);
        let predict = |_, _, _| async {
            predictions.fetch_add(1, Ordering::AcqRel);
            // The claim that waited for work, a claim for more room (nothing there), and now
            // a second one: it has reached the server, which is about to lease it a new task.
            while server.claims_received() < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            server.queue(&device, 1);
            // Ends without a word to the server, as a lease the server took back does.
            Err("worker_lease_lost".to_string())
        };
        // As the owner that must qualify again: no more claims.
        let on_step = |task: TaskStep| match task.step {
            Step::Dropped(_) => None,
            _ => Some(Duration::ZERO),
        };
        let quals = [&qualification];
        let work = run_pool(
            &worker,
            &quals,
            &mut cancel,
            &pool,
            |_| {},
            on_step,
            predict,
        );
        tokio::time::timeout(Duration::from_secs(20), work)
            .await
            .expect("the pool did not end")
            .unwrap();
        // The second task was leased by the claim already sent, and went straight back.
        assert_eq!(predictions.load(Ordering::Acquire), 1);
        assert_eq!(server.failures(), ["cancelled"]);
    }

    #[tokio::test]
    async fn a_lease_that_arrives_after_a_pause_is_handed_straight_back() {
        use crate::native_predictor::{run_pool, Pool};
        let server = FakeServer::start();
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        // Wanted when the claim is sent, paused by the time it is answered.
        let asked = AtomicUsize::new(0);
        let pool = Pool {
            slots: &|| None,
            keep_claiming: &|| asked.fetch_add(1, Ordering::AcqRel) == 0,
            abandon: &|| {},
        };
        let predictions = AtomicUsize::new(0);
        let predict = |_, _, _| async {
            predictions.fetch_add(1, Ordering::AcqRel);
            Ok(serde_json::json!({}))
        };
        let quals = [&qualification];
        let on_step = |_| Some(Duration::ZERO);
        run_pool(
            &worker,
            &quals,
            &mut cancel,
            &pool,
            |_| {},
            on_step,
            predict,
        )
        .await
        .unwrap();
        assert_eq!(predictions.load(Ordering::Acquire), 0);
        assert_eq!(server.failures(), ["cancelled"]);
        assert!(!server.handled().contains(&"input".to_string()));
    }

    #[tokio::test]
    async fn a_runtime_that_ends_under_several_tasks_is_reported_as_one_failure() {
        use crate::native_predictor::pool_with;
        let server = FakeServer::start();
        server.offer_concurrent_leases(3);
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 3);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let in_hand = AtomicUsize::new(0);
        let all_in_hand = tokio::sync::Notify::new();
        // The process ends with three tasks in hand: each prediction fails the same way.
        let result = pool_with(
            &worker,
            &[&qualification],
            &mut cancel,
            Some(3),
            |_| async {
                if in_hand.fetch_add(1, Ordering::AcqRel) == 2 {
                    all_in_hand.notify_waiters();
                } else {
                    all_in_hand.notified().await;
                }
                Err("runtime_process_stopped".into())
            },
        )
        .await;
        assert_eq!(result, Err("runtime_process_stopped".into()));
        // The server, which withdraws a model after three failed tasks in a row, hears of one
        // failure; the other two tasks go straight back in line.
        // The failure is told first: the server takes the hand-backs after it as part of it.
        assert_eq!(
            server.failures(),
            ["model-unavailable", "cancelled", "cancelled"]
        );
    }

    #[tokio::test]
    async fn a_stop_hands_back_every_lease_it_holds() {
        use crate::native_predictor::pool_with;
        let server = FakeServer::start();
        server.offer_concurrent_leases(3);
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 3);
        let (stop, mut cancel) = tokio::sync::watch::channel(false);
        let predicting = AtomicUsize::new(0);
        let all_running = tokio::sync::Notify::new();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            returning_lease(
                pool_with(
                    &worker,
                    &[&qualification],
                    &mut cancel,
                    Some(3),
                    |_| async {
                        if predicting.fetch_add(1, Ordering::AcqRel) == 2 {
                            all_running.notify_one();
                        }
                        std::future::pending::<Result<serde_json::Value, String>>().await
                    },
                ),
                async {
                    all_running.notified().await;
                    "worker_setup_cancelled".to_owned()
                },
                &stop,
                LEASE_RETURN,
            ),
        )
        .await
        .expect("the stop waited for the tasks");
        assert_eq!(result, Err("worker_setup_cancelled".into()));
        assert_eq!(server.failures(), ["cancelled", "cancelled", "cancelled"]);
    }

    #[tokio::test]
    async fn one_model_that_fails_to_download_does_not_hold_back_the_others() {
        let profile = |name: &str| {
            crate::model_catalogue::setup_profiles(
                name,
                "f2c451a6bf71ca3f3aec986e07f0852937268e2f",
                crate::provider_selection::CPU,
            )
            .unwrap()
            .remove(0)
        };
        let later = [profile("PP-OCRv5_mobile"), profile("buffalo_s")];
        let (bad, good) = (later[0].model_key(), later[1].model_key());
        let row = |name: &str| WorkloadStatus {
            workload: name.into(),
            state: "unavailable".into(),
            model_names: Vec::new(),
            code: Some("workload_model_downloading".into()),
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        let progress = quiet();
        progress.workloads(vec![row("ocr"), row("face")]);
        let failed = Mutex::new(std::collections::BTreeMap::new());
        let fetch = |profile: crate::model_catalogue::ApprovedProfile| async move {
            match profile.model_key().starts_with("ocr") {
                true => Err("model_download_hash_mismatch".to_owned()),
                false => Ok(()),
            }
        };
        // The second arrived: everything is set up again with it.
        assert!(fetch_later(&later, true, &progress, &failed, fetch).await);
        // Only the first is marked, with its own reason.
        assert_eq!(
            *failed.lock().unwrap(),
            [(bad.to_owned(), "model_download_hash_mismatch".to_owned())].into()
        );
        assert!(!failed.lock().unwrap().contains_key(good));
        let codes: Vec<_> = progress
            .status
            .lock()
            .unwrap()
            .workloads
            .iter()
            .map(|item| item.code.clone().unwrap())
            .collect();
        assert_eq!(
            codes,
            ["model_download_hash_mismatch", "workload_model_downloading"]
        );
        // Nothing arrived: nothing to set up again for.
        assert!(!fetch_later(&later[..1], true, &progress, &failed, fetch).await);
        // A stop ends it.
        progress.cancelled.store(true, Ordering::Release);
        assert!(!fetch_later(&later, true, &progress, &failed, fetch).await);
    }

    #[test]
    fn a_failing_count_of_waiting_work_still_lets_the_other_models_have_a_turn() {
        let failures = std::sync::atomic::AtomicU32::new(0);
        let failed = || Err("server_http_500".to_owned());
        let count = |count| Ok(std::collections::BTreeMap::from([("m".to_owned(), count)]));
        assert!(others_waiting(Err("server_http_404".into()), &failures));
        assert!(!others_waiting(failed(), &failures));
        assert!(!others_waiting(failed(), &failures));
        assert!(!others_waiting(count(0), &failures)); // an answer starts the count again
        assert!(others_waiting(count(1), &failures));
        // No counts at all: the server holds every one of them back, so nothing to load them for.
        assert!(!others_waiting(
            Ok(std::collections::BTreeMap::new()),
            &failures
        ));
        assert!(!others_waiting(failed(), &failures));
        assert!(!others_waiting(failed(), &failures));
        assert!(others_waiting(failed(), &failures));
    }

    #[test]
    fn a_description_model_the_graphics_card_cannot_run_is_taken_off_it_after_three_tasks() {
        let mut refusals = std::collections::BTreeMap::new();
        let refused = "runtime_prediction_refused";
        assert!(!llama_cannot_run(&mut refusals, "a", refused));
        // What the server or the network did says nothing about the card.
        assert!(!llama_cannot_run(&mut refusals, "a", "worker_lease_lost"));
        assert!(!llama_cannot_run(&mut refusals, "a", refused));
        assert!(!llama_cannot_run(&mut refusals, "b", refused));
        assert!(llama_cannot_run(&mut refusals, "a", refused));
        // One that has worked stays: the inputs are at fault.
        refusals.insert("b".into(), LLAMA_WORKS);
        assert!((0..9).all(|_| !llama_cannot_run(&mut refusals, "b", refused)));
    }

    #[test]
    fn an_idle_computer_stays_on_one_set_once_every_set_found_no_work() {
        // Three sets: each is tried once, quickly, and then the one loaded is kept a while.
        let tried: Vec<_> = (0..5).map(|idle| idle_claims(idle, 3)).collect();
        assert_eq!(tried, [3, 3, 3, 150, 150]);
    }

    #[test]
    fn models_that_do_not_fit_together_are_loaded_a_set_at_a_time() {
        const GB: u64 = 1024 * 1024 * 1024;
        let card = |need: u64| (true, need * GB, Some(12 * GB));
        let ram = |need: u64| (false, need * GB, Some(24 * GB));
        // Everything fits: one set, as before.
        assert_eq!(
            memory_waves(&[card(4), card(2), ram(8)], 4, None),
            vec![vec![0, 1, 2]]
        );
        // A 12 GB card: CLIP (4), faces (2) and 6 more fit beside each other, the 12 GB describer
        // alone. Work on the processor's memory is counted apart from work on the card.
        assert_eq!(
            memory_waves(&[card(12), card(4), card(2), card(6)], 0, None),
            vec![vec![0], vec![1, 2, 3]]
        );
        assert_eq!(
            memory_waves(&[card(12), ram(16), card(8)], 0, None),
            vec![vec![0, 1], vec![2]]
        );
        // As many as fit in each set: every change of set starts the runtime again.
        assert_eq!(
            memory_waves(&[card(4), card(4), card(4), card(4)], 0, None),
            vec![vec![0, 1, 2], vec![3]]
        );
        // A 32 GB Mac with nine kinds of work: three sets, each with memory left for four tasks
        // at once. The describer takes over half, so it is loaded alone.
        let mac = [4, 2, 2, 12, 8, 6, 3, 1, 2].map(|need| (false, need * GB, Some(22 * GB)));
        let sets = memory_waves(&mac, 4, None);
        assert_eq!(sets, vec![vec![0, 1, 2, 5, 7], vec![3], vec![4, 6, 8]]);
        for set in sets.iter().filter(|set| set.len() > 1) {
            let models: u64 = set.iter().map(|&at| mac[at].1).sum();
            let largest = set.iter().map(|&at| mac[at].1).max().unwrap();
            assert!(local_limit(true, 8, Some(22 * GB - models), largest).0 >= 4);
        }
        // One task at a time needs no such room: as many as fit.
        assert_eq!(
            memory_waves(&mac, 0, None),
            vec![vec![0, 1, 2, 3, 7], vec![4, 5, 6, 8]]
        );
        // Beside a Studio export (8 GB) the first of them is split, and each part fits.
        let export = (false, 8 * GB, Some(22 * GB));
        let first = [0, 1, 2, 5, 7].map(|at: usize| mac[at]);
        let smaller = memory_waves(&first, 4, Some(export));
        assert_eq!(smaller, vec![vec![0, 1, 2, 4], vec![3]]);
        for set in smaller {
            let mut needs: Vec<_> = set.iter().map(|&at| first[at]).collect();
            needs.push(export);
            assert!(fits_together(&needs));
        }
        // An unknown budget never holds work back.
        assert_eq!(
            memory_waves(&[(true, 40 * GB, None), ram(4)], 4, None),
            vec![vec![0, 1]]
        );
        // The next set is the next round from this one with work, so none waits forever.
        assert_eq!(next_wave(&[true, false, true], 0), 2);
        assert_eq!(next_wave(&[true, false, true], 2), 0);
        assert_eq!(next_wave(&[false, true, false], 1), 1);
        assert_eq!(next_wave(&[false, false, false], 1), 2);
    }
    #[test]
    fn a_set_that_fits_beside_an_export_goes_before_one_that_does_not() {
        // The one whose turn it is fits: it stays, with or without work.
        assert_eq!(wave_beside_export(&[true, true], &[false, true], 0), 0);
        // It does not fit: the next that fits and has work.
        assert_eq!(
            wave_beside_export(&[false, true, true], &[true, false, true], 0),
            2
        );
        assert_eq!(wave_beside_export(&[true, false], &[true, true], 1), 0);
        // None can run: its turn is kept until the export is over.
        assert_eq!(wave_beside_export(&[false, true], &[true, false], 0), 0);
        assert_eq!(wave_beside_export(&[false, false], &[true, true], 1), 1);
    }

    #[test]
    fn the_smaller_sets_take_turns_during_an_export_and_are_left_when_it_ends() {
        // Two ordinary sets, neither of which fits beside an export, and two smaller ones.
        let fits = [false, false, true, true];
        let next =
            |work: [bool; 4], current, exporting| next_set(&work, &fits, 2, current, exporting);
        assert_eq!(next([true; 4], 2, true), 3);
        assert_eq!(next([true; 4], 3, true), 2);
        // Only work that cannot be done beside the export: nothing is loaded again for it.
        assert_eq!(next([true, true, false, false], 3, true), 3);
        // The export is over: back to the ordinary sets, never the smaller ones.
        assert_eq!(next([false, true, true, true], 2, false), 1);
        assert_eq!(next([false; 4], 3, false), 0);
        // Nothing fits beside one: the ordinary turn goes on, and waits for the export's end.
        assert_eq!(next_set(&[true, true], &[false, false], 2, 0, true), 1);
    }

    #[test]
    fn the_number_of_tasks_at_once_follows_the_server_and_this_computers_limits() {
        const GB: u64 = 1024 * 1024 * 1024;
        // The processor: one task, or two with eight cores, memory allowing.
        assert_eq!(local_limit(false, 4, Some(30 * GB), 2 * GB).0, 1);
        assert_eq!(local_limit(false, 8, Some(30 * GB), 2 * GB).0, 2);
        assert_eq!(local_limit(false, 16, Some(30 * GB), 2 * GB).0, 2);
        // A graphics card or neural engine: up to eight, by the memory that is free beside
        // the models (2 GB of models: half a gigabyte of working memory for each task).
        assert_eq!(local_limit(true, 8, Some(30 * GB), 2 * GB).0, 8);
        assert_eq!(local_limit(true, 8, Some(GB), 2 * GB).0, 2);
        assert_eq!(local_limit(true, 8, Some(0), 2 * GB).0, 1);
        // Free memory that can't be read is one task.
        assert_eq!(local_limit(true, 8, None, 2 * GB).0, 1);

        let inventory = serde_json::json!({"workloads":[
            {"workload":"clip","state":"eligible","concurrency":4},
            {"workload":"face","state":"eligible","concurrency":2},
            {"workload":"ocr","state":"eligible"},
            {"workload":"enrichment","state":"unsupported","concurrency":900},
        ]});
        let limits = inventory_concurrency(&inventory);
        assert_eq!(limits["clip"], 4);
        // A reply that does not say (an older server) is one; a nonsense number is capped.
        // FD-31: enrichment's limit is kept under the key name of the work a desktop does.
        assert_eq!((limits["ocr"], limits["description"]), (1, 64));
        let ready = |tasks: &[&str]| tasks.iter().map(|task| task.to_string()).collect();
        // What the server allows for the ready tasks, capped by this computer...
        assert_eq!(
            concurrent_tasks(&limits, &ready(&["clip", "face"]), 8, None),
            6
        );
        assert_eq!(
            concurrent_tasks(&limits, &ready(&["clip", "face"]), 3, None),
            3
        );
        assert_eq!(concurrent_tasks(&limits, &ready(&["ocr"]), 8, None), 1);
        // ...and by what it managed since it last ran short of memory.
        assert_eq!(
            concurrent_tasks(&limits, &ready(&["clip", "face"]), 8, Some(1)),
            1
        );

        // Running short lowers the number; it is not raised by being told a higher one.
        let progress = quiet();
        progress.running_at_once(6, "server");
        progress.lower_capacity(3);
        progress.lower_capacity(5);
        assert_eq!(progress.capacity_ceiling(), Some(3));
        progress.set("working", None);
        assert_eq!(progress.capacity_ceiling(), Some(3));
        assert_eq!(progress.status.lock().unwrap().concurrent_tasks, 3);
        assert_eq!(
            progress.status.lock().unwrap().concurrent_limit.as_deref(),
            Some("memory-shortfall")
        );
    }

    #[test]
    fn maximum_speed_ignores_free_memory_and_uses_every_core() {
        assert_eq!(max_speed_limit(true, 8), (16, "max-speed"));
        assert_eq!(max_speed_limit(false, 2), (1, "max-speed"));
        assert_eq!(max_speed_limit(false, 24), (6, "max-speed"));
        assert_eq!(max_speed_limit(false, 256), (MOST_AT_ONCE, "max-speed"));
        // A stop, and quitting, wait long enough for the most leases there can be in hand.
        assert!(STOP_GRACE >= LEASE_RETURN + Duration::from_secs(u64::from(MOST_AT_ONCE) - 1));
        assert!(QUIT_GRACE > STOP_GRACE);
    }

    #[test]
    fn every_loaded_model_counts_towards_the_memory_left_for_tasks() {
        const GB: u64 = 1024 * 1024 * 1024;
        const CUDA: &str = "CUDAExecutionProvider";
        let source = "f2c451a6bf71ca3f3aec986e07f0852937268e2f";
        let model = |name: &str, provider: &str, need: u64| {
            let cpu = crate::provider_selection::CPU;
            let found = crate::model_catalogue::setup_profiles(name, source, cpu).unwrap();
            found[0].twin(provider, need * GB)
        };
        let mut computer = crate::hardware_profile::DesktopHardwareProfile {
            schema_version: 1,
            platform: "linux".into(),
            architecture: "x86_64".into(),
            cpu_model: None,
            cpu_cores: 8,
            system_memory_bytes: 64 * GB,
            unified_memory_bytes: None,
            gpus: vec![crate::hardware_profile::DesktopGpuInfo {
                vendor: crate::hardware_profile::DesktopGpuVendor::Nvidia,
                name: "test".into(),
                vram_bytes: Some(12 * GB),
                integrated: false,
                driver_version: None,
                backend: crate::hardware_profile::DesktopGpuBackend::Cuda,
                compute_capability: None,
            }],
            installed_engines: vec![CUDA.into()],
            pro_gpu_pack: Default::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: Default::default(),
            reported_at: String::new(),
            nvidia_card: None,
        };
        let three = |provider| {
            ["ViT-B-32__openai", "PP-OCRv5_mobile", "buffalo_s"]
                .map(|name| model(name, provider, 4))
        };
        // Three 4 GB models fill a 12 GB card, however much the computer has free: one task.
        let full = task_memory(three(CUDA).iter(), Some(32 * GB), &computer);
        assert_eq!(full, (Some(0), 4 * GB));
        assert_eq!(local_limit(true, 8, full.0, full.1), (1, "memory"));
        // One of them leaves the card room for eight.
        let one = task_memory(three(CUDA)[..1].iter(), Some(32 * GB), &computer);
        assert_eq!(one, (Some(8 * GB), 4 * GB));
        assert_eq!(local_limit(true, 8, one.0, one.1), (8, "graphics"));
        // A model on the processor takes nothing from the card, but must leave its tasks room.
        let mut mixed = three(CUDA).to_vec();
        mixed[2] = model("buffalo_s", crate::provider_selection::CPU, 4);
        let left = |free| task_memory(mixed.iter(), Some(free), &computer).0;
        assert_eq!(left(32 * GB), Some(4 * GB));
        assert_eq!(left(5 * GB), Some(GB));
        // Without a card of its own everything shares the computer's memory.
        computer.gpus.clear();
        let shared = task_memory(three(CUDA).iter(), Some(16 * GB), &computer);
        assert_eq!(shared, (Some(4 * GB), 4 * GB));
    }

    #[test]
    fn the_status_names_what_sets_the_number_of_tasks_at_once() {
        const GB: u64 = 1024 * 1024 * 1024;
        // The device, or free memory when that allows fewer.
        assert_eq!(local_limit(true, 8, Some(30 * GB), 2 * GB), (8, "graphics"));
        assert_eq!(local_limit(true, 8, Some(GB), 2 * GB), (2, "memory"));
        assert_eq!(local_limit(true, 8, None, 2 * GB), (1, "memory"));
        assert_eq!(
            local_limit(false, 8, Some(30 * GB), 2 * GB),
            (2, "processor")
        );
        let limits =
            std::collections::BTreeMap::from([("clip".to_owned(), 7), ("face".to_owned(), 1)]);
        let ready = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        let both = ready(&["clip", "face"]);
        // The server's Jobs settings allow 8 here.
        assert_eq!(
            concurrent_limit(true, &limits, &both, (8, "graphics"), None),
            "server"
        );
        assert_eq!(
            concurrent_limit(true, &limits, &both, (2, "memory"), None),
            "memory"
        );
        assert_eq!(
            concurrent_limit(true, &limits, &both, (8, "graphics"), Some(3)),
            "memory-shortfall"
        );
        // A ceiling that limits nothing is not the reason.
        assert_eq!(
            concurrent_limit(true, &limits, &both, (2, "memory"), Some(4)),
            "memory"
        );
        assert_eq!(
            concurrent_limit(false, &limits, &both, (8, "graphics"), None),
            "one-at-a-time"
        );
    }

    #[test]
    fn a_runtime_that_ends_is_judged_by_the_tasks_it_had_in_hand() {
        // The processor's runtime did not start (nothing in hand): never a matter of memory,
        // whatever the allowance.
        let mut trouble = RuntimeTrouble::default();
        assert_eq!(trouble.crashed(0, false, false), AfterCrash::Failing);
        assert_eq!(trouble.crashed(0, false, true), AfterCrash::Failing);
        // Several in hand: half as many each time, on the same runtime, down to one.
        assert_eq!(trouble.crashed(8, false, false), AfterCrash::Fewer(4));
        assert_eq!(trouble.crashed(4, true, true), AfterCrash::Fewer(2));
        assert_eq!(trouble.crashed(3, true, true), AfterCrash::Fewer(1));
        assert_eq!(trouble.crashed(2, true, true), AfterCrash::Fewer(1));
        // One task in hand on a graphics card: it keeps the work. The same runtime again,
        // twice, and only the third crash in a row is a failing runtime.
        assert_eq!(trouble.crashed(1, true, true), AfterCrash::Again(1));
        assert_eq!(trouble.crashed(1, true, true), AfterCrash::Again(2));
        assert_eq!(trouble.crashed(1, true, true), AfterCrash::Failing);
        // After that the count starts again (the card is tried again later).
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(1));
        // Its process found gone between tasks is a crash like any other: one of the three.
        assert_eq!(trouble.crashed(0, true, false), AfterCrash::Again(2));
        assert_eq!(trouble.crashed(0, true, false), AfterCrash::Failing);
        // A task finished in between starts that count again too.
        let mut trouble = RuntimeTrouble::default();
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(1));
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(2));
        // The processor finishing other work in between does not end the row.
        assert_eq!(trouble.completed(RanOn::Processor), (false, false));
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Failing);
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(1));
        assert_eq!(trouble.completed(RanOn::Accelerated), (false, false));
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(1));
        // The processor's runtime crashing does not undo the graphics card's run of
        // finished tasks; a crash of its own does.
        let mut trouble = RuntimeTrouble::default();
        for _ in 1..CLEAN_RUN {
            assert!(!trouble.completed(RanOn::Accelerated).1);
        }
        assert_eq!(trouble.crashed(2, false, false), AfterCrash::Fewer(1));
        assert!(trouble.completed(RanOn::Accelerated).1);
        for _ in 1..CLEAN_RUN {
            assert!(!trouble.completed(RanOn::Accelerated).1);
        }
        assert_eq!(trouble.crashed(2, true, false), AfterCrash::Fewer(1));
        assert!(!trouble.completed(RanOn::Accelerated).1);
        // The third crash under a task dropped for its own reason is still the runtime
        // crashing out; a hand-back and a crash code are kept as they are.
        let out = |crash, code: &str| crashed_out(crash, code.to_owned());
        let failing = Some(AfterCrash::Failing);
        assert_eq!(
            out(failing, "worker_execution_deadline"),
            "runtime_process_stopped"
        );
        assert_eq!(out(failing, "worker_cancelled"), "worker_cancelled");
        assert_eq!(out(failing, "resource_memory"), "resource_memory");
        assert_eq!(
            out(failing, "runtime_prediction_interrupted"),
            "runtime_prediction_interrupted"
        );
        assert_eq!(
            out(None, "worker_execution_deadline"),
            "worker_execution_deadline"
        );
        // Three acknowledged deadline failures of one model ask to qualify again at the same
        // moment the third crash is judged: the crash-out is still what the work loop acts on
        // first (it checks `AfterCrash::Failing` before `requalify`).
        let (mut trouble, mut strikes) = (RuntimeTrouble::default(), GrantStrikes::default());
        let mut last = (None, false);
        for _ in 0..CRASHES_AT_ONE {
            let requalify = strikes.failed(Some("clip"), "worker_execution_deadline");
            last = (Some(trouble.crashed(1, true, false)), requalify);
        }
        assert_eq!(last, (failing, true));
        assert_eq!(
            out(last.0, "worker_execution_deadline"),
            "runtime_process_stopped"
        );
        // A run of the card's own tasks finished in the same pool as its crash is not its
        // recovery; a crash of the processor's runtime beside it does not undo it.
        assert!(keeps_recovery(true, None, false));
        assert!(keeps_recovery(true, None, true));
        assert!(!keeps_recovery(true, Some(AfterCrash::Again(1)), true));
        assert!(keeps_recovery(true, Some(AfterCrash::Fewer(1)), false));
        assert!(!keeps_recovery(false, None, false));
        // Two in hand when the runtime ended; while the crash was being reported the other
        // task was dropped for its own deadline. Still judged as two, until work goes on.
        let (in_hand, step) = (InHand::default(), |step| {
            crate::native_predictor::TaskStep {
                model: Some("clip".into()),
                step,
                reported: true,
                took: None,
            }
        });
        in_hand.claimed();
        in_hand.claimed();
        in_hand.settled(&step(Step::Dropped("worker_execution_deadline".into())));
        assert_eq!(in_hand.count(), 2);
        in_hand.claimed();
        assert_eq!(in_hand.count(), 2);
        in_hand.settled(&step(Step::Completed));
        in_hand.settled(&step(Step::Dropped("worker_execution_deadline".into())));
        assert_eq!(in_hand.count(), 1);
        in_hand.claimed();
        in_hand.settled(&step(Step::Completed));
        assert_eq!(in_hand.count(), 0);
        // A resting graphics card is owed its next try even when nothing else can run.
        assert_eq!(rest_left(None), None);
        let soon = std::time::Instant::now() + Duration::from_secs(60);
        assert!(rest_left(Some(soon)).is_some_and(|left| left <= Duration::from_secs(60)));
        assert_eq!(
            rest_left(Some(std::time::Instant::now())),
            Some(Duration::ZERO)
        );
        // Work the server holds back comes back after its hold, not after the whole rest.
        let hour = Some(Duration::from_secs(3600));
        assert_eq!(
            empty_wait(hour, "desktop_qualification_hold"),
            Some(refused_task_retry("desktop_qualification_hold"))
        );
        assert_eq!(
            empty_wait(Some(Duration::from_secs(60)), "desktop_qualification_hold"),
            Some(Duration::from_secs(60))
        );
        assert_eq!(empty_wait(hour, "runtime_output_mismatch"), hour);
        assert_eq!(empty_wait(None, "desktop_qualification_hold"), None);
        // The processor's own runtime has nowhere to fall back to. One task at a time from
        // the start: failing at the first crash, counted by the restarts, as it always was.
        let mut trouble = RuntimeTrouble::default();
        assert_eq!(trouble.crashed(1, false, false), AfterCrash::Failing);
        // At one after stepping down: the same runtime once more, then it is failing; a
        // task finished in between starts that count again.
        // Started again at once, with no wait, as it always was.
        assert_eq!(trouble.crashed(1, false, true), AfterCrash::Once);
        assert_eq!(trouble.completed(RanOn::Processor), (false, false));
        assert_eq!(trouble.crashed(1, false, true), AfterCrash::Once);
        assert_eq!(trouble.crashed(1, false, true), AfterCrash::Failing);
        // The Pro GPU pack finishing its own work in between ends neither row of crashes.
        let mut trouble = RuntimeTrouble::default();
        let (accelerated, pro_gpu) = (["clip:a".into()].into(), ["matte:b".into()].into());
        let on = |model| ran_on(model, &accelerated, &pro_gpu);
        assert_eq!(on("clip:a"), RanOn::Accelerated);
        assert_eq!(on("ocr:c"), RanOn::Processor);
        assert_eq!(trouble.crashed(1, false, true), AfterCrash::Once);
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(1));
        assert_eq!(trouble.completed(on("matte:b")), (false, false));
        assert_eq!(trouble.crashed(1, false, true), AfterCrash::Failing);
        assert_eq!(trouble.crashed(1, true, false), AfterCrash::Again(2));

        // A long run of finished tasks lets one more run at once; trouble starts the run again.
        let mut trouble = RuntimeTrouble::default();
        for _ in 1..CLEAN_RUN {
            assert_eq!(trouble.completed(RanOn::Processor), (false, false));
        }
        trouble.refused(false);
        for _ in 1..CLEAN_RUN {
            assert_eq!(trouble.completed(RanOn::Processor), (false, false));
        }
        // Only the processor's tasks: one more at once, and no word on the graphics card.
        assert_eq!(trouble.completed(RanOn::Processor), (true, false));
        // The graphics card has recovered after as long a run of its own tasks.
        for _ in 1..CLEAN_RUN {
            assert!(!trouble.completed(RanOn::Accelerated).1);
        }
        assert!(trouble.completed(RanOn::Accelerated).1);
        // A task of its own dropped in between starts that run again; the processor's does not.
        for _ in 1..CLEAN_RUN {
            assert!(!trouble.completed(RanOn::Accelerated).1);
        }
        trouble.refused(false);
        trouble.refused(true);
        assert!(!trouble.completed(RanOn::Accelerated).1);
        let progress = quiet();
        progress.raise_capacity();
        assert_eq!(progress.capacity_ceiling(), None);
        progress.lower_capacity(2);
        progress.raise_capacity();
        assert_eq!(progress.capacity_ceiling(), Some(3));
    }

    #[tokio::test]
    async fn a_crash_under_the_pool_lowers_what_runs_at_once_by_the_tasks_in_hand() {
        use crate::native_predictor::{run_pool, Pool, TaskStep};
        // Wired as the work loop wires it: the pool's claims and settled tasks are counted,
        // and when the pool ends with the runtime's failure the count decides what follows.
        let crash = |slots: u32, tasks: u32, accelerated: bool| async move {
            let server = FakeServer::start();
            server.offer_concurrent_leases(slots.max(2));
            let device = server.enrol();
            let worker = server.session(&device).await.unwrap();
            let qualification = server.qualification(&worker).await;
            server.queue(&device, tasks);
            let (_keep, mut cancel) = tokio::sync::watch::channel(false);
            let (in_hand, started) = (InHand::default(), AtomicUsize::new(0));
            let all_in_hand = tokio::sync::Notify::new();
            let room = || Some(slots);
            let pool = Pool {
                slots: &room,
                keep_claiming: &|| true,
                abandon: &|| {},
            };
            // The process ends once every task is in hand: each prediction fails the same way.
            let predict = |_, _, _| async {
                if started.fetch_add(1, Ordering::AcqRel) as u32 + 1 == tasks {
                    all_in_hand.notify_waiters();
                } else {
                    all_in_hand.notified().await;
                }
                Err("runtime_process_stopped".to_string())
            };
            let on_step = |task: TaskStep| {
                in_hand.settled(&task);
                Some(Duration::ZERO)
            };
            let quals = [&qualification];
            let ended = run_pool(
                &worker,
                &quals,
                &mut cancel,
                &pool,
                |_| in_hand.claimed(),
                on_step,
                predict,
            )
            .await;
            assert_eq!(ended, Err("runtime_process_stopped".into()));
            assert!(runtime_crash("runtime_process_stopped"));
            let progress = quiet();
            progress.running_at_once(slots, "server");
            let mut trouble = RuntimeTrouble::default();
            let after = after_crash(&mut trouble, &progress, in_hand.count(), accelerated);
            (in_hand.count(), after, progress.capacity_ceiling())
        };
        // Four allowed, three in hand when it ended: one at once from here on, same runtime.
        assert_eq!(crash(4, 3, true).await, (3, AfterCrash::Fewer(1), Some(1)));
        // One in hand on a graphics card: nothing lowered, the same runtime again.
        assert_eq!(crash(4, 1, true).await, (1, AfterCrash::Again(1), None));
        // One in hand on the processor: a failing runtime, nothing lowered.
        assert_eq!(crash(1, 1, false).await, (1, AfterCrash::Failing, None));
    }

    #[tokio::test]
    async fn a_graphics_card_whose_runtime_dies_under_one_task_keeps_the_work_until_the_third() {
        use crate::native_predictor::{testing::DyingRuntime, Pool, TaskStep};
        use crate::provider_selection::tests::{directory, end_rest, plan_on};
        // The real predictor over a real runtime process that fails under its one task,
        // three times in a row, judged as the work loop judges it. The second time its
        // answer only breaks off and the process lingers: the same runtime failing.
        let runtime = DyingRuntime::build();
        let manifest = runtime.manifest().to_owned();
        let data = directory();
        let mut plan = plan_on(&data, &manifest, "driver-1");
        assert!(plan.accelerates(&manifest));
        let server = FakeServer::start();
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        let (progress, mut trouble) = (quiet(), RuntimeTrouble::default());
        let mut judged = Vec::new();
        for crash in 1..=CRASHES_AT_ONE {
            runtime.dies(crash != 2);
            server.queue(&device, 1);
            let mut predictor = runtime.start("fixture-model", qualification.id());
            let (_keep, mut cancel) = tokio::sync::watch::channel(false);
            let claimed = AtomicUsize::new(0);
            let pool = Pool {
                slots: &|| None,
                keep_claiming: &|| claimed.load(Ordering::Acquire) == 0,
                abandon: &|| {},
            };
            let quals = [&qualification];
            let before = server.claims_received();
            let ended = predictor
                .work(
                    &worker,
                    &quals,
                    &mut cancel,
                    &pool,
                    |_| {},
                    |_: TaskStep| {
                        claimed.fetch_add(1, Ordering::AcqRel);
                        Some(Duration::ZERO)
                    },
                )
                .await;
            // Its one task was leased, the prediction broke off, and the predictor (which
            // then stops every process itself) still names the runtime that died.
            assert!(server.claims_received() > before);
            assert_eq!(ended, Err("runtime_prediction_interrupted".into()));
            assert_eq!(predictor.failed_lane(), Some(manifest.as_str()));
            assert!(!predictor.is_running().unwrap());
            // One task in hand (the fixture's model key names no workload, so the claim
            // is not announced to the caller here).
            let lane = predictor.failed_lane();
            judged.push(judge(&mut trouble, &progress, &plan, &ended, None, 1, lane));
            if crash < CRASHES_AT_ONE {
                // The graphics card keeps the work, and nothing rests.
                assert!(plan.accelerates(&manifest) && plan.rest_ends().is_none());
            }
        }
        assert_eq!(
            judged,
            [
                Some(AfterCrash::Again(1)),
                Some(AfterCrash::Again(2)),
                Some(AfterCrash::Failing)
            ]
        );
        assert_eq!(progress.capacity_ceiling(), None);
        // The third: the work loop moves that runtime's work to the processor, with the
        // reason, and it rests.
        assert!(plan.demote_runtime(&manifest, "runtime_prediction_interrupted"));
        assert!(!plan.accelerates(&manifest) && plan.rest_ends().is_some());
        let next = plan_on(&data, &manifest, "driver-1");
        assert!(next.rest_ends().is_some() && !next.accelerates(&manifest));
        assert!(next
            .providers()
            .iter()
            .any(|chosen| chosen.fallback.as_deref() == Some("runtime_prediction_interrupted")));
        // After the rest the plan made then tries the graphics card again.
        end_rest(&data);
        let again = plan_on(&data, &manifest, "driver-1");
        assert!(again.accelerates(&manifest) && again.rest_ends().is_none());
        crate::provider_selection::forget(&data);
        let _ = std::fs::remove_dir_all(data);
    }

    #[tokio::test]
    async fn claims_for_more_room_back_off_and_a_finished_task_asks_at_once() {
        use crate::native_predictor::pool_with;
        let server = FakeServer::start();
        server.offer_concurrent_leases(2);
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let finished = std::sync::Mutex::new(None);
        let quals = [&qualification];
        // One task in hand for a little over three seconds, with room for a second and
        // nothing more to give: claims at once, then after 1 and 2 seconds (the next would
        // be 4 seconds on), and one more as soon as the task is done.
        let steps = pool_with(&worker, &quals, &mut cancel, Some(2), |_| async {
            tokio::time::sleep(Duration::from_millis(3600)).await;
            *finished.lock().unwrap() = Some(std::time::Instant::now());
            Ok(serde_json::json!({}))
        })
        .await
        .unwrap();
        assert_eq!(steps, [Step::Completed]);
        let finished = finished.lock().unwrap().unwrap();
        let times = server.claim_times();
        // The claim that waited for work, three for more room, the one after the task.
        assert!(times.len() >= 5, "{times:?}");
        let gap = |a: usize, b: usize| times[b].duration_since(times[a]).as_millis();
        assert!((900..1900).contains(&gap(1, 2)), "{}", gap(1, 2));
        assert!((1900..3400).contains(&gap(2, 3)), "{}", gap(2, 3));
        // Not four seconds after the last, as the back-off alone would have it.
        let after = times[4].saturating_duration_since(finished).as_millis();
        assert!(after < 900, "{after}");
        assert!(gap(3, 4) < 3900, "{}", gap(3, 4));
        // The waits the pool uses, in full: 1, 2, 4 and 8 seconds, and never more than 8.
        let waits: Vec<u64> = (0..7)
            .map(|empty| crate::native_predictor::refill_wait(empty).as_secs())
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 8, 8, 8]);
        assert_eq!(crate::native_predictor::refill_wait(u32::MAX).as_secs(), 8);
    }

    #[tokio::test]
    async fn the_one_report_of_a_crash_is_sent_again_when_it_does_not_arrive() {
        use crate::native_predictor::pool_with;
        let server = FakeServer::start();
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        server.respond_next(&device, "/fail", 503, serde_json::json!({}));
        let (_keep, mut cancel) = tokio::sync::watch::channel(false);
        let quals = [&qualification];
        let result = pool_with(&worker, &quals, &mut cancel, None, |_| async {
            Err("runtime_process_stopped".into())
        })
        .await;
        assert_eq!(result, Err("runtime_process_stopped".into()));
        assert_eq!(server.failures(), ["model-unavailable"]);
    }

    #[test]
    fn failed_tasks_are_counted_for_each_model_as_the_server_counts_them() {
        let (clip, face) = (Some("clip:a"), Some("face:b"));
        let mut strikes = GrantStrikes::default();
        // Two failures for one model, with results for another in between: the third still
        // means the server has withdrawn the first.
        assert!(!strikes.failed(clip, "worker_execution_deadline"));
        strikes.completed(face);
        assert!(!strikes.failed(clip, "server_http_400"));
        strikes.completed(face);
        assert!(strikes.failed(clip, "runtime_process_stopped"));
        // Counted from nothing again after qualifying, and reset by that model's own result.
        assert!(!strikes.failed(clip, "worker_execution_deadline"));
        assert!(!strikes.failed(clip, "worker_execution_deadline"));
        strikes.completed(clip);
        assert!(!strikes.failed(clip, "worker_execution_deadline"));
        // What the server does not count is not counted here, nor a step that claimed nothing.
        for _ in 0..5 {
            assert!(!strikes.failed(face, "worker_cancelled"));
            assert!(!strikes.failed(face, "worker_input_invalid"));
            assert!(!strikes.failed(None, "worker_execution_deadline"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_servers_task_refusals_are_waited_out_as_refused_tasks() {
        for code in [
            "desktop_clip_index_changed",
            "desktop_clip_index_incompatible",
            "desktop_clip_space_unavailable",
            "desktop_model_profile_unavailable",
            "desktop_pool_model_unavailable",
        ] {
            assert!(server_task_refusal(code), "{code}");
        }
        // This app's own codes stop the worker and say what they mean.
        for code in [
            "desktop_protocol_unsupported",
            "desktop_worker_session_unavailable",
            "desktop_enrollment_required",
        ] {
            assert!(!server_task_refusal(code), "{code}");
            let attempts = AtomicUsize::new(0);
            let result = supervise(
                &quiet(),
                false,
                |_| {
                    attempts.fetch_add(1, Ordering::AcqRel);
                    async move { Err(code.into()) }
                },
                || async { None },
                ROUTE_POLL,
            )
            .await;
            assert_eq!(result, Err(code.into()));
            assert_eq!(attempts.load(Ordering::Acquire), 1);
        }
        // A timestamp the server refused: waited out and tried again, with the reason shown.
        let statuses = Arc::new(Mutex::new(Vec::new()));
        let seen = statuses.clone();
        let progress = Progress {
            notify: Arc::new(move |status: SetupStatus| {
                seen.lock().unwrap().push((status.state, status.code))
            }),
            ..quiet()
        };
        let attempts = AtomicUsize::new(0);
        let result = supervise(
            &progress,
            false,
            |_| {
                let first = attempts.fetch_add(1, Ordering::AcqRel) == 0;
                async move {
                    match first {
                        true => Err("clock_invalid".into()),
                        false => Ok(()),
                    }
                }
            },
            || async { None },
            ROUTE_POLL,
        )
        .await;
        assert_eq!(result, Ok(()));
        assert_eq!(
            *statuses.lock().unwrap(),
            [("paused".to_owned(), Some("clock_invalid".to_owned()))]
        );
    }

    #[test]
    fn the_models_to_run_are_compared_by_task_state_and_model_keys() {
        let current = inventory_fixture();
        let signature = inventory_signature(&current);
        assert_eq!(signature.len(), 4);
        // The same answer, with something new a later server adds and in another order.
        let mut same = current.clone();
        same["workloads"].as_array_mut().unwrap().reverse();
        same["workloads"][0]["somethingNew"] = serde_json::json!(true);
        assert_eq!(inventory_signature(&same), signature);
        // Another model for a task.
        assert_ne!(
            inventory_signature(&inventory_fixture_with("ViT-B-32__openai")),
            signature
        );
        // A task turned off, and one turned on.
        let mut disabled = current.clone();
        disabled["workloads"][1]["state"] = serde_json::json!("disabled");
        disabled["workloads"][1]["modelKeys"] = serde_json::json!([]);
        assert_ne!(inventory_signature(&disabled), signature);
        assert_ne!(
            inventory_signature(&current),
            inventory_signature(&disabled)
        );
        // One model too big for the processor changed for another: it may run on the graphics
        // card, so it counts too.
        let too_big = |name: &str| {
            serde_json::json!({"workloads": [{
                "workload": "description", "state": "unsupported",
                "modelNames": [name], "modelKeys": [],
            }]})
        };
        assert_ne!(
            inventory_signature(&too_big("Qwen3.5-4B")),
            inventory_signature(&too_big("Qwen2.5-VL-7B-Instruct"))
        );
    }

    #[test]
    fn a_new_field_in_the_inventory_is_ignored_but_a_changed_profile_is_still_refused() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let mut value = inventory_fixture();
        value["somethingNew"] = serde_json::json!({"a":1});
        value["workloads"][0]["somethingNew"] = serde_json::json!("x");
        let (groups, _) = inventory_profiles(&value, source, "CPUExecutionProvider").unwrap();
        assert_eq!(groups.len(), 3);
        // The profile is hashed into its model key: nothing may be added to it.
        value["workloads"][0]["profiles"][0]["somethingNew"] = serde_json::json!(1);
        assert!(inventory_profiles(&value, source, "CPUExecutionProvider").is_err());
    }

    #[test]
    fn inventory_accepts_v3_and_additive_openapi_v3_protocol_version() {
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";
        let mut direct_v3 = inventory_fixture();
        direct_v3["protocolVersion"] = serde_json::json!(3);
        let (groups_direct, statuses_direct) =
            inventory_profiles(&direct_v3, source, "CPUExecutionProvider").unwrap();
        assert_eq!(groups_direct.len(), 3);
        assert_eq!(statuses_direct.len(), 4);

        let mut additive_v3 = inventory_fixture();
        additive_v3["protocolVersion"] = serde_json::json!(2);
        additive_v3["v3ProtocolVersion"] = serde_json::json!(3);
        additive_v3["v3Workloads"] = additive_v3["workloads"].clone();
        additive_v3["v3Workloads"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "workload": "inpaint",
                "state": "pro-gpu-required",
                "modelNames": [],
                "modelKeys": [],
                "profiles": []
            }));
        let (groups_add, statuses_add) =
            inventory_profiles(&additive_v3, source, "CPUExecutionProvider").unwrap();
        assert_eq!(groups_add.len(), 3);
        assert_eq!(statuses_add.len(), 5);
        assert_eq!(statuses_add[4].state, "pro-gpu-required");

        let sig_before = inventory_signature(&additive_v3);
        let conc_before = inventory_concurrency(&additive_v3);
        let mut changed_v3 = additive_v3.clone();
        changed_v3["v3Workloads"][4]["concurrency"] = serde_json::json!(4);
        changed_v3["v3Workloads"][4]["state"] = serde_json::json!("disabled");
        let sig_after = inventory_signature(&changed_v3);
        let conc_after = inventory_concurrency(&changed_v3);
        assert_ne!(sig_before, sig_after);
        assert_ne!(conc_before, conc_after);
        assert_eq!(conc_after.get("inpaint"), Some(&4));

        // The high version of Remove. One workload this app does not know refuses the whole list,
        // so the server names a new one only to a runtime whose profiles have it.
        additive_v3["v3Workloads"][4]["workload"] = serde_json::json!("object-removal");
        assert!(inventory_profiles(&additive_v3, source, "CPUExecutionProvider").is_ok());
        additive_v3["v3Workloads"][4]["workload"] = serde_json::json!("not-known-yet");
        assert!(inventory_profiles(&additive_v3, source, "CPUExecutionProvider").is_err());
    }

    #[test]
    fn a_refusal_while_qualifying_is_retried_scoped_or_moved_to_the_processor() {
        use crate::provider_selection::CPU;
        const CUDA: &str = "CUDAExecutionProvider";
        for provider in [CPU, CUDA] {
            // Bookkeeping, and a challenge the server no longer holds: this model again.
            for code in [
                "worker_challenge_busy",
                "worker_qualification_restart",
                // The same answer every time: asked again a bounded number of times.
                "worker_challenge_rejected",
            ] {
                assert_eq!(refusal(code, provider), Refusal::Again, "{code}");
            }
            assert!(!retryable("worker_challenge_rejected"));
            // The model may have changed: ask the server what to run.
            for code in [
                "workload_desktop_model_profile_unavailable",
                "workload_desktop_model_profile_changed",
            ] {
                assert_eq!(refusal(code, provider), Refusal::Models, "{code}");
            }
            assert_eq!(
                refusal("workload_desktop_clip_index_incompatible", provider),
                Refusal::Task
            );
            // A model the server holds back after failed tasks: that task waits out the hold
            // (five minutes) while the others work, and is then qualified again.
            assert_eq!(
                refusal("workload_desktop_qualification_hold", provider),
                Refusal::Task
            );
            assert_eq!(
                refused_task_retry("workload_desktop_qualification_hold"),
                Duration::from_secs(330)
            );
            assert!(server_task_refusal("desktop_qualification_hold"));
            // Neither a hold nor another model's index is the provider's doing: the task is
            // not moved to the processor over it. A changed model still may be.
            assert!(provider_independent("workload_desktop_qualification_hold"));
            assert!(provider_independent(
                "workload_desktop_clip_index_incompatible"
            ));
            assert!(!provider_independent(
                "workload_desktop_model_profile_unavailable"
            ));
            assert!(!provider_independent("worker_runtime_unsigned"));
            assert!(provider_independent(
                "workload_desktop_clip_space_unavailable"
            ));
            assert!(!provider_independent(
                "workload_desktop_clip_profile_unavailable"
            ));
            // Nothing a different provider would change.
            for code in ["worker_policy_required", "worker_device_refused"] {
                assert_eq!(refusal(code, provider), Refusal::Stop, "{code}");
            }
        }
        // The server refused what the GPU runtime sent: the processor runtime is tried, and
        // only a refusal of that one stops the worker.
        for code in [
            "worker_runtime_unsigned",
            "worker_qualification_report_refused",
            "server_http_400",
            "server_http_413",
        ] {
            assert_eq!(refusal(code, CUDA), Refusal::Processor, "{code}");
            assert_eq!(refusal(code, CPU), Refusal::Stop, "{code}");
        }
        // Memory or a slow moment is not held against the GPU for the whole runtime epoch.
        for code in ["runtime_out_of_memory", "runtime_qualification_timeout"] {
            assert!(crate::provider_selection::passing(code), "{code}");
        }
        assert!(!crate::provider_selection::passing(
            "runtime_output_mismatch"
        ));
    }

    #[tokio::test]
    async fn a_stop_hands_the_held_lease_back_as_cancelled() {
        let server = FakeServer::start();
        let device = server.enrol();
        let worker = server.session(&device).await.unwrap();
        let qualification = server.qualification(&worker).await;
        server.queue(&device, 1);
        let (stop, mut cancel) = tokio::sync::watch::channel(false);
        let predicting = tokio::sync::Notify::new();
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            returning_lease(
                // The model is in the middle of this task and would never finish.
                step_with(&worker, &[&qualification], &mut cancel, |_| async {
                    predicting.notify_one();
                    std::future::pending::<Result<serde_json::Value, String>>().await
                }),
                async {
                    predicting.notified().await;
                    "worker_setup_cancelled".to_owned()
                },
                &stop,
                LEASE_RETURN,
            ),
        )
        .await
        .expect("the stop waited for the task");
        assert_eq!(result, Err("worker_setup_cancelled".into()));
        // The server heard at once that the task is free, and why.
        assert_eq!(server.reports(&device), ["fail"]);
        assert_eq!(server.failures(), ["cancelled"]);
    }

    #[tokio::test]
    async fn a_pause_stops_a_model_download_and_keeps_what_was_received() {
        let paused = AtomicBool::new(false);
        let cancelled = AtomicBool::new(false);
        let download = acquisition(
            std::future::pending::<Result<(), String>>(),
            true,
            || async { Ok(()) },
            std::future::pending(),
            async {
                paused.store(true, Ordering::Release);
                flag_set(&paused).await
            },
            &cancelled,
        );
        let result = tokio::time::timeout(Duration::from_secs(5), download).await;
        // Ended by the pause, not cancelled: the caller waits and continues the same file.
        assert_eq!(
            result.expect("the download ignored the pause"),
            Err("user_paused".into())
        );
        assert!(!cancelled.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn a_refusal_to_issue_a_session_keeps_its_name_and_is_waited_out() {
        for (status, message, code) in [
            // Policy-off was a 401 here on older servers and is a 403 now.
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
        ] {
            let server = FakeServer::start();
            let device = server.enrol();
            let saved = SavedSession::default();
            server.queue(&device, 1);
            server.respond_next(
                &device,
                "/devices/session",
                status,
                serde_json::json!({"message":message}),
            );
            let statuses = Arc::new(Mutex::new(Vec::new()));
            let seen = statuses.clone();
            let progress = Progress {
                notify: Arc::new(move |status: SetupStatus| {
                    seen.lock().unwrap().push((status.state, status.code))
                }),
                ..quiet()
            };
            let routes = AtomicUsize::new(0);
            let done = || server.completed(&device) == 1;
            tokio::time::timeout(
                Duration::from_secs(10),
                supervise(
                    &progress,
                    false,
                    |refresh| work(&server, &device, &saved, refresh, &|| {}, &done),
                    || {
                        let moved = routes.fetch_add(1, Ordering::AcqRel) > 0;
                        async move { Some(std::net::IpAddr::from([192, 168, 1, 2 + moved as u8])) }
                    },
                    Duration::from_millis(20),
                ),
            )
            .await
            .expect("the worker stayed parked")
            .unwrap();
            // Waited with the reason shown, then set up and worked by itself.
            assert_eq!(
                *statuses.lock().unwrap(),
                [("paused".to_owned(), Some(code.to_owned()))],
                "{status} {message}"
            );
            assert_eq!(server.sessions_issued(&device), 1);
        }
    }

    #[tokio::test]
    async fn retry_setup_after_a_fenced_session_starts_from_a_new_one() {
        let server = FakeServer::start();
        let device = server.enrol();
        let saved = SavedSession::default();
        server.queue(&device, 1);
        let done = || server.completed(&device) == 1;
        let (result, _) = run(&server, &device, &saved, false, &|| {}, &done).await;
        assert_eq!(result, Ok(()));

        // The worker parks, and the server fences its saved session while it sits there.
        let setup = WorkerSetup::default();
        assert!(!setup.parked());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        setup
            .start_work(
                Arc::new(move |status| {
                    let _ = tx.send(status);
                }),
                |_| async { Err("runtime_start_failed".into()) },
            )
            .await;
        assert_eq!(rx.recv().await.unwrap().state, "setup-needs-attention");
        assert!(setup.parked());
        server.toggle_household(&device);

        // Retry Setup, in the same process: the first attempt already asks for a new session.
        server.queue(&device, 1);
        let done = || server.completed(&device) == 2;
        let (result, refreshes) =
            run(&server, &device, &saved, setup.parked(), &|| {}, &done).await;
        assert_eq!((result, refreshes), (Ok(()), vec![true]));
        assert_eq!(server.sessions_issued(&device), 2);

        setup.stop().await;
        assert!(!setup.parked());
    }

    #[tokio::test]
    async fn a_policy_or_lan_refusal_waits_and_resumes_when_the_network_changes() {
        for (message, code) in [
            ("desktop_pool_policy_required", "worker_policy_required"),
            ("desktop_worker_lan_required", "worker_lan_required"),
        ] {
            let server = FakeServer::start();
            let device = server.enrol();
            let saved = SavedSession::default();
            server.queue(&device, 1);
            server.respond_next(
                &device,
                "/claim",
                403,
                serde_json::json!({"message":message}),
            );
            let statuses = Arc::new(Mutex::new(Vec::new()));
            let seen = statuses.clone();
            let progress = Progress {
                notify: Arc::new(move |status: SetupStatus| {
                    seen.lock().unwrap().push((status.state, status.code))
                }),
                ..quiet()
            };
            let attempts = AtomicUsize::new(0);
            let routes = AtomicUsize::new(0);
            let done = || server.completed(&device) == 1;
            // Far sooner than the five-minute timer: the route to the server changed.
            tokio::time::timeout(
                Duration::from_secs(10),
                supervise(
                    &progress,
                    false,
                    |refresh| {
                        attempts.fetch_add(1, Ordering::AcqRel);
                        work(&server, &device, &saved, refresh, &|| {}, &done)
                    },
                    || {
                        let moved = routes.fetch_add(1, Ordering::AcqRel) > 0;
                        async move { Some(std::net::IpAddr::from([192, 168, 1, 2 + moved as u8])) }
                    },
                    Duration::from_millis(20),
                ),
            )
            .await
            .expect("the worker stayed parked")
            .unwrap();
            assert_eq!(attempts.load(Ordering::Acquire), 2);
            assert_eq!(server.sessions_issued(&device), 1);
            assert_eq!(
                *statuses.lock().unwrap(),
                [("paused".to_owned(), Some(code.to_owned()))]
            );
        }
    }

    #[tokio::test]
    async fn the_refusal_wait_also_ends_on_its_timer_and_on_stop() {
        let progress = quiet();
        let home = || async { Some(std::net::IpAddr::from([192, 168, 1, 2])) };
        let poll = Duration::from_millis(20);
        let started = std::time::Instant::now();
        let period = Duration::from_millis(400);
        recheck_after_or_route_change(&progress, period, &mut { home }, poll)
            .await
            .unwrap();
        assert!(started.elapsed() >= period);
        progress.cancelled.store(true, Ordering::Release);
        assert_eq!(
            recheck_after_or_route_change(&progress, Duration::from_secs(60), &mut { home }, poll)
                .await,
            Err("worker_setup_cancelled".into())
        );
    }

    #[test]
    fn the_route_to_a_server_is_read_without_sending_anything() {
        assert_eq!(
            network_route("http://127.0.0.1:2283"),
            Some(std::net::IpAddr::from([127, 0, 0, 1]))
        );
        assert_eq!(network_route("not a server"), None);
    }

    #[test]
    fn progress_set_reads_user_paused_under_the_status_lock() {
        let setup = WorkerSetup::default();
        let progress = Progress {
            user_paused: setup.user_paused.clone(),
            cancelled: Arc::new(AtomicBool::new(false)),
            wake: setup.pause_wake.clone(),
            status: setup.status.clone(),
            notify: Arc::new(|_| {}),
        };
        progress.set("working", None);
        assert_eq!(setup.status().state, "working");

        // Hold the status lock while a concurrent `progress.set("waiting-for-work", None)` starts
        // before `user_paused` flips; once `pause()` finishes under the lock, the waiting `set()`
        // must observe `user_paused == true` and keep `pausing` + `Paused`.
        let guard = setup.status.lock().unwrap();
        let bg = progress.clone();
        let writer = std::thread::spawn(move || {
            bg.set("waiting-for-work", None);
        });
        std::thread::sleep(Duration::from_millis(30));
        setup.user_paused.store(true, Ordering::Release);
        let mut status = guard;
        status.state = "pausing".into();
        status.control = crate::worker_control::WorkerControl::Paused;
        status.code = Some("user_paused".into());
        drop(status);
        writer.join().unwrap();

        let after = setup.status();
        assert_eq!(after.state, "pausing");
        assert_eq!(after.control, crate::worker_control::WorkerControl::Paused);

        // Explicit transition to `paused` is still allowed.
        progress.set("paused", Some("user_paused".into()));
        let paused = setup.status();
        assert_eq!(paused.state, "paused");
        assert_eq!(paused.control, crate::worker_control::WorkerControl::Paused);
    }

    #[test]
    fn fd95_per_workload_static_memory_filter_and_v3_routing_metadata() {
        use crate::hardware_profile::{
            DesktopGpuBackend, DesktopGpuInfo, DesktopGpuVendor, DesktopHardwareProfile,
            DesktopProGpuPackStatus,
        };
        const GIB: u64 = 1024 * 1024 * 1024;
        let source = "25b22c16e47a27a2eb50017d838497abce850d11";

        // 1. Server v3 routing metadata (`reason`, memory byte counts, `pinned`) parses cleanly.
        let mut v3 = inventory_fixture();
        v3["protocolVersion"] = serde_json::json!(2);
        v3["v3ProtocolVersion"] = serde_json::json!(3);
        v3["v3Workloads"] = v3["workloads"].clone();
        v3["v3Workloads"][2] = serde_json::json!({
            "workload": "face",
            "state": "pinned",
            "modelNames": ["buffalo_l"],
            "modelKeys": [],
            "profiles": []
        });
        v3["v3Workloads"][3] = serde_json::json!({
            "workload": "enrichment",
            "state": "unsupported",
            "modelNames": ["Qwen/Qwen2.5-VL-32B-Instruct"],
            "modelKeys": [],
            "profiles": [],
            "reason": "insufficient-memory",
            "requiredMemoryBytes": 28 * GIB,
            "deviceMemoryBytes": 24 * GIB,
            "deviceTotalMemoryBytes": 32 * GIB
        });
        let (groups, statuses) = inventory_profiles(&v3, source, "CPUExecutionProvider").unwrap();
        assert_eq!(groups.len(), 2);
        // `pinned` must never carry `server_update_required`.
        assert_eq!(statuses[2].state, "pinned");
        assert_eq!(statuses[2].code, None);
        // `unsupported` + `insufficient-memory` carries structured memory metadata and code.
        assert_eq!(statuses[3].state, "unsupported");
        assert_eq!(
            statuses[3].code.as_deref(),
            Some("workload_hardware_memory_exceeded")
        );
        assert_eq!(statuses[3].reason.as_deref(), Some("insufficient-memory"));
        assert_eq!(statuses[3].required_memory_bytes, Some(28 * GIB));
        assert_eq!(statuses[3].device_memory_bytes, Some(24 * GIB));
        assert_eq!(statuses[3].device_total_memory_bytes, Some(32 * GIB));

        // 2. Client-side static hardware-spec defense-in-depth skips only oversized workloads.
        let mut desc_profile: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/description-profile.json"))
                .unwrap();
        desc_profile["runtimeSourceRevision"] = serde_json::json!(source);
        let desc_min_mem = desc_profile["spec"]["minMemoryBytes"].as_u64().unwrap();
        let mut all_eligible = inventory_fixture();
        all_eligible["workloads"][3] = serde_json::json!({
            "workload": "enrichment",
            "state": "eligible",
            "modelNames": ["Qwen/Qwen2.5-VL-7B-Instruct"],
            "modelKeys": [desc_profile["modelKey"]],
            "profiles": [desc_profile]
        });
        let (eligible_groups, eligible_statuses) =
            inventory_profiles(&all_eligible, source, "CPUExecutionProvider").unwrap();
        assert_eq!(eligible_groups.len(), 4);

        // A host whose usable RAM is below description's minimum_memory but above CLIP/OCR/face.
        let tight_system_ram = ((desc_min_mem - 1) * 4) / 3;
        let hw = DesktopHardwareProfile {
            schema_version: 1,
            platform: "macos".into(),
            architecture: "aarch64".into(),
            cpu_model: Some("Apple M2".into()),
            cpu_cores: 8,
            system_memory_bytes: tight_system_ram,
            unified_memory_bytes: Some(tight_system_ram),
            gpus: vec![DesktopGpuInfo {
                vendor: DesktopGpuVendor::Apple,
                name: "Apple M2".into(),
                vram_bytes: None,
                integrated: true,
                driver_version: None,
                backend: DesktopGpuBackend::Metal,
                compute_capability: None,
            }],
            installed_engines: vec!["CPUExecutionProvider".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: Default::default(),
            reported_at: "2026-12-18T00:00:00Z".into(),
            nvidia_card: None,
        };
        let progress = quiet();
        progress.workloads(eligible_statuses);
        let mut kept = Vec::new();
        for group in &eligible_groups {
            let wl = group[0].model_key().split(':').next().unwrap();
            if let Some(shortfall) = group_hardware_memory_shortfall(group, &hw) {
                progress.workload_insufficient_memory(
                    wl,
                    shortfall.required_memory_bytes,
                    shortfall.device_memory_bytes,
                    shortfall.device_total_memory_bytes,
                );
            } else {
                kept.push(wl);
            }
        }
        assert_eq!(kept, vec!["clip", "ocr", "face"]);
        let snapshot = progress.status.lock().unwrap().clone();
        let desc_row = snapshot
            .workloads
            .iter()
            .find(|w| w.workload == "enrichment")
            .unwrap();
        assert_eq!(desc_row.state, "unsupported");
        assert_eq!(desc_row.reason.as_deref(), Some("insufficient-memory"));
        assert_eq!(
            desc_row.code.as_deref(),
            Some("workload_hardware_memory_exceeded")
        );
        assert_eq!(desc_row.required_memory_bytes, Some(desc_min_mem));
        assert_eq!(
            desc_row.device_memory_bytes,
            hw.usable_memory_bytes("CPUExecutionProvider")
        );
        assert_eq!(desc_row.device_total_memory_bytes, Some(tight_system_ram));
    }

    #[test]
    fn models_are_offered_again_once_the_servers_hold_has_passed() {
        let start = std::time::Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut regrant = Regrant::default();
        assert!(!regrant.due(at(10_000)));
        regrant.doubt(at(0));
        regrant.doubt(at(300));
        assert!(!regrant.due(at(329)));
        // Later failures do not put it off.
        assert!(regrant.due(at(330)));
        // The failure at 300 may have begun a hold that has not passed yet: once more.
        regrant.offered(at(330));
        assert!(!regrant.due(at(629)));
        assert!(regrant.due(at(630)));
        regrant.offered(at(630));
        assert!(!regrant.due(at(10_000)));
    }

    #[tokio::test]
    async fn a_withdrawn_model_is_offered_again_while_the_others_stay_loaded() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut chunk = [0u8; 4096];
            while !request.contains("face:a") {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0);
                request.push_str(&String::from_utf8_lossy(&chunk[..read]));
            }
            let reply = r#"{"accepted":true,"modelKeys":["clip:a","face:a"]}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            asked_tx.send(request).unwrap();
        });
        let long_ago = std::time::Instant::now()
            .checked_sub(GRANT_HOLD + Duration::from_secs(1))
            .unwrap();
        let regrant = Arc::new(Mutex::new(Regrant(Some((long_ago, long_ago)))));
        let watch = DirectWatch::spawn(DirectWatchConfig {
            ready_offer: ReadyOffer {
                model_keys: vec!["clip:a".into(), "face:a".into()],
                regrant: regrant.clone(),
                ..Default::default()
            },
            progress: quiet(),
            worker: Arc::new(crate::ml_transport::WorkerTransport::test_direct(
                &format!("http://{addr}/"),
                true,
            )),
            fetched: Arc::new(AtomicBool::new(false)),
            rest_ends: None,
            source: "a".repeat(40),
            provider: "CPUExecutionProvider".into(),
            signature: Vec::new(),
            hardware_profile: None,
            model_recheck: Duration::from_secs(600),
            server_limits: server_limits(),
            gpu_only: Vec::new(),
            on_limits: Arc::new(|| {}),
            sample_fast: || crate::resource_policy::Snapshot {
                external_power: Some(true),
                unmetered: Some(true),
                available_memory: None,
            },
        });
        let request =
            tokio::task::spawn_blocking(move || asked_rx.recv_timeout(Duration::from_secs(5)))
                .await
                .unwrap()
                .expect("the models were not offered again");
        assert!(request.contains("api/desktop/worker/ready"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Granted: nothing more to ask for, and nothing was restarted.
        assert!(regrant.lock().unwrap().0.is_none());
        let (reason, restart) = watch.finish().await;
        assert!(reason.is_none() && !restart);
    }

    #[tokio::test]
    async fn ready_offer_again_returns_sent_snapshot_and_delivery_status() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };

        let first_key = format!("readytest:{}", uuid::Uuid::new_v4().simple());
        let mid_flight_key = format!("readytest:{}", uuid::Uuid::new_v4().simple());
        crate::workload_rates::record_qualification(
            &first_key,
            &serde_json::json!({ "warmMilliseconds": 500.0 }),
            true,
        );

        // Case 1: Accepted response returns the exact snapshot sent before the request, even when
        // another measurement arrives while the HTTP request is in flight.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, received_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut chunk = [0u8; 4096];
            while !request.contains("hardwareProfile") {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0);
                request.push_str(&String::from_utf8_lossy(&chunk[..read]));
            }
            received_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let reply = r#"{"accepted":true,"modelKeys":["clip:a"]}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            request
        });

        let hardware = crate::hardware_profile::probe_live(
            crate::hardware_profile::HardwareContext::default(),
        );
        let offer = ReadyOffer {
            model_keys: vec!["clip:a".into()],
            providers: vec!["CPUExecutionProvider".into()],
            hardware: Some(hardware),
            regrant: Default::default(),
        };
        let worker =
            crate::ml_transport::WorkerTransport::test_direct(&format!("http://{addr}/"), true)
                .with_protocol_v3(true);

        let mid_key_clone = mid_flight_key.clone();
        let mutator = tokio::task::spawn_blocking(move || {
            received_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            crate::workload_rates::record_qualification(
                &mid_key_clone,
                &serde_json::json!({ "warmMilliseconds": 250.0 }),
                true,
            );
            release_tx.send(()).unwrap();
        });

        let (sent_rates, delivered) = offer.again(&worker).await;
        mutator.await.unwrap();
        let request = server.join().unwrap();
        assert!(delivered);
        let sent = sent_rates.expect("v3 hardware offer must report the sent rates snapshot");
        assert_eq!(sent.get(&first_key), Some(&7_200));
        assert!(
            !sent.contains_key(&mid_flight_key),
            "sent snapshot must reflect what went over the wire, not rates added mid-flight"
        );
        assert!(request.contains(&first_key));
        assert!(!request.contains(&mid_flight_key));

        // Case 2: Refused response reports delivered = false so callers do not advance baseline.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let reject_server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut chunk = [0u8; 4096];
            let _ = stream.read(&mut chunk);
            let reply = r#"{"accepted":false}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        });
        let worker =
            crate::ml_transport::WorkerTransport::test_direct(&format!("http://{addr}/"), true)
                .with_protocol_v3(true);
        let (sent_rates, delivered) = offer.again(&worker).await;
        reject_server.join().unwrap();
        assert!(!delivered);
        assert!(sent_rates
            .expect("snapshot should still be returned on attempted v3 send")
            .contains_key(&mid_flight_key));
    }

    fn server_limits() -> Arc<Mutex<ServerLimits>> {
        Arc::new(Mutex::new(ServerLimits {
            checked: std::time::Instant::now(),
            limits: Default::default(),
        }))
    }

    #[tokio::test]
    async fn a_changed_jobs_setting_reaches_a_working_computer_even_when_its_models_take_turns() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let inventory = serde_json::json!({"protocolVersion": 2, "workloads": [
            {"workload": "clip", "state": "eligible", "modelKeys": ["clip:a"], "concurrency": 5}
        ]});
        let signature = inventory_signature(&inventory);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Descriptions are offered to the graphics side only, so their limit is asked for there.
        let on_graphics = serde_json::json!({"protocolVersion": 2, "workloads": [
            {"workload": "description", "state": "eligible", "modelKeys": ["description:a"], "concurrency": 2},
            {"workload": "clip", "state": "eligible", "modelKeys": ["clip:a"], "concurrency": 7}
        ]});
        std::thread::spawn(move || {
            for reply in [inventory, on_graphics] {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0u8; 4096]);
                let reply = reply.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
            }
        });
        let limits = server_limits();
        // Last asked during an earlier set of models: due at once, not a full wait later.
        limits.lock().unwrap().checked = std::time::Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap();
        let followed = Arc::new(tokio::sync::Notify::new());
        let follow = followed.clone();
        let watch = DirectWatch::spawn(DirectWatchConfig {
            ready_offer: Default::default(),
            progress: quiet(),
            worker: Arc::new(crate::ml_transport::WorkerTransport::test_direct(
                &format!("http://{addr}/"),
                true,
            )),
            fetched: Arc::new(AtomicBool::new(false)),
            rest_ends: None,
            source: "a".repeat(40),
            provider: "CPUExecutionProvider".into(),
            signature,
            hardware_profile: None,
            model_recheck: Duration::from_secs(60),
            server_limits: limits.clone(),
            gpu_only: vec![GpuOnly {
                source: "a".repeat(40),
                provider: "MetalExecutionProvider".into(),
                workloads: ["description".to_owned()].into(),
            }],
            on_limits: Arc::new(move || follow.notify_one()),
            sample_fast: || crate::resource_policy::Snapshot {
                external_power: Some(true),
                unmetered: Some(true),
                available_memory: None,
            },
        });
        tokio::time::timeout(Duration::from_secs(5), followed.notified())
            .await
            .expect("the new limits were not followed");
        assert_eq!(limits.lock().unwrap().limits["clip"], 5);
        assert_eq!(limits.lock().unwrap().limits["description"], 2);
        assert!(limits.lock().unwrap().checked.elapsed() < Duration::from_secs(30));
        // The models stay loaded.
        let (reason, restart) = watch.finish().await;
        assert!(reason.is_none() && !restart);
    }

    #[test]
    fn each_graphics_runtime_sets_only_its_own_limits_and_rows() {
        let row = |workload: &str, state: &str| WorkloadStatus {
            workload: workload.into(),
            state: state.into(),
            model_names: Vec::new(),
            code: None,
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        let only = |provider: &str, workload: &str| GpuOnly {
            source: "a".repeat(40),
            provider: provider.into(),
            workloads: [workload.to_owned()].into(),
        };
        let gpu_only = [
            only("MetalExecutionProvider", "description"),
            only("ProGpuMps", "semantic-mask"),
        ];
        // Each answer lists both workloads, and a limit of one for the work it does not do.
        let answer = |provider: &str, description: (&str, u32), mask: (&str, u32)| {
            crate::provider_selection::Offered::sample(
                provider,
                vec![
                    row("description", description.0),
                    row("semantic-mask", mask.0),
                ],
                [
                    ("description".to_owned(), description.1),
                    ("semantic-mask".to_owned(), mask.1),
                ]
                .into(),
            )
        };
        let (mut limits, mut shown) = (
            std::collections::BTreeMap::new(),
            vec![row("description", "?"), row("semantic-mask", "?")],
        );
        for offered in [
            answer(
                "CoreMLExecutionProvider",
                ("eligible", 4),
                ("unsupported", 1),
            ),
            answer("ProGpuMps", ("unsupported", 1), ("eligible", 2)),
        ] {
            apply_offer(&gpu_only, &offered, &mut limits, &mut shown);
        }
        assert_eq!((limits["description"], limits["semantic-mask"]), (4, 2));
        assert!(shown.iter().all(|row| row.state == "eligible"));
    }

    #[tokio::test]
    async fn stalled_models_inventory_does_not_delay_cancel_or_watcher_exit() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (stalled_tx, stalled_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let stalled_tx = Arc::new(Mutex::new(Some(stalled_tx)));
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                // Send headers + partial body, then stall mid-body to simulate a hung `/models` read.
                let partial = r#"{"workloads":["#;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n{partial}"
                );
                let _ = stream.flush();
                if let Some(tx) = stalled_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
            }
        });

        let ok_resources = || crate::resource_policy::Snapshot {
            external_power: Some(true),
            unmetered: Some(true),
            available_memory: None,
        };

        // 1) Sign-out while `/models` is stalled mid-body wakes predictor and exits watcher promptly.
        let progress = quiet();
        let worker = Arc::new(crate::ml_transport::WorkerTransport::test_direct(
            &format!("http://{addr}/"),
            true,
        ));
        let watch = DirectWatch::spawn(DirectWatchConfig {
            ready_offer: Default::default(),
            progress: progress.clone(),
            worker,
            fetched: Arc::new(AtomicBool::new(false)),
            rest_ends: None,
            source: "a".repeat(40),
            provider: "CPUExecutionProvider".into(),
            signature: Vec::new(),
            hardware_profile: None,
            server_limits: server_limits(),
            gpu_only: Vec::new(),
            on_limits: Arc::new(|| {}),
            model_recheck: Duration::ZERO,
            sample_fast: ok_resources,
        });
        let mut cancel_rx = watch.cancel_rx.clone();
        tokio::time::timeout(Duration::from_secs(5), stalled_rx)
            .await
            .expect("/models request never reached mock server")
            .unwrap();

        let started = std::time::Instant::now();
        progress.cancelled.store(true, Ordering::Release);
        progress.wake.notify_waiters();

        tokio::time::timeout(Duration::from_secs(1), wait_watch_true(&mut cancel_rx))
            .await
            .expect("predictor cancel was delayed by stalled /models");
        tokio::time::timeout(Duration::from_secs(1), watch.finish())
            .await
            .expect("watcher exit was delayed by stalled /models");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown took too long: {:?}",
            started.elapsed()
        );
        let _ = release_tx.send(());

        // 2) User Pause signals `pause_rx` without hard-cancelling, and sign-out escalates immediately.
        let progress2 = quiet();
        let worker2 = Arc::new(crate::ml_transport::WorkerTransport::test_direct(
            &format!("http://{addr}/"),
            true,
        ));
        let watch2 = DirectWatch::spawn(DirectWatchConfig {
            ready_offer: Default::default(),
            progress: progress2.clone(),
            worker: worker2,
            fetched: Arc::new(AtomicBool::new(false)),
            rest_ends: None,
            source: "a".repeat(40),
            provider: "CPUExecutionProvider".into(),
            signature: Vec::new(),
            hardware_profile: None,
            server_limits: server_limits(),
            gpu_only: Vec::new(),
            on_limits: Arc::new(|| {}),
            model_recheck: Duration::from_secs(3600),
            sample_fast: ok_resources,
        });
        let mut pause_rx2 = watch2.pause_rx.clone();
        let mut cancel_rx2 = watch2.cancel_rx.clone();

        progress2.user_paused.store(true, Ordering::Release);
        progress2.wake.notify_waiters();
        tokio::time::timeout(Duration::from_secs(1), wait_watch_true(&mut pause_rx2))
            .await
            .expect("pause_rx did not fire on user pause");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !*cancel_rx2.borrow(),
            "user pause must not hard-cancel in-flight predictions"
        );

        progress2.cancelled.store(true, Ordering::Release);
        progress2.wake.notify_waiters();
        tokio::time::timeout(Duration::from_secs(1), wait_watch_true(&mut cancel_rx2))
            .await
            .expect("sign-out during pause did not escalate to hard cancel");
        let (reason, restart) = tokio::time::timeout(Duration::from_secs(1), watch2.finish())
            .await
            .expect("watcher did not exit cleanly");
        assert_eq!(reason.as_deref(), Some("user_paused"));
        assert!(!restart);
    }

    #[test]
    fn direct_mode_gating_and_cli_mismatch_fallback() {
        assert!(crate::native_runtime::supports_direct_mode(
            "ea52acac2cef1bf4e6ba1c8d07f625185ac1194d"
        ));
        assert!(crate::native_runtime::supports_direct_mode(
            "da044eba26913a6ee8339ac51071cc03bd244479"
        ));
        assert!(crate::native_runtime::supports_direct_mode(
            "172bdf687cba1f0a041a9c6d92497af355d4896c"
        ));
        // Epoch 16 runtime packs predate direct zero-qualification startup and must use qualification.
        assert!(!crate::native_runtime::supports_direct_mode(
            "eab833240036a10b33c1eff5155be154793143cc"
        ));
        assert!(!crate::native_runtime::supports_direct_mode(
            "8f59d32af167975a3469c53fa7d8f7dc96ae0aeb"
        ));
        assert!(exit_report_requires_qualification(Some(
            "exit status: 2: usage: native_runtime.py ... | native_runtime.py: error: native_binding_pair_required"
        )));
        assert!(!exit_report_requires_qualification(Some(
            "exit status: 1: RuntimeError: out of memory"
        )));
        assert!(!exit_report_requires_qualification(None));
    }

    #[tokio::test]
    async fn fd97_direct_startup_isolates_failing_cpu_workload_and_keeps_healthy_lanes_and_workloads(
    ) {
        assert!(contains_token(
            "valueerror: native_qwen_inventory_invalid",
            "qwen"
        ));
        assert!(!contains_token("network interface error", "face"));

        let cpu_lane = vec![
            StartupGroupMeta {
                workload: "description".into(),
                model_names: vec!["Qwen/Qwen2.5-VL-7B-Instruct".into()],
                engines: vec!["qwen-gguf".into()],
            },
            StartupGroupMeta {
                workload: "assistant-plan".into(),
                model_names: vec!["qwen3-8b-q4".into()],
                engines: vec!["qwen-gguf".into()],
            },
            StartupGroupMeta {
                workload: "inpaint".into(),
                model_names: vec!["frameleaf-inpaint".into()],
                engines: vec!["onnx".into()],
            },
            StartupGroupMeta {
                workload: "scan-split".into(),
                model_names: vec!["scan-split".into()],
                engines: vec!["onnx".into()],
            },
            StartupGroupMeta {
                workload: "speech-transcribe".into(),
                model_names: vec!["whisper-small".into()],
                engines: vec!["whisper".into()],
            },
            StartupGroupMeta {
                workload: "subject-matte".into(),
                model_names: vec!["frameleaf-florence2-sam2.1".into()],
                engines: vec!["torch".into()],
            },
        ];
        let mut probes = 0usize;
        let isolation = isolate_failed_groups(
            &cpu_lane,
            Clone::clone,
            "runtime_process_stopped",
            Some("exit status: 3: ValueError: native_qwen_inventory_invalid"),
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, deadline| {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(remaining <= Duration::from_secs(10) && !remaining.is_zero());
                probes += 1;
                let has_description = indices
                    .iter()
                    .any(|&i| cpu_lane[i].workload == "description");
                async move {
                    if has_description {
                        StartupProbeOutcome::Failed {
                            code: "runtime_process_stopped".into(),
                            exit_report: Some(
                                "exit status: 3: ValueError: native_qwen_inventory_invalid".into(),
                            ),
                        }
                    } else {
                        StartupProbeOutcome::Healthy
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(
            isolation.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert!(isolation.unresolved.is_empty());
        // Suspect partitioning groups `qwen-gguf` together and verifies the 4 non-qwen workloads in
        // a single probe, then isolates `description` from `assistant-plan` in <= 4 total probes.
        assert!(
            probes <= 4,
            "expected fast suspect-guided isolation, got {probes} probes"
        );

        // Applying quarantine to `Progress` marks `enrichment` (`description`) unavailable while
        // CoreML (`clip`, `face`) and surviving CPU workloads remain ready.
        let progress = quiet();
        progress.workloads(vec![
            WorkloadStatus {
                workload: "clip".into(),
                state: "eligible".into(),
                model_names: vec!["ViT-B-16-SigLIP-384__webli".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
            WorkloadStatus {
                workload: "face".into(),
                state: "eligible".into(),
                model_names: vec!["buffalo_l".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
            WorkloadStatus {
                workload: "enrichment".into(),
                state: "eligible".into(),
                model_names: vec!["Qwen/Qwen2.5-VL-7B-Instruct".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
        ]);
        for (wl, code) in &isolation.confirmed {
            progress.workload(wl, "unavailable", Some(code.clone()));
        }
        progress.workload("clip", "ready", None);
        progress.workload("face", "ready", None);
        let status = progress.status.lock().unwrap().clone();
        assert_eq!(status.workloads[0].state, "ready");
        assert_eq!(status.workloads[1].state, "ready");
        assert_eq!(status.workloads[2].state, "unavailable");
        assert_eq!(
            status.workloads[2].code.as_deref(),
            Some("runtime_process_stopped")
        );
    }

    #[tokio::test]
    async fn fd97_direct_startup_isolates_multiple_failing_workloads_and_whole_broken_lane() {
        let lane = vec![
            StartupGroupMeta {
                workload: "description".into(),
                model_names: vec!["Qwen3.5-4B".into()],
                engines: vec!["qwen-gguf".into()],
            },
            StartupGroupMeta {
                workload: "inpaint".into(),
                model_names: vec!["frameleaf-inpaint".into()],
                engines: vec!["onnx".into()],
            },
            StartupGroupMeta {
                workload: "speech-transcribe".into(),
                model_names: vec!["whisper-small".into()],
                engines: vec!["whisper".into()],
            },
        ];
        // Subcase A: 2 of 3 workloads fail -> both isolated, `speech-transcribe` survives.
        let mut isolation_a = isolate_failed_groups(
            &lane,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, _| {
                let bad = indices
                    .iter()
                    .any(|&i| matches!(lane[i].workload.as_str(), "description" | "inpaint"));
                async move {
                    if bad {
                        StartupProbeOutcome::Failed {
                            code: "runtime_process_stopped".into(),
                            exit_report: None,
                        }
                    } else {
                        StartupProbeOutcome::Healthy
                    }
                }
            },
        )
        .await
        .unwrap();
        isolation_a.confirmed.sort();
        assert_eq!(
            isolation_a.confirmed,
            vec![
                (
                    "description".to_owned(),
                    "runtime_process_stopped".to_owned()
                ),
                ("inpaint".to_owned(), "runtime_process_stopped".to_owned()),
            ]
        );
        assert!(isolation_a.unresolved.is_empty());

        // Subcase B: whole lane fails -> every workload on that lane is confirmed failed so any
        // sibling lane (e.g. CoreML) still starts and serves.
        let mut isolation_b = isolate_failed_groups(
            &lane,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |_, _| async {
                StartupProbeOutcome::Failed {
                    code: "runtime_process_stopped".into(),
                    exit_report: None,
                }
            },
        )
        .await
        .unwrap();
        isolation_b.confirmed.sort();
        assert_eq!(
            isolation_b.confirmed,
            vec![
                (
                    "description".to_owned(),
                    "runtime_process_stopped".to_owned()
                ),
                ("inpaint".to_owned(), "runtime_process_stopped".to_owned()),
                (
                    "speech-transcribe".to_owned(),
                    "runtime_process_stopped".to_owned()
                ),
            ]
        );
        assert!(isolation_b.unresolved.is_empty());
    }

    #[tokio::test]
    async fn fd97_direct_startup_surfaces_error_when_all_workloads_fail_and_handles_combination_and_cancel(
    ) {
        let all_cpu = vec![
            StartupGroupMeta {
                workload: "clip".into(),
                model_names: vec!["ViT-B-16-SigLIP-384__webli".into()],
                engines: vec![],
            },
            StartupGroupMeta {
                workload: "description".into(),
                model_names: vec!["Qwen3.5-4B".into()],
                engines: vec!["qwen-gguf".into()],
            },
        ];

        // 1) All workloads fail -> all marked unavailable -> `first_failure` surfaces the runtime
        // crash cleanly (which reconnect escalates to `runtime_crash_loop` after CRASH_LIMIT).
        let isolation = isolate_failed_groups(
            &all_cpu,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |_, _| async {
                StartupProbeOutcome::Failed {
                    code: "runtime_process_stopped".into(),
                    exit_report: None,
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(isolation.confirmed.len(), 2);
        let progress = quiet();
        progress.workloads(vec![
            WorkloadStatus {
                workload: "clip".into(),
                state: "eligible".into(),
                model_names: vec!["ViT-B-16-SigLIP-384__webli".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
            WorkloadStatus {
                workload: "enrichment".into(),
                state: "eligible".into(),
                model_names: vec!["Qwen3.5-4B".into()],
                code: None,
                reason: None,
                required_memory_bytes: None,
                device_memory_bytes: None,
                device_total_memory_bytes: None,
            },
        ]);
        for (wl, code) in &isolation.confirmed {
            progress.workload(wl, "unavailable", Some(code.clone()));
        }
        let failure = first_failure(&progress.status.lock().unwrap().workloads);
        assert_eq!(failure, "runtime_process_stopped");
        assert!(runtime_crash(&failure));

        // 2a) Transient combination glitch (both halves pass AND full-set retry passes):
        // must NOT quarantine either half.
        let transient_combo = isolate_failed_groups(
            &all_cpu,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |_, _| async { StartupProbeOutcome::Healthy },
        )
        .await
        .unwrap();
        assert!(transient_combo.confirmed.is_empty());
        assert!(transient_combo.unresolved.is_empty());

        // 2b) Confirmed 3-workload combination failure (`ocr` + `description` cannot coexist,
        // while `inpaint` works with either): retries full set, confirms incompatibility, keeps
        // core `ocr` AND compatible `inpaint`, quarantining ONLY `description`.
        let three_cpu = vec![
            StartupGroupMeta {
                workload: "ocr".into(),
                model_names: vec!["EN__PP-OCRv5_mobile".into()],
                engines: vec!["onnx".into()],
            },
            StartupGroupMeta {
                workload: "description".into(),
                model_names: vec!["Qwen3.5-4B".into()],
                engines: vec!["qwen-gguf".into()],
            },
            StartupGroupMeta {
                workload: "inpaint".into(),
                model_names: vec!["frameleaf-inpaint".into()],
                engines: vec!["onnx".into()],
            },
        ];
        let selective_combo = isolate_failed_groups(
            &three_cpu,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, _| {
                let has_ocr = indices.iter().any(|&i| three_cpu[i].workload == "ocr");
                let has_desc = indices
                    .iter()
                    .any(|&i| three_cpu[i].workload == "description");
                async move {
                    if has_ocr && has_desc {
                        StartupProbeOutcome::Failed {
                            code: "runtime_process_stopped".into(),
                            exit_report: None,
                        }
                    } else {
                        StartupProbeOutcome::Healthy
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            selective_combo.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert!(selective_combo.unresolved.is_empty());

        // 2c) Confirmed 2-workload combination failure: keeps core `clip` even if `exit_report`
        // hinted at `clip` and put `[clip]` into `drop_first` (Finding 6).
        let combo = isolate_failed_groups(
            &all_cpu,
            Clone::clone,
            "runtime_process_stopped",
            Some("exit status: 3: clip mentioned in log"),
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, _| {
                let single = indices.len() == 1;
                async move {
                    if single {
                        StartupProbeOutcome::Healthy
                    } else {
                        StartupProbeOutcome::Failed {
                            code: "runtime_process_stopped".into(),
                            exit_report: None,
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            combo.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert!(combo.unresolved.is_empty());

        // 3) Cancellation during probing aborts immediately without quarantining workloads.
        let interrupted = isolate_failed_groups(
            &all_cpu,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |_, _| async { StartupProbeOutcome::Interrupted(ProbeInterrupt::Cancelled) },
        )
        .await;
        assert_eq!(interrupted, Err(ProbeInterrupt::Cancelled));
    }

    #[tokio::test]
    async fn fd97_singleton_retry_inconclusive_timeouts_budget_exhaustion_and_deadline_cap() {
        let single = vec![StartupGroupMeta {
            workload: "description".into(),
            model_names: vec!["Qwen3.5-4B".into()],
            engines: vec!["qwen-gguf".into()],
        }];
        // Finding 3a: Singleton lane transient glitch -> confirmation probe returns Healthy ->
        // NOT quarantined, `resolve_direct_startup_isolation` asks for `RetryNormal`.
        let mut singleton_probes = 0usize;
        let transient = isolate_failed_groups(
            &single,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, _| {
                singleton_probes += 1;
                assert_eq!(indices, &[0]);
                async { StartupProbeOutcome::Healthy }
            },
        )
        .await
        .unwrap();
        assert_eq!(singleton_probes, 1);
        assert!(transient.confirmed.is_empty());
        assert!(transient.unresolved.is_empty());
        let progress = quiet();
        let mut quarantined = std::collections::BTreeMap::new();
        let (mut transient_retries, mut unresolved_retries) = (0, 0);
        assert_eq!(
            resolve_direct_startup_isolation(
                transient,
                &["description".into()],
                3,
                "runtime_process_stopped",
                &mut quarantined,
                &mut transient_retries,
                &mut unresolved_retries,
                &progress,
            ),
            DirectStartupAction::RetryNormal
        );
        assert!(quarantined.is_empty());
        assert_eq!(transient_retries, 1);

        // Finding 3b: Singleton lane reproducible failure -> confirmation probe fails -> confirmed!
        let reproducible = isolate_failed_groups(
            &single,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |_, _| async {
                StartupProbeOutcome::Failed {
                    code: "runtime_process_stopped".into(),
                    exit_report: None,
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            reproducible.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert_eq!(
            resolve_direct_startup_isolation(
                reproducible,
                &["description".into()],
                3,
                "runtime_process_stopped",
                &mut quarantined,
                &mut transient_retries,
                &mut unresolved_retries,
                &progress,
            ),
            DirectStartupAction::RestartDirect
        );
        assert!(quarantined.contains_key("description"));

        // Finding 4: Slow `keep` hits short probe deadline (`Inconclusive`) while `description`
        // crashes fast -> ONLY `description` is `confirmed`; slow `inpaint` stays `unresolved` and
        // is NOT quarantined when `RestartDirect` commits `confirmed`.
        let mixed = vec![
            StartupGroupMeta {
                workload: "inpaint".into(),
                model_names: vec!["frameleaf-inpaint".into()],
                engines: vec!["onnx".into()],
            },
            StartupGroupMeta {
                workload: "description".into(),
                model_names: vec!["Qwen3.5-4B".into()],
                engines: vec!["qwen-gguf".into()],
            },
        ];
        let mixed_res = isolate_failed_groups(
            &mixed,
            Clone::clone,
            "runtime_process_stopped",
            Some("ValueError: native_qwen_inventory_invalid"),
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            |indices, _| {
                let has_desc = indices.iter().any(|&i| mixed[i].workload == "description");
                async move {
                    if has_desc {
                        StartupProbeOutcome::Failed {
                            code: "runtime_process_stopped".into(),
                            exit_report: None,
                        }
                    } else {
                        StartupProbeOutcome::Inconclusive {
                            code: "runtime_not_ready".into(),
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mixed_res.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert_eq!(
            mixed_res.unresolved,
            vec![("inpaint".to_owned(), "runtime_not_ready".to_owned())]
        );
        let mut q2 = std::collections::BTreeMap::new();
        let (mut tr2, mut ur2) = (0, 0);
        assert_eq!(
            resolve_direct_startup_isolation(
                mixed_res,
                &["inpaint".into(), "description".into()],
                4,
                "runtime_process_stopped",
                &mut q2,
                &mut tr2,
                &mut ur2,
                &progress,
            ),
            DirectStartupAction::RestartDirect
        );
        assert!(q2.contains_key("description"));
        assert!(!q2.contains_key("inpaint"));

        // Finding 5: Probe-count budget exhaustion puts untested slices in `unresolved` (NEVER
        // `confirmed`), and `resolve_direct_startup_isolation` retries normal deadline first before
        // quarantining a hung sibling lane or failing the sole lane.
        let budget_res = isolate_failed_groups(
            &mixed,
            Clone::clone,
            "runtime_not_ready",
            None,
            0, // zero probe budget -> untested slice goes to `unresolved`
            Duration::from_secs(10),
            |_, _| async { unreachable!("must not dispatch probes when max_probes == 0") },
        )
        .await
        .unwrap();
        assert!(budget_res.confirmed.is_empty());
        assert_eq!(budget_res.unresolved.len(), 2);
        let mut q3 = std::collections::BTreeMap::new();
        let (mut tr3, mut ur3) = (0, 0);
        // First pass on sole lane -> RetryNormal (full deadline), nothing quarantined.
        assert_eq!(
            resolve_direct_startup_isolation(
                budget_res.clone(),
                &["inpaint".into(), "description".into()],
                2,
                "runtime_not_ready",
                &mut q3,
                &mut tr3,
                &mut ur3,
                &progress,
            ),
            DirectStartupAction::RetryNormal
        );
        assert!(q3.is_empty());
        // Second pass on sole lane where ALL workloads are unresolved -> Fail cleanly without
        // falsely quarantining untested workloads.
        assert_eq!(
            resolve_direct_startup_isolation(
                budget_res,
                &["inpaint".into(), "description".into()],
                2,
                "runtime_not_ready",
                &mut q3,
                &mut tr3,
                &mut ur3,
                &progress,
            ),
            DirectStartupAction::Fail("runtime_not_ready".into())
        );
        assert!(q3.is_empty());

        // Sole-lane partial unresolved (`ocr` passed while `description` timed out): pass 1
        // retries normal full deadline; pass 2 starts the verified `ocr` subset instead of failing.
        let partial_unresolved = IsolationResult {
            confirmed: Vec::new(),
            unresolved: vec![("description".into(), "runtime_not_ready".into())],
        };
        let mut q4 = std::collections::BTreeMap::new();
        let (mut tr4, mut ur4) = (0, 0);
        assert_eq!(
            resolve_direct_startup_isolation(
                partial_unresolved.clone(),
                &["ocr".into(), "description".into()],
                2,
                "runtime_not_ready",
                &mut q4,
                &mut tr4,
                &mut ur4,
                &progress,
            ),
            DirectStartupAction::RetryNormal
        );
        assert!(q4.is_empty());
        assert_eq!(
            resolve_direct_startup_isolation(
                partial_unresolved,
                &["ocr".into(), "description".into()],
                2,
                "runtime_not_ready",
                &mut q4,
                &mut tr4,
                &mut ur4,
                &progress,
            ),
            DirectStartupAction::RestartDirect
        );
        assert!(q4.contains_key("description"));
        assert!(!q4.contains_key("ocr"));

        // Finding 9: Single absolute `isolation_deadline` stops dispatching probes once elapsed and
        // passes the shared absolute deadline into each probe.
        let mut seen_remaining = Vec::new();
        let deadline_res = isolate_failed_groups(
            &mixed,
            Clone::clone,
            "runtime_process_stopped",
            None,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_millis(60),
            |_, deadline| {
                seen_remaining.push(deadline.saturating_duration_since(std::time::Instant::now()));
                async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    StartupProbeOutcome::Inconclusive {
                        code: "runtime_not_ready".into(),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(seen_remaining.len(), 1);
        assert!(seen_remaining[0] <= Duration::from_millis(60));
        assert!(deadline_res.confirmed.is_empty());
        assert_eq!(deadline_res.unresolved.len(), 2);
    }

    #[test]
    fn only_the_models_the_graphics_runtime_does_not_start_with_leave_it() {
        use crate::provider_selection::tests::{directory, plan_on};
        let manifest = "a".repeat(64);
        let lane = ["clip".to_owned(), "face".to_owned()];
        let code = "runtime_process_stopped";
        let at = |workload: &str| (workload.to_owned(), code.to_owned());
        let resolve = |confirmed: Vec<_>, unresolved: Vec<_>| {
            let root = directory();
            let mut plan = plan_on(&root, &manifest, "");
            let (mut transient, mut unsure) = (0, 0);
            let mut tries = 0;
            // As often as it takes: it must settle, not go round for ever.
            let action = loop {
                tries += 1;
                let isolation = IsolationResult {
                    confirmed: confirmed.clone(),
                    unresolved: unresolved.clone(),
                };
                match resolve_accelerated_start(
                    isolation,
                    &lane,
                    &mut plan,
                    &manifest,
                    code,
                    &mut transient,
                    &mut unsure,
                ) {
                    DirectStartupAction::RetryNormal => assert!(tries < 3),
                    action => break action,
                }
            };
            assert_eq!(action, DirectStartupAction::RestartDirect);
            std::fs::remove_dir_all(root).unwrap();
            let accelerated: Vec<String> = plan
                .providers()
                .into_iter()
                .filter(|item| item.provider != crate::provider_selection::CPU)
                .map(|item| item.workload)
                .collect();
            (tries, accelerated)
        };
        let names = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        // One model at fault: the other stays, at once.
        assert_eq!(resolve(vec![at("face")], vec![]), (1, names(&["clip"])));
        // Started with neither: the runtime is at fault, and is not started a third time.
        assert_eq!(resolve(vec![at("clip")], vec![at("face")]), (1, names(&[])));
        assert_eq!(
            resolve(vec![at("clip"), at("face")], vec![]),
            (1, names(&[]))
        );
        // Not known which: once more with all the time it needs, then without.
        assert_eq!(resolve(vec![], vec![at("face")]), (2, names(&["clip"])));
        assert_eq!(resolve(vec![], vec![]), (2, names(&[])));
    }

    #[tokio::test]
    async fn fd97_real_sidecar_lane_isolation_drops_crashing_qwen_and_serves_healthy_lane() {
        use ed25519_dalek::{Signer, SigningKey};
        use sha2::{Digest, Sha256};
        use std::fs;

        let source = "64eae8b8b2d8ef62db65f75bcc863f36667dd598";
        let catalogue = crate::model_catalogue::hydrate_catalogue_json(include_str!(
            "../../runtime/model-catalogue.json"
        ))
        .unwrap();
        let find_group =
            |workload: &str, provider: &str| -> Vec<crate::model_catalogue::ApprovedProfile> {
                let matching: Vec<&serde_json::Value> = catalogue["profiles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|p| {
                        p["runtimeSourceRevision"] == source
                            && p["workload"] == workload
                            && p["spec"]["provider"] == provider
                    })
                    .collect();
                let first_name = matching.first().unwrap()["modelName"].clone();
                matching
                    .into_iter()
                    .filter(|p| p["modelName"] == first_name)
                    .map(|p| crate::model_catalogue::ApprovedProfile::from_served(p).unwrap())
                    .collect()
            };

        // CoreML lane: `clip` + `face`. CPU lane: `ocr` (healthy) + `description` (qwen-gguf, crashes!).
        let clip_coreml = find_group("clip", "CoreMLExecutionProvider");
        let face_coreml = find_group("face", "CoreMLExecutionProvider");
        let ocr_cpu = find_group("ocr", "CPUExecutionProvider");
        let desc_cpu = find_group("description", "CPUExecutionProvider");
        assert_eq!(desc_cpu[0].engine(), Some("qwen-gguf"));

        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-fd97-real-{}", uuid::Uuid::new_v4()));
        crate::runtime_store::private_directory(&root).unwrap();
        for dir in [
            "payload",
            "store-cpu",
            "store-accel",
            "cache",
            "scratch",
            "compiler",
        ] {
            crate::runtime_store::private_directory(&root.join(dir)).unwrap();
        }

        // Fake signed sidecar binary: passes start gate, inspects `--spec` files, exits with
        // status 3 + `ValueError: native_qwen_inventory_invalid` if any spec uses `qwen-gguf`,
        // otherwise binds `--port` and answers `GET /ping` with 200 OK.
        let bin_name = if cfg!(windows) {
            "python.exe"
        } else {
            "python"
        };
        let src = root.join("compiler/sidecar.rs");
        fs::write(
            &src,
            r#"use std::{
    env, fs,
    io::{self, Read, Write},
    net::TcpListener,
};
fn main() {
    let mut gate = [0u8; 23];
    if io::stdin().read_exact(&mut gate).is_err() {
        std::process::exit(1);
    }
    let args: Vec<String> = env::args().collect();
    let mut port: u16 = 0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--spec" && i + 1 < args.len() {
            let content = fs::read_to_string(&args[i + 1]).unwrap_or_default();
            if content.contains("qwen-gguf") {
                eprintln!("ValueError: native_qwen_inventory_invalid");
                std::process::exit(3);
            }
            i += 2;
        } else if args[i] == "--port" && i + 1 < args.len() {
            port = args[i + 1].parse().unwrap_or(0);
            i += 2;
        } else {
            i += 1;
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { break };
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\nconnection: close\r\n\r\npong");
    }
}"#,
        )
        .unwrap();
        let compiled = root.join("compiler").join(bin_name);
        assert!(std::process::Command::new("rustc")
            .arg(&src)
            .arg("-o")
            .arg(&compiled)
            .status()
            .unwrap()
            .success());
        fs::copy(&compiled, root.join("payload").join(bin_name)).unwrap();
        let bytes = fs::read(root.join("payload").join(bin_name)).unwrap();

        let key = SigningKey::from_bytes(&[91; 32]);
        let install_lane = |store_dir: &str, provider: &str| {
            let store = crate::runtime_store::RuntimeStore::new(
                &root.join(store_dir),
                vec![key.verifying_key()],
                1,
            )
            .unwrap();
            let raw = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 1,
                "protocolVersion": 1,
                "epoch": 1,
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "provider": provider,
                "python": bin_name,
                "sourceRevision": source,
                "files": {
                    bin_name: {
                        "sha256": format!("{:x}", Sha256::digest(&bytes)),
                        "bytes": bytes.len()
                    }
                }
            }))
            .unwrap();
            let sig = key.sign(&raw).to_bytes();
            store
                .install_and_activate(&root.join("payload"), &raw, &sig)
                .unwrap();
            let installed = store.load_active_fast().unwrap().unwrap();
            let attestation = store.attestation_fast(&installed).unwrap();
            (installed, attestation)
        };
        let (cpu_rt, cpu_att) = install_lane("store-cpu", "CPUExecutionProvider");
        let (accel_rt, accel_att) = install_lane("store-accel", "CoreMLExecutionProvider");
        let (pro_rt, pro_att) = install_lane("store-pro", "ProGpuMps");
        let cpu_manifest = cpu_rt.manifest_sha256().to_owned();
        let pro_manifest = pro_rt.manifest_sha256().to_owned();
        let runtimes = crate::provider_selection::Runtimes::new(
            cpu_rt,
            cpu_att,
            Some(crate::provider_selection::Lane {
                installed: accel_rt,
                attestation: accel_att,
            }),
            Some(crate::provider_selection::Lane {
                installed: pro_rt,
                attestation: pro_att,
            }),
        );

        // The Pro GPU pack runs beside both, and takes only what is made for it.
        let generate = crate::model_catalogue::setup_profiles(
            "qwen-image-2.1",
            "64eae8b8b2d8ef62db65f75bcc863f36667dd598",
            "ProGpuMps",
        )
        .unwrap();
        assert_eq!(runtimes.direct_lane_manifest(&generate), pro_manifest);
        assert_ne!(runtimes.direct_lane_manifest(&clip_coreml), pro_manifest);
        let three = [ocr_cpu.clone(), clip_coreml.clone(), generate];
        let mut predictor = runtimes
            .start_direct(&three, &root.join("cache"), &root.join("scratch"), 1)
            .unwrap();
        let (_tx, mut three_cancel) = tokio::sync::watch::channel(false);
        predictor
            .wait_ready_with_deadline(&mut three_cancel, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(predictor.stop(), Ok(()));

        // A Metal description model runs on the CoreML runtime, under the name that one takes.
        let desc_metal = vec![desc_cpu[0].twin("MetalExecutionProvider", 1)];
        let accelerated = runtimes.accelerated().unwrap().manifest_sha256();
        assert_eq!(runtimes.direct_lane_manifest(&desc_metal), accelerated);
        assert_eq!(runtimes.direct_lane_manifest(&desc_cpu), cpu_manifest);
        let spec = desc_metal[0].spec_json("CoreMLExecutionProvider").unwrap();
        let spec: serde_json::Value = serde_json::from_slice(&spec).unwrap();
        assert_eq!(spec["provider"], "CoreMLExecutionProvider");

        // It does not start there: only it leaves, and search stays on the neural engine.
        let on_card = [clip_coreml.clone(), desc_metal.clone()];
        let plugged_in = || crate::resource_policy::Snapshot {
            external_power: Some(true),
            unmetered: Some(true),
            available_memory: None,
        };
        let DirectIsolationOutcome::Done(runtimes, isolation) = isolate_failed_direct_lane_with(
            runtimes,
            &on_card,
            &root.join("cache"),
            &root.join("scratch"),
            "runtime_process_stopped",
            None,
            &quiet(),
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            Duration::from_secs(30),
            plugged_in,
        )
        .await
        else {
            panic!("isolation was interrupted")
        };
        let stopped = |workload: &str| (workload.to_owned(), "runtime_process_stopped".to_owned());
        assert_eq!(isolation.confirmed, [stopped("description")]);
        assert!(isolation.unresolved.is_empty());

        let all_groups = vec![
            clip_coreml.clone(),
            face_coreml.clone(),
            ocr_cpu.clone(),
            desc_cpu.clone(),
        ];
        // 1) Initial startup fails on CPU lane due to `description` (`qwen-gguf`), while CoreML is fine.
        let mut predictor = runtimes
            .start_direct(&all_groups, &root.join("cache"), &root.join("scratch"), 1)
            .unwrap();
        let (_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let ready_err = predictor
            .wait_ready_with_deadline(&mut cancel_rx, Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_eq!(ready_err, "runtime_process_stopped");
        assert_eq!(predictor.failed_lane(), Some(cpu_manifest.as_str()));
        let exit_report = predictor.exit_report();
        assert!(
            exit_report
                .as_deref()
                .is_some_and(|r| r.contains("native_qwen_inventory_invalid")),
            "unexpected exit_report: {exit_report:?}"
        );
        assert_eq!(predictor.stop(), Ok(()));
        drop(predictor);

        // 2) Resource gate (Finding 8): on-battery / metered-network interrupts isolation BEFORE
        // probing and preserves `runtimes` without quarantining anything.
        let failed_lane_groups = runtimes.groups_for_lane(&cpu_manifest, &all_groups);
        assert_eq!(failed_lane_groups.len(), 2);
        let progress = quiet();
        let on_battery = || crate::resource_policy::Snapshot {
            external_power: Some(false),
            unmetered: Some(true),
            available_memory: None,
        };
        let (runtimes, interrupt) = match isolate_failed_direct_lane_with(
            runtimes,
            &failed_lane_groups,
            &root.join("cache"),
            &root.join("scratch"),
            &ready_err,
            exit_report.as_deref(),
            &progress,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            Duration::from_secs(30),
            on_battery,
        )
        .await
        {
            DirectIsolationOutcome::Interrupted(Some(rt), interrupt) => (rt, interrupt),
            _ => panic!("expected battery interruption preserving runtimes"),
        };
        assert_eq!(interrupt, ProbeInterrupt::Paused("on_battery".into()));

        // 3) Startup isolation with AC power + unmetered network probes ONLY the failed CPU lane
        // (`ocr` + `description`), confirms ONLY `description`, and keeps healthy `ocr` + CoreML.
        let ac_unmetered = || crate::resource_policy::Snapshot {
            external_power: Some(true),
            unmetered: Some(true),
            available_memory: None,
        };
        let (runtimes, isolation) = match isolate_failed_direct_lane_with(
            runtimes,
            &failed_lane_groups,
            &root.join("cache"),
            &root.join("scratch"),
            &ready_err,
            exit_report.as_deref(),
            &progress,
            STARTUP_ISOLATION_MAX_PROBES,
            Duration::from_secs(10),
            Duration::from_secs(30),
            ac_unmetered,
        )
        .await
        {
            DirectIsolationOutcome::Done(rt, isolation) => (rt, isolation),
            DirectIsolationOutcome::Interrupted(_, interrupt) => {
                panic!("isolation unexpectedly interrupted: {interrupt:?}")
            }
        };
        assert_eq!(
            isolation.confirmed,
            vec![(
                "description".to_owned(),
                "runtime_process_stopped".to_owned()
            )]
        );
        assert!(isolation.unresolved.is_empty());

        // 4) Restarting without quarantined `description` succeeds on BOTH CoreML (`clip`, `face`)
        // AND CPU (`ocr`)!
        let quarantined_set: std::collections::BTreeSet<String> =
            isolation.confirmed.into_iter().map(|(w, _)| w).collect();
        let surviving_groups: Vec<Vec<crate::model_catalogue::ApprovedProfile>> = all_groups
            .into_iter()
            .filter(|g| !quarantined_set.contains(g[0].model_key().split(':').next().unwrap()))
            .collect();
        assert_eq!(surviving_groups.len(), 3);
        let mut healthy_predictor = runtimes
            .start_direct(
                &surviving_groups,
                &root.join("cache"),
                &root.join("scratch"),
                1,
            )
            .unwrap();
        healthy_predictor
            .wait_ready_with_deadline(&mut cancel_rx, Duration::from_secs(10))
            .await
            .expect("surviving CoreML + CPU lanes must start cleanly");
        assert_eq!(healthy_predictor.stop(), Ok(()));
        drop(healthy_predictor);

        let _ = fs::remove_dir_all(&root);
    }
}

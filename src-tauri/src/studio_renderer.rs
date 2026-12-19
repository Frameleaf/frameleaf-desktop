//! FD-107: Studio exports on this computer. The app carries the server's own Studio worker, a private
//! browser, Node and FFmpeg as one signed component. While a server is connected and offers exports,
//! this keeps that worker running: it gets the worker its secret, starts it with nothing of this
//! app's environment, and ends its whole process tree on pause, disconnect, server switch and quit.
use crate::{
    ml_transport::{RenderAdmissionResponse, WorkerTransport},
    native_runtime::{listed_file, relative, Artifact},
    process_tree::ProcessTree,
    render_worker::{
        is_refusal, retry_after, server_origin, unless_stopped_render, wait_to_retry,
        RenderSignals, CHANGE_CHECK_INTERVAL, STOP_POLL,
    },
    runtime_store::{create_private_directory, read_bounded, write_new},
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    future::Future,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use url::Url;

/// In the app's signed runtime folder, and (for the worker's own files) in this app's data.
const FOLDER: &str = "studio-renderer";
const GIB: u64 = 1024 * 1024 * 1024;
/// From a start to the worker's first session: one small test render, and the server's answer.
const ADMISSION_LIMIT: Duration = Duration::from_secs(15 * 60);
const POWER_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Nobody has to approve exports, so a refusal ends as soon as the server or this app is updated.
const RETRY_LIMIT: Duration = Duration::from_secs(10 * 60);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    component: String,
    platform: String,
    architecture: String,
    studio_engine: String,
    entry_points: EntryPoints,
    files: BTreeMap<String, Artifact>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EntryPoints {
    worker: String,
    node: String,
    browser: String,
    /// Windows needs none: a job object ends the browser with the worker.
    guard: Option<String>,
    ffmpeg: String,
    ffprobe: String,
}

/// The renderer in this app. Every byte was hashed when the app was packaged; a launch checks the
/// signature over the file list, and that each file is there with its size.
#[derive(Clone)]
pub(crate) struct Renderer {
    engine: String,
    worker: PathBuf,
    node: PathBuf,
    browser: PathBuf,
    guard: Option<PathBuf>,
    ffmpeg: PathBuf,
    ffprobe: PathBuf,
}
impl Renderer {
    /// `None` when this app has no renderer, or a damaged one: it then offers no exports, and
    /// everything else carries on. `bundle` is the app's own runtime folder, whichever graphics
    /// card runtime is in use.
    pub(crate) fn locate(bundle: &Path) -> Option<Self> {
        let (_, keys) = crate::release_policy::trust().ok()?;
        Self::open(&plain(bundle).join(FOLDER), &keys).ok()
    }
    fn open(root: &Path, trusted: &[VerifyingKey]) -> Result<Self, String> {
        let raw = read_bounded(&root.join("manifest.json"), 8 * 1024 * 1024)?;
        let signature: [u8; 64] = read_bounded(&root.join("manifest.sig"), 64)?
            .try_into()
            .map_err(|_| "studio_renderer_signature_invalid")?;
        if !trusted.iter().any(|key| {
            key.verify_strict(&raw, &Signature::from_bytes(&signature))
                .is_ok()
        }) {
            return Err("studio_renderer_signature_invalid".into());
        }
        let manifest: Manifest =
            serde_json::from_slice(&raw).map_err(|_| "studio_renderer_manifest_invalid")?;
        if manifest.schema_version != 1
            || manifest.component != FOLDER
            || manifest.platform != std::env::consts::OS
            || manifest.architecture != std::env::consts::ARCH
            || manifest.entry_points.guard.is_none() != cfg!(windows)
        {
            return Err("studio_renderer_manifest_invalid".into());
        }
        let payload = root.join("payload");
        for (name, artifact) in &manifest.files {
            listed_file(&payload, name, artifact)?;
        }
        let entry = |name: &String| -> Result<PathBuf, String> {
            if !manifest.files.contains_key(name) {
                return Err("studio_renderer_manifest_invalid".into());
            }
            Ok(payload.join(relative(name)?))
        };
        let points = &manifest.entry_points;
        Ok(Self {
            worker: entry(&points.worker)?,
            node: entry(&points.node)?,
            browser: entry(&points.browser)?,
            guard: points.guard.as_ref().map(entry).transpose()?,
            ffmpeg: entry(&points.ffmpeg)?,
            ffprobe: entry(&points.ffprobe)?,
            engine: manifest.studio_engine,
        })
    }
}

/// Node and Chromium do not take Windows' `\\?\C:\` form of a path.
fn plain(path: &Path) -> PathBuf {
    path.to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .filter(|rest| !rest.starts_with("UNC"))
        .map_or_else(|| path.to_path_buf(), PathBuf::from)
}

/// The memory an export may use here: half of this computer's, at most 8 GiB. The server refuses a
/// worker with under 2 GiB, so with less than 4 GiB in the computer there are no exports.
pub(crate) fn working_memory(system: u64) -> Option<u64> {
    let bytes = (system / 2).min(8 * GIB) / GIB * GIB;
    (bytes >= 2 * GIB).then_some(bytes)
}

/// What one run of the worker keeps on disk, removed with it.
struct Folders {
    run: PathBuf,
    /// The worker's temporary folder: the browser's profile and unpacked copy, and test renders.
    scratch: PathBuf,
}
impl Folders {
    fn create(root: &Path) -> Result<Self, String> {
        let id = uuid::Uuid::new_v4().simple().to_string();
        let run = root.join(format!("run-{id}"));
        let scratch = scratch_of(&run).ok_or("studio_renderer_io_failed")?;
        let folders = Self { run, scratch };
        crate::runtime_store::private_directory(root)?;
        create_private_directory(&folders.run)?;
        create_private_directory(&folders.scratch)?;
        for name in ["trust", "work", "home"] {
            create_private_directory(&folders.run.join(name))?;
        }
        Ok(folders)
    }
}
/// Where the run in this folder keeps its temporary files; `None` when it is not a run's folder.
fn scratch_of(run: &Path) -> Option<PathBuf> {
    let id = run.file_name()?.to_str()?.strip_prefix("run-")?;
    uuid::Uuid::try_parse(id).ok()?;
    // macOS gives the whole path of a socket 104 bytes, and Chromium makes one in here.
    #[cfg(unix)]
    let scratch = std::fs::canonicalize("/tmp")
        .ok()?
        .join(format!("frameleaf-{}", id.get(..12)?));
    #[cfg(not(unix))]
    let scratch = run.join("tmp");
    Some(scratch)
}
/// What a crash left behind: a worker still running, its secret and its scratch files.
fn clear(root: &Path) {
    let scratch: Vec<_> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|run| scratch_of(&run.path()))
        .collect();
    crate::transcode_runner::clear(root, "node");
    scratch.iter().for_each(|folder| remove(folder));
}
fn remove(folder: &Path) {
    // The browser's own watchdog ends it a moment after the worker.
    for _ in 0..20 {
        if std::fs::remove_dir_all(folder).is_ok() || !folder.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
impl Drop for Folders {
    fn drop(&mut self) {
        remove(&self.scratch);
        remove(&self.run);
    }
}

/// All the worker is given: nothing of this app's own environment, and no secret.
fn environment(
    renderer: &Renderer,
    folders: &Folders,
    server: &Url,
    memory: u64,
) -> Result<Vec<(&'static str, OsString)>, String> {
    let folder = |program: &Path| program.parent().map(Path::to_path_buf);
    let mut search: Vec<PathBuf> = [folder(&renderer.ffmpeg), folder(&renderer.node)]
        .into_iter()
        .flatten()
        .collect();
    let home = folders.run.join("home");
    let mut variables: Vec<(&'static str, OsString)> = vec![
        ("FRAMELEAF_STUDIO_WORKER_SERVER_URL", server.as_str().into()),
        (
            "FRAMELEAF_STUDIO_WORKER_TRUST_DIR",
            folders.run.join("trust").into(),
        ),
        (
            "FRAMELEAF_STUDIO_WORKER_WORK_DIR",
            folders.run.join("work").into(),
        ),
        (
            "FRAMELEAF_STUDIO_WORKER_MEMORY_BYTES",
            memory.to_string().into(),
        ),
        ("FRAMELEAF_STUDIO_NODE", (&renderer.node).into()),
        ("FRAMELEAF_STUDIO_CHROMIUM", (&renderer.browser).into()),
        ("FFMPEG_PATH", (&renderer.ffmpeg).into()),
        ("FFPROBE_PATH", (&renderer.ffprobe).into()),
        ("HOME", (&home).into()),
        ("USERPROFILE", (&home).into()),
        ("LANG", "C".into()),
        // A home server's own certificate that this computer was told to trust.
        ("NODE_USE_SYSTEM_CA", "1".into()),
    ];
    for name in ["TMPDIR", "TMP", "TEMP"] {
        variables.push((name, (&folders.scratch).into()));
    }
    if let Some(guard) = &renderer.guard {
        variables.push(("FRAMELEAF_STUDIO_BROWSER_GUARD", guard.into()));
    }
    #[cfg(unix)]
    search.extend(["/usr/bin", "/bin"].map(PathBuf::from));
    #[cfg(windows)]
    {
        let system = plain(&crate::windows_protection::system_root()?);
        search.push(system.join("System32"));
        // Windows expands it in shell paths even when the child has a folder of its own.
        if let Some(drive) = system.to_str().and_then(|text| text.get(..2)) {
            variables.push(("SystemDrive", drive.into()));
        }
        variables.push(("SystemRoot", system.into()));
        variables.push((
            "NODE_OPTIONS",
            "--preserve-symlinks --preserve-symlinks-main".into(),
        ));
    }
    let search = std::env::join_paths(search).map_err(|_| "studio_renderer_io_failed")?;
    variables.push(("PATH", search));
    Ok(variables)
}

/// The worker's process tree. Dropping it ends every process, then removes its folders.
struct Running {
    child: Child,
    tree: ProcessTree,
    _folders: Folders,
}
impl Running {
    /// Ends every process; whether none is left.
    fn end(&mut self) -> bool {
        self.tree
            .terminate_and_confirm(&mut self.child, Duration::from_secs(2))
            .is_ok()
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.end();
    }
}
/// Ends the worker, and goes on until none of its processes is left or the app needs no more of it.
async fn end(mut running: Running, signals: &RenderSignals<'_>) {
    loop {
        let mut ending = tauri::async_runtime::spawn_blocking(move || {
            let gone = running.end();
            (running, gone)
        });
        let stopped = loop {
            match tokio::time::timeout(POWER_CHECK_INTERVAL, &mut ending).await {
                Ok(stopped) => break stopped,
                // A process held up in the system: the thread keeps it, and clears up after it.
                Err(_) if signals.over() => return,
                Err(_) => {}
            }
        };
        match stopped {
            Ok((left, false)) if !signals.over() => running = left,
            Ok((left, _)) => {
                let _ = tauri::async_runtime::spawn_blocking(move || drop(left)).await;
                return;
            }
            Err(_) => return,
        }
        tokio::time::sleep(POWER_CHECK_INTERVAL).await;
    }
}

/// What the worker says about itself that matters here. Nothing it prints is kept or logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Admitted,
    /// Not admitted: whether someone (the server, or the test render) said no, rather than the
    /// server not answering.
    NotAdmitted {
        refused: bool,
    },
    ExportStarted,
    ExportEnded,
}
fn event(line: &str) -> Option<Event> {
    let line = line.strip_prefix("[studio-worker] ")?;
    if line.starts_with("Admitted until ") {
        return Some(Event::Admitted);
    }
    if let Some(reason) = line.strip_prefix("Admission failed (") {
        let status = reason.split(')').next().unwrap_or_default();
        let refused = match status.parse::<u16>() {
            Ok(status) => is_refusal(&format!("server_http_{status}")),
            Err(_) => !(reason.starts_with("fetch failed") || reason.contains("due to timeout")),
        };
        return Some(Event::NotAdmitted { refused });
    }
    if line.starts_with("The conformance render produced no verified MP4") {
        return Some(Event::NotAdmitted { refused: true });
    }
    // It asks for another only when it has none in hand.
    if line.starts_with("Claim request failed") {
        return Some(Event::ExportEnded);
    }
    if line.starts_with("Claimed export ") {
        return Some(Event::ExportStarted);
    }
    let outcome = line.strip_prefix("Export ")?.split(' ').nth(1)?;
    matches!(
        outcome,
        "completed" | "cancelled" | "stopped:" | "failed:" | "ended"
    )
    .then_some(Event::ExportEnded)
}

fn start(
    renderer: &Renderer,
    root: &Path,
    server: &Url,
    memory: u64,
    admission: &RenderAdmissionResponse,
) -> Result<(Running, UnboundedReceiver<Event>), String> {
    let folders = Folders::create(root)?;
    let trust = serde_json::json!({
        "version": 1,
        "workerId": admission.render_worker_id,
        "enrolmentSecret": admission.enrollment_secret,
    });
    write_new(
        &folders.run.join("trust").join("enrolment.json"),
        trust.to_string().as_bytes(),
    )?;
    let mut command = Command::new(&renderer.node);
    command
        .arg(&renderer.worker)
        .current_dir(&folders.run)
        .env_clear()
        .envs(environment(renderer, &folders, server, memory)?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, tree) = crate::process_tree::spawn_attached(&mut command)?;
    // For `transcode_runner::clear` at the next launch, should this app crash.
    #[cfg(unix)]
    if let Some(identity) = crate::process_tree::ProcessIdentity::of(child.id()) {
        if let Ok(raw) = serde_json::to_vec(&identity) {
            let _ = write_new(
                &folders.run.join(crate::transcode_runner::PROCESS_RECORD),
                &raw,
            );
        }
    }
    let stdout = child.stdout.take();
    let running = Running {
        child,
        tree,
        _folders: folders,
    };
    let (said, events) = unbounded_channel();
    let stdout = stdout.ok_or("studio_renderer_start_failed")?;
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            if let Some(event) = event(&String::from_utf8_lossy(&line)) {
                if said.send(event).is_err() {
                    break;
                }
            }
        }
    });
    Ok((running, events))
}

/// Tells the AI models an export is running (`resource_policy`), for as long as it is.
struct ExportFlag(bool);
impl ExportFlag {
    fn set(&mut self, running: bool) {
        self.0 = running;
        crate::resource_policy::studio_export(running);
    }
}
impl Drop for ExportFlag {
    fn drop(&mut self) {
        self.set(false);
    }
}

async fn low_power() -> bool {
    refuses(crate::resource_policy::sample_fast).await
}
async fn refuses(sample: fn() -> crate::resource_policy::Snapshot) -> bool {
    tauri::async_runtime::spawn_blocking(sample)
        .await
        .is_ok_and(|status| status.refusal_while_loaded().is_some())
}

/// Follows a running worker until it has to be ended. `Ok`: on purpose. `Err`: start another only
/// after a pause. An export in hand is given up only for a pause, a stop or a failure.
async fn follow<F: Future<Output = bool>>(
    events: &mut UnboundedReceiver<Event>,
    export: &mut ExportFlag,
    failures: &mut u32,
    signals: &RenderSignals<'_>,
    mut moved: impl FnMut() -> F,
) -> Result<(), String> {
    let now = tokio::time::Instant::now;
    let mut admitted = false;
    let give_up = now() + ADMISSION_LIMIT;
    let mut power_check = now() + POWER_CHECK_INTERVAL;
    let mut address_check = now() + CHANGE_CHECK_INTERVAL;
    loop {
        if signals.stop_work() {
            return Ok(());
        }
        match tokio::time::timeout(STOP_POLL, events.recv()).await {
            Ok(Some(Event::Admitted)) => {
                admitted = true;
                // A new session: an export of the last one whose end was not said is over.
                export.set(false);
                *failures = 0;
            }
            // The worker would ask again every 15 seconds with the same secret.
            Ok(Some(Event::NotAdmitted { refused: true })) => {
                return Err("studio_worker_refused".into())
            }
            Ok(Some(Event::NotAdmitted { refused: false })) => {
                return Err("studio_worker_admission_interrupted".into())
            }
            Ok(Some(Event::ExportStarted)) => export.set(true),
            Ok(Some(Event::ExportEnded)) => export.set(false),
            Ok(None) => return Err("studio_worker_exited".into()),
            Err(_) => {}
        }
        if !admitted && now() >= give_up {
            return Err("studio_worker_start_timeout".into());
        }
        if export.0 {
            continue;
        }
        if now() >= power_check {
            if low_power().await {
                return Ok(());
            }
            power_check = now() + POWER_CHECK_INTERVAL;
        }
        if now() >= address_check {
            if moved().await {
                return Ok(());
            }
            address_check = now() + CHANGE_CHECK_INTERVAL;
        }
    }
}

/// Whether the server gives this computer Studio exports. Servers 1.3.16 to 1.3.21 answer with every
/// kind they know, `studio_preview` too, which is never asked for here, and then admit no such
/// worker: each try would cost a test render.
fn offers_exports(kinds: &[String]) -> bool {
    let listed = |wanted: &str| kinds.iter().any(|kind| kind == wanted);
    listed("studio_export") && !listed("studio_preview")
}

/// One run of the worker, from a new secret to its end.
async fn session(
    worker: &WorkerTransport,
    root: &Path,
    renderer: &Renderer,
    memory: u64,
    failures: &mut u32,
    signals: &RenderSignals<'_>,
) -> Result<(), String> {
    let address = || async {
        let (_, base) = worker.transcode_upload_target("").await?;
        server_origin(base)
    };
    let server = address().await?;
    // The worker looks names up by itself, so a plain-HTTP name must lead home now
    // (`connection::HomeResolver` sees to it for this app's own connections).
    crate::connection::refresh_home(&server).await;
    if !crate::connection::leads_home_now(&server) {
        return Err("studio_worker_server_interrupted".into());
    }
    let admission = worker
        .render_admission(None, None, None, &["studio_export"], Some(&renderer.engine))
        .await?;
    if !offers_exports(&admission.kinds) {
        return Err("studio_export_not_offered".into());
    }
    // On battery, paused or disconnected while the server answered.
    if refuses(crate::resource_policy::sample_now).await || signals.stop_work() {
        return Ok(());
    }
    let (running, mut events) = {
        let (renderer, root, server) = (renderer.clone(), root.to_path_buf(), server.clone());
        tauri::async_runtime::spawn_blocking(move || {
            start(&renderer, &root, &server, memory, &admission)
        })
        .await
        .map_err(|_| "studio_renderer_start_failed")??
    };
    let moved = || async {
        // The address is behind the AI work's lock: if that is busy, look again in a minute.
        tokio::time::timeout(Duration::from_secs(1), address())
            .await
            .is_ok_and(|now| now.is_ok_and(|now| now != server))
    };
    // Until the worker is gone: what it uses is not free for the AI models before that.
    let mut export = ExportFlag(false);
    let outcome = follow(&mut events, &mut export, failures, signals, moved).await;
    end(running, signals).await;
    outcome
}

/// Renders the server's Studio exports here until cancelled or ended.
///
/// ponytail: `turn` is one lock, kept by whichever of this and `render_worker::run` the server
/// admitted first, because the server knows this computer as one render worker. No server offers
/// both kinds of job to one computer today; one that does should give each its own worker.
pub(crate) async fn run(
    worker: &WorkerTransport,
    data: &Path,
    renderer: Renderer,
    memory: u64,
    turn: &tokio::sync::Mutex<()>,
    signals: RenderSignals<'_>,
) {
    let root = plain(data).join(FOLDER);
    let left = root.clone();
    let _ = tauri::async_runtime::spawn_blocking(move || clear(&left)).await;
    let mut failures = 0u32;
    while !signals.over() {
        if signals.stop_work() || low_power().await {
            wait_to_retry(
                POWER_CHECK_INTERVAL,
                CHANGE_CHECK_INTERVAL,
                &signals,
                || false,
            )
            .await;
            continue;
        }
        let outcome = {
            let Some(_turn) = unless_stopped_render(&signals, turn.lock()).await else {
                continue;
            };
            session(worker, &root, &renderer, memory, &mut failures, &signals).await
        };
        if let Err(code) = outcome {
            eprintln!("studio renderer: {code}");
            failures = failures.saturating_add(1);
            let pause = retry_after(failures, is_refusal(&code)).min(RETRY_LIMIT);
            wait_to_retry(pause, CHANGE_CHECK_INTERVAL, &signals, || false).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[cfg(unix)]
    use std::sync::atomic::Ordering;
    use std::{fs, sync::atomic::AtomicBool};

    const ENGINE: &str = "4d62e8082c5eb387a96275bcbd323d28f6e41a62";

    struct Temporary(PathBuf);
    impl Temporary {
        fn new() -> Self {
            let root = fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("frameleaf-studio-{}", uuid::Uuid::new_v4()));
            create_private_directory(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Temporary {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A signed renderer whose files hold `contents`; its Node is `node`.
    fn renderer(root: &Path, node: &str, change: impl FnOnce(&mut serde_json::Value)) -> [u8; 32] {
        let mut files = serde_json::Map::new();
        for name in [
            "studio/worker.mjs",
            "node/node",
            "browser/chrome",
            "browser/guard",
            "media-tools/ffmpeg",
            "media-tools/ffprobe",
        ] {
            let path = root.join("payload").join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, node).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
            files.insert(
                name.into(),
                serde_json::json!({ "bytes": node.len(), "sha256": "a".repeat(64) }),
            );
        }
        let mut points = serde_json::json!({
            "worker": "studio/worker.mjs",
            "node": "node/node",
            "browser": "browser/chrome",
            "ffmpeg": "media-tools/ffmpeg",
            "ffprobe": "media-tools/ffprobe",
        });
        if !cfg!(windows) {
            points["guard"] = "browser/guard".into();
        }
        let mut manifest = serde_json::json!({
            "schemaVersion": 1,
            "component": FOLDER,
            "platform": std::env::consts::OS,
            "architecture": std::env::consts::ARCH,
            "sourceRevision": "b".repeat(40),
            "studioEngine": ENGINE,
            "entryPoints": points,
            "files": files,
        });
        change(&mut manifest);
        let raw = manifest.to_string();
        let key = SigningKey::from_bytes(&[7; 32]);
        fs::write(root.join("manifest.json"), &raw).unwrap();
        fs::write(
            root.join("manifest.sig"),
            key.sign(raw.as_bytes()).to_bytes(),
        )
        .unwrap();
        key.verifying_key().to_bytes()
    }
    fn open(root: &Path, key: [u8; 32]) -> Result<Renderer, String> {
        Renderer::open(root, &[VerifyingKey::from_bytes(&key).unwrap()])
    }

    #[test]
    fn only_a_complete_renderer_signed_for_this_computer_is_used() {
        let root = Temporary::new();
        let key = renderer(&root.0, "program", |_| {});
        assert_eq!(open(&root.0, key).unwrap().engine, ENGINE);
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(open(&root.0, other).is_err());
        // Presence and size are checked at a launch; the bytes were hashed when it was packaged.
        let tool = root.0.join("payload/media-tools/ffprobe");
        fs::write(&tool, "PROGRAM").unwrap();
        assert!(open(&root.0, key).is_ok());
        fs::write(&tool, "cut").unwrap();
        assert!(open(&root.0, key).is_err());
        fs::remove_file(&tool).unwrap();
        assert!(open(&root.0, key).is_err());
        let key = renderer(&root.0, "program", |m| m["architecture"] = "other".into());
        assert!(open(&root.0, key).is_err());
        let key = renderer(&root.0, "program", |m| {
            m["entryPoints"]["node"] = "node/unlisted".into();
        });
        assert!(open(&root.0, key).is_err());
        // An app without one.
        assert!(Renderer::locate(&root.0).is_none());
    }

    #[test]
    fn the_worker_gets_half_the_memory_up_to_eight_gigabytes() {
        assert_eq!(working_memory(0), None);
        assert_eq!(working_memory(4 * GIB - 1), None);
        assert_eq!(working_memory(4 * GIB), Some(2 * GIB));
        assert_eq!(working_memory(15 * GIB + 5), Some(7 * GIB));
        assert_eq!(working_memory(64 * GIB), Some(8 * GIB));
    }

    #[test]
    fn windows_long_paths_are_given_in_their_plain_form() {
        assert_eq!(plain(Path::new(r"\\?\C:\App")), Path::new(r"C:\App"));
        assert_eq!(
            plain(Path::new(r"\\?\UNC\nas\x")),
            Path::new(r"\\?\UNC\nas\x")
        );
        assert_eq!(plain(Path::new("/opt/App")), Path::new("/opt/App"));
    }

    #[test]
    fn the_workers_own_words_say_when_it_renders_and_when_to_back_off() {
        let said = |text: &str| event(&format!("[studio-worker] {text}"));
        assert_eq!(
            said("Admitted until 2027-01-01T00:00:00Z (GPU, 8 GiB)"),
            Some(Event::Admitted)
        );
        for (reason, refused) in [
            ("403", true),
            ("400", true),
            ("503", false),
            ("429", false),
            ("fetch failed", false),
            ("The operation was aborted due to timeout", false),
            ("WORKER_ADMISSION_INVALID", true),
        ] {
            assert_eq!(
                said(&format!("Admission failed ({reason}); retrying")),
                Some(Event::NotAdmitted { refused }),
                "{reason}"
            );
        }
        assert_eq!(
            said("The conformance render produced no verified MP4; not offering exports. Retrying in 10 minutes."),
            Some(Event::NotAdmitted { refused: true })
        );
        assert_eq!(
            said("Claimed export 1234 (attempt 1)"),
            Some(Event::ExportStarted)
        );
        assert_eq!(
            said("Claim request failed (fetch failed)"),
            Some(Event::ExportEnded)
        );
        for end in [
            "completed",
            "cancelled by its owner",
            "stopped: LEASE_LOST",
            "failed: storage_full",
            "ended unexpectedly: x",
        ] {
            assert_eq!(
                said(&format!("Export 1234 {end}")),
                Some(Event::ExportEnded),
                "{end}"
            );
        }
        assert_eq!(
            said("Export 1234: reusing the artifact a previous attempt finished"),
            None
        );
        assert_eq!(event("Admitted until tomorrow"), None);
    }

    #[cfg(unix)]
    fn admission() -> RenderAdmissionResponse {
        RenderAdmissionResponse {
            render_worker_id: "worker".into(),
            enrollment_secret: "the-secret".into(),
            destination: String::new(),
            kinds: vec!["studio_export".into()],
        }
    }

    #[test]
    fn a_server_that_lists_every_kind_gives_no_exports() {
        let offers = |kinds: &[&str]| {
            offers_exports(
                &kinds
                    .iter()
                    .map(|kind| kind.to_string())
                    .collect::<Vec<_>>(),
            )
        };
        // Server 1.3.22.
        assert!(offers(&["studio_export"]));
        // Servers 1.3.16 to 1.3.21.
        assert!(!offers(&[
            "restoration",
            "restoration_preview",
            "quick_edit",
            "studio_export",
            "studio_preview",
        ]));
        assert!(!offers(&["restoration"]));
    }

    #[test]
    fn the_worker_is_told_where_things_are_and_never_the_secret() {
        let root = Temporary::new();
        let key = renderer(&root.0, "program", |_| {});
        let renderer = open(&root.0, key).unwrap();
        let folders = Folders::create(&root.0.join("data")).unwrap();
        let server = Url::parse("http://192.168.1.20:2283").unwrap();
        let variables: BTreeMap<_, _> = environment(&renderer, &folders, &server, 2 * GIB)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            variables["FRAMELEAF_STUDIO_WORKER_SERVER_URL"],
            "http://192.168.1.20:2283/"
        );
        assert_eq!(
            variables["FRAMELEAF_STUDIO_WORKER_MEMORY_BYTES"],
            "2147483648"
        );
        assert_eq!(
            variables.contains_key("FRAMELEAF_STUDIO_BROWSER_GUARD"),
            !cfg!(windows)
        );
        assert_eq!(variables["TMPDIR"], folders.scratch.as_os_str());
        assert_eq!(variables["NODE_USE_SYSTEM_CA"], "1");
        let search: Vec<_> = std::env::split_paths(&variables["PATH"]).collect();
        assert_eq!(search[0], root.0.join("payload").join("media-tools"));
        let (run, scratch) = (folders.run.clone(), folders.scratch.clone());
        drop(folders);
        assert!(!run.exists() && !scratch.exists());
    }

    #[test]
    fn what_a_crash_left_is_removed_with_its_scratch_files() {
        let root = Temporary::new();
        let data = root.0.join("data");
        let folders = Folders::create(&data).unwrap();
        fs::write(folders.scratch.join("profile"), "left").unwrap();
        let (run, scratch) = (folders.run.clone(), folders.scratch.clone());
        std::mem::forget(folders);
        fs::create_dir(data.join("run-other")).unwrap();
        clear(&data);
        assert!(!run.exists() && !scratch.exists());
    }

    /// A shell script stands in for the worker: it says what the worker would, and then waits.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stopped_worker_is_ended_with_its_secret_and_its_files() {
        use std::os::unix::fs::PermissionsExt;
        let root = Temporary::new();
        let script = "test \"$#\" = 0 || exit 1\n\
            test -f \"$FRAMELEAF_STUDIO_WORKER_TRUST_DIR/enrolment.json\" || exit 1\n\
            echo '[studio-worker] Admitted until tomorrow'\n\
            sleep 600\n";
        let key = renderer(&root.0, script, |_| {});
        let mut renderer = open(&root.0, key).unwrap();
        renderer.node = "/bin/sh".into();
        let server = Url::parse("http://192.168.1.20:2283").unwrap();
        let data = root.0.join("data");
        let (running, mut events) =
            start(&renderer, &data, &server, 2 * GIB, &admission()).unwrap();
        let run = running._folders.run.clone();
        let trust = run.join("trust/enrolment.json");
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&trust).unwrap()).unwrap();
        assert_eq!(
            saved,
            serde_json::json!({ "version": 1, "workerId": "worker", "enrolmentSecret": "the-secret" })
        );
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&trust), 0o600);
        assert_eq!(mode(trust.parent().unwrap()), 0o700);

        let (off, paused) = (AtomicBool::new(false), AtomicBool::new(false));
        let signals = RenderSignals {
            cancelled: &off,
            paused: &paused,
            ended: &off,
        };
        let (mut failures, mut export) = (3, ExportFlag(false));
        let pausing = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            paused.store(true, Ordering::Release);
        };
        let (outcome, ()) = tokio::join!(
            follow(
                &mut events,
                &mut export,
                &mut failures,
                &signals,
                || async { false }
            ),
            pausing
        );
        assert_eq!(outcome, Ok(()));
        assert_eq!(failures, 0);
        let pid = running.child.id() as i32;
        end(running, &signals).await;
        assert!(!run.exists());
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[tokio::test]
    async fn a_refused_unreachable_or_ended_worker_is_left_for_a_while() {
        let off = AtomicBool::new(false);
        let signals = RenderSignals {
            cancelled: &off,
            paused: &off,
            ended: &off,
        };
        for (said, code, refusal) in [
            (
                Some(Event::NotAdmitted { refused: true }),
                "studio_worker_refused",
                true,
            ),
            (
                Some(Event::NotAdmitted { refused: false }),
                "studio_worker_admission_interrupted",
                false,
            ),
            (None, "studio_worker_exited", true),
        ] {
            let (sender, mut events) = unbounded_channel();
            if let Some(said) = said {
                sender.send(said).unwrap();
            }
            drop(sender);
            let mut failures = 1;
            let outcome = follow(
                &mut events,
                &mut ExportFlag(false),
                &mut failures,
                &signals,
                || async { false },
            )
            .await;
            assert_eq!(outcome, Err(code.to_owned()));
            assert_eq!(failures, 1);
            assert_eq!(is_refusal(code), refusal);
        }
        // What the server answers when it will not have this computer render.
        assert!(is_refusal("server_http_403"));
        assert!(retry_after(12, true) >= Duration::from_secs(6 * 60 * 60));
    }
}

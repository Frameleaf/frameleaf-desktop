//! Signed private runtimes; no shell, ambient Python or server-selected executable.
mod metal;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(crate) sha256: String,
    pub(crate) bytes: u64,
}
#[derive(Clone, Copy, Default, Deserialize)]
enum ModuleNamespace {
    #[default]
    #[serde(rename = "frameleaf_ml")]
    Frameleaf,
}
impl ModuleNamespace {
    fn prefix(self) -> &'static str {
        match self {
            Self::Frameleaf => "frameleaf_ml",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    protocol_version: u32,
    epoch: u64,
    platform: String,
    architecture: String,
    provider: String,
    python: String,
    source_revision: String,
    #[serde(default)]
    module_namespace: ModuleNamespace,
    #[serde(default)]
    device_observer: Option<metal::Descriptor>,
    files: BTreeMap<String, Artifact>,
}

/// Runtime sources whose `native_runtime.py` supports direct zero-qualification startup
/// (`--spec` without `--qualification-report` via `NativeBindingSet.load_direct`).
/// Older packs (such as epoch 16's `eab8332400` and `8f59d32af1`) exit with status 2
/// (`native_binding_pair_required`) unless `--qualification-report` is paired with every `--spec`.
const DIRECT_MODE_RUNTIMES: &[&str] = &[
    "ea52acac2cef1bf4e6ba1c8d07f625185ac1194d",
    "da044eba26913a6ee8339ac51071cc03bd244479",
    "172bdf687cba1f0a041a9c6d92497af355d4896c",
    "64eae8b8b2d8ef62db65f75bcc863f36667dd598",
    "efe40ba9722bc39d1bb79ebc7764197e60c8e5cf",
    "1e3da43d0e06a9050545bc45593686ced98b3332",
    "49cd52ffcb3a82267947ae29e0da316c907b372a",
    #[cfg(test)]
    "dddddddddddddddddddddddddddddddddddddddd",
];

/// What the catalogue calls the graphics side of llama.cpp in a runtime that names its provider
/// after ONNX Runtime: the CoreML pack's is built with Metal, the OpenVINO pack's with Vulkan.
pub(crate) fn llama_provider(runtime_provider: &str) -> Option<&'static str> {
    match runtime_provider {
        "CoreMLExecutionProvider" => Some("MetalExecutionProvider"),
        "OpenVINOExecutionProvider" => Some("VulkanExecutionProvider"),
        _ => None,
    }
}

pub(crate) fn provider_matches_runtime(
    runtime_provider: &str,
    engine: &str,
    spec_provider: &str,
) -> bool {
    if !valid_runtime_provider(spec_provider) {
        return false;
    }
    if engine == "qwen-gguf" {
        spec_provider == runtime_provider
            || llama_provider(runtime_provider) == Some(spec_provider)
            || (runtime_provider == "ProGpuMps"
                && matches!(spec_provider, "MetalExecutionProvider" | "ProGpuMps"))
            || (runtime_provider == "ProGpuCuda"
                && matches!(spec_provider, "CUDAExecutionProvider" | "ProGpuCuda"))
    } else {
        spec_provider == runtime_provider
            || (runtime_provider == "CUDAExecutionProvider" && spec_provider == "nv_tensorrt_rtx")
            || (runtime_provider == "ProGpuCuda" && spec_provider == "CUDAExecutionProvider")
            || (runtime_provider == "ProGpuMps" && spec_provider == "CoreMLExecutionProvider")
    }
}

pub(crate) fn supports_direct_mode(source_revision: &str) -> bool {
    DIRECT_MODE_RUNTIMES.contains(&source_revision)
}

fn valid_runtime_provider(provider: &str) -> bool {
    matches!(
        provider,
        "CPUExecutionProvider"
            | "CUDAExecutionProvider"
            | "CoreMLExecutionProvider"
            | "OpenVINOExecutionProvider"
            | "MIGraphXExecutionProvider"
            | "DmlExecutionProvider"
            | "nv_tensorrt_rtx"
            | "MetalExecutionProvider"
            | "VulkanExecutionProvider"
            | "ProGpuCuda"
            | "ProGpuMps"
    )
}

pub(crate) fn digest_valid(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn relative(value: &str) -> Result<PathBuf, String> {
    if value.is_empty() || value.len() > 4096 || value.contains(['\\', ':']) {
        return Err("runtime_path_invalid".into());
    }
    for part in value.split('/') {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if part.is_empty()
            || matches!(part, "." | "..")
            || part.ends_with(['.', ' '])
            || part.chars().any(char::is_control)
            || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && matches!(stem.as_bytes()[3], b'1'..=b'9'))
        {
            return Err("runtime_path_invalid".into());
        }
    }
    Ok(PathBuf::from(value))
}
fn no_link(path: &Path) -> Result<fs::Metadata, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "runtime_file_unavailable")?;
    if meta.file_type().is_symlink() {
        return Err("runtime_link_forbidden".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("runtime_link_forbidden".into());
        }
    }
    Ok(meta)
}
/// An absolute path to a directory. Links are followed: a data folder reached through a
/// symlink or junction is still the data folder.
pub(crate) fn absolute_directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("runtime_root_invalid".into());
    }
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err("runtime_root_invalid".into()),
        Err(_) => Err("runtime_file_unavailable".into()),
    }
}
/// A directory with no link or cloud placeholder anywhere in its path. Photo source roots use
/// it so the import can say a folder is still syncing rather than read through it; the local
/// server (Manager, host state and its database) keeps it unchanged.
pub(crate) fn unlinked_directory(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("runtime_root_invalid".into());
    }
    #[cfg(windows)]
    if let Some(parts) = path
        .to_str()
        .and_then(crate::windows_protection::filesystem_components)
    {
        for part in parts {
            if !no_link(Path::new(part))?.is_dir() {
                return Err("runtime_root_invalid".into());
            }
        }
        return Ok(());
    }
    for ancestor in path.ancestors() {
        if !no_link(ancestor)?.is_dir() {
            return Err("runtime_root_invalid".into());
        }
    }
    Ok(())
}
fn inventory(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeSet::new();
    let mut count = 0;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).map_err(|_| "runtime_inventory_failed")? {
            count += 1;
            if count > 100_000 {
                return Err("runtime_inventory_limit".into());
            }
            let path = entry.map_err(|_| "runtime_inventory_failed")?.path();
            let meta = no_link(&path)?;
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                let name = path
                    .strip_prefix(root)
                    .map_err(|_| "runtime_path_invalid")?
                    .to_str()
                    .ok_or("runtime_path_invalid")?
                    .replace('\\', "/");
                relative(&name)?;
                files.insert(name);
            } else {
                return Err("runtime_special_file_forbidden".into());
            }
        }
    }
    Ok(files)
}

pub struct VerifiedRuntime {
    root: PathBuf,
    manifest: Manifest,
    manifest_sha256: String,
}
impl VerifiedRuntime {
    /// Trusted keys and rollback floor come from the app/release authority, never the NAS or pack itself.
    pub fn verify(
        root: &Path,
        raw: &[u8],
        signature: &[u8; 64],
        trusted: &[VerifyingKey],
        minimum_epoch: u64,
    ) -> Result<Self, String> {
        if raw.is_empty()
            || raw.len() > 8 * 1024 * 1024
            || !trusted.iter().any(|key| {
                key.verify_strict(raw, &Signature::from_bytes(signature))
                    .is_ok()
            })
        {
            return Err("runtime_signature_invalid".into());
        }
        let manifest: Manifest =
            serde_json::from_slice(raw).map_err(|_| "runtime_manifest_invalid")?;
        if manifest.schema_version != 1
            || manifest.protocol_version != 1
            || manifest.epoch < minimum_epoch
            || manifest.epoch == 0
            || manifest.platform != std::env::consts::OS
            || manifest.architecture != std::env::consts::ARCH
            || !valid_runtime_provider(&manifest.provider)
            || !digest_valid(&manifest.source_revision, 40)
            || manifest.files.is_empty()
            || manifest.files.len() > 100_000
        {
            return Err("runtime_manifest_incompatible".into());
        }
        metal::validate(&manifest)?;
        relative(&manifest.python)?;
        if !manifest.files.contains_key(&manifest.python) {
            return Err("runtime_interpreter_unapproved".into());
        }
        let verified = Self {
            root: root.to_path_buf(),
            manifest,
            manifest_sha256: format!("{:x}", Sha256::digest(raw)),
        };
        verified.check_files()?;
        Ok(verified)
    }
    /// Fast load for an already-installed release: verifies manifest signature, metadata, and
    /// interpreter presence without walking or re-hashing every file in the runtime payload.
    pub(crate) fn open_installed(
        root: &Path,
        raw: &[u8],
        signature: &[u8; 64],
        trusted: &[VerifyingKey],
        minimum_epoch: u64,
    ) -> Result<Self, String> {
        if raw.is_empty()
            || raw.len() > 8 * 1024 * 1024
            || !trusted.iter().any(|key| {
                key.verify_strict(raw, &Signature::from_bytes(signature))
                    .is_ok()
            })
        {
            return Err("runtime_signature_invalid".into());
        }
        let manifest: Manifest =
            serde_json::from_slice(raw).map_err(|_| "runtime_manifest_invalid")?;
        if manifest.schema_version != 1
            || manifest.protocol_version != 1
            || manifest.epoch < minimum_epoch
            || manifest.epoch == 0
            || manifest.platform != std::env::consts::OS
            || manifest.architecture != std::env::consts::ARCH
            || !valid_runtime_provider(&manifest.provider)
            || !digest_valid(&manifest.source_revision, 40)
            || manifest.files.is_empty()
            || manifest.files.len() > 100_000
        {
            return Err("runtime_manifest_incompatible".into());
        }
        metal::validate(&manifest)?;
        let python = relative(&manifest.python)?;
        if !manifest.files.contains_key(&manifest.python) || !root.join(python).is_file() {
            return Err("runtime_interpreter_unapproved".into());
        }
        Ok(Self {
            root: root.to_path_buf(),
            manifest,
            manifest_sha256: format!("{:x}", Sha256::digest(raw)),
        })
    }
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.manifest.epoch
    }
    /// `share` is the payload of an installed release with the same files (the processor and
    /// accelerated manifests of one pack): its files are linked instead of copied again. The
    /// caller verifies every byte of the result against this manifest either way.
    pub(crate) fn copy_payload(
        &self,
        destination: &Path,
        share: Option<&Path>,
    ) -> Result<(), String> {
        for (name, artifact) in &self.manifest.files {
            let source = self.root.join(relative(name)?);
            let target = destination.join(relative(name)?);
            fs::create_dir_all(target.parent().ok_or("runtime_path_invalid")?)
                .map_err(|_| "runtime_copy_failed")?;
            if let Some(share) = share {
                let shared = share.join(relative(name)?);
                if no_link(&shared).is_ok_and(|meta| meta.is_file() && meta.len() == artifact.bytes)
                    && fs::hard_link(&shared, &target).is_ok()
                {
                    continue;
                }
            }
            let metadata = no_link(&source)?;
            let input = File::open(source).map_err(|_| "runtime_copy_failed")?;
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(&target).map_err(|_| "runtime_copy_failed")?;
            let copied = std::io::copy(&mut input.take(artifact.bytes + 1), &mut output)
                .map_err(|_| "runtime_copy_failed")?;
            if copied != artifact.bytes {
                return Err("runtime_artifact_changed".into());
            }
            output.sync_all().map_err(|_| "runtime_copy_failed")?;
            fs::set_permissions(target, metadata.permissions())
                .map_err(|_| "runtime_copy_failed")?;
        }
        Ok(())
    }
    pub fn provider(&self) -> &str {
        &self.manifest.provider
    }
    pub fn source_revision(&self) -> &str {
        &self.manifest.source_revision
    }
    pub(crate) fn supports_direct_mode(&self) -> bool {
        supports_direct_mode(&self.manifest.source_revision)
    }
    /// FL-1760: this pack's FFmpeg, when its signed list has one. Packs released before it don't.
    pub(crate) fn ffmpeg(&self) -> Option<PackFfmpeg> {
        PackFfmpeg::from_files(&self.root, &self.manifest.files)
    }
    /// Every listed file is there at its listed size (`check_listed_files`).
    pub(crate) fn check_files(&self) -> Result<(), String> {
        check_listed_files(&self.root, &self.manifest.files)
    }
    /// Hash every file against the manifest: once, when this runtime is installed.
    pub(crate) fn check_every_byte(&self) -> Result<(), String> {
        verify_files(&self.root, &self.manifest.files)
    }
}

const FFMPEG_FOLDER: &str = "media-tools";
/// The encoder of a verified pack. The manifest gains no field for it, so apps already released
/// still accept a pack that carries it.
pub(crate) struct PackFfmpeg {
    root: PathBuf,
    executable: String,
    files: BTreeMap<String, Artifact>,
    /// Keeps the release from being replaced while this is in use.
    lease: Option<std::sync::Arc<File>>,
}
impl PackFfmpeg {
    fn from_files(root: &Path, files: &BTreeMap<String, Artifact>) -> Option<Self> {
        let name = if cfg!(windows) {
            "ffmpeg.exe"
        } else {
            "ffmpeg"
        };
        let executable = format!("{FFMPEG_FOLDER}/{name}");
        files.contains_key(&executable).then(|| Self {
            root: root.to_path_buf(),
            executable,
            files: files
                .iter()
                .filter(|(name, _)| Path::new(name).starts_with(FFMPEG_FOLDER))
                .map(|(name, artifact)| (name.clone(), artifact.clone()))
                .collect(),
            lease: None,
        })
    }
    pub(crate) fn holding(mut self, lease: std::sync::Arc<File>) -> Self {
        self.lease = Some(lease);
        self
    }
    /// The program to run, its folder's files still there at their listed sizes.
    pub(crate) fn check(&self) -> Result<PathBuf, String> {
        for (name, artifact) in &self.files {
            listed_file(&self.root, name, artifact)?;
        }
        Ok(self.root.join(relative(&self.executable)?))
    }
}

/// Exactly the manifest's files are there, each a plain file of its listed size: what a launch
/// checks. Every byte is hashed once, when the runtime is installed (`check_every_byte`): a
/// launch does not read the runtime again (owner, 2026-11-23). Anything amiss takes the full
/// check, which names what is wrong.
pub(crate) fn check_listed_files(
    root: &Path,
    files: &BTreeMap<String, Artifact>,
) -> Result<(), String> {
    if files_listed(root, files) {
        Ok(())
    } else {
        verify_files(root, files)
    }
}
/// Exactly the manifest's files are there at their listed sizes. Reads no file.
pub(crate) fn files_listed(root: &Path, files: &BTreeMap<String, Artifact>) -> bool {
    absolute_directory(root).is_ok()
        && inventory(root)
            .is_ok_and(|found| found == files.keys().cloned().collect::<BTreeSet<_>>())
        && files
            .iter()
            .all(|(name, artifact)| listed_file(root, name, artifact).is_ok())
}
/// One listed file is there: no link, a plain file of its listed size.
pub(crate) fn listed_file(root: &Path, name: &str, artifact: &Artifact) -> Result<(), String> {
    let meta = no_link(&root.join(relative(name)?))?;
    if !meta.is_file() || meta.len() != artifact.bytes {
        return Err("runtime_artifact_changed".into());
    }
    Ok(())
}

pub(crate) fn verify_files(root: &Path, files: &BTreeMap<String, Artifact>) -> Result<(), String> {
    absolute_directory(root)?;
    let mut folded = BTreeSet::new();
    let mut total = 0u64;
    for (name, artifact) in files {
        relative(name)?;
        total = total
            .checked_add(artifact.bytes)
            .ok_or("runtime_size_invalid")?;
        if !folded.insert(name.to_lowercase())
            || !digest_valid(&artifact.sha256, 64)
            || artifact.bytes > 16 * 1024 * 1024 * 1024
            || total > 64 * 1024 * 1024 * 1024
        {
            return Err("runtime_artifact_invalid".into());
        }
    }
    if inventory(root)? != files.keys().cloned().collect() {
        return Err("runtime_inventory_mismatch".into());
    }
    let entries: Vec<(&String, &Artifact)> = files.iter().collect();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(entries.len().max(1));
    if workers <= 1 || entries.len() < 8 {
        for (name, artifact) in entries {
            verify_file(root, name, artifact)?;
        }
        return Ok(());
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(None::<String>);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if failed.lock().unwrap().is_some() {
                    break;
                }
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((name, artifact)) = entries.get(idx) else {
                    break;
                };
                if let Err(err) = verify_file(root, name, artifact) {
                    let mut guard = failed.lock().unwrap();
                    if guard.is_none() {
                        *guard = Some(err);
                    }
                    break;
                }
            });
        }
    });
    if let Some(err) = failed.into_inner().unwrap() {
        return Err(err);
    }
    Ok(())
}
/// One listed file, read again: no link, the listed size and the listed digest.
pub(crate) fn verify_file(root: &Path, name: &str, artifact: &Artifact) -> Result<(), String> {
    let path = root.join(relative(name)?);
    let meta = no_link(&path)?;
    if !meta.is_file() || meta.len() != artifact.bytes {
        return Err("runtime_artifact_changed".into());
    }
    let mut file = File::open(path).map_err(|_| "runtime_file_unavailable")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut read = 0;
    loop {
        let count = file.read(&mut buffer).map_err(|_| "runtime_read_failed")?;
        if count == 0 {
            break;
        }
        read += count as u64;
        if read > artifact.bytes {
            return Err("runtime_artifact_changed".into());
        }
        hasher.update(&buffer[..count]);
    }
    if read != artifact.bytes || format!("{:x}", hasher.finalize()) != artifact.sha256 {
        return Err("runtime_artifact_changed".into());
    }
    Ok(())
}

const START: &[u8] = b"frameleaf-native-start\n";
/// FD-71: on Windows the watch for a lost parent must never sit in a read of the pipe. The C
/// runtime holds its lock on descriptor 0 for as long as a read of it is pending, and every other
/// use of that descriptor in the process (`lseek`, `fstat`, a library setting up its standard
/// streams as it loads) then waits for a read that never ends. onnxruntime's native module did
/// exactly that while loading, under the loader lock, so the runtime could not even exit: every
/// Windows runtime start hung importing onnxruntime and qualification timed out. There the pipe
/// is looked at instead, which returns at once, until the parent's end closes or writes.
///
/// On CoreML, onnxruntime's MatMulAddFusion makes Gemm nodes whose weights CoreML stores as program
/// text: 5.8 GB for the SigLIP2 text model, 462 s to load against a 120 s check. The released
/// CoreML packs predate the runtime source's own fix, so the app turns the fusion off here.
///
/// FL-2079: macOS keeps its own compiled copy of every CoreML model (2.8 GB for that text model)
/// under the path the model was loaded from, and never removes it. The runtime gives CoreML a new
/// random folder at each start, and at each new input shape, so every load left another copy
/// behind: 149 GB in three days. Here each model path and shape keeps one folder across restarts.
/// The path counts because onnxruntime files a model under it too, and it changes with the set of
/// enabled models. A folder counts only once its `.done` file exists: CoreML loads a half-written
/// model without an error. A session shares a lock on its folder's `.used` file for as long as it
/// lives, and `remove` deletes only folders nobody holds. `sweep` removes the copies macOS made of
/// models of this app that are gone, which nothing can load again; it knows them by the model path
/// inside them and leaves everything else alone.
///
/// The runtime loads a model again for each new input shape, by setting the sizes its inputs name.
/// Photos give the text models a new shape nearly every time, and CoreML runs those two as they are,
/// at any size. So while serving, their inputs name no sizes and each is loaded once. The text read is
/// the same; a score can move where two characters are nearly tied. Faces keep their fixed shapes.
const GATE: &str = r#"import os,sys,runpy,threading,signal,time
expected=b'frameleaf-native-start\n'
assert sys.stdin.buffer.read(len(expected))==expected
def lost_parent():
    if os.name=='nt':
        import msvcrt,_winapi
        pipe=msvcrt.get_osfhandle(sys.stdin.fileno())
        while True:
            try:
                if _winapi.PeekNamedPipe(pipe,0)[0]:
                    break
            except OSError:
                break
            time.sleep(0.2)
    else:
        os.read(sys.stdin.fileno(),1)
    if os.name=='posix':
        os.killpg(os.getpgrp(),signal.SIGKILL)
    os._exit(125)
threading.Thread(target=lost_parent,daemon=True).start()
sys.argv=sys.argv[1:]
if sys.argv[0]=='frameleaf-desktop-metal-v1':
    parent,expected_hash,mode=sys.argv[1:4]
    sys.argv=[mode]+sys.argv[4:]
    sys.path.insert(0,parent)
    import glob,hashlib,re,shutil,types
    import onnxruntime as ort
    kept=os.path.join(os.environ.get('XDG_CACHE_HOME') or os.getcwd(),'coreml')
    def folders(model):
        # Only names made here, and never through a link: everything returned may be deleted.
        if os.path.islink(model):
            return []
        own=re.compile('[0-9a-f]{16}-(any|[0-9a-f]{16})')
        return [path for path in glob.glob(os.path.join(glob.escape(model),'*')) if own.fullmatch(os.path.basename(path)) and os.path.isdir(path) and not os.path.islink(path)]
    def remove(folder):
        import fcntl
        with open(folder+'.used','a') as used:
            try:
                fcntl.flock(used,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:
                return
            if os.path.exists(folder+'.done'):
                os.unlink(folder+'.done')
            shutil.rmtree(folder,ignore_errors=True)
            os.unlink(used.name)
    def sweep():
        for path in glob.glob(os.path.join(glob.escape(kept),'*.lock')):
            import fcntl
            with open(path) as lock:
                try:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except OSError:
                    continue
                if time.time()-os.fstat(lock.fileno()).st_mtime>30*86400:
                    for folder in folders(path[:-5]):
                        remove(folder)
        home=os.path.expanduser('~')
        # The small copies made for the CPU hold the path as JSON, where a slash is written \/.
        worker=re.escape(os.fsencode(home)+b'/Library/Application Support/app.frameleaf.desktop/worker/').replace(b'/',rb'\\?/')
        source=re.compile(worker+rb'[^\0]*?\.mlmodelc')
        compiled=os.path.join(home,'Library','Caches',os.path.basename(sys.executable),'com.apple.e5rt.e5bundlecache')
        for bundle in glob.glob(os.path.join(glob.escape(compiled),'*','*')):
            if any(os.path.islink(path) for path in (compiled,os.path.dirname(bundle),bundle)):
                continue
            if bundle.endswith('.frameleaf-dead'):
                shutil.rmtree(bundle,ignore_errors=True)
                continue
            found=None
            for folder,_,names in os.walk(bundle):
                for name in names:
                    path=os.path.join(folder,name)
                    try:
                        if found is None and os.path.getsize(path)<1<<20:
                            with open(path,'rb') as file:
                                found=source.search(file.read())
                    except OSError:
                        pass
            if found and not os.path.exists(os.fsdecode(found[0].replace(b'\\/',b'/'))):
                # Renamed first: a removal cut short may have lost the file that names the model.
                try:
                    os.rename(bundle,bundle+'.frameleaf-dead')
                except OSError:
                    continue
                shutil.rmtree(bundle+'.frameleaf-dead',ignore_errors=True)
    class Options(ort.SessionOptions):
        shape=''
        def add_free_dimension_override_by_name(self,name,size):
            super().add_free_dimension_override_by_name(name,size)
            self.shape+=f'{name}={size};'
    class Session(ort.InferenceSession):
        any_size=False
        def get_inputs(self):
            inputs=super().get_inputs()
            if not self.any_size:
                return inputs
            return [types.SimpleNamespace(name=item.name,type=item.type,shape=[size if isinstance(size,int) else None for size in item.shape]) for item in inputs]
        def __init__(self,*arguments,**options):
            options.setdefault('disabled_optimizers',['MatMulAddFusion'])
            providers=[dict(value) for value in options.get('provider_options') or []]
            coreml=next((value for value in providers if '/frameleaf-ml-runtime/' in value.get('ModelCacheDirectory','')),None)
            if coreml is None:
                super().__init__(*arguments,**options)
                return
            import fcntl
            model=os.path.join(kept,coreml['ModelCacheDirectory'].split('/frameleaf-ml-runtime/')[1].split('/')[0])
            source=arguments[0] if arguments else options.get('path_or_bytes')
            self.any_size=mode=='native_runtime' and isinstance(source,str) and source.split('/')[-4:-3]==['ocr']
            source=hashlib.sha256(os.fsencode(source) if isinstance(source,(str,os.PathLike)) else b'').hexdigest()[:16]
            shape=getattr(options.get('sess_options'),'shape','')
            first=os.path.join(model,source+'-any')
            folder=os.path.join(model,source+'-'+hashlib.sha256(shape.encode()).hexdigest()[:16]) if shape else first
            done=folder+'.done'
            os.makedirs(kept,exist_ok=True)
            with open(model+'.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                os.makedirs(model,exist_ok=True)
                os.utime(lock.name)
                finished=os.path.exists(done)
                if not finished:
                    remove(folder)
                # Fails if an unfinished copy could not be removed: it must not be loaded.
                os.makedirs(folder,exist_ok=finished)
                self.used=open(folder+'.used','a')
                fcntl.flock(self.used,fcntl.LOCK_SH)
                coreml['ModelCacheDirectory']=folder
                options['provider_options']=providers
                try:
                    super().__init__(*arguments,**options)
                except BaseException:
                    self.used.close()
                    remove(folder)
                    raise
                if not finished:
                    for copy in ('Data','tmp'):
                        for path in glob.glob(os.path.join(glob.escape(folder),'*','*','model',copy)):
                            shutil.rmtree(path,ignore_errors=True)
                    for parent,_,names in os.walk(folder):
                        for name in names:
                            with open(os.path.join(parent,name),'rb') as file:
                                os.fsync(file.fileno())
                    if hasattr(fcntl,'F_FULLFSYNC'):
                        fcntl.fcntl(lock,fcntl.F_FULLFSYNC)
                with open(done,'w'):
                    os.utime(done)
                shapes=[path for path in folders(model) if path.startswith(os.path.join(model,source+'-')) and os.path.exists(path+'.done') and path not in (first,folder)]
                recent=sorted(shapes,key=lambda path:os.path.getmtime(path+'.done'),reverse=True)[:3]
                old=[path for path in folders(model) if path not in (folder,*recent) and not (path==first and os.path.exists(first+'.done'))]
                for path in old:
                    remove(path)
            if old:
                threading.Thread(target=sweep,daemon=True).start()
    ort.SessionOptions=Options
    ort.InferenceSession=Session
    threading.Thread(target=sweep,daemon=True).start()
    from frameleaf_desktop_ml.entry import run
    run(mode,expected_hash)
else:
    runpy.run_module(sys.argv[0],run_name='__main__',alter_sys=True)
"#;

/// Held under an exclusive lock for as long as a process owns an inference scratch, so pruning
/// can tell an abandoned scratch from one in use (also by another instance of the app).
pub(crate) const SCRATCH_OWNER: &str = ".owner";
const SCRATCH_OWNER_PENDING: &str = ".owner-pending";
fn own_scratch(scratch: &Path) -> Result<File, String> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // The owner record appears under its name only once its lock is held: pruning in another
    // instance of the app must never see an unlocked owner of a scratch that is in use. Until the
    // rename the scratch has no owner record, which pruning keeps for a week.
    let pending = scratch.join(SCRATCH_OWNER_PENDING);
    // A scratch is created for one sidecar; an owner record already there is never replaced.
    if fs::symlink_metadata(scratch.join(SCRATCH_OWNER)).is_ok() {
        return Err("runtime_scratch_failed".into());
    }
    let owner = options
        .open(&pending)
        .map_err(|_| "runtime_scratch_failed")?;
    owner.try_lock().map_err(|_| "runtime_scratch_failed")?;
    fs::rename(&pending, scratch.join(SCRATCH_OWNER)).map_err(|_| "runtime_scratch_failed")?;
    Ok(owner)
}

pub struct NativeSidecar {
    child: std::process::Child,
    tree: crate::process_tree::ProcessTree,
    scratch: PathBuf,
    token: zeroize::Zeroizing<String>,
    stopped: bool,
    exit_status: Option<std::process::ExitStatus>,
    lease: Option<std::sync::Arc<File>>,
    /// Released before the scratch is removed.
    owner: Option<File>,
    /// The last lines the process wrote to its error stream.
    stderr: StderrTail,
}
/// The kept lines, and whether the stream has been read to its end.
type StderrTail = (
    std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<String>>>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
);
const STDERR_LINES: usize = 12;
const STDERR_LINE_LENGTH: usize = 240;
/// Keep the tail of a process's error stream, so a crash can say why. The thread ends when the
/// process closes the stream, which it does by exiting.
fn keep_stderr_tail(mut stream: impl std::io::Read + Send + 'static) -> StderrTail {
    let tail = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
    let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (kept, done) = (tail.clone(), drained.clone());
    std::thread::spawn(move || {
        let keep = |line: &[u8]| {
            let text = String::from_utf8_lossy(line);
            let text: String = text
                .trim_end()
                .chars()
                .filter(|c| !c.is_control())
                .take(STDERR_LINE_LENGTH)
                .collect();
            if text.is_empty() {
                return;
            }
            let mut kept = kept.lock().unwrap();
            if kept.len() == STDERR_LINES {
                kept.pop_front();
            }
            kept.push_back(text);
        };
        // Read in small pieces and keep only the start of each line: a line of any length
        // (a diagnostic with no newline) costs no more memory than a short one.
        let (mut piece, mut line) = ([0u8; 4096], Vec::with_capacity(STDERR_LINE_LENGTH * 4));
        loop {
            let count = match stream.read(&mut piece) {
                Ok(0) => break,
                Ok(count) => count,
                // Interrupted by a signal, not ended: read again.
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            for &byte in &piece[..count] {
                if byte == b'\n' {
                    keep(&line);
                    line.clear();
                } else if line.len() < STDERR_LINE_LENGTH * 4 {
                    line.push(byte);
                }
            }
        }
        keep(&line);
        done.store(true, std::sync::atomic::Ordering::Release);
    });
    (tail, drained)
}
impl NativeSidecar {
    /// Why the process ended by itself: its exit status and the last lines of its error stream.
    /// `None` while it runs, and when this app stopped it.
    pub(crate) fn exit_report(&mut self) -> Option<String> {
        let _ = self.is_running();
        let status = self.exit_status?;
        // The process is gone; its last lines may still be on their way through the pipe.
        // Briefly, and no longer: something it started may still hold the pipe open.
        for _ in 0..20 {
            if self.stderr.1.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let lines = self.stderr.0.lock().unwrap();
        let tail: Vec<&str> = lines.iter().map(String::as_str).collect();
        Some(if tail.is_empty() {
            status.to_string()
        } else {
            format!("{status}: {}", tail.join(" | "))
        })
    }
    pub(crate) fn hold_lease(&mut self, lease: std::sync::Arc<File>) {
        self.lease = Some(lease);
    }
    pub fn working_dir(&self) -> &Path {
        &self.scratch
    }
    pub(crate) fn scratch(&self) -> &Path {
        &self.scratch
    }
    pub fn authorization(&self) -> &str {
        self.token.as_str()
    }
    pub fn is_running(&mut self) -> Result<bool, String> {
        if self.stopped {
            return Ok(false);
        }
        if let Some(status) = self
            .child
            .try_wait()
            .map_err(|_| "runtime_process_status_failed")?
        {
            self.tree.terminate();
            self.exit_status = Some(status);
            self.stopped = true;
            return Ok(false);
        }
        Ok(true)
    }
    pub fn stop(&mut self) -> Result<(), String> {
        if !self.stopped {
            // A process that had already ended by itself keeps its own exit status.
            if let Ok(Some(status)) = self.child.try_wait() {
                self.exit_status = Some(status);
            }
            self.tree.terminate();
            let _ = self.child.kill();
            self.child
                .wait()
                .map_err(|_| "runtime_process_stop_failed")?;
            self.stopped = true;
        }
        Ok(())
    }
}
/// Where a runtime's compiled Python is kept. Making one for a new runtime removes those left
/// by runtimes not started for two months; one still in use is simply compiled again.
fn bytecode_directory(private_root: &Path, manifest_sha256: &str) -> Option<PathBuf> {
    let all = private_root.parent()?.join("bytecode");
    let directory = all.join(manifest_sha256.get(..16)?);
    if !directory.is_dir() {
        crate::runtime_store::create_private_directory(&all).ok();
        let old = std::time::Duration::from_secs(60 * 24 * 60 * 60);
        for entry in fs::read_dir(&all).ok()?.flatten() {
            let age = entry.metadata().and_then(|data| data.modified()).ok();
            if age.is_some_and(|at| at.elapsed().is_ok_and(|age| age > old)) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        crate::runtime_store::create_private_directory(&directory).ok()?;
    }
    Some(directory)
}
impl Drop for NativeSidecar {
    fn drop(&mut self) {
        let _ = self.stop();
        drop(self.owner.take());
        let _ = fs::remove_dir_all(&self.scratch);
    }
}
impl VerifiedRuntime {
    pub fn start_sidecar(
        &self,
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        if port < 1024 {
            return Err("runtime_port_invalid".into());
        }
        self.launch(
            cache,
            private_root,
            Invocation::Serve {
                port,
                qualified: &[],
                threads: 1,
            },
        )
    }
    pub fn start_qualified_sidecar(
        &self,
        qualified: &QualifiedRuntime,
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        self.start_bound_sidecar(&[qualified], cache, private_root, port)
    }
    pub fn start_bound_sidecar(
        &self,
        qualified: &[&QualifiedRuntime],
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        self.start_bound_sidecar_threads(qualified, cache, private_root, port, 1)
    }
    /// As `start_bound_sidecar`, serving up to `threads` requests at once (one, when the
    /// worker runs one task at a time).
    pub(crate) fn start_bound_sidecar_threads(
        &self,
        qualified: &[&QualifiedRuntime],
        cache: &Path,
        private_root: &Path,
        port: u16,
        threads: u32,
    ) -> Result<NativeSidecar, String> {
        if !(1..=64).contains(&qualified.len())
            || port < 1024
            || qualified
                .iter()
                .any(|item| item.manifest_sha256 != self.manifest_sha256)
        {
            return Err("runtime_qualification_binding_invalid".into());
        }
        let threads = threads.clamp(1, 64);
        self.launch(
            cache,
            private_root,
            Invocation::Serve {
                port,
                qualified,
                threads,
            },
        )
    }
    /// Direct production sidecar launch from approved model specs without qualification reports.
    pub(crate) fn start_direct_sidecar(
        &self,
        specs: &[&[u8]],
        cache: &Path,
        private_root: &Path,
        port: u16,
        threads: u32,
    ) -> Result<NativeSidecar, String> {
        if !(1..=64).contains(&specs.len()) || port < 1024 {
            return Err("runtime_qualification_binding_invalid".into());
        }
        let threads = threads.clamp(1, 64);
        self.launch(
            cache,
            private_root,
            Invocation::ServeDirect {
                port,
                specs,
                threads,
            },
        )
    }
    fn launch(
        &self,
        cache: &Path,
        private_root: &Path,
        invocation: Invocation<'_>,
    ) -> Result<NativeSidecar, String> {
        use rand::RngCore;
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let is_direct = matches!(invocation, Invocation::ServeDirect { .. });
        if !is_direct {
            self.check_files()?;
        }
        absolute_directory(cache)?;
        absolute_directory(private_root)?;
        struct ScratchGuard {
            owner: Option<fs::File>,
            path: PathBuf,
            armed: bool,
        }
        impl Drop for ScratchGuard {
            fn drop(&mut self) {
                if self.armed {
                    drop(self.owner.take());
                    let _ = fs::remove_dir_all(&self.path);
                }
            }
        }
        let scratch = private_root.join(format!("inference-{}", uuid::Uuid::new_v4()));
        crate::runtime_store::create_private_directory(&scratch)?;
        let owner = match own_scratch(&scratch) {
            Ok(owner) => owner,
            Err(error) => {
                let _ = fs::remove_dir_all(&scratch);
                return Err(error);
            }
        };
        let mut scratch_guard = ScratchGuard {
            owner: Some(owner),
            path: scratch.clone(),
            armed: true,
        };
        // Persist compiled CoreML MLPrograms / OpenVINO GPU kernels across restarts in direct
        // production mode instead of wiping them with every ephemeral scratch directory.
        let xdg_cache = if is_direct {
            let persistent_cache = private_root
                .parent()
                .unwrap_or(private_root)
                .join("ort-cache");
            let _ = crate::runtime_store::private_directory(&persistent_cache);
            let keep_name = &self.manifest_sha256[..16];
            let shader_cache = persistent_cache.join(keep_name);
            if crate::runtime_store::private_directory(&shader_cache).is_ok() {
                shader_cache
            } else {
                scratch.join("cache")
            }
        } else {
            scratch.join("cache")
        };
        let mut secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let token = zeroize::Zeroizing::new(
            secret
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
        zeroize::Zeroize::zeroize(&mut secret);
        let module = match &invocation {
            Invocation::Serve { qualified, .. } => {
                let write = || -> Result<(), String> {
                    for (index, item) in qualified.iter().enumerate() {
                        write_private(
                            &scratch.join(format!("qualification-{index}.json")),
                            &item.spec,
                        )?;
                        let report = serde_json::to_vec(&item.report)
                            .map_err(|_| "runtime_qualification_report_invalid")?;
                        write_private(&scratch.join(format!("report-{index}.json")), &report)?;
                    }
                    Ok(())
                };
                if let Err(error) = write() {
                    let _ = fs::remove_dir_all(&scratch);
                    return Err(error);
                }
                "native_runtime"
            }
            Invocation::ServeDirect { specs, .. } => {
                let write = || -> Result<(), String> {
                    for (index, spec) in specs.iter().enumerate() {
                        write_private(&scratch.join(format!("qualification-{index}.json")), spec)?;
                    }
                    Ok(())
                };
                if let Err(error) = write() {
                    let _ = fs::remove_dir_all(&scratch);
                    return Err(error);
                }
                "native_runtime"
            }
            Invocation::Qualify {
                spec,
                fixture,
                name,
            } => {
                let write = || -> Result<(), String> {
                    write_private(&scratch.join("qualification.json"), spec)?;
                    write_private(&scratch.join(name), fixture)
                };
                if let Err(error) = write() {
                    let _ = fs::remove_dir_all(&scratch);
                    return Err(error);
                }
                "native_qualification"
            }
        };
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let intra_threads = if is_direct {
            if self.provider() == "CPUExecutionProvider" {
                (cores / 2).clamp(2, 8)
            } else {
                (cores / 4).clamp(2, 4)
            }
        } else {
            4usize
        };
        let request_threads = match &invocation {
            // As many requests at once as the worker runs tasks at once.
            Invocation::Serve { threads, .. } => threads.to_string(),
            Invocation::ServeDirect { threads, .. } => (*threads).clamp(4, 16).to_string(),
            Invocation::Qualify { .. } => "1".into(),
        };
        let hardware = crate::hardware_profile::probe_live(Default::default());
        let mut command = Command::new(self.root.join(relative(&self.manifest.python)?));
        command.env_clear().arg("-I");
        // Compiled Python is kept beside the scratch directory, per runtime, so only the first
        // start of a runtime compiles its modules. The signed runtime itself is never written to.
        match bytecode_directory(private_root, &self.manifest_sha256) {
            Some(directory) => command
                .arg("-X")
                .arg(format!("pycache_prefix={}", directory.display())),
            None => command.arg("-B"),
        };
        command
            .arg("-c")
            .arg(GATE)
            .args(metal::arguments(&self.manifest, &self.root, module)?)
            .arg("--cache-dir")
            .arg(cache)
            .current_dir(&scratch)
            .env("FRAMELEAF_ML_AUTH_TOKEN", token.as_str())
            .env("TMPDIR", &scratch)
            .env("TMP", &scratch)
            .env("TEMP", &scratch)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("HF_HOME", scratch.join("huggingface"))
            .env("TORCH_HOME", scratch.join("torch"))
            .env("HF_HUB_OFFLINE", "1")
            .env("TRANSFORMERS_OFFLINE", "1")
            .env("OMP_NUM_THREADS", "1")
            .env("OPENBLAS_NUM_THREADS", "1")
            .env("MKL_NUM_THREADS", "1")
            .env(
                "MACHINE_LEARNING_MODEL_INTRA_OP_THREADS",
                intra_threads.to_string(),
            )
            .env("MACHINE_LEARNING_MODEL_INTER_OP_THREADS", "1")
            .env("MACHINE_LEARNING_REQUEST_THREADS", request_threads)
            // FL-2079: one face at a time. A batch takes the shape of the number of faces in the
            // photo, and CoreML compiles the whole model again for each shape.
            .envs(
                (is_direct && self.provider() == "CoreMLExecutionProvider")
                    .then_some(("MACHINE_LEARNING_MAX_BATCH_SIZE__FACIAL_RECOGNITION", "1")),
            )
            // Smooth motion reads and writes video with this runtime's own FFmpeg.
            .envs(
                self.ffmpeg()
                    .and_then(|ffmpeg| ffmpeg.check().ok())
                    .map(|path| ("FRAMELEAF_RESTORATION_FFMPEG", path)),
            )
            .envs(
                crate::hardware_profile::cuda_card(&hardware)
                    .map(|card| ("CUDA_VISIBLE_DEVICES", card)),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match invocation {
            Invocation::Serve {
                port, qualified, ..
            } => {
                if qualified.len() > 1 {
                    // Older signed runtimes must reject this invocation rather than use only the last pair.
                    command.arg("--binding-set");
                }
                for index in 0..qualified.len() {
                    command
                        .arg("--spec")
                        .arg(scratch.join(format!("qualification-{index}.json")))
                        .arg("--qualification-report")
                        .arg(scratch.join(format!("report-{index}.json")));
                }
                command
                    .arg("--port")
                    .arg(port.to_string())
                    .arg("--provider")
                    .arg(self.provider());
            }
            Invocation::ServeDirect { port, specs, .. } => {
                if specs.len() > 1 {
                    command.arg("--binding-set");
                }
                for index in 0..specs.len() {
                    command
                        .arg("--spec")
                        .arg(scratch.join(format!("qualification-{index}.json")));
                }
                command
                    .arg("--port")
                    .arg(port.to_string())
                    .arg("--provider")
                    .arg(self.provider());
            }
            Invocation::Qualify { .. } => {
                command
                    .arg("--spec")
                    .arg(scratch.join("qualification.json"))
                    .arg("--output")
                    .arg(scratch.join("report.json"));
            }
        }
        #[cfg(unix)]
        command.env("PATH", "/usr/bin:/bin");
        #[cfg(windows)]
        {
            // Windows needs its OS directory for platform DLL discovery, never an inherited PATH.
            if let Some(root) = std::env::var_os("SystemRoot") {
                let mut folders = Vec::new();
                for folder in device_library_folders(
                    self.provider(),
                    self.manifest.files.keys().map(String::as_str),
                ) {
                    folders.push(self.root.join(relative(&folder)?));
                }
                let program_files = crate::host_install::windows_program_files()?;
                command.envs(windows_environment(
                    &root,
                    &scratch,
                    &folders,
                    program_files.as_os_str(),
                )?);
            }
        }
        crate::process_tree::configure(&mut command);
        let child = match command.spawn() {
            Ok(value) => value,
            Err(_) => {
                let _ = fs::remove_dir_all(&scratch);
                return Err("runtime_start_failed".into());
            }
        };
        let mut child = child;
        let stderr = child
            .stderr
            .take()
            .map(keep_stderr_tail)
            .unwrap_or_default();
        let tree = match crate::process_tree::ProcessTree::attach(&child) {
            Ok(value) => value,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
        scratch_guard.armed = false;
        let mut owner = NativeSidecar {
            child,
            tree,
            scratch,
            token,
            stopped: false,
            exit_status: None,
            lease: None,
            owner: scratch_guard.owner.take(),
            stderr,
        };
        owner
            .child
            .stdin
            .as_mut()
            .ok_or("runtime_gate_failed")?
            .write_all(START)
            .map_err(|_| "runtime_gate_failed")?;
        Ok(owner)
    }
}

/// FD-63: the folders of a CUDA pack that hold the NVIDIA wheels' Windows libraries
/// (`.../site-packages/nvidia/<component>/bin`), relative to the payload.
///
/// onnxruntime opens a fixed list of them by full path before a session is created. The rest are
/// opened later by name, by NVIDIA's own libraries: cuDNN's convolution library, the run-time
/// compiler cuDNN and cuFFT use, cuFFT's linker. Windows looks for a library named that way in
/// the program's folder, the OS directory and `PATH`, none of which is inside the pack.
#[cfg(any(windows, test))]
pub(crate) fn device_library_folders<'a>(
    provider: &str,
    files: impl Iterator<Item = &'a str>,
) -> BTreeSet<String> {
    let mut folders = BTreeSet::new();
    if !matches!(provider, "CUDAExecutionProvider" | "ProGpuCuda") {
        return folders;
    }
    for name in files {
        let parts: Vec<&str> = name.split('/').collect();
        let count = parts.len();
        if count >= 5
            && parts[count - 1].to_ascii_lowercase().ends_with(".dll")
            && parts[count - 2] == "bin"
            && parts[count - 4] == "nvidia"
            && parts[count - 5] == "site-packages"
        {
            folders.insert(parts[..count - 1].join("/"));
        }
    }
    folders
}

/// What a runtime process gets on Windows besides the variables every platform sets.
///
/// `PATH`: the OS directory, then (FD-63) the pack's own NVIDIA library folders, signed and
/// verified before this point; never an inherited `PATH`. `USERPROFILE` (FD-63): the runtime's
/// settings name a default folder under the home directory when they are imported, and Python on
/// Windows has no home directory without this variable, so the import failed and nothing
/// qualified. The process's own scratch stands in; the user's profile stays out of reach.
/// `ProgramFiles` and `ProgramW6432`: NVML, which `nvidia-smi` uses and through which
/// the runtime learns there is a card, finds itself through them. Without them `nvidia-smi`
/// ends with "Failed to initialize NVML: Unknown Error", the runtime reports no card, and every
/// CUDA qualification is refused (`native_device_execution_evidence_required`) on a computer
/// whose CUDA works. The OS's registered folder is given, never an inherited value.
#[cfg(any(windows, test))]
pub(crate) fn windows_environment(
    system_root: &std::ffi::OsStr,
    scratch: &Path,
    library_folders: &[PathBuf],
    program_files: &std::ffi::OsStr,
) -> Result<[(&'static str, std::ffi::OsString); 5], String> {
    let mut search = vec![Path::new(system_root).join("System32")];
    search.extend(library_folders.iter().cloned());
    Ok([
        (
            "PATH",
            std::env::join_paths(search).map_err(|_| "runtime_path_invalid")?,
        ),
        ("SystemRoot", system_root.to_owned()),
        ("USERPROFILE", scratch.as_os_str().to_owned()),
        ("ProgramFiles", program_files.to_owned()),
        ("ProgramW6432", program_files.to_owned()),
    ])
}

enum Invocation<'a> {
    Serve {
        port: u16,
        qualified: &'a [&'a QualifiedRuntime],
        /// How many requests the process serves at once.
        threads: u32,
    },
    ServeDirect {
        port: u16,
        specs: &'a [&'a [u8]],
        threads: u32,
    },
    Qualify {
        spec: &'a [u8],
        fixture: &'a [u8],
        name: &'a str,
    },
}
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|_| "runtime_fixture_write_failed".into())
}

pub struct QualifiedRuntime {
    spec: Vec<u8>,
    report: serde_json::Value,
    manifest_sha256: String,
}
impl QualifiedRuntime {
    pub(crate) fn specification(&self) -> &[u8] {
        &self.spec
    }
    pub fn report(&self) -> &serde_json::Value {
        &self.report
    }
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
    /// For keeping on this computer, so the model is tested once and not at every start.
    pub(crate) fn stored(&self) -> serde_json::Value {
        serde_json::json!({
            "spec": String::from_utf8_lossy(&self.spec),
            "report": self.report,
            "manifestSha256": self.manifest_sha256,
        })
    }
    /// What `stored` kept. It is only ever used with a qualification the server still holds for
    /// exactly this report (`AcceptedQualification::bind`), so a changed file is simply not
    /// accepted and the model is tested again.
    pub(crate) fn from_stored(value: &serde_json::Value) -> Option<Self> {
        let spec = value["spec"].as_str()?.as_bytes().to_vec();
        let manifest_sha256 = value["manifestSha256"].as_str()?;
        (value["report"].is_object() && digest_valid(manifest_sha256, 64)).then(|| Self {
            spec,
            report: value["report"].clone(),
            manifest_sha256: manifest_sha256.into(),
        })
    }
}
impl VerifiedRuntime {
    /// Blocking operation: worker orchestration runs this outside the UI executor.
    pub fn qualify(
        &self,
        cache: &Path,
        private_root: &Path,
        spec: &[u8],
        fixture: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<QualifiedRuntime, String> {
        let mut refused = None;
        self.qualify_explained(cache, private_root, spec, fixture, cancel, &mut refused)
            .map_err(|code| qualification_failure(code, refused.as_deref()))
    }
    /// `qualify`, also handing back what a refusing process wrote as its reason (`refusal`), so
    /// FD-63's hardware evidence can tell the runtime's own refusal from a process that crashed
    /// or wrote nothing: both are `runtime_qualification_failed` to the caller.
    pub(crate) fn qualify_explained(
        &self,
        cache: &Path,
        private_root: &Path,
        spec: &[u8],
        fixture: &[u8],
        cancel: &std::sync::atomic::AtomicBool,
        refused: &mut Option<String>,
    ) -> Result<QualifiedRuntime, String> {
        use std::{
            sync::atomic::Ordering,
            time::{Duration, Instant},
        };
        if cancel.load(Ordering::Acquire) {
            return Err("runtime_cancelled".into());
        }
        if spec.is_empty()
            || spec.len() > 4 * 1024 * 1024
            || fixture.is_empty()
            || fixture.len() > 16 * 1024 * 1024
        {
            return Err("runtime_qualification_input_invalid".into());
        }
        let value: serde_json::Value =
            serde_json::from_slice(spec).map_err(|_| "runtime_qualification_input_invalid")?;
        let name = value["fixtureFile"]
            .as_str()
            .ok_or("runtime_qualification_input_invalid")?;
        let deadline = value
            .get("deadlineSeconds")
            .map(|v| v.as_u64().unwrap_or(0))
            .unwrap_or(120);
        relative(name)?;
        let engine = value
            .get("engine")
            .and_then(|v| v.as_str())
            .unwrap_or("onnx");
        if name.contains('/')
            || matches!(name, "qualification.json" | "report.json")
            || !matches!(value["protocolVersion"].as_u64(), Some(1..=3))
            || !value["provider"]
                .as_str()
                .is_some_and(|p| provider_matches_runtime(self.provider(), engine, p))
            || value["modelKey"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 256)
                .is_none()
            || value["preprocessingSha256"]
                .as_str()
                .filter(|s| digest_valid(s, 64))
                .is_none()
            || value["fixtureSha256"] != format!("{:x}", Sha256::digest(fixture))
            || !(1..=600).contains(&deadline)
        {
            return Err("runtime_qualification_input_invalid".into());
        }
        let qwen_binary = if value["engine"] == "qwen-gguf" {
            let mut candidates = self.manifest.files.iter().filter(|(path, _)| {
                match self.manifest.platform.as_str() {
                    "windows" => {
                        path.as_str()
                            == "python/Lib/site-packages/frameleaf_ml/native-bin/llama-server.exe"
                    }
                    "macos" | "linux" => {
                        path.starts_with("python/lib/python")
                            && path.ends_with("/site-packages/frameleaf_ml/native-bin/llama-server")
                    }
                    _ => false,
                }
            });
            let (_, artifact) = candidates.next().ok_or("runtime_qwen_binary_unavailable")?;
            if candidates.next().is_some() {
                return Err("runtime_qwen_binary_unavailable".into());
            }
            Some(artifact.sha256.as_str())
        } else {
            None
        };
        let mut child = self.launch(
            cache,
            private_root,
            Invocation::Qualify {
                spec,
                fixture,
                name,
            },
        )?;
        let ends = Instant::now() + Duration::from_secs(deadline);
        while child.is_running()? {
            if cancel.load(Ordering::Acquire) {
                return Err("runtime_cancelled".into());
            }
            if Instant::now() >= ends {
                return Err("runtime_qualification_timeout".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if cancel.load(Ordering::Acquire) {
            return Err("runtime_cancelled".into());
        }
        if !child.exit_status.is_some_and(|status| status.success()) {
            // FD-56: the process leaves its reason in the report it could not pass. Say it, so
            // a refusal is never silent; the code the caller acts on stays the same.
            *refused = refusal(&child.scratch.join("report.json"));
            if let Some(why) = refused {
                eprintln!("runtime qualification refused: {why}");
            }
            return Err("runtime_qualification_failed".into());
        }
        let path = child.scratch.join("report.json");
        let meta = no_link(&path)?;
        if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
            return Err("runtime_qualification_report_invalid".into());
        }
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes))
            .map_err(|_| "runtime_qualification_report_invalid")?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("runtime_qualification_report_invalid".into());
        }
        let report: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "runtime_qualification_report_invalid")?;
        validate_report(
            &report,
            &value,
            &format!("{:x}", Sha256::digest(spec)),
            self.provider(),
            metal::collector_hash(&self.manifest),
            qwen_binary,
        )?;
        self.check_files()?;
        Ok(QualifiedRuntime {
            spec: spec.to_vec(),
            report,
            manifest_sha256: self.manifest_sha256.clone(),
        })
    }
}
/// The specific reason for a failed known-answer check, from the reason the runtime wrote, so the
/// person sees "wrong answer" or "out of memory" instead of a general failure. Anything else stays
/// `runtime_qualification_failed`.
pub(crate) fn qualification_failure(code: String, refused: Option<&str>) -> String {
    if code != "runtime_qualification_failed" {
        return code;
    }
    let Some(refused) = refused else {
        return code;
    };
    let (reason, detail) = refused.split_once(' ').unwrap_or((refused, ""));
    match reason {
        "native_output_value_mismatch"
        | "native_output_shape_mismatch"
        | "native_output_schema_mismatch" => "runtime_output_mismatch",
        "native_memory_insufficient" => "runtime_out_of_memory",
        "native_staged_model_unavailable" | "native_staged_hash_mismatch" => {
            "runtime_model_missing"
        }
        "native_provider_unavailable"
        | "native_provider_execution_unproven"
        | "native_device_execution_evidence_required" => "runtime_provider_unavailable",
        // ONNX Runtime and Python name an allocation failure only in the detail.
        _ if [
            "MemoryError",
            "Failed to allocate",
            "out of memory",
            "bad_alloc",
        ]
        .iter()
        .any(|text| detail.contains(text)) =>
        {
            "runtime_out_of_memory"
        }
        _ => return code,
    }
    .into()
}

/// Why a qualification process refused: the code, and the short detail, in the report it left.
/// For a person reading the log only: never trusted, never sent anywhere.
fn refusal(report: &Path) -> Option<String> {
    let raw = crate::runtime_store::read_bounded(report, 64 * 1024).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let reason = value["reason"].as_str().filter(|reason| {
        !reason.is_empty()
            && reason.len() <= 128
            && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    })?;
    let detail: String = value["detail"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    Some(format!("{reason} {detail}").trim_end().to_owned())
}

/// `runtime_provider` is the one provider the installed runtime's signed manifest declares, and
/// `expected_collector` the device collector that manifest carries (CoreML only).
fn validate_report(
    report: &serde_json::Value,
    spec: &serde_json::Value,
    binding: &str,
    runtime_provider: &str,
    expected_collector: Option<&str>,
    qwen_binary: Option<&str>,
) -> Result<(), String> {
    let invalid = || String::from("runtime_qualification_report_invalid");
    for field in [
        "modelKey",
        "provider",
        "preprocessingSha256",
        "fixtureSha256",
    ] {
        if report[field] != spec[field] {
            return Err(invalid());
        }
    }
    if !matches!(report["protocolVersion"].as_u64(), Some(1..=3))
        || (!spec["protocolVersion"].is_null()
            && report["protocolVersion"] != spec["protocolVersion"])
        || report["bindingSha256"] != binding
        || !report["reason"].is_null()
        || report["runtimeFingerprint"]
            .as_str()
            .filter(|s| digest_valid(s, 64))
            .is_none()
    {
        return Err(invalid());
    }
    if spec["engine"] == "qwen-gguf" {
        let binary = qwen_binary
            .filter(|hash| digest_valid(hash, 64))
            .ok_or_else(invalid)?;
        let execution = report["qwenExecution"].as_object().ok_or_else(invalid)?;
        let build = execution
            .get("build")
            .and_then(|item| item.as_str())
            .ok_or_else(invalid)?;
        let (number, revision) = build
            .strip_prefix('b')
            .and_then(|item| item.split_once('-'))
            .ok_or_else(invalid)?;
        let spec_provider = spec["provider"].as_str().ok_or_else(invalid)?;
        let provider_ok = provider_matches_runtime(runtime_provider, "qwen-gguf", spec_provider);
        let state_ok = if spec_provider == "CPUExecutionProvider" {
            report["state"] == "ready-cpu"
        } else {
            matches!(
                report["state"].as_str(),
                Some("ready-gpu" | "ready-accelerator" | "ready-mixed")
            )
        };
        if report["engine"] != "qwen-gguf"
            || !provider_ok
            || !state_ok
            || (expected_collector.is_some() && spec_provider == "CPUExecutionProvider")
            || !report["deviceExecution"].is_null()
            || execution.len() != 3
            || execution.get("binarySha256").and_then(|item| item.as_str()) != Some(binary)
            || number.is_empty()
            || !number.bytes().all(|byte| byte.is_ascii_digit())
            || !revision.starts_with("7fe450e19")
            || revision.len() > 40
            || !digest_valid(revision, revision.len())
            || !execution
                .get("coldMilliseconds")
                .and_then(|item| item.as_array())
                .is_some_and(|samples| {
                    samples.len() == 2
                        && samples.iter().all(|sample| {
                            sample
                                .as_f64()
                                .is_some_and(|value| (0.0..=600_000.0).contains(&value))
                        })
                })
        {
            return Err(invalid());
        }
        return Ok(());
    }
    if spec.get("engine").is_some_and(|engine| engine != "onnx")
        || report.get("engine").is_some_and(|engine| engine != "onnx")
        || !["coldMilliseconds", "warmMilliseconds"].iter().all(|key| {
            report[*key]
                .as_f64()
                .is_some_and(|v| v.is_finite() && (0.0..=600_000.0).contains(&v))
        })
    {
        return Err(invalid());
    }
    let provider = spec["provider"].as_str().ok_or_else(invalid)?;
    if !provider_matches_runtime(runtime_provider, "onnx", provider) {
        return Err(invalid());
    }
    // CoreML can keep work on the processor inside its own nodes, so it never reports
    // accelerator-only execution (the runtime and the server use the same rule).
    let always_mixed = provider == "CoreMLExecutionProvider";
    // The server refuses a CoreML report without the signed collector's device proof, and any
    // other report that carries one; refuse the same here instead of submitting it.
    if always_mixed {
        metal::validate_report(report, spec, expected_collector.ok_or_else(invalid)?)?;
    } else if expected_collector.is_some() || !report["deviceExecution"].is_null() {
        return Err(invalid());
    }
    let execution = report["execution"]
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= 64)
        .ok_or_else(invalid)?;
    let mut mixed = false;
    for item in execution {
        let nodes = item["nodes"].as_object().ok_or_else(invalid)?;
        let expected_node = if nodes.contains_key(provider) {
            provider
        } else if runtime_provider == "ProGpuCuda" && nodes.contains_key("CUDAExecutionProvider") {
            "CUDAExecutionProvider"
        } else if runtime_provider == "ProGpuMps" && nodes.contains_key("CoreMLExecutionProvider") {
            "CoreMLExecutionProvider"
        } else {
            provider
        };
        if !item["reason"].is_null()
            || nodes
                .get(expected_node)
                .and_then(|v| v.as_u64())
                .is_none_or(|n| n == 0)
            || nodes.iter().any(|(key, v)| {
                (key != expected_node && key != "CPUExecutionProvider")
                    || !v.as_u64().is_some_and(|n| n > 0 && n <= 200_000)
            })
        {
            return Err(invalid());
        }
        let state = if expected_node == "CPUExecutionProvider" {
            "ready-cpu"
        } else if always_mixed || nodes.contains_key("CPUExecutionProvider") {
            mixed = true;
            "ready-mixed"
        } else {
            "ready-accelerator"
        };
        if item["state"] != state {
            return Err(invalid());
        }
    }
    let state = if provider == "CPUExecutionProvider" {
        "ready-cpu"
    } else if mixed {
        "ready-mixed"
    } else {
        "ready-accelerator"
    };
    if report["state"] != state {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod listed_file_tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Fixture, BTreeMap<String, Artifact>) {
        let root = std::env::temp_dir().join(format!("frameleaf-listed-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(&root).unwrap_or(root);
        // `canonicalize` gives a `\\?\` path on Windows, which every check here accepts.
        fs::write(root.join("a.bin"), b"hello").unwrap();
        let files = BTreeMap::from([(
            "a.bin".to_owned(),
            Artifact {
                sha256: format!("{:x}", Sha256::digest(b"hello")),
                bytes: 5,
            },
        )]);
        (Fixture(root), files)
    }

    #[test]
    fn a_launch_checks_the_listed_files_and_their_sizes_without_reading_them() {
        let (root, files) = fixture();
        assert_eq!(check_listed_files(&root.0, &files), Ok(()));
        // The same length: only installing reads the bytes (owner, 2026-11-23).
        fs::write(root.0.join("a.bin"), b"jello").unwrap();
        assert_eq!(check_listed_files(&root.0, &files), Ok(()));
        assert_eq!(
            verify_files(&root.0, &files),
            Err("runtime_artifact_changed".to_owned())
        );
        // Another length is seen, and named.
        fs::write(root.0.join("a.bin"), b"hello!").unwrap();
        assert_eq!(
            check_listed_files(&root.0, &files),
            Err("runtime_artifact_changed".to_owned())
        );
    }

    #[test]
    fn a_file_added_or_removed_is_refused() {
        let (root, files) = fixture();
        fs::write(root.0.join("extra.bin"), b"x").unwrap();
        assert_eq!(
            check_listed_files(&root.0, &files),
            Err("runtime_inventory_mismatch".to_owned())
        );
        fs::remove_file(root.0.join("extra.bin")).unwrap();
        fs::remove_file(root.0.join("a.bin")).unwrap();
        assert!(check_listed_files(&root.0, &files).is_err());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pack_without_ffmpeg_has_none_and_one_with_it_is_read_against_its_signed_list() {
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("frameleaf-pack-ffmpeg-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("media-tools")).unwrap();
        let name = if cfg!(windows) {
            "media-tools/ffmpeg.exe"
        } else {
            "media-tools/ffmpeg"
        };
        let listed = |bytes: &[u8]| Artifact {
            sha256: format!("{:x}", Sha256::digest(bytes)),
            bytes: bytes.len() as u64,
        };
        fs::write(root.join(name), b"encoder").unwrap();
        fs::write(root.join("media-tools/FFMPEG-LICENSE.txt"), b"licence").unwrap();
        fs::write(root.join("python"), b"interpreter").unwrap();

        // Every pack released so far: a stray file the manifest does not list counts for nothing.
        let released = BTreeMap::from([("python".to_string(), listed(b"interpreter"))]);
        assert!(PackFfmpeg::from_files(&root, &released).is_none());

        let mut files = released;
        files.insert(name.to_string(), listed(b"encoder"));
        files.insert(
            "media-tools/FFMPEG-LICENSE.txt".to_string(),
            listed(b"licence"),
        );
        let ffmpeg = PackFfmpeg::from_files(&root, &files).unwrap();
        assert_eq!(ffmpeg.files.len(), 2);
        assert_eq!(ffmpeg.check().unwrap(), root.join(name));

        // Before each conversion its files are checked by name and size (owner, 2026-11-23).
        fs::write(root.join("media-tools/FFMPEG-LICENSE.txt"), b"licence!").unwrap();
        assert_eq!(ffmpeg.check().unwrap_err(), "runtime_artifact_changed");
        fs::write(root.join("media-tools/FFMPEG-LICENSE.txt"), b"licence").unwrap();
        fs::write(root.join(name), b"encoder!").unwrap();
        assert_eq!(ffmpeg.check().unwrap_err(), "runtime_artifact_changed");
        fs::write(root.join(name), b"encodes").unwrap();
        assert_eq!(ffmpeg.check().unwrap(), root.join(name));
        fs::remove_file(root.join(name)).unwrap();
        assert!(ffmpeg.check().is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("python"), root.join(name)).unwrap();
            assert!(ffmpeg.check().is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn names_the_known_answer_failure() {
        let failed = || String::from("runtime_qualification_failed");
        for (refused, expected) in [
            (
                Some("native_output_value_mismatch ValueError: x"),
                "runtime_output_mismatch",
            ),
            (Some("native_memory_insufficient"), "runtime_out_of_memory"),
            (
                Some("native_qualification_failed RuntimeException: Failed to allocate memory"),
                "runtime_out_of_memory",
            ),
            (Some("native_staged_hash_mismatch"), "runtime_model_missing"),
            (
                Some("native_device_execution_evidence_required"),
                "runtime_provider_unavailable",
            ),
            (
                Some("native_qualification_failed TypeError: x"),
                "runtime_qualification_failed",
            ),
            (None, "runtime_qualification_failed"),
        ] {
            assert_eq!(super::qualification_failure(failed(), refused), expected);
        }
        // Only a refused run is renamed: a timeout stays a timeout.
        assert_eq!(
            super::qualification_failure(
                "runtime_qualification_timeout".into(),
                Some("native_memory_insufficient")
            ),
            "runtime_qualification_timeout"
        );
    }
    use super::*;
    #[test]
    fn qwen_report_requires_signed_binary_and_exact_cpu_candidate_evidence() {
        const CPU: &str = "CPUExecutionProvider";
        let spec = serde_json::json!({"engine":"qwen-gguf","provider":"CPUExecutionProvider","modelKey":"candidate",
            "fixtureSha256":"a".repeat(64),"preprocessingSha256":"b".repeat(64)});
        let mut report = spec.clone();
        report["protocolVersion"] = serde_json::json!(1);
        report["bindingSha256"] = serde_json::json!("binding");
        report["runtimeFingerprint"] = serde_json::json!("c".repeat(64));
        report["state"] = serde_json::json!("ready-cpu");
        let binary = "d".repeat(64);
        report["qwenExecution"] = serde_json::json!({"build":"b11146-7fe450e19","binarySha256":binary,"coldMilliseconds":[100.0,120.0]});
        assert!(validate_report(&report, &spec, "binding", CPU, None, Some(&binary)).is_ok());
        assert!(validate_report(&report, &spec, "binding", CPU, None, None).is_err());
        assert!(
            validate_report(&report, &spec, "binding", CPU, None, Some(&"e".repeat(64))).is_err()
        );
        let mut invalid = report.clone();
        invalid["qwenExecution"]["build"] = serde_json::json!("b11146-000000000");
        assert!(validate_report(&invalid, &spec, "binding", CPU, None, Some(&binary)).is_err());
        // A Qwen candidate is CPU-only: never under an accelerated runtime's manifest.
        assert!(validate_report(
            &report,
            &spec,
            "binding",
            "CoreMLExecutionProvider",
            None,
            Some(&binary)
        )
        .is_err());
        report["qwenExecution"]["coldMilliseconds"] = serde_json::json!([100.0]);
        assert!(validate_report(&report, &spec, "binding", CPU, None, Some(&binary)).is_err());
    }
    #[test]
    fn a_refused_qualification_names_its_reason_from_the_report_it_left() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-refusal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let report = root.join("report.json");
        assert_eq!(refusal(&report), None);
        std::fs::write(
            &report,
            r#"{"protocolVersion":1,"modelKey":"m","state":"incompatible","reason":"native_output_value_mismatch"}"#,
        )
        .unwrap();
        assert_eq!(
            refusal(&report).as_deref(),
            Some("native_output_value_mismatch")
        );
        std::fs::write(
            &report,
            "{\"state\":\"incompatible\",\"reason\":\"native_qualification_failed\",\"detail\":\"RuntimeError: CUDA failure\\n2\"}",
        )
        .unwrap();
        assert_eq!(
            refusal(&report).as_deref(),
            Some("native_qualification_failed RuntimeError: CUDA failure2")
        );
        // Anything that is not a plain code is not repeated.
        for bad in [
            r#"{"reason":"Not A Code"}"#,
            r#"{"reason":""}"#,
            r#"{"reason":7}"#,
            "not json",
        ] {
            std::fs::write(&report, bad).unwrap();
            assert_eq!(refusal(&report), None, "{bad}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn a_cuda_pack_puts_the_folders_of_its_nvidia_libraries_on_the_search_path() {
        let files = [
            "python/python.exe",
            "python/Lib/site-packages/onnxruntime/capi/onnxruntime_providers_cuda.dll",
            "python/Lib/site-packages/nvidia/cudnn/bin/cudnn64_9.dll",
            "python/Lib/site-packages/nvidia/cudnn/bin/cudnn_cnn64_9.DLL",
            "python/Lib/site-packages/nvidia/cuda_nvrtc/bin/nvrtc64_120_0.dll",
            "python/Lib/site-packages/nvidia/cudnn/include/cudnn.h",
            "python/Lib/site-packages/other/nvidia/x/bin/planted.dll",
            "nvidia/cudnn/bin/outside.dll",
        ];
        let folders = |provider| {
            device_library_folders(provider, files.iter().copied())
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            folders("CUDAExecutionProvider"),
            [
                "python/Lib/site-packages/nvidia/cuda_nvrtc/bin",
                "python/Lib/site-packages/nvidia/cudnn/bin"
            ]
        );
        // The processor manifest of the same pack, and every other provider, keep the OS directory alone.
        for provider in ["CPUExecutionProvider", "OpenVINOExecutionProvider"] {
            assert!(folders(provider).is_empty(), "{provider}");
        }
    }
    #[test]
    fn a_windows_runtime_searches_the_os_directory_then_the_pack_and_has_a_home() {
        let scratch = Path::new("scratch folder");
        let folders = [PathBuf::from("pack").join("cudnn"), PathBuf::from("nvrtc")];
        let environment = windows_environment(
            std::ffi::OsStr::new("root"),
            scratch,
            &folders,
            std::ffi::OsStr::new("programs"),
        )
        .unwrap();
        let search: Vec<PathBuf> = std::env::split_paths(&environment[0].1).collect();
        assert_eq!(environment[0].0, "PATH");
        assert_eq!(
            search,
            [
                Path::new("root").join("System32"),
                folders[0].clone(),
                folders[1].clone()
            ]
        );
        assert_eq!(environment[1], ("SystemRoot", "root".into()));
        assert_eq!(environment[2], ("USERPROFILE", scratch.into()));
        assert_eq!(environment[3], ("ProgramFiles", "programs".into()));
        assert_eq!(environment[4], ("ProgramW6432", "programs".into()));
    }
    /// NVML (and so `nvidia-smi`, through which the runtime learns there is a card) does not
    /// initialize without the Program Files variables: with the environment before them, a
    /// computer whose CUDA works reported no card and refused every CUDA qualification.
    #[cfg(windows)]
    #[test]
    fn a_windows_runtime_process_can_see_the_nvidia_card() {
        use std::process::Command;
        let root = std::env::var_os("SystemRoot").unwrap();
        let smi = Path::new(&root).join("System32").join("nvidia-smi.exe");
        if !smi.is_file() {
            eprintln!("no NVIDIA driver here; nothing to check");
            return;
        }
        let scratch = std::env::temp_dir().canonicalize().unwrap();
        let program_files = crate::host_install::windows_program_files().unwrap();
        let sees = |with: bool| {
            let mut command = Command::new(&smi);
            command
                .env_clear()
                .args(["--query-gpu=index", "--format=csv,noheader"]);
            for (name, value) in
                windows_environment(&root, &scratch, &[], program_files.as_os_str()).unwrap()
            {
                if with || !name.starts_with("Program") {
                    command.env(name, value);
                }
            }
            command.output().unwrap().status.success()
        };
        if !sees(true) {
            eprintln!(
                "nvidia-smi reports no card even with the full environment; nothing to check"
            );
            return;
        }
        assert!(
            !sees(false),
            "NVML initialized without the Program Files variables"
        );
    }
    /// Python on Windows finds no home directory in an emptied environment; the runtime's
    /// settings ask for one when they are imported.
    #[cfg(windows)]
    #[test]
    fn a_windows_runtime_process_can_name_its_home_directory() {
        use std::process::Command;
        let root = std::env::var_os("SystemRoot").unwrap();
        let scratch = std::env::temp_dir().canonicalize().unwrap();
        let home = |with: bool| {
            let mut command = Command::new("python");
            command
                .env_clear()
                .args(["-I", "-B", "-c"])
                .arg("from pathlib import Path; Path.home()");
            let programs = std::ffi::OsStr::new(r"C:\Program Files");
            for (name, value) in windows_environment(&root, &scratch, &[], programs).unwrap() {
                if with || name != "USERPROFILE" {
                    command.env(name, value);
                }
            }
            // The hosted Python is found through the inherited PATH, which a pack never needs.
            let python = std::env::var_os("PATH").unwrap();
            command.env("PATH", python);
            command.output().unwrap().status.success()
        };
        assert!(!home(false), "the environment before FD-63 had a home");
        assert!(home(true));
    }
    fn report_for(provider: &str, state: &str, cpu_nodes: bool) -> [serde_json::Value; 2] {
        let mut nodes = serde_json::json!({ provider: 12 });
        if cpu_nodes {
            nodes["CPUExecutionProvider"] = 3.into();
        }
        let spec = serde_json::json!({"modelKey":"clip:model","provider":provider,
            "preprocessingSha256":"a".repeat(64),"fixtureSha256":"b".repeat(64)});
        let report = serde_json::json!({"protocolVersion":1,"modelKey":"clip:model","provider":provider,
            "preprocessingSha256":"a".repeat(64),"fixtureSha256":"b".repeat(64),
            "bindingSha256":"c".repeat(64),"reason":null,"runtimeFingerprint":"d".repeat(64),
            "coldMilliseconds":120.0,"warmMilliseconds":8.5,"state":state,
            "execution":[{"state":state,"reason":null,"nodes":nodes}]});
        [report, spec]
    }
    fn check(provider: &str, state: &str, cpu_nodes: bool, runtime: &str) -> Result<(), String> {
        let [report, spec] = report_for(provider, state, cpu_nodes);
        validate_report(&report, &spec, &"c".repeat(64), runtime, None, None)
    }
    #[test]
    fn a_kept_qualification_proof_reads_back_as_it_was_and_a_damaged_one_does_not() {
        let kept = serde_json::json!({
            "spec": "{\"modelKey\":\"clip:é\"}",
            "report": {"bindingSha256": "b".repeat(64)},
            "manifestSha256": "a".repeat(64),
        });
        let proof = QualifiedRuntime::from_stored(&kept).unwrap();
        assert_eq!(
            proof.specification(),
            "{\"modelKey\":\"clip:é\"}".as_bytes()
        );
        assert_eq!(proof.manifest_sha256(), "a".repeat(64));
        assert_eq!(proof.stored(), kept);
        for (field, value) in [
            ("spec", serde_json::json!(1)),
            ("report", serde_json::json!("x")),
            ("manifestSha256", serde_json::json!("short")),
        ] {
            let mut damaged = kept.clone();
            damaged[field] = value;
            assert!(QualifiedRuntime::from_stored(&damaged).is_none(), "{field}");
        }
    }
    #[test]
    fn report_is_accepted_only_for_the_provider_the_runtime_declares() {
        const CPU: &str = "CPUExecutionProvider";
        const COREML: &str = "CoreMLExecutionProvider";
        const OPENVINO: &str = "OpenVINOExecutionProvider";
        const CUDA: &str = "CUDAExecutionProvider";
        assert!(check(CPU, "ready-cpu", false, CPU).is_ok());
        // CoreML is accepted only with its collector's device proof (see `metal`).
        assert!(check(COREML, "ready-mixed", false, COREML).is_err());
        assert!(check(COREML, "ready-mixed", true, COREML).is_err());
        for provider in [OPENVINO, CUDA] {
            assert!(check(provider, "ready-accelerator", false, provider).is_ok());
            assert!(check(provider, "ready-mixed", true, provider).is_ok());
            assert!(check(provider, "ready-accelerator", true, provider).is_err());
        }
        // CoreML never counts as accelerator-only, and a CPU runtime cannot pass as accelerated.
        assert!(check(COREML, "ready-accelerator", false, COREML).is_err());
        assert!(check(COREML, "ready-cpu", false, COREML).is_err());
        // A report for another provider than the installed runtime's is refused, either way round.
        for (provider, state, runtime) in [
            (COREML, "ready-mixed", CPU),
            (OPENVINO, "ready-accelerator", CPU),
            (CUDA, "ready-accelerator", OPENVINO),
            (CPU, "ready-cpu", COREML),
        ] {
            assert_eq!(
                check(provider, state, false, runtime).unwrap_err(),
                "runtime_qualification_report_invalid",
                "{provider} under {runtime}"
            );
        }
        // Providers no runtime profile declares are refused even when the runtime names them.
        for provider in ["TensorrtExecutionProvider", "UnknownExecutionProvider", ""] {
            assert!(check(provider, "ready-accelerator", false, provider).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn qualify_explained_accepts_supported_provider_alias_pairs() {
        use std::os::unix::fs::PermissionsExt;

        let root_dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-alias-qual-{}", uuid::Uuid::new_v4()));
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(root_dir.clone());
        fs::create_dir_all(&root_dir).unwrap();
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700)).unwrap();

        #[allow(unused_mut)]
        let mut cases = Vec::from([
            (
                "CUDAExecutionProvider",
                "nv_tensorrt_rtx",
                "onnx",
                "ready-accelerator",
                false,
            ),
            (
                "ProGpuCuda",
                "CUDAExecutionProvider",
                "onnx",
                "ready-accelerator",
                false,
            ),
            (
                "OpenVINOExecutionProvider",
                "VulkanExecutionProvider",
                "qwen-gguf",
                "ready-gpu",
                false,
            ),
        ]);
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        cases.push((
            "ProGpuMps",
            "MetalExecutionProvider",
            "qwen-gguf",
            "ready-gpu",
            true,
        ));

        for (idx, &(runtime_provider, spec_provider, engine, state, include_observer)) in
            cases.iter().enumerate()
        {
            let rt_dir = root_dir.join(format!("rt-{idx}"));
            let cache_dir = root_dir.join(format!("cache-{idx}"));
            let priv_dir = root_dir.join(format!("priv-{idx}"));
            fs::create_dir_all(&rt_dir).unwrap();
            fs::create_dir_all(&cache_dir).unwrap();
            fs::create_dir_all(&priv_dir).unwrap();
            fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();

            let fixture = b"fixture-bytes";
            let fixture_sha = format!("{:x}", Sha256::digest(fixture));
            let prep_sha = "b".repeat(64);
            let mut spec = serde_json::json!({
                "protocolVersion": 1,
                "engine": engine,
                "provider": spec_provider,
                "modelKey": format!("test:{spec_provider}"),
                "fixtureFile": "fixture.bin",
                "fixtureSha256": fixture_sha,
                "preprocessingSha256": prep_sha,
                "deadlineSeconds": 60,
            });
            let mut report = serde_json::json!({
                "protocolVersion": 1,
                "engine": engine,
                "provider": spec_provider,
                "modelKey": format!("test:{spec_provider}"),
                "fixtureSha256": fixture_sha,
                "preprocessingSha256": prep_sha,
                "bindingSha256": format!("{:x}", Sha256::digest(serde_json::to_vec(&spec).unwrap())),
                "reason": null,
                "runtimeFingerprint": "c".repeat(64),
                "state": state,
            });

            let llama_bin = b"fake-llama";
            let llama_sha = format!("{:x}", Sha256::digest(llama_bin));
            if engine == "qwen-gguf" {
                let llama_path = rt_dir.join(
                    "python/lib/python3.12/site-packages/frameleaf_ml/native-bin/llama-server",
                );
                fs::create_dir_all(llama_path.parent().unwrap()).unwrap();
                fs::write(&llama_path, llama_bin).unwrap();
                report["qwenExecution"] = serde_json::json!({
                    "build": "b11146-7fe450e19",
                    "binarySha256": llama_sha,
                    "coldMilliseconds": [10.0, 12.0],
                });
            } else {
                spec["models"] = serde_json::json!([]);
                report["coldMilliseconds"] = serde_json::json!(10.0);
                report["warmMilliseconds"] = serde_json::json!(5.0);
                report["execution"] = serde_json::json!([{
                    "state": state,
                    "reason": null,
                    "nodes": { spec_provider: 4 }
                }]);
            }

            let spec_bytes = serde_json::to_vec(&spec).unwrap();
            let spec_sha = format!("{:x}", Sha256::digest(&spec_bytes));
            report["bindingSha256"] = serde_json::json!(spec_sha);
            let report_json = serde_json::to_string(&report).unwrap();

            let py_script = format!("#!/bin/sh\ncat <<'EOF' > report.json\n{report_json}\nEOF\n");
            let py_rel = "python/bin/python3.12";
            let py_path = rt_dir.join(py_rel);
            fs::create_dir_all(py_path.parent().unwrap()).unwrap();
            fs::write(&py_path, py_script.as_bytes()).unwrap();
            fs::set_permissions(&py_path, fs::Permissions::from_mode(0o755)).unwrap();

            let mut files = serde_json::Map::new();
            files.insert(
                py_rel.into(),
                serde_json::json!({
                    "bytes": py_script.len() as u64,
                    "sha256": format!("{:x}", Sha256::digest(py_script.as_bytes())),
                }),
            );
            if engine == "qwen-gguf" {
                files.insert(
                    "python/lib/python3.12/site-packages/frameleaf_ml/native-bin/llama-server"
                        .into(),
                    serde_json::json!({
                        "bytes": llama_bin.len() as u64,
                        "sha256": llama_sha,
                    }),
                );
            }
            if include_observer {
                let pkg = "private/frameleaf_desktop_ml";
                fs::create_dir_all(rt_dir.join(pkg)).unwrap();
                for name in metal::FILES {
                    let p = rt_dir.join(pkg).join(name);
                    fs::write(&p, b"obs").unwrap();
                    files.insert(
                        format!("{pkg}/{name}"),
                        serde_json::json!({
                            "bytes": 3u64,
                            "sha256": format!("{:x}", Sha256::digest(b"obs")),
                        }),
                    );
                }
            }
            let manifest_json = serde_json::json!({
                "schemaVersion": 1,
                "protocolVersion": 1,
                "epoch": 21,
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "provider": runtime_provider,
                "moduleNamespace": "frameleaf_ml",
                "python": py_rel,
                "sourceRevision": "a".repeat(40),
                "deviceObserver": if include_observer { serde_json::json!({"kind": "metal-v1"}) } else { serde_json::Value::Null },
                "files": files,
            });
            let runtime = VerifiedRuntime {
                root: rt_dir,
                manifest: serde_json::from_value(manifest_json).unwrap(),
                manifest_sha256: "e".repeat(64),
            };
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let mut refused = None;
            let res = runtime.qualify_explained(
                &cache_dir,
                &priv_dir,
                &spec_bytes,
                fixture,
                &cancel,
                &mut refused,
            );
            assert!(
                res.is_ok(),
                "alias pair {runtime_provider}/{spec_provider} failed: {:?} (refused={refused:?})",
                res.err()
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn qualify_explained_and_validate_report_accept_v3_onnx_specs() {
        use std::os::unix::fs::PermissionsExt;

        let root_dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-v3-qual-{}", uuid::Uuid::new_v4()));
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(root_dir.clone());
        let rt_dir = root_dir.join("rt");
        let cache_dir = root_dir.join("cache");
        let priv_dir = root_dir.join("priv");
        fs::create_dir_all(&rt_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&priv_dir).unwrap();
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&rt_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let fixture = b"fixture-bytes";
        let fixture_sha = format!("{:x}", Sha256::digest(fixture));
        let prep_sha = "b".repeat(64);
        let spec = serde_json::json!({
            "protocolVersion": 3,
            "engine": "onnx",
            "provider": "CUDAExecutionProvider",
            "modelKey": "ocr:1234",
            "fixtureFile": "fixture.bin",
            "fixtureSha256": fixture_sha,
            "preprocessingSha256": prep_sha,
            "deadlineSeconds": 60,
        });
        let spec_bytes = serde_json::to_vec(&spec).unwrap();
        let report = serde_json::json!({
            "protocolVersion": 3,
            "engine": "onnx",
            "provider": "CUDAExecutionProvider",
            "modelKey": "ocr:1234",
            "fixtureSha256": fixture_sha,
            "preprocessingSha256": prep_sha,
            "bindingSha256": format!("{:x}", Sha256::digest(&spec_bytes)),
            "reason": null,
            "runtimeFingerprint": "c".repeat(64),
            "state": "ready-accelerator",
            "coldMilliseconds": 12.0,
            "warmMilliseconds": 3.0,
            "execution": [{
                "reason": null,
                "state": "ready-accelerator",
                "nodes": { "CUDAExecutionProvider": 1 },
            }],
        });
        let report_json = serde_json::to_string(&report).unwrap();
        let py_script = format!("#!/bin/sh\ncat <<'EOF' > report.json\n{report_json}\nEOF\n");
        let py_rel = "python/bin/python3.12";
        let py_path = rt_dir.join(py_rel);
        fs::create_dir_all(py_path.parent().unwrap()).unwrap();
        fs::write(&py_path, py_script.as_bytes()).unwrap();
        fs::set_permissions(&py_path, fs::Permissions::from_mode(0o755)).unwrap();

        let mut files = serde_json::Map::new();
        files.insert(
            py_rel.into(),
            serde_json::json!({
                "bytes": py_script.len() as u64,
                "sha256": format!("{:x}", Sha256::digest(py_script.as_bytes())),
            }),
        );
        let runtime = VerifiedRuntime {
            root: rt_dir,
            manifest: serde_json::from_value(serde_json::json!({
                "schemaVersion": 1,
                "protocolVersion": 1,
                "epoch": 21,
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH,
                "provider": "CUDAExecutionProvider",
                "python": py_rel,
                "sourceRevision": "a".repeat(40),
                "files": files,
            }))
            .unwrap(),
            manifest_sha256: "e".repeat(64),
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut refused = None;
        let res = runtime.qualify_explained(
            &cache_dir,
            &priv_dir,
            &spec_bytes,
            fixture,
            &cancel,
            &mut refused,
        );
        assert!(res.is_ok(), "v3 ONNX qualification failed: {:?}", res.err());

        let mut mismatched = report.clone();
        mismatched["protocolVersion"] = serde_json::json!(1);
        assert!(validate_report(
            &mismatched,
            &spec,
            &format!("{:x}", Sha256::digest(&spec_bytes)),
            "CUDAExecutionProvider",
            None,
            None,
        )
        .is_err());
    }
    #[test]
    fn scratch_owner_is_published_only_with_its_lock_held() {
        let scratch = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("inference-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&scratch).unwrap();
        let owner = own_scratch(&scratch).unwrap();
        assert!(!scratch.join(SCRATCH_OWNER_PENDING).exists());
        // The published record is the locked handle itself (also after the rename on Windows).
        let published = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(scratch.join(SCRATCH_OWNER))
            .unwrap();
        assert!(published.try_lock().is_err());
        // A second owner of the same scratch is refused and leaves the first one's record alone.
        assert!(own_scratch(&scratch).is_err());
        assert!(published.try_lock().is_err());
        drop(owner);
        // On Unix, parallel tests spawning children via `pre_exec` (`fork` + `exec`) can
        // transiently hold an open-file-description reference to `owner` until `exec` closes
        // `O_CLOEXEC` descriptors, delaying `flock` release by a few milliseconds.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while published.try_lock().is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "owner lock was not released after drop"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        drop(published);
        fs::remove_dir_all(scratch).unwrap();
    }
    #[test]
    fn qualification_cannot_start_a_different_runtime_manifest() {
        let runtime = VerifiedRuntime {
            root: PathBuf::new(),
            manifest: serde_json::from_value(serde_json::json!({
                "schemaVersion":1,"protocolVersion":1,"epoch":1,
                "platform":std::env::consts::OS,"architecture":std::env::consts::ARCH,
                "provider":"CPUExecutionProvider","python":"python", "sourceRevision":"a".repeat(40),"files":{}
            })).unwrap(),
            manifest_sha256: "a".repeat(64),
        };
        let qualified = QualifiedRuntime {
            spec: vec![],
            report: serde_json::Value::Null,
            manifest_sha256: "b".repeat(64),
        };
        assert_eq!(
            runtime
                .start_qualified_sidecar(
                    &qualified,
                    Path::new("missing"),
                    Path::new("missing"),
                    19999
                )
                .err()
                .unwrap(),
            "runtime_qualification_binding_invalid"
        );
        for bindings in [vec![], vec![&qualified], vec![&qualified; 65]] {
            assert_eq!(
                runtime
                    .start_bound_sidecar(
                        &bindings,
                        Path::new("missing"),
                        Path::new("missing"),
                        19999
                    )
                    .err()
                    .unwrap(),
                "runtime_qualification_binding_invalid"
            );
        }
    }
    #[test]
    fn python_gate_registers_the_executed_main_module() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-gate-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("test_identity.py"),"import sys,unittest\nclass Identity(unittest.TestCase):\n def test_main(self):\n  self.assertEqual(sys.modules['__main__'].__spec__.name,'unittest.__main__')\n").unwrap();
        let mut command = Command::new(if cfg!(windows) { "python" } else { "python3" });
        command
            .args(["-I", "-B", "-c", GATE, "unittest", "discover", "-s"])
            .arg(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        crate::process_tree::configure(&mut command);
        let mut child = command.spawn().unwrap();
        let tree = crate::process_tree::ProcessTree::attach(&child).unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(START).unwrap();
        let status = child.wait().unwrap();
        drop(pipe);
        let mut errors = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .take(4096)
            .read_to_string(&mut errors)
            .unwrap();
        tree.terminate();
        fs::remove_dir_all(root).unwrap();
        assert!(
            status.success(),
            "executed module was not registered as __main__: {errors}"
        );
    }
    #[test]
    fn python_gate_allows_normal_qualification_process_exit() {
        use std::{
            io::Write,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let mut command = Command::new(if cfg!(windows) { "python" } else { "python3" });
        command
            .args(["-I", "-B", "-c", GATE, "this"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::process_tree::configure(&mut command);
        let mut child = command.spawn().unwrap();
        let tree = crate::process_tree::ProcessTree::attach(&child).unwrap();
        child.stdin.as_mut().unwrap().write_all(START).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if Instant::now() >= end {
                tree.terminate();
                let _ = child.wait();
                panic!("normal Python exit hung");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    /// FD-71: with the pipe held open, as the app holds it for as long as the runtime runs, the
    /// runtime may still use its standard input: `lseek` and `fstat` on it (as onnxruntime's
    /// native module does when it loads) and hand it to a child process. On Windows these waited
    /// forever behind the gate's own read of the pipe.
    #[test]
    fn python_gate_leaves_the_standard_input_usable_while_the_parent_holds_the_pipe() {
        use std::{
            io::Write,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let python = if cfg!(windows) { "python" } else { "python3" };
        let mut command = Command::new(python);
        command
            .args(["-I", "-B", "-c", GATE, "timeit", "-n", "1", "-r", "1"])
            // The gate's watch is started before this runs; give it time to be waiting.
            // `lseek` takes the C runtime's lock on the descriptor, which a pending read held.
            .arg("import os, subprocess, sys, time\ntime.sleep(1)\ntry: os.lseek(0, 0, 1)\nexcept OSError: pass\nos.fstat(0)\nsubprocess.run([sys.executable, '-I', '-B', '-c', 'pass'], check=True)")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::process_tree::configure(&mut command);
        let mut child = command.spawn().unwrap();
        let tree = crate::process_tree::ProcessTree::attach(&child).unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(START).unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= end {
                tree.terminate();
                let _ = child.wait();
                panic!("the runtime hung using its standard input while the parent held the pipe");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(pipe);
        tree.terminate();
        assert!(status.success());
    }
    #[test]
    fn python_gate_terminates_when_parent_pipe_closes() {
        use std::{
            io::Write,
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let mut command = Command::new(if cfg!(windows) { "python" } else { "python3" });
        command
            .args([
                "-I",
                "-B",
                "-c",
                GATE,
                "http.server",
                "--bind",
                "127.0.0.1",
                "0",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        crate::process_tree::configure(&mut command);
        let mut child = command.spawn().expect("CI Python required for gate test");
        let tree = crate::process_tree::ProcessTree::attach(&child).unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(START).unwrap();
        drop(pipe);
        let end = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= end {
                tree.terminate();
                let _ = child.wait();
                panic!("parent pipe guardian failed");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(!status.success());
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            // macOS can complete the explicit exit before delivering this process's group SIGKILL.
            assert!(status.signal() == Some(libc::SIGKILL) || status.code() == Some(125));
        }
        #[cfg(windows)]
        assert_eq!(status.code(), Some(125));
    }
}

#[cfg(test)]
mod accepted_qualification_tests {
    use super::*;
    use crate::{
        ml_transport::AcceptedQualification, model_catalogue::approved_profile, worker::SavedWorker,
    };
    use serde_json::{json, Value};
    const AT: i64 = 1_792_094_400_000;
    fn fixture() -> (
        crate::model_catalogue::ApprovedProfile,
        QualifiedRuntime,
        Value,
        SavedWorker,
    ) {
        let catalogue: Value =
            serde_json::from_str(include_str!("../../runtime/model-catalogue.json")).unwrap();
        let data: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/accepted-qualification.json"
        ))
        .unwrap();
        let p = catalogue["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["spec"]["modelKey"] == data["response"]["modelKey"])
            .unwrap();
        let profile = approved_profile(
            p["modelName"].as_str().unwrap(),
            &p["spec"]["entries"],
            p["runtimeSourceRevision"].as_str().unwrap(),
            p["spec"]["provider"].as_str().unwrap(),
        )
        .unwrap()
        .unwrap();
        let response = data["response"].clone();
        let mut report = data["report"].clone();
        report["coldMilliseconds"] = json!(120.0);
        let qualified = QualifiedRuntime {
            spec: profile
                .challenge(response["id"].as_str().unwrap())
                .unwrap()
                .0,
            report,
            manifest_sha256: "a".repeat(64),
        };
        let worker: SavedWorker = serde_json::from_value(json!({"serverId":"server","accountId":"account","deviceId":"445bc2b6-f4cd-439e-b8bb-7e84d7ee0550","sessionId":"1117c1ca-0495-46e9-b579-f321520c2b1a","authorizationEpoch":2,"workerToken":"a".repeat(64),"expiresAt":"2026-10-15T22:00:00Z","nextSequence":1})).unwrap();
        (profile, qualified, response, worker)
    }
    #[test]
    fn accepted_evidence_binds_local_runtime_and_survives_only_ordinary_token_renewal() {
        let (profile, qualified, response, mut worker) = fixture();
        let grant = AcceptedQualification::bind(
            &worker,
            &profile,
            &qualified,
            &serde_json::to_vec(&response).unwrap(),
            AT,
        )
        .unwrap();
        assert_eq!(grant.id(), response["id"].as_str().unwrap());
        worker.worker_token = "b".repeat(64);
        worker.next_sequence = 9;
        assert!(grant.validate_authority(&worker, AT).is_ok());
        for (field, value) in [
            ("serverId", json!("other")),
            ("accountId", json!("other")),
            ("deviceId", json!("other")),
            ("sessionId", json!("other")),
            ("authorizationEpoch", json!(3)),
        ] {
            let mut changed = serde_json::to_value(&worker).unwrap();
            changed[field] = value;
            assert!(grant
                .validate_authority(&serde_json::from_value(changed).unwrap(), AT)
                .is_err());
        }
        assert!(grant.validate_authority(&worker, AT + 3_600_000).is_err());
        assert!(grant.validate_runtime(&qualified, AT).is_ok());
        let config: Value = serde_json::from_slice(qualified.specification()).unwrap();
        let task_wire = json!({"id":"ff8f1290-3c1d-4695-8696-af493be01fe0","taskId":"c39d4385-84f8-4c37-a643-1b98fc12df93",
            "deviceId":worker.device_id,"sessionId":worker.session_id,"authorizationEpoch":2,"generation":1,
            "qualificationId":response["id"],"qualificationExpiresAt":response["expiresAt"],"modelKey":response["modelKey"],
            "configJson":serde_json::to_string(&config["entries"]).unwrap(),"configSha256":response["configSha256"],
            "inputSha256":"b".repeat(64),"inputKind":"text","maxInputBytes":1024,"expiresAt":"2026-10-15T20:01:00Z","executionDeadline":"2026-10-15T20:03:00Z"});
        let task = serde_json::from_value(task_wire.clone()).unwrap();
        assert!(grant.validate_task(&worker, &task, AT).is_ok());
        for (field, value) in [
            (
                "qualificationId",
                json!("c39d4385-84f8-4c37-a643-1b98fc12df93"),
            ),
            ("qualificationExpiresAt", json!("2026-10-15T21:00:01Z")),
            ("inputKind", json!("image")),
            ("configSha256", json!("c".repeat(64))),
        ] {
            let mut changed = task_wire.clone();
            changed[field] = value;
            assert!(grant
                .validate_task(&worker, &serde_json::from_value(changed).unwrap(), AT)
                .is_err());
        }
    }
    #[test]
    fn accepted_evidence_rejects_altered_runtime_report_model_association_and_lifetime() {
        let (profile, qualified, response, worker) = fixture();
        for (field, value) in [
            ("id", json!("ff8f1290-3c1d-4695-8696-af493be01fe0")),
            ("modelKey", json!("other")),
            ("configSha256", json!("b".repeat(64))),
            ("bindingSha256", json!("b".repeat(64))),
            ("manifestSha256", json!("b".repeat(64))),
            ("runtimeFingerprint", json!("b".repeat(64))),
            ("reportSha256", json!("b".repeat(64))),
            ("inputKind", json!("image")),
            ("deviceId", json!("other")),
            ("sessionId", json!("other")),
            ("authorizationEpoch", json!(3)),
            ("qualifiedAt", json!("2026-10-15T20:05:00Z")),
            ("expiresAt", json!("2026-10-15T21:00:01Z")),
            ("expiresAt", json!("2026-10-15T19:00:00Z")),
        ] {
            let mut changed = response.clone();
            changed[field] = value;
            assert!(
                AcceptedQualification::bind(
                    &worker,
                    &profile,
                    &qualified,
                    &serde_json::to_vec(&changed).unwrap(),
                    AT
                )
                .is_err(),
                "{field}"
            );
        }
        // A field a newer server adds is not evidence of anything: every known field is still
        // checked and the reply is accepted.
        let mut newer = response.clone();
        newer["somethingNew"] = json!(true);
        let raw = serde_json::to_vec(&newer).unwrap();
        assert!(AcceptedQualification::bind(&worker, &profile, &qualified, &raw, AT).is_ok());
    }
}

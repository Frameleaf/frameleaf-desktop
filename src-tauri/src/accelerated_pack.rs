//! FD-60: accelerated runtime packs too large for an installer (CUDA, OpenVINO) are downloaded on
//! demand, with the person's consent, and only where this computer has the device.
//!
//! Trust: the installer carries a small delivery manifest per pack, signed with the runtime
//! release key compiled into the app. It names every part of the pack by size and SHA-256 and the
//! SHA-256 of the pack's own signed runtime manifest. Parts are fetched over HTTPS from this
//! version's release, each checked against the delivery manifest, and unpacked using only what
//! the two signed manifests say. The result is then installed by the runtime store exactly like
//! a bundled pack: signature, every file's digest, epoch rules, then qualification.
//!
//! A pack is the concatenation of its runtime manifest, that manifest's 64-byte signature and
//! the payload files in the byte order of their names, cut into parts. The delivery manifest
//! also lists the files that were executable where the pack was built; only those are made
//! executable here, as a bundled pack keeps the modes of its files.
use crate::{
    model_cache::{acquire_file_with_progress, check_cancel},
    native_runtime::{digest_valid, relative, Artifact},
    provider_selection::{
        device_eligible, driver_outdated, Probe, ACCELERATED_MANIFEST, ACCELERATED_SIGNATURE,
    },
    runtime_store::{private_directory, read_bounded},
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
};

/// Where the installer keeps the delivery manifests, beside the processor runtime.
const DELIVERIES: &str = "accelerated";
/// Separate directory for optional signed Pro GPU packs so they coexist with standard ORT GPU packs.
pub(crate) const PRO_GPU_DIRECTORY: &str = "pro-gpu";
/// The app's own folder for a downloaded pack, inside the worker's private data.
const DIRECTORY: &str = "accelerated-pack";
/// GitHub refuses a release file of 2 GiB or more.
const PART_LIMIT: u64 = 2 * 1024 * 1024 * 1024 - 1;
const PACK_LIMIT: u64 = 32 * 1024 * 1024 * 1024;
/// A delivery manifest lists the executable files of a pack, so it can be far larger than its
/// few parts alone would make it.
const DELIVERY_LIMIT: usize = 2 * 1024 * 1024;
/// The release of this very version: the parts the installer's delivery manifests describe.
const RELEASE: &str = concat!(
    "https://github.com/Frameleaf/frameleaf-desktop/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/"
);
/// Which standard ORT pack is offered when a computer has the device for more than one.
const PROVIDERS: [&str; 3] = [
    "CUDAExecutionProvider",
    "OpenVINOExecutionProvider",
    "MIGraphXExecutionProvider",
];
/// Optional Pro GPU packs stored in `PRO_GPU_DIRECTORY` (`SPEC.md` §2.5.A).
const PRO_GPU_PROVIDERS: [&str; 2] = ["ProGpuCuda", "ProGpuMps"];
/// Serializes changes to the unpacked pack between a download and the worker installing it.
static READY: Mutex<()> = Mutex::new(());
/// Active Pro GPU pack generation leases held by running render jobs; publication drains active
/// leases before retiring an installed generation so live Python children never lose payload files.
static PRO_GPU_LEASES: (Mutex<ProGpuLeaseState>, Condvar) =
    (Mutex::new(ProGpuLeaseState { active: 0 }), Condvar::new());

struct ProGpuLeaseState {
    active: usize,
}

pub(crate) struct ProGpuGenerationLease {
    _private: (),
}

impl Drop for ProGpuGenerationLease {
    fn drop(&mut self) {
        let mut state = PRO_GPU_LEASES
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = state.active.saturating_sub(1);
        PRO_GPU_LEASES.1.notify_all();
    }
}

fn acquire_pro_gpu_lease() -> ProGpuGenerationLease {
    let mut state = PRO_GPU_LEASES
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.active = state.active.saturating_add(1);
    ProGpuGenerationLease { _private: () }
}

fn wait_for_pro_gpu_leases_idle(cancel: &AtomicBool) -> Result<(), String> {
    let mut state = PRO_GPU_LEASES
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while state.active > 0 {
        check_cancel(cancel)?;
        let (next, _) = PRO_GPU_LEASES
            .1
            .wait_timeout(state, std::time::Duration::from_millis(50))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state = next;
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Part {
    name: String,
    bytes: u64,
    sha256: String,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    profile: String,
    platform: String,
    architecture: String,
    provider: String,
    epoch: u64,
    manifest_sha256: String,
    manifest_bytes: u64,
    bytes: u64,
    /// Payload files that were executable where the pack was built, in byte order.
    executable: Vec<String>,
    parts: Vec<Part>,
}
/// The few fields of the pack's runtime manifest unpacking needs. The runtime store parses and
/// checks the whole of it before anything runs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PackManifest {
    platform: String,
    architecture: String,
    provider: String,
    python: String,
    epoch: u64,
    files: BTreeMap<String, Artifact>,
}

fn name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && !name.contains("..")
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
}
fn signed(raw: &[u8], signature: &[u8; 64], keys: &[VerifyingKey]) -> bool {
    keys.iter().any(|key| {
        key.verify_strict(raw, &Signature::from_bytes(signature))
            .is_ok()
    })
}

/// A delivery manifest whose signature and contents have been checked.
#[derive(Clone, Debug)]
pub(crate) struct Delivery(Manifest);
impl Delivery {
    /// `keys` and `floor` are the app's compiled release authority; `os` and `arch` this computer.
    fn verify(
        raw: &[u8],
        signature: &[u8; 64],
        keys: &[VerifyingKey],
        floor: u64,
        os: &str,
        arch: &str,
    ) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > DELIVERY_LIMIT || !signed(raw, signature, keys) {
            return Err("accelerated_pack_signature_invalid".into());
        }
        let manifest: Manifest =
            serde_json::from_slice(raw).map_err(|_| "accelerated_pack_manifest_invalid")?;
        let mut names = std::collections::BTreeSet::new();
        let mut total = 0u64;
        for part in &manifest.parts {
            total = total.saturating_add(part.bytes);
            if !name_valid(&part.name)
                || !names.insert(part.name.as_str())
                || part.bytes == 0
                || part.bytes > PART_LIMIT
                || !digest_valid(&part.sha256, 64)
            {
                return Err("accelerated_pack_manifest_invalid".into());
            }
        }
        if manifest.schema_version != 1
            || !name_valid(&manifest.profile)
            || manifest.platform != os
            || manifest.architecture != arch
            || (!PROVIDERS.contains(&manifest.provider.as_str())
                && !PRO_GPU_PROVIDERS.contains(&manifest.provider.as_str()))
            || manifest.epoch < floor
            || manifest.epoch == 0
            || !digest_valid(&manifest.manifest_sha256, 64)
            || manifest.manifest_bytes == 0
            || manifest.manifest_bytes > 8 * 1024 * 1024
            || manifest.parts.is_empty()
            || manifest.parts.len() > 64
            || total != manifest.bytes
            || manifest.bytes > PACK_LIMIT
            || manifest.bytes <= manifest.manifest_bytes + 64
            || manifest.executable.len() > 100_000
            || manifest
                .executable
                .iter()
                .any(|name| relative(name).is_err())
            || manifest
                .executable
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err("accelerated_pack_manifest_invalid".into());
        }
        Ok(Self(manifest))
    }
    pub(crate) fn provider(&self) -> &str {
        &self.0.provider
    }
    pub(crate) fn bytes(&self) -> u64 {
        self.0.bytes
    }
}

/// The delivery manifests the installer carries, each only if its signature and contents hold.
fn deliveries(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
) -> Vec<Delivery> {
    let directory = bundle.join(DELIVERIES);
    let mut names: Vec<String> = fs::read_dir(&directory)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".json"))
        .take(16)
        .collect();
    names.sort();
    names
        .iter()
        .filter_map(|name| {
            let raw = read_bounded(&directory.join(name), DELIVERY_LIMIT as u64).ok()?;
            let signature: [u8; 64] = read_bounded(
                &directory.join(format!("{}.sig", name.strip_suffix(".json")?)),
                64,
            )
            .ok()?
            .try_into()
            .ok()?;
            Delivery::verify(&raw, &signature, keys, floor, os, arch).ok()
        })
        .collect()
}
fn installable_with(
    bundle: &Path,
    data: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Option<PathBuf> {
    let delivery = offer_with(bundle, keys, floor, os, arch, probe)?;
    let _guard = READY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ready_matches(data, &delivery).then(|| ready(data))
}
/// The pack the installer describes for a device this computer has, whatever its driver.
fn candidate_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Option<Delivery> {
    // An installer that carries an accelerated runtime itself has nothing to download.
    if fs::symlink_metadata(bundle.join(ACCELERATED_MANIFEST)).is_ok() {
        return None;
    }
    let found = deliveries(bundle, keys, floor, os, arch);
    PROVIDERS.iter().find_map(|provider| {
        found
            .iter()
            .find(|delivery| {
                delivery.provider() == *provider && device_eligible(provider, os, arch, probe)
            })
            .cloned()
    })
}
/// The pack this computer may download and install, or why there is none. FD-63: a device whose
/// driver is known to be too old for the pack is told so instead: downloading it, or installing
/// one already downloaded, could only be refused until the driver is updated.
fn offer_or_reason_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Result<Delivery, String> {
    let delivery = candidate_with(bundle, keys, floor, os, arch, probe)
        .ok_or("accelerated_pack_unavailable")?;
    if driver_outdated(delivery.provider(), os, probe) {
        return Err("provider_driver_outdated".into());
    }
    Ok(delivery)
}
fn offer_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Option<Delivery> {
    offer_or_reason_with(bundle, keys, floor, os, arch, probe).ok()
}
/// The pack this computer may download: one the installer describes, for a device it has, with
/// a driver that can run it. Otherwise the reason there is none.
fn offer_or_reason(bundle: &Path, probe: &dyn Probe) -> Result<Delivery, String> {
    let (floor, keys) =
        crate::release_policy::trust().map_err(|_| "accelerated_pack_unavailable")?;
    offer_or_reason_with(
        bundle,
        &keys,
        floor,
        std::env::consts::OS,
        std::env::consts::ARCH,
        probe,
    )
}
pub(crate) fn offer(bundle: &Path, probe: &dyn Probe) -> Option<Delivery> {
    offer_or_reason(bundle, probe).ok()
}

fn pro_gpu_candidate_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Option<Delivery> {
    let found = deliveries(bundle, keys, floor, os, arch);
    PRO_GPU_PROVIDERS.iter().find_map(|provider| {
        found
            .iter()
            .find(|delivery| {
                delivery.provider() == *provider && device_eligible(provider, os, arch, probe)
            })
            .cloned()
    })
}
fn pro_gpu_offer_or_reason_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Result<Delivery, String> {
    let delivery = pro_gpu_candidate_with(bundle, keys, floor, os, arch, probe)
        .ok_or("accelerated_pack_unavailable")?;
    if driver_outdated(delivery.provider(), os, probe) {
        return Err("provider_driver_outdated".into());
    }
    Ok(delivery)
}
fn pro_gpu_offer_with(
    bundle: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> Option<Delivery> {
    pro_gpu_offer_or_reason_with(bundle, keys, floor, os, arch, probe).ok()
}
fn pro_gpu_offer_or_reason(bundle: &Path, probe: &dyn Probe) -> Result<Delivery, String> {
    let (floor, keys) =
        crate::release_policy::trust().map_err(|_| "accelerated_pack_unavailable")?;
    pro_gpu_offer_or_reason_with(
        bundle,
        &keys,
        floor,
        std::env::consts::OS,
        std::env::consts::ARCH,
        probe,
    )
}
pub(crate) fn pro_gpu_offer(bundle: &Path, probe: &dyn Probe) -> Option<Delivery> {
    pro_gpu_offer_or_reason(bundle, probe).ok()
}

fn root(data: &Path) -> PathBuf {
    data.join(DIRECTORY)
}
fn ready(data: &Path) -> PathBuf {
    root(data).join("ready")
}
pub(crate) fn pro_gpu_root(data: &Path) -> PathBuf {
    data.join(PRO_GPU_DIRECTORY)
}
pub(crate) fn pro_gpu_ready(data: &Path) -> PathBuf {
    pro_gpu_root(data).join("ready")
}
/// Installable Pro GPU pack directory (`pro-gpu/ready`) when present and verified against release trust.
#[allow(dead_code)]
pub(crate) fn pro_gpu_installable(
    bundle: &Path,
    data: &Path,
    probe: &dyn Probe,
) -> Option<PathBuf> {
    let (floor, keys) = crate::release_policy::trust().ok()?;
    let delivery = pro_gpu_offer_with(
        bundle,
        &keys,
        floor,
        std::env::consts::OS,
        std::env::consts::ARCH,
        probe,
    )?;
    let _guard = READY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = pro_gpu_ready(data);
    (ready_matches_in(&dir, &delivery)
        && read_pro_gpu_ready(
            &dir,
            &keys,
            floor,
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
        .is_ok())
    .then_some(dir)
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedProGpuPack {
    pub ready_dir: PathBuf,
    #[cfg_attr(not(test), allow(dead_code))]
    pub provider: String,
    pub epoch: u64,
    /// The SHA-256 of its manifest.
    generation: String,
}

/// Every byte of a pack that has just arrived, once, before it is put in place.
fn verify_pro_gpu_ready(
    ready_dir: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
) -> Result<VerifiedProGpuPack, String> {
    check_pro_gpu_ready(ready_dir, keys, floor, os, arch, |payload, files| {
        crate::native_runtime::verify_files(payload, files).is_ok()
    })
}
/// A pack already in place: its signed manifest, and its files there at their listed sizes.
fn read_pro_gpu_ready(
    ready_dir: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
) -> Result<VerifiedProGpuPack, String> {
    check_pro_gpu_ready(
        ready_dir,
        keys,
        floor,
        os,
        arch,
        crate::native_runtime::files_listed,
    )
}
fn check_pro_gpu_ready(
    ready_dir: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    files_present: impl Fn(&Path, &BTreeMap<String, crate::native_runtime::Artifact>) -> bool,
) -> Result<VerifiedProGpuPack, String> {
    let raw = read_bounded(&ready_dir.join(ACCELERATED_MANIFEST), 8 * 1024 * 1024)
        .map_err(|_| "accelerated_pack_missing".to_owned())?;
    let sig_bytes = read_bounded(&ready_dir.join(ACCELERATED_SIGNATURE), 64)
        .map_err(|_| "runtime_signature_invalid".to_owned())?;
    let signature: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "runtime_signature_invalid".to_owned())?;
    if !signed(&raw, &signature, keys) {
        return Err("runtime_signature_invalid".into());
    }
    let manifest: PackManifest =
        serde_json::from_slice(&raw).map_err(|_| "accelerated_pack_manifest_invalid")?;
    if manifest.platform != os
        || manifest.architecture != arch
        || !PRO_GPU_PROVIDERS.contains(&manifest.provider.as_str())
        || manifest.files.is_empty()
        || manifest.files.len() > 100_000
    {
        return Err("accelerated_pack_manifest_invalid".into());
    }
    if manifest.epoch == 0 || manifest.epoch < floor {
        return Err("accelerated_pack_epoch_mismatch".into());
    }
    let python_rel =
        relative(&manifest.python).map_err(|_| "accelerated_pack_manifest_invalid".to_owned())?;
    if !manifest.files.contains_key(&manifest.python) {
        return Err("accelerated_pack_manifest_invalid".into());
    }
    let payload = ready_dir.join("payload");
    if !files_present(&payload, &manifest.files) {
        return Err("accelerated_pack_missing".into());
    }
    if !payload.join(python_rel).is_file() {
        return Err("accelerated_pack_missing".into());
    }
    Ok(VerifiedProGpuPack {
        ready_dir: ready_dir.to_path_buf(),
        provider: manifest.provider,
        epoch: manifest.epoch,
        generation: format!("{:x}", Sha256::digest(&raw)),
    })
}

/// The last look at the pack in place, with the manifest file it was of. Renders, heartbeats and
/// status pages ask every few seconds; until that manifest is replaced the answer stands.
type Seen = (std::time::SystemTime, Result<VerifiedProGpuPack, String>);
static SEEN: Mutex<BTreeMap<PathBuf, Seen>> = Mutex::new(BTreeMap::new());
/// The Pro GPU pack in place, or why it cannot be used. `None` when there is none.
fn pro_gpu_in_place(
    data: &Path,
    os: &str,
    arch: &str,
) -> Option<Result<VerifiedProGpuPack, String>> {
    match crate::release_policy::trust() {
        Ok((floor, keys)) => pro_gpu_in_place_with(&pro_gpu_ready(data), &keys, floor, os, arch),
        Err(code) => fs::symlink_metadata(pro_gpu_ready(data).join(ACCELERATED_MANIFEST))
            .is_ok()
            .then_some(Err(code)),
    }
}
fn pro_gpu_in_place_with(
    ready_dir: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
) -> Option<Result<VerifiedProGpuPack, String>> {
    let written = fs::symlink_metadata(ready_dir.join(ACCELERATED_MANIFEST))
        .ok()?
        .modified()
        .ok()?;
    let mut seen = SEEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, pack)) = seen.get(ready_dir).filter(|(when, _)| *when == written) {
        return Some(pack.clone());
    }
    let pack = read_pro_gpu_ready(ready_dir, keys, floor, os, arch);
    seen.insert(ready_dir.to_path_buf(), (written, pack.clone()));
    Some(pack)
}

/// Returns the manifest SHA-256 of the Pro GPU pack in place if one is ready.
pub(crate) fn current_pro_gpu_generation(data: &Path, os: &str, arch: &str) -> Option<String> {
    Some(pro_gpu_in_place(data, os, arch)?.ok()?.generation)
}

/// Verify the installed Pro GPU pack with explicit trust keys/floor and acquire a generation
/// lease while running `f` under `READY`.
pub(crate) fn with_verified_pro_gpu_lock_with<T>(
    ready_dir: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    f: impl FnOnce(&VerifiedProGpuPack, ProGpuGenerationLease) -> Result<T, String>,
) -> Result<T, String> {
    let _guard = READY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Looked at afresh: files that went missing since are noticed here, and by the next status.
    let verified = read_pro_gpu_ready(ready_dir, keys, floor, os, arch).inspect_err(|_| {
        SEEN.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(ready_dir);
    })?;
    let lease = acquire_pro_gpu_lease();
    f(&verified, lease)
}

/// Verify the installed Pro GPU pack and execute `f` while holding `READY` and acquiring a
/// `ProGpuGenerationLease` so `unpack_in` cannot retire or swap `ready` before the spawned
/// process finishes and cleans up.
pub(crate) fn with_verified_pro_gpu_lock<T>(
    data: &Path,
    os: &str,
    arch: &str,
    f: impl FnOnce(&VerifiedProGpuPack, ProGpuGenerationLease) -> Result<T, String>,
) -> Result<T, String> {
    let (floor, keys) = crate::release_policy::trust()?;
    with_verified_pro_gpu_lock_with(&pro_gpu_ready(data), &keys, floor, os, arch, f)
}

/// Inspect Pro GPU pack coexistence status in `PRO_GPU_DIRECTORY` without modifying standard `accelerated-pack/`.
pub(crate) fn pro_gpu_status(
    bundle: &Path,
    data: &Path,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> crate::hardware_profile::DesktopProGpuPackStatus {
    use crate::hardware_profile::{DesktopProGpuPackStatus, ProGpuPackBackend};

    let backend = if os == "macos" && arch == "aarch64" {
        Some(ProGpuPackBackend::Mps)
    } else if matches!(os, "windows" | "linux")
        && arch == "x86_64"
        && device_eligible("ProGpuCuda", os, arch, probe)
    {
        Some(ProGpuPackBackend::Cuda)
    } else {
        None
    };

    let (installed_manifest, error) = match pro_gpu_in_place(data, os, arch) {
        Some(Ok(pack)) => (Some(pack), None),
        Some(Err(code)) => (None, Some(code)),
        None => (None, None),
    };

    let available = backend.is_some()
        || crate::release_policy::trust().is_ok_and(|(floor, keys)| {
            deliveries(bundle, &keys, floor, os, arch).iter().any(|d| {
                PRO_GPU_PROVIDERS.contains(&d.provider())
                    && device_eligible(d.provider(), os, arch, probe)
            })
        });

    DesktopProGpuPackStatus {
        available,
        installed: installed_manifest.is_some(),
        backend,
        version: installed_manifest.as_ref().map(|m| m.epoch.to_string()),
        error,
    }
}

fn ready_matches_in(ready_dir: &Path, delivery: &Delivery) -> bool {
    read_bounded(&ready_dir.join(ACCELERATED_MANIFEST), 8 * 1024 * 1024)
        .is_ok_and(|raw| format!("{:x}", Sha256::digest(raw)) == delivery.0.manifest_sha256)
}
/// The unpacked pack is the one this delivery describes.
fn ready_matches(data: &Path, delivery: &Delivery) -> bool {
    ready_matches_in(&ready(data), delivery)
}
/// Remove a directory of ours without following a link that stands in its place.
fn remove_tree(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => {
            let _ = fs::remove_dir_all(path);
        }
        Ok(_) => {
            let _ = fs::remove_file(path);
        }
        Err(_) => {}
    }
}

/// The downloaded pack the worker should install: the folder holding its signed runtime manifest
/// and (until it is installed) its payload. `None` when the app has no eligible pack downloaded.
pub(crate) fn installable(bundle: &Path, data: &Path, probe: &dyn Probe) -> Option<PathBuf> {
    let (floor, keys) = crate::release_policy::trust().ok()?;
    installable_with(
        bundle,
        data,
        &keys,
        floor,
        std::env::consts::OS,
        std::env::consts::ARCH,
        probe,
    )
}
/// The runtime store holds the pack now: the unpacked payload is no longer needed. Its signed
/// manifest stays, so the worker keeps finding the installed runtime.
pub(crate) fn installed(directory: &Path) {
    let _guard = READY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    remove_tree(&directory.join("payload"));
}
/// A downloaded pack is admitted only with the processor runtime's own epoch: the two are built
/// and qualified together as one release.
pub(crate) fn epoch_admissible(manifest: &[u8], processor_epoch: u64) -> Result<(), String> {
    match serde_json::from_slice::<serde_json::Value>(manifest)
        .ok()
        .and_then(|value| value.get("epoch")?.as_u64())
    {
        Some(epoch) if epoch == processor_epoch => Ok(()),
        _ => Err("accelerated_pack_epoch_mismatch".into()),
    }
}
/// Whether a failed install says the downloaded pack itself can never be installed here. A busy
/// store, a locked credential store or a device that is absent right now say nothing about it.
pub(crate) fn install_failure_is_final(code: &str) -> bool {
    matches!(
        code,
        "accelerated_pack_missing"
            | "accelerated_pack_epoch_mismatch"
            | "runtime_signature_invalid"
            | "runtime_manifest_invalid"
            | "runtime_manifest_incompatible"
            | "runtime_artifact_changed"
            | "runtime_artifact_invalid"
            | "runtime_inventory_mismatch"
            | "runtime_interpreter_unapproved"
            | "runtime_path_invalid"
            | "runtime_link_forbidden"
            | "runtime_special_file_forbidden"
            | "runtime_size_invalid"
    )
}
/// The downloaded pack could not be installed: discard it and keep the reason, so the person
/// sees why the processor is used and can download it again.
pub(crate) fn discard(data: &Path, directory: &Path, code: &str) {
    let _guard = READY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let manifest = read_bounded(&directory.join(ACCELERATED_MANIFEST), 8 * 1024 * 1024)
        .map(|raw| format!("{:x}", Sha256::digest(raw)));
    remove_tree(directory);
    if let Ok(manifest) = manifest {
        remember_failure(data, &manifest, code);
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Failure {
    manifest_sha256: String,
    code: String,
}
fn code_shaped(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
fn remember_failure(data: &Path, manifest_sha256: &str, code: &str) {
    if !code_shaped(code) || private_directory(&root(data)).is_err() {
        return;
    }
    if let Ok(raw) = serde_json::to_vec(&Failure {
        manifest_sha256: manifest_sha256.into(),
        code: code.into(),
    }) {
        let _ = fs::write(root(data).join("failure.json"), raw);
    }
}
fn remembered_failure(data: &Path, delivery: &Delivery) -> Option<String> {
    read_bounded(&root(data).join("failure.json"), 1024)
        .ok()
        .and_then(|raw| serde_json::from_slice::<Failure>(&raw).ok())
        .filter(|failure| {
            failure.manifest_sha256 == delivery.0.manifest_sha256 && code_shaped(&failure.code)
        })
        .map(|failure| failure.code)
}
fn declined(data: &Path, delivery: &Delivery) -> bool {
    read_bounded(&root(data).join("declined"), 64)
        .is_ok_and(|raw| raw == delivery.0.manifest_sha256.as_bytes())
}

/// What the AI page shows about the downloadable pack.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackStatus {
    /// `none` (nothing to offer here), `available`, `downloading`, `unpacking`, `ready` (the
    /// worker installs and qualifies it when it next starts), `failed` or `outdated`
    /// (FD-63: nothing is offered or installed until the device's driver is updated).
    pub state: String,
    pub provider: Option<String>,
    pub bytes: u64,
    pub received_bytes: u64,
    pub code: Option<String>,
    /// The person chose Not now for this pack: offer it quietly.
    pub declined: bool,
    /// The connection is known to be metered; the download still needs the same consent.
    pub metered: bool,
}
fn status_of(data: &Path, delivery: Option<&Delivery>) -> PackStatus {
    let Some(delivery) = delivery else {
        return PackStatus {
            state: "none".into(),
            ..PackStatus::default()
        };
    };
    let failure = remembered_failure(data, delivery);
    let state = if ready_matches(data, delivery) {
        "ready"
    } else if failure.is_some() {
        "failed"
    } else {
        "available"
    };
    PackStatus {
        state: state.into(),
        provider: Some(delivery.provider().into()),
        bytes: delivery.bytes(),
        received_bytes: 0,
        code: failure.filter(|_| state == "failed"),
        declined: state == "available" && declined(data, delivery),
        metered: false,
    }
}

/// What the AI page shows for this computer. FD-63: a device whose driver is too old for the pack
/// is offered no download and the page says to update the driver. A pack already downloaded
/// stays where it is and is installed once the driver is updated.
fn status_with(
    bundle: &Path,
    data: &Path,
    keys: &[VerifyingKey],
    floor: u64,
    os: &str,
    arch: &str,
    probe: &dyn Probe,
) -> PackStatus {
    match offer_or_reason_with(bundle, keys, floor, os, arch, probe) {
        Ok(delivery) => status_of(data, Some(&delivery)),
        Err(code) if code == "provider_driver_outdated" => {
            let delivery = candidate_with(bundle, keys, floor, os, arch, probe);
            PackStatus {
                state: "outdated".into(),
                provider: delivery.as_ref().map(|d| d.provider().into()),
                bytes: delivery.as_ref().map_or(0, Delivery::bytes),
                code: Some(code),
                ..PackStatus::default()
            }
        }
        Err(_) => status_of(data, None),
    }
}

/// The codes of the shared downloader, in this download's words.
fn download_code(code: String) -> String {
    match code.as_str() {
        "worker_setup_cancelled" => code,
        "model_download_unavailable" | "model_download_interrupted" => {
            "accelerated_pack_download_interrupted".into()
        }
        "model_download_invalid" | "model_download_hash_mismatch" | "model_file_changed" => {
            "accelerated_pack_download_invalid".into()
        }
        _ => "accelerated_pack_storage_failed".into(),
    }
}
/// The public address of one part. These downloads never use plain HTTP.
fn part_url(base: &str, name: &str) -> Result<String, String> {
    if !base.starts_with("https://") || !base.ends_with('/') || !name_valid(name) {
        return Err("accelerated_pack_download_invalid".into());
    }
    Ok(format!("{base}{name}"))
}
/// A client for the release host: HTTPS only, through the redirect GitHub answers with.
fn release_client() -> Result<reqwest::Client, String> {
    release_client_builder()
        .build()
        .map_err(|_| "network_client_unavailable".into())
}
fn release_client_builder() -> reqwest::ClientBuilder {
    crate::transport::public_client_builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
}

async fn fetch_parts_in(
    delivery: &Delivery,
    store_root: &Path,
    client: &reqwest::Client,
    urls: &[String],
    cancel: &AtomicBool,
    progress: &(impl Fn(u64) + Sync),
) -> Result<(), String> {
    let parts = store_root.join("parts");
    if urls.len() != delivery.0.parts.len() {
        return Err("accelerated_pack_download_invalid".into());
    }
    private_directory(store_root)?;
    private_directory(&parts)?;
    let mut done = 0u64;
    for (part, url) in delivery.0.parts.iter().zip(urls) {
        acquire_file_with_progress(
            client,
            url,
            &parts.join(&part.name),
            part.bytes,
            &part.sha256,
            cancel,
            |received| progress(done + received),
        )
        .await
        .map_err(download_code)?;
        done += part.bytes;
        progress(done);
    }
    Ok(())
}

/// Download every part into `parts/`, resuming what an earlier attempt left and checking each
/// against the signed delivery manifest. `progress` hears the bytes of the whole pack received.
#[cfg(test)]
async fn fetch_parts(
    delivery: &Delivery,
    data: &Path,
    client: &reqwest::Client,
    urls: &[String],
    cancel: &AtomicBool,
    progress: &(impl Fn(u64) + Sync),
) -> Result<(), String> {
    fetch_parts_in(delivery, &root(data), client, urls, cancel, progress).await
}

/// The parts read as one stream, each checked again for its exact size and digest as it ends.
struct Parts<'a> {
    directory: PathBuf,
    parts: std::slice::Iter<'a, Part>,
    current: Option<(fs::File, u64, Sha256, &'a Part)>,
}
impl Read for Parts<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if self.current.is_none() {
                let Some(part) = self.parts.next() else {
                    return Ok(0);
                };
                let path = self.directory.join(&part.name);
                let meta = fs::symlink_metadata(&path)?;
                if !meta.is_file() || meta.len() != part.bytes {
                    return Err(invalid());
                }
                self.current = Some((fs::File::open(path)?, 0, Sha256::new(), part));
            }
            let (file, read, hash, part) = self.current.as_mut().unwrap();
            let limit = buffer.len().min((part.bytes - *read) as usize);
            let count = file.read(&mut buffer[..limit])?;
            if count > 0 {
                hash.update(&buffer[..count]);
                *read += count as u64;
                return Ok(count);
            }
            let (_, read, hash, part) = self.current.take().unwrap();
            if read != part.bytes || format!("{:x}", hash.finalize()) != part.sha256 {
                return Err(invalid());
            }
        }
    }
}

fn create_file(path: &Path, executable: bool) -> Result<fs::File, String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if executable { 0o700 } else { 0o600 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    options
        .open(path)
        .map_err(|_| "accelerated_pack_storage_failed".into())
}
fn write_stream(
    source: &mut impl Read,
    target: &mut fs::File,
    bytes: u64,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut left = bytes;
    while left > 0 {
        check_cancel(cancel)?;
        let limit = buffer.len().min(left.min(usize::MAX as u64) as usize);
        let count = source
            .read(&mut buffer[..limit])
            .map_err(|_| "accelerated_pack_archive_invalid")?;
        if count == 0 {
            return Err("accelerated_pack_archive_invalid".into());
        }
        target
            .write_all(&buffer[..count])
            .map_err(|_| "accelerated_pack_storage_failed")?;
        left -= count as u64;
    }
    Ok(())
}
fn unpack_into(
    delivery: &Delivery,
    parts: &Path,
    staging: &Path,
    keys: &[VerifyingKey],
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut stream = Parts {
        directory: parts.into(),
        parts: delivery.0.parts.iter(),
        current: None,
    };
    let mut raw = vec![0u8; delivery.0.manifest_bytes as usize];
    let mut signature = [0u8; 64];
    stream
        .read_exact(&mut raw)
        .and_then(|()| stream.read_exact(&mut signature))
        .map_err(|_| "accelerated_pack_archive_invalid")?;
    // The delivery manifest names this exact runtime manifest; its own signature is checked here
    // so nothing is written for a pack the runtime store would refuse.
    if format!("{:x}", Sha256::digest(&raw)) != delivery.0.manifest_sha256
        || !signed(&raw, &signature, keys)
    {
        return Err("accelerated_pack_archive_invalid".into());
    }
    let manifest: PackManifest =
        serde_json::from_slice(&raw).map_err(|_| "accelerated_pack_archive_invalid")?;
    let payload_bytes = manifest
        .files
        .values()
        .try_fold(0u64, |total, artifact| total.checked_add(artifact.bytes));
    if manifest.platform != delivery.0.platform
        || manifest.architecture != delivery.0.architecture
        || manifest.provider != delivery.0.provider
        || manifest.epoch != delivery.0.epoch
        || manifest.files.is_empty()
        || manifest.files.len() > 100_000
        || payload_bytes.and_then(|total| total.checked_add(raw.len() as u64 + 64))
            != Some(delivery.0.bytes)
        || delivery
            .0
            .executable
            .iter()
            .any(|name| !manifest.files.contains_key(name))
    {
        return Err("accelerated_pack_archive_invalid".into());
    }
    let payload = staging.join("payload");
    fs::create_dir(&payload).map_err(|_| "accelerated_pack_storage_failed")?;
    for (name, artifact) in &manifest.files {
        let path = payload.join(relative(name).map_err(|_| "accelerated_pack_archive_invalid")?);
        fs::create_dir_all(path.parent().ok_or("accelerated_pack_archive_invalid")?)
            .map_err(|_| "accelerated_pack_storage_failed")?;
        // Executable exactly where the signed delivery manifest says the built file was.
        let executable = delivery.0.executable.binary_search(name).is_ok();
        let mut file = create_file(&path, executable)?;
        write_stream(&mut stream, &mut file, artifact.bytes, cancel)?;
    }
    // Nothing may follow the last file, and the last part must end with it.
    if !matches!(stream.read(&mut [0u8; 1]), Ok(0)) {
        return Err("accelerated_pack_archive_invalid".into());
    }
    for (name, bytes) in [
        (ACCELERATED_MANIFEST, raw.as_slice()),
        (ACCELERATED_SIGNATURE, signature.as_slice()),
    ] {
        create_file(&staging.join(name), false)?
            .write_all(bytes)
            .map_err(|_| "accelerated_pack_storage_failed")?;
    }
    Ok(())
}
fn unpack_in(
    delivery: &Delivery,
    store_root: &Path,
    keys: &[VerifyingKey],
    cancel: &AtomicBool,
) -> Result<(), String> {
    let parts = store_root.join("parts");
    let staging = store_root.join(format!("staging-{}", uuid::Uuid::new_v4()));
    let target_ready = store_root.join("ready");
    private_directory(&staging)?;
    let unpacked = unpack_into(delivery, &parts, &staging, keys, cancel).and_then(|()| {
        // Pre-verify Pro GPU staging payload BEFORE draining/retiring an existing usable pack.
        if PRO_GPU_PROVIDERS.contains(&delivery.0.provider.as_str()) {
            verify_pro_gpu_ready(
                &staging,
                keys,
                delivery.0.epoch,
                &delivery.0.platform,
                &delivery.0.architecture,
            )?;
            wait_for_pro_gpu_leases_idle(cancel)?;
        }
        let _guard = READY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        check_cancel(cancel)?;
        if fs::symlink_metadata(&target_ready).is_ok() {
            let backup = store_root.join(format!("previous-{}", uuid::Uuid::new_v4()));
            fs::rename(&target_ready, &backup)
                .map_err(|_| "accelerated_pack_storage_failed".to_owned())?;
            if fs::rename(&staging, &target_ready).is_err() {
                let _ = fs::rename(&backup, &target_ready);
                return Err("accelerated_pack_storage_failed".into());
            }
            remove_tree(&backup);
            Ok(())
        } else {
            fs::rename(&staging, &target_ready)
                .map_err(|_| "accelerated_pack_storage_failed".into())
        }
    });
    match &unpacked {
        Ok(()) => remove_tree(&parts),
        Err(code) => {
            remove_tree(&staging);
            if code == "accelerated_pack_archive_invalid" {
                remove_tree(&parts);
            }
        }
    }
    unpacked
}
/// Rebuild the pack from its downloaded parts and put it where the worker installs it from. The
/// parts are removed once that succeeded, or when they can never make a pack.
#[cfg(test)]
fn unpack(
    delivery: &Delivery,
    data: &Path,
    keys: &[VerifyingKey],
    cancel: &AtomicBool,
) -> Result<(), String> {
    unpack_in(delivery, &root(data), keys, cancel)
}
/// Earlier attempts that were interrupted while unpacking.
fn remove_stale_staging_in(store_root: &Path) {
    for entry in fs::read_dir(store_root).into_iter().flatten().flatten() {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("staging-") || name.starts_with("previous-"))
        {
            remove_tree(&entry.path());
        }
    }
}

/// Prunes stale part files and `.download-*` partials in `parts/` that do not belong to `delivery`,
/// and returns how many bytes of the current delivery are already present on disk for resume.
fn reconcile_parts_in(delivery: &Delivery, store_root: &Path) -> Result<u64, String> {
    let parts_dir = store_root.join("parts");
    match fs::symlink_metadata(&parts_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err("accelerated_pack_storage_failed".into()),
        Ok(_) => {}
    }
    private_directory(&parts_dir)?;
    let mut keep_exact = std::collections::HashSet::with_capacity(delivery.0.parts.len() * 2);
    for part in &delivery.0.parts {
        keep_exact.insert(part.name.clone());
        keep_exact.insert(format!(".download-{}", part.sha256));
    }
    for entry in fs::read_dir(&parts_dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(|s| keep_exact.contains(s)) {
            remove_tree(&entry.path());
        }
    }
    let mut received = 0u64;
    for part in &delivery.0.parts {
        let final_path = parts_dir.join(&part.name);
        let partial_path = parts_dir.join(format!(".download-{}", part.sha256));
        let credited = fs::symlink_metadata(&final_path)
            .ok()
            .filter(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .map(|meta| meta.len().min(part.bytes))
            .or_else(|| {
                fs::symlink_metadata(&partial_path)
                    .ok()
                    .filter(|meta| meta.is_file() && !meta.file_type().is_symlink())
                    .map(|meta| meta.len().min(part.bytes))
            })
            .unwrap_or(0);
        received = received.saturating_add(credited);
    }
    Ok(received.min(delivery.bytes()))
}

#[derive(Clone)]
struct ActiveDownload {
    status: PackStatus,
    cancel: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

/// The app's one download of an accelerated pack.
#[derive(Default)]
pub(crate) struct AcceleratedPack {
    /// The status while a download runs; what is on disk says the rest.
    active: Arc<Mutex<Option<ActiveDownload>>>,
}
impl AcceleratedPack {
    pub(crate) fn status(&self, bundle: &Path, data: &Path, probe: &dyn Probe) -> PackStatus {
        if let Some(active) = self.active.lock().unwrap().as_ref() {
            return active.status.clone();
        }
        match crate::release_policy::trust() {
            Ok((floor, keys)) => status_with(
                bundle,
                data,
                &keys,
                floor,
                std::env::consts::OS,
                std::env::consts::ARCH,
                probe,
            ),
            Err(_) => status_of(data, None),
        }
    }
    /// Not now: nothing is ever downloaded without the person asking, so this only quiets the offer.
    pub(crate) fn decline(&self, bundle: &Path, data: &Path, probe: &dyn Probe) -> PackStatus {
        if let Some(delivery) = offer(bundle, probe) {
            if private_directory(&root(data)).is_ok() {
                let _ = fs::write(root(data).join("declined"), &delivery.0.manifest_sha256);
            }
        }
        self.status(bundle, data, probe)
    }
    /// Stop the running download. What it received stays and the next download resumes it.
    pub(crate) fn cancel(&self) {
        if let Some(active) = self.active.lock().unwrap().as_ref() {
            active.cancel.store(true, Ordering::Release);
            active.notify.notify_waiters();
        }
    }
    /// Download and unpack the offered pack; the person asked for it. Returns once it is ready
    /// for the worker, was cancelled or failed; `notify` hears every change on the way.
    pub(crate) async fn download(
        &self,
        bundle: PathBuf,
        data: PathBuf,
        notify: impl Fn(PackStatus) + Send + Sync + 'static,
    ) -> Result<PackStatus, String> {
        let probe = crate::provider_selection::Host;
        // The device and its driver are checked again now: either may have changed since the
        // page offered the download.
        let delivery = offer_or_reason(&bundle, &probe)?;
        if ready_matches(&data, &delivery) {
            return Ok(status_of(&data, Some(&delivery)));
        }
        let starting = PackStatus {
            state: "downloading".into(),
            provider: Some(delivery.provider().into()),
            bytes: delivery.bytes(),
            ..PackStatus::default()
        };
        let op_cancel = Arc::new(AtomicBool::new(false));
        let op_notify = Arc::new(tokio::sync::Notify::new());
        struct ActiveGuard<'a>(&'a Mutex<Option<ActiveDownload>>);
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut active) = self.0.lock() {
                    *active = None;
                }
            }
        }
        {
            let mut active = self.active.lock().unwrap();
            if active.is_some() {
                return Err("accelerated_pack_busy".into());
            }
            *active = Some(ActiveDownload {
                status: starting.clone(),
                cancel: op_cancel.clone(),
                notify: op_notify.clone(),
            });
        }
        let _active_guard = ActiveGuard(&self.active);
        notify(starting);
        let result = self
            .run(&delivery, &data, &op_cancel, &op_notify, &notify)
            .await;
        if let Err(code) = &result {
            if code != "worker_setup_cancelled" {
                remember_failure(&data, &delivery.0.manifest_sha256, code);
            }
        }
        drop(_active_guard);
        let status = match &result {
            Ok(()) => status_of(&data, Some(&delivery)),
            Err(code) if code != "worker_setup_cancelled" => PackStatus {
                state: "failed".into(),
                provider: Some(delivery.provider().into()),
                bytes: delivery.bytes(),
                received_bytes: 0,
                code: Some(code.clone()),
                declined: false,
                metered: false,
            },
            Err(_) => status_of(&data, Some(&delivery)),
        };
        notify(status.clone());
        Ok(status)
    }
    async fn run(
        &self,
        delivery: &Delivery,
        data: &Path,
        cancel: &Arc<AtomicBool>,
        cancel_notify: &Arc<tokio::sync::Notify>,
        notify: &(impl Fn(PackStatus) + Send + Sync),
    ) -> Result<(), String> {
        self.run_in(delivery, &root(data), cancel, cancel_notify, notify)
            .await
    }

    async fn run_in(
        &self,
        delivery: &Delivery,
        store_root: &Path,
        cancel: &Arc<AtomicBool>,
        cancel_notify: &Arc<tokio::sync::Notify>,
        notify: &(impl Fn(PackStatus) + Send + Sync),
    ) -> Result<(), String> {
        private_directory(store_root)?;
        let _ = fs::remove_file(store_root.join("failure.json"));
        let _ = fs::remove_file(store_root.join("declined"));
        remove_stale_staging_in(store_root);
        let already_received = reconcile_parts_in(delivery, store_root)?;
        let remaining_download = delivery.bytes().saturating_sub(already_received);
        let needed = remaining_download.saturating_add(delivery.bytes());
        if crate::host_storage::available_bytes(store_root).is_ok_and(|free| free < needed) {
            return Err("accelerated_pack_disk_space".into());
        }
        let urls = delivery
            .0
            .parts
            .iter()
            .map(|part| part_url(RELEASE, &part.name))
            .collect::<Result<Vec<_>, _>>()?;
        let client = release_client()?;
        let active = self.active.clone();
        let progress = |received: u64| {
            let mut active = active.lock().unwrap();
            if let Some(entry) = active.as_mut() {
                entry.status.received_bytes = received;
                let snapshot = entry.status.clone();
                drop(active);
                notify(snapshot);
            }
        };
        tokio::select! {
            biased;
            _ = async {
                loop {
                    let notified = cancel_notify.notified();
                    if cancel.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
            } => {
                return Err("worker_setup_cancelled".into());
            }
            fetched = fetch_parts_in(delivery, store_root, &client, &urls, cancel, &progress) => {
                fetched?;
            }
        }
        let unpacking = {
            let mut active = self.active.lock().unwrap();
            active.as_mut().map(|entry| {
                entry.status.state = "unpacking".into();
                entry.status.clone()
            })
        };
        if let Some(snapshot) = unpacking {
            notify(snapshot);
        }
        let (delivery, store_root, cancel) =
            (delivery.clone(), store_root.to_path_buf(), cancel.clone());
        tauri::async_runtime::spawn_blocking(move || {
            let (_, keys) = crate::release_policy::trust()?;
            unpack_in(&delivery, &store_root, &keys, &cancel)
        })
        .await
        .map_err(|_| "accelerated_pack_storage_failed")?
    }
}

fn status_of_pro_gpu(
    store_root: &Path,
    delivery: Option<&Delivery>,
    keys: Option<&[VerifyingKey]>,
    floor: u64,
) -> PackStatus {
    let Some(delivery) = delivery else {
        return PackStatus {
            state: "none".into(),
            ..PackStatus::default()
        };
    };
    let failure = read_bounded(&store_root.join("failure.json"), 1024)
        .ok()
        .and_then(|raw| serde_json::from_slice::<Failure>(&raw).ok())
        .filter(|f| f.manifest_sha256 == delivery.0.manifest_sha256 && code_shaped(&f.code))
        .map(|f| f.code);
    let ready_dir = store_root.join("ready");
    let ready_ok = ready_matches_in(&ready_dir, delivery)
        && keys.is_some_and(|keys| {
            read_pro_gpu_ready(
                &ready_dir,
                keys,
                floor,
                std::env::consts::OS,
                std::env::consts::ARCH,
            )
            .is_ok()
        });
    let state = if ready_ok {
        "ready"
    } else if failure.is_some() {
        "failed"
    } else {
        "available"
    };
    let is_declined = read_bounded(&store_root.join("declined"), 64)
        .is_ok_and(|raw| raw == delivery.0.manifest_sha256.as_bytes());
    PackStatus {
        state: state.into(),
        provider: Some(delivery.provider().into()),
        bytes: delivery.bytes(),
        received_bytes: 0,
        code: failure.filter(|_| state == "failed"),
        declined: state == "available" && is_declined,
        metered: false,
    }
}

/// Optional on-demand Pro GPU pack (`pro-gpu-cuda` / `pro-gpu-mps`) stored in `PRO_GPU_DIRECTORY`
/// (`pro-gpu/`) so it coexists cleanly with `accelerated-pack/` (`cuda-ort` / `coreml-ort`).
#[derive(Default)]
pub(crate) struct ProGpuPack(AcceleratedPack);

impl ProGpuPack {
    pub(crate) fn status(&self, bundle: &Path, data: &Path, probe: &dyn Probe) -> PackStatus {
        if let Some(active) = self.0.active.lock().unwrap().as_ref() {
            return active.status.clone();
        }
        let store_root = pro_gpu_root(data);
        match crate::release_policy::trust() {
            Ok((floor, keys)) => match pro_gpu_offer_or_reason_with(
                bundle,
                &keys,
                floor,
                std::env::consts::OS,
                std::env::consts::ARCH,
                probe,
            ) {
                Ok(delivery) => status_of_pro_gpu(&store_root, Some(&delivery), Some(&keys), floor),
                Err(code) if code == "provider_driver_outdated" => {
                    let delivery = pro_gpu_candidate_with(
                        bundle,
                        &keys,
                        floor,
                        std::env::consts::OS,
                        std::env::consts::ARCH,
                        probe,
                    );
                    PackStatus {
                        state: "outdated".into(),
                        provider: delivery.as_ref().map(|d| d.provider().into()),
                        bytes: delivery.as_ref().map_or(0, Delivery::bytes),
                        code: Some(code),
                        ..PackStatus::default()
                    }
                }
                Err(_) => status_of_pro_gpu(&store_root, None, None, floor),
            },
            Err(_) => status_of_pro_gpu(&store_root, None, None, 0),
        }
    }

    pub(crate) fn decline(&self, bundle: &Path, data: &Path, probe: &dyn Probe) -> PackStatus {
        if let Some(delivery) = pro_gpu_offer(bundle, probe) {
            let store_root = pro_gpu_root(data);
            if private_directory(&store_root).is_ok() {
                let _ = fs::write(store_root.join("declined"), &delivery.0.manifest_sha256);
            }
        }
        self.status(bundle, data, probe)
    }

    pub(crate) fn cancel(&self) {
        self.0.cancel();
    }

    pub(crate) async fn download_checked(
        &self,
        bundle: PathBuf,
        data: PathBuf,
        notify: impl Fn(PackStatus) + Send + Sync + 'static,
    ) -> Result<(PackStatus, bool), String> {
        let probe = crate::provider_selection::Host;
        let delivery = pro_gpu_offer_or_reason(&bundle, &probe)?;
        let (floor, keys) = crate::release_policy::trust()?;
        let store_root = pro_gpu_root(&data);
        let ready_dir = pro_gpu_ready(&data);
        let already_ready = ready_matches_in(&ready_dir, &delivery)
            && read_pro_gpu_ready(
                &ready_dir,
                &keys,
                floor,
                std::env::consts::OS,
                std::env::consts::ARCH,
            )
            .is_ok();
        if already_ready {
            return Ok((
                status_of_pro_gpu(&store_root, Some(&delivery), Some(&keys), floor),
                false,
            ));
        }
        let starting = PackStatus {
            state: "downloading".into(),
            provider: Some(delivery.provider().into()),
            bytes: delivery.bytes(),
            ..PackStatus::default()
        };
        let op_cancel = Arc::new(AtomicBool::new(false));
        let op_notify = Arc::new(tokio::sync::Notify::new());
        struct ActiveGuard<'a>(&'a Mutex<Option<ActiveDownload>>);
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut active) = self.0.lock() {
                    *active = None;
                }
            }
        }
        {
            let mut active = self.0.active.lock().unwrap();
            if active.is_some() {
                return Err("accelerated_pack_busy".into());
            }
            *active = Some(ActiveDownload {
                status: starting.clone(),
                cancel: op_cancel.clone(),
                notify: op_notify.clone(),
            });
        }
        let _active_guard = ActiveGuard(&self.0.active);
        notify(starting);
        let result = self
            .0
            .run_in(&delivery, &store_root, &op_cancel, &op_notify, &notify)
            .await;
        if let Err(code) = &result {
            if code != "worker_setup_cancelled"
                && code_shaped(code)
                && private_directory(&store_root).is_ok()
            {
                if let Ok(raw) = serde_json::to_vec(&Failure {
                    manifest_sha256: delivery.0.manifest_sha256.clone(),
                    code: code.clone(),
                }) {
                    let _ = fs::write(store_root.join("failure.json"), raw);
                }
            }
        }
        drop(_active_guard);
        let (status, committed) = match &result {
            Ok(()) => {
                let status = status_of_pro_gpu(&store_root, Some(&delivery), Some(&keys), floor);
                let is_ready = status.state == "ready";
                (status, is_ready)
            }
            Err(code) if code != "worker_setup_cancelled" => (
                PackStatus {
                    state: "failed".into(),
                    provider: Some(delivery.provider().into()),
                    bytes: delivery.bytes(),
                    received_bytes: 0,
                    code: Some(code.clone()),
                    declined: false,
                    metered: false,
                },
                false,
            ),
            Err(_) => (
                status_of_pro_gpu(&store_root, Some(&delivery), Some(&keys), floor),
                false,
            ),
        };
        notify(status.clone());
        Ok((status, committed))
    }
}

#[cfg(test)]
mod pro_gpu_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::collections::BTreeMap;

    struct DummyProbe;
    impl Probe for DummyProbe {
        fn exists(&self, _path: &str) -> bool {
            false
        }
        fn read(&self, _path: &str) -> Option<String> {
            None
        }
        fn list(&self, _directory: &str) -> Vec<String> {
            Vec::new()
        }
        fn variable(&self, _name: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn pro_gpu_verification_rejects_unsigned_tampered_and_low_epoch_packs() {
        let root_base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let root_dir = root_base.join(format!("frameleaf-pro-gpu-{}", uuid::Uuid::new_v4()));
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(root_dir.clone());
        let bundle = root_dir.join("bundle");
        let data = root_dir.join("data");
        let ready = pro_gpu_ready(&data);
        fs::create_dir_all(&bundle).unwrap();
        fs::create_dir_all(&ready).unwrap();

        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let keys = vec![signing.verifying_key()];
        let make_manifest = |provider: &str, epoch: u64| {
            json!({
                "schemaVersion": 1,
                "protocolVersion": 1,
                "epoch": epoch,
                "platform": "macos",
                "architecture": "aarch64",
                "provider": provider,
                "python": "python/bin/python3.12",
                "sourceRevision": "64eae8b8b2d8ef62db65f75bcc863f36667dd598",
                "files": {
                    "python/bin/python3.12": {
                        "bytes": 4,
                        "sha256": format!("{:x}", Sha256::digest(b"test"))
                    }
                }
            })
        };

        // 1. Missing signature file is rejected.
        let valid_raw = serde_json::to_vec(&make_manifest("ProGpuMps", 21)).unwrap();
        let py_file = ready.join("payload/python/bin/python3.12");
        fs::create_dir_all(py_file.parent().unwrap()).unwrap();
        fs::write(&py_file, b"test").unwrap();
        fs::write(ready.join(ACCELERATED_MANIFEST), &valid_raw).unwrap();
        assert_eq!(
            verify_pro_gpu_ready(&ready, &keys, 21, "macos", "aarch64").unwrap_err(),
            "runtime_signature_invalid"
        );

        // 2. Valid signature, payload, and epoch >= floor passes.
        let valid_sig = signing.sign(&valid_raw);
        fs::write(ready.join(ACCELERATED_SIGNATURE), valid_sig.to_bytes()).unwrap();
        let verified = verify_pro_gpu_ready(&ready, &keys, 21, "macos", "aarch64").unwrap();
        assert_eq!(verified.provider, "ProGpuMps");
        assert_eq!(verified.epoch, 21);

        // 2b. Removing or tampering a listed payload file fails verification.
        fs::write(&py_file, b"evil").unwrap();
        assert_eq!(
            verify_pro_gpu_ready(&ready, &keys, 21, "macos", "aarch64").unwrap_err(),
            "accelerated_pack_missing"
        );
        fs::remove_file(&py_file).unwrap();
        assert_eq!(
            verify_pro_gpu_ready(&ready, &keys, 21, "macos", "aarch64").unwrap_err(),
            "accelerated_pack_missing"
        );
        fs::write(&py_file, b"test").unwrap();

        // 2c. Every byte is read once, when the pack arrives: one in place is known by its
        // manifest and its files' sizes, and is looked at again only when it was replaced or a
        // launch found it damaged.
        let in_place = || pro_gpu_in_place_with(&ready, &keys, 21, "macos", "aarch64").unwrap();
        let generation = format!("{:x}", Sha256::digest(&valid_raw));
        fs::write(&py_file, b"same").unwrap();
        assert_eq!(in_place().unwrap().generation, generation);
        fs::write(&py_file, b"longer").unwrap();
        assert_eq!(in_place().unwrap().generation, generation);
        assert_eq!(
            with_verified_pro_gpu_lock_with(&ready, &keys, 21, "macos", "aarch64", |_, _| Ok(()))
                .unwrap_err(),
            "accelerated_pack_missing"
        );
        assert_eq!(in_place().unwrap_err(), "accelerated_pack_missing");
        fs::write(&py_file, b"test").unwrap();

        // 3. Epoch below floor is rejected even when validly signed.
        assert_eq!(
            verify_pro_gpu_ready(&ready, &keys, 22, "macos", "aarch64").unwrap_err(),
            "accelerated_pack_epoch_mismatch"
        );

        // 4. Non-ProGpu provider in pro-gpu/ directory is rejected even when validly signed.
        // 5. `with_verified_pro_gpu_lock_with` holds `READY` against a competing thread and holds a
        // generation lease preventing publication from retiring `ready` until released.
        let m = make_manifest("ProGpuMps", 21);
        let m_bytes = serde_json::to_vec(&m).unwrap();
        let m_sig = signing.sign(&m_bytes);
        fs::write(ready.join(ACCELERATED_MANIFEST), &m_bytes).unwrap();
        fs::write(ready.join(ACCELERATED_SIGNATURE), m_sig.to_bytes()).unwrap();

        let (in_cb_tx, in_cb_rx) = std::sync::mpsc::channel();
        let (release_cb_tx, release_cb_rx) = std::sync::mpsc::channel();
        let ready_clone = ready.clone();
        let keys_clone = keys.clone();
        let holder = std::thread::spawn(move || {
            with_verified_pro_gpu_lock_with(
                &ready_clone,
                &keys_clone,
                21,
                "macos",
                "aarch64",
                |verified, lease| {
                    assert_eq!(verified.provider, "ProGpuMps");
                    in_cb_tx.send(()).unwrap();
                    release_cb_rx.recv().unwrap();
                    Ok(lease)
                },
            )
            .unwrap()
        });
        in_cb_rx.recv().unwrap();
        // While inside the callback, a competing thread attempting `READY.lock()` remains blocked
        // until the callback returns, and proceeds immediately afterward.
        let (competing_tx, competing_rx) = std::sync::mpsc::channel();
        let competing = std::thread::spawn(move || {
            let _guard = READY
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            competing_tx.send(()).unwrap();
        });
        assert!(
            competing_rx
                .recv_timeout(std::time::Duration::from_millis(60))
                .is_err(),
            "competing publisher must remain blocked while with_verified_pro_gpu_lock holds READY"
        );
        release_cb_tx.send(()).unwrap();
        let held_lease = holder.join().unwrap();
        assert!(
            competing_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .is_ok(),
            "competing publisher must proceed once callback returns"
        );
        competing.join().unwrap();
        let cancel_wait = AtomicBool::new(true);
        assert_eq!(
            wait_for_pro_gpu_leases_idle(&cancel_wait).unwrap_err(),
            "worker_setup_cancelled"
        );
        drop(held_lease);
        assert!(wait_for_pro_gpu_leases_idle(&AtomicBool::new(false)).is_ok());

        let wrong_provider =
            serde_json::to_vec(&make_manifest("CoreMLExecutionProvider", 21)).unwrap();
        let wrong_sig = signing.sign(&wrong_provider);
        fs::write(ready.join(ACCELERATED_MANIFEST), &wrong_provider).unwrap();
        fs::write(ready.join(ACCELERATED_SIGNATURE), wrong_sig.to_bytes()).unwrap();
        assert_eq!(
            verify_pro_gpu_ready(&ready, &keys, 21, "macos", "aarch64").unwrap_err(),
            "accelerated_pack_manifest_invalid"
        );
    }

    #[test]
    fn pro_gpu_unpacks_into_separate_directory_from_accelerated_pack() {
        let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let root_dir = tmp.join(format!("frameleaf-pro-unpack-{}", uuid::Uuid::new_v4()));
        struct Guard(PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = Guard(root_dir.clone());
        let data = root_dir.join("data");
        let pro_root = pro_gpu_root(&data);
        let parts_dir = pro_root.join("parts");
        fs::create_dir_all(&parts_dir).unwrap();
        // Existing standard pack must remain untouched when unpacking pro-gpu.
        let std_marker = ready(&data).join("standard-marker");
        fs::create_dir_all(std_marker.parent().unwrap()).unwrap();
        fs::write(&std_marker, b"keep-me").unwrap();

        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let keys = vec![signing.verifying_key()];
        let file_bytes = b"pro-payload";
        let pack_manifest = serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "protocolVersion": 1,
            "epoch": 21,
            "platform": "macos",
            "architecture": "aarch64",
            "provider": "ProGpuMps",
            "python": "python/bin/python3.12",
            "sourceRevision": "64eae8b8b2d8ef62db65f75bcc863f36667dd598",
            "files": BTreeMap::from([(
                "python/bin/python3.12",
                json!({
                    "bytes": file_bytes.len(),
                    "sha256": format!("{:x}", Sha256::digest(file_bytes)),
                })
            )])
        }))
        .unwrap();
        let sig = signing.sign(&pack_manifest).to_bytes();
        let mut combined = Vec::new();
        combined.extend_from_slice(&pack_manifest);
        combined.extend_from_slice(&sig);
        combined.extend_from_slice(file_bytes);
        fs::write(parts_dir.join("part-000"), &combined).unwrap();

        let delivery = Delivery(Manifest {
            schema_version: 1,
            profile: "pro-gpu-mps".into(),
            platform: "macos".into(),
            architecture: "aarch64".into(),
            provider: "ProGpuMps".into(),
            epoch: 21,
            manifest_sha256: format!("{:x}", Sha256::digest(&pack_manifest)),
            manifest_bytes: pack_manifest.len() as u64,
            bytes: combined.len() as u64,
            executable: vec!["python/bin/python3.12".into()],
            parts: vec![Part {
                name: "part-000".into(),
                bytes: combined.len() as u64,
                sha256: format!("{:x}", Sha256::digest(&combined)),
            }],
        });

        unpack_in(&delivery, &pro_root, &keys, &AtomicBool::new(false)).unwrap();
        assert!(pro_gpu_ready(&data)
            .join("payload/python/bin/python3.12")
            .is_file());
        assert!(pro_gpu_ready(&data).join(ACCELERATED_SIGNATURE).is_file());
        assert_eq!(fs::read(&std_marker).unwrap(), b"keep-me");
        let verified =
            verify_pro_gpu_ready(&pro_gpu_ready(&data), &keys, 21, "macos", "aarch64").unwrap();
        assert_eq!(verified.provider, "ProGpuMps");
        assert!(pro_gpu_status(&root_dir, &data, "macos", "aarch64", &DummyProbe).available);
    }
}

#[cfg(test)]
mod tests;

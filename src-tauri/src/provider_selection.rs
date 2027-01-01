//! Which provider each workload runs on: the accelerated runtime where the app ships one, this
//! computer is eligible and the workload qualified with it; the processor otherwise.
//!
//! The processor runtime is always installed and is never replaced. The accelerated runtime is a
//! second signed manifest over the same pack (`manifest-accelerated.json`), installed in its own
//! store; every fault on that side leaves the processor in charge.
use crate::{
    ml_transport::{AcceptedQualification, WorkerTransport},
    model_catalogue::ApprovedProfile,
    native_predictor::NativePredictor,
    native_runtime::QualifiedRuntime,
    runtime_store::{read_bounded, InstalledRuntime, RuntimeAttestation},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

pub(crate) const CPU: &str = "CPUExecutionProvider";
pub(crate) const ACCELERATED_MANIFEST: &str = "manifest-accelerated.json";
pub(crate) const ACCELERATED_SIGNATURE: &str = "manifest-accelerated.sig";
#[cfg(not(windows))]
pub(crate) const ACCELERATED_STORE: &str = "runtimes-accelerated";
/// FD-63: Windows opens a library only below 260 characters, and an installed release already
/// spends about 150 of them on the profile, this store and the release's own name. With the long
/// name, a library the runtime cannot do without (numpy's OpenBLAS, 93 characters inside the
/// pack) fell beyond the limit for a profile folder of 18 characters or more. No Windows
/// installation has an accelerated store yet, so the short name moves nothing.
/// `tools/check_windows_cuda_libraries.py` holds every pack to the same arithmetic.
#[cfg(windows)]
pub(crate) const ACCELERATED_STORE: &str = "gpu";
/// The Pro GPU pack's own store, as short on Windows as the one above and for the same reason.
#[cfg(not(windows))]
pub(crate) const PRO_GPU_STORE: &str = "runtimes-pro-gpu";
#[cfg(windows)]
pub(crate) const PRO_GPU_STORE: &str = "pro";
/// What the worker runs on the Pro GPU pack. The pack's restoration models are `render_worker`'s:
/// asked for here, they would be downloaded and then refused.
const PRO_GPU_WORKLOADS: [&str; 3] = ["generative-edit", "object-removal", "semantic-mask"];
pub(crate) fn pro_gpu_workload(workload: &str) -> bool {
    PRO_GPU_WORKLOADS.contains(&workload)
}
const REMEMBERED: &str = "provider-failures.json";
/// How Windows names an Intel or NVIDIA display adapter (the PCI vendor of its hardware id).
const INTEL_ADAPTER: &str = "pci\\ven_8086&";
const NVIDIA_ADAPTER: &str = "pci\\ven_10de&";
const WORKLOADS: [&str; 25] = [
    "clip",
    "ocr",
    "face",
    "description",
    "face-eye-score",
    "animal-detect",
    "animal-embed",
    "nsfw-detection",
    "inpaint",
    "scan-split",
    "video-moment-captions",
    "subject-matte",
    "voice-cleanup",
    "music-gen",
    "speech-transcribe",
    "speech-translate",
    "assistant-plan",
    "restoration-faithful",
    "restoration-creative",
    "photo-repair",
    "colourise",
    "interpolation",
    "generative-edit",
    "semantic-mask",
    "object-removal",
];

/// What this computer has. Injected so each operating system's rule is tested on all of them.
pub(crate) trait Probe {
    fn exists(&self, path: &str) -> bool;
    fn read(&self, path: &str) -> Option<String>;
    fn list(&self, directory: &str) -> Vec<String>;
    fn variable(&self, name: &str) -> Option<String>;
    /// Windows: every display adapter a driver is installed for, as its hardware id in lower
    /// case (`pci\ven_8086&dev_a7a0...`) and that driver's version. Empty anywhere else.
    fn adapters(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    /// CUDA compute capability (major, minor) of the NVIDIA card the runtimes use, when present.
    fn nvidia_compute_capability(&self) -> Option<(u32, u32)> {
        None
    }
}
/// The display adapter class of the Windows registry: one numbered key per adapter that has a
/// driver, naming the hardware id the driver matched and the driver's version.
#[cfg(windows)]
fn display_adapters() -> Vec<(String, String)> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn text(key: &[u16], value: &str) -> Option<String> {
        let value = wide(value);
        let mut words = [0u16; 512];
        let mut size = std::mem::size_of_val(&words) as u32;
        // SAFETY: both names are NUL-terminated and outlive the call; `size` is the size of
        // `words` in bytes, and the call writes no more than that and reports what it wrote.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                words.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        let written = words.get(..size as usize / 2)?;
        String::from_utf16(written.split(|word| *word == 0).next()?).ok()
    }
    // The keys are numbered from 0000; a removed adapter can leave a gap.
    (0..64)
        .filter_map(|index| {
            let key = wide(&format!(
                "SYSTEM\\CurrentControlSet\\Control\\Class\\{{4d36e968-e325-11ce-bfc1-08002be10318}}\\{index:04}"
            ));
            Some((
                text(&key, "MatchingDeviceId")?.to_ascii_lowercase(),
                text(&key, "DriverVersion").unwrap_or_default(),
            ))
        })
        .collect()
}
pub(crate) struct Host;
impl Probe for Host {
    fn exists(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }
    fn read(&self, path: &str) -> Option<String> {
        read_bounded(Path::new(path), 4096)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    }
    fn list(&self, directory: &str) -> Vec<String> {
        std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .take(256)
            .collect()
    }
    fn variable(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    #[cfg(windows)]
    fn adapters(&self) -> Vec<(String, String)> {
        display_adapters()
    }
    fn nvidia_compute_capability(&self) -> Option<(u32, u32)> {
        let profile = crate::hardware_profile::probe_live(Default::default());
        crate::hardware_profile::nvidia_compute_capability(&profile)
    }
}

/// Linux: the PCI device id of every AMD (PCI vendor 0x1002) display adapter.
fn amd_cards(probe: &dyn Probe) -> Vec<String> {
    let mut cards = probe.list("/sys/class/drm");
    cards.sort();
    cards
        .iter()
        .filter(|card| {
            card.strip_prefix("card")
                .is_some_and(|index| index.bytes().all(|b| b.is_ascii_digit()))
                && probe
                    .read(&format!("/sys/class/drm/{card}/device/vendor"))
                    .is_some_and(|vendor| vendor.trim().eq_ignore_ascii_case("0x1002"))
        })
        .map(|card| {
            probe
                .read(&format!("/sys/class/drm/{card}/device/device"))
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .collect()
}

/// Linux: the PCI device id of every Intel (PCI vendor 0x8086) display adapter.
fn intel_cards(probe: &dyn Probe) -> Vec<String> {
    let mut cards = probe.list("/sys/class/drm");
    cards.sort();
    cards
        .iter()
        .filter(|card| {
            card.strip_prefix("card")
                .is_some_and(|index| index.bytes().all(|b| b.is_ascii_digit()))
                && probe
                    .read(&format!("/sys/class/drm/{card}/device/vendor"))
                    .is_some_and(|vendor| vendor.trim() == "0x8086")
        })
        .map(|card| {
            probe
                .read(&format!("/sys/class/drm/{card}/device/device"))
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .collect()
}

/// Whether this computer has the device a provider needs. Only a first gate: qualification is
/// what proves the provider works here, and an absent or unrecognised device means the processor.
pub(crate) fn device_eligible(provider: &str, os: &str, arch: &str, probe: &dyn Probe) -> bool {
    match (provider, os, arch) {
        // Every Apple Silicon Mac has a Metal GPU; the collector proves it did the work.
        (
            "CoreMLExecutionProvider" | "MetalExecutionProvider" | "ProGpuMps",
            "macos",
            "aarch64",
        ) => true,
        // The NVIDIA kernel driver publishes this while it is loaded.
        ("CUDAExecutionProvider" | "ProGpuCuda", "linux", "x86_64") => {
            probe.exists("/proc/driver/nvidia/version")
        }
        // The NVIDIA display driver installs its CUDA driver library into System32.
        ("CUDAExecutionProvider" | "ProGpuCuda", "windows", "x86_64") => probe
            .variable("SystemRoot")
            .is_some_and(|root| probe.exists(&format!("{root}\\System32\\nvcuda.dll"))),
        // TensorRT-RTX requires CUDA device + Ampere or newer (compute capability >= 8.0).
        ("nv_tensorrt_rtx", "linux" | "windows", "x86_64") => {
            device_eligible("CUDAExecutionProvider", os, arch, probe)
                && probe
                    .nvidia_compute_capability()
                    .is_some_and(|cc| cc >= (8, 0))
        }
        // AMD ROCm / MIGraphX requires `/dev/kfd` plus an AMD display adapter on Linux x86_64.
        ("MIGraphXExecutionProvider", "linux", "x86_64") => {
            probe.exists("/dev/kfd") && !amd_cards(probe).is_empty()
        }
        // An Intel (PCI vendor 0x8086) display adapter.
        ("OpenVINOExecutionProvider", "linux", "x86_64") => !intel_cards(probe).is_empty(),
        // FD-64: an Intel display adapter with its graphics driver installed. The pinned OpenVINO
        // (2025.4) runs its GPU device on Intel HD, UHD, Iris and Arc graphics under Windows 10
        // and 11 and needs that driver, which it does not carry; Windows lists an adapter under
        // the Intel hardware id only once such a driver is installed for it.
        ("OpenVINOExecutionProvider", "windows", "x86_64") => probe
            .adapters()
            .iter()
            .any(|(adapter, _)| adapter.starts_with(INTEL_ADAPTER)),
        ("VulkanExecutionProvider", "macos", "aarch64") => true,
        ("VulkanExecutionProvider", "linux", "x86_64") => {
            probe.exists("/proc/driver/nvidia/version")
                || !intel_cards(probe).is_empty()
                || !amd_cards(probe).is_empty()
        }
        ("VulkanExecutionProvider", "windows", "x86_64") => !probe.adapters().is_empty(),
        _ => false,
    }
}

/// FD-63: the oldest NVIDIA driver for Windows that runs any CUDA 12 (NVIDIA's release notes:
/// 527.41 for CUDA 12.0). The pack's CUDA is 12.x, so no older driver can run it.
const CUDA_MINIMUM_WINDOWS_DRIVER: (u32, u32) = (527, 41);

/// NVIDIA's own driver version (`560.94`) from the version Windows records for the driver
/// (`32.0.15.6094`): the last five digits of its third and fourth fields.
fn nvidia_driver(version: &str) -> Option<(u32, u32)> {
    let fields: Vec<&str> = version.trim().split('.').collect();
    if fields.len() != 4
        || fields
            .iter()
            .any(|field| field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()))
        || fields[2].len() > 4
        || fields[3].len() > 4
    {
        return None;
    }
    let digits = format!("{}{:0>4}", fields[2], fields[3]);
    let tail = digits.get(digits.len().checked_sub(5)?..)?;
    Some((tail[..3].parse().ok()?, tail[3..].parse().ok()?))
}

/// FD-63: whether the NVIDIA driver installed on Windows is known to be too old for the pack's
/// CUDA. Only a version that is read and understood can say so: with no NVIDIA adapter listed,
/// or a version in another form, the answer is no and qualification decides as before. One
/// adapter with a driver that is new enough is enough.
pub(crate) fn driver_outdated(provider: &str, os: &str, probe: &dyn Probe) -> bool {
    if !matches!(
        (provider, os),
        ("CUDAExecutionProvider" | "ProGpuCuda", "windows")
    ) {
        return false;
    }
    let drivers: Vec<Option<(u32, u32)>> = probe
        .adapters()
        .iter()
        .filter(|(adapter, _)| adapter.starts_with(NVIDIA_ADAPTER))
        .map(|(_, driver)| nvidia_driver(driver))
        .collect();
    !drivers.is_empty()
        && drivers
            .iter()
            .all(|driver| driver.is_some_and(|version| version < CUDA_MINIMUM_WINDOWS_DRIVER))
}

/// FD-64: the device and driver a remembered result was measured with, as a digest. A driver
/// update, an operating system update that carries the driver, or another card changes it, and
/// the provider is then tried again. Empty when nothing identifies the device, which only
/// matches a result remembered the same way.
pub(crate) fn device_identity(provider: &str, os: &str, probe: &dyn Probe) -> String {
    use sha2::{Digest, Sha256};
    let adapters = |vendor: &str| {
        let mut found: Vec<String> = probe
            .adapters()
            .into_iter()
            .filter(|(adapter, _)| adapter.starts_with(vendor))
            .map(|(adapter, driver)| format!("{adapter} {driver}"))
            .collect();
        found.sort();
        found.join("\n")
    };
    let facts = match (provider, os) {
        // CoreML and the Metal driver come with macOS: its version and build.
        (
            "CoreMLExecutionProvider"
            | "MetalExecutionProvider"
            | "VulkanExecutionProvider"
            | "ProGpuMps",
            "macos",
        ) => probe
            .read("/System/Library/CoreServices/SystemVersion.plist")
            .unwrap_or_default(),
        // The loaded NVIDIA driver's version and the model of each card it drives.
        ("CUDAExecutionProvider" | "ProGpuCuda" | "nv_tensorrt_rtx", "linux") => {
            let mut facts = probe
                .read("/proc/driver/nvidia/version")
                .unwrap_or_default();
            let mut cards = probe.list("/proc/driver/nvidia/gpus");
            cards.sort();
            for card in cards {
                let information = probe
                    .read(&format!("/proc/driver/nvidia/gpus/{card}/information"))
                    .unwrap_or_default();
                for line in information
                    .lines()
                    .filter(|line| line.starts_with("Model:") || line.starts_with("GPU UUID:"))
                {
                    facts.push_str(line);
                    facts.push('\n');
                }
            }
            facts
        }
        ("CUDAExecutionProvider" | "ProGpuCuda" | "nv_tensorrt_rtx", "windows") => {
            adapters(NVIDIA_ADAPTER)
        }
        ("OpenVINOExecutionProvider", "windows") => adapters(INTEL_ADAPTER),
        ("VulkanExecutionProvider" | "DmlExecutionProvider", "windows") => {
            let mut found: Vec<String> = probe
                .adapters()
                .into_iter()
                .map(|(adapter, driver)| format!("{adapter} {driver}"))
                .collect();
            found.sort();
            found.join("\n")
        }
        // The Intel cards and the kernel that carries their driver.
        ("OpenVINOExecutionProvider", "linux") => {
            let cards = intel_cards(probe);
            if cards.is_empty() {
                String::new()
            } else {
                format!(
                    "{}\n{}",
                    cards.join("\n"),
                    probe.read("/proc/sys/kernel/osrelease").unwrap_or_default()
                )
            }
        }
        ("MIGraphXExecutionProvider", "linux") => {
            let cards = amd_cards(probe);
            if cards.is_empty() || !probe.exists("/dev/kfd") {
                String::new()
            } else {
                format!(
                    "{}\n{}",
                    cards.join("\n"),
                    probe.read("/proc/sys/kernel/osrelease").unwrap_or_default()
                )
            }
        }
        ("VulkanExecutionProvider", "linux") => {
            let mut cards = Vec::new();
            cards.extend(intel_cards(probe));
            cards.extend(amd_cards(probe));
            let mut nv = probe.list("/proc/driver/nvidia/gpus");
            nv.sort();
            let has_nv = !nv.is_empty();
            cards.extend(nv);
            if cards.is_empty() {
                String::new()
            } else {
                let nv_driver = if has_nv {
                    probe
                        .read("/proc/driver/nvidia/version")
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                format!(
                    "{}\n{}\n{}",
                    cards.join("\n"),
                    probe.read("/proc/sys/kernel/osrelease").unwrap_or_default(),
                    nv_driver,
                )
            }
        }
        _ => String::new(),
    };
    if facts.trim().is_empty() {
        String::new()
    } else {
        format!("{:x}", Sha256::digest(facts.as_bytes()))
    }
}

/// FD-64: a cause that says nothing lasting about the provider: its process was not serving
/// in time, which a busy computer explains as well as a faulty provider does. The processor
/// takes over for this run and the provider is tried again the next time the worker starts.
pub(crate) fn passing(code: &str) -> bool {
    matches!(
        code,
        "worker_execution_deadline"
            | "runtime_not_ready"
            // Memory another program held, or a check that ran out of time on a busy computer.
            | "runtime_out_of_memory"
            | "runtime_qualification_timeout"
    )
}

/// FD-64: Retry Setup forgets what was remembered, so the provider is tried and measured again.
pub(crate) fn forget(data: &Path) {
    let _ = std::fs::remove_file(data.join(REMEMBERED));
    RESTS.lock().unwrap().remove(&data.join(REMEMBERED));
    STREAKS.lock().unwrap().remove(&data.join(REMEMBERED));
}

/// The accelerated runtime's process ended, or stopped answering, in the middle of its work.
/// That is not a verdict on the provider: its work goes to the processor for a while and the
/// provider is tried again by itself (`Plan::rest_ends`), unlike a provider that fails its
/// check, which is remembered until a newer runtime or Retry Setup.
pub(crate) fn crashed(code: &str) -> bool {
    matches!(
        code,
        "runtime_process_stopped" | "runtime_prediction_interrupted"
    )
}
/// How long the processor stands in after the accelerated runtime crashed out, the first time,
/// and at most: each time it crashes out again without a good run in between, twice as long.
const FIRST_REST: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const MOST_REST: std::time::Duration = std::time::Duration::from_secs(8 * 60 * 60);
/// One accelerated runtime resting after it crashed out, for as long as this app runs: a
/// restart of the app tries the provider again at once.
struct Rest {
    runtime: String,
    device: String,
    /// The workloads the processor has meanwhile, each with its reason: all of them when the
    /// runtime crashed out, or only those it crashed with as it started.
    codes: BTreeMap<String, String>,
    wait: std::time::Duration,
    until: std::time::Instant,
}
/// Keyed by where the remembered results of that data folder are kept.
static RESTS: std::sync::Mutex<BTreeMap<PathBuf, Rest>> = std::sync::Mutex::new(BTreeMap::new());
/// An accelerated runtime's crash record (its manifest, its device, `Plan::crash_record`),
/// kept while this app runs so that a setup starting again does not start the counts again.
type Streak = (String, String, (u32, u32));
static STREAKS: std::sync::Mutex<BTreeMap<PathBuf, Streak>> =
    std::sync::Mutex::new(BTreeMap::new());

/// FD-64: the request for what the server offers the accelerated runtime failed. A failure the
/// worker reconnects after (`Err`) ends this preparation so it is asked again; any other is the
/// reason the processor is used for this run.
fn inventory_failure(code: String) -> Result<String, String> {
    if crate::worker_setup::retryable(&code) {
        Err(code)
    } else {
        Ok(code)
    }
}

/// The provider a workload runs on, and why that is the processor when an accelerated runtime
/// was there to use.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkloadProvider {
    pub workload: String,
    pub provider: String,
    pub fallback: Option<String>,
}

/// The one decision: `accelerated` is the provider of the accelerated runtime usable on this
/// computer (if any), `offered` whether the catalogue and the server have that provider's
/// profiles for the workload's model, and `failure` what happened when it was last tried with
/// this runtime epoch. Returns the provider and, when the processor stands in, the reason.
pub(crate) fn select_provider(
    accelerated: Option<&str>,
    offered: bool,
    failure: Option<&str>,
) -> (String, Option<String>) {
    match (accelerated, offered, failure) {
        (Some(provider), true, None) if provider != CPU => (provider.into(), None),
        (Some(provider), true, Some(code)) if provider != CPU => (CPU.into(), Some(code.into())),
        _ => (CPU.into(), None),
    }
}

/// FD-56: an accelerated provider keeps a workload only where it measured faster than the
/// processor on this computer. The times are the warm inference of the same qualification
/// fixtures on each provider; a time that is missing or not a positive number decides nothing
/// (`None`), and the caller then keeps the processor.
pub(crate) fn measured_faster(accelerated_ms: Option<f64>, cpu_ms: Option<f64>) -> Option<bool> {
    let usable = |value: f64| value.is_finite() && value > 0.0;
    match (accelerated_ms, cpu_ms) {
        (Some(accelerated), Some(cpu)) if usable(accelerated) && usable(cpu) => {
            Some(accelerated < cpu)
        }
        _ => None,
    }
}

/// The warm inference time of a workload: the sum over its qualified profiles, or `None` when
/// any report does not carry one.
pub(crate) fn warm_milliseconds<'a>(
    reports: impl IntoIterator<Item = &'a serde_json::Value>,
) -> Option<f64> {
    let mut total = None;
    for report in reports {
        let warm = report.get("warmMilliseconds")?.as_f64()?;
        total = Some(total.unwrap_or(0.0) + warm);
    }
    total
}

/// What one accelerated runtime (its signed manifest names the epoch) is remembered for on this
/// computer: the providers that failed or measured slower, so they are not retried every time
/// the worker starts, and the workloads it measured faster for, so they are not measured again.
/// A newer runtime starts clean, and so does another device or driver (`device_identity`).
pub(crate) struct Failures {
    path: PathBuf,
    runtime: String,
    device: String,
    codes: BTreeMap<String, String>,
    /// Workload -> the model keys of the accelerated group that measured faster. The result is
    /// about those models: another model offered for the same workload is measured itself.
    faster: BTreeMap<String, BTreeSet<String>>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Remembered {
    schema_version: u32,
    runtime: String,
    /// Absent in a record saved before results named their device: it then matches no device.
    #[serde(default)]
    device: String,
    failures: BTreeMap<String, String>,
    /// Results saved before they named their models: read so the record still loads, never
    /// trusted and never written again (the workload is measured again).
    #[serde(default, skip_serializing)]
    faster: BTreeSet<String>,
    #[serde(default)]
    measured: BTreeMap<String, BTreeSet<String>>,
}
fn model_key_shaped(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic())
}
fn code_shaped(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
impl Failures {
    /// A missing, unreadable or foreign record remembers nothing: the provider is tried once
    /// more, and a failure is then held for this run whether or not it can be written.
    pub(crate) fn load(path: &Path, runtime: &str, device: &str) -> Self {
        let (codes, faster) = read_bounded(path, 16 * 1024)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Remembered>(&raw).ok())
            .filter(|saved| {
                saved.schema_version == 1
                    && saved.runtime == runtime
                    && saved.device == device
                    && saved.failures.iter().all(|(workload, code)| {
                        WORKLOADS.contains(&workload.as_str()) && code_shaped(code)
                    })
                    && saved
                        .faster
                        .iter()
                        .all(|workload| WORKLOADS.contains(&workload.as_str()))
                    && saved.measured.iter().all(|(workload, keys)| {
                        WORKLOADS.contains(&workload.as_str())
                            && !keys.is_empty()
                            && keys.len() <= 64
                            && keys.iter().all(|key| model_key_shaped(key))
                    })
            })
            .map(|saved| (saved.failures, saved.measured))
            .unwrap_or_default();
        // Earlier versions remembered a crash as lastingly as a failed check. It is not a
        // verdict on the provider (`crashed`): such a record is dropped, so the provider is
        // tried again, and it leaves the file the next time something is remembered.
        let codes: BTreeMap<String, String> = codes
            .into_iter()
            .filter(|(_, code)| !crashed(code))
            .collect();
        Self {
            path: path.into(),
            runtime: runtime.into(),
            device: device.into(),
            codes,
            faster,
        }
    }
    pub(crate) fn get(&self, workload: &str) -> Option<&str> {
        self.codes.get(workload).map(String::as_str)
    }
    /// These models measured faster than the processor with this runtime. A remembered failure
    /// wins, and a result for other models of the same workload says nothing about these.
    pub(crate) fn is_faster(&self, workload: &str, keys: &BTreeSet<String>) -> bool {
        !keys.is_empty()
            && self.faster.get(workload) == Some(keys)
            && !self.codes.contains_key(workload)
    }
    fn hold(&mut self, workload: &str, code: &str) {
        if WORKLOADS.contains(&workload) && code_shaped(code) {
            self.codes.insert(workload.into(), code.into());
            self.faster.remove(workload);
        }
    }
    fn hold_faster(&mut self, workload: &str, keys: BTreeSet<String>) {
        if WORKLOADS.contains(&workload)
            && !self.codes.contains_key(workload)
            && !keys.is_empty()
            && keys.len() <= 64
            && keys.iter().all(|key| model_key_shaped(key))
        {
            self.faster.insert(workload.into(), keys);
        }
    }
    /// Best effort: the failure already holds for this run.
    fn save(&self) {
        let saved = Remembered {
            schema_version: 1,
            runtime: self.runtime.clone(),
            device: self.device.clone(),
            failures: self.codes.clone(),
            faster: BTreeSet::new(),
            measured: self.faster.clone(),
        };
        let Ok(raw) = serde_json::to_vec(&saved) else {
            return;
        };
        let temporary = self
            .path
            .with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
        if std::fs::write(&temporary, raw).is_err()
            || std::fs::rename(&temporary, &self.path).is_err()
        {
            let _ = std::fs::remove_file(temporary);
        }
    }
}

fn workload_of(group: &[ApprovedProfile]) -> &str {
    group
        .first()
        .and_then(|profile| profile.model_key().split(':').next())
        .unwrap_or("")
}

/// The accelerated runtime's side of a plan: its provider, signed manifest and the workloads the
/// server offers it, each with a full profile group.
pub(crate) struct Offer {
    pub provider: String,
    pub manifest_sha256: String,
    /// `device_identity` of the device this runtime would use.
    pub device: String,
    pub groups: Vec<Vec<ApprovedProfile>>,
}

/// The provider chosen for every workload of this run.
pub(crate) struct Plan {
    cpu: Vec<Vec<ApprovedProfile>>,
    /// Every workload offered, on the processor or only on the accelerated runtime, in the
    /// order the server offered them.
    workloads: Vec<String>,
    offer: Option<Offer>,
    /// The Pro GPU pack's workloads. No other runtime has them, so nothing is measured, and a
    /// failure leaves them out for this run only.
    // ponytail: a crash is not remembered or rested between runs; share `RESTS` if packs crash-loop
    pro_gpu: Option<Offer>,
    /// Why a bundled accelerated runtime is not usable at all on this computer.
    unavailable: Option<String>,
    failures: Option<Failures>,
    /// Refusals that hold for this run only (the server's answer may change).
    refused: BTreeMap<String, String>,
    /// Where this data folder's results are remembered: the key of its rest (`RESTS`).
    remembered: PathBuf,
    /// The accelerated runtime is resting after crashes: the processor has its work until then.
    resting: Option<std::time::Instant>,
}
impl Plan {
    pub(crate) fn new(
        cpu: Vec<Vec<ApprovedProfile>>,
        offer: Option<Offer>,
        unavailable: Option<String>,
        failures: &Path,
    ) -> Self {
        // An accelerated group stands in for the processor group of the same workload only when
        // it is the same models (the catalogue's provider twins share their model keys), so the
        // model files already prepared and the processor fallback both apply to it. One the
        // processor is not offered at all (too big for it, or never made for it) runs on the
        // accelerated runtime or not at all.
        let cpu_group = |workload: &str| cpu.iter().find(|base| workload_of(base) == workload);
        let offer = offer.map(|mut offer| {
            offer.groups.retain(|group| {
                cpu_group(workload_of(group)).is_none_or(|base| {
                    base.len() == group.len()
                        && group.iter().all(|profile| {
                            base.iter()
                                .any(|twin| twin.model_key() == profile.model_key())
                        })
                })
            });
            offer
        });
        let mut workloads: Vec<String> = cpu.iter().map(|g| workload_of(g).to_owned()).collect();
        // One the processor is not offered goes after the one it followed in the offer.
        let mut after = 0;
        for group in offer.iter().flat_map(|offer| &offer.groups) {
            let workload = workload_of(group);
            match workloads.iter().position(|item| item == workload) {
                Some(at) => after = at + 1,
                None => {
                    workloads.insert(after, workload.to_owned());
                    after += 1;
                }
            }
        }
        let remembered = failures.to_path_buf();
        let failures = offer
            .as_ref()
            .map(|offer| Failures::load(failures, &offer.manifest_sha256, &offer.device));
        // Still resting from crashes earlier in this run of the app: the processor keeps the
        // work, with the reason, until the rest is over.
        let (mut refused, mut resting) = (BTreeMap::new(), None);
        if let (Some(offer), Some(rest)) = (&offer, RESTS.lock().unwrap().get(&remembered)) {
            let same = rest.runtime == offer.manifest_sha256 && rest.device == offer.device;
            if same && rest.until > std::time::Instant::now() {
                resting = Some(rest.until);
                refused = rest.codes.clone();
            }
        }
        Self {
            cpu,
            workloads,
            offer,
            pro_gpu: None,
            unavailable,
            failures,
            refused,
            remembered,
            resting,
        }
    }
    /// The same plan with what the Pro GPU pack runs beside the other runtimes.
    pub(crate) fn with_pro_gpu(mut self, mut offer: Offer) -> Self {
        offer.groups.retain(|group| {
            let workload = workload_of(group);
            pro_gpu_workload(workload) && !self.workloads.iter().any(|own| own == workload)
        });
        let added = offer.groups.iter().map(|group| workload_of(group).into());
        self.workloads.extend(added);
        self.pro_gpu = Some(offer);
        self
    }
    /// When the accelerated runtime, resting after crashes, is to be tried again. The worker
    /// then sets up again, and the plan made then chooses the provider as if nothing happened.
    pub(crate) fn rest_ends(&self) -> Option<std::time::Instant> {
        self.resting
    }
    /// The accelerated runtime has worked well for a good while: its next rest, should it
    /// crash out again, starts from the shortest.
    pub(crate) fn recovered(&self) {
        let (Some(offer), None) = (&self.offer, self.resting) else {
            return;
        };
        // Only this runtime's own rest: another device's, kept under the same folder, stands.
        let mut rests = RESTS.lock().unwrap();
        if rests.get(&self.remembered).is_some_and(|rest| {
            rest.runtime == offer.manifest_sha256 && rest.device == offer.device
        }) {
            rests.remove(&self.remembered);
        }
    }
    /// This accelerated runtime's record while this app runs: its crashes in a row with no
    /// task of its own finished in between, and its own tasks finished in a row since its
    /// last crash or dropped task (`CLEAN_RUN` of them and it has recovered).
    pub(crate) fn crash_record(&self) -> (u32, u32) {
        let Some(offer) = &self.offer else {
            return (0, 0);
        };
        STREAKS
            .lock()
            .unwrap()
            .get(&self.remembered)
            .filter(|(runtime, device, _)| {
                *runtime == offer.manifest_sha256 && *device == offer.device
            })
            .map_or((0, 0), |streak| streak.2)
    }
    pub(crate) fn set_crash_record(&self, record: (u32, u32)) {
        let Some(offer) = &self.offer else { return };
        let mut streaks = STREAKS.lock().unwrap();
        let ours = streaks
            .get(&self.remembered)
            .is_some_and(|(runtime, device, _)| {
                *runtime == offer.manifest_sha256 && *device == offer.device
            });
        match record {
            (0, 0) if ours => {
                streaks.remove(&self.remembered);
            }
            (0, 0) => {}
            _ => {
                let streak = (offer.manifest_sha256.clone(), offer.device.clone(), record);
                streaks.insert(self.remembered.clone(), streak);
            }
        }
    }
    /// Whether work is running on this accelerated runtime right now.
    pub(crate) fn accelerates(&self, manifest_sha256: &str) -> bool {
        self.offer
            .as_ref()
            .is_some_and(|offer| offer.manifest_sha256 == manifest_sha256)
            && !self.accelerated_models().is_empty()
    }
    /// The models this plan runs on the accelerated runtime.
    pub(crate) fn accelerated_models(&self) -> BTreeSet<String> {
        self.workloads
            .iter()
            .filter(|workload| self.pro_gpu_group(workload).is_none())
            .filter(|workload| self.choice(workload).0 != CPU)
            .flat_map(|workload| self.accelerated_keys(workload))
            .collect()
    }
    /// The models this plan runs on the Pro GPU pack.
    pub(crate) fn pro_gpu_models(&self) -> BTreeSet<String> {
        self.workloads
            .iter()
            .filter(|workload| self.choice(workload).0 != CPU)
            .filter_map(|workload| self.pro_gpu_group(workload))
            .flatten()
            .map(|profile| profile.model_key().to_owned())
            .collect()
    }
    /// Start a rest after the runtime crashed out: twice as long as its last one, if it has
    /// not worked well since. What was resting already goes on to the end of this one.
    fn rest(&mut self, mut codes: BTreeMap<String, String>) {
        let Some(offer) = &self.offer else { return };
        let mut rests = RESTS.lock().unwrap();
        let now = std::time::Instant::now();
        let wait = match rests
            .get(&self.remembered)
            .filter(|rest| rest.runtime == offer.manifest_sha256 && rest.device == offer.device)
        {
            None => FIRST_REST,
            Some(rest) if rest.until > now => {
                for (workload, code) in &rest.codes {
                    codes.entry(workload.clone()).or_insert(code.clone());
                }
                rest.wait
            }
            Some(rest) => (rest.wait * 2).min(MOST_REST),
        };
        let until = now + wait;
        rests.insert(
            self.remembered.clone(),
            Rest {
                runtime: offer.manifest_sha256.clone(),
                device: offer.device.clone(),
                codes,
                wait,
                until,
            },
        );
        self.resting = Some(until);
    }
    fn accelerated_group(&self, workload: &str) -> Option<&Vec<ApprovedProfile>> {
        [&self.offer, &self.pro_gpu]
            .into_iter()
            .flatten()
            .flat_map(|offer| &offer.groups)
            .find(|group| workload_of(group) == workload)
    }
    fn pro_gpu_group(&self, workload: &str) -> Option<&Vec<ApprovedProfile>> {
        let mut groups = self.pro_gpu.as_ref()?.groups.iter();
        groups.find(|group| workload_of(group) == workload)
    }
    fn choice(&self, workload: &str) -> (String, Option<String>) {
        if let Some(group) = self.pro_gpu_group(workload) {
            return match self.refused.get(workload) {
                Some(code) => (CPU.into(), Some(code.clone())),
                None => (group[0].provider().into(), None),
            };
        }
        let failure = self
            .failures
            .as_ref()
            .and_then(|failures| failures.get(workload))
            .or_else(|| self.refused.get(workload).map(String::as_str));
        let (provider, fallback) = select_provider(
            self.offer.as_ref().map(|offer| offer.provider.as_str()),
            self.accelerated_group(workload).is_some(),
            failure,
        );
        (provider, fallback.or_else(|| self.unavailable.clone()))
    }
    /// One profile group per workload, each for the provider chosen. A workload only the
    /// accelerated runtime is offered is left out once that failed for it (`stranded`): nothing
    /// can stand in for it.
    pub(crate) fn groups(&self) -> Vec<Vec<ApprovedProfile>> {
        self.workloads
            .iter()
            .filter_map(|workload| match self.accelerated_group(workload) {
                Some(accelerated) if self.choice(workload).0 != CPU => Some(accelerated),
                _ => self.cpu_group(workload),
            })
            .cloned()
            .collect()
    }
    pub(crate) fn providers(&self) -> Vec<WorkloadProvider> {
        self.workloads
            .iter()
            .filter_map(|workload| {
                let (provider, fallback) = self.choice(workload);
                (provider != CPU || self.cpu_group(workload).is_some()).then(|| WorkloadProvider {
                    workload: workload.clone(),
                    provider,
                    fallback,
                })
            })
            .collect()
    }
    /// The workloads only the accelerated runtime is offered, and it failed for them.
    pub(crate) fn stranded(&self) -> impl Iterator<Item = &str> {
        self.workloads
            .iter()
            .filter(|workload| self.cpu_group(workload).is_none() && self.choice(workload).0 == CPU)
            .map(String::as_str)
    }
    /// One profile group per workload, for its model files, which are the same on any provider.
    /// Not for one that is known not to run here: it would be downloaded for nothing.
    pub(crate) fn sources(&self) -> Vec<Vec<ApprovedProfile>> {
        let failed = |workload: &str| {
            let failures = self.failures.as_ref();
            failures.is_some_and(|failures| failures.get(workload).is_some())
        };
        self.workloads
            .iter()
            .filter_map(|workload| {
                self.cpu_group(workload).or_else(|| {
                    self.accelerated_group(workload)
                        .filter(|_| !failed(workload))
                })
            })
            .cloned()
            .collect()
    }
    /// Whether the server offered this computer no work at all.
    pub(crate) fn is_empty(&self) -> bool {
        self.workloads.is_empty()
    }
    /// FD-56: the accelerated provider is chosen for this workload but has not yet been measured
    /// against the processor with this runtime, so the caller measures before serving with it.
    pub(crate) fn unmeasured(&self, workload: &str) -> bool {
        self.choice(workload).0 != CPU
            && self.cpu_group(workload).is_some()
            && !self.failures.as_ref().is_some_and(|failures| {
                failures.is_faster(workload, &self.accelerated_keys(workload))
            })
    }
    /// The model keys of the accelerated group offered for a workload: what a measurement is of.
    fn accelerated_keys(&self, workload: &str) -> BTreeSet<String> {
        self.accelerated_group(workload)
            .into_iter()
            .flatten()
            .map(|profile| profile.model_key().to_owned())
            .collect()
    }
    /// The processor profiles of a workload, the twins of its accelerated ones.
    pub(crate) fn cpu_group(&self, workload: &str) -> Option<&Vec<ApprovedProfile>> {
        self.cpu.iter().find(|group| workload_of(group) == workload)
    }
    /// Settle a measurement (`measured_faster`). Faster: the provider keeps the workload and
    /// that is remembered for this runtime epoch. Slower: the processor, remembered the same
    /// way. Unknown: the processor for this run only, so it is measured again next time.
    /// Returns whether the workload moved to the processor.
    pub(crate) fn measured(
        &mut self,
        workload: &str,
        accelerated_ms: Option<f64>,
        cpu_ms: Option<f64>,
    ) -> bool {
        if self.choice(workload).0 == CPU {
            return false;
        }
        match measured_faster(accelerated_ms, cpu_ms) {
            Some(true) => {
                let keys = self.accelerated_keys(workload);
                if let Some(failures) = &mut self.failures {
                    failures.hold_faster(workload, keys);
                    failures.save();
                }
                false
            }
            Some(false) => self.demote(workload, "provider_slower", true),
            None => self.demote(workload, "provider_speed_unknown", false),
        }
    }
    /// The accelerated provider failed for this workload: use the processor from now on. Returns
    /// whether anything changed (false when the workload already ran on the processor, so the
    /// caller reports the failure as before). `remember` keeps the failure for this runtime
    /// epoch; a refusal by the server holds for this run only.
    pub(crate) fn demote(&mut self, workload: &str, code: &str, remember: bool) -> bool {
        if self.choice(workload).0 == CPU {
            return false;
        }
        // What is remembered is the other graphics runtime's.
        let remember = remember && self.pro_gpu_group(workload).is_none();
        match (&mut self.failures, remember) {
            (Some(failures), true) => {
                failures.hold(workload, code);
                failures.save();
            }
            _ => {
                self.refused.insert(workload.into(), code.into());
            }
        }
        // A code that cannot be recorded must still end the attempt.
        if self.choice(workload).0 != CPU {
            self.refused
                .insert(workload.into(), "provider_failed".into());
        }
        true
    }
    /// The accelerated runtime's process did not serve: every workload on it moves to the
    /// processor, remembered for this runtime epoch and device unless the cause is a passing
    /// one (`passing`), which holds for this run only, or a crash (`crashed`), after which the
    /// runtime rests and is tried again by itself.
    ///
    /// Stopping the worker, signing out or a pause for power or network is never the provider's
    /// fault, whatever process happened to be starting at that moment.
    pub(crate) fn demote_runtime(&mut self, manifest_sha256: &str, code: &str) -> bool {
        let all = self.workloads.iter();
        let failed = all.map(|workload| (workload.clone(), code.to_owned()));
        self.demote_workloads(manifest_sha256, failed.collect())
    }
    /// The same for only these workloads, each with its reason: the runtime did not start with
    /// them and does without.
    pub(crate) fn demote_workloads(
        &mut self,
        manifest_sha256: &str,
        failed: Vec<(String, String)>,
    ) -> bool {
        let runs = |offer: &Option<Offer>| {
            offer
                .as_ref()
                .is_some_and(|offer| offer.manifest_sha256 == manifest_sha256)
        };
        let pro_gpu = runs(&self.pro_gpu);
        if !pro_gpu && !runs(&self.offer) {
            return false;
        }
        let mut changed = false;
        let mut crashes = BTreeMap::new();
        for (workload, code) in failed {
            if code.ends_with("_cancelled") || code.starts_with("resource_") {
                continue;
            }
            // Each runtime answers for its own workloads.
            if self.pro_gpu_group(&workload).is_some() != pro_gpu {
                continue;
            }
            if self.demote(&workload, &code, !passing(&code) && !crashed(&code)) {
                changed = true;
                if crashed(&code) && !pro_gpu {
                    crashes.insert(workload, code);
                }
            }
        }
        if !crashes.is_empty() {
            self.rest(crashes);
        }
        changed
    }
}

/// One installed runtime with the factory attestation the server asks for.
pub(crate) struct Lane {
    pub installed: InstalledRuntime,
    pub attestation: RuntimeAttestation,
}
/// The processor runtime and, where one is usable, the accelerated runtime beside it.
pub(crate) struct Runtimes {
    cpu: Lane,
    accelerated: Option<Lane>,
    pro_gpu: Option<Lane>,
}
impl Runtimes {
    pub(crate) fn new(
        installed: InstalledRuntime,
        attestation: RuntimeAttestation,
        accelerated: Option<Lane>,
        pro_gpu: Option<Lane>,
    ) -> Self {
        Self {
            cpu: Lane {
                installed,
                attestation,
            },
            accelerated,
            pro_gpu,
        }
    }
    pub(crate) fn cpu(&self) -> &InstalledRuntime {
        &self.cpu.installed
    }
    pub(crate) fn accelerated(&self) -> Option<&InstalledRuntime> {
        self.accelerated.as_ref().map(|lane| &lane.installed)
    }
    pub(crate) fn pro_gpu(&self) -> Option<&InstalledRuntime> {
        self.pro_gpu.as_ref().map(|lane| &lane.installed)
    }
    fn lane(&self, provider: &str) -> Result<&Lane, String> {
        std::iter::once(&self.cpu)
            .chain(&self.accelerated)
            .find(|lane| {
                let own = lane.installed.provider();
                own == provider || crate::native_runtime::llama_provider(own) == Some(provider)
            })
            .ok_or_else(|| "worker_provider_unavailable".into())
    }
    /// The installed runtime that serves `provider`.
    pub(crate) fn runtime(&self, provider: &str) -> Result<&InstalledRuntime, String> {
        Ok(&self.lane(provider)?.installed)
    }
    /// Every installed lane (processor, plus accelerated when present) supports direct sidecar
    /// startup (`--spec` without `--qualification-report`).
    pub(crate) fn supports_direct_mode(&self) -> bool {
        self.cpu.installed.supports_direct_mode()
            && self
                .accelerated
                .as_ref()
                .is_none_or(|lane| lane.installed.supports_direct_mode())
    }
    pub(crate) fn attestation(&self, provider: &str) -> Result<&RuntimeAttestation, String> {
        Ok(&self.lane(provider)?.attestation)
    }
    pub(crate) fn qualify(
        &self,
        provider: &str,
        cache: &Path,
        private_root: &Path,
        spec: &[u8],
        fixture: &[u8],
        cancel: &AtomicBool,
    ) -> Result<QualifiedRuntime, String> {
        self.lane(provider)?
            .installed
            .qualify(cache, private_root, spec, fixture, cancel)
    }
    /// Reserve distinct ephemeral loopback ports simultaneously to eliminate port-reuse races.
    fn reserve_ports(count: usize) -> Result<Vec<u16>, String> {
        let mut listeners = Vec::with_capacity(count);
        let mut ports = Vec::with_capacity(count);
        for _ in 0..count {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .map_err(|_| "runtime_port_unavailable")?;
            let port = listener
                .local_addr()
                .map_err(|_| "runtime_port_unavailable")?
                .port();
            ports.push(port);
            listeners.push(listener);
        }
        drop(listeners);
        Ok(ports)
    }
    /// The direct lane `profile` runs on.
    fn direct_lane(&self, profile: &ApprovedProfile) -> &Lane {
        self.accelerated
            .as_ref()
            .filter(|lane| {
                crate::native_runtime::provider_matches_runtime(
                    lane.installed.provider(),
                    profile.engine().unwrap_or("onnx"),
                    profile.provider(),
                )
            })
            .or_else(|| {
                // Only what is made for it: it could run the other graphics runtime's models too.
                let own = |lane: &&Lane| lane.installed.provider() == profile.provider();
                self.pro_gpu.as_ref().filter(own)
            })
            .unwrap_or(&self.cpu)
    }
    /// The signed manifest of the direct lane that `start_direct` assigns `group` to.
    pub(crate) fn direct_lane_manifest(&self, group: &[ApprovedProfile]) -> &str {
        group
            .iter()
            .map(|profile| self.direct_lane(profile).installed.manifest_sha256())
            .find(|manifest| *manifest != self.cpu.installed.manifest_sha256())
            .unwrap_or_else(|| self.cpu.installed.manifest_sha256())
    }
    /// Filter `groups` to those assigned to the direct lane with `manifest_sha256`.
    pub(crate) fn groups_for_lane(
        &self,
        manifest_sha256: &str,
        groups: &[Vec<ApprovedProfile>],
    ) -> Vec<Vec<ApprovedProfile>> {
        groups
            .iter()
            .filter(|group| self.direct_lane_manifest(group) == manifest_sha256)
            .cloned()
            .collect()
    }
    /// Start direct pipelined sidecar lanes straight from approved profiles (no qualification reports).
    pub(crate) fn start_direct(
        &self,
        groups: &[Vec<ApprovedProfile>],
        cache: &Path,
        private_root: &Path,
        threads: u32,
    ) -> Result<crate::native_predictor::DirectPredictor, (Option<String>, String)> {
        let lanes = || {
            std::iter::once(&self.cpu)
                .chain(&self.accelerated)
                .chain(&self.pro_gpu)
        };
        let mut assigned: Vec<(&Lane, DirectModels)> =
            lanes().map(|lane| (lane, Vec::new())).collect();
        for profile in groups.iter().flatten() {
            let lane = self.direct_lane(profile);
            let provider = match std::ptr::eq(lane, &self.cpu) {
                // As it is: a graphics model must never be started on the processor.
                true => profile.provider(),
                false => lane.installed.provider(),
            };
            let models = assigned
                .iter_mut()
                .find(|(own, _)| std::ptr::eq(*own, lane))
                .map(|(_, models)| models)
                .ok_or_else(|| (None, "worker_provider_unavailable".to_owned()))?;
            let spec = profile.spec_json(provider).map_err(|code| (None, code))?;
            models.push((profile.model_key().to_owned(), spec));
        }
        assigned.retain(|(_, models)| !models.is_empty());
        let ports = Self::reserve_ports(assigned.len()).map_err(|code| (None, code))?;
        let runtimes: Vec<crate::native_predictor::DirectLaneSpec<'_>> = assigned
            .into_iter()
            .zip(ports)
            .map(|((lane, models), port)| (&lane.installed, port, models))
            .collect();
        crate::native_predictor::DirectPredictor::start_lanes(
            &runtimes,
            cache,
            private_root,
            threads,
        )
    }
    /// One process per runtime that has a qualified binding; `port` serves the first.
    pub(crate) fn start(
        &self,
        bindings: &[(&QualifiedRuntime, &AcceptedQualification)],
        cache: &Path,
        private_root: &Path,
        port: u16,
        now_ms: i64,
        threads: u32,
    ) -> Result<NativePredictor, String> {
        let mut runtimes = vec![(&self.cpu.installed, port)];
        if let Some(lane) = &self.accelerated {
            // Reserve until we get a port distinct from `port`.
            let mut held = Vec::new();
            let second = loop {
                let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                    .map_err(|_| "runtime_port_unavailable")?;
                let candidate = listener
                    .local_addr()
                    .map_err(|_| "runtime_port_unavailable")?
                    .port();
                held.push(listener);
                if candidate != port || held.len() >= 8 {
                    break candidate;
                }
            };
            drop(held);
            runtimes.push((&lane.installed, second));
        }
        NativePredictor::start_lanes_at(&runtimes, bindings, cache, private_root, now_ms, threads)
    }
}

/// What installing an accelerated runtime asks of this computer. Tests answer for it.
pub(crate) struct Installer<'a> {
    /// Whether this computer has the device a provider needs.
    pub eligible: &'a dyn Fn(&str) -> bool,
    /// FD-63: whether the device's driver is known to be too old for that provider's pack.
    pub outdated: &'a dyn Fn(&str) -> bool,
    /// Open the runtime store at a path with the app's release authority.
    pub store: &'a dyn Fn(&Path) -> Result<crate::runtime_store::RuntimeStore, String>,
}

/// Install (or keep) the accelerated runtime and load it: the one the app bundles, or (FD-60)
/// the pack the person downloaded for this computer's device. `Ok(None)` when there is neither.
/// Errors are reasons the processor is used instead, never fatal to the worker.
fn install_accelerated(
    bundle: &Path,
    data: &Path,
    cpu_release: &str,
    cpu_epoch: u64,
    probe: &dyn Probe,
) -> Result<Option<Lane>, String> {
    let with = Installer {
        eligible: &|provider| {
            device_eligible(
                provider,
                std::env::consts::OS,
                std::env::consts::ARCH,
                probe,
            )
        },
        outdated: &|provider| driver_outdated(provider, std::env::consts::OS, probe),
        store: &|path| crate::release_policy::open_runtime_store(path),
    };
    match std::fs::symlink_metadata(bundle.join(ACCELERATED_MANIFEST)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match crate::accelerated_pack::installable(bundle, data, probe) {
                Some(directory) => {
                    install_downloaded(&directory, data, cpu_release, cpu_epoch, &with).map(Some)
                }
                None => Ok(None),
            }
        }
        Err(_) => Err("runtime_store_read_failed".into()),
        Ok(_) => install_from(bundle, data, ACCELERATED_STORE, cpu_release, None, &with).map(Some),
    }
}

/// Install the downloaded Pro GPU pack for the worker, if there is one. Its unpacked files stay
/// where they are, because `render_worker` runs from them; the store links the same files.
fn install_pro_gpu(
    bundle: &Path,
    data: &Path,
    cpu_release: &str,
    cpu_epoch: u64,
    probe: &dyn Probe,
) -> Result<Option<Lane>, String> {
    let Some(directory) = crate::accelerated_pack::pro_gpu_installable(bundle, data, probe) else {
        return Ok(None);
    };
    let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
    let with = Installer {
        eligible: &|provider| device_eligible(provider, os, arch, probe),
        outdated: &|provider| driver_outdated(provider, os, probe),
        store: &|path| crate::release_policy::open_runtime_store(path),
    };
    let lane = install_from(
        &directory,
        data,
        PRO_GPU_STORE,
        cpu_release,
        Some(cpu_epoch),
        &with,
    )?;
    // The server approves none of its models one by one, so it runs with direct starts or not at all.
    match lane.installed.supports_direct_mode() {
        true => Ok(Some(lane)),
        false => Err("runtime_manifest_incompatible".into()),
    }
}

/// Install the pack unpacked in `directory` at the processor runtime's epoch. Once the store
/// holds it the unpacked payload is released. A failure that says the pack can never be
/// installed here discards it with its reason, so it is not tried again at every start and the
/// person can download it again; any other failure leaves it for the next start.
pub(crate) fn install_downloaded(
    directory: &Path,
    data: &Path,
    cpu_release: &str,
    cpu_epoch: u64,
    with: &Installer,
) -> Result<Lane, String> {
    match install_from(
        directory,
        data,
        ACCELERATED_STORE,
        cpu_release,
        Some(cpu_epoch),
        with,
    ) {
        Ok(lane) => {
            crate::accelerated_pack::installed(directory);
            Ok(lane)
        }
        Err(code) => {
            if crate::accelerated_pack::install_failure_is_final(&code) {
                crate::accelerated_pack::discard(data, directory, &code);
            }
            Err(code)
        }
    }
}

/// `source` holds the signed accelerated manifest and its payload. `downloaded` is the processor
/// runtime's epoch when `source` is a downloaded pack rather than the app's own bundle.
fn install_from(
    source: &Path,
    data: &Path,
    store: &str,
    cpu_release: &str,
    downloaded: Option<u64>,
    with: &Installer,
) -> Result<Lane, String> {
    let manifest = read_bounded(&source.join(ACCELERATED_MANIFEST), 8 * 1024 * 1024)?;
    // Read before trust only to skip a runtime this computer has no device for; the store
    // verifies the signature and every byte before anything runs.
    let provider = serde_json::from_slice::<serde_json::Value>(&manifest)
        .ok()
        .and_then(|value| value.get("provider")?.as_str().map(str::to_owned))
        .ok_or("runtime_manifest_invalid")?;
    if provider == CPU || !(with.eligible)(&provider) {
        return Err("provider_device_ineligible".into());
    }
    // FD-63: a driver known to be too old is said so, instead of a check that cannot pass.
    if (with.outdated)(&provider) {
        return Err("provider_driver_outdated".into());
    }
    if let Some(cpu_epoch) = downloaded {
        crate::accelerated_pack::epoch_admissible(&manifest, cpu_epoch)?;
    }
    let store = (with.store)(&data.join(store))?;
    // A stale release (older epoch than the processor runtime) cannot load; the bundle replaces it.
    let loaded = store.load_active_fast();
    let unreadable = loaded.as_ref().err().cloned();
    let active = loaded.ok().flatten();
    let install = active.as_ref().is_none_or(|active| {
        crate::worker_setup::bundle_supersedes(active.manifest_sha256(), active.epoch(), &manifest)
    });
    // A downloaded pack's unpacked files are removed once the store holds it. If the store
    // cannot be read now, that decides nothing about the pack; if it no longer holds it, the
    // pack has to be downloaded again.
    if install && downloaded.is_some() && std::fs::symlink_metadata(source.join("payload")).is_err()
    {
        return Err(unreadable.unwrap_or_else(|| "accelerated_pack_missing".into()));
    }
    let installed = match active {
        Some(active) if !install => active,
        active => {
            // Release the shared lease first: activation takes the store's exclusive lock.
            drop(active);
            let signature: [u8; 64] = read_bounded(&source.join(ACCELERATED_SIGNATURE), 64)?
                .try_into()
                .map_err(|_| "runtime_signature_invalid")?;
            // A bundled pack shares its files with the processor runtime of the same pack. A
            // downloaded one is linked from where it was unpacked instead of stored twice.
            let shared = match downloaded {
                Some(_) => source.join("payload"),
                None => (with.store)(&data.join("runtimes"))?.release_payload(cpu_release),
            };
            store.install_and_activate_sharing(
                &source.join("payload"),
                &manifest,
                &signature,
                Some(&shared),
            )?;
            store
                .load_active_fast()?
                .ok_or("runtime_activation_failed")?
        }
    };
    if installed.provider() != provider {
        return Err("runtime_manifest_incompatible".into());
    }
    let attestation = store.attestation_fast(&installed)?;
    Ok(Lane {
        installed,
        attestation,
    })
}

/// Whether llama.cpp's Vulkan runs on a graphics processor this app knows the memory of. The
/// runtime gives it no way to be told which card to use: it takes every card there is, and the
/// processor, silently, when it finds none. So: one card with known memory, or built-in graphics
/// and no card, and that maker's Vulkan driver installed.
// ponytail: two cards stay on the processor until the runtime passes GGML_VK_VISIBLE_DEVICES on
pub(crate) fn vulkan_usable(
    hardware: &crate::hardware_profile::DesktopHardwareProfile,
    os: &str,
    probe: &dyn Probe,
) -> bool {
    use crate::hardware_profile::DesktopGpuVendor::{Amd, Intel, Nvidia};
    let cards: Vec<_> = hardware.cards().collect();
    let used = match cards[..] {
        [] => hardware.gpus.iter().collect(),
        [card] if card.vram_bytes.is_some() => cards,
        _ => return false,
    };
    match os {
        // Comes with every graphics driver that has Vulkan.
        "windows" => {
            !used.is_empty()
                && probe
                    .variable("SystemRoot")
                    .is_some_and(|root| probe.exists(&format!("{root}\\System32\\vulkan-1.dll")))
        }
        "linux" => [
            "/etc/vulkan/icd.d",
            "/usr/share/vulkan/icd.d",
            "/usr/local/share/vulkan/icd.d",
        ]
        .iter()
        .flat_map(|directory| probe.list(directory))
        .any(|driver| {
            used.iter().any(|gpu| match gpu.vendor {
                Intel => driver.starts_with("intel_"),
                Nvidia => driver.starts_with("nvidia_"),
                Amd => driver.starts_with("radeon_") || driver.starts_with("amd_"),
                _ => false,
            })
        }),
        _ => false,
    }
}

/// What the server offers one provider: a profile group per workload it can run, what it says of
/// every workload, and how many tasks of each it lets this computer run at once.
pub(crate) struct Offered {
    /// The provider of the runtime this is about.
    provider: String,
    groups: Vec<Vec<ApprovedProfile>>,
    pub rows: Vec<crate::worker_setup::WorkloadStatus>,
    pub limits: BTreeMap<String, u32>,
}
impl Offered {
    fn read(inventory: &serde_json::Value, source: &str, provider: &str) -> Result<Self, String> {
        let (groups, rows) = crate::worker_setup::inventory_profiles(inventory, source, provider)?;
        let limits = crate::worker_setup::inventory_concurrency(inventory);
        Ok(Self {
            provider: provider.to_owned(),
            groups,
            rows,
            limits,
        })
    }
    #[cfg(test)]
    pub(crate) fn sample(
        provider: &str,
        rows: Vec<crate::worker_setup::WorkloadStatus>,
        limits: BTreeMap<String, u32>,
    ) -> Self {
        Self {
            provider: provider.into(),
            groups: Vec::new(),
            rows,
            limits,
        }
    }
    /// Whether this is the answer about `provider`'s models: the runtime's own, or those of the
    /// llama.cpp it carries.
    pub(crate) fn is_about(&self, provider: &str) -> bool {
        self.provider == provider
            || crate::native_runtime::llama_provider(&self.provider) == Some(provider)
    }
    /// Add the llama.cpp models offered to the same runtime under their own provider's name, in
    /// the order the server lists its workloads.
    fn add_llama(&mut self, llama: Self) {
        for group in llama.groups {
            let workload = workload_of(&group).to_owned();
            if group.iter().any(|item| item.engine() != Some("qwen-gguf"))
                || self.groups.iter().any(|own| workload_of(own) == workload)
            {
                continue;
            }
            if let Some(limit) = llama.limits.get(&workload) {
                self.limits.insert(workload.clone(), *limit);
            }
            for row in &llama.rows {
                if crate::worker_setup::key_workload(&row.workload) == workload {
                    self.rows
                        .iter_mut()
                        .filter(|own| own.workload == row.workload)
                        .for_each(|own| *own = row.clone());
                }
            }
            self.groups.push(group);
        }
        let place = |group: &Vec<ApprovedProfile>| {
            self.rows.iter().position(|row| {
                crate::worker_setup::key_workload(&row.workload) == workload_of(group)
            })
        };
        self.groups.sort_by_key(place);
    }
}

/// Open the Pro GPU pack (if this computer has one) and ask the server what it offers it.
async fn open_pro_gpu(
    paths: &crate::worker_setup::SetupPaths,
    cpu: &InstalledRuntime,
    worker: &WorkerTransport,
) -> Result<Option<(Lane, Offer, Offered)>, String> {
    let (bundle, data) = (paths.bundle.clone(), paths.data.clone());
    let (release, epoch) = (cpu.manifest_sha256().to_owned(), cpu.epoch());
    let opened = tauri::async_runtime::spawn_blocking(move || {
        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        let lane = install_pro_gpu(&bundle, &data, &release, epoch, &Host)?;
        Ok::<_, String>(lane.map(|lane| {
            let context = crate::hardware_profile::HardwareContext {
                installed_engines: vec![lane.installed.provider().to_owned()],
                pro_gpu_pack: Some(crate::accelerated_pack::pro_gpu_status(
                    &bundle, &data, os, arch, &Host,
                )),
                runtime_epoch: u32::try_from(lane.installed.epoch()).ok(),
                catalogue_epoch: None,
                workload_rates: Default::default(),
            };
            let device = device_identity(lane.installed.provider(), os, &Host);
            (lane, device, crate::hardware_profile::probe_live(context))
        }))
    })
    .await
    .unwrap_or_else(|_| Err("runtime_preparation_failed".into()));
    let (lane, device, hardware) = match opened {
        Ok(Some(opened)) => opened,
        Ok(None) => return Ok(None),
        Err(code) => {
            eprintln!("worker_pro_gpu_unavailable: {code}");
            return Ok(None);
        }
    };
    let (source, provider) = (
        lane.installed.source_revision().to_owned(),
        lane.installed.provider().to_owned(),
    );
    let answer = worker
        .model_inventory_v3(&source, &provider, Some(&hardware))
        .await
        .and_then(|inventory| Offered::read(&inventory, &source, &provider));
    let mut offered = match answer {
        Ok(offered) => offered,
        Err(code) => {
            let code = inventory_failure(code)?;
            eprintln!("worker_pro_gpu_offer_unavailable: {code}");
            return Ok(None);
        }
    };
    let offer = Offer {
        provider,
        manifest_sha256: lane.installed.manifest_sha256().into(),
        device,
        groups: std::mem::take(&mut offered.groups),
    };
    Ok(Some((lane, offer, offered)))
}

/// Models by key, each with the specification its runtime is started with.
type DirectModels = Vec<(String, Vec<u8>)>;

/// Everything `open` found: the graphics runtimes, the plan, and what the server said of each
/// graphics runtime's workloads.
pub(crate) type Opened = (Option<Lane>, Option<Lane>, Plan, Vec<Offered>);

/// Open the graphics runtimes this computer has beside the processor one and plan what each runs.
pub(crate) async fn open(
    paths: &crate::worker_setup::SetupPaths,
    cpu: &InstalledRuntime,
    worker: &WorkerTransport,
    cpu_groups: Vec<Vec<ApprovedProfile>>,
) -> Result<Opened, String> {
    let (accelerated, mut plan, offered) = open_accelerated(paths, cpu, worker, cpu_groups).await?;
    let mut offered: Vec<_> = offered.into_iter().collect();
    let mut pro_gpu = None;
    if let Some((lane, offer, answer)) = open_pro_gpu(paths, cpu, worker).await? {
        plan = plan.with_pro_gpu(offer);
        offered.push(answer);
        pro_gpu = Some(lane);
    }
    Ok((accelerated, pro_gpu, plan, offered))
}

/// Open the accelerated runtime (if the app ships one this computer can use), ask the server
/// which workloads it offers that provider, and plan each workload's provider.
async fn open_accelerated(
    paths: &crate::worker_setup::SetupPaths,
    cpu: &InstalledRuntime,
    worker: &WorkerTransport,
    cpu_groups: Vec<Vec<ApprovedProfile>>,
) -> Result<(Option<Lane>, Plan, Option<Offered>), String> {
    let (bundle, data, release, epoch) = (
        paths.bundle.clone(),
        paths.data.clone(),
        cpu.manifest_sha256().to_owned(),
        cpu.epoch(),
    );
    let opened = tauri::async_runtime::spawn_blocking(move || {
        install_accelerated(&bundle, &data, &release, epoch, &Host).map(|lane| {
            lane.map(|lane| {
                let device =
                    device_identity(lane.installed.provider(), std::env::consts::OS, &Host);
                let pro_gpu_status = crate::accelerated_pack::pro_gpu_status(
                    &bundle,
                    &data,
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    &Host,
                );
                let hardware =
                    crate::hardware_profile::probe_live(crate::hardware_profile::HardwareContext {
                        installed_engines: vec![lane.installed.provider().to_owned()],
                        pro_gpu_pack: Some(pro_gpu_status),
                        runtime_epoch: u32::try_from(lane.installed.epoch()).ok(),
                        catalogue_epoch: None,
                        workload_rates: Default::default(),
                    });
                // A runtime from before direct starts checks its models by its own name only.
                let llama = crate::native_runtime::llama_provider(lane.installed.provider())
                    .filter(|provider| {
                        lane.installed.supports_direct_mode()
                            && (*provider != "VulkanExecutionProvider"
                                || vulkan_usable(&hardware, std::env::consts::OS, &Host))
                    });
                (lane, device, hardware, llama)
            })
        })
    })
    .await
    .unwrap_or_else(|_| Err("runtime_preparation_failed".into()));
    let offered = match opened {
        Ok(Some((lane, device, hardware, llama))) => {
            let source = lane.installed.source_revision().to_owned();
            let ask = |provider: String| {
                let (source, hardware) = (&source, &hardware);
                async move {
                    let inventory = worker
                        .model_inventory_v3(source, &provider, Some(hardware))
                        .await?;
                    Offered::read(&inventory, source, &provider)
                }
            };
            match ask(lane.installed.provider().to_owned()).await {
                Ok(mut offered) => {
                    if let Some(provider) = llama {
                        match ask(provider.to_owned()).await {
                            Ok(models) => offered.add_llama(models),
                            // A server that does not know this provider: those models run on
                            // the processor, as they did.
                            Err(code) => {
                                let code = inventory_failure(code)?;
                                eprintln!("worker_llama_offer_unavailable: {provider} {code}");
                            }
                        }
                    }
                    Ok(Some((lane, device, offered)))
                }
                Err(code) => Err(inventory_failure(code)?),
            }
        }
        Ok(None) => Ok(None),
        Err(code) => Err(code),
    };
    let failures = paths.data.join(REMEMBERED);
    Ok(match offered {
        Ok(Some((lane, device, mut offered))) => {
            let offer = Offer {
                provider: lane.installed.provider().into(),
                manifest_sha256: lane.installed.manifest_sha256().into(),
                device,
                groups: std::mem::take(&mut offered.groups),
            };
            (
                Some(lane),
                Plan::new(cpu_groups, Some(offer), None, &failures),
                Some(offered),
            )
        }
        Ok(None) => (None, Plan::new(cpu_groups, None, None, &failures), None),
        Err(code) => (
            None,
            Plan::new(cpu_groups, None, Some(code), &failures),
            None,
        ),
    })
}

/// After a successful qualification: reclaim accelerated runtime packs that can never run again.
pub(crate) fn reclaim_superseded(data: &Path, bundle: &Path, active: &str) {
    if let Ok(store) = crate::release_policy::open_runtime_store(&data.join(ACCELERATED_STORE)) {
        let rollback = crate::release_policy::bundled_release(bundle, ACCELERATED_MANIFEST);
        let _ = store.prune(active, rollback.as_deref());
    }
}
/// The same for the Pro GPU pack, which the app itself never carries.
pub(crate) fn reclaim_superseded_pro_gpu(data: &Path, active: &str) {
    if let Ok(store) = crate::release_policy::open_runtime_store(&data.join(PRO_GPU_STORE)) {
        let _ = store.prune(active, None);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    const COREML: &str = "CoreMLExecutionProvider";
    const CUDA: &str = "CUDAExecutionProvider";
    const OPENVINO: &str = "OpenVINOExecutionProvider";
    const SOURCE: &str = "f2c451a6bf71ca3f3aec986e07f0852937268e2f";

    #[derive(Default)]
    struct Fixture {
        files: BTreeMap<String, String>,
        variables: BTreeMap<String, String>,
        adapters: Vec<(String, String)>,
    }
    impl Fixture {
        fn adapter(mut self, hardware: &str, driver: &str) -> Self {
            self.adapters.push((hardware.into(), driver.into()));
            self
        }
        fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(path.into(), text.into());
            self
        }
    }
    impl Probe for Fixture {
        fn exists(&self, path: &str) -> bool {
            self.files.contains_key(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }
        fn list(&self, directory: &str) -> Vec<String> {
            let prefix = format!("{directory}/");
            self.files
                .keys()
                .filter_map(|path| path.strip_prefix(&prefix)?.split('/').next())
                .map(str::to_owned)
                .collect()
        }
        fn variable(&self, name: &str) -> Option<String> {
            self.variables.get(name).cloned()
        }
        fn adapters(&self) -> Vec<(String, String)> {
            self.adapters.clone()
        }
    }
    const INTEL_ARC: &str = "pci\\ven_8086&dev_56a0";
    const NVIDIA_CARD: &str = "pci\\ven_10de&dev_2684";

    #[test]
    fn a_provider_is_eligible_only_where_its_device_is_present() {
        let none = Fixture::default();
        assert!(device_eligible(COREML, "macos", "aarch64", &none));
        for (provider, os, arch) in [
            (COREML, "macos", "x86_64"),
            (COREML, "linux", "aarch64"),
            (CUDA, "macos", "aarch64"),
            (CUDA, "linux", "aarch64"),
            (CUDA, "linux", "x86_64"),
            (CUDA, "windows", "x86_64"),
            (OPENVINO, "linux", "x86_64"),
            (OPENVINO, "windows", "x86_64"),
            (CPU, "linux", "x86_64"),
            ("MIGraphXExecutionProvider", "linux", "x86_64"),
        ] {
            assert!(
                !device_eligible(provider, os, arch, &none),
                "{provider} {os}"
            );
        }
        let nvidia = Fixture::default().file("/proc/driver/nvidia/version", "NVRM version");
        assert!(device_eligible(CUDA, "linux", "x86_64", &nvidia));
        assert!(!device_eligible(OPENVINO, "linux", "x86_64", &nvidia));
        let mut windows = Fixture::default().file("C:\\Windows\\System32\\nvcuda.dll", "");
        assert!(!device_eligible(CUDA, "windows", "x86_64", &windows));
        windows
            .variables
            .insert("SystemRoot".into(), "C:\\Windows".into());
        assert!(device_eligible(CUDA, "windows", "x86_64", &windows));
        let intel = Fixture::default()
            .file("/sys/class/drm/card0/device/vendor", "0x10de\n")
            .file("/sys/class/drm/card1/device/vendor", "0x8086\n")
            .file("/sys/class/drm/card1-DP-1/status", "connected");
        assert!(device_eligible(OPENVINO, "linux", "x86_64", &intel));
        assert!(!device_eligible(CUDA, "linux", "x86_64", &intel));
        let amd = Fixture::default().file("/sys/class/drm/card0/device/vendor", "0x1002\n");
        assert!(!device_eligible(OPENVINO, "linux", "x86_64", &amd));
    }

    #[test]
    fn an_nvidia_driver_too_old_for_cuda_12_is_known_only_from_a_version_that_is_understood() {
        assert_eq!(nvidia_driver("32.0.15.6094"), Some((560, 94)));
        assert_eq!(nvidia_driver("31.0.15.2756"), Some((527, 56)));
        assert_eq!(nvidia_driver("27.21.14.5671"), Some((456, 71)));
        assert_eq!(nvidia_driver("30.0.14.9649"), Some((496, 49)));
        for unknown in [
            "",
            "560.94",
            "32.0.15",
            "32.0.15.x",
            "32.0.15.60941",
            "10.0.1.2.3",
        ] {
            assert_eq!(nvidia_driver(unknown), None, "{unknown}");
        }
        let outdated = |fixture: &Fixture| driver_outdated(CUDA, "windows", fixture);
        // The first driver for CUDA 12.0 and anything newer pass; the one before does not.
        assert!(!outdated(
            &Fixture::default().adapter(NVIDIA_CARD, "31.0.15.2741")
        ));
        assert!(!outdated(
            &Fixture::default().adapter(NVIDIA_CARD, "32.0.15.6094")
        ));
        assert!(outdated(
            &Fixture::default().adapter(NVIDIA_CARD, "31.0.15.2740")
        ));
        assert!(outdated(
            &Fixture::default().adapter(NVIDIA_CARD, "27.21.14.5671")
        ));
        // Unknown never refuses: no NVIDIA adapter listed, or a version in another form.
        assert!(!outdated(&Fixture::default()));
        assert!(!outdated(
            &Fixture::default().adapter(INTEL_ARC, "27.21.14.5671")
        ));
        assert!(!outdated(&Fixture::default().adapter(NVIDIA_CARD, "")));
        assert!(!outdated(
            &Fixture::default()
                .adapter(NVIDIA_CARD, "27.21.14.5671")
                .adapter(NVIDIA_CARD, "unknown")
        ));
        // A second card with a driver that is new enough is enough.
        assert!(!outdated(
            &Fixture::default()
                .adapter(NVIDIA_CARD, "27.21.14.5671")
                .adapter("pci\\ven_10de&dev_1c82", "32.0.15.6094")
        ));
        // Only CUDA / ProGpuCuda on Windows is judged this way.
        let old = Fixture::default().adapter(NVIDIA_CARD, "27.21.14.5671");
        assert!(driver_outdated("ProGpuCuda", "windows", &old));
        assert!(!driver_outdated("ProGpuCuda", "linux", &old));
        assert!(!driver_outdated(CUDA, "linux", &old));
        assert!(!driver_outdated(OPENVINO, "windows", &old));

        // Linux Vulkan identity includes NVIDIA driver version when NVIDIA contributes.
        let vk_v1 = Fixture::default()
            .file(
                "/proc/driver/nvidia/gpus/0000:01:00.0/information",
                "Model: NVIDIA RTX\n",
            )
            .file("/proc/sys/kernel/osrelease", "6.8.0-generic\n")
            .file("/proc/driver/nvidia/version", "NVRM 560.35.03\n");
        let vk_v2 = Fixture::default()
            .file(
                "/proc/driver/nvidia/gpus/0000:01:00.0/information",
                "Model: NVIDIA RTX\n",
            )
            .file("/proc/sys/kernel/osrelease", "6.8.0-generic\n")
            .file("/proc/driver/nvidia/version", "NVRM 565.57.01\n");
        assert_ne!(
            device_identity("VulkanExecutionProvider", "linux", &vk_v1),
            device_identity("VulkanExecutionProvider", "linux", &vk_v2)
        );
    }

    #[test]
    fn openvino_is_eligible_on_windows_with_an_intel_adapter_and_its_driver() {
        // An NVIDIA card, and an Intel one Windows drives with its basic display driver (no
        // Intel graphics driver, so it is not listed under the Intel hardware id).
        let other = Fixture::default()
            .adapter(NVIDIA_CARD, "32.0.15.6094")
            .adapter("pci\\cc_0300", "10.0.26100.1");
        assert!(!device_eligible(OPENVINO, "windows", "x86_64", &other));
        let intel = other.adapter(INTEL_ARC, "32.0.101.6078");
        assert!(device_eligible(OPENVINO, "windows", "x86_64", &intel));
        // Integrated graphics count the same; the vendor must be the whole field.
        let integrated = Fixture::default().adapter("pci\\ven_8086&dev_a7a0&subsys_0b1a1028", "");
        assert!(device_eligible(OPENVINO, "windows", "x86_64", &integrated));
        let lookalike = Fixture::default().adapter("pci\\ven_80860&dev_a7a0", "1");
        assert!(!device_eligible(OPENVINO, "windows", "x86_64", &lookalike));
        // Only where the app ships that runtime, and never for another provider or system.
        assert!(!device_eligible(OPENVINO, "windows", "aarch64", &intel));
        assert!(!device_eligible(OPENVINO, "linux", "x86_64", &intel));
        assert!(!device_eligible(CUDA, "windows", "x86_64", &intel));
        // The app targets what the runtime packs are built for.
        let profiles: serde_json::Value =
            serde_json::from_str(include_str!("../../runtime/profiles.json")).unwrap();
        let targets = profiles["profiles"]["openvino-ort"]["targets"]
            .as_array()
            .unwrap();
        assert!(targets.iter().any(|target| target == "windows-x86_64"));
    }

    #[test]
    fn the_device_identity_follows_the_card_and_its_driver_on_every_system() {
        let identity = |provider: &str, os: &str, probe: &Fixture| {
            let value = device_identity(provider, os, probe);
            assert!(value.is_empty() || value.len() == 64, "{value}");
            value
        };
        // Nothing to read: no identity, on every system.
        let none = Fixture::default();
        for (provider, os) in [
            (COREML, "macos"),
            (CUDA, "linux"),
            (CUDA, "windows"),
            (OPENVINO, "linux"),
            (OPENVINO, "windows"),
            (CPU, "linux"),
        ] {
            assert_eq!(identity(provider, os, &none), "", "{provider} {os}");
        }
        // Windows: the adapter of the provider's vendor and its driver version.
        let windows = |driver: &str| {
            Fixture::default()
                .adapter(NVIDIA_CARD, driver)
                .adapter(INTEL_ARC, "32.0.101.6078")
        };
        let before = identity(CUDA, "windows", &windows("31.0.15.3623"));
        assert!(!before.is_empty());
        assert_eq!(before, identity(CUDA, "windows", &windows("31.0.15.3623")));
        assert_ne!(before, identity(CUDA, "windows", &windows("32.0.15.6094")));
        // Another vendor's driver update is not this provider's.
        assert_eq!(
            identity(OPENVINO, "windows", &windows("31.0.15.3623")),
            identity(OPENVINO, "windows", &windows("32.0.15.6094"))
        );
        let swapped = Fixture::default().adapter("pci\\ven_10de&dev_2204", "31.0.15.3623");
        assert_ne!(before, identity(CUDA, "windows", &swapped));
        // Linux CUDA: the loaded driver's version and each card's model.
        let linux = |version: &str, model: &str| {
            Fixture::default()
                .file("/proc/driver/nvidia/version", version)
                .file(
                    "/proc/driver/nvidia/gpus/0000:01:00.0/information",
                    &format!("Model: \t\t {model}\nIRQ:   \t\t 131\n"),
                )
        };
        let old = identity(CUDA, "linux", &linux("NVRM version: 535.54", "RTX 3080"));
        assert!(!old.is_empty());
        assert_ne!(
            old,
            identity(CUDA, "linux", &linux("NVRM version: 570.86", "RTX 3080"))
        );
        assert_ne!(
            old,
            identity(CUDA, "linux", &linux("NVRM version: 535.54", "RTX 4090"))
        );
        // Linux OpenVINO: the Intel card and the kernel that carries its driver.
        let intel = |device: &str, kernel: &str| {
            Fixture::default()
                .file("/sys/class/drm/card0/device/vendor", "0x8086\n")
                .file("/sys/class/drm/card0/device/device", device)
                .file("/proc/sys/kernel/osrelease", kernel)
        };
        let first = identity(OPENVINO, "linux", &intel("0x56a0\n", "6.8.0-45\n"));
        assert!(!first.is_empty());
        assert_ne!(
            first,
            identity(OPENVINO, "linux", &intel("0x56a0\n", "6.11.0-9\n"))
        );
        assert_ne!(
            first,
            identity(OPENVINO, "linux", &intel("0xa7a0\n", "6.8.0-45\n"))
        );
        // macOS: the system version and build.
        let mac = |build: &str| {
            Fixture::default().file("/System/Library/CoreServices/SystemVersion.plist", build)
        };
        assert_ne!(
            identity(COREML, "macos", &mac("15.6 24G84")),
            identity(COREML, "macos", &mac("15.7 24G222"))
        );
        // This computer answers without failing, whatever it has.
        identity(COREML, std::env::consts::OS, &Fixture::default());
        let _ = device_identity(CUDA, std::env::consts::OS, &Host);
        assert!(Host.adapters().len() <= 64);
    }

    #[test]
    fn a_remembered_failure_is_retried_after_a_driver_update_a_passing_cause_or_retry_setup() {
        let root = directory();
        let manifest = "a".repeat(64);
        let fallen = |plan: &Plan| chosen(plan)[2].clone();
        // A qualification failure with the old driver is remembered for that driver...
        let mut old = plan_on(&root, &manifest, "driver-1");
        assert!(old.demote("face", "runtime_qualification_failed", true));
        assert_eq!(
            fallen(&plan_on(&root, &manifest, "driver-1")),
            row("face", CPU, Some("runtime_qualification_failed"))
        );
        // ...and the provider is tried again once the driver or the card is another.
        let mut updated = plan_on(&root, &manifest, "driver-2");
        assert_eq!(fallen(&updated), row("face", COREML, None));
        assert!(updated.unmeasured("face"));
        // What the new driver does is what is remembered from then on.
        assert!(!updated.measured("face", Some(20.0), Some(28.0)));
        assert!(!plan_on(&root, &manifest, "driver-2").unmeasured("face"));
        assert!(plan_on(&root, &manifest, "driver-1").unmeasured("face"));
        // A record saved before results named their device says nothing about this one.
        let record = root.join("provider-failures.json");
        std::fs::write(
            &record,
            format!(r#"{{"schemaVersion":1,"runtime":"{manifest}","failures":{{"face":"runtime_qualification_failed"}}}}"#),
        )
        .unwrap();
        assert_eq!(
            fallen(&plan_on(&root, &manifest, "driver-2")),
            row("face", COREML, None)
        );

        // A process that missed its readiness deadline moves its workloads to the processor for
        // this run, without a retry loop, and is tried again at the next start.
        for code in ["worker_execution_deadline", "runtime_not_ready"] {
            assert!(passing(code));
            let mut busy = plan_on(&root, &manifest, "driver-2");
            assert!(busy.demote_runtime(&manifest, code), "{code}");
            assert!(!busy.demote_runtime(&manifest, code), "{code}");
            assert_eq!(fallen(&busy), row("face", CPU, Some(code)));
            assert_eq!(
                fallen(&plan_on(&root, &manifest, "driver-2")),
                row("face", COREML, None),
                "{code}"
            );
        }
        // A provider that fails its check is remembered; a process that died is not a verdict.
        assert!(!passing("runtime_output_mismatch") && !crashed("runtime_output_mismatch"));
        assert!(crashed("runtime_process_stopped") && crashed("runtime_prediction_interrupted"));
        // Memory another program held, or a check that ran out of time, says nothing lasting.
        assert!(passing("runtime_out_of_memory") && passing("runtime_qualification_timeout"));

        // The runtime crashed out: the processor has its work, with the reason, for half an
        // hour, in every plan made while this app runs. Nothing is written to disk, so the
        // app's next start tries the provider at once.
        let rest = |root: &Path| {
            let rests = RESTS.lock().unwrap();
            rests.get(&root.join(REMEMBERED)).map(|rest| rest.wait)
        };
        let end_rest = |root: &Path| {
            let mut rests = RESTS.lock().unwrap();
            rests.get_mut(&root.join(REMEMBERED)).unwrap().until = std::time::Instant::now();
        };
        let before = std::fs::read(&record).ok();
        let mut crashing = plan_on(&root, &manifest, "driver-2");
        assert_eq!(crashing.rest_ends(), None);
        assert!(crashing.accelerates(&manifest) && !crashing.accelerates(&"c".repeat(64)));
        assert!(crashing.demote_runtime(&manifest, "runtime_process_stopped"));
        assert!(!crashing.accelerates(&manifest));
        assert_eq!(std::fs::read(&record).ok(), before);
        assert_eq!(rest(&root), Some(FIRST_REST));
        let resting = plan_on(&root, &manifest, "driver-2");
        assert_eq!(
            fallen(&resting),
            row("face", CPU, Some("runtime_process_stopped"))
        );
        assert!(resting
            .rest_ends()
            .is_some_and(|at| at > std::time::Instant::now()));
        // Resting says nothing about recovery, and another device is not resting.
        resting.recovered();
        assert_eq!(rest(&root), Some(FIRST_REST));
        assert_eq!(
            fallen(&plan_on(&root, &manifest, "driver-3")),
            row("face", COREML, None)
        );
        // Another device working well does not end this one's rest.
        plan_on(&root, &manifest, "driver-3").recovered();
        assert_eq!(rest(&root), Some(FIRST_REST));
        // Its crashes in a row are kept for it while the app runs, across plans, and are
        // not another device's; Retry Setup forgets them (below).
        resting.set_crash_record((2, 0));
        assert_eq!(plan_on(&root, &manifest, "driver-2").crash_record(), (2, 0));
        assert_eq!(plan_on(&root, &manifest, "driver-3").crash_record(), (0, 0));
        plan_on(&root, &manifest, "driver-3").set_crash_record((0, 0));
        assert_eq!(resting.crash_record(), (2, 0));
        // Its own tasks finished in a row are kept just the same.
        resting.set_crash_record((0, 49));
        assert_eq!(
            plan_on(&root, &manifest, "driver-2").crash_record(),
            (0, 49)
        );
        resting.set_crash_record((0, 0));
        assert_eq!(resting.crash_record(), (0, 0));
        resting.set_crash_record((1, 0));
        // The rest is over: the provider is chosen again, by itself.
        end_rest(&root);
        let mut again = plan_on(&root, &manifest, "driver-2");
        assert_eq!(fallen(&again), row("face", COREML, None));
        assert_eq!(again.rest_ends(), None);
        // It crashes out again without a good run in between: twice as long, up to the most.
        assert!(again.demote_runtime(&manifest, "runtime_prediction_interrupted"));
        assert_eq!(rest(&root), Some(FIRST_REST * 2));
        for _ in 0..8 {
            end_rest(&root);
            let mut next = plan_on(&root, &manifest, "driver-2");
            assert!(next.demote_runtime(&manifest, "runtime_process_stopped"));
        }
        assert_eq!(rest(&root), Some(MOST_REST));
        // A good run after a rest: the next rest starts from the shortest again.
        end_rest(&root);
        let mut well = plan_on(&root, &manifest, "driver-2");
        well.recovered();
        assert_eq!(rest(&root), None);
        assert!(well.demote_runtime(&manifest, "runtime_process_stopped"));
        assert_eq!(rest(&root), Some(FIRST_REST));

        // Retry Setup forgets it: the provider is tried and measured again.
        forget(&root);
        assert!(!record.exists());
        let retried = plan_on(&root, &manifest, "driver-2");
        assert_eq!(retried.crash_record(), (0, 0));
        assert_eq!(fallen(&retried), row("face", COREML, None));
        assert!(retried.unmeasured("face") && retried.unmeasured("clip"));
        // Nothing to forget is not an error.
        forget(&root);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_model_that_crashes_the_graphics_runtime_as_it_starts_rests_alone() {
        let (root, manifest) = (directory(), "a".repeat(64));
        let wait = || RESTS.lock().unwrap()[&root.join(REMEMBERED)].wait;
        let face = vec![("face".to_owned(), "runtime_process_stopped".to_owned())];
        let mut first = plan(&root, &manifest);
        assert!(!first.demote_workloads(&"b".repeat(64), face.clone()));
        assert!(first.demote_workloads(&manifest, face.clone()));
        let kept = [
            row("clip", COREML, None),
            row("ocr", CPU, None),
            row("face", CPU, Some("runtime_process_stopped")),
        ];
        assert_eq!(chosen(&first), kept);
        assert!(first.accelerates(&manifest) && first.rest_ends().is_some());
        // The same in the setups that follow, until its rest is over.
        let mut next = plan(&root, &manifest);
        assert_eq!(chosen(&next), kept);
        // Another that crashes out meanwhile joins it: not a second crash of the same.
        assert!(next.demote_runtime(&manifest, "runtime_prediction_interrupted"));
        assert_eq!(wait(), FIRST_REST);
        assert_eq!(
            chosen(&plan(&root, &manifest)),
            [
                row("clip", CPU, Some("runtime_prediction_interrupted")),
                row("ocr", CPU, None),
                row("face", CPU, Some("runtime_process_stopped")),
            ]
        );
        // Tried again after the rest, it crashes again: it alone, for twice as long.
        end_rest(&root);
        assert!(plan(&root, &manifest).demote_workloads(&manifest, face));
        assert_eq!(chosen(&plan(&root, &manifest)), kept);
        assert_eq!(wait(), FIRST_REST * 2);
        forget(&root);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_dropped_connection_while_asking_for_the_accelerated_offer_is_retried() {
        // What the worker reconnects after ends the preparation, so the offer is asked again.
        for code in [
            "worker_request_interrupted",
            "server_response_interrupted",
            "server_unreachable_or_certificate_invalid",
            "worker_session_renewal_required",
            "server_http_503",
        ] {
            assert!(crate::worker_setup::retryable(code), "{code}");
            assert_eq!(inventory_failure(code.into()), Err(code.to_owned()));
        }
        // An answer that will not change by asking again is why the processor is used.
        for code in [
            "worker_model_inventory_invalid",
            "server_http_400",
            "server_http_404",
        ] {
            assert_eq!(inventory_failure(code.into()), Ok(code.to_owned()));
        }
    }

    #[test]
    fn the_best_qualified_provider_is_chosen_and_the_processor_otherwise() {
        let cpu = || (CPU.to_string(), None);
        assert_eq!(
            select_provider(Some(COREML), true, None),
            (COREML.into(), None)
        );
        assert_eq!(select_provider(Some(CUDA), true, None), (CUDA.into(), None));
        // No accelerated runtime, or none offered for this workload: the processor, no fallback.
        assert_eq!(select_provider(None, true, None), cpu());
        assert_eq!(select_provider(None, false, Some("ignored")), cpu());
        assert_eq!(select_provider(Some(COREML), false, None), cpu());
        assert_eq!(select_provider(Some(CPU), true, None), cpu());
        // A remembered failure: the processor, with the reason for the status.
        assert_eq!(
            select_provider(Some(COREML), true, Some("runtime_qualification_failed")),
            (CPU.into(), Some("runtime_qualification_failed".into()))
        );
    }

    fn group(name: &str, provider: &str) -> Vec<ApprovedProfile> {
        let profiles = crate::model_catalogue::setup_profiles(name, SOURCE, provider).unwrap();
        assert!(!profiles.is_empty(), "{name} {provider}");
        profiles
    }
    #[test]
    fn a_crash_out_moves_the_work_and_rests_even_when_the_same_failures_ask_to_qualify_again() {
        use crate::worker_setup::{after_pool, AfterCrash, AfterPool};
        let (root, manifest) = (directory(), "a".repeat(64));
        let failing = Some(AfterCrash::Failing);
        let deadline = Some("worker_execution_deadline");
        // The third crash in a row, under a task dropped for its deadline, at the moment
        // three acknowledged failures of that model ask to qualify again.
        let mut plan = plan_on(&root, &manifest, "driver-7");
        assert_eq!(
            after_pool(&mut plan, failing, deadline, Some(&manifest), true),
            AfterPool::CrashedOut
        );
        assert!(plan.rest_ends().is_some() && !plan.accelerates(&manifest));
        // The plan made by the setup that follows keeps the processor, with the reason shown.
        let next = plan_on(&root, &manifest, "driver-7");
        assert!(next.rest_ends().is_some());
        assert!(next
            .providers()
            .iter()
            .any(|provider| provider.fallback.as_deref() == Some("runtime_process_stopped")));
        // Without a crash-out the wish to qualify again stands, and nothing rests.
        let other = directory();
        let mut plan = plan_on(&other, &manifest, "driver-7");
        for crash in [None, Some(AfterCrash::Again(2))] {
            assert_eq!(
                after_pool(&mut plan, crash, deadline, Some(&manifest), true),
                AfterPool::Requalify
            );
        }
        assert_eq!(
            after_pool(&mut plan, None, deadline, Some(&manifest), false),
            AfterPool::Carry
        );
        // A task handed back under a dead process is not a crash-out.
        assert_eq!(
            after_pool(
                &mut plan,
                failing,
                Some("worker_cancelled"),
                Some(&manifest),
                false
            ),
            AfterPool::Carry
        );
        assert!(plan.rest_ends().is_none() && plan.accelerates(&manifest));
        for root in [root, other] {
            forget(&root);
            let _ = std::fs::remove_dir_all(root);
        }
    }
    /// End the rest of the accelerated runtime remembered for this data directory now.
    pub(crate) fn end_rest(root: &Path) {
        let mut rests = RESTS.lock().unwrap();
        rests.get_mut(&root.join(REMEMBERED)).unwrap().until = std::time::Instant::now();
    }
    pub(crate) fn directory() -> PathBuf {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("frameleaf-providers-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        root
    }
    fn plan(root: &Path, manifest: &str) -> Plan {
        plan_on(root, manifest, "")
    }
    pub(crate) fn plan_on(root: &Path, manifest: &str, device: &str) -> Plan {
        Plan::new(
            vec![
                group("ViT-B-32__openai", CPU),
                group("PP-OCRv5_mobile", CPU),
                group("buffalo_s", CPU),
            ],
            Some(Offer {
                provider: COREML.into(),
                manifest_sha256: manifest.into(),
                device: device.into(),
                // The server offers CoreML for search and faces, not for text recognition.
                groups: vec![
                    group("ViT-B-32__openai", COREML),
                    group("buffalo_s", COREML),
                ],
            }),
            None,
            &root.join("provider-failures.json"),
        )
    }
    fn chosen(plan: &Plan) -> Vec<(String, String, Option<String>)> {
        let providers = plan.providers();
        // The groups handed to qualification are for exactly the providers reported.
        for (group, status) in plan.groups().iter().zip(&providers) {
            assert_eq!(workload_of(group), status.workload);
            assert!(group
                .iter()
                .all(|profile| profile.provider() == status.provider));
        }
        providers
            .into_iter()
            .map(|item| (item.workload, item.provider, item.fallback))
            .collect()
    }
    fn row(
        workload: &str,
        provider: &str,
        fallback: Option<&str>,
    ) -> (String, String, Option<String>) {
        (
            workload.into(),
            provider.into(),
            fallback.map(str::to_owned),
        )
    }

    /// A description model on llama.cpp for `provider`.
    fn description(provider: &str) -> Vec<ApprovedProfile> {
        let source = "64eae8b8b2d8ef62db65f75bcc863f36667dd598";
        crate::model_catalogue::setup_profiles("Qwen3.5-4B", source, CPU)
            .unwrap()
            .iter()
            .map(|profile| profile.twin(provider, 16 << 30))
            .collect()
    }

    #[test]
    fn a_model_the_processor_is_not_offered_runs_on_the_graphics_card_or_not_at_all() {
        const METAL: &str = "MetalExecutionProvider";
        let (root, manifest) = (directory(), "a".repeat(64));
        let offered = |groups| Offer {
            provider: COREML.into(),
            manifest_sha256: manifest.clone(),
            device: String::new(),
            groups,
        };
        let record = root.join(REMEMBERED);
        let mut plan = Plan::new(
            vec![
                group("ViT-B-32__openai", CPU),
                group("PP-OCRv5_mobile", CPU),
            ],
            Some(offered(vec![
                group("ViT-B-32__openai", COREML),
                description(METAL),
            ])),
            None,
            &record,
        );
        let running = |plan: &Plan| -> Vec<(String, String)> {
            plan.groups()
                .iter()
                .map(|group| (workload_of(group).into(), group[0].provider().into()))
                .collect()
        };
        let pair = |workload: &str, provider: &str| (workload.to_owned(), provider.to_owned());
        // In the order the server offers them, for the turns models take when memory is short.
        assert_eq!(
            running(&plan),
            [
                pair("clip", COREML),
                pair("description", METAL),
                pair("ocr", CPU)
            ]
        );
        let key = description(METAL)[0].model_key().to_owned();
        assert!(plan.accelerated_models().contains(&key));
        // There is no processor to measure it against.
        assert!(plan.unmeasured("clip") && !plan.unmeasured("description"));
        assert_eq!(plan.stranded().count(), 0);
        // The card fails: it is not started on the processor, and the others go on.
        assert!(plan.demote("description", "runtime_provider_unavailable", false));
        assert_eq!(running(&plan), [pair("clip", COREML), pair("ocr", CPU)]);
        assert_eq!(plan.stranded().collect::<Vec<_>>(), ["description"]);
        assert_eq!(plan.providers().len(), 2);
        // Its files are kept for the next try, unless the failure is a lasting one.
        assert_eq!(plan.sources().len(), 3);
        plan.refused.clear();
        assert!(plan.demote("description", "runtime_output_mismatch", true));
        assert_eq!(plan.sources().len(), 2);
        // The only task there is, and the processor has none at all.
        let only = Plan::new(
            Vec::new(),
            Some(offered(vec![description(METAL)])),
            None,
            &root.join("other.json"),
        );
        assert!(!only.is_empty());
        assert_eq!(running(&only), [pair("description", METAL)]);
        assert!(Plan::new(Vec::new(), None, None, &record).is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_pro_gpu_pack_runs_only_its_own_work_and_fails_without_touching_the_rest() {
        const PRO: &str = "ProGpuCuda";
        const SHIPPED: &str = "64eae8b8b2d8ef62db65f75bcc863f36667dd598";
        let (root, manifest, pro) = (directory(), "a".repeat(64), "b".repeat(64));
        let generate = crate::model_catalogue::setup_profiles("qwen-image-2.1", SHIPPED, PRO);
        let generate = generate.unwrap();
        let key = generate[0].model_key().to_owned();
        let offer = |groups| Offer {
            provider: PRO.into(),
            manifest_sha256: pro.clone(),
            device: String::new(),
            groups,
        };
        // A task another runtime already has stays there.
        let mut plan = super::tests::plan(&root, &manifest).with_pro_gpu(offer(vec![
            group("ViT-B-32__openai", CPU),
            generate.clone(),
        ]));
        assert_eq!(
            chosen(&plan),
            [
                row("clip", COREML, None),
                row("ocr", CPU, None),
                row("face", COREML, None),
                row("generative-edit", PRO, None),
            ]
        );
        assert!(!plan.unmeasured("generative-edit"));
        assert!(!plan.accelerated_models().contains(&key) && !plan.accelerates(&pro));
        assert_eq!(plan.pro_gpu_models(), [key].into());
        // The other graphics runtime crashing out leaves it alone,
        let mut other = super::tests::plan(&root, &manifest).with_pro_gpu(offer(vec![generate]));
        assert!(other.demote_runtime(&manifest, "runtime_process_stopped"));
        assert_eq!(other.choice("generative-edit"), (PRO.into(), None));
        assert_eq!(other.choice("clip").0, CPU);
        end_rest(&root);
        // and it crashing out leaves the others, with nothing to rest or remember.
        assert!(plan.demote_runtime(&pro, "runtime_process_stopped"));
        assert!(!plan.demote_runtime(&pro, "runtime_process_stopped"));
        assert_eq!(plan.stranded().collect::<Vec<_>>(), ["generative-edit"]);
        assert!(plan.pro_gpu_models().is_empty());
        assert_eq!(plan.choice("clip").0, COREML);
        assert!(plan.rest_ends().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn llama_models_offered_for_metal_or_vulkan_join_what_their_runtime_is_offered() {
        let status = |workload: &str, state: &str| crate::worker_setup::WorkloadStatus {
            workload: workload.into(),
            state: state.into(),
            model_names: Vec::new(),
            code: None,
            reason: None,
            required_memory_bytes: None,
            device_memory_bytes: None,
            device_total_memory_bytes: None,
        };
        let mut offered = Offered {
            provider: OPENVINO.into(),
            groups: vec![group("ViT-B-32__openai", OPENVINO)],
            rows: vec![
                status("description", "unsupported"),
                status("clip", "eligible"),
            ],
            limits: [("clip".to_owned(), 3)].into(),
        };
        offered.add_llama(Offered {
            provider: "VulkanExecutionProvider".into(),
            groups: vec![
                description("VulkanExecutionProvider"),
                // Not llama.cpp's: that runtime has these under its own name or not at all.
                group("buffalo_s", CPU),
            ],
            rows: vec![
                status("description", "eligible"),
                status("clip", "unsupported"),
            ],
            limits: [("description".to_owned(), 2), ("clip".to_owned(), 9)].into(),
        });
        // Still one answer: about that runtime and its llama.cpp, and about no other.
        assert!(offered.is_about(OPENVINO) && offered.is_about("VulkanExecutionProvider"));
        assert!(!offered.is_about("ProGpuCuda") && !offered.is_about(COREML));
        let workloads: Vec<_> = offered.groups.iter().map(|g| workload_of(g)).collect();
        assert_eq!(workloads, ["description", "clip"]);
        assert!(offered.rows.iter().all(|row| row.state == "eligible"));
        assert_eq!(
            offered.limits,
            [("clip".to_owned(), 3), ("description".to_owned(), 2)].into()
        );
    }

    #[test]
    fn vulkan_runs_only_on_a_graphics_processor_whose_memory_is_known() {
        use crate::hardware_profile::{
            DesktopGpuBackend, DesktopGpuInfo, DesktopGpuVendor, DesktopHardwareProfile,
        };
        const GB: u64 = 1 << 30;
        let gpu = |vendor, vram_bytes: Option<u64>, integrated| DesktopGpuInfo {
            vendor,
            name: "test".into(),
            vram_bytes,
            integrated,
            driver_version: None,
            backend: DesktopGpuBackend::Vulkan,
            compute_capability: None,
        };
        let computer = |gpus| DesktopHardwareProfile {
            schema_version: 1,
            platform: "windows".into(),
            architecture: "x86_64".into(),
            cpu_model: None,
            cpu_cores: 8,
            system_memory_bytes: 32 * GB,
            unified_memory_bytes: None,
            gpus,
            installed_engines: vec![OPENVINO.into()],
            pro_gpu_pack: Default::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: Default::default(),
            reported_at: String::new(),
            nvidia_card: None,
        };
        let mut windows = Fixture::default().file("C:\\Windows\\System32\\vulkan-1.dll", "");
        windows
            .variables
            .insert("SystemRoot".into(), "C:\\Windows".into());
        let usable =
            |computer: &DesktopHardwareProfile| vulkan_usable(computer, "windows", &windows);
        let vulkan = "VulkanExecutionProvider";
        // Built-in Intel graphics alone share the computer's memory.
        let built_in = computer(vec![gpu(DesktopGpuVendor::Intel, None, true)]);
        assert!(usable(&built_in));
        assert_eq!(built_in.discrete_gpu_vram_for_provider(vulkan), None);
        assert!(!vulkan_usable(&built_in, "windows", &Fixture::default()));
        // llama.cpp takes a card, of any make, before built-in graphics: its memory is the limit.
        let with_card = computer(vec![
            gpu(DesktopGpuVendor::Intel, None, true),
            gpu(DesktopGpuVendor::Amd, Some(8 * GB), false),
        ]);
        assert!(usable(&with_card));
        assert_eq!(
            with_card.discrete_gpu_vram_for_provider(vulkan),
            Some(8 * GB)
        );
        // Two cards, or one whose memory is not known: the processor.
        let arc = gpu(DesktopGpuVendor::Intel, Some(16 * GB), false);
        let other = gpu(DesktopGpuVendor::Nvidia, Some(8 * GB), false);
        assert!(usable(&computer(vec![arc.clone()])));
        assert!(!usable(&computer(vec![arc.clone(), other])));
        let unknown = gpu(DesktopGpuVendor::Intel, None, false);
        assert!(!usable(&computer(vec![unknown])));
        assert!(!usable(&computer(vec![])));
        // On Linux the driver of that graphics processor's maker has to be there.
        let linux = |driver: &str| {
            let probe = Fixture::default().file(&format!("/usr/share/vulkan/icd.d/{driver}"), "");
            vulkan_usable(&computer(vec![arc.clone()]), "linux", &probe)
        };
        assert!(linux("intel_icd.x86_64.json"));
        assert!(!linux("lvp_icd.x86_64.json") && !linux("nvidia_icd.json"));
    }

    #[test]
    fn an_accelerated_provider_keeps_a_workload_only_where_it_measured_faster() {
        assert_eq!(measured_faster(Some(20.0), Some(28.0)), Some(true));
        assert_eq!(measured_faster(Some(28.0), Some(20.0)), Some(false));
        // A tie is not faster.
        assert_eq!(measured_faster(Some(20.0), Some(20.0)), Some(false));
        // A time that is missing, zero, negative or not a number decides nothing.
        for unusable in [
            None,
            Some(0.0),
            Some(-1.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
        ] {
            assert_eq!(measured_faster(unusable, Some(20.0)), None);
            assert_eq!(measured_faster(Some(20.0), unusable), None);
        }
        let reports = [
            serde_json::json!({"warmMilliseconds": 8.5}),
            serde_json::json!({"warmMilliseconds": 11}),
        ];
        assert_eq!(warm_milliseconds(&reports), Some(19.5));
        assert_eq!(warm_milliseconds(&reports[..0]), None);
        let broken = [
            reports[0].clone(),
            serde_json::json!({"warmMilliseconds": "fast"}),
        ];
        assert_eq!(warm_milliseconds(&broken), None);
        assert_eq!(warm_milliseconds(&[serde_json::json!({})]), None);
    }

    #[test]
    fn a_measurement_is_remembered_for_the_runtime_epoch_and_unknown_keeps_the_processor() {
        let root = directory();
        let manifest = "a".repeat(64);
        let mut first = plan(&root, &manifest);
        // Chosen but not yet measured with this runtime; the processor's own workload never is.
        assert!(first.unmeasured("clip") && first.unmeasured("face"));
        assert!(!first.unmeasured("ocr"));
        assert_eq!(
            first
                .cpu_group("face")
                .map(|group| group[0].provider().to_owned()),
            Some(CPU.to_owned())
        );
        assert!(first.cpu_group("absent").is_none());
        // Faster: it keeps the workload and is not measured again.
        assert!(!first.measured("face", Some(20.0), Some(28.0)));
        assert!(!first.unmeasured("face"));
        // Slower: the processor, with the reason.
        assert!(first.measured("clip", Some(50.0), Some(30.0)));
        assert!(!first.unmeasured("clip"));
        // A workload on the processor has nothing to settle.
        assert!(!first.measured("ocr", Some(1.0), Some(2.0)));
        assert!(!first.measured("clip", Some(1.0), Some(2.0)));
        let expected = [
            row("clip", CPU, Some("provider_slower")),
            row("ocr", CPU, None),
            row("face", COREML, None),
        ];
        assert_eq!(chosen(&first), expected);
        // Both outcomes hold for the next start with the same runtime.
        let again = plan(&root, &manifest);
        assert_eq!(chosen(&again), expected);
        assert!(!again.unmeasured("face") && !again.unmeasured("clip"));
        // A newer runtime is measured from scratch.
        let newer = plan(&root, &"b".repeat(64));
        assert!(newer.unmeasured("clip") && newer.unmeasured("face"));
        assert_eq!(chosen(&newer)[0], row("clip", COREML, None));

        // Unknown (the measurement was interrupted, or a report had no time): the processor for
        // this run only, and measured again next time.
        let other = directory();
        let mut unknown = plan(&other, &manifest);
        assert!(unknown.measured("face", Some(20.0), None));
        assert!(unknown.measured("clip", None, Some(30.0)));
        assert_eq!(
            chosen(&unknown),
            [
                row("clip", CPU, Some("provider_speed_unknown")),
                row("ocr", CPU, None),
                row("face", CPU, Some("provider_speed_unknown")),
            ]
        );
        let retried = plan(&other, &manifest);
        assert!(retried.unmeasured("clip") && retried.unmeasured("face"));
        assert_eq!(chosen(&retried)[2], row("face", COREML, None));

        // A later failure outranks an earlier "faster", and is what is remembered.
        let third = directory();
        let mut failing = plan(&third, &manifest);
        assert!(!failing.measured("face", Some(20.0), Some(28.0)));
        assert!(failing.demote("face", "runtime_output_mismatch", true));
        let after = plan(&third, &manifest);
        assert_eq!(
            chosen(&after)[2],
            row("face", CPU, Some("runtime_output_mismatch"))
        );
        assert!(!after.unmeasured("face"));
        // A crash that an earlier version remembered on disk as if it were a failed check
        // is ignored: the provider is tried again, and the failed check beside it stands.
        let old = directory();
        let mut crashed_before = plan(&old, &manifest);
        assert!(crashed_before.demote("clip", "runtime_process_stopped", true));
        assert!(crashed_before.demote("face", "runtime_output_mismatch", true));
        let saved = std::fs::read_to_string(old.join(REMEMBERED)).unwrap();
        assert!(saved.contains("runtime_process_stopped"), "{saved}");
        let now = plan(&old, &manifest);
        assert_eq!(chosen(&now)[0], row("clip", COREML, None));
        assert_eq!(
            chosen(&now)[2],
            row("face", CPU, Some("runtime_output_mismatch"))
        );

        // A record written before measurements existed still loads; one naming an unknown
        // workload as faster remembers nothing.
        let legacy = directory();
        let path = legacy.join("provider-failures.json");
        std::fs::write(
            &path,
            format!(r#"{{"schemaVersion":1,"runtime":"{manifest}","failures":{{"face":"provider_failed"}}}}"#),
        )
        .unwrap();
        let loaded = Failures::load(&path, &manifest, "");
        assert_eq!(loaded.get("face"), Some("provider_failed"));
        let any: BTreeSet<String> = ["face:key".to_owned()].into();
        assert!(!loaded.is_faster("face", &any) && !loaded.is_faster("clip", &any));
        std::fs::write(
            &path,
            format!(r#"{{"schemaVersion":1,"runtime":"{manifest}","failures":{{}},"faster":["clip","video"]}}"#),
        )
        .unwrap();
        assert!(!Failures::load(&path, &manifest, "").is_faster("clip", &any));
        // A result saved before results named their models still loads (its failures hold) but
        // is not trusted: the workload is measured again.
        std::fs::write(
            &path,
            format!(r#"{{"schemaVersion":1,"runtime":"{manifest}","failures":{{"ocr":"provider_slower"}},"faster":["face"]}}"#),
        )
        .unwrap();
        let old = Failures::load(&path, &manifest, "");
        assert_eq!(old.get("ocr"), Some("provider_slower"));
        assert!(!old.is_faster("face", &any));
        let mut reopened = plan(&legacy, &manifest);
        assert!(reopened.unmeasured("face"));

        // The result is about the models that were measured. The server then offers another
        // face model with the same runtime: it is measured itself, not waved through.
        assert!(!reopened.measured("face", Some(20.0), Some(28.0)));
        assert!(!reopened.unmeasured("face"));
        let other_model = |root: &Path| {
            Plan::new(
                vec![group("buffalo_l", CPU)],
                Some(Offer {
                    provider: COREML.into(),
                    manifest_sha256: manifest.clone(),
                    device: String::new(),
                    groups: vec![group("buffalo_l", COREML)],
                }),
                None,
                &root.join("provider-failures.json"),
            )
        };
        let mut switched = other_model(&legacy);
        assert_eq!(chosen(&switched), [row("face", COREML, None)]);
        assert!(switched.unmeasured("face"));
        // Slower with this model: the processor, whatever the other model measured.
        assert!(switched.measured("face", Some(300.0), Some(200.0)));
        assert_eq!(
            chosen(&other_model(&legacy)),
            [row("face", CPU, Some("provider_slower"))]
        );
        // And measured faster with this model, the result does not carry back to the first.
        let fourth = directory();
        let mut second = other_model(&fourth);
        assert!(!second.measured("face", Some(30.0), Some(260.0)));
        assert!(!other_model(&fourth).unmeasured("face"));
        assert!(plan(&fourth, &manifest).unmeasured("face"));
        std::fs::remove_dir_all(fourth).unwrap();
        for directory in [root, other, third, legacy] {
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn a_failed_provider_falls_back_once_and_is_remembered_for_the_runtime_epoch() {
        let root = directory();
        let manifest = "a".repeat(64);
        let mut first = plan(&root, &manifest);
        assert_eq!(
            chosen(&first),
            [
                row("clip", COREML, None),
                row("ocr", CPU, None),
                row("face", COREML, None)
            ]
        );
        // A workload already on the processor is not a provider failure.
        assert!(!first.demote("ocr", "runtime_qualification_failed", true));
        assert!(first.demote("face", "runtime_qualification_timeout", true));
        // The same failure cannot be taken twice: no retry loop.
        assert!(!first.demote("face", "runtime_qualification_timeout", true));
        // A refusal by the server holds for this run only.
        assert!(first.demote("clip", "worker_qualification_refused", false));
        let fallen = [
            row("clip", CPU, Some("worker_qualification_refused")),
            row("ocr", CPU, None),
            row("face", CPU, Some("runtime_qualification_timeout")),
        ];
        assert_eq!(chosen(&first), fallen);
        // The next start with the same runtime does not try the failed provider again.
        let second = plan(&root, &manifest);
        assert_eq!(
            chosen(&second),
            [
                row("clip", COREML, None),
                row("ocr", CPU, None),
                row("face", CPU, Some("runtime_qualification_timeout"))
            ]
        );
        // A new runtime epoch (another signed manifest) starts clean.
        let mut newer = plan(&root, &"b".repeat(64));
        assert_eq!(
            chosen(&newer),
            [
                row("clip", COREML, None),
                row("ocr", CPU, None),
                row("face", COREML, None)
            ]
        );
        // A process that did not serve moves every workload of that runtime, and only that one.
        assert!(!newer.demote_runtime(&manifest, "runtime_process_stopped"));
        // Stopping the worker or a resource pause while that process starts is not its failure.
        for code in [
            "worker_setup_cancelled",
            "worker_cancelled",
            "runtime_cancelled",
            "resource_system_resumed",
        ] {
            assert!(!newer.demote_runtime(&"b".repeat(64), code), "{code}");
        }
        assert_eq!(chosen(&newer)[0], row("clip", COREML, None));
        assert_eq!(
            chosen(&plan(&root, &"b".repeat(64)))[2],
            row("face", COREML, None)
        );
        assert!(newer.demote_runtime(&"b".repeat(64), "runtime_process_stopped"));
        assert_eq!(
            chosen(&newer),
            [
                row("clip", CPU, Some("runtime_process_stopped")),
                row("ocr", CPU, None),
                row("face", CPU, Some("runtime_process_stopped"))
            ]
        );
        assert!(!newer.demote_runtime(&"b".repeat(64), "runtime_process_stopped"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_unreadable_or_unwritable_failure_record_never_causes_a_retry_loop() {
        let root = directory();
        let manifest = "a".repeat(64);
        let record = root.join("provider-failures.json");
        for damaged in [
            "{",
            r#"{"schemaVersion":2,"runtime":"x","failures":{}}"#,
            r#"{"schemaVersion":1,"runtime":"aaaa","failures":{"face":"../etc"},"extra":1}"#,
        ] {
            std::fs::write(&record, damaged).unwrap();
            assert_eq!(
                chosen(&plan(&root, &manifest))[2],
                row("face", COREML, None)
            );
        }
        // The record cannot be written (its place is a directory): the failure holds for the run.
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        let mut current = plan(&root, &manifest);
        assert!(current.demote("face", "runtime_qualification_failed", true));
        assert_eq!(
            chosen(&current)[2],
            row("face", CPU, Some("runtime_qualification_failed"))
        );
        // A code that is not code-shaped is still a failure.
        assert!(current.demote("clip", "Not A Code", true));
        assert_eq!(
            chosen(&current)[0],
            row("clip", CPU, Some("provider_failed"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn without_a_usable_accelerated_runtime_every_workload_runs_on_the_processor() {
        let root = directory();
        let cpu = vec![group("buffalo_s", CPU)];
        let none = Plan::new(cpu.clone(), None, None, &root.join("failures.json"));
        assert_eq!(chosen(&none), [row("face", CPU, None)]);
        // The app ships one but this computer cannot use it: the status says why.
        let mut unusable = Plan::new(
            cpu,
            None,
            Some("provider_device_ineligible".into()),
            &root.join("failures.json"),
        );
        assert_eq!(
            chosen(&unusable),
            [row("face", CPU, Some("provider_device_ineligible"))]
        );
        assert!(!unusable.demote("face", "runtime_qualification_failed", true));
        assert!(!root.join("failures.json").exists());
        // An offer for another model than the processor group's cannot stand in for it.
        let other = Plan::new(
            vec![group("buffalo_s", CPU)],
            Some(Offer {
                provider: COREML.into(),
                manifest_sha256: "a".repeat(64),
                device: String::new(),
                groups: vec![group("buffalo_l", COREML)],
            }),
            None,
            &root.join("failures.json"),
        );
        assert_eq!(chosen(&other), [row("face", CPU, None)]);
        std::fs::remove_dir_all(root).unwrap();
    }
}

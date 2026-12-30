use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Hardware capability and GPU telemetry snapshot reported by Desktop to the server (`SPEC.md` §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopHardwareProfile {
    pub schema_version: u32,
    pub platform: String,
    pub architecture: String,
    pub cpu_model: Option<String>,
    pub cpu_cores: u32,
    pub system_memory_bytes: u64,
    pub unified_memory_bytes: Option<u64>,
    pub gpus: Vec<DesktopGpuInfo>,
    pub installed_engines: Vec<String>,
    pub pro_gpu_pack: DesktopProGpuPackStatus,
    pub hardware_encoders: Vec<DesktopHardwareEncoder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_epoch: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalogue_epoch: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_rates: BTreeMap<String, u32>,
    pub reported_at: String,
    /// The NVIDIA card the AI runtimes use (`largest_card`), as its driver described it.
    #[serde(skip)]
    pub(crate) nvidia_card: Option<ProbedNvidiaGpu>,
}

impl DesktopHardwareProfile {
    /// Return a copy updated with the latest measured per-workload throughput rates.
    pub(crate) fn with_current_rates(mut self) -> Self {
        self.workload_rates = crate::workload_rates::snapshot();
        self
    }

    /// Graphics cards with memory of their own.
    pub(crate) fn cards(&self) -> impl Iterator<Item = &DesktopGpuInfo> {
        self.gpus.iter().filter(|gpu| !gpu.integrated)
    }
    pub(crate) fn discrete_gpu_vram_for_provider(&self, provider: &str) -> Option<u64> {
        if provider == "CPUExecutionProvider" {
            return None;
        }
        // llama.cpp's Vulkan takes a graphics card of any make before built-in graphics.
        // `provider_selection::vulkan_usable` allows it only where there is one card at most.
        if provider == "VulkanExecutionProvider" {
            return self.cards().filter_map(|gpu| gpu.vram_bytes).max();
        }
        let target_backend = match provider {
            "CUDAExecutionProvider" | "ProGpuCuda" | "nv_tensorrt_rtx" => {
                Some(DesktopGpuBackend::Cuda)
            }
            "OpenVINOExecutionProvider" => Some(DesktopGpuBackend::Openvino),
            "MIGraphXExecutionProvider" => Some(DesktopGpuBackend::Rocm),
            "DmlExecutionProvider" => Some(DesktopGpuBackend::Directml),
            "CoreMLExecutionProvider" | "MetalExecutionProvider" | "ProGpuMps" => {
                Some(DesktopGpuBackend::Metal)
            }
            _ => None,
        };
        if let Some(backend) = target_backend {
            let matching_discrete = self
                .gpus
                .iter()
                .filter(|g| !g.integrated && g.backend == backend)
                .filter_map(|g| g.vram_bytes.filter(|&v| v > 0))
                .max();
            if matching_discrete.is_some() {
                return matching_discrete;
            }
            // If the matching backend runs on an integrated GPU (e.g. Intel UHD via OpenVINO),
            // use its shared system-memory budget rather than borrowing an unrelated discrete GPU's VRAM.
            if self
                .gpus
                .iter()
                .any(|g| g.integrated && g.backend == backend)
            {
                return None;
            }
        }
        if matches!(
            provider,
            "CoreMLExecutionProvider" | "MetalExecutionProvider" | "ProGpuMps"
        ) {
            return None;
        }
        self.gpus
            .iter()
            .filter(|g| !g.integrated)
            .filter_map(|g| g.vram_bytes.filter(|&v| v > 0))
            .max()
    }

    fn is_unified_provider(&self, provider: &str, discrete_vram: Option<u64>) -> bool {
        matches!(
            provider,
            "CoreMLExecutionProvider" | "MetalExecutionProvider" | "ProGpuMps"
        ) || (self.unified_memory_bytes.is_some_and(|b| b > 0) && discrete_vram.is_none())
    }

    /// Static usable memory budget for a single workload running on `provider`, derived purely
    /// from hardware specifications (never transient OS free-RAM readings).
    pub fn usable_memory_bytes(&self, provider: &str) -> Option<u64> {
        let discrete_vram = self.discrete_gpu_vram_for_provider(provider);

        // Apple Silicon / unified memory: `probe_with` stores Metal's `recommendedMaxWorkingSetSize`
        // in `unified_memory_bytes` while `system_memory_bytes` holds physical RAM. Compute the 75%
        // budget from physical RAM, then apply any lower Metal working-set / VRAM cap without
        // double-discounting.
        if self.is_unified_provider(provider, discrete_vram) {
            let unified = self.unified_memory_bytes.filter(|&b| b > 0);
            let physical = match (self.system_memory_bytes > 0, unified) {
                (true, Some(u)) => self.system_memory_bytes.max(u),
                (true, None) => self.system_memory_bytes,
                (false, Some(u)) => u,
                (false, None) => return None,
            };
            let budget = ((physical as u128 * 3) / 4) as u64;
            // The processor is not held to the graphics working set (as on the server).
            if provider == "CPUExecutionProvider" {
                return (budget > 0).then_some(budget);
            }
            let working_set_cap = unified.filter(|&u| self.system_memory_bytes > 0 && u < physical);
            let metal_vram = self
                .gpus
                .iter()
                .filter(|g| g.backend == DesktopGpuBackend::Metal)
                .filter_map(|g| g.vram_bytes.filter(|&v| v > 0))
                .max();
            let usable = [Some(budget), working_set_cap, metal_vram]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(budget);
            return (usable > 0).then_some(usable);
        }

        // Discrete GPU.
        if let Some(vram) = discrete_vram {
            let usable = if self.system_memory_bytes > 0 {
                let sys_cap = ((self.system_memory_bytes as u128 * 4) / 5) as u64;
                vram.min(sys_cap)
            } else {
                vram
            };
            return (usable > 0).then_some(usable);
        }

        // CPU / integrated GPU without unified memory.
        if self.system_memory_bytes > 0 {
            let usable = ((self.system_memory_bytes as u128 * 3) / 4) as u64;
            return (usable > 0).then_some(usable);
        }

        None
    }

    /// Total static hardware memory backing `provider` (physical unified RAM, discrete GPU VRAM, or
    /// system RAM).
    pub fn total_memory_bytes_for_provider(&self, provider: &str) -> Option<u64> {
        let discrete_vram = self.discrete_gpu_vram_for_provider(provider);

        if self.is_unified_provider(provider, discrete_vram) {
            let unified = self.unified_memory_bytes.filter(|&b| b > 0);
            let physical = match (self.system_memory_bytes > 0, unified) {
                (true, Some(u)) => self.system_memory_bytes.max(u),
                (true, None) => self.system_memory_bytes,
                (false, Some(u)) => u,
                (false, None) => return None,
            };
            return (physical > 0).then_some(physical);
        }

        if let Some(vram) = discrete_vram {
            return Some(vram);
        }

        (self.system_memory_bytes > 0).then_some(self.system_memory_bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopGpuInfo {
    pub vendor: DesktopGpuVendor,
    pub name: String,
    pub vram_bytes: Option<u64>,
    pub integrated: bool,
    pub driver_version: Option<String>,
    pub backend: DesktopGpuBackend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compute_capability: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesktopGpuVendor {
    Apple,
    Nvidia,
    Amd,
    Intel,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesktopGpuBackend {
    Metal,
    Cuda,
    Vulkan,
    Rocm,
    Openvino,
    Directml,
    Cpu,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DesktopHardwareEncoder {
    #[serde(rename = "h264_videotoolbox")]
    H264Videotoolbox,
    #[serde(rename = "hevc_videotoolbox")]
    HevcVideotoolbox,
    #[serde(rename = "h264_nvenc")]
    H264Nvenc,
    #[serde(rename = "hevc_nvenc")]
    HevcNvenc,
    #[serde(rename = "av1_nvenc")]
    Av1Nvenc,
    #[serde(rename = "h264_qsv")]
    H264Qsv,
    #[serde(rename = "hevc_qsv")]
    HevcQsv,
    #[serde(rename = "av1_qsv")]
    Av1Qsv,
    #[serde(rename = "h264_vaapi")]
    H264Vaapi,
    #[serde(rename = "hevc_vaapi")]
    HevcVaapi,
    #[serde(rename = "av1_vaapi")]
    Av1Vaapi,
    #[serde(rename = "h264_amf")]
    H264Amf,
    #[serde(rename = "hevc_amf")]
    HevcAmf,
    #[serde(rename = "av1_amf")]
    Av1Amf,
}

impl DesktopHardwareEncoder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264Videotoolbox => "h264_videotoolbox",
            Self::HevcVideotoolbox => "hevc_videotoolbox",
            Self::H264Nvenc => "h264_nvenc",
            Self::HevcNvenc => "hevc_nvenc",
            Self::Av1Nvenc => "av1_nvenc",
            Self::H264Qsv => "h264_qsv",
            Self::HevcQsv => "hevc_qsv",
            Self::Av1Qsv => "av1_qsv",
            Self::H264Vaapi => "h264_vaapi",
            Self::HevcVaapi => "hevc_vaapi",
            Self::Av1Vaapi => "av1_vaapi",
            Self::H264Amf => "h264_amf",
            Self::HevcAmf => "hevc_amf",
            Self::Av1Amf => "av1_amf",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopProGpuPackStatus {
    pub available: bool,
    pub installed: bool,
    pub backend: Option<ProGpuPackBackend>,
    pub version: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProGpuPackBackend {
    Cuda,
    Mps,
}

#[derive(Clone, Debug, Default)]
pub struct HardwareContext {
    pub installed_engines: Vec<String>,
    pub pro_gpu_pack: Option<DesktopProGpuPackStatus>,
    pub runtime_epoch: Option<u32>,
    pub catalogue_epoch: Option<u32>,
    pub workload_rates: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MacMetalDevice {
    pub name: String,
    pub recommended_max_working_set_bytes: Option<u64>,
    pub has_unified_memory: bool,
    pub videotoolbox_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbedNvidiaGpu {
    pub name: String,
    pub vram_bytes: Option<u64>,
    pub compute_capability: Option<String>,
    pub driver_version: Option<String>,
    pub uuid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WindowsDisplayAdapter {
    pub hardware_id: String,
    pub driver_version: String,
    pub description: String,
    pub vram_bytes: Option<u64>,
}

pub(crate) trait HardwareProbe {
    fn os(&self) -> &str;
    fn arch(&self) -> &str;
    fn cpu_cores(&self) -> u32;
    fn cpu_model(&self) -> Option<String>;
    fn system_memory_bytes(&self) -> u64;
    fn macos_metal_device(&self) -> Option<MacMetalDevice>;
    fn exists(&self, path: &str) -> bool;
    fn read(&self, path: &str) -> Option<String>;
    fn list(&self, dir: &str) -> Vec<String>;
    fn env(&self, name: &str) -> Option<String>;
    fn nvidia_gpus(&self) -> Vec<ProbedNvidiaGpu>;
    fn windows_adapters(&self) -> Vec<WindowsDisplayAdapter>;
    /// Linux: the memory of the graphics card `card` (`card0`) as the xe driver states it.
    fn xe_vram_bytes(&self, _card: &str) -> Option<u64> {
        None
    }
    fn now_rfc3339(&self) -> String;
}

pub(crate) struct LiveHardwareProbe;

impl HardwareProbe for LiveHardwareProbe {
    fn os(&self) -> &str {
        std::env::consts::OS
    }

    fn arch(&self) -> &str {
        std::env::consts::ARCH
    }

    fn cpu_cores(&self) -> u32 {
        std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
            .unwrap_or(1)
    }

    fn cpu_model(&self) -> Option<String> {
        live_cpu_model()
    }

    fn system_memory_bytes(&self) -> u64 {
        live_system_ram_bytes()
    }

    fn macos_metal_device(&self) -> Option<MacMetalDevice> {
        live_macos_metal_device()
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn read(&self, path: &str) -> Option<String> {
        let mut buf = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(8192)
            .read_to_end(&mut buf)
            .ok()?;
        String::from_utf8(buf).ok()
    }

    fn list(&self, dir: &str) -> Vec<String> {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .take(256)
            .collect()
    }

    fn env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn nvidia_gpus(&self) -> Vec<ProbedNvidiaGpu> {
        live_nvidia_gpus()
    }

    fn windows_adapters(&self) -> Vec<WindowsDisplayAdapter> {
        live_windows_adapters()
    }

    fn xe_vram_bytes(&self, card: &str) -> Option<u64> {
        live_xe_vram_bytes(card)
    }

    fn now_rfc3339(&self) -> String {
        OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
    }
}

/// The hardware is probed once per run (FD-100): starting NVML and reading the registry took
/// up to a second each time on Windows, and a setup asked four or five times. A card put in
/// while the app runs shows after it restarts. An NVIDIA card whose driver did not answer is
/// asked again next time.
pub fn probe_live(ctx: HardwareContext) -> DesktopHardwareProfile {
    static HARDWARE: std::sync::Mutex<Option<DesktopHardwareProfile>> = std::sync::Mutex::new(None);
    let mut cached = HARDWARE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let hardware = cached
        .take()
        .unwrap_or_else(|| probe_with(&LiveHardwareProbe, Default::default()));
    let answered = nvidia_answered(&hardware);
    *cached = answered.then(|| hardware.clone());
    drop(cached);
    let workload_rates = if ctx.workload_rates.is_empty() {
        crate::workload_rates::snapshot()
    } else {
        ctx.workload_rates
    };
    DesktopHardwareProfile {
        pro_gpu_pack: ctx
            .pro_gpu_pack
            .unwrap_or_else(|| hardware.pro_gpu_pack.clone()),
        installed_engines: ctx.installed_engines,
        runtime_epoch: ctx.runtime_epoch,
        catalogue_epoch: ctx.catalogue_epoch,
        workload_rates,
        reported_at: LiveHardwareProbe.now_rfc3339(),
        ..hardware
    }
}

fn nvidia_gpus(hardware: &DesktopHardwareProfile) -> impl Iterator<Item = &DesktopGpuInfo> {
    hardware
        .gpus
        .iter()
        .filter(|gpu| gpu.vendor == DesktopGpuVendor::Nvidia)
}

/// Whether the NVIDIA driver told all about every NVIDIA card: the fallbacks know no compute
/// capability, and not always the memory. Of several cards, the one to use needs its id too.
fn nvidia_answered(hardware: &DesktopHardwareProfile) -> bool {
    nvidia_gpus(hardware).all(|gpu| gpu.vram_bytes.is_some() && gpu.compute_capability.is_some())
        && (nvidia_gpus(hardware).count() < 2 || cuda_card(hardware).is_some())
}

/// The id of the NVIDIA card an AI runtime must use when the computer has several: CUDA's own
/// first card is the fastest one, which may hold less than the memory budget counts here and on
/// the server. `None` with one card, or when the card gave no id.
// ponytail: NVIDIA only; DirectML and ROCm still take their own first card, pin them if two-card PCs show up
pub(crate) fn cuda_card(hardware: &DesktopHardwareProfile) -> Option<&str> {
    if nvidia_gpus(hardware).count() < 2 {
        return None;
    }
    hardware.nvidia_card.as_ref()?.uuid.as_deref()
}

/// The card with the most memory, as the driver states it: rounded, two cards can look equal.
/// The first of equals, as `max_by_key` alone would take the last.
fn largest_card(gpus: &[ProbedNvidiaGpu]) -> Option<ProbedNvidiaGpu> {
    gpus.iter().rev().max_by_key(|gpu| gpu.vram_bytes).cloned()
}

static WORKER_HARDWARE_PATHS: std::sync::OnceLock<(std::path::PathBuf, std::path::PathBuf)> =
    std::sync::OnceLock::new();
static ACTIVE_HARDWARE_ENGINES: std::sync::Mutex<Option<(Vec<String>, Option<u32>)>> =
    std::sync::Mutex::new(None);

pub(crate) fn register_worker_paths(bundle: std::path::PathBuf, data: std::path::PathBuf) {
    crate::workload_rates::init(&data);
    let _ = WORKER_HARDWARE_PATHS.set((bundle, data));
}

pub(crate) fn register_active_engines(engines: Vec<String>, runtime_epoch: Option<u32>) {
    if let Ok(mut guard) = ACTIVE_HARDWARE_ENGINES.lock() {
        *guard = Some((engines, runtime_epoch));
    }
}

pub fn probe_live_installed() -> Option<DesktopHardwareProfile> {
    let (bundle, data) = WORKER_HARDWARE_PATHS.get()?;
    let pro_gpu_pack = crate::accelerated_pack::pro_gpu_status(
        bundle,
        data,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &crate::provider_selection::Host,
    );
    let (installed_engines, runtime_epoch) = ACTIVE_HARDWARE_ENGINES
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .unwrap_or_default();
    Some(probe_live(HardwareContext {
        installed_engines,
        pro_gpu_pack: Some(pro_gpu_pack),
        runtime_epoch,
        catalogue_epoch: None,
        workload_rates: crate::workload_rates::snapshot(),
    }))
}

pub(crate) fn probe_with(
    probe: &dyn HardwareProbe,
    ctx: HardwareContext,
) -> DesktopHardwareProfile {
    let platform = normalize_platform(probe.os()).to_owned();
    let architecture = normalize_arch(probe.arch()).to_owned();
    let cpu_cores = probe.cpu_cores().max(1);
    let cpu_model = probe.cpu_model().and_then(|s| non_empty(&s));
    let system_memory_bytes = probe.system_memory_bytes();
    let mut unified_memory_bytes = None;
    let mut gpus = Vec::new();
    let mut nvidia_card = None;
    let mut encoders = BTreeSet::new();

    match platform.as_str() {
        "macos" => {
            if let Some(metal) = probe.macos_metal_device() {
                let is_apple_silicon = architecture == "aarch64" || metal.has_unified_memory;
                if is_apple_silicon {
                    unified_memory_bytes = metal
                        .recommended_max_working_set_bytes
                        .filter(|&v| v > 0)
                        .or((system_memory_bytes > 0).then_some(system_memory_bytes));
                }
                let vram_bytes = if is_apple_silicon {
                    None
                } else {
                    metal.recommended_max_working_set_bytes.filter(|&v| v > 0)
                };
                let vendor = if architecture == "aarch64" || metal.name.contains("Apple") {
                    DesktopGpuVendor::Apple
                } else if metal.name.contains("Intel") {
                    DesktopGpuVendor::Intel
                } else if metal.name.contains("AMD") || metal.name.contains("Radeon") {
                    DesktopGpuVendor::Amd
                } else {
                    DesktopGpuVendor::Other
                };
                gpus.push(DesktopGpuInfo {
                    vendor,
                    name: metal.name,
                    vram_bytes,
                    integrated: is_apple_silicon || vendor == DesktopGpuVendor::Intel,
                    driver_version: None,
                    backend: DesktopGpuBackend::Metal,
                    compute_capability: None,
                });
                if metal.videotoolbox_available || architecture == "aarch64" {
                    encoders.insert(DesktopHardwareEncoder::H264Videotoolbox);
                    encoders.insert(DesktopHardwareEncoder::HevcVideotoolbox);
                }
            } else if architecture == "aarch64" {
                unified_memory_bytes = (system_memory_bytes > 0).then_some(system_memory_bytes);
                let name = cpu_model
                    .clone()
                    .unwrap_or_else(|| "Apple Silicon GPU".to_owned());
                gpus.push(DesktopGpuInfo {
                    vendor: DesktopGpuVendor::Apple,
                    name,
                    vram_bytes: None,
                    integrated: true,
                    driver_version: None,
                    backend: DesktopGpuBackend::Metal,
                    compute_capability: None,
                });
                encoders.insert(DesktopHardwareEncoder::H264Videotoolbox);
                encoders.insert(DesktopHardwareEncoder::HevcVideotoolbox);
            }
        }
        "windows" => {
            let mut adapters = probe.windows_adapters();
            // Drivers register their id in either case ("pci\\ven_8086&dev_a780").
            for adapter in &mut adapters {
                adapter.hardware_id.make_ascii_uppercase();
            }
            let nvml_gpus = probe.nvidia_gpus();
            nvidia_card = largest_card(&nvml_gpus);
            let mut matched_nvidia_drivers: Vec<String> = Vec::new();
            for adapter in &adapters {
                if adapter.hardware_id.starts_with("PCI\\VEN_10DE")
                    && !adapter.driver_version.is_empty()
                {
                    matched_nvidia_drivers.push(adapter.driver_version.clone());
                }
            }

            let live_nvidia_empty = nvml_gpus.is_empty();
            if !live_nvidia_empty {
                for (idx, gpu) in nvml_gpus.into_iter().enumerate() {
                    let driver_version = gpu
                        .driver_version
                        .filter(|s| !s.is_empty())
                        .or_else(|| matched_nvidia_drivers.get(idx).cloned())
                        .or_else(|| matched_nvidia_drivers.first().cloned());
                    if gpu
                        .compute_capability
                        .as_deref()
                        .is_some_and(|cc| compute_capability_at_least(cc, 8, 9))
                    {
                        encoders.insert(DesktopHardwareEncoder::Av1Nvenc);
                    }
                    gpus.push(DesktopGpuInfo {
                        vendor: DesktopGpuVendor::Nvidia,
                        name: gpu.name,
                        vram_bytes: gpu.vram_bytes,
                        integrated: false,
                        driver_version,
                        backend: DesktopGpuBackend::Cuda,
                        compute_capability: gpu.compute_capability,
                    });
                }
                encoders.insert(DesktopHardwareEncoder::H264Nvenc);
                encoders.insert(DesktopHardwareEncoder::HevcNvenc);
            }

            let has_nvenc_dll = probe
                .env("SystemRoot")
                .is_some_and(|root| probe.exists(&format!("{root}\\System32\\nvEncodeAPI64.dll")));

            for adapter in adapters {
                if adapter.hardware_id.starts_with("PCI\\VEN_10DE") {
                    if live_nvidia_empty {
                        gpus.push(DesktopGpuInfo {
                            vendor: DesktopGpuVendor::Nvidia,
                            name: fallback_name(&adapter.description, "NVIDIA GPU"),
                            vram_bytes: adapter.vram_bytes,
                            integrated: false,
                            driver_version: non_empty(&adapter.driver_version),
                            backend: DesktopGpuBackend::Cuda,
                            compute_capability: None,
                        });
                    }
                    if has_nvenc_dll {
                        encoders.insert(DesktopHardwareEncoder::H264Nvenc);
                        encoders.insert(DesktopHardwareEncoder::HevcNvenc);
                    }
                } else if adapter.hardware_id.starts_with("PCI\\VEN_8086") {
                    let integrated = !intel_arc_card(&adapter.description);
                    gpus.push(DesktopGpuInfo {
                        vendor: DesktopGpuVendor::Intel,
                        name: fallback_name(&adapter.description, "Intel Graphics"),
                        vram_bytes: adapter.vram_bytes,
                        integrated,
                        driver_version: non_empty(&adapter.driver_version),
                        backend: DesktopGpuBackend::Openvino,
                        compute_capability: None,
                    });
                    encoders.insert(DesktopHardwareEncoder::H264Qsv);
                    encoders.insert(DesktopHardwareEncoder::HevcQsv);
                    if !integrated {
                        encoders.insert(DesktopHardwareEncoder::Av1Qsv);
                    }
                } else if adapter.hardware_id.starts_with("PCI\\VEN_1002") {
                    let integrated = adapter
                        .description
                        .to_ascii_lowercase()
                        .contains("graphics")
                        && !adapter.description.to_ascii_lowercase().contains("rx ");
                    gpus.push(DesktopGpuInfo {
                        vendor: DesktopGpuVendor::Amd,
                        name: fallback_name(&adapter.description, "AMD Radeon Graphics"),
                        vram_bytes: adapter.vram_bytes,
                        integrated,
                        driver_version: non_empty(&adapter.driver_version),
                        backend: DesktopGpuBackend::Directml,
                        compute_capability: None,
                    });
                    encoders.insert(DesktopHardwareEncoder::H264Amf);
                    encoders.insert(DesktopHardwareEncoder::HevcAmf);
                }
            }
        }
        "linux" => {
            let nvml_gpus = probe.nvidia_gpus();
            nvidia_card = largest_card(&nvml_gpus);
            let nvidia_driver_present = probe.exists("/proc/driver/nvidia/version");
            let rocm_kfd_present = probe.exists("/dev/kfd");
            let has_render_node = probe
                .list("/dev/dri")
                .iter()
                .any(|entry| entry.starts_with("renderD"));

            let nvidia_proc_driver = if nvidia_driver_present {
                probe
                    .read("/proc/driver/nvidia/version")
                    .and_then(|text| parse_linux_nvidia_version(&text))
            } else {
                None
            };

            let live_nvidia_empty = nvml_gpus.is_empty();
            if !live_nvidia_empty {
                for gpu in nvml_gpus {
                    if gpu
                        .compute_capability
                        .as_deref()
                        .is_some_and(|cc| compute_capability_at_least(cc, 8, 9))
                    {
                        encoders.insert(DesktopHardwareEncoder::Av1Nvenc);
                    }
                    gpus.push(DesktopGpuInfo {
                        vendor: DesktopGpuVendor::Nvidia,
                        name: gpu.name,
                        vram_bytes: gpu.vram_bytes,
                        integrated: false,
                        driver_version: gpu.driver_version.or_else(|| nvidia_proc_driver.clone()),
                        backend: DesktopGpuBackend::Cuda,
                        compute_capability: gpu.compute_capability,
                    });
                }
                encoders.insert(DesktopHardwareEncoder::H264Nvenc);
                encoders.insert(DesktopHardwareEncoder::HevcNvenc);
            }

            let mut drm_cards = probe.list("/sys/class/drm");
            drm_cards.sort();
            let mut has_intel = false;
            let mut has_amd = false;

            for card in drm_cards {
                let is_card = card
                    .strip_prefix("card")
                    .is_some_and(|idx| !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()));
                if !is_card {
                    continue;
                }
                let Some(vendor_raw) = probe.read(&format!("/sys/class/drm/{card}/device/vendor"))
                else {
                    continue;
                };
                let vendor_hex = vendor_raw.trim().to_ascii_lowercase();
                let product_name = probe
                    .read(&format!("/sys/class/drm/{card}/device/product_name"))
                    .and_then(|s| non_empty(s.trim()));

                match vendor_hex.as_str() {
                    "0x10de" if live_nvidia_empty && nvidia_driver_present => {
                        gpus.push(DesktopGpuInfo {
                            vendor: DesktopGpuVendor::Nvidia,
                            name: product_name.unwrap_or_else(|| "NVIDIA GPU".to_owned()),
                            vram_bytes: None,
                            integrated: false,
                            driver_version: nvidia_proc_driver.clone(),
                            backend: DesktopGpuBackend::Cuda,
                            compute_capability: None,
                        });
                        encoders.insert(DesktopHardwareEncoder::H264Nvenc);
                        encoders.insert(DesktopHardwareEncoder::HevcNvenc);
                    }
                    "0x8086" => {
                        has_intel = true;
                        // i915 states the card's memory in sysfs; xe only answers a query.
                        let vram_bytes = probe
                            .read(&format!("/sys/class/drm/{card}/device/lmem_total_bytes"))
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .filter(|&v| v > 0)
                            .or_else(|| probe.xe_vram_bytes(&card));
                        let arc_card = probe
                            .read(&format!("/sys/class/drm/{card}/device/device"))
                            .is_some_and(|device| intel_arc_device_id(&device));
                        let integrated = vram_bytes.is_none() && !arc_card;
                        gpus.push(DesktopGpuInfo {
                            vendor: DesktopGpuVendor::Intel,
                            name: product_name.unwrap_or_else(|| "Intel Graphics".to_owned()),
                            vram_bytes,
                            integrated,
                            driver_version: None,
                            backend: DesktopGpuBackend::Openvino,
                            compute_capability: None,
                        });
                    }
                    "0x1002" => {
                        has_amd = true;
                        let vram_bytes = probe
                            .read(&format!("/sys/class/drm/{card}/device/mem_info_vram_total"))
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .filter(|&v| v > 0);
                        // A Ryzen processor's graphics report the slice of memory set aside
                        // for them (512 MB to 2 GB) as their own; they share the computer's.
                        // Only they have a northbridge voltage sensor (`in1`), a small card has not.
                        let hwmon = format!("/sys/class/drm/{card}/device/hwmon");
                        let in_processor = probe
                            .list(&hwmon)
                            .iter()
                            .any(|entry| probe.exists(&format!("{hwmon}/{entry}/in1_input")));
                        let integrated =
                            vram_bytes.is_none_or(|bytes| in_processor && bytes <= 2 << 30);
                        gpus.push(DesktopGpuInfo {
                            vendor: DesktopGpuVendor::Amd,
                            name: product_name.unwrap_or_else(|| "AMD Radeon Graphics".to_owned()),
                            vram_bytes,
                            integrated,
                            driver_version: None,
                            backend: if rocm_kfd_present {
                                DesktopGpuBackend::Rocm
                            } else {
                                DesktopGpuBackend::Vulkan
                            },
                            compute_capability: None,
                        });
                    }
                    _ => {}
                }
            }

            if has_render_node && (has_intel || has_amd) {
                encoders.insert(DesktopHardwareEncoder::H264Vaapi);
                encoders.insert(DesktopHardwareEncoder::HevcVaapi);
            }
            if has_render_node && has_intel {
                encoders.insert(DesktopHardwareEncoder::H264Qsv);
                encoders.insert(DesktopHardwareEncoder::HevcQsv);
            }
        }
        _ => {}
    }

    // Drivers report a little under a card's size (RTX 4090: 24564 MiB, RTX 5090: 32607 MiB) while
    // model envelopes are whole card sizes, so a 24 GB card must read as 24 GiB here and on the
    // server, or every 24 GiB model shows red on it.
    for gpu in gpus.iter_mut().filter(|gpu| !gpu.integrated) {
        gpu.vram_bytes = gpu
            .vram_bytes
            .map(|bytes| bytes.next_multiple_of(VRAM_STEP));
    }

    let pro_gpu_pack = ctx
        .pro_gpu_pack
        .unwrap_or_else(|| default_pro_gpu_pack_status(&platform, &architecture, &gpus));

    DesktopHardwareProfile {
        schema_version: 1,
        platform,
        architecture,
        cpu_model,
        cpu_cores,
        system_memory_bytes,
        unified_memory_bytes,
        gpus,
        installed_engines: ctx.installed_engines,
        pro_gpu_pack,
        hardware_encoders: encoders.into_iter().collect(),
        runtime_epoch: ctx.runtime_epoch,
        catalogue_epoch: ctx.catalogue_epoch,
        workload_rates: ctx.workload_rates,
        reported_at: probe.now_rfc3339(),
        nvidia_card,
    }
}

const VRAM_STEP: u64 = 256 * 1024 * 1024;

/// An Intel Arc graphics card, not a Core Ultra processor's built-in "Arc Graphics" / "Arc 140V":
/// the cards carry a model number (A770, B580, Pro A60).
fn intel_arc_card(description: &str) -> bool {
    let lower = description.to_ascii_lowercase();
    let Some(at) = lower.find("arc") else {
        return false;
    };
    lower[at + 3..]
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|word| !word.is_empty() && *word != "tm" && *word != "pro")
        .is_some_and(|model| {
            // A770M: the laptop cards.
            let mut chars = model.strip_suffix('m').unwrap_or(model).chars();
            matches!(chars.next(), Some('a' | 'b'))
                && chars.as_str().len() >= 2
                && chars.all(|c| c.is_ascii_digit())
        })
}

/// PCI device ids of Intel Arc cards: Alchemist (0x56xx) and Battlemage (0xe2xx).
fn intel_arc_device_id(text: &str) -> bool {
    u32::from_str_radix(text.trim().trim_start_matches("0x"), 16)
        .is_ok_and(|id| (0x5690..=0x56ff).contains(&id) || (0xe200..=0xe2ff).contains(&id))
}

/// The card's own memory in the xe driver's answer to its memory regions query: a count (u32,
/// padded to 8 bytes), then 88 bytes a region: class (u16; 1 is the card's own memory), instance
/// (u16), page size (u32), total size (u64), and fields not used here.
#[cfg(any(target_os = "linux", test))]
fn xe_regions_vram(answer: &[u8]) -> Option<u64> {
    let count = u32::from_ne_bytes(answer.get(..4)?.try_into().ok()?) as usize;
    let total: u64 = answer
        .get(8..)?
        .as_chunks::<88>()
        .0
        .iter()
        .take(count)
        .filter(|region| u16::from_ne_bytes([region[0], region[1]]) == 1)
        .filter_map(|region| Some(u64::from_ne_bytes(region[8..16].try_into().ok()?)))
        .sum();
    (total > 0).then_some(total)
}

#[cfg(target_os = "linux")]
fn live_xe_vram_bytes(card: &str) -> Option<u64> {
    use std::os::fd::AsRawFd;
    /// `struct drm_xe_device_query` (include/uapi/drm/xe_drm.h).
    #[repr(C)]
    struct Query {
        extensions: u64,
        query: u32,
        size: u32,
        data: u64,
        reserved: [u64; 2],
    }
    const MEM_REGIONS: u32 = 1;
    /// `DRM_IOCTL_XE_DEVICE_QUERY`: _IOWR('d', 0x40, struct drm_xe_device_query).
    const DEVICE_QUERY: u32 = 0xC028_6440;
    let driver = std::fs::read_link(format!("/sys/class/drm/{card}/device/driver")).ok()?;
    if driver.file_name()? != "xe" {
        return None;
    }
    let node = std::fs::read_dir(format!("/sys/class/drm/{card}/device/drm"))
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .find(|name| name.starts_with("renderD"))?;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/dev/dri/{node}"))
        .ok()?;
    let mut query = Query {
        extensions: 0,
        query: MEM_REGIONS,
        size: 0,
        data: 0,
        reserved: [0; 2],
    };
    // Asked without room for the answer, the driver says how much it needs.
    // SAFETY: `query` is the layout the request names and outlives both calls; `data` points at
    // `size` writable bytes.
    if unsafe { libc::ioctl(device.as_raw_fd(), DEVICE_QUERY as _, &raw mut query) } != 0
        || !(8..=65_536).contains(&query.size)
    {
        return None;
    }
    let mut answer = vec![0u64; query.size.div_ceil(8) as usize];
    query.data = answer.as_mut_ptr() as u64;
    if unsafe { libc::ioctl(device.as_raw_fd(), DEVICE_QUERY as _, &raw mut query) } != 0 {
        return None;
    }
    let bytes: Vec<u8> = answer.iter().flat_map(|word| word.to_ne_bytes()).collect();
    xe_regions_vram(&bytes)
}

#[cfg(not(target_os = "linux"))]
fn live_xe_vram_bytes(_card: &str) -> Option<u64> {
    None
}

fn default_pro_gpu_pack_status(
    platform: &str,
    architecture: &str,
    gpus: &[DesktopGpuInfo],
) -> DesktopProGpuPackStatus {
    let backend = if platform == "macos" && architecture == "aarch64" {
        Some(ProGpuPackBackend::Mps)
    } else if matches!(platform, "windows" | "linux")
        && architecture == "x86_64"
        && gpus.iter().any(|g| g.vendor == DesktopGpuVendor::Nvidia)
    {
        Some(ProGpuPackBackend::Cuda)
    } else {
        None
    };

    DesktopProGpuPackStatus {
        available: backend.is_some(),
        installed: false,
        backend,
        version: None,
        error: None,
    }
}

/// Returns true when a CUDA compute capability string (e.g. `"8.9"`) is at least `min_major.min_minor`.
pub(crate) fn compute_capability_at_least(cap: &str, min_major: u32, min_minor: u32) -> bool {
    let mut parts = cap.trim().split('.');
    let Some(major) = parts.next().and_then(|p| p.parse::<u32>().ok()) else {
        return false;
    };
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (min_major, min_minor)
}

/// The compute capability of the NVIDIA card the AI runtimes use.
pub(crate) fn nvidia_compute_capability(profile: &DesktopHardwareProfile) -> Option<(u32, u32)> {
    let card = profile.nvidia_card.as_ref()?;
    let mut parts = card.compute_capability.as_deref()?.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    Some((major, minor))
}

pub(crate) fn normalize_platform(os: &str) -> &str {
    match os {
        "macos" | "darwin" => "macos",
        "windows" | "win32" => "windows",
        "linux" => "linux",
        other => other,
    }
}

pub(crate) fn normalize_arch(arch: &str) -> &str {
    match arch {
        "aarch64" | "arm64" => "aarch64",
        "x86_64" | "x64" | "amd64" => "x86_64",
        other => other,
    }
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn fallback_name(candidate: &str, fallback: &str) -> String {
    non_empty(candidate).unwrap_or_else(|| fallback.to_owned())
}

fn parse_linux_nvidia_version(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.split("Kernel Module").nth(1) {
            if let Some(ver) = rest.split_whitespace().next() {
                if ver.bytes().any(|b| b.is_ascii_digit()) {
                    return Some(ver.to_owned());
                }
            }
        }
    }
    None
}

// ---------- Live OS probing ----------

#[cfg(target_os = "macos")]
fn live_cpu_model() -> Option<String> {
    live_macos_cpu_brand()
}

#[cfg(target_os = "linux")]
fn live_cpu_model() -> Option<String> {
    let mut text = String::new();
    std::fs::File::open("/proc/cpuinfo")
        .ok()?
        .take(16384)
        .read_to_string(&mut text)
        .ok()?;
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            let key = key.trim();
            (key == "model name" || key == "Model").then(|| value.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "windows")]
fn live_cpu_model() -> Option<String> {
    std::env::var("PROCESSOR_IDENTIFIER")
        .ok()
        .and_then(|s| non_empty(&s))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn live_cpu_model() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
fn live_system_ram_bytes() -> u64 {
    sysctl_u64(b"hw.memsize\0").unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn live_system_ram_bytes() -> u64 {
    let mut text = String::new();
    let Ok(file) = std::fs::File::open("/proc/meminfo") else {
        return 0;
    };
    if file.take(16384).read_to_string(&mut text).is_err() {
        return 0;
    }
    text.lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|num| num.parse::<u64>().ok())
        .and_then(|kb| kb.checked_mul(1024))
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
fn live_system_ram_bytes() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) == 0 {
            0
        } else {
            status.ullTotalPhys
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn live_system_ram_bytes() -> u64 {
    0
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &[u8]) -> Option<u64> {
    let mut value: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&raw mut value).cast::<libc::c_void>(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && size == std::mem::size_of::<u64>()).then_some(value)
}

#[cfg(target_os = "macos")]
fn live_macos_cpu_brand() -> Option<String> {
    let mut size: usize = 0;
    let name = c"machdep.cpu.brand_string";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 || size > 1024 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    if let Some(end) = buf.iter().position(|&b| b == 0) {
        buf.truncate(end);
    }
    String::from_utf8(buf).ok()
}

#[cfg(target_os = "macos")]
fn live_macos_metal_device() -> Option<MacMetalDevice> {
    use core_foundation::base::TCFType;
    use core_foundation::string::{CFString, CFStringRef};
    use std::ffi::c_void;

    unsafe {
        let metal_lib = libc::dlopen(
            c"/System/Library/Frameworks/Metal.framework/Metal".as_ptr(),
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        if metal_lib.is_null() {
            return None;
        }
        let create_sym = libc::dlsym(metal_lib, c"MTLCreateSystemDefaultDevice".as_ptr());
        if create_sym.is_null() {
            libc::dlclose(metal_lib);
            return None;
        }
        let create_fn: unsafe extern "C" fn() -> *mut c_void = std::mem::transmute(create_sym);
        let device = create_fn();
        if device.is_null() {
            libc::dlclose(metal_lib);
            return None;
        }

        let objc_lib = libc::dlopen(
            c"/usr/lib/libobjc.A.dylib".as_ptr(),
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        if objc_lib.is_null() {
            libc::dlclose(metal_lib);
            return None;
        }
        let sel_sym = libc::dlsym(objc_lib, c"sel_registerName".as_ptr());
        let msg_sym = libc::dlsym(objc_lib, c"objc_msgSend".as_ptr());
        if sel_sym.is_null() || msg_sym.is_null() {
            libc::dlclose(objc_lib);
            libc::dlclose(metal_lib);
            return None;
        }
        let sel_register: unsafe extern "C" fn(*const libc::c_char) -> *mut c_void =
            std::mem::transmute(sel_sym);
        let msg_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(msg_sym);
        let msg_u64: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u64 =
            std::mem::transmute(msg_sym);
        let msg_bool: unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool =
            std::mem::transmute(msg_sym);
        let msg_void: unsafe extern "C" fn(*mut c_void, *mut c_void) = std::mem::transmute(msg_sym);

        let name_cf = msg_ptr(device, sel_register(c"name".as_ptr())) as CFStringRef;
        let name = if !name_cf.is_null() {
            CFString::wrap_under_get_rule(name_cf).to_string()
        } else {
            live_macos_cpu_brand().unwrap_or_else(|| "Apple Metal GPU".to_owned())
        };
        let has_unified_memory = msg_bool(device, sel_register(c"hasUnifiedMemory".as_ptr()));
        let rec_bytes = msg_u64(
            device,
            sel_register(c"recommendedMaxWorkingSetSize".as_ptr()),
        );

        msg_void(device, sel_register(c"release".as_ptr()));
        libc::dlclose(objc_lib);
        libc::dlclose(metal_lib);

        let vt_lib = libc::dlopen(
            c"/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox".as_ptr(),
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        let videotoolbox_available = if !vt_lib.is_null() {
            let has_sym = !libc::dlsym(vt_lib, c"VTCompressionSessionCreate".as_ptr()).is_null();
            libc::dlclose(vt_lib);
            has_sym
        } else {
            false
        };

        Some(MacMetalDevice {
            name,
            recommended_max_working_set_bytes: (rec_bytes > 0).then_some(rec_bytes),
            has_unified_memory,
            videotoolbox_available,
        })
    }
}

#[cfg(not(target_os = "macos"))]
fn live_macos_metal_device() -> Option<MacMetalDevice> {
    None
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[cfg(target_os = "linux")]
fn live_nvidia_gpus() -> Vec<ProbedNvidiaGpu> {
    let nvml = unsafe {
        let lib = libc::dlopen(c"libnvidia-ml.so.1".as_ptr().cast(), libc::RTLD_LAZY);
        if !lib.is_null() {
            let out = probe_nvml_symbols(|sym| libc::dlsym(lib, sym.as_ptr().cast()));
            libc::dlclose(lib);
            out
        } else {
            Vec::new()
        }
    };
    if !nvml.is_empty() {
        return nvml;
    }
    unsafe {
        let lib = libc::dlopen(c"libcuda.so.1".as_ptr().cast(), libc::RTLD_LAZY);
        if lib.is_null() {
            return Vec::new();
        }
        let out = probe_cuda_symbols(|sym| libc::dlsym(lib, sym.as_ptr().cast()));
        libc::dlclose(lib);
        out
    }
}

#[cfg(target_os = "windows")]
fn live_nvidia_gpus() -> Vec<ProbedNvidiaGpu> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    let nvml = unsafe {
        let module = LoadLibraryExA(
            c"nvml.dll".as_ptr().cast(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if !module.is_null() {
            let out = probe_nvml_symbols(|sym| {
                GetProcAddress(module, sym.as_ptr())
                    .map(|f| f as *mut std::ffi::c_void)
                    .unwrap_or(std::ptr::null_mut())
            });
            FreeLibrary(module);
            out
        } else {
            Vec::new()
        }
    };
    if !nvml.is_empty() {
        return nvml;
    }
    unsafe {
        let module = LoadLibraryExA(
            c"nvcuda.dll".as_ptr().cast(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return Vec::new();
        }
        let out = probe_cuda_symbols(|sym| {
            GetProcAddress(module, sym.as_ptr())
                .map(|f| f as *mut std::ffi::c_void)
                .unwrap_or(std::ptr::null_mut())
        });
        FreeLibrary(module);
        out
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn live_nvidia_gpus() -> Vec<ProbedNvidiaGpu> {
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
unsafe fn probe_nvml_symbols<F>(mut load: F) -> Vec<ProbedNvidiaGpu>
where
    F: FnMut(&[u8]) -> *mut std::ffi::c_void,
{
    use std::ffi::{c_char, c_int, c_uint, c_void};

    let init_sym = load(b"nvmlInit_v2\0");
    let shutdown_sym = load(b"nvmlShutdown\0");
    let count_sym = load(b"nvmlDeviceGetCount_v2\0");
    let handle_sym = load(b"nvmlDeviceGetHandleByIndex_v2\0");
    if init_sym.is_null() || shutdown_sym.is_null() || count_sym.is_null() || handle_sym.is_null() {
        return Vec::new();
    }

    let nvml_init: unsafe extern "C" fn() -> c_int = std::mem::transmute(init_sym);
    let nvml_shutdown: unsafe extern "C" fn() -> c_int = std::mem::transmute(shutdown_sym);
    let nvml_count: unsafe extern "C" fn(*mut c_uint) -> c_int = std::mem::transmute(count_sym);
    let nvml_handle: unsafe extern "C" fn(c_uint, *mut *mut c_void) -> c_int =
        std::mem::transmute(handle_sym);

    if nvml_init() != 0 {
        return Vec::new();
    }

    let driver_sym = load(b"nvmlSystemGetDriverVersion\0");
    let name_sym = load(b"nvmlDeviceGetName\0");
    let mem_sym = load(b"nvmlDeviceGetMemoryInfo\0");
    let uuid_sym = load(b"nvmlDeviceGetUUID\0");
    let cc_sym = load(b"nvmlDeviceGetCudaComputeCapability\0");

    let driver_version = if !driver_sym.is_null() {
        let f: unsafe extern "C" fn(*mut c_char, c_uint) -> c_int = std::mem::transmute(driver_sym);
        let mut buf = [0u8; 80];
        if f(buf.as_mut_ptr().cast(), buf.len() as c_uint) == 0 {
            c_buf_to_string(&buf)
        } else {
            None
        }
    } else {
        None
    };

    let mut count: c_uint = 0;
    let mut gpus = Vec::new();
    if nvml_count(&raw mut count) == 0 {
        for idx in 0..count.min(16) {
            let mut dev: *mut c_void = std::ptr::null_mut();
            if nvml_handle(idx, &raw mut dev) != 0 || dev.is_null() {
                continue;
            }
            let name = if !name_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int =
                    std::mem::transmute(name_sym);
                let mut buf = [0u8; 96];
                if f(dev, buf.as_mut_ptr().cast(), buf.len() as c_uint) == 0 {
                    c_buf_to_string(&buf).unwrap_or_else(|| "NVIDIA GPU".to_owned())
                } else {
                    "NVIDIA GPU".to_owned()
                }
            } else {
                "NVIDIA GPU".to_owned()
            };
            let vram_bytes = if !mem_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int =
                    std::mem::transmute(mem_sym);
                let mut mem = NvmlMemory {
                    total: 0,
                    free: 0,
                    used: 0,
                };
                (f(dev, &raw mut mem) == 0 && mem.total > 0).then_some(mem.total)
            } else {
                None
            };
            let compute_capability = if !cc_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int) -> c_int =
                    std::mem::transmute(cc_sym);
                let (mut major, mut minor) = (0, 0);
                (f(dev, &raw mut major, &raw mut minor) == 0 && major > 0)
                    .then(|| format!("{major}.{minor}"))
            } else {
                None
            };
            let uuid = if !uuid_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int =
                    std::mem::transmute(uuid_sym);
                let mut buf = [0u8; 96];
                (f(dev, buf.as_mut_ptr().cast(), buf.len() as c_uint) == 0)
                    .then(|| c_buf_to_string(&buf))
                    .flatten()
            } else {
                None
            };
            gpus.push(ProbedNvidiaGpu {
                name,
                vram_bytes,
                compute_capability,
                driver_version: driver_version.clone(),
                uuid,
            });
        }
    }

    let _ = nvml_shutdown();
    gpus
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
unsafe fn probe_cuda_symbols<F>(mut load: F) -> Vec<ProbedNvidiaGpu>
where
    F: FnMut(&[u8]) -> *mut std::ffi::c_void,
{
    use std::ffi::{c_char, c_int};

    let init_sym = load(b"cuInit\0");
    let count_sym = load(b"cuDeviceGetCount\0");
    let get_sym = load(b"cuDeviceGet\0");
    if init_sym.is_null() || count_sym.is_null() || get_sym.is_null() {
        return Vec::new();
    }

    let cu_init: unsafe extern "C" fn(u32) -> c_int = std::mem::transmute(init_sym);
    let cu_count: unsafe extern "C" fn(*mut c_int) -> c_int = std::mem::transmute(count_sym);
    let cu_get: unsafe extern "C" fn(*mut c_int, c_int) -> c_int = std::mem::transmute(get_sym);

    if cu_init(0) != 0 {
        return Vec::new();
    }

    let name_sym = load(b"cuDeviceGetName\0");
    let mem_sym = load(b"cuDeviceTotalMem_v2\0");
    let attr_sym = load(b"cuDeviceGetAttribute\0");
    let uuid_sym = load(b"cuDeviceGetUuid\0");

    let mut count: c_int = 0;
    let mut gpus = Vec::new();
    if cu_count(&raw mut count) == 0 && count > 0 {
        for idx in 0..count.min(16) {
            let mut dev: c_int = 0;
            if cu_get(&raw mut dev, idx) != 0 {
                continue;
            }
            let name = if !name_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_char, c_int, c_int) -> c_int =
                    std::mem::transmute(name_sym);
                let mut buf = [0u8; 96];
                if f(buf.as_mut_ptr().cast(), buf.len() as c_int, dev) == 0 {
                    c_buf_to_string(&buf).unwrap_or_else(|| "NVIDIA GPU".to_owned())
                } else {
                    "NVIDIA GPU".to_owned()
                }
            } else {
                "NVIDIA GPU".to_owned()
            };
            let vram_bytes = if !mem_sym.is_null() {
                let f: unsafe extern "C" fn(*mut usize, c_int) -> c_int =
                    std::mem::transmute(mem_sym);
                let mut bytes: usize = 0;
                (f(&raw mut bytes, dev) == 0 && bytes > 0).then_some(bytes as u64)
            } else {
                None
            };
            let compute_capability = if !attr_sym.is_null() {
                let f: unsafe extern "C" fn(*mut c_int, c_int, c_int) -> c_int =
                    std::mem::transmute(attr_sym);
                let (mut major, mut minor) = (0, 0);
                // CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR = 75, MINOR = 76
                if f(&raw mut major, 75, dev) == 0 && f(&raw mut minor, 76, dev) == 0 && major > 0 {
                    Some(format!("{major}.{minor}"))
                } else {
                    None
                }
            } else {
                None
            };
            let uuid = if !uuid_sym.is_null() {
                let f: unsafe extern "C" fn(*mut [u8; 16], c_int) -> c_int =
                    std::mem::transmute(uuid_sym);
                let mut id = [0u8; 16];
                // Written as NVML and `CUDA_VISIBLE_DEVICES` do.
                (f(&raw mut id, dev) == 0).then(|| format!("GPU-{}", uuid::Uuid::from_bytes(id)))
            } else {
                None
            };
            gpus.push(ProbedNvidiaGpu {
                name,
                vram_bytes,
                compute_capability,
                driver_version: None,
                uuid,
            });
        }
    }
    gpus
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn c_buf_to_string(buf: &[u8]) -> Option<String> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..end]).ok()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(target_os = "windows")]
fn live_windows_adapters() -> Vec<WindowsDisplayAdapter> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_QWORD, REG_SZ,
    };

    const DISPLAY_CLASS: &str =
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    unsafe fn reg_string(key: HKEY, name: &str) -> Option<String> {
        let name_w = wide(name);
        let mut kind = 0u32;
        let mut bytes = 0u32;
        if RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null(),
            &raw mut kind,
            std::ptr::null_mut(),
            &raw mut bytes,
        ) != ERROR_SUCCESS
            || kind != REG_SZ
            || !(2..=4096).contains(&bytes)
        {
            return None;
        }
        let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
        if RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null(),
            &raw mut kind,
            buf.as_mut_ptr().cast(),
            &raw mut bytes,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let len = (bytes as usize / 2).min(buf.len());
        let trimmed = buf[..len].iter().position(|&c| c == 0).unwrap_or(len);
        String::from_utf16(&buf[..trimmed]).ok()
    }

    unsafe fn reg_vram_bytes(key: HKEY) -> Option<u64> {
        let qword_name = wide("HardwareInformation.qwMemorySize");
        let mut kind = 0u32;
        let mut buf = [0u8; 8];
        let mut bytes = buf.len() as u32;
        if RegQueryValueExW(
            key,
            qword_name.as_ptr(),
            std::ptr::null(),
            &raw mut kind,
            buf.as_mut_ptr(),
            &raw mut bytes,
        ) == ERROR_SUCCESS
            && (kind == REG_QWORD || kind == REG_BINARY)
            && bytes == 8
        {
            let value = u64::from_le_bytes(buf);
            if value > 0 {
                return Some(value);
            }
        }
        let dword_name = wide("HardwareInformation.MemorySize");
        let mut dword_buf = [0u8; 4];
        let mut dword_bytes = dword_buf.len() as u32;
        if RegQueryValueExW(
            key,
            dword_name.as_ptr(),
            std::ptr::null(),
            &raw mut kind,
            dword_buf.as_mut_ptr(),
            &raw mut dword_bytes,
        ) == ERROR_SUCCESS
            && (kind == REG_DWORD || kind == REG_BINARY)
            && dword_bytes == 4
        {
            let value = u32::from_le_bytes(dword_buf) as u64;
            if value > 0 {
                return Some(value);
            }
        }
        None
    }

    unsafe fn read_adapter(key: HKEY) -> Option<WindowsDisplayAdapter> {
        let hardware_id = reg_string(key, "MatchingDeviceId").unwrap_or_default();
        (!hardware_id.is_empty()).then(|| WindowsDisplayAdapter {
            hardware_id,
            driver_version: reg_string(key, "DriverVersion").unwrap_or_default(),
            description: reg_string(key, "DriverDesc").unwrap_or_default(),
            vram_bytes: reg_vram_bytes(key),
        })
    }

    unsafe fn open(root: HKEY, path: &str) -> Option<HKEY> {
        let path_w = wide(path);
        let mut key: HKEY = std::ptr::null_mut();
        (RegOpenKeyExW(root, path_w.as_ptr(), 0, KEY_READ, &raw mut key) == ERROR_SUCCESS)
            .then_some(key)
    }

    // FD-100: the adapters started since boot. The display class key below also keeps every card
    // ever installed, so a card taken out would still be reported.
    unsafe fn present() -> Vec<WindowsDisplayAdapter> {
        const PREFIX: &str = "\\registry\\machine\\";
        let Some(map) = open(HKEY_LOCAL_MACHINE, "HARDWARE\\DEVICEMAP\\VIDEO") else {
            return Vec::new();
        };
        let mut paths = BTreeSet::new();
        for index in 0..64u32 {
            let mut name = [0u16; 128];
            let mut name_len = name.len() as u32;
            let mut kind = 0u32;
            let mut data = [0u16; 512];
            let mut data_len = (data.len() * 2) as u32;
            if RegEnumValueW(
                map,
                index,
                name.as_mut_ptr(),
                &raw mut name_len,
                std::ptr::null(),
                &raw mut kind,
                data.as_mut_ptr().cast(),
                &raw mut data_len,
            ) != ERROR_SUCCESS
            {
                break;
            }
            if kind != REG_SZ {
                continue;
            }
            let value = String::from_utf16_lossy(&data[..(data_len as usize / 2).min(data.len())]);
            let value = value.trim_end_matches('\0');
            if value.len() > PREFIX.len() && value[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
                paths.insert(value[PREFIX.len()..].to_owned());
            }
        }
        RegCloseKey(map);
        paths
            .iter()
            .filter_map(|path| {
                let key = open(HKEY_LOCAL_MACHINE, path)?;
                let adapter = read_adapter(key);
                RegCloseKey(key);
                adapter
            })
            .collect()
    }

    unsafe {
        let present = present();
        if !present.is_empty() {
            return present;
        }
        let Some(class_key) = open(HKEY_LOCAL_MACHINE, DISPLAY_CLASS) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for index in 0..64u32 {
            let mut sub_name = [0u16; 128];
            let mut sub_len = sub_name.len() as u32;
            if RegEnumKeyExW(
                class_key,
                index,
                sub_name.as_mut_ptr(),
                &raw mut sub_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != ERROR_SUCCESS
            {
                break;
            }
            let Ok(name) = String::from_utf16(&sub_name[..sub_len as usize]) else {
                continue;
            };
            if !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Some(sub_key) = open(class_key, &name) else {
                continue;
            };
            out.extend(read_adapter(sub_key));
            RegCloseKey(sub_key);
        }
        RegCloseKey(class_key);
        out
    }
}

#[cfg(not(target_os = "windows"))]
fn live_windows_adapters() -> Vec<WindowsDisplayAdapter> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    struct FakeProbe {
        os: &'static str,
        arch: &'static str,
        cpu_cores: u32,
        cpu_model: Option<String>,
        system_memory_bytes: u64,
        metal: Option<MacMetalDevice>,
        files: BTreeSet<String>,
        contents: BTreeMap<String, String>,
        dirs: BTreeMap<String, Vec<String>>,
        env: BTreeMap<String, String>,
        nvidia: Vec<ProbedNvidiaGpu>,
        windows_adapters: Vec<WindowsDisplayAdapter>,
        xe_vram: BTreeMap<String, u64>,
    }

    impl FakeProbe {
        fn new(os: &'static str, arch: &'static str) -> Self {
            Self {
                os,
                arch,
                cpu_cores: 8,
                cpu_model: None,
                system_memory_bytes: 16 * 1024 * 1024 * 1024,
                metal: None,
                files: BTreeSet::new(),
                contents: BTreeMap::new(),
                dirs: BTreeMap::new(),
                env: BTreeMap::new(),
                nvidia: Vec::new(),
                windows_adapters: Vec::new(),
                xe_vram: BTreeMap::new(),
            }
        }
    }

    impl HardwareProbe for FakeProbe {
        fn os(&self) -> &str {
            self.os
        }
        fn arch(&self) -> &str {
            self.arch
        }
        fn cpu_cores(&self) -> u32 {
            self.cpu_cores
        }
        fn cpu_model(&self) -> Option<String> {
            self.cpu_model.clone()
        }
        fn system_memory_bytes(&self) -> u64 {
            self.system_memory_bytes
        }
        fn macos_metal_device(&self) -> Option<MacMetalDevice> {
            self.metal.clone()
        }
        fn exists(&self, path: &str) -> bool {
            self.files.contains(path)
        }
        fn read(&self, path: &str) -> Option<String> {
            self.contents.get(path).cloned()
        }
        fn list(&self, dir: &str) -> Vec<String> {
            self.dirs.get(dir).cloned().unwrap_or_default()
        }
        fn env(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn nvidia_gpus(&self) -> Vec<ProbedNvidiaGpu> {
            self.nvidia.clone()
        }
        fn windows_adapters(&self) -> Vec<WindowsDisplayAdapter> {
            self.windows_adapters.clone()
        }
        fn xe_vram_bytes(&self, card: &str) -> Option<u64> {
            self.xe_vram.get(card).copied()
        }
        fn now_rfc3339(&self) -> String {
            "2026-12-16T00:00:00Z".into()
        }
    }

    #[test]
    fn apple_silicon_probe_reports_unified_metal_and_videotoolbox() {
        let mut probe = FakeProbe::new("macos", "aarch64");
        probe.cpu_cores = 12;
        probe.cpu_model = Some("Apple M3 Max".into());
        probe.system_memory_bytes = 36 * 1024 * 1024 * 1024;
        probe.metal = Some(MacMetalDevice {
            name: "Apple M3 Max".into(),
            recommended_max_working_set_bytes: Some(24 * 1024 * 1024 * 1024),
            has_unified_memory: true,
            videotoolbox_available: true,
        });

        let profile = probe_with(
            &probe,
            HardwareContext {
                installed_engines: vec!["onnxruntime-coreml".into(), "llama-metal".into()],
                pro_gpu_pack: Some(DesktopProGpuPackStatus {
                    available: true,
                    installed: true,
                    backend: Some(ProGpuPackBackend::Mps),
                    version: Some("21".into()),
                    error: None,
                }),
                runtime_epoch: Some(21),
                catalogue_epoch: Some(32),
                workload_rates: BTreeMap::new(),
            },
        );
        assert_eq!(profile.schema_version, 1);
        assert_eq!(profile.platform, "macos");
        assert_eq!(profile.architecture, "aarch64");
        assert_eq!(profile.unified_memory_bytes, Some(24 * 1024 * 1024 * 1024));
        assert_eq!(profile.gpus.len(), 1);
        assert_eq!(profile.gpus[0].vendor, DesktopGpuVendor::Apple);
        assert_eq!(profile.gpus[0].backend, DesktopGpuBackend::Metal);
        assert!(profile.gpus[0].integrated);
        assert_eq!(
            profile.hardware_encoders,
            vec![
                DesktopHardwareEncoder::H264Videotoolbox,
                DesktopHardwareEncoder::HevcVideotoolbox,
            ]
        );
        assert!(profile.pro_gpu_pack.installed);
    }

    #[test]
    fn several_nvidia_cards_run_models_on_the_one_with_the_most_memory() {
        let card = |id: &str, mib: Option<u64>, capability: &str| ProbedNvidiaGpu {
            name: id.into(),
            vram_bytes: mib.map(|mib| mib << 20),
            compute_capability: Some(capability.into()),
            driver_version: None,
            uuid: Some(id.into()),
        };
        let profile = |cards: &[ProbedNvidiaGpu]| {
            let mut probe = FakeProbe::new("linux", "x86_64");
            probe.nvidia = cards.to_vec();
            probe_with(&probe, HardwareContext::default())
        };
        let one = profile(&[card("a", Some(12288), "8.6")]);
        assert_eq!(cuda_card(&one), None);
        assert!(nvidia_answered(&one));
        let same = profile(&[card("a", Some(24576), "8.6"), card("b", Some(24576), "8.9")]);
        assert_eq!(cuda_card(&same), Some("a"));
        // Both read as 12 GiB once rounded; the card used and its capability stay one card's.
        let near = profile(&[card("a", Some(12200), "7.5"), card("b", Some(12280), "8.6")]);
        assert_eq!(near.gpus[0].vram_bytes, near.gpus[1].vram_bytes);
        assert_eq!(cuda_card(&near), Some("b"));
        assert_eq!(nvidia_compute_capability(&near), Some((8, 6)));
        assert!(nvidia_answered(&near));
        // A card whose memory is not known yet, or the one to use without an id: asked again.
        let partial = profile(&[card("a", Some(8192), "8.6"), card("b", None, "8.9")]);
        assert_eq!(cuda_card(&partial), Some("a"));
        assert!(!nvidia_answered(&partial));
        let mut nameless = card("b", Some(24576), "8.9");
        nameless.uuid = None;
        assert!(!nvidia_answered(&profile(&[
            card("a", Some(8192), "8.6"),
            nameless
        ])));
    }

    #[test]
    fn windows_nvidia_ada_and_intel_igpu_probe() {
        let mut probe = FakeProbe::new("windows", "x86_64");
        probe.system_memory_bytes = 64 * 1024 * 1024 * 1024;
        probe.env.insert("SystemRoot".into(), "C:\\Windows".into());
        probe
            .files
            .insert("C:\\Windows\\System32\\nvcuda.dll".into());
        probe.nvidia.push(ProbedNvidiaGpu {
            name: "NVIDIA GeForce RTX 4090".into(),
            // What NVML reports for a 24 GB card.
            vram_bytes: Some(24564 * 1024 * 1024),
            compute_capability: Some("8.9".into()),
            driver_version: Some("560.94".into()),
            uuid: None,
        });
        probe.windows_adapters = vec![
            WindowsDisplayAdapter {
                hardware_id: "PCI\\VEN_10DE&DEV_2684".into(),
                driver_version: "32.0.15.6094".into(),
                description: "NVIDIA GeForce RTX 4090".into(),
                vram_bytes: Some(24 * 1024 * 1024 * 1024),
            },
            WindowsDisplayAdapter {
                hardware_id: "PCI\\VEN_8086&DEV_A780".into(),
                driver_version: "31.0.101.5522".into(),
                description: "Intel(R) UHD Graphics 770".into(),
                vram_bytes: Some(1024 * 1024 * 1024),
            },
        ];

        let profile = probe_with(&probe, HardwareContext::default());
        assert_eq!(profile.platform, "windows");
        assert_eq!(profile.architecture, "x86_64");
        assert_eq!(profile.unified_memory_bytes, None);
        assert_eq!(profile.gpus.len(), 2);
        assert_eq!(profile.gpus[0].vendor, DesktopGpuVendor::Nvidia);
        assert_eq!(profile.gpus[0].compute_capability.as_deref(), Some("8.9"));
        assert_eq!(profile.gpus[0].vram_bytes, Some(24 * 1024 * 1024 * 1024));
        assert_eq!(
            profile.usable_memory_bytes("CUDAExecutionProvider"),
            Some(24 * 1024 * 1024 * 1024)
        );
        assert_eq!(profile.gpus[1].vendor, DesktopGpuVendor::Intel);
        // An integrated GPU's carve-out is left as reported.
        assert_eq!(profile.gpus[1].vram_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(profile.gpus[1].backend, DesktopGpuBackend::Openvino);
        assert!(profile
            .hardware_encoders
            .contains(&DesktopHardwareEncoder::Av1Nvenc));
        assert!(profile
            .hardware_encoders
            .contains(&DesktopHardwareEncoder::H264Qsv));
        assert_eq!(nvidia_compute_capability(&profile), Some((8, 9)));
        assert!(nvidia_answered(&profile));
        // Only the registry answered: its memory, no compute capability. Asked again next time.
        probe.nvidia.clear();
        let fallback = probe_with(&probe, HardwareContext::default());
        assert!(fallback
            .gpus
            .iter()
            .any(|gpu| gpu.vendor == DesktopGpuVendor::Nvidia));
        assert!(!nvidia_answered(&fallback));
        assert!(compute_capability_at_least("8.9", 8, 0));
        assert!(!compute_capability_at_least("7.5", 8, 0));
    }

    #[test]
    fn windows_adapters_are_found_whatever_the_case_of_their_registered_id() {
        let mut probe = FakeProbe::new("windows", "x86_64");
        probe.windows_adapters = [
            ("pci\\ven_10de&dev_2684", "NVIDIA GeForce RTX 4090"),
            ("Pci\\Ven_8086&Dev_A780", "Intel(R) UHD Graphics 770"),
            ("pci\\ven_1002&dev_744c", "AMD Radeon RX 7900 XTX"),
        ]
        .map(|(id, description)| WindowsDisplayAdapter {
            hardware_id: id.into(),
            driver_version: "32.0.15.6094".into(),
            description: description.into(),
            vram_bytes: Some(8 << 30),
        })
        .into();
        let vendors: Vec<_> = probe_with(&probe, HardwareContext::default())
            .gpus
            .iter()
            .map(|gpu| (gpu.vendor, gpu.driver_version.clone()))
            .collect();
        let driver = || Some("32.0.15.6094".to_owned());
        assert_eq!(
            vendors,
            [
                (DesktopGpuVendor::Nvidia, driver()),
                (DesktopGpuVendor::Intel, driver()),
                (DesktopGpuVendor::Amd, driver()),
            ]
        );
    }

    #[test]
    fn intel_arc_cards_are_told_from_core_ultra_built_in_arc_graphics() {
        for card in [
            "Intel(R) Arc(TM) A770 Graphics",
            "Intel(R) Arc(TM) B580 Graphics",
            "Intel(R) Arc(TM) A380 Graphics",
            "Intel(R) Arc(TM) Pro A60 Graphics",
            "Intel(R) Arc(TM) A770M Graphics",
            "Intel(R) Arc(TM) Pro A60M Graphics",
        ] {
            assert!(intel_arc_card(card), "{card}");
        }
        for built_in in [
            "Intel(R) Arc(TM) Graphics",
            "Intel(R) Arc(TM) 140V GPU (16GB)",
            "Intel(R) Arc(TM) 130T GPU",
            "Intel(R) UHD Graphics 770",
            "Intel(R) Iris(R) Xe Graphics",
        ] {
            assert!(!intel_arc_card(built_in), "{built_in}");
        }
    }

    #[test]
    fn linux_tells_ryzen_graphics_from_a_small_card_and_arc_from_built_in_graphics() {
        let mut probe = FakeProbe::new("linux", "x86_64");
        probe.dirs.insert(
            "/sys/class/drm".into(),
            (0..4).map(|index| format!("card{index}")).collect(),
        );
        for (card, vendor, device) in [
            ("card0", "0x1002", "0x1638"), // Ryzen graphics, 512 MB set aside
            ("card1", "0x1002", "0x699f"), // Radeon RX 550, 2 GB
            ("card2", "0x8086", "0xe20b"), // Arc B580 on the xe driver
            ("card3", "0x8086", "0x56a0"), // Arc A770 whose driver did not say
        ] {
            let path = format!("/sys/class/drm/{card}/device");
            for (name, text) in [("vendor", vendor), ("device", device)] {
                probe.contents.insert(format!("{path}/{name}"), text.into());
            }
            probe
                .dirs
                .insert(format!("{path}/hwmon"), vec!["hwmon3".into()]);
        }
        for (card, bytes) in [("card0", 512u64 << 20), ("card1", 2 << 30)] {
            probe.contents.insert(
                format!("/sys/class/drm/{card}/device/mem_info_vram_total"),
                bytes.to_string(),
            );
        }
        probe
            .files
            .insert("/sys/class/drm/card0/device/hwmon/hwmon3/in1_input".into());
        probe.xe_vram.insert("card2".into(), 12 << 30);
        let profile = probe_with(&probe, HardwareContext::default());
        let seen: Vec<_> = profile
            .gpus
            .iter()
            .map(|gpu| (gpu.integrated, gpu.vram_bytes))
            .collect();
        assert_eq!(
            seen,
            [
                (true, Some(512 << 20)),
                (false, Some(2 << 30)),
                (false, Some(12 << 30)),
                (false, None),
            ]
        );
        assert_eq!(
            profile.usable_memory_bytes("OpenVINOExecutionProvider"),
            Some(12 << 30)
        );
    }

    #[test]
    fn xe_memory_is_the_cards_own_region() {
        let mut answer = vec![0u8; 8 + 2 * 88];
        answer[..4].copy_from_slice(&2u32.to_ne_bytes());
        answer[16..24].copy_from_slice(&(32u64 << 30).to_ne_bytes()); // the computer's memory
        answer[96..98].copy_from_slice(&1u16.to_ne_bytes());
        answer[104..112].copy_from_slice(&(12u64 << 30).to_ne_bytes());
        assert_eq!(xe_regions_vram(&answer), Some(12 << 30));
        assert_eq!(xe_regions_vram(&answer[..96]), None);
        assert_eq!(xe_regions_vram(&[]), None);
    }

    #[test]
    fn linux_rocm_kfd_and_vaapi_probe() {
        let mut probe = FakeProbe::new("linux", "x86_64");
        probe.files.insert("/dev/kfd".into());
        probe
            .dirs
            .insert("/dev/dri".into(), vec!["renderD128".into()]);
        probe
            .dirs
            .insert("/sys/class/drm".into(), vec!["card0".into()]);
        probe.contents.insert(
            "/sys/class/drm/card0/device/vendor".into(),
            "0x1002\n".into(),
        );
        probe.contents.insert(
            "/sys/class/drm/card0/device/mem_info_vram_total".into(),
            "17179869184\n".into(),
        );
        probe.contents.insert(
            "/sys/class/drm/card0/device/product_name".into(),
            "AMD Radeon RX 7800 XT\n".into(),
        );

        let profile = probe_with(&probe, HardwareContext::default());
        assert_eq!(profile.platform, "linux");
        assert_eq!(profile.gpus.len(), 1);
        assert_eq!(profile.gpus[0].vendor, DesktopGpuVendor::Amd);
        assert_eq!(profile.gpus[0].backend, DesktopGpuBackend::Rocm);
        assert_eq!(profile.gpus[0].vram_bytes, Some(17179869184));
        assert_eq!(
            profile.hardware_encoders,
            vec![
                DesktopHardwareEncoder::H264Vaapi,
                DesktopHardwareEncoder::HevcVaapi,
            ]
        );
    }

    #[test]
    fn windows_fallback_keeps_all_nvidia_adapters_and_requires_nvenc_dll() {
        let mut probe = FakeProbe::new("windows", "x86_64");
        probe.env.insert("SystemRoot".into(), "C:\\Windows".into());
        probe
            .files
            .insert("C:\\Windows\\System32\\nvcuda.dll".into());
        probe.windows_adapters = vec![
            WindowsDisplayAdapter {
                hardware_id: "PCI\\VEN_10DE&DEV_2684".into(),
                driver_version: "32.0.15.6094".into(),
                description: "NVIDIA RTX A5000".into(),
                vram_bytes: Some(24 * 1024 * 1024 * 1024),
            },
            WindowsDisplayAdapter {
                hardware_id: "PCI\\VEN_10DE&DEV_2204".into(),
                driver_version: "32.0.15.6094".into(),
                description: "NVIDIA RTX 3090".into(),
                vram_bytes: Some(24 * 1024 * 1024 * 1024),
            },
        ];

        let without_nvenc = probe_with(&probe, HardwareContext::default());
        assert_eq!(without_nvenc.gpus.len(), 2);
        assert!(without_nvenc.hardware_encoders.is_empty());

        probe
            .files
            .insert("C:\\Windows\\System32\\nvEncodeAPI64.dll".into());
        let with_nvenc = probe_with(&probe, HardwareContext::default());
        assert_eq!(with_nvenc.gpus.len(), 2);
        assert!(with_nvenc
            .hardware_encoders
            .contains(&DesktopHardwareEncoder::H264Nvenc));
        assert!(with_nvenc
            .hardware_encoders
            .contains(&DesktopHardwareEncoder::HevcNvenc));
    }

    #[test]
    fn linux_fallback_keeps_all_nvidia_drm_cards() {
        let mut probe = FakeProbe::new("linux", "x86_64");
        probe.files.insert("/proc/driver/nvidia/version".into());
        probe.contents.insert(
            "/proc/driver/nvidia/version".into(),
            "NVRM version: NVIDIA UNIX x86_64 Kernel Module  560.35.03  Fri Aug 16 2024".into(),
        );
        probe.dirs.insert(
            "/sys/class/drm".into(),
            vec!["card0".into(), "card1".into()],
        );
        for (card, name) in [("card0", "GPU A"), ("card1", "GPU B")] {
            probe.contents.insert(
                format!("/sys/class/drm/{card}/device/vendor"),
                "0x10de\n".into(),
            );
            probe.contents.insert(
                format!("/sys/class/drm/{card}/device/product_name"),
                format!("{name}\n"),
            );
        }

        let profile = probe_with(&probe, HardwareContext::default());
        assert_eq!(profile.gpus.len(), 2);
        assert_eq!(profile.gpus[0].name, "GPU A");
        assert_eq!(profile.gpus[1].name, "GPU B");
    }

    #[test]
    fn static_usable_memory_for_apple_silicon_32gb_m2_mac() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let profile = DesktopHardwareProfile {
            schema_version: 1,
            platform: "macos".into(),
            architecture: "aarch64".into(),
            cpu_model: Some("Apple M2 Max".into()),
            cpu_cores: 12,
            system_memory_bytes: 32 * GIB,
            unified_memory_bytes: Some(32 * GIB),
            gpus: vec![DesktopGpuInfo {
                vendor: DesktopGpuVendor::Apple,
                name: "Apple M2 Max".into(),
                vram_bytes: None,
                integrated: true,
                driver_version: None,
                backend: DesktopGpuBackend::Metal,
                compute_capability: None,
            }],
            installed_engines: vec!["CoreMLExecutionProvider".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: BTreeMap::new(),
            reported_at: "2026-12-18T00:00:00Z".into(),
            nvidia_card: None,
        };
        assert_eq!(
            profile.usable_memory_bytes("CoreMLExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("CoreMLExecutionProvider"),
            Some(32 * GIB)
        );
        // CPU workloads on Apple Silicon share the same unified memory pool.
        assert_eq!(
            profile.usable_memory_bytes("CPUExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("CPUExecutionProvider"),
            Some(32 * GIB)
        );

        // When Metal reports a smaller recommendedMaxWorkingSetSize, cap by it.
        let mut capped = profile.clone();
        capped.gpus[0].vram_bytes = Some(21 * GIB);
        assert_eq!(
            capped.usable_memory_bytes("CoreMLExecutionProvider"),
            Some(21 * GIB)
        );
        // The processor keeps 75% of the memory: the working set only limits the GPU.
        assert_eq!(
            capped.usable_memory_bytes("CPUExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            capped.total_memory_bytes_for_provider("CoreMLExecutionProvider"),
            Some(32 * GIB)
        );
    }

    #[test]
    fn static_usable_memory_for_discrete_12gb_nvidia_gpu() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let profile = DesktopHardwareProfile {
            schema_version: 1,
            platform: "windows".into(),
            architecture: "x86_64".into(),
            cpu_model: Some("AMD Ryzen 9".into()),
            cpu_cores: 16,
            system_memory_bytes: 32 * GIB,
            unified_memory_bytes: None,
            gpus: vec![DesktopGpuInfo {
                vendor: DesktopGpuVendor::Nvidia,
                name: "NVIDIA GeForce RTX 3060".into(),
                vram_bytes: Some(12 * GIB),
                integrated: false,
                driver_version: Some("560.94".into()),
                backend: DesktopGpuBackend::Cuda,
                compute_capability: Some("8.6".into()),
            }],
            installed_engines: vec!["CUDAExecutionProvider".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: BTreeMap::new(),
            reported_at: "2026-12-18T00:00:00Z".into(),
            nvidia_card: None,
        };
        assert_eq!(
            profile.usable_memory_bytes("CUDAExecutionProvider"),
            Some(12 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("CUDAExecutionProvider"),
            Some(12 * GIB)
        );
        // CPU provider on the same host uses 75% of system RAM.
        assert_eq!(
            profile.usable_memory_bytes("CPUExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("CPUExecutionProvider"),
            Some(32 * GIB)
        );

        // If host RAM is small (8 GB), discrete VRAM is capped at 80% of system RAM (6.4 GiB).
        let mut small_ram = profile;
        small_ram.system_memory_bytes = 8 * GIB;
        assert_eq!(
            small_ram.usable_memory_bytes("CUDAExecutionProvider"),
            Some(((8 * GIB as u128 * 4) / 5) as u64)
        );
        assert_eq!(
            small_ram.total_memory_bytes_for_provider("CUDAExecutionProvider"),
            Some(12 * GIB)
        );
    }

    #[test]
    fn static_usable_memory_for_16gb_cpu_only_and_zero_memory_hosts() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let cpu_host = DesktopHardwareProfile {
            schema_version: 1,
            platform: "linux".into(),
            architecture: "x86_64".into(),
            cpu_model: Some("Intel Core i7".into()),
            cpu_cores: 8,
            system_memory_bytes: 16 * GIB,
            unified_memory_bytes: None,
            gpus: vec![],
            installed_engines: vec!["CPUExecutionProvider".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: BTreeMap::new(),
            reported_at: "2026-12-18T00:00:00Z".into(),
            nvidia_card: None,
        };
        assert_eq!(
            cpu_host.usable_memory_bytes("CPUExecutionProvider"),
            Some(12 * GIB)
        );
        assert_eq!(
            cpu_host.total_memory_bytes_for_provider("CPUExecutionProvider"),
            Some(16 * GIB)
        );

        let mut zero_host = cpu_host;
        zero_host.system_memory_bytes = 0;
        assert_eq!(zero_host.usable_memory_bytes("CPUExecutionProvider"), None);
        assert_eq!(
            zero_host.total_memory_bytes_for_provider("CPUExecutionProvider"),
            None
        );
        assert_eq!(
            zero_host.usable_memory_bytes("CoreMLExecutionProvider"),
            None
        );
        assert_eq!(
            zero_host.total_memory_bytes_for_provider("CoreMLExecutionProvider"),
            None
        );
    }

    #[test]
    fn probe_with_36gb_mac_and_24gb_metal_working_set_does_not_double_discount() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let mut probe = FakeProbe::new("macos", "aarch64");
        probe.cpu_cores = 14;
        probe.cpu_model = Some("Apple M3 Pro".into());
        probe.system_memory_bytes = 36 * GIB;
        probe.metal = Some(MacMetalDevice {
            name: "Apple M3 Pro".into(),
            recommended_max_working_set_bytes: Some(24 * GIB),
            has_unified_memory: true,
            videotoolbox_available: true,
        });
        let profile = probe_with(&probe, HardwareContext::default());
        assert_eq!(
            profile.usable_memory_bytes("CoreMLExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("CoreMLExecutionProvider"),
            Some(36 * GIB)
        );
    }

    #[test]
    fn integrated_openvino_provider_uses_shared_ram_not_unrelated_discrete_vram() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let profile = DesktopHardwareProfile {
            schema_version: 1,
            platform: "windows".into(),
            architecture: "x86_64".into(),
            cpu_model: Some("Intel Core i7".into()),
            cpu_cores: 12,
            system_memory_bytes: 32 * GIB,
            unified_memory_bytes: None,
            gpus: vec![
                DesktopGpuInfo {
                    vendor: DesktopGpuVendor::Intel,
                    name: "Intel UHD Graphics 770".into(),
                    vram_bytes: None,
                    integrated: true,
                    driver_version: None,
                    backend: DesktopGpuBackend::Openvino,
                    compute_capability: None,
                },
                DesktopGpuInfo {
                    vendor: DesktopGpuVendor::Amd,
                    name: "Radeon RX 550".into(),
                    vram_bytes: Some(2 * GIB),
                    integrated: false,
                    driver_version: None,
                    backend: DesktopGpuBackend::Vulkan,
                    compute_capability: None,
                },
            ],
            installed_engines: vec!["OpenVINOExecutionProvider".into()],
            pro_gpu_pack: DesktopProGpuPackStatus::default(),
            hardware_encoders: vec![],
            runtime_epoch: None,
            catalogue_epoch: None,
            workload_rates: BTreeMap::new(),
            reported_at: "2026-12-18T00:00:00Z".into(),
            nvidia_card: None,
        };
        assert_eq!(
            profile.usable_memory_bytes("OpenVINOExecutionProvider"),
            Some(24 * GIB)
        );
        assert_eq!(
            profile.total_memory_bytes_for_provider("OpenVINOExecutionProvider"),
            Some(32 * GIB)
        );
    }

    #[test]
    fn workload_rates_is_omitted_when_empty_and_roundtrips_in_camel_case() {
        let probe = FakeProbe::new("macos", "aarch64");
        let empty = probe_with(&probe, HardwareContext::default());
        let empty_json = serde_json::to_value(&empty).unwrap();
        assert!(empty_json.get("workloadRates").is_none());

        // Older payloads without workloadRates still deserialize cleanly.
        let decoded_empty: DesktopHardwareProfile = serde_json::from_value(empty_json).unwrap();
        assert!(decoded_empty.workload_rates.is_empty());

        let mut rates = BTreeMap::new();
        rates.insert("clip".into(), 9_600);
        rates.insert(format!("clip:{}", "a".repeat(64)), 9_600);
        rates.insert("face".into(), 6_400);
        let populated = probe_with(
            &probe,
            HardwareContext {
                workload_rates: rates.clone(),
                ..HardwareContext::default()
            },
        );
        let value = serde_json::to_value(&populated).unwrap();
        assert_eq!(value["workloadRates"]["clip"], 9_600);
        assert_eq!(value["workloadRates"]["face"], 6_400);

        let roundtrip: DesktopHardwareProfile = serde_json::from_value(value).unwrap();
        assert_eq!(roundtrip.workload_rates, rates);
    }
}

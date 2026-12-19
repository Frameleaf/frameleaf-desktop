use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, OnceLock,
};
use std::time::{Duration, Instant};

const POWER_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Snapshot {
    pub external_power: Option<bool>,
    pub unmetered: Option<bool>,
    pub available_memory: Option<u64>,
}
impl Snapshot {
    /// Admission: a known battery or metered link refuses work. An unknown reading (no UPower or
    /// NetworkManager, no battery sensor) is not a restriction anyone chose and never blocks.
    pub fn refusal(&self, required_memory: u64) -> Option<&'static str> {
        if let Some(reason) = self.refusal_while_loaded() {
            return Some(reason);
        }
        match self.available_memory {
            None => Some("memory_unknown"),
            Some(bytes) if bytes < required_memory => Some("memory_low"),
            Some(_) => None,
        }
    }
    /// Power and network gate only (`on_battery` / `metered_network`). AI worker admission and
    /// serving use this exclusively (FD-95): transient free-RAM readings never block or pause the
    /// AI worker because per-workload eligibility is decided by static hardware specs.
    pub fn refusal_while_loaded(&self) -> Option<&'static str> {
        if self.external_power == Some(false) {
            return Some("on_battery");
        }
        if self.unmetered == Some(false) {
            return Some("metered_network");
        }
        None
    }
    /// `refusal_while_loaded`, and for the AI models also a Studio export they don't fit beside.
    pub fn refusal_for_models(&self) -> Option<&'static str> {
        self.refusal_beside_export(
            studio_export_running(),
            MODELS_FIT_BESIDE.load(Ordering::Acquire),
        )
    }
    fn refusal_beside_export(&self, running: bool, models_fit: bool) -> Option<&'static str> {
        self.refusal_while_loaded()
            .or((running && !models_fit).then_some("studio_export_running"))
    }
}

/// FD-107: a Studio export and AI models run together only where both fit in memory; otherwise the
/// models are put away until the export is done.
static EXPORT_RUNNING: AtomicBool = AtomicBool::new(false);
static MODELS_FIT_BESIDE: AtomicBool = AtomicBool::new(false);
pub(crate) fn studio_export(running: bool) {
    EXPORT_RUNNING.store(running, Ordering::Release);
}
pub(crate) fn studio_export_running() -> bool {
    EXPORT_RUNNING.load(Ordering::Acquire)
}
/// Set with each set of models about to be loaded; until then they are taken not to fit.
pub(crate) fn models_fit_beside_export(fit: bool) {
    MODELS_FIT_BESIDE.store(fit, Ordering::Release);
}

/// Fast hot-path check for an already-loaded worker: reuses cached power/network state
/// (sub-microsecond) and skips memory syscalls because `refusal_while_loaded()` ignores memory.
pub(crate) fn sample_fast() -> Snapshot {
    let (external_power, unmetered) = cached_power_and_network();
    Snapshot {
        external_power,
        unmetered,
        available_memory: None,
    }
}

/// `sample_fast` with power and network read again, for a decision that a reading a few seconds old
/// is not good enough for.
pub(crate) fn sample_now() -> Snapshot {
    let (external_power, unmetered) = power_and_network(Duration::ZERO);
    Snapshot {
        external_power,
        unmetered,
        available_memory: None,
    }
}

type PowerNetworkCache = (Instant, Option<bool>, Option<bool>);

fn cached_power_and_network() -> (Option<bool>, Option<bool>) {
    power_and_network(POWER_CACHE_TTL)
}
fn power_and_network(max_age: Duration) -> (Option<bool>, Option<bool>) {
    static CACHE: OnceLock<Mutex<Option<PowerNetworkCache>>> = OnceLock::new();
    let mutex = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = mutex.lock() {
        if let Some((at, power, unmetered)) = *guard {
            if at.elapsed() < max_age {
                return (power, unmetered);
            }
        }
    }
    let power = sample_power();
    let unmetered = sample_unmetered();
    if let Ok(mut guard) = mutex.lock() {
        *guard = Some((Instant::now(), power, unmetered));
    }
    (power, unmetered)
}

#[cfg(target_os = "macos")]
fn sample_unmetered() -> Option<bool> {
    use block2::{Block, RcBlock};
    use dispatch2::{DispatchQueue, DispatchRetained};
    use std::ffi::c_void;
    use std::sync::{
        atomic::{AtomicU8, Ordering},
        mpsc,
    };

    #[link(name = "Network", kind = "framework")]
    unsafe extern "C" {
        fn nw_path_monitor_create() -> *mut c_void;
        fn nw_path_monitor_set_queue(monitor: *mut c_void, queue: *mut DispatchQueue);
        fn nw_path_monitor_set_update_handler(
            monitor: *mut c_void,
            handler: &Block<dyn Fn(*mut c_void)>,
        );
        fn nw_path_monitor_start(monitor: *mut c_void);
        fn nw_path_get_status(path: *mut c_void) -> i32;
        fn nw_path_is_expensive(path: *mut c_void) -> bool;
        fn nw_path_is_constrained(path: *mut c_void) -> bool;
    }

    // 0 = unknown, 1 = metered (false), 2 = unmetered (true)
    static STATE: AtomicU8 = AtomicU8::new(0);
    static MONITOR_STARTED: OnceLock<()> = OnceLock::new();

    MONITOR_STARTED.get_or_init(|| unsafe {
        let monitor = nw_path_monitor_create();
        if monitor.is_null() {
            return;
        }
        let queue = DispatchQueue::new("app.frameleaf.resource-policy", None);
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        let handler = RcBlock::new(move |path: *mut c_void| {
            let encoded = if nw_path_get_status(path) == 1 {
                if !nw_path_is_expensive(path) && !nw_path_is_constrained(path) {
                    2
                } else {
                    1
                }
            } else {
                0
            };
            STATE.store(encoded, Ordering::Release);
            let _ = tx.try_send(());
        });
        nw_path_monitor_set_queue(monitor, DispatchRetained::as_ptr(&queue).as_ptr());
        nw_path_monitor_set_update_handler(monitor, &handler);
        nw_path_monitor_start(monitor);
        let _ = rx.recv_timeout(Duration::from_secs(2));
        // Intentionally leak the single process-lifetime monitor, queue, and block so callbacks stay live.
        std::mem::forget(queue);
        std::mem::forget(handler);
    });

    match STATE.load(Ordering::Acquire) {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn sample_power() -> Option<bool> {
    use core_foundation::{
        base::{CFType, TCFType},
        string::CFString,
    };
    use std::ffi::c_void;
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPSCopyPowerSourcesInfo() -> *const c_void;
        fn IOPSGetProvidingPowerSourceType(snapshot: *const c_void) -> *const c_void;
    }
    unsafe {
        let raw = IOPSCopyPowerSourcesInfo();
        if raw.is_null() {
            None
        } else {
            let info = CFType::wrap_under_create_rule(raw);
            let value = IOPSGetProvidingPowerSourceType(info.as_CFTypeRef());
            if value.is_null() {
                None
            } else {
                match CFString::wrap_under_get_rule(value.cast())
                    .to_string()
                    .as_str()
                {
                    "AC Power" => Some(true),
                    "Battery Power" => Some(false),
                    _ => None,
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn sample() -> Snapshot {
    unsafe extern "C" {
        fn mach_host_self() -> libc::mach_port_t;
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
        static mach_task_self_: libc::mach_port_t;
    }
    let (external_power, unmetered) = cached_power_and_network();
    let memory = unsafe {
        let host = mach_host_self();
        let mut stats: libc::vm_statistics64 = std::mem::zeroed();
        let mut count = libc::HOST_VM_INFO64_COUNT;
        let result = libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&mut stats as *mut libc::vm_statistics64).cast(),
            &mut count,
        );
        mach_port_deallocate(mach_task_self_, host);
        let page = libc::sysconf(libc::_SC_PAGESIZE);
        if result != libc::KERN_SUCCESS || count < libc::HOST_VM_INFO64_COUNT || page <= 0 {
            None
        } else {
            // Reclaimable inactive pages plus free pages match the native runtime's admission measure.
            (u64::from(stats.free_count) + u64::from(stats.inactive_count)).checked_mul(page as u64)
        }
    };
    // Free + inactive leaves out the file cache macOS drops on demand, so a Mac with plenty of
    // headroom reads as short and runs one task at a time. macOS's own measure
    // (`kern.memorystatus_level`, the "memory free percentage" `memory_pressure` prints) counts
    // it: take whichever is larger.
    let memory = larger(memory, macos_memory_free_by_pressure());
    Snapshot {
        external_power,
        unmetered,
        available_memory: memory,
    }
}

#[cfg(target_os = "macos")]
fn larger(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.max(b)
}

/// Memory macOS counts as free for memory pressure: `kern.memorystatus_level` percent of
/// `hw.memsize`.
#[cfg(target_os = "macos")]
fn macos_memory_free_by_pressure() -> Option<u64> {
    fn sysctl<T: Default>(name: &std::ffi::CStr) -> Option<T> {
        let mut value = T::default();
        let mut size = std::mem::size_of::<T>();
        let result = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut T).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        (result == 0 && size == std::mem::size_of::<T>()).then_some(value)
    }
    let percent = sysctl::<u32>(c"kern.memorystatus_level")?;
    let total = sysctl::<u64>(c"hw.memsize")?;
    (percent <= 100).then(|| total / 100 * u64::from(percent))
}

#[cfg(target_os = "linux")]
fn sample_power() -> Option<bool> {
    use dbus::blocking::{stdintf::org_freedesktop_dbus::Properties, Connection};
    let bus = Connection::new_system().ok()?;
    bus.with_proxy(
        "org.freedesktop.UPower",
        "/org/freedesktop/UPower",
        Duration::from_secs(2),
    )
    .get::<bool>("org.freedesktop.UPower", "OnBattery")
    .ok()
    .map(|battery| !battery)
}

#[cfg(target_os = "linux")]
fn sample_unmetered() -> Option<bool> {
    use dbus::blocking::{stdintf::org_freedesktop_dbus::Properties, Connection};
    let bus = Connection::new_system().ok()?;
    let value = bus
        .with_proxy(
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            Duration::from_secs(2),
        )
        .get::<u32>("org.freedesktop.NetworkManager", "Metered")
        .ok()?;
    match value {
        1 | 3 => Some(false),
        2 | 4 => Some(true),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn sample() -> Snapshot {
    use std::io::Read;
    let (external_power, unmetered) = cached_power_and_network();
    let memory = (|| {
        let mut text = String::new();
        std::fs::File::open("/proc/meminfo")
            .ok()?
            .take(16384)
            .read_to_string(&mut text)
            .ok()?;
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("MemAvailable:"))?;
        line.split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    })();
    Snapshot {
        external_power,
        unmetered,
        available_memory: memory,
    }
}

#[cfg(target_os = "windows")]
fn sample_power() -> Option<bool> {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    unsafe {
        let mut value: SYSTEM_POWER_STATUS = std::mem::zeroed();
        if GetSystemPowerStatus(&mut value) == 0 {
            None
        } else {
            match value.ACLineStatus {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn sample_unmetered() -> Option<bool> {
    use windows::Networking::Connectivity::{NetworkCostType, NetworkInformation};
    use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};
    struct Runtime;
    impl Drop for Runtime {
        fn drop(&mut self) {
            unsafe {
                RoUninitialize();
            }
        }
    }
    unsafe {
        RoInitialize(RO_INIT_MULTITHREADED).ok()?;
    }
    let _runtime = Runtime;
    let profile = NetworkInformation::GetInternetConnectionProfile().ok()?;
    let cost = profile.GetConnectionCost().ok()?;
    let kind = cost.NetworkCostType().ok()?;
    if kind == NetworkCostType::Unknown {
        return None;
    }
    Some(
        kind == NetworkCostType::Unrestricted
            && !cost.Roaming().ok()?
            && !cost.OverDataLimit().ok()?
            && !cost.ApproachingDataLimit().ok()?,
    )
}

#[cfg(target_os = "windows")]
pub(crate) fn sample() -> Snapshot {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let (external_power, unmetered) = cached_power_and_network();
    let memory = unsafe {
        let mut value: MEMORYSTATUSEX = std::mem::zeroed();
        value.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut value) == 0 {
            None
        } else {
            Some(value.ullAvailPhys)
        }
    };
    Snapshot {
        external_power,
        unmetered,
        available_memory: memory,
    }
}

/// FL-1926: the battery's charge in percent while this computer runs on it. `None` on mains
/// power, on a desktop, or when the platform can't say; none of those hold back uploads.
#[cfg(target_os = "macos")]
pub(crate) fn battery_charge() -> Option<u8> {
    use core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        number::CFNumber,
        string::CFString,
    };
    use std::ffi::c_void;
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPSCopyPowerSourcesInfo() -> *const c_void;
        fn IOPSCopyPowerSourcesList(blob: *const c_void) -> *const c_void;
        fn IOPSGetPowerSourceDescription(
            blob: *const c_void,
            source: *const c_void,
        ) -> *const c_void;
    }
    unsafe {
        let raw = IOPSCopyPowerSourcesInfo();
        if raw.is_null() {
            return None;
        }
        let info = CFType::wrap_under_create_rule(raw);
        let list = IOPSCopyPowerSourcesList(info.as_CFTypeRef());
        if list.is_null() {
            return None;
        }
        let list = CFArray::<CFType>::wrap_under_create_rule(list.cast());
        list.iter().find_map(|source| {
            let description =
                IOPSGetPowerSourceDescription(info.as_CFTypeRef(), source.as_CFTypeRef());
            if description.is_null() {
                return None;
            }
            let description =
                CFDictionary::<CFString, CFType>::wrap_under_get_rule(description.cast());
            let value = |key: &'static str| description.find(CFString::from_static_string(key));
            let state = value("Power Source State")?.downcast::<CFString>()?;
            if state != CFString::from_static_string("Battery Power") {
                return None;
            }
            let number = |key| value(key)?.downcast::<CFNumber>()?.to_i64();
            let (current, max) = (number("Current Capacity")?, number("Max Capacity")?);
            (max > 0).then(|| (current * 100 / max).clamp(0, 100) as u8)
        })
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn battery_charge() -> Option<u8> {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut value: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { GetSystemPowerStatus(&mut value) } == 0 {
        return None;
    }
    (value.ACLineStatus == 0 && value.BatteryLifePercent <= 100).then_some(value.BatteryLifePercent)
}

#[cfg(target_os = "linux")]
pub(crate) fn battery_charge() -> Option<u8> {
    let read = |path: std::path::PathBuf| std::fs::read_to_string(path).ok();
    std::fs::read_dir("/sys/class/power_supply")
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find_map(|path| {
            if read(path.join("type"))?.trim() != "Battery"
                || read(path.join("status"))?.trim() != "Discharging"
            {
                return None;
            }
            read(path.join("capacity"))?.trim().parse::<u8>().ok()
        })
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub(crate) fn battery_charge() -> Option<u8> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_counts_reclaimable_file_cache_as_available() {
        assert_eq!(larger(Some(2), Some(5)), Some(5));
        assert_eq!(larger(Some(5), None), Some(5));
        assert_eq!(larger(None, Some(5)), Some(5));
        assert_eq!(larger(None, None), None);
    }
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "reads this Mac's live memory pressure"]
    fn live_macos_memory_pressure_reading() {
        assert!(macos_memory_free_by_pressure().is_some_and(|bytes| bytes > 0));
    }
    #[test]
    fn models_wait_for_an_export_only_when_they_do_not_fit_beside_it() {
        let ready = Snapshot::default();
        assert_eq!(ready.refusal_beside_export(false, false), None);
        assert_eq!(ready.refusal_beside_export(true, true), None);
        assert_eq!(
            ready.refusal_beside_export(true, false),
            Some("studio_export_running")
        );
        // Video conversions and the export itself are not held by it.
        assert_eq!(ready.refusal_while_loaded(), None);
    }
    #[test]
    fn the_battery_reading_is_a_percentage_or_nothing() {
        assert!(battery_charge().is_none_or(|charge| charge <= 100));
    }
    #[test]
    #[ignore = "requires a supported desktop OS with live power/network services"]
    fn live_native_resource_probe_reports_bounded_platform_facts() {
        let started = std::time::Instant::now();
        let state = sample();
        assert!(started.elapsed() < std::time::Duration::from_secs(7));
        eprintln!(
            "power={:?} unmetered={:?} availableMemoryBytes={:?}",
            state.external_power, state.unmetered, state.available_memory
        );
        assert!(state.external_power.is_some());
        assert!(state.unmetered.is_some());
        assert!(state.available_memory.is_some_and(|bytes| bytes > 0));
    }
    #[test]
    fn balanced_requires_power_network_and_memory_before_admitting_work() {
        let ready = Snapshot {
            external_power: Some(true),
            unmetered: Some(true),
            available_memory: Some(4096),
        };
        assert_eq!(ready.refusal(4096), None);
        for (snapshot, expected) in [
            (
                Snapshot {
                    external_power: Some(false),
                    ..ready
                },
                "on_battery",
            ),
            (
                Snapshot {
                    unmetered: Some(false),
                    ..ready
                },
                "metered_network",
            ),
            (
                Snapshot {
                    available_memory: None,
                    ..ready
                },
                "memory_unknown",
            ),
            (
                Snapshot {
                    available_memory: Some(4095),
                    ..ready
                },
                "memory_low",
            ),
        ] {
            assert_eq!(snapshot.refusal(4096), Some(expected));
        }
    }
    #[test]
    fn unknown_power_or_network_state_does_not_block_work() {
        // Linux without UPower or NetworkManager reports neither; that must not park the worker.
        let unknown = Snapshot {
            external_power: None,
            unmetered: None,
            available_memory: Some(4096),
        };
        assert_eq!(unknown.refusal(4096), None);
        assert_eq!(unknown.refusal_while_loaded(), None);
        // A known restriction still wins over an unknown reading.
        let battery = Snapshot {
            external_power: Some(false),
            ..unknown
        };
        assert_eq!(battery.refusal(4096), Some("on_battery"));
        let metered = Snapshot {
            unmetered: Some(false),
            ..unknown
        };
        assert_eq!(metered.refusal_while_loaded(), Some("metered_network"));
    }
    #[test]
    fn the_memory_floor_is_not_reapplied_to_the_workers_own_loaded_models() {
        // Admitted with 4096 free; the loaded models then leave 512 "available".
        let loaded = Snapshot {
            external_power: Some(true),
            unmetered: Some(true),
            available_memory: Some(512),
        };
        assert_eq!(loaded.refusal(4096), Some("memory_low"));
        assert_eq!(loaded.refusal_while_loaded(), None);
        let unreadable = Snapshot {
            available_memory: None,
            ..loaded
        };
        assert_eq!(unreadable.refusal_while_loaded(), None);
        let zero_free = Snapshot {
            available_memory: Some(0),
            ..loaded
        };
        assert_eq!(zero_free.refusal_while_loaded(), None);
    }
}

//! Making a machine fit on this computer, whatever it was made on.

use super::qemu::{Info, list_pci};
use super::{Vm, base_name};
use anyhow::Result;
use regex_lite::Regex;
use std::sync::LazyLock;

pub struct Host {
    pub os: &'static str,
    pub info: Info,
    pub cpus: i64,
    pub memory_mb: i64,
    pub screen: bool,
    pub pci: Vec<String>,
}

impl Host {
    pub fn here(info: Info) -> Host {
        let set = |n: &str| std::env::var_os(n).is_some_and(|v| !v.is_empty());
        Host {
            os: std::env::consts::OS,
            info,
            cpus: std::thread::available_parallelism().map_or(0, |n| n.get() as i64),
            memory_mb: memory_mb(),
            screen: !cfg!(target_os = "linux") || set("DISPLAY") || set("WAYLAND_DISPLAY"),
            pci: list_pci().into_iter().map(|d| d.address).collect(),
        }
    }

    /// The machine as it can run here, and what is different from how it was
    /// made.
    pub fn fit(&self, vm: &Vm) -> (Vm, Vec<String>) {
        let mut vm = vm.clone();
        let mut notes = Vec::new();
        if self.info.installed && !self.info.has(&vm.arch) {
            notes.push(format!("Needs qemu-system-{}, which is not installed here ({})", vm.arch, self.info.install));
        } else if !self.info.host_arch.is_empty() && vm.arch != self.info.host_arch {
            notes.push(format!("Made for {}; this computer is {}, so it runs emulated and slow", arch_label(&vm.arch), arch_label(self.info.host_arch)));
        }
        if self.cpus > 0 && vm.cpus > self.cpus {
            notes.push(format!("Uses {} of its {} processors here", self.cpus, vm.cpus));
            vm.cpus = self.cpus;
        }
        let most = (self.memory_mb - (self.memory_mb / 4).min(2048)).max(512);
        if self.memory_mb > 0 && vm.memory_mb > most {
            notes.push(format!("Uses {:.1} of its {:.1} GB memory here", most as f64 / 1024., vm.memory_mb as f64 / 1024.));
            vm.memory_mb = most;
        }
        if vm.gpu == "passthrough" && (self.os != "linux" || vm.pci.is_empty() || !vm.pci.iter().all(|a| self.pci.contains(a))) {
            notes.push("Its graphics card is not in this computer: uses standard graphics".into());
            (vm.gpu, vm.pci) = ("std".into(), vec![]);
        }
        if vm.gpu == "virtio-gl" && !self.info.can_gl {
            notes.push("No 3D graphics in this QEMU: uses fast graphics without 3D".into());
            vm.gpu = "virtio".into();
        }
        if vm.gpu != "none" && vm.gpu != "passthrough" && !self.screen {
            notes.push("No screen here: runs without a window".into());
            vm.gpu = "none".into();
        }
        if vm.network == "bridged" {
            let usual = match self.os {
                "linux" => "br0",
                "macos" => "en0",
                _ => "",
            };
            let name = if vm.bridge.is_empty() { usual } else { &vm.bridge };
            if name.is_empty() || !has_interface(name) {
                notes.push("No bridge to your network here: uses NAT".into());
                vm.network = "nat".into();
                vm.bridge.clear();
            }
        }
        (vm, notes)
    }
}

fn has_interface(name: &str) -> bool {
    if_addrs::get_if_addrs().is_ok_and(|l| l.iter().any(|i| i.name == name)) || std::path::Path::new("/sys/class/net").join(name).exists()
}

/// The memory of this computer, 0 when unknown.
#[cfg(windows)]
pub fn memory_mb() -> i64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: the structure is plain data that says its own size.
    unsafe {
        let mut s: MEMORYSTATUSEX = std::mem::zeroed();
        s.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut s) == 0 { 0 } else { (s.ullTotalPhys >> 20) as i64 }
    }
}

#[cfg(target_os = "macos")]
pub fn memory_mb() -> i64 {
    let (mut n, mut len) = (0u64, size_of::<u64>());
    // SAFETY: the pointers are to locals of the size that is given.
    let r = unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), (&raw mut n).cast(), &mut len, std::ptr::null_mut(), 0) };
    if r == 0 { (n >> 20) as i64 } else { 0 }
}

#[cfg(target_os = "linux")]
pub fn memory_mb() -> i64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb = text.lines().find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse::<i64>().ok());
    kb.unwrap_or_default() >> 10
}

pub fn arch_label(a: &str) -> &'static str {
    if a == "aarch64" { "ARM (aarch64)" } else { "Intel/AMD (x64)" }
}

/// For which processors a disc is, going by its name.
pub fn iso_arch(path: &str) -> &'static str {
    static ARM: LazyLock<Regex> = LazyLock::new(|| Regex::new("arm64|aarch64|_arm_|-arm-").expect("a good pattern"));
    static X64: LazyLock<Regex> = LazyLock::new(|| Regex::new("x64|amd64|x86[_-]64|64bit|64-bit").expect("a good pattern"));
    let name = base_name(path).to_lowercase();
    match () {
        _ if ARM.is_match(&name) => "aarch64",
        _ if X64.is_match(&name) => "x86_64",
        _ => "",
    }
}

/// A port of this computer that nothing uses.
pub fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}

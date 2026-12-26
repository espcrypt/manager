//! The QEMU of this computer, and the command that starts a machine with it.

use super::expert::{split_args, split_forward, split_usb};
use super::uefi::{self, Uefi};
use super::{Share, Vm};
use crate::proc::{self, Ctx};
use crate::util::{b64, hidden};
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

const MAC: bool = cfg!(target_os = "macos");
const LINUX: bool = cfg!(target_os = "linux");
const WINDOWS: bool = cfg!(windows);

/// The kind of processor in this computer, as QEMU names it.
pub const HERE: &str = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    pub installed: bool,
    pub dir: String,
    pub host_arch: &'static str,
    pub arches: Vec<&'static str>,
    pub accel: &'static str,
    pub install: &'static str,
    pub can_bridge: bool,
    pub can_pci: bool,
    pub can_gl: bool,
}

impl Info {
    pub fn has(&self, arch: &str) -> bool {
        self.arches.contains(&arch)
    }
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = proc::find("qemu-img").and_then(|p| Some(p.parent()?.into())).into_iter().collect();
    if WINDOWS {
        for base in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"].iter().filter_map(std::env::var_os).map(PathBuf::from) {
            dirs.extend([base.join("qemu"), base.join("Programs").join("qemu")]);
        }
    } else if MAC {
        dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"].map(Into::into));
    } else {
        dirs.extend(["/usr/bin", "/usr/local/bin", "/snap/bin"].map(Into::into));
    }
    dirs
}

/// Where a program of QEMU is.
pub fn locate(tool: &str) -> Option<PathBuf> {
    let name = if WINDOWS { format!("{tool}.exe") } else { tool.into() };
    proc::find(&name).or_else(|| search_dirs().iter().map(|d| d.join(&name)).find(|p| p.is_file()))
}

pub fn install_hint() -> &'static str {
    if MAC {
        return "brew install qemu";
    }
    if WINDOWS {
        return "winget install --id SoftwareFreedomConservancy.QEMU -e";
    }
    let ways = [
        ("apt-get", "sudo apt-get install -y qemu-system qemu-system-gui qemu-utils ovmf qemu-efi-aarch64"),
        ("dnf", "sudo dnf install -y qemu-system-x86 qemu-system-aarch64 qemu-img edk2-ovmf edk2-aarch64"),
        ("pacman", "sudo pacman -S --noconfirm qemu-full edk2-ovmf edk2-aarch64"),
    ];
    ways.iter().find(|w| proc::find(w.0).is_some()).map_or("install the qemu and qemu-img packages of your system", |w| w.1)
}

pub fn detect() -> Info {
    let mut info = Info { host_arch: HERE, install: install_hint(), ..Default::default() };
    let Some(img) = locate("qemu-img") else { return info };
    info.dir = img.parent().unwrap_or(Path::new("")).to_string_lossy().into_owned();
    info.arches = ["x86_64", "aarch64"].into_iter().filter(|a| locate(&format!("qemu-system-{a}")).is_some()).collect();
    info.installed = !info.arches.is_empty();
    info.accel = accel_for(HERE);
    info.can_bridge = LINUX || MAC;
    info.can_pci = LINUX && std::fs::read_dir("/sys/kernel/iommu_groups").is_ok_and(|mut d| d.next().is_some());
    info.can_gl = info.arches.first().is_some_and(|a| gl_supported(a));
    info
}

/// What makes a machine as fast as this computer; "tcg" when nothing does.
pub fn accel_for(arch: &str) -> &'static str {
    match () {
        _ if arch != HERE => "tcg",
        _ if MAC => "hvf",
        _ if WINDOWS => "whpx",
        _ if std::fs::File::options().read(true).write(true).open("/dev/kvm").is_ok() => "kvm",
        _ => "tcg",
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PciDevice {
    pub address: String,
    pub name: String,
    pub class: &'static str,
    pub driver: String,
}

/// The cards of this computer that a machine can have for itself (Linux).
pub fn list_pci() -> Vec<PciDevice> {
    let Ok(all) = std::fs::read_dir("/sys/bus/pci/devices") else { return vec![] };
    let mut out: Vec<_> = all
        .flatten()
        .filter_map(|e| {
            let base = e.path();
            let read = |n: &str| std::fs::read_to_string(base.join(n)).unwrap_or_default().trim().to_string();
            let class = match read("class") {
                c if c.starts_with("0x03") => "GPU",
                c if c.starts_with("0x0403") => "Audio",
                c if c.starts_with("0x0c03") => "USB",
                _ => return None,
            };
            let id = |n: &str| read(n).trim_start_matches("0x").to_string();
            let driver = std::fs::read_link(base.join("driver")).ok().and_then(|l| Some(l.file_name()?.to_string_lossy().into_owned()));
            Some(PciDevice {
                address: e.file_name().to_string_lossy().into_owned(),
                name: format!("{}:{}", id("vendor"), id("device")),
                class,
                driver: driver.unwrap_or_default(),
            })
        })
        .collect();
    out.sort_by(|a, b| a.address.cmp(&b.address));
    out
}

pub fn firmware_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = locate("qemu-img").as_deref().and_then(Path::parent) {
        dirs.extend(["../share/qemu", "share", "../share/edk2"].map(|p| d.join(p)));
    }
    let known = [
        "/opt/homebrew/share/qemu",
        "/usr/local/share/qemu",
        "/usr/share/qemu",
        "/usr/share/edk2/aarch64",
        "/usr/share/edk2/ovmf",
        "/usr/share/edk2/x64",
        "/usr/share/OVMF",
        "/usr/share/AAVMF",
        "/usr/share/qemu-efi-aarch64",
    ];
    dirs.extend(known.map(Into::into));
    dirs
}

pub fn find_firmware(names: &[&str]) -> Option<PathBuf> {
    let dirs = firmware_dirs();
    names.iter().flat_map(|n| dirs.iter().map(move |d| d.join(n))).find(|p| p.is_file())
}

/// What a machine starts from.
#[derive(Clone, Default)]
pub struct Paths {
    pub disc_first: bool,
    pub uefi: Uefi,
    pub unattend: Option<PathBuf>,
    pub disk: String,
    pub vars: Option<String>,
    pub iso: Option<String>,
    pub shares: Vec<Share>,
}

#[derive(Clone, Debug)]
pub struct Launch {
    pub binary: PathBuf,
    pub args: Vec<String>,
}

/// The desktop of Ubuntu hands the network to NetworkManager, and then every
/// start waits for systemd-networkd without end. So with that desktop a start
/// does not wait, except to set the system up: that needs the network before
/// NetworkManager is there. A machine gets this from outside while it starts and
/// uses it from its next start on, which also frees the ones that hang already.
const NETWORK_FILES: [(&str, &str); 2] = [
    (
        "systemd-networkd-wait-online.service.d",
        r"ExecStart=
ExecStart=/bin/sh -c '[ -e /usr/lib/netplan/00-network-manager-all.yaml ] && ! grep -q ds=nocloud /sys/class/dmi/id/product_serial || exec /usr/lib/systemd/systemd-networkd-wait-online --any --timeout=60'
",
    ),
    (
        "systemd-networkd.service.d",
        r#"ExecStartPre=+/bin/sh -c '[ ! -e /usr/lib/netplan/00-network-manager-all.yaml ] || ! grep -q ds=nocloud /sys/class/dmi/id/product_serial || { mkdir -p /run/systemd/network; printf "[Match]\\nName=en* eth*\\n[Network]\\nDHCP=yes\\n" > /run/systemd/network/05-espcrypt.network; }'
"#,
    ),
];

/// What systemd-tmpfiles reads to make those files.
fn network_setup() -> String {
    let file = |(name, text): (&str, &str)| {
        let (dir, text) = (format!("/etc/systemd/system/{name}"), b64(format!("[Service]\n{text}")));
        format!("d {dir} 0755\nf+~ {dir}/espcrypt.conf 0644 - - - {text}\n")
    };
    NETWORK_FILES.map(file).concat()
}

/// A text inside an option of QEMU, where a comma starts the next one.
pub fn in_option(text: impl AsRef<Path>) -> String {
    text.as_ref().to_string_lossy().replace(',', ",,")
}

struct Args(Vec<String>);

impl Args {
    fn add<const N: usize>(&mut self, a: [&str; N]) {
        self.0.extend(a.map(String::from));
    }
}

/// The command for a machine. seed is the port where a system that sets itself
/// up asks how; the machine asks for that only at its first start.
pub fn build_launch(vm: &Vm, p: &Paths, first: bool, seed: Option<u16>, serial: Option<&Path>) -> Result<Launch> {
    let binary = locate(&format!("qemu-system-{}", vm.arch)).with_context(|| format!("qemu-system-{} is not installed", vm.arch))?;
    let (arm, win) = (vm.arm(), vm.windows());
    let mut a = Args(vec!["-name".into(), format!("guest={}", in_option(&vm.name))]);

    let accel = accel_for(&vm.arch);
    let cpu = match accel {
        _ if !vm.cpu_model.is_empty() => vm.cpu_model.as_str(),
        "kvm" | "hvf" => "host",
        _ => "max",
    };
    let accel = if accel == "whpx" { "whpx:tcg" } else { accel };
    let kind = match arm {
        true => format!("virt,accel={accel},highmem=on"),
        _ if accel == "tcg" => "q35".into(),
        _ => format!("q35,accel={accel}"),
    };
    a.add(["-machine", &kind, "-cpu", cpu]);
    let cpus = if vm.cpus < 1 { 2 } else { vm.cpus };
    let smp = if vm.threads == 2 && cpus % 2 == 0 { format!("{cpus},sockets=1,cores={},threads=2", cpus / 2) } else { cpus.to_string() };
    a.add(["-smp", &smp, "-m", &vm.memory_mb.max(512).to_string()]);

    let fw = if p.uefi.code.is_some() { p.uefi.clone() } else { uefi::find(&vm.arch)? };
    if let Some(code) = &fw.code {
        a.add(["-drive", &format!("if=pflash,format={},unit=0,readonly=on,file={}", fw.format, in_option(code))]);
        if let Some(v) = &p.vars {
            a.add(["-drive", &format!("if=pflash,format=raw,unit=1,file={}", in_option(v))]);
        }
    }
    let (disk_boot, disc_boot) = if p.disc_first { (",bootindex=1", ",bootindex=0") } else { (",bootindex=0", ",bootindex=1") };

    a.add(["-device", "qemu-xhci,p2=8,p3=8", "-device", "usb-kbd", "-device", "usb-tablet"]);
    for (v, p) in vm.usb.iter().filter_map(|id| split_usb(id)) {
        a.add(["-device", &format!("usb-host,vendorid=0x{v},productid=0x{p}")]);
    }

    let disk = format!("if=none,id=disk0,format=qcow2,file={}", in_option(&p.disk));
    if win {
        a.add(["-rtc", "base=localtime"]);
    }
    a.add(["-drive", &disk]);
    match (win, arm) {
        (true, true) => a.add(["-device", &format!("nvme,drive=disk0,serial=espvault0{disk_boot}")]),
        (true, false) => a.add(["-device", "ich9-ahci,id=ahci", "-device", &format!("ide-hd,drive=disk0,bus=ahci.0{disk_boot}")]),
        _ => a.add(["-device", &format!("virtio-blk-pci,drive=disk0{disk_boot}")]),
    }
    if let Some(iso) = &p.iso {
        let shared = if WINDOWS { "" } else { ",file.locking=off" };
        a.add(["-drive", &format!("if=none,id=cd0,media=cdrom,readonly=on{shared},file={}", in_option(iso))]);
        match (win, arm) {
            (true, true) => a.add(["-device", &format!("usb-storage,drive=cd0{disc_boot}")]),
            (true, false) => a.add(["-device", &format!("ide-cd,drive=cd0,bus=ahci.1{disc_boot}")]),
            _ => a.add(["-device", "virtio-scsi-pci,id=scsi0", "-device", &format!("scsi-cd,drive=cd0,bus=scsi0.0{disc_boot}")]),
        }
    }
    if let Some(u) = &p.unattend {
        a.add(["-drive", &format!("if=none,id=unattend,format=raw,readonly=on,file=fat:ro:{}", in_option(u))]);
        a.add(["-device", "usb-storage,drive=unattend,removable=on"]);
    }

    network(&mut a, vm, first)?;
    display(&mut a, vm)?;

    if vm.linux() && !WINDOWS {
        for (i, s) in p.shares.iter().enumerate() {
            a.add(["-fsdev", &format!("local,id=vaultfs{i},path={},security_model=none", in_option(&s.path))]);
            a.add(["-device", &format!("virtio-9p-pci,fsdev=vaultfs{i},mount_tag={}", s.tag)]);
        }
    }
    if !WINDOWS {
        a.add(["-device", "virtio-balloon-pci"]);
    }
    if let Some(s) = serial {
        a.add(["-serial", &format!("file:{}", s.display())]);
    }
    a.add(["-qmp", "stdio"]);
    a.0.extend(split_args(&vm.extra));
    if vm.auto && vm.distro == "ubuntu" {
        a.add(["-smbios", &format!("type=11,value=io.systemd.credential.binary:tmpfiles.extra={}", b64(network_setup()))]);
    }
    if let Some(port) = seed.filter(|_| first && vm.auto) {
        // Before version 24.1 cloud-init only looks on the network with this
        // name; Debian 12 has 22.4. Newer ones want the short name.
        let source = if vm.distro == "debian" { "nocloud-net" } else { "nocloud" };
        a.add(["-smbios", &format!("type=1,serial=ds={source};s=http://10.0.2.2:{port}/")]);
    }
    Ok(Launch { binary, args: a.0 })
}

fn network(a: &mut Args, vm: &Vm, first: bool) -> Result<()> {
    let mut nic = String::from(if vm.windows() && !vm.arm() { "e1000e,netdev=n0" } else { "virtio-net-pci,netdev=n0" });
    if !vm.mac.is_empty() {
        nic += &format!(",mac={}", vm.mac);
    }
    let or = |name: &'static str| if vm.bridge.is_empty() { name.to_string() } else { vm.bridge.clone() };
    // A system that sets itself up needs the internet.
    let net = match if first && vm.auto { "nat" } else { vm.network.as_str() } {
        "none" => {
            a.add(["-nic", "none"]);
            return Ok(());
        }
        "bridged" if LINUX => format!("bridge,id=n0,br={}", or("br0")),
        "bridged" if MAC => format!("vmnet-bridged,id=n0,ifname={}", or("en0")),
        "bridged" => bail!("bridged networking is not available on this system; use NAT"),
        "hostonly" if MAC => "vmnet-host,id=n0".into(),
        "hostonly" => "user,id=n0,restrict=on".into(),
        _ => {
            let ssh = if vm.ssh_port > 0 { format!(",hostfwd=tcp:127.0.0.1:{}-:22", vm.ssh_port) } else { String::new() };
            let more = vm.forwards.iter().filter_map(|f| split_forward(f)).map(|(kind, host, guest)| format!(",hostfwd={kind}:127.0.0.1:{host}-:{guest}"));
            format!("user,id=n0{ssh}{}", more.collect::<String>())
        }
    };
    a.add(["-netdev", &net, "-device", &nic]);
    Ok(())
}

fn display(a: &mut Args, vm: &Vm) -> Result<()> {
    let window = if MAC { "cocoa,zoom-to-fit=on,full-grab=on" } else { "gtk,zoom-to-fit=on,show-menubar=off" };
    let arm = vm.arm();
    let gpu = vm.gpu.as_str();
    let card = match gpu {
        "passthrough" => {
            if !LINUX {
                bail!("GPU passthrough only works on Linux");
            }
            if vm.pci.is_empty() {
                bail!("choose the graphics card to pass through");
            }
            a.add(["-vga", "none", "-display", "none"]);
            for card in &vm.pci {
                a.add(["-device", &format!("vfio-pci,host={card}")]);
            }
            return Ok(());
        }
        "none" => {
            a.add(["-display", "none", "-vga", "none"]);
            return Ok(());
        }
        "vga" => "VGA",
        _ if arm && vm.windows() => "ramfb",
        "virtio-gl" => {
            if !gl_supported(&vm.arch) {
                bail!("this QEMU was built without 3D graphics (OpenGL). Choose Standard or Fast graphics");
            }
            let card = if arm { "virtio-gpu-gl-pci" } else { "virtio-vga-gl" };
            a.add(["-device", card, "-display", &format!("{window},gl={}", if MAC { "es" } else { "on" })]);
            return Ok(());
        }
        _ if arm => "virtio-gpu-pci",
        // Every Linux has its driver. It is faster than plain VGA, and follows
        // the size and the speed of the screen.
        "virtio" => "virtio-vga",
        _ if vm.linux() => "virtio-vga",
        _ => "VGA",
    };
    a.add(["-device", card, "-display", window]);
    Ok(())
}

pub fn gl_supported(arch: &str) -> bool {
    static KNOWN: LazyLock<Mutex<HashMap<String, bool>>> = LazyLock::new(Mutex::default);
    let mut known = KNOWN.lock();
    if let Some(v) = known.get(arch) {
        return *v;
    }
    let ask = || {
        let bin = locate(&format!("qemu-system-{arch}"))?;
        let display = if MAC { "cocoa,gl=es" } else { "gtk,gl=on" };
        let args = ["-machine", "none", "-S", "-display", display, "-qmp", "unix:/dev/null,server=on,wait=off"];
        let out = proc::run(&Ctx::new().within(Duration::from_secs(20)), hidden(bin).args(args), None).ok()?.both();
        let bad = ["OpenGL support", "Parameter 'gl'", "Invalid parameter", "failed"];
        // It cannot listen on /dev/null, so it always ends.
        Some(!bad.iter().any(|b| out.contains(b)))
    };
    let ok = !WINDOWS && ask().unwrap_or(false);
    known.insert(arch.into(), ok);
    ok
}

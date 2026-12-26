//! Gets QEMU on this computer when it is not there yet.

use super::qemu::{LINUX, MAC, WINDOWS, detect};
use crate::linuxsys;
use crate::proc::{self, Ctx};
use crate::util::hidden;
use anyhow::{Context, Result, bail};
use std::path::Path;

/// What each package manager of Linux calls the parts: a program that tells it
/// is there, and its command. Only the two kinds of processor the app uses.
const LINUXES: [(&str, &str); 5] = [
    ("apt-get", "apt-get install -y qemu-system-x86 qemu-system-arm qemu-system-gui qemu-utils ovmf qemu-efi-aarch64"),
    ("dnf", "dnf install -y qemu-system-x86 qemu-system-aarch64 qemu-img edk2-ovmf edk2-aarch64"),
    ("pacman", "pacman -S --needed --noconfirm qemu-desktop qemu-system-aarch64 edk2-ovmf edk2-aarch64"),
    ("zypper", "zypper --non-interactive install qemu-x86 qemu-arm qemu-tools qemu-ovmf-x86_64 qemu-uefi-aarch64"),
    ("apk", "apk add qemu-system-x86_64 qemu-system-aarch64 qemu-img qemu-modules ovmf"),
];

/// The command of this Linux. A system that is one fixed image has none: its
/// package manager cannot add anything while it runs.
fn linux() -> Option<&'static str> {
    if !LINUX || Path::new("/run/ostree-booted").exists() {
        return None;
    }
    LINUXES.iter().find(|w| proc::find(w.0).is_some()).map(|w| w.1)
}

/// What somebody can type in a terminal instead.
pub fn install_hint() -> String {
    match linux() {
        _ if MAC => "brew install qemu".into(),
        _ if WINDOWS => "winget install --id SoftwareFreedomConservancy.QEMU -e".into(),
        Some(c) if linuxsys::is_root() => c.into(),
        Some(c) => format!("sudo {c}"),
        None => "install the qemu and qemu-img packages of your system".into(),
    }
}

/// Whether the app can do it by itself here.
pub fn can_install() -> bool {
    WINDOWS || MAC || linux().is_some()
}

pub fn install(ctx: &Ctx) -> Result<()> {
    if detect().installed {
        return Ok(());
    }
    let out = if MAC {
        let brew = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"].into_iter().find(|p| Path::new(p).exists());
        let brew = brew.context("Homebrew is needed to install QEMU: run the command shown, after installing brew.sh")?;
        proc::run(ctx, hidden(brew).args(["install", "qemu"]), None)?
    } else if WINDOWS {
        let args = ["install", "--id", "SoftwareFreedomConservancy.QEMU", "-e", "--accept-package-agreements", "--accept-source-agreements"];
        proc::run(ctx, hidden("winget").args(args), None).map_err(|e| match e.downcast_ref::<std::io::Error>() {
            Some(io) if io.kind() == std::io::ErrorKind::NotFound => anyhow::anyhow!("this Windows has no winget. Install QEMU from qemu.org, then it is found by itself"),
            _ => e,
        })?
    } else {
        let Some(command) = linux() else { bail!("{}", install_hint()) };
        // An old list of packages names files that are gone. When it cannot be
        // renewed, the packages may still be there.
        let script = match command.strip_prefix("apt-get ") {
            Some(rest) => format!("export DEBIAN_FRONTEND=noninteractive; w='-o DPkg::Lock::Timeout=120'; apt-get $w update -q; exec apt-get $w {rest}"),
            None => format!("exec {command}"),
        };
        linuxsys::ask(ctx, &script)?
    };
    // What counts is whether it is there: winget also fails when it already was.
    if detect().installed {
        return Ok(());
    }
    if out.ok() {
        bail!("QEMU was installed, but cannot be found. Start espcrypt again");
    }
    let text = out.both();
    let lines: Vec<&str> = text.lines().collect();
    bail!("installing QEMU failed: {}", lines[lines.len().saturating_sub(3)..].join("\n"))
}

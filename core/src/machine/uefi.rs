//! The firmware a machine starts with, and the file where it keeps its own
//! settings.

use super::qemu::{find_firmware, firmware_dirs};
use super::{cache_dir, in_drive};
use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use std::io::Read;
use std::path::{Path, PathBuf};

const ARM_FLASH: u64 = 64 << 20;
/// The empty settings of the firmware for x64, for a QEMU that comes without.
const X64_VARS: &[u8] = include_bytes!("edk2-i386-vars.fd.gz");

#[derive(Clone, Debug, Default)]
pub struct Uefi {
    pub code: Option<PathBuf>,
    pub format: &'static str,
    /// 0 when the settings are in the firmware file itself.
    pub vars: u64,
}

pub fn file_size(p: &Path) -> Option<u64> {
    std::fs::metadata(p).ok().filter(|m| m.is_file()).map(|m| m.len())
}

fn x64_vars(code: u64) -> u64 {
    match code {
        c if c > 2 << 20 && c < 4 << 20 => (4 << 20) - c,
        c if c > 1 << 20 && c < 2 << 20 => (2 << 20) - c,
        _ => 0,
    }
}

pub fn find(arch: &str) -> Result<Uefi> {
    if arch == "aarch64" {
        let names = ["edk2-aarch64-code.fd", "QEMU_EFI-pflash.raw", "AAVMF_CODE.fd", "QEMU_CODE.fd", "aavmf-aarch64-code.bin", "QEMU_EFI.fd"];
        let code = find_firmware(&names).context("the UEFI firmware for ARM was not found (it ships with QEMU: edk2-aarch64-code.fd)")?;
        let short = file_size(&code).is_some_and(|s| s < ARM_FLASH);
        return Ok(Uefi { code: Some(if short { pad(&code)? } else { code }), format: "raw", vars: ARM_FLASH });
    }
    let raw = |code: PathBuf| Uefi { vars: x64_vars(file_size(&code).unwrap_or_default()), code: Some(code), format: "raw" };
    let big = ["edk2-x86_64-code.fd", "OVMF_CODE_4M.fd", "OVMF_CODE.4m.fd", "ovmf-x86_64-4m-code.bin"];
    let found = find_firmware(&big).map(raw);
    let found = found.or_else(|| Some(Uefi { code: Some(find_firmware(&["OVMF_CODE_4M.qcow2"])?), format: "qcow2", vars: 540672 }));
    Ok(found.or_else(|| find_firmware(&["OVMF_CODE.fd", "ovmf-x86_64-code.bin"]).map(raw)).unwrap_or_default())
}

/// QEMU wants the firmware for ARM to fill its whole flash.
fn pad(code: &Path) -> Result<PathBuf> {
    let mut data = std::fs::read(code)?;
    let out = cache_dir().join(format!("uefi-arm-{}.fd", data.len()));
    data.resize(ARM_FLASH as usize, 0);
    if std::fs::read(&out).ok().as_ref() != Some(&data) {
        std::fs::write(&out, data)?;
    }
    Ok(out)
}

pub fn vars_file(mount: &str, size: u64) -> PathBuf {
    let path = in_drive(mount, "vars.fd");
    if file_size(&path).is_none_or(|have| have == size) { path } else { in_drive(mount, &format!("vars-{}k.fd", size >> 10)) }
}

/// The settings of the firmware on the drive of a machine, made when they are
/// not there yet.
pub fn prepare_vars(mount: &str, arch: &str, fw: &Uefi) -> Option<PathBuf> {
    if fw.code.is_none() || fw.vars == 0 {
        return None;
    }
    let path = vars_file(mount, fw.vars);
    if file_size(&path) != Some(fw.vars) && make_vars(arch, &path, fw.vars).is_err() {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(path)
}

pub fn make_vars(arch: &str, path: &Path, size: u64) -> Result<()> {
    let arm = arch == "aarch64";
    let names = if arm {
        ["edk2-aarch64-vars.fd", "edk2-arm-vars.fd", "vars-template-pflash.raw", "AAVMF_VARS.fd", "QEMU_VARS.fd", "aavmf-aarch64-vars.bin"]
    } else {
        ["edk2-i386-vars.fd", "OVMF_VARS_4M.fd", "OVMF_VARS.4m.fd", "ovmf-x86_64-4m-vars.bin", "OVMF_VARS.fd", "ovmf-x86_64-vars.bin"]
    };
    let dirs = firmware_dirs();
    let files = dirs.iter().flat_map(|d| names.map(|n| d.join(n))).filter(|p| file_size(p) == Some(size));
    let data = match files.filter_map(|p| std::fs::read(p).ok()).next() {
        Some(d) => d,
        None if arm => vec![0; size as usize],
        None => {
            let mut b = Vec::new();
            GzDecoder::new(X64_VARS).read_to_end(&mut b)?;
            b
        }
    };
    if data.len() as u64 != size {
        bail!("no UEFI variable store of this size");
    }
    Ok(std::fs::write(path, data)?)
}

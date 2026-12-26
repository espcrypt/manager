//! On a Mac a machine is an app of its own, with its own name in the Dock.

use super::Vm;
use std::path::{Path, PathBuf};

#[cfg(not(target_os = "macos"))]
pub fn binary(qemu: &Path, _: &Vm) -> PathBuf {
    qemu.into()
}

#[cfg(not(target_os = "macos"))]
pub fn args(_: &Path, args: Vec<String>) -> Vec<String> {
    args
}

/// A copy of QEMU as an app; QEMU itself when that does not work.
#[cfg(target_os = "macos")]
pub fn binary(qemu: &Path, vm: &Vm) -> PathBuf {
    mac::app(qemu, vm).unwrap_or_else(|| qemu.into())
}

/// QEMU looks for its files next to itself, so the copy has to be told.
#[cfg(target_os = "macos")]
pub fn args(qemu: &Path, args: Vec<String>) -> Vec<String> {
    let data = qemu.canonicalize().ok().and_then(|q| q.parent()?.join("../share/qemu").canonicalize().ok());
    let more = data.map(|d| ["-L".into(), d.to_string_lossy().into_owned()]);
    more.into_iter().flatten().chain(args).collect()
}

#[cfg(target_os = "macos")]
mod mac {
    use super::super::{Vm, clean_name, folder};
    use anyhow::{Context, Result, bail};
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const HEAD: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
"#;

    fn icon() -> Option<PathBuf> {
        if let Some(p) = std::env::var_os("ESPCRYPT_VM_ICON").filter(|p| !p.is_empty()) {
            return Some(p.into());
        }
        let from = std::env::current_exe().ok()?.parent()?.join("../Resources");
        ["iconfile.icns", "vaulticon.icns"].iter().map(|n| from.join(n)).find(|p| p.exists())
    }

    pub fn app(qemu: &Path, vm: &Vm) -> Option<PathBuf> {
        let icon = icon()?;
        let real = qemu.canonicalize().ok()?;
        let st = fs::metadata(&real).ok()?;
        let name = match clean_name(&vm.name) {
            n if n.is_empty() => "Virtual machine".into(),
            n => n,
        };
        let bundle = folder("vm-windows").join(format!("{}.app", vm.id));
        let program = real.file_name()?.to_string_lossy().into_owned();
        let target = bundle.join("Contents/MacOS").join(&program);
        let stamp = bundle.with_extension("app.source");
        let want = format!("{}|{name}|{}|{}", real.display(), st.len(), st.mtime());
        if fs::read_to_string(&stamp).is_ok_and(|have| have == want) && target.exists() {
            return Some(target);
        }
        let _ = fs::remove_dir_all(&bundle);
        let make = || -> Result<()> {
            let inside = bundle.join("Contents");
            fs::create_dir_all(target.parent().context("no folder")?)?;
            fs::create_dir_all(inside.join("Resources"))?;
            fs::copy(&real, &target)?;
            fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            fs::copy(&icon, inside.join("Resources/vm.icns"))?;
            let keys = [
                ("CFBundleName", name.as_str()),
                ("CFBundleDisplayName", &name),
                ("CFBundleIdentifier", &format!("com.espcrypt.vm.{}", vm.id)),
                ("CFBundleExecutable", &program),
                ("CFBundleIconFile", "vm"),
                ("CFBundlePackageType", "APPL"),
                ("CFBundleVersion", "1"),
            ];
            let keys: String = keys.iter().map(|(k, v)| format!("<key>{k}</key><string>{v}</string>\n")).collect();
            let plist = format!("{HEAD}<plist version=\"1.0\"><dict>\n{keys}<key>NSHighResolutionCapable</key><true/>\n</dict></plist>\n");
            fs::write(inside.join("Info.plist"), plist)?;
            let rights = bundle.with_extension("app.entitlements");
            fs::write(&rights, format!("{HEAD}<plist version=\"1.0\"><dict><key>com.apple.security.hypervisor</key><true/></dict></plist>\n"))?;
            let signed = Command::new("codesign").args(["--force", "--sign", "-", "--entitlements"]).arg(rights).arg(&bundle).output()?;
            if !signed.status.success() {
                bail!("codesign: {}", String::from_utf8_lossy(&signed.stderr));
            }
            Ok(())
        };
        if make().is_err() {
            let _ = fs::remove_dir_all(&bundle);
            return None;
        }
        let _ = fs::write(stamp, want);
        Some(target)
    }
}

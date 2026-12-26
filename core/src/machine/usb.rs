//! USB devices of this computer that a machine can have.

use super::Vm;
use super::manager::Hooks;
use crate::proc::Ctx;
use anyhow::Result;
use serde::Serialize;
use std::collections::HashSet;

#[cfg(windows)]
#[path = "usb_windows.rs"]
mod os;

#[cfg(windows)]
pub use os::{ARG, run};

/// An espvault: a machine must not take over the board it runs on.
const BOARD: &str = "303a:";

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct UsbDevice {
    /// vendor:product, in small hex.
    pub id: String,
    pub name: String,
    /// False when this computer still has to allow the machine to use it: a
    /// WinUSB driver on Windows, access rights on Linux.
    pub ready: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub driver: String,
    /// A keyboard or mouse of this computer.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub input: bool,
    /// The only one.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub last: bool,
}

/// The USB devices of this computer, without hubs and boards.
pub fn list_usb() -> Vec<UsbDevice> {
    let mut seen = HashSet::new();
    let mut list = os::list();
    list.retain(|d| !d.id.starts_with(BOARD) && !d.id.starts_with("1d6b:") && seen.insert(d.id.clone()));
    list.sort_by_key(|d| d.name.to_lowercase());
    list
}

/// Makes the devices in take ready for machines, and gives those in back to
/// this computer. It asks for nothing when there is nothing to do.
pub fn share_usb(ctx: &Ctx, take: &[String], back: &[String]) -> Result<()> {
    os::share(ctx, take, back)
}

/// For a machine that starts: its devices may be new to this computer. Without
/// them it starts too.
pub(super) fn make_ready(ctx: &Ctx, vm: &Vm, hooks: &dyn Hooks) {
    if vm.usb.is_empty() {
        return;
    }
    hooks.progress("Getting its USB devices ready", 0, 0);
    if let Err(e) = share_usb(ctx, &vm.usb, &[]) {
        hooks.log("warn", format!("[VM] {} starts without a USB device: {e:#}", vm.name));
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::super::expert::split_usb;
    use super::*;
    use crate::linuxsys;
    use std::fmt::Write;
    use std::path::Path;

    pub fn list() -> Vec<UsbDevice> {
        let all = std::fs::read_dir("/sys/bus/usb/devices").into_iter().flatten().flatten();
        let look = |dir: &Path| {
            let read = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap_or_default().trim().to_string();
            let (v, p) = (read("idVendor").to_lowercase(), read("idProduct").to_lowercase());
            if v.len() != 4 || p.len() != 4 || read("bDeviceClass") == "09" {
                return None;
            }
            let name = format!("{} {}", read("manufacturer"), read("product")).trim().to_string();
            let node = read("busnum").parse().ok().zip(read("devnum").parse().ok()).map(|(b, n): (u32, u32)| format!("/dev/bus/usb/{b:03}/{n:03}"));
            Some(UsbDevice {
                id: format!("{v}:{p}"),
                name: if name.is_empty() { "USB device".into() } else { name },
                ready: node.is_none_or(|n| writable(&n)),
                ..Default::default()
            })
        };
        all.filter_map(|e| look(&e.path())).collect()
    }

    fn writable(path: &str) -> bool {
        // SAFETY: the path ends with a zero.
        std::ffi::CString::new(path).is_ok_and(|p| unsafe { libc::access(p.as_ptr(), libc::W_OK) } == 0)
    }

    fn rule(id: &str) -> Option<(String, String)> {
        let id = id.to_lowercase();
        let (v, p) = split_usb(&id)?;
        let text = format!(r#"SUBSYSTEM=="usb", ATTR{{idVendor}}=="{v}", ATTR{{idProduct}}=="{p}", TAG+="uaccess", MODE="0660""#);
        Some((format!("/etc/udev/rules.d/71-espcrypt-usb-{v}-{p}.rules"), text))
    }

    /// A udev rule for exactly that vendor and product lets this user open a
    /// device.
    pub fn share(ctx: &Ctx, take: &[String], back: &[String]) -> Result<()> {
        let mut script = String::new();
        let locked: Vec<String> = list_usb().into_iter().filter(|d| !d.ready).map(|d| d.id).collect();
        for (path, text) in take.iter().filter(|id| locked.contains(&id.to_lowercase())).filter_map(|id| rule(id)) {
            let _ = write!(script, "printf '%s\\n' '{text}' > {path} && ");
        }
        for (path, _) in back.iter().filter_map(|id| rule(id)).filter(|(p, _)| Path::new(p).exists()) {
            let _ = write!(script, "rm -f {path} && ");
        }
        if script.is_empty() {
            return Ok(());
        }
        script += "udevadm control --reload-rules && udevadm trigger --subsystem-match=usb && udevadm settle -t 5";
        linuxsys::admin(ctx, &[], "sh", &["-c", &script]).map(drop)
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use crate::proc;
    use serde_json::Value;
    use std::time::Duration;

    fn number(v: &Value) -> Option<String> {
        let s = v.as_str()?;
        let hex = s.get(s.find("0x")? + 2..)?.get(..4)?;
        hex.bytes().all(|b| b.is_ascii_hexdigit()).then(|| hex.to_lowercase())
    }

    fn walk(items: &Value, out: &mut Vec<UsbDevice>) {
        for i in items.as_array().into_iter().flatten() {
            let name = i["_name"].as_str().unwrap_or_default();
            if let Some((v, p)) = number(&i["vendor_id"]).zip(number(&i["product_id"])).filter(|_| !name.to_lowercase().contains("hub")) {
                out.push(UsbDevice { id: format!("{v}:{p}"), name: name.into(), ready: true, ..Default::default() });
            }
            walk(&i["_items"], out);
        }
    }

    pub fn list() -> Vec<UsbDevice> {
        let mut out = Vec::new();
        let mut ask = std::process::Command::new("/usr/sbin/system_profiler");
        if let Ok(r) = proc::run(&Ctx::new().within(Duration::from_secs(15)), ask.args(["SPUSBDataType", "-json"]), None) {
            let all: Value = serde_json::from_str(&r.out).unwrap_or_default();
            all["SPUSBDataType"].as_array().into_iter().flatten().for_each(|bus| walk(&bus["_items"], &mut out));
        }
        out
    }

    /// Nothing to do: a Mac lets machines use USB devices.
    pub fn share(_: &Ctx, _: &[String], _: &[String]) -> Result<()> {
        Ok(())
    }
}

//! A machine can only use a USB device with the WinUSB driver, which is a part
//! of Windows. Choosing it takes an administrator, so espcrypt starts itself
//! once more for just that, after the question of Windows.

use super::super::expert::split_usb;
use super::{BOARD, UsbDevice, list_usb};
use crate::proc::Ctx;
use crate::registry::{COMPUTER, Key, texts};
use crate::util::wide;
use crate::elevate;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashSet;
use std::io::Error;
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
use windows_sys::Win32::Devices::Properties::DEVPKEY_Device_BusReportedDeviceDesc;
use windows_sys::Win32::Foundation::{ERROR_NO_DRIVER_SELECTED, GetLastError};
use windows_sys::Win32::System::Registry::KEY_SET_VALUE;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::core::GUID;

/// Makes espcrypt do that instead of what it always does.
pub const ARG: &str = "--espcrypt-usb";

/// QEMU finds a device by this; it also tells that espcrypt chose the driver.
const MARK: &str = "{5E0C1B0A-6A0E-4C55-9E0B-3D1C6E70C2A7}";

const OK: u32 = 0;
const FAILED: u32 = 21;
const REBOOT: u32 = 22;
const UNKNOWN: u32 = 23;

const KEYBOARDS: GUID = GUID::from_u128(0x4d36e96b_e325_11ce_bfc1_08002be10318);
const MICE: GUID = GUID::from_u128(0x4d36e96f_e325_11ce_bfc1_08002be10318);

/// The devices that are connected now.
struct Devices(HDEVINFO);

impl Drop for Devices {
    fn drop(&mut self) {
        // SAFETY: the list is ours.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn win(ok: i32) -> Result<()> {
    if ok == 0 { Err(Error::last_os_error().into()) } else { Ok(()) }
}

type Device = SP_DEVINFO_DATA;

impl Devices {
    fn usb() -> Result<Devices> {
        Devices::get(null(), Some("USB"), DIGCF_PRESENT | DIGCF_ALLCLASSES)
    }

    fn get(class: *const GUID, from: Option<&str>, flags: u32) -> Result<Devices> {
        let from = from.map(wide);
        // SAFETY: the name ends with a zero.
        let h = unsafe { SetupDiGetClassDevsW(class, from.as_ref().map_or(null(), |f| f.as_ptr()), null_mut(), flags) };
        if h == -1 { Err(Error::last_os_error().into()) } else { Ok(Devices(h)) }
    }

    fn iter(&self) -> impl Iterator<Item = Device> {
        (0..).map_while(|i| {
            let mut d = Device { cbSize: size_of::<Device>() as u32, ..Default::default() };
            // SAFETY: d says its own size.
            (unsafe { SetupDiEnumDeviceInfo(self.0, i, &mut d) } != 0).then_some(d)
        })
    }

    fn path(&self, d: &Device) -> String {
        let mut b = [0; 512];
        // SAFETY: the size is that of the buffer.
        let ok = unsafe { SetupDiGetDeviceInstanceIdW(self.0, d, b.as_mut_ptr(), b.len() as u32, null_mut()) };
        if ok == 0 { String::new() } else { until_zero(&b) }
    }

    fn texts(&self, d: &Device, property: u32) -> Vec<String> {
        let (mut b, mut n) = (vec![0; 4096], 0);
        // SAFETY: the size is that of the buffer.
        let ok = unsafe { SetupDiGetDeviceRegistryPropertyW(self.0, d, property, null_mut(), b.as_mut_ptr(), b.len() as u32, &mut n) };
        if ok == 0 { vec![] } else { texts(&b[..(n as usize).min(4096)]) }
    }

    fn text(&self, d: &Device, property: u32) -> String {
        self.texts(d, property).first().map(|s| s.trim().into()).unwrap_or_default()
    }

    /// The name that the maker gave it; Windows often shows a kind instead.
    fn own_name(&self, d: &Device) -> String {
        let (mut b, mut n, mut kind) = (vec![0; 1024], 0, 0);
        // SAFETY: the size is that of the buffer.
        let ok = unsafe {
            SetupDiGetDevicePropertyW(self.0, d, &DEVPKEY_Device_BusReportedDeviceDesc, &mut kind, b.as_mut_ptr(), b.len() as u32, &mut n, 0)
        };
        let all = if ok == 0 { vec![] } else { texts(&b[..(n as usize).min(1024)]) };
        all.first().map(|s| s.trim().into()).unwrap_or_default()
    }

    fn find(path: &str) -> Result<(Devices, Device)> {
        let all = Devices::usb()?;
        let d = all.iter().find(|d| all.path(d).eq_ignore_ascii_case(path)).context("the USB device is not connected")?;
        Ok((all, d))
    }

    /// Installs a driver, or with none the one that Windows finds the best.
    /// Gives whether the computer has to restart for it.
    fn install(&self, d: &Device, driver: Option<&SP_DRVINFO_DATA_V2_W>, flags: u32) -> Result<bool, u32> {
        let mut reboot = 0;
        // SAFETY: the device is of this list, and the driver of the device.
        let ok = unsafe { DiInstallDevice(null_mut(), self.0, d, driver.map_or(null(), |d| d), flags, &mut reboot) };
        if ok == 0 { Err(unsafe { GetLastError() }) } else { Ok(reboot != 0) }
    }

    /// The general WinUSB driver of Windows, for any device.
    fn winusb(&self, d: &mut Device) -> Result<SP_DRVINFO_DATA_V2_W> {
        let mut root = [0; 260];
        let mut p = SP_DEVINSTALL_PARAMS_W { cbSize: size_of::<SP_DEVINSTALL_PARAMS_W>() as u32, ..Default::default() };
        // SAFETY: every structure says its own size.
        unsafe {
            GetSystemWindowsDirectoryW(root.as_mut_ptr(), 260);
            win(SetupDiGetDeviceInstallParamsW(self.0, d, &mut p))?;
            p.Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL;
            p.FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS;
            let inf = wide(format!(r"{}\INF\winusb.inf", until_zero(&root)));
            p.DriverPath[..inf.len()].copy_from_slice(&inf);
            win(SetupDiSetDeviceInstallParamsW(self.0, d, &p))?;
            win(SetupDiBuildDriverInfoList(self.0, d, SPDIT_CLASSDRIVER))?;
        }
        for i in 0.. {
            let mut drv = SP_DRVINFO_DATA_V2_W { cbSize: size_of::<SP_DRVINFO_DATA_V2_W>() as u32, ..Default::default() };
            // SAFETY: drv says its own size; the detail is as large as is told.
            unsafe {
                if SetupDiEnumDriverInfoW(self.0, d, SPDIT_CLASSDRIVER, i, &mut drv) == 0 {
                    break;
                }
                let mut b = [0u64; 1024];
                let detail = b.as_mut_ptr().cast::<SP_DRVINFO_DETAIL_DATA_W>();
                (*detail).cbSize = size_of::<SP_DRVINFO_DETAIL_DATA_W>() as u32;
                if SetupDiGetDriverInfoDetailW(self.0, d, &drv, detail, size_of_val(&b) as u32, null_mut()) == 0 {
                    continue;
                }
                let at = std::mem::offset_of!(SP_DRVINFO_DETAIL_DATA_W, HardwareID) / 2;
                let words = std::slice::from_raw_parts(b.as_ptr().cast::<u16>(), size_of_val(&b) / 2);
                if until_zero(&words[at..]).eq_ignore_ascii_case(r"USB\MS_COMP_WINUSB") {
                    return Ok(drv);
                }
            }
        }
        bail!("Windows has no WinUSB driver here")
    }

    fn restart(&self, d: &Device) -> Result<()> {
        let head = SP_CLASSINSTALL_HEADER { cbSize: size_of::<SP_CLASSINSTALL_HEADER>() as u32, InstallFunction: DIF_PROPERTYCHANGE };
        let p = SP_PROPCHANGE_PARAMS { ClassInstallHeader: head, StateChange: DICS_PROPCHANGE, Scope: DICS_FLAG_GLOBAL, HwProfile: 0 };
        // SAFETY: the size is that of the whole structure.
        unsafe {
            win(SetupDiSetClassInstallParamsW(self.0, d, &raw const p.ClassInstallHeader, size_of_val(&p) as u32))?;
            win(SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, self.0, d))
        }
    }
}

fn until_zero(b: &[u16]) -> String {
    String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
}

fn settings(path: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Enum\{path}")
}

/// A USB device as Windows has it: the whole device, not one of its parts.
struct Node {
    id: String,
    path: String,
    driver: String,
    name: String,
    /// Under which programs find it.
    marks: Vec<String>,
    keyboard: bool,
    mouse: bool,
}

impl Node {
    fn ready(&self) -> bool {
        match self.driver.to_lowercase().as_str() {
            "winusb" => !self.marks.is_empty(),
            "libusbk" | "libusb0" => true,
            _ => false,
        }
    }
}

/// vendor:product of USB\VID_1234&PID_5678\serial, and whether it is only a part
/// of the device.
fn of_path(path: &str) -> Option<(String, bool)> {
    let p = path.to_lowercase();
    let rest = p.strip_prefix(r"usb\vid_")?;
    let (v, rest) = rest.split_at_checked(4)?;
    let (p, rest) = rest.strip_prefix("&pid_")?.split_at_checked(4)?;
    let id = format!("{v}:{p}");
    split_usb(&id)?;
    Some((id, !rest.starts_with('\\')))
}

fn nodes() -> Result<Vec<Node>> {
    let all = Devices::usb().context("Windows did not tell which USB devices there are")?;
    let (mut types, mut points) = (HashSet::new(), HashSet::new());
    let mut out = Vec::new();
    for d in all.iter() {
        let path = all.path(&d);
        let Some((id, part)) = of_path(&path) else { continue };
        let kinds = all.texts(&d, SPDRP_COMPATIBLEIDS);
        for (set, kind) in [(&mut types, r"USB\Class_03&SubClass_01&Prot_01"), (&mut points, r"USB\Class_03&SubClass_01&Prot_02")] {
            if kinds.iter().any(|k| k == kind) {
                set.insert(id.clone());
            }
        }
        let driver = all.text(&d, SPDRP_SERVICE);
        if part || driver.to_lowercase().starts_with("usbhub") {
            continue;
        }
        let mut name = all.own_name(&d);
        if name.len() < 3 {
            name = all.text(&d, SPDRP_FRIENDLYNAME);
        }
        if name.is_empty() {
            name = all.text(&d, SPDRP_DEVICEDESC);
        }
        let marks = Key::open(COMPUTER, &format!(r"{}\Device Parameters", settings(&path))).map(|k| {
            let one = k.strings("DeviceInterfaceGUID");
            k.strings("DeviceInterfaceGUIDs").into_iter().chain(one).collect()
        });
        out.push(Node { id, path, driver, name, marks: marks.unwrap_or_default(), keyboard: false, mouse: false });
    }
    for n in &mut out {
        (n.keyboard, n.mouse) = (types.contains(&n.id), points.contains(&n.id));
    }
    Ok(out)
}

/// The keyboards or mice that are not on USB, as in a laptop.
fn others(class: &GUID) -> usize {
    let Ok(all) = Devices::get(class, None, DIGCF_PRESENT) else { return 0 };
    all.iter().filter(|d| !all.path(d).to_lowercase().starts_with(r"hid\vid_")).count()
}

pub fn list() -> Vec<UsbDevice> {
    let Ok(all) = nodes() else { return vec![] };
    let here = || all.iter().filter(|n| !n.ready() && !n.id.starts_with(BOARD));
    let keyboards = others(&KEYBOARDS) + here().filter(|n| n.keyboard).count();
    let mice = others(&MICE) + here().filter(|n| n.mouse).count();
    let device = |n: &Node| {
        let ready = n.ready();
        UsbDevice {
            id: n.id.clone(),
            name: n.name.clone(),
            ready,
            driver: n.driver.clone(),
            input: !ready && (n.keyboard || n.mouse),
            last: !ready && (n.keyboard && keyboards < 2 || n.mouse && mice < 2),
        }
    };
    all.iter().map(device).collect()
}

pub fn share(ctx: &Ctx, take: &[String], back: &[String]) -> Result<()> {
    let all = nodes()?;
    let known = list_usb();
    let mut args = vec![ARG.to_string()];
    for id in take {
        if !all.iter().any(|n| n.id == *id && !n.ready()) {
            continue;
        }
        if let Some(d) = known.iter().find(|d| d.id == *id && d.last) {
            bail!("{} stays with this computer: it is its only keyboard or mouse", d.name);
        }
        args.push(format!("+{id}"));
    }
    let ours = |n: &Node| n.marks.iter().any(|m| m == MARK) || old_driver(&n.path).is_some();
    args.extend(back.iter().filter(|id| all.iter().any(|n| n.id == **id && n.ready() && ours(n))).map(|id| format!("-{id}")));
    if args.len() == 1 {
        return Ok(());
    }
    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = elevate::start(&exe, &args).context("Windows did not allow it")?;
    let run = run.context("the USB device was not changed: Windows needs your OK for it")?;
    let ctx = ctx.within(Duration::from_secs(180));
    loop {
        match run.code() {
            Some(OK) => return Ok(()),
            Some(REBOOT) => bail!("restart this computer once, then the USB device is ready"),
            Some(_) => bail!("Windows did not change the driver of the USB device"),
            None if ctx.sleep(Duration::from_millis(200)) => {}
            None => bail!("Windows takes very long to change the driver"),
        }
    }
}

/// The driver file that Zadig made, for a device that was set up with an
/// earlier espcrypt.
fn old_driver(path: &str) -> Option<String> {
    let driver = Key::open(COMPUTER, &settings(path))?.string("Driver");
    let class = Key::open(COMPUTER, &format!(r"SYSTEM\CurrentControlSet\Control\Class\{driver}"))?;
    let (inf, by) = (class.string("InfPath"), class.string("ProviderName"));
    (inf.to_lowercase().starts_with("oem") && by.to_lowercase().contains("libwdi")).then_some(inf)
}

/// espcrypt as administrator. It takes +1234:5678 and -1234:5678, and can do
/// nothing else than choose between the driver of Windows for a device and
/// WinUSB.
pub fn run(args: &[String]) -> i32 {
    fn all(args: &[String]) -> Result<u32> {
        let split = |a: &String| match a.split_at_checked(1) {
            Some((how @ ("+" | "-"), id)) if split_usb(id).is_some() && !id.starts_with(BOARD) => Some((how == "+", id.to_string())),
            _ => None,
        };
        let Some(list) = args.iter().map(split).collect::<Option<Vec<_>>>() else { return Ok(UNKNOWN) };
        let mut reboot = false;
        for (take, id) in list {
            let found: Vec<Node> = nodes()?.into_iter().filter(|n| n.id == id).collect();
            if found.is_empty() {
                return Ok(UNKNOWN);
            }
            for n in found {
                reboot |= if take { take_it(&n.path)? } else { give_back(&n.path)? };
            }
        }
        Ok(if reboot { REBOOT } else { OK })
    }
    all(args).unwrap_or(FAILED) as i32
}

fn failed(code: u32) -> anyhow::Error {
    anyhow!("{}", Error::from_raw_os_error(code as i32))
}

/// Takes the driver of a device away. Windows only offers the drivers of the
/// kind that a device has, and without a driver it has none.
fn no_driver(path: &str) -> Result<bool> {
    let (all, d) = Devices::find(path)?;
    let reboot = all.install(&d, None, DIIDFLAG_INSTALLNULLDRIVER).map_err(failed)?;
    // Some devices, as a phone, need a moment.
    std::thread::sleep(Duration::from_millis(500));
    Ok(reboot)
}

fn take_it(path: &str) -> Result<bool> {
    let reboot = no_driver(path)?;
    let work = || -> Result<bool> {
        let (all, mut d) = Devices::find(path)?;
        let driver = all.winusb(&mut d)?;
        let again = all.install(&d, Some(&driver), 0).map_err(failed)?;
        // SAFETY: Windows gives a key that is ours, or -1.
        let key = unsafe { SetupDiOpenDevRegKey(all.0, &d, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_SET_VALUE) };
        if key as isize == -1 {
            return Err(Error::last_os_error().into());
        }
        unsafe { Key::from_raw(key) }.set_strings("DeviceInterfaceGUIDs", &[MARK])?;
        all.restart(&d)?;
        Ok(reboot || again)
    };
    work().inspect_err(|_| drop(own_driver(path)))
}

/// Lets Windows choose the driver again, as if the device were new.
fn give_back(path: &str) -> Result<bool> {
    if let Some(inf) = old_driver(path) {
        // SAFETY: the name ends with a zero.
        win(unsafe { SetupUninstallOEMInfW(wide(inf).as_ptr(), SUOI_FORCEDELETE, null()) })?;
    }
    if let Some(k) = Key::change(COMPUTER, &format!(r"{}\Device Parameters", settings(path))) {
        k.delete("DeviceInterfaceGUIDs");
    }
    Ok(no_driver(path)? | own_driver(path)?)
}

fn own_driver(path: &str) -> Result<bool> {
    let (all, d) = Devices::find(path)?;
    match all.install(&d, None, 0) {
        // Windows never had one for it.
        Err(ERROR_NO_DRIVER_SELECTED) => Ok(false),
        r => r.map_err(failed),
    }
}

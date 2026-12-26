//! The part that adds a disk to Windows, which only an administrator may do. It
//! is a service, so that Windows asks for that once, when it is put in place,
//! and not for every vault. It runs only while a vault is open.
//!
//! It is a copy of this program in a folder that only an administrator can
//! change. A program can ask it for one thing: connect the disk that this same
//! program offers on this computer. When that program ends, the disk goes away.

use super::system::{ours, there};
use crate::proc::Ctx;
use crate::util::{hidden, sleep_ms, wide};
use crate::{elevate, proc};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Error, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::Storage::IscsiDisc::*;
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

const NAME: &str = "espcrypt-disks";
const PIPE: &str = r"\\.\pipe\espcrypt-disks";
/// Goes up when an older service can no longer do what is asked.
const VERSION: u32 = 3;

/// Every disk of espcrypt has a name that starts with this.
const OURS: &str = "iqn.2026-12.nl.espcrypt:";
/// What Windows says when a program still holds a disk.
const HELD: u32 = 0xEFFF_0040;

const SERVE: &str = "--espcrypt-disk-service";
const PUT: &str = "--espcrypt-disk-install";
const DROP: &str = "--espcrypt-disk-remove";

/// Everybody who is signed in to this computer may start it and ask it.
const MAY_START: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRP;;;AU)";
const MAY_ASK: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)";
/// Reading and writing, without the right to make another pipe with this name.
const ASK: u32 = (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE;
/// Nothing that is asked or answered is longer than this.
const LONGEST: u64 = 64 << 10;

#[derive(Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase")]
pub enum Request {
    Open { port: u16, iqn: String, secret: String, letters: String, format: String, label: String },
    /// Closes the drive. Its disk is not used any more after this.
    Close { force: bool },
    /// Disconnects the disk, when it was taken out.
    Leave,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "lowercase")]
pub enum Reply {
    Hello { version: u32 },
    Open { letter: String },
    /// A program still uses the drive.
    Busy,
    Closed,
    Failed { text: String },
}

pub fn is_helper(args: &[String]) -> bool {
    args.first().is_some_and(|a| [SERVE, PUT, DROP].contains(&a.as_str()))
}

pub fn run(args: &[String]) -> i32 {
    let done = |r: Result<()>| match r {
        Ok(()) => 0,
        Err(e) => e.downcast_ref::<Error>().and_then(Error::raw_os_error).unwrap_or(1),
    };
    match args.first().map(String::as_str) {
        Some(PUT) => done(put()),
        Some(DROP) => done(drop_it()),
        _ => {
            let mut name = wide(NAME);
            let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(main) }, Default::default()];
            // SAFETY: the table ends with an empty line and lives until the end.
            i32::from(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0)
        }
    }
}

fn check(ok: i32) -> Result<()> {
    if ok != 0 { Ok(()) } else { Err(Error::last_os_error().into()) }
}

// Asking the service.

pub struct Pipe(BufReader<File>);

impl Pipe {
    fn read<T: for<'a> Deserialize<'a>>(&mut self) -> Result<Option<T>> {
        let mut line = String::new();
        if (&mut self.0).take(LONGEST).read_line(&mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&line)?))
    }

    fn write(&mut self, x: &impl Serialize) -> Result<()> {
        Ok(self.0.get_mut().write_all((serde_json::to_string(x)? + "\n").as_bytes())?)
    }

    pub fn ask(&mut self, r: &Request) -> Result<Reply> {
        self.write(r)?;
        self.read()?.context("the drive service of espcrypt stopped")
    }
}

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: it is open.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn opened(h: SC_HANDLE) -> std::io::Result<Handle> {
    if h.is_null() { Err(Error::last_os_error()) } else { Ok(Handle(h)) }
}

fn service(name: &str, access: u32) -> std::io::Result<Handle> {
    let name = wide(name);
    // SAFETY: the name ends with a zero.
    unsafe {
        let all = opened(OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT))?;
        opened(OpenServiceW(all.0, name.as_ptr(), access))
    }
}

/// The state and the process of a service.
fn state(s: &Handle) -> Result<(u32, u32)> {
    let (mut now, mut n) = (SERVICE_STATUS_PROCESS::default(), 0);
    // SAFETY: now is as big as is said.
    check(unsafe { QueryServiceStatusEx(s.0, SC_STATUS_PROCESS_INFO, (&raw mut now).cast(), size_of_val(&now) as u32, &mut n) })?;
    Ok((now.dwCurrentState, now.dwProcessId))
}

/// Starts a service and gives its process.
fn start(name: &str) -> std::result::Result<u32, Error> {
    let s = service(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    let began = Instant::now();
    loop {
        match state(&s).map_err(|_| Error::last_os_error())? {
            (SERVICE_RUNNING, pid) => return Ok(pid),
            (SERVICE_STOPPED, _) => {
                // SAFETY: it is open; there are no arguments.
                if unsafe { StartServiceW(s.0, 0, null()) } == 0 {
                    let e = Error::last_os_error();
                    if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                        return Err(e);
                    }
                }
            }
            _ => {}
        }
        if began.elapsed() > Duration::from_secs(30) {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        sleep_ms(50);
    }
}

/// Starts the service ahead of time when it is in place. That takes a moment,
/// in which something else can go on.
pub fn get_ready() {
    std::thread::spawn(|| start(NAME));
}

/// Connects to the service, which is put in place first when that is needed.
pub fn connect(ctx: &Ctx) -> Result<Pipe> {
    for again in [false, true] {
        match reach(ctx) {
            Ok(Some(p)) => return Ok(p),
            Ok(None) if again => bail!("the drive service of espcrypt is too old"),
            Err(e) if again => return Err(e.context("the drive service of espcrypt did not start")),
            _ => {}
        }
        ctx.check()?;
        let me = std::env::current_exe()?.to_string_lossy().into_owned();
        let run = elevate::start(&me, &[PUT]).context("the part of espcrypt that opens drives could not be put in place")?;
        let Some(run) = run else {
            bail!("espcrypt needs administrator rights once, to put the part in place that opens vaults as a drive; the request was declined");
        };
        let code = loop {
            match run.code() {
                Some(c) => break c,
                None if !ctx.sleep(Duration::from_millis(100)) => return Err(anyhow!("cancelled")),
                None => {}
            }
        };
        if code != 0 {
            bail!("the part of espcrypt that opens drives could not be put in place: {}", Error::from_raw_os_error(code as i32));
        }
    }
    unreachable!("the second time returns")
}

/// None when the service is too old.
fn reach(ctx: &Ctx) -> Result<Option<Pipe>> {
    let began = Instant::now();
    loop {
        let pid = start(NAME)?;
        match File::options().access_mode(ASK).security_qos_flags(SECURITY_IDENTIFICATION).open(PIPE) {
            Ok(f) => {
                let mut who = 0;
                // SAFETY: the pipe is open. Another program can make a pipe with
                // this name; the secret is not for that one.
                check(unsafe { GetNamedPipeServerProcessId(f.as_raw_handle(), &mut who) })?;
                if who != pid {
                    bail!("another program took the place of the drive service");
                }
                let mut p = Pipe(BufReader::new(f));
                return match p.read()? {
                    Some(Reply::Hello { version }) => Ok((version >= VERSION).then_some(p)),
                    _ => bail!("the drive service gave a strange answer"),
                };
            }
            Err(e) if began.elapsed() > Duration::from_secs(10) => return Err(e.into()),
            Err(_) if !ctx.sleep(Duration::from_millis(50)) => bail!("cancelled"),
            Err(_) => {}
        }
    }
}

// Putting it in place, as administrator.

fn home() -> Result<PathBuf> {
    let mut p = null_mut();
    // SAFETY: p gets a text that ends with a zero. It is not from a variable,
    // which the user could have changed. The few bytes are not given back.
    unsafe {
        if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut p) != 0 {
            bail!("no folder for programs");
        }
        let len = (0..).take_while(|i| *p.add(*i) != 0).count();
        Ok(PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(p, len))).join("espcrypt"))
    }
}

fn security(text: &str) -> Result<PSECURITY_DESCRIPTOR> {
    let mut d = null_mut();
    // SAFETY: the text ends with a zero. It lives as long as the process.
    check(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(text).as_ptr(), 1, &mut d, null_mut()) })?;
    Ok(d)
}

fn stop(s: &Handle) -> Result<()> {
    let mut now = SERVICE_STATUS::default();
    // SAFETY: it is open.
    unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut now) };
    let began = Instant::now();
    while state(s)?.0 != SERVICE_STOPPED {
        if began.elapsed() > Duration::from_secs(60) {
            bail!("the old service does not stop");
        }
        sleep_ms(100);
    }
    Ok(())
}

/// The program of the service, or nothing in a build without it.
static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/disks"));

fn put() -> Result<()> {
    let old = service(NAME, SERVICE_ALL_ACCESS);
    if let Ok(s) = &old {
        stop(s)?;
    }
    let dir = home()?;
    std::fs::create_dir_all(&dir)?;
    let (exe, new) = (dir.join("espcrypt-disks.exe"), dir.join("espcrypt-disks.new"));
    if PROGRAM.is_empty() {
        std::fs::copy(std::env::current_exe()?, &new)?;
    } else {
        std::fs::write(&new, crate::packed::open(PROGRAM))?;
    }
    std::fs::rename(&new, &exe)?;
    let (name, shown, line) = (wide(NAME), wide("espcrypt vault drives"), wide(format!("\"{}\" {SERVE}", exe.display())));
    // SAFETY: the texts end with a zero, and the handles are open.
    unsafe {
        let s = match old {
            Ok(s) => {
                let ok = ChangeServiceConfigW(
                    s.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, line.as_ptr(), null(), null_mut(), null(),
                    null(), null(), shown.as_ptr(),
                );
                check(ok)?;
                s
            }
            Err(_) => {
                let all = opened(OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS))?;
                opened(CreateServiceW(
                    all.0, name.as_ptr(), shown.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL, line.as_ptr(), null(), null_mut(), null(), null(), null(),
                ))?
            }
        };
        check(SetServiceObjectSecurity(s.0, DACL_SECURITY_INFORMATION, security(MAY_START)?))
    }
}

fn drop_it() -> Result<()> {
    if let Ok(s) = service(NAME, SERVICE_ALL_ACCESS) {
        stop(&s)?;
        // SAFETY: it is open.
        check(unsafe { DeleteService(s.0) })?;
    }
    let dir = home()?;
    let _ = std::fs::remove_file(dir.join("espcrypt-disks.exe"));
    let _ = std::fs::remove_dir(dir);
    Ok(())
}

/// Takes the service away again. Windows asks for administrator rights.
pub fn remove() -> Result<()> {
    if service(NAME, SERVICE_QUERY_STATUS).is_err() {
        return Ok(());
    }
    let me = std::env::current_exe()?.to_string_lossy().into_owned();
    let Some(run) = elevate::start(&me, &[DROP])? else { bail!("the request for administrator rights was declined") };
    while run.code().is_none() {
        sleep_ms(100);
    }
    Ok(())
}

// The service itself.

static STATUS: AtomicUsize = AtomicUsize::new(0);
static OPEN: Mutex<Vec<Arc<Connected>>> = Mutex::new(Vec::new());
/// Programs that are connected now.
static CLIENTS: AtomicUsize = AtomicUsize::new(0);

fn say(now: u32) {
    let accept = if now == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN } else { 0 };
    let s = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: now,
        dwControlsAccepted: accept,
        dwWaitHint: 60_000,
        ..Default::default()
    };
    // SAFETY: Windows gave this handle.
    unsafe { SetServiceStatus(STATUS.load(SeqCst) as _, &s) };
}

unsafe extern "system" fn control(what: u32, _: u32, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> u32 {
    if [SERVICE_CONTROL_STOP, SERVICE_CONTROL_PRESHUTDOWN].contains(&what) {
        say(SERVICE_STOP_PENDING);
        std::thread::spawn(|| {
            let all: Vec<_> = OPEN.lock().drain(..).collect();
            for c in all {
                c.close(true);
                c.leave();
            }
            end();
        });
    }
    NO_ERROR
}

fn end() -> ! {
    say(SERVICE_STOPPED);
    std::process::exit(0)
}

unsafe extern "system" fn main(_: u32, _: *mut windows_sys::core::PWSTR) {
    // SAFETY: the name ends with a zero.
    let h = unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), null()) };
    STATUS.store(h as usize, SeqCst);
    say(SERVICE_START_PENDING);
    std::thread::spawn(|| start("MSiSCSI"));
    std::thread::spawn(sweep);
    std::thread::spawn(|| {
        let mut quiet = 0;
        while quiet < 60 {
            sleep_ms(1000);
            quiet = if CLIENTS.load(SeqCst) == 0 { quiet + 1 } else { 0 };
        }
        end();
    });
    if let Err(e) = listen() {
        eprintln!("{e:#}");
        end();
    }
}

fn listen() -> Result<()> {
    let who = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security(MAY_ASK)?,
        bInheritHandle: 0,
    };
    let name = wide(PIPE);
    let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
    loop {
        // SAFETY: the pointers are good, and the handle is ours.
        let pipe = unsafe {
            let how = PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
            let h = CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_DUPLEX | first, how, PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &who);
            if h == INVALID_HANDLE_VALUE {
                return Err(Error::last_os_error().into());
            }
            OwnedHandle::from_raw_handle(h)
        };
        if std::mem::take(&mut first) != 0 {
            say(SERVICE_RUNNING);
        }
        // SAFETY: the pipe is open.
        if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } == 0 && Error::last_os_error().raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
            continue;
        }
        CLIENTS.fetch_add(1, SeqCst);
        std::thread::spawn(move || {
            let mut mine = None;
            let _ = talk(Pipe(BufReader::new(File::from(pipe))), &mut mine);
            if let Some(c) = mine {
                // Nobody offers that disk any more. A letter of a closed drive may be of another one now.
                if *c.stand.lock() == Stand::Open {
                    c.take_letter();
                }
                c.close(true);
                forget(&c);
            }
            CLIENTS.fetch_sub(1, SeqCst);
        });
    }
}

fn forget(c: &Arc<Connected>) {
    OPEN.lock().retain(|o| !Arc::ptr_eq(o, c));
    c.leave();
}

fn talk(mut p: Pipe, mine: &mut Option<Arc<Connected>>) -> Result<()> {
    let mut who = 0;
    // SAFETY: the pipe is open.
    check(unsafe { GetNamedPipeClientProcessId(p.0.get_ref().as_raw_handle(), &mut who) })?;
    p.write(&Reply::Hello { version: VERSION })?;
    while let Some(r) = p.read()? {
        let failed = |e: anyhow::Error| Reply::Failed { text: format!("{e:#}") };
        let reply = match r {
            Request::Open { .. } if mine.is_some() => failed(anyhow!("one disk at a time")),
            Request::Open { port, iqn, secret, letters, format, label } => match Connected::new(who, port, &iqn, &secret) {
                Ok(mut c) => {
                    let shown = c.show(&letters, &format, &label);
                    let c = mine.insert(Arc::new(c));
                    OPEN.lock().push(c.clone());
                    match shown {
                        Ok(()) => Reply::Open { letter: c.letter.clone() },
                        Err(e) => {
                            c.close(true);
                            failed(e)
                        }
                    }
                }
                Err(e) => failed(e),
            },
            Request::Close { force } => if mine.as_ref().is_none_or(|c| c.close(force)) { Reply::Closed } else { Reply::Busy },
            Request::Leave => {
                if let Some(c) = mine.take() {
                    c.close(true);
                    forget(&c);
                }
                Reply::Closed
            }
        };
        p.write(&reply)?;
    }
    Ok(())
}

#[derive(PartialEq)]
enum Stand {
    Open,
    Closed,
    Left,
}

/// A disk that is connected.
struct Connected {
    session: ISCSI_UNIQUE_SESSION_ID,
    stand: Mutex<Stand>,
    iqn: Vec<u16>,
    /// Its number, once Windows shows it.
    disk: Option<u32>,
    /// The name of the volume that Windows gave it.
    volume: Vec<u16>,
    letter: String,
}

fn iscsi(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        c if c < 0x1_0000 => Err(Error::from_raw_os_error(c as i32).into()),
        c => bail!("iSCSI error {c:#x}"),
    }
}

/// Whether this process listens on this port of this computer.
fn listens(process: u32, port: u16) -> bool {
    let mut b = vec![0u32; 1 << 16];
    let mut n = (b.len() * 4) as u32;
    // SAFETY: b is n bytes.
    if unsafe { GetExtendedTcpTable(b.as_mut_ptr().cast(), &mut n, 0, 2, TCP_TABLE_OWNER_PID_LISTENER, 0) } != 0 {
        return false;
    }
    let rows = b[1..].chunks_exact(size_of::<MIB_TCPROW_OWNER_PID>() / 4).take(b[0] as usize);
    // State, address, port, their address, their port, process.
    rows.into_iter().any(|r| r[1] == u32::from_ne_bytes([127, 0, 0, 1]) && u16::from_be(r[2] as u16) == port && r[5] == process)
}

fn open(path: &[u16], access: u32) -> Result<OwnedHandle> {
    // SAFETY: the path ends with a zero.
    unsafe {
        let h = CreateFileW(path.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut());
        if h == INVALID_HANDLE_VALUE { Err(Error::last_os_error().into()) } else { Ok(OwnedHandle::from_raw_handle(h)) }
    }
}

fn tell<I, O: Default>(h: &OwnedHandle, code: u32, ask: Option<&I>) -> Result<O> {
    let (mut out, mut n) = (O::default(), 0);
    let from = ask.map_or((null(), 0), |a| ((a as *const I).cast(), size_of::<I>() as u32));
    let to = if size_of::<O>() == 0 { null_mut() } else { (&raw mut out).cast() };
    // SAFETY: the sizes are those of what the pointers point to.
    check(unsafe { DeviceIoControl(h.as_raw_handle(), code, from.0, from.1, to, size_of::<O>() as u32, &mut n, null_mut()) })?;
    Ok(out)
}

/// Turns a disk on or off. Never one that is not from espcrypt.
fn set_offline(disk: u32, offline: bool) -> Result<()> {
    let name = format!(r"\\.\PhysicalDrive{disk}");
    if !ours(&name) {
        bail!("this is not a disk of espcrypt");
    }
    let h = open(&wide(name), GENERIC_READ | GENERIC_WRITE)?;
    let s = SET_DISK_ATTRIBUTES {
        Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
        Attributes: if offline { DISK_ATTRIBUTE_OFFLINE } else { 0 },
        AttributesMask: DISK_ATTRIBUTE_OFFLINE | if offline { 0 } else { DISK_ATTRIBUTE_READ_ONLY },
        ..Default::default()
    };
    tell::<_, ()>(&h, IOCTL_DISK_SET_DISK_ATTRIBUTES, Some(&s))?;
    let _ = tell::<(), ()>(&h, IOCTL_DISK_UPDATE_PROPERTIES, None);
    Ok(())
}

/// Calls f until it gives something.
fn wait<T>(most: u64, what: &str, mut f: impl FnMut() -> Option<T>) -> Result<T> {
    let began = Instant::now();
    loop {
        if let Some(x) = f() {
            return Ok(x);
        }
        if began.elapsed() > Duration::from_secs(most) {
            bail!("{what}");
        }
        sleep_ms(10);
    }
}

/// The disks that Windows has from a session.
fn disks(mut session: ISCSI_UNIQUE_SESSION_ID) -> Vec<u32> {
    let (mut n, mut all) = (4, [ISCSI_DEVICE_ON_SESSIONW::default(); 4]);
    // SAFETY: there is room for n of them.
    let n = if unsafe { GetDevicesForIScsiSessionW(&mut session, &mut n, all.as_mut_ptr()) } == 0 { n.min(4) } else { 0 };
    let at = all[..n as usize].iter().map(|d| d.StorageDeviceNumber);
    at.filter(|d| d.DeviceType == FILE_DEVICE_DISK).map(|d| d.DeviceNumber).collect()
}

/// Ends a session. Windows refuses that for as long as a program holds the
/// disk, and takes seconds to say so. Without its target the disk is gone after
/// a minute, whoever holds it.
fn sign_out(mut session: ISCSI_UNIQUE_SESSION_ID, iqn: &[u16]) {
    let began = Instant::now();
    // SAFETY: session is one that Windows gave.
    while unsafe { LogoutIScsiTarget(&mut session) } == HELD && began.elapsed() < Duration::from_secs(300) {
        sleep_ms(1000);
    }
    // SAFETY: the name ends with a zero.
    unsafe { RemoveIScsiStaticTargetW(iqn.as_ptr()) };
}

/// The disks of espcrypt that have no connection now.
fn lost() -> Vec<(ISCSI_UNIQUE_SESSION_ID, Vec<u16>)> {
    let (mut b, mut n) = (vec![0u64; 8 << 10], 0);
    let mut size = size_of_val(&b[..]) as u32;
    // SAFETY: b is size bytes and aligned for what comes in it, and the names
    // in there end with a zero.
    unsafe {
        let all = b.as_mut_ptr().cast::<ISCSI_SESSION_INFOW>();
        if GetIScsiSessionListW(&mut size, &mut n, all) != 0 {
            return vec![];
        }
        let name = |p: *const u16| (0..).map(|i| *p.add(i)).take_while(|c| *c != 0).chain([0]).collect::<Vec<_>>();
        let all = std::slice::from_raw_parts(all, n as usize).iter();
        let lost = all.filter(|s| s.ConnectionCount == 0 && !s.TargetNodeName.is_null()).map(|s| (s.SessionId, name(s.TargetNodeName)));
        lost.filter(|(_, n)| String::from_utf16_lossy(n).starts_with(OURS)).collect()
    }
}

/// Ends the sessions of programs that were stopped by force, when this was not
/// there to do it. Windows keeps calling them, and sets up the next disk as one
/// that it has never seen, which takes a second or two.
fn sweep() {
    sleep_ms(2000);
    let first = lost();
    if first.is_empty() {
        return;
    }
    // One that only lost its connection has it back by then.
    sleep_ms(15_000);
    for (id, name) in lost().into_iter().filter(|(_, n)| first.iter().any(|(_, f)| f == n)) {
        CLIENTS.fetch_add(1, SeqCst);
        std::thread::spawn(move || {
            sign_out(id, &name);
            CLIENTS.fetch_sub(1, SeqCst);
        });
    }
}

/// The volume on this disk, without the backslash at the end.
fn volume_on(disk: u32) -> Option<Vec<u16>> {
    let mut name = [0u16; 64];
    // SAFETY: the sizes are right, and h is closed once.
    unsafe {
        let h = FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut found = None;
        loop {
            let mut plain: Vec<u16> = name.iter().copied().take_while(|c| *c != 0).collect();
            plain.pop();
            plain.push(0);
            let at = open(&plain, 0).and_then(|v| tell::<(), STORAGE_DEVICE_NUMBER>(&v, IOCTL_STORAGE_GET_DEVICE_NUMBER, None));
            if at.is_ok_and(|n| n.DeviceType == FILE_DEVICE_DISK && n.DeviceNumber == disk) {
                found = Some(plain);
                break;
            }
            if FindNextVolumeW(h, name.as_mut_ptr(), name.len() as u32) == 0 {
                break;
            }
        }
        FindVolumeClose(h);
        found
    }
}

fn root(letter: char) -> Vec<u16> {
    wide(format!(r"{letter}:\"))
}

/// The letter that a volume has already: Windows remembers it when the drive
/// went away by force.
fn letter_of(volume: &[u16]) -> Option<char> {
    let (mut b, mut n) = ([0u16; 512], 0);
    // SAFETY: b has the room that is said, and the name ends with a zero.
    let ok = unsafe { GetVolumePathNamesForVolumeNameW(volume.as_ptr(), b.as_mut_ptr(), b.len() as u32, &mut n) };
    let all = String::from_utf16_lossy(&b);
    all.split('\0').take_while(|p| ok != 0 && !p.is_empty()).find(|p| p.len() == 3)?.chars().next()
}

impl Connected {
    fn new(process: u32, port: u16, iqn: &str, secret: &str) -> Result<Connected> {
        if !iqn.starts_with(OURS) || !listens(process, port) {
            bail!("only the disk of the program that asks can be connected");
        }
        start("MSiSCSI").context("the iSCSI service of Windows does not start")?;
        let mut portal = ISCSI_TARGET_PORTALW { Socket: port, ..Default::default() };
        portal.Address[..9].copy_from_slice(&wide("127.0.0.1")[..9]);
        let name = wide(iqn);
        let mut group = ISCSI_TARGET_PORTAL_GROUPW { Count: 1, Portals: [portal] };
        let mut session = ISCSI_UNIQUE_SESSION_ID::default();
        let mut line = ISCSI_UNIQUE_SESSION_ID::default();
        let (mut user, mut password) = (b"espcrypt".to_vec(), secret.as_bytes().to_vec());
        let mut login = ISCSI_LOGIN_OPTIONS {
            // Which of the fields count: name, password and how to sign in.
            InformationSpecified: 0x20 | 0x40 | 0x80,
            AuthType: ISCSI_CHAP_AUTH_TYPE,
            UsernameLength: user.len() as u32,
            PasswordLength: password.len() as u32,
            Username: user.as_mut_ptr(),
            Password: password.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: everything lives until after the calls.
        unsafe {
            iscsi(AddIScsiStaticTargetW(name.as_ptr(), null(), 0, false, null_mut(), null_mut(), &mut group)).context("adding the disk")?;
            let code = LoginIScsiTargetW(
                name.as_ptr(), false, null(), u32::MAX, &mut portal, 0, null_mut(), &mut login, 0, null(), false, &mut session, &mut line,
            );
            if let Err(e) = iscsi(code) {
                RemoveIScsiStaticTargetW(name.as_ptr());
                return Err(e.context("connecting the disk"));
            }
        }
        Ok(Connected { session, stand: Mutex::new(Stand::Open), iqn: name, disk: None, volume: vec![], letter: String::new() })
    }

    /// Makes it a drive.
    fn show(&mut self, letters: &str, format: &str, label: &str) -> Result<()> {
        // Windows can wait a minute for another disk that lost its connection.
        let disk = wait(75, "Windows did not show the vault as a disk", || disks(self.session).first().copied())?;
        wait(10, "Windows did not turn the disk on", || set_offline(disk, false).ok())?;
        self.disk = Some(disk);
        self.volume = wait(30, "Windows did not find the vault on the disk", || volume_on(disk))?;
        let mut name = self.volume.clone();
        name.insert(name.len() - 1, u16::from(b'\\'));
        let free = |c: &char| c.is_ascii_uppercase();
        let mut letter = letter_of(&name);
        if let Some(l) = letter.take_if(|l| !letters.contains(*l)) {
            // SAFETY: the text ends with a zero.
            unsafe { DeleteVolumeMountPointW(root(l).as_ptr()) };
        }
        // SAFETY: both texts end with a zero.
        let give = |c: &char| unsafe { SetVolumeMountPointW(root(*c).as_ptr(), name.as_ptr()) } != 0;
        let letter = letter.or_else(|| letters.chars().filter(free).find(give));
        let Some(letter) = letter else { bail!("no drive letter is free") };
        self.letter = letter.into();
        if !format.is_empty() {
            make(letter, format, label)?;
        }
        Ok(())
    }

    /// Closes the drive, so that everything is on the disk and nothing uses it
    /// any more. False when a program still does.
    fn close(&self, force: bool) -> bool {
        let mut stand = self.stand.lock();
        if *stand != Stand::Open {
            return true;
        }
        if !self.volume.is_empty() {
            if let Ok(v) = open(&self.volume, GENERIC_READ | GENERIC_WRITE) {
                // SAFETY: it is open.
                unsafe { FlushFileBuffers(v.as_raw_handle()) };
                let lock = || tell::<(), ()>(&v, FSCTL_LOCK_VOLUME, None).ok();
                if wait(if force { 2 } else { 3 }, "in use", lock).is_err() && !force {
                    return false;
                }
                let _ = tell::<(), ()>(&v, FSCTL_DISMOUNT_VOLUME, None);
            }
            self.take_letter();
        }
        if let Some(disk) = self.disk {
            let _ = set_offline(disk, true);
        }
        *stand = Stand::Closed;
        true
    }

    fn take_letter(&self) {
        if let Some(l) = self.letter.chars().next() {
            // SAFETY: the text ends with a zero.
            unsafe { DeleteVolumeMountPointW(root(l).as_ptr()) };
        }
    }

    /// Disconnects the disk. Nobody has to wait for that when a program still
    /// holds it, such as Task Manager: the vault is closed already.
    fn leave(&self) {
        if std::mem::replace(&mut *self.stand.lock(), Stand::Left) == Stand::Left {
            return;
        }
        let (tell, left) = std::sync::mpsc::channel();
        let (session, name) = (self.session, self.iqn.clone());
        CLIENTS.fetch_add(1, SeqCst);
        std::thread::spawn(move || {
            // Windows needs a moment to see that the disk was taken out.
            let _ = wait(1, "still there", || disks(session).is_empty().then_some(()));
            sign_out(session, &name);
            let _ = tell.send(());
            CLIENTS.fetch_sub(1, SeqCst);
        });
        let _ = left.recv_timeout(Duration::from_secs(2));
    }
}

/// Makes a file system with the program of Windows for that.
fn make(letter: char, kind: &str, label: &str) -> Result<()> {
    let kinds: &[&str] = match kind {
        "NTFS" => &["NTFS"],
        "ReFS" => &["ReFS"],
        // The newer one does not fit on a small disk.
        "FAT" => &["FAT32", "FAT"],
        _ => bail!("Windows cannot make the file system {kind:?}"),
    };
    if !there(&letter.to_string()) {
        bail!("{letter}: is not a vault");
    }
    let label: String = label.chars().filter(|c| c.is_alphanumeric() || " -_".contains(*c)).take(11).collect();
    let tool = std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), PathBuf::from).join(r"System32\format.com");
    let mut said = String::new();
    for kind in kinds {
        let mut cmd = hidden(&tool);
        cmd.args([format!("{letter}:"), format!("/FS:{kind}"), "/Q".into(), "/X".into(), "/Y".into(), "/V:Vault".into()]);
        let o = proc::run(&Ctx::new().within(Duration::from_secs(600)), &mut cmd, None)?;
        if o.ok() {
            // The tool above does not take a name with a space in it.
            // SAFETY: both texts end with a zero.
            unsafe { SetVolumeLabelW(root(letter).as_ptr(), wide(label.trim()).as_ptr()) };
            return Ok(());
        }
        said = o.both();
    }
    bail!("making the file system failed: {said}")
}

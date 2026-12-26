//! The picture of a machine straight from the memory of QEMU. Its VNC server
//! sends 33 pictures a second at most; here the machine itself sets the pace,
//! and it hears how fast the monitor is.

use super::dbus::{self, In, Out};
use anyhow::{Context, Result, bail};
use base64::Engine;
use espcrypt_core::machine::socket::{self, Socket};
use espcrypt_ui::screen::{Part, Picture, Source};
use eframe::egui::Color32;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Networking::WinSock::{WSADuplicateSocketW, WSAIoctl, WSAPROTOCOL_INFOW};
use windows_sys::Win32::System::Memory::{FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, UnmapViewOfFile};

const CONSOLE: &str = "/org/qemu/Display1/Console_0";
const LISTENER: &str = "org.qemu.Display1.Listener";
const PEER_PID: u32 = 0x5800_0100;
const WAIT: Duration = Duration::from_secs(10);

/// The memory of a picture, which QEMU shares.
struct Shared {
    section: usize,
    view: usize,
    offset: usize,
    stride: usize,
}

impl Shared {
    fn open(section: u64, offset: usize, [w, h]: [usize; 2], stride: usize) -> Result<Shared> {
        let mut s = Shared { section: section as usize, view: 0, offset, stride };
        if w == 0 || h == 0 || w > 16384 || h > 16384 || stride < w * 4 || stride > 1 << 20 {
            bail!("this picture cannot be shown");
        }
        // SAFETY: Windows checks the handle, and that this much is there.
        let at = unsafe { MapViewOfFile(s.section as HANDLE, FILE_MAP_READ, 0, 0, offset + stride * h) };
        if at.Value.is_null() {
            return Err(std::io::Error::last_os_error().into());
        }
        s.view = at.Value as usize;
        Ok(s)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: both belong to this alone.
        unsafe {
            if self.view != 0 {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.view as *mut _ });
            }
            CloseHandle(self.section as HANDLE);
        }
    }
}

impl Source for Shared {
    fn read(&self, p: Part) -> Vec<Color32> {
        let mut out = Vec::with_capacity(p.w * p.h);
        for y in p.y..p.y + p.h {
            // The machine writes here at the same time: a point can be half of
            // the next picture, which comes right after this one.
            // SAFETY: open looked that the whole picture is in the view, and a
            // part is always inside the picture.
            let line = unsafe { std::slice::from_raw_parts((self.view as *const [u8; 4]).byte_add(self.offset + y * self.stride + p.x * 4), p.w) };
            out.extend(line.iter().map(|c| Color32::from_rgb(c[2], c[1], c[0])));
        }
        out
    }
}

/// A picture that came in the message itself.
struct Copied {
    width: usize,
    all: Mutex<Vec<Color32>>,
}

impl Source for Copied {
    fn read(&self, p: Part) -> Vec<Color32> {
        let all = self.all.lock();
        (p.y..p.y + p.h).flat_map(|y| &all[y * self.width + p.x..][..p.w]).copied().collect()
    }
}

type Asked = Mutex<HashMap<u32, Sender<bool>>>;

struct Inner {
    main: Socket,
    listen: Mutex<Option<Socket>>,
    asked: Asked,
    serial: AtomicU32,
    gone: AtomicBool,
}

pub struct Direct(Arc<Inner>);

impl Drop for Direct {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn peer(s: &Socket) -> Result<u32> {
    let (mut pid, mut got) = (0u32, 0);
    // SAFETY: the answer has room for one number.
    let r = unsafe { WSAIoctl(s.as_raw_socket() as usize, PEER_PID, std::ptr::null(), 0, (&raw mut pid).cast(), 4, &mut got, std::ptr::null_mut(), None) };
    if r != 0 {
        bail!("the process of the machine: {}", std::io::Error::last_os_error());
    }
    Ok(pid)
}

/// A connection of which QEMU gets the other end.
fn pair(pid: u32) -> Result<(Socket, Vec<u8>)> {
    let dir = tempfile::Builder::new().prefix("ecs").tempdir()?;
    let at = dir.path().join("p");
    let l = socket::listen(&at)?;
    let other = socket::connect(&at, WAIT)?;
    let mine = l.accept()?.0;
    let mut info = WSAPROTOCOL_INFOW::default();
    // SAFETY: the answer has room for what Windows tells.
    if unsafe { WSADuplicateSocketW(other.as_raw_socket() as usize, pid, &mut info) } != 0 {
        bail!("the machine could not get a connection: {}", std::io::Error::last_os_error());
    }
    // SAFETY: plain numbers without gaps, that were all filled in.
    let info = unsafe { std::slice::from_raw_parts((&raw const info).cast::<u8>(), size_of::<WSAPROTOCOL_INFOW>()) };
    Ok((mine, info.to_vec()))
}

/// Gives QEMU a connection over its monitor.
fn hand_over(monitor: &Path) -> Result<(u32, Socket)> {
    let c = socket::connect(monitor, Duration::from_secs(5))?;
    c.set_read_timeout(Some(WAIT))?;
    let pid = peer(&c)?;
    let mut lines = BufReader::new(c.try_clone()?);
    let mut run = |name: &str, args: Value| -> Result<()> {
        let mut m = json!({ "execute": name });
        if !args.is_null() {
            m["arguments"] = args;
        }
        (&c).write_all(format!("{m}\n").as_bytes())?;
        loop {
            let mut line = String::new();
            if lines.read_line(&mut line)? == 0 {
                bail!("{name}: the machine stopped");
            }
            let v: Value = serde_json::from_str(&line).unwrap_or_default();
            if let Some(e) = v.get("error") {
                bail!("{name}: {}", e["desc"].as_str().unwrap_or("refused"));
            }
            if v.get("return").is_some() {
                return Ok(());
            }
        }
    };
    let (mine, info) = pair(pid)?;
    run("qmp_capabilities", Value::Null)?;
    run("get-win32-socket", json!({ "info": base64::engine::general_purpose::STANDARD.encode(info), "fdname": "ecpicture" }))?;
    run("add_client", json!({ "protocol": "@dbus-display", "fdname": "ecpicture" }))?;
    Ok((pid, mine))
}

impl Inner {
    fn close(&self) {
        self.gone.store(true, SeqCst);
        let _ = self.main.shutdown(Shutdown::Both);
        if let Some(l) = &*self.listen.lock() {
            let _ = l.shutdown(Shutdown::Both);
        }
        self.asked.lock().clear();
    }

    /// Calls something of the machine, and waits for whether it did that.
    fn call(&self, interface: &str, member: &str, signature: &str, body: &[u8]) -> Result<()> {
        let n = self.serial.fetch_add(1, SeqCst);
        let (tx, rx) = channel();
        self.asked.lock().insert(n, tx);
        (&self.main).write_all(&dbus::call(n, CONSOLE, interface, member, signature, body))?;
        if !rx.recv_timeout(WAIT).context("the machine did not answer")? {
            bail!("the machine refused {member}");
        }
        Ok(())
    }
}

impl Direct {
    /// Connects over the monitor of a machine. The picture follows by itself.
    pub fn open(monitor: &Path, to: Arc<Picture>) -> Result<Direct> {
        let (pid, main) = hand_over(monitor)?;
        main.set_read_timeout(Some(WAIT))?;
        dbus::sign_in(&main)?;
        main.set_read_timeout(None)?;
        let me = Direct(Arc::new(Inner { main, listen: Mutex::default(), asked: Mutex::default(), serial: AtomicU32::new(1), gone: AtomicBool::new(false) }));
        let (inner, mut from) = (me.0.clone(), BufReader::new(me.0.main.try_clone()?));
        std::thread::spawn(move || {
            while let Ok(m) = dbus::read(&mut from) {
                if let (dbus::ANSWER | dbus::ERROR, Some(tx)) = (m.kind, inner.asked.lock().remove(&m.answers)) {
                    let _ = tx.send(m.kind == dbus::ANSWER);
                }
            }
            inner.close();
        });

        let (mine, info) = pair(pid)?;
        let mut body = Out::default();
        body.bytes(&info);
        // QEMU starts to talk on it only after it answered this.
        me.0.call("org.qemu.Display1.Console", "RegisterListener", "ay", &body.0)?;
        mine.set_read_timeout(Some(WAIT))?;
        dbus::sign_in(&mine)?;
        mine.set_read_timeout(None)?;
        let from = BufReader::with_capacity(1 << 16, mine.try_clone()?);
        *me.0.listen.lock() = Some(mine.try_clone()?);
        let inner = me.0.clone();
        std::thread::spawn(move || {
            let _ = listen(from, &mine, &to);
            inner.close();
            to.wake();
        });
        Ok(me)
    }

    /// The machine stopped, or the connection broke.
    pub fn gone(&self) -> bool {
        self.0.gone.load(SeqCst)
    }

    /// Asks for a picture of this size and speed. The system in the machine does
    /// that when it has a driver for the screen of QEMU.
    pub fn fit(&self, w: u16, h: u16, dpi: f32, hertz: f64) {
        let inner = self.0.clone();
        std::thread::spawn(move || {
            let mm = |n: u16| (f32::from(n) * 25.4 / dpi.max(48.0)) as u16;
            let (w, h, wide, high) = (u32::from(w), u32::from(h), mm(w), mm(h));
            let mut o = Out::default();
            o.list(8, |o| {
                let mut put = |name: &str, kind: &str, v: u32| {
                    o.align(8);
                    o.text(name);
                    o.signature(kind);
                    if kind == "q" { o.u16(v as u16) } else { o.u32(v) }
                };
                put("width", "u", w);
                put("height", "u", h);
                put("width_mm", "q", wide.into());
                put("height_mm", "q", high.into());
                put("refresh_rate", "u", (hertz * 1000.0) as u32);
            });
            if inner.call("org.qemu.Display1.UIInfo", "Apply", "a{sv}", &o.0).is_err() {
                // Before QEMU 11 the speed could not be told.
                let mut o = Out::default();
                o.u16(wide);
                o.u16(high);
                for n in [0, 0, w, h] {
                    o.u32(n);
                }
                let _ = inner.call("org.qemu.Display1.Console", "SetUIInfo", "qqiiuu", &o.0);
            }
        });
    }
}

fn listen(mut from: BufReader<Socket>, mut out: &Socket, to: &Picture) -> Result<()> {
    let mut serial = 1;
    let mut copied: Option<Arc<Copied>> = None;
    loop {
        let m = dbus::read(&mut from)?;
        if m.kind != dbus::CALL {
            continue;
        }
        let (mut signature, mut reply) = ("", Out::default());
        match &*m.member {
            // It asks what this listener can take.
            "GetAll" => {
                signature = "a{sv}";
                let ours = In::new(&m.body).bytes()? == LISTENER.as_bytes();
                reply.list(8, |o| {
                    if ours {
                        o.align(8);
                        o.text("Interfaces");
                        interfaces(o);
                    }
                });
            }
            "Get" => {
                signature = "v";
                interfaces(&mut reply);
            }
            _ => {}
        }
        if m.wants_answer {
            // Before the work: the machine goes on in the meantime.
            out.write_all(&dbus::answer(serial, m.serial, signature, &reply.0))?;
            serial += 1;
        }
        // A picture that cannot be used leaves the last one.
        let _ = take(&m, to, &mut copied);
    }
}

fn interfaces(o: &mut Out) {
    o.signature("as");
    o.list(4, |o| o.text(&format!("{LISTENER}.Win32.Map")));
}

fn take(m: &dbus::Message, to: &Picture, copied: &mut Option<Arc<Copied>>) -> Result<()> {
    let mut b = In::new(&m.body);
    match (&*m.member, &*m.signature) {
        ("ScanoutMap", "tuuuuu") => {
            let (section, offset) = (b.u64()?, b.u32()? as usize);
            let size = [b.count()?, b.count()?];
            let s = Shared::open(section, offset, size, b.count()?)?;
            *copied = None;
            to.show(size, Arc::new(s));
        }
        ("UpdateMap", "iiii") => to.changed(Part { x: b.count()?, y: b.count()?, w: b.count()?, h: b.count()? }),
        ("Scanout", "uuuuay") => {
            let (w, h, stride, _) = (b.count()?, b.count()?, b.count()?, b.u32()?);
            let all = points(b.bytes()?, w, h, stride)?;
            let c = Arc::new(Copied { width: w, all: Mutex::new(all) });
            *copied = Some(c.clone());
            to.show([w, h], c);
        }
        ("Update", "iiiiuuay") => {
            let p = Part { x: b.count()?, y: b.count()?, w: b.count()?, h: b.count()? };
            let (stride, _) = (b.count()?, b.u32()?);
            let new = points(b.bytes()?, p.w, p.h, stride)?;
            let Some(c) = copied else { return Ok(()) };
            let mut all = c.all.lock();
            if p.x + p.w > c.width || (p.y + p.h) * c.width > all.len() {
                bail!("outside the picture");
            }
            for (i, line) in new.chunks(p.w).enumerate() {
                all[(p.y + i) * c.width + p.x..][..p.w].copy_from_slice(line);
            }
            drop(all);
            to.changed(p);
        }
        _ => {}
    }
    Ok(())
}

fn points(b: &[u8], w: usize, h: usize, stride: usize) -> Result<Vec<Color32>> {
    if w == 0 || h == 0 || w > 16384 || h > 16384 || stride < w * 4 || b.len() < stride * (h - 1) + w * 4 {
        bail!("this picture cannot be shown");
    }
    Ok(b.chunks(stride).take(h).flat_map(|l| l[..w * 4].as_chunks::<4>().0).map(|c| Color32::from_rgb(c[2], c[1], c[0])).collect())
}

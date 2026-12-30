//! A small iSCSI target that offers one disk to the initiator that is in
//! Windows. It listens on 127.0.0.1 only and asks for a secret (CHAP), because
//! other programs and users of this computer can reach it there too. It does
//! one connection per session, error recovery level 0, and the SCSI commands
//! that Windows uses for a data disk. It does many commands at a time: with one
//! at a time, every block would wait for the network and hold up the rest.

use crate::util::end_now;
use crate::veracrypt::Disk;
use anyhow::{Context, Result, bail};
use md5::{Digest, Md5};
use parking_lot::{Condvar, Mutex, RwLock};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{BufReader, ErrorKind, IoSlice, Read, Write, copy, sink};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread::{JoinHandle, Scope};
use std::time::Duration;
use subtle::ConstantTimeEq;

const BLOCK: usize = 512;
const MAX_RECV: usize = 256 << 10;
const MAX_BURST: usize = 256 << 10;
/// So many commands are done at the same time, and so many may be here.
const WORKERS: usize = 32;
const WINDOW: u32 = 64;
const NO_TAG: u32 = !0;
/// The most blocks that one command moves.
const MOST: u64 = (64 << 20) / BLOCK as u64;
/// Parts of an answer that are sent in one go; others can go in between.
const TOGETHER: usize = 8;
/// Smaller answers go together with those of other commands.
const SMALL: usize = 16 << 10;

mod op {
    pub const NOP_OUT: u8 = 0x00;
    pub const COMMAND: u8 = 0x01;
    pub const TASK: u8 = 0x02;
    pub const LOGIN: u8 = 0x03;
    pub const DATA_OUT: u8 = 0x05;
    pub const LOGOUT: u8 = 0x06;
    pub const NOP_IN: u8 = 0x20;
    pub const RESPONSE: u8 = 0x21;
    pub const TASK_DONE: u8 = 0x22;
    pub const LOGIN_DONE: u8 = 0x23;
    pub const DATA_IN: u8 = 0x25;
    pub const LOGOUT_DONE: u8 = 0x26;
    pub const ASK_DATA: u8 = 0x31;
    pub const NEWS: u8 = 0x32;
    pub const REJECT: u8 = 0x3f;
}

/// Who made the disk, as Windows shows it.
pub const VENDOR: &str = "ESPCRYPT";

pub struct Target {
    pub iqn: String,
    /// 12 to 16 characters.
    pub secret: String,
    pub serial: String,
    /// In whole blocks.
    pub size: u64,
    /// None once it was taken out.
    pub disk: RwLock<Option<Arc<dyn Disk>>>,
    pub read_only: bool,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    /// Held by the connection that uses the disk.
    pub turn: Mutex<()>,
}

/// A target that is being served, until this is dropped.
pub struct Served {
    pub port: u16,
    target: Arc<Target>,
    open: Arc<Mutex<Open>>,
    accept: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Open {
    end: bool,
    last: u64,
    conns: HashMap<u64, (Arc<Wire>, Option<JoinHandle<()>>)>,
}

impl Target {
    /// Starts it on a free port.
    pub fn serve(self) -> Result<Served> {
        if self.size == 0 || !self.size.is_multiple_of(BLOCK as u64) {
            bail!("the disk size {} is not a whole number of blocks", self.size);
        }
        let ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = ln.local_addr()?.port();
        let (t, open) = (Arc::new(self), Arc::<Mutex<Open>>::default());
        let (target, all) = (t.clone(), open.clone());
        let accept = std::thread::spawn(move || {
            for c in ln.incoming() {
                let mut now = all.lock();
                if now.end {
                    return;
                }
                let Ok(c) = c else { continue };
                now.last += 1;
                let wire = Arc::new(Wire { c, now: Mutex::default(), soon: Mutex::default(), change: Condvar::new(), over: AtomicBool::new(false) });
                let (n, t, all, w) = (now.last, t.clone(), all.clone(), wire.clone());
                let run = std::thread::spawn(move || {
                    let older = || all.lock().conns.iter().filter(|(k, _)| **k < n).map(|(_, (w, _))| w.clone()).collect();
                    if let Err(e) = Conn::new(&t, &w).run(older) {
                        let usual = [ErrorKind::UnexpectedEof, ErrorKind::ConnectionAborted, ErrorKind::ConnectionReset];
                        if !all.lock().end && !e.downcast_ref::<std::io::Error>().is_some_and(|e| usual.contains(&e.kind())) {
                            (t.log)(format!("iSCSI connection ended: {e:#}"));
                        }
                    }
                    let _ = w.c.shutdown(Shutdown::Both);
                    all.lock().conns.remove(&n);
                });
                now.conns.insert(n, (wire, Some(run)));
            }
        });
        Ok(Served { port, target, open, accept: Some(accept) })
    }
}

impl Served {
    /// Takes the disk out. Windows lets go of it at once, also when a program
    /// still looks at it, such as Task Manager. What is behind it is free
    /// after this.
    pub fn unplug(&self) {
        // What is being read or written right now ends first.
        let Some(mut disk) = self.target.disk.try_write_for(Duration::from_secs(10)) else { return };
        *disk = None;
        drop(disk);
        let all: Vec<_> = self.open.lock().conns.values().map(|(w, _)| w.clone()).collect();
        for w in all {
            let _ = w.disks_changed();
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.open.lock().end = true;
        // Wakes the thread that waits for the next connection.
        let woken = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).is_ok();
        if let Some(a) = self.accept.take().filter(|_| woken) {
            let _ = a.join();
        }
        let left: Vec<_> = self.open.lock().conns.values_mut().filter_map(|(w, run)| end_now(&w.c).ok().and(run.take())).collect();
        for run in left {
            let _ = run.join();
        }
    }
}

/// Makes Windows acknowledge every packet on this connection. By default it
/// holds that back for about 40 ms, and its iSCSI initiator waits for it before
/// it sends the rest of a write.
#[cfg(windows)]
fn ack_at_once(c: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_SET_ACK_FREQUENCY, WSAIoctl};
    let (every, mut n) = (1u32, 0);
    // SAFETY: the socket is open, and the pointers are to locals of the sizes
    // that are given.
    unsafe {
        WSAIoctl(c.as_raw_socket() as usize, SIO_TCP_SET_ACK_FREQUENCY, (&raw const every).cast(), 4, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut(), None);
    }
}

#[cfg(not(windows))]
fn ack_at_once(_: &TcpStream) {}

struct Pdu<'a> {
    head: [u8; 48],
    data: Cow<'a, [u8]>,
}

impl<'a> Pdu<'a> {
    /// An answer to p, with its tag.
    fn to(p: &Pdu, op: u8, flags: u8, data: impl Into<Cow<'a, [u8]>>) -> Pdu<'a> {
        let mut r = Pdu { head: [0; 48], data: data.into() };
        (r.head[0], r.head[1]) = (op, flags);
        r.head[16..20].copy_from_slice(&p.head[16..20]);
        r
    }

    /// The same, for the same disk.
    fn with_lun(mut self, p: &Pdu) -> Pdu<'a> {
        self.head[8..16].copy_from_slice(&p.head[8..16]);
        self
    }

    fn op(&self) -> u8 {
        self.head[0] & 0x3f
    }

    /// Whether it uses up a status number, going out.
    fn numbered(&self) -> bool {
        match self.op() {
            op::ASK_DATA => false,
            op::DATA_IN => self.head[1] & 1 != 0,
            _ => true,
        }
    }

    /// Goes before the others, and has no number of its own.
    fn urgent(&self) -> bool {
        self.head[0] & 0x40 != 0
    }

    fn u32(&self, at: usize) -> u32 {
        be(&self.head[at..at + 4]) as u32
    }

    fn put(&mut self, at: usize, v: u32) {
        self.head[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// A connection, with the numbers that everything on it gets. Who sends holds
/// them, so that they go up in the order in which it is sent.
struct Wire {
    c: TcpStream,
    now: Mutex<Numbers>,
    soon: Mutex<Soon>,
    /// A command is done.
    change: Condvar,
    /// Windows made another connection after this one.
    over: AtomicBool,
}

#[derive(Default)]
struct Numbers {
    status: u32,
    command: u32,
    signed_in: bool,
    /// Commands with a number that were not answered yet. Windows sends no more
    /// than there is room for.
    open: u32,
    /// Commands that are being done.
    busy: usize,
}

/// Small answers that wait for whoever sends them.
#[derive(Default)]
struct Soon {
    all: Vec<Pdu<'static>>,
    sending: bool,
}

impl Wire {
    fn write(&self, p: Pdu) -> Result<()> {
        self.write_in(&mut self.now.lock(), &mut [p])
    }

    /// Sends a small answer. What others have to send meanwhile goes along: each
    /// time that something is sent costs more than what is in it.
    fn write_soon(&self, p: Pdu<'static>) -> Result<()> {
        let mut soon = self.soon.lock();
        soon.all.push(p);
        if std::mem::replace(&mut soon.sending, true) {
            return Ok(());
        }
        while !soon.all.is_empty() {
            let mut all = std::mem::take(&mut soon.all);
            drop(soon);
            self.write_in(&mut self.now.lock(), &mut all)?;
            soon = self.soon.lock();
        }
        soon.sending = false;
        Ok(())
    }

    /// Fills in the numbers that every PDU has, and sends them in one go.
    fn write_in(&self, now: &mut Numbers, all: &mut [Pdu]) -> Result<()> {
        for p in all.iter_mut() {
            p.put(24, now.status);
            now.status = now.status.wrapping_add(p.numbered().into());
            p.put(28, now.command);
            p.put(32, now.command.wrapping_add(WINDOW - 1).wrapping_sub(now.open));
            p.head[5..8].copy_from_slice(&(p.data.len() as u32).to_be_bytes()[1..]);
        }
        let mut out: Vec<IoSlice> = Vec::with_capacity(3 * all.len());
        for p in &*all {
            let fill = p.data.len().next_multiple_of(4) - p.data.len();
            out.extend([&p.head[..], &p.data, &[0; 3][..fill]].into_iter().filter(|b| !b.is_empty()).map(IoSlice::new));
        }
        let mut left = &mut out[..];
        while !left.is_empty() {
            match (&self.c).write_vectored(left)? {
                0 => return Err(std::io::Error::from(ErrorKind::WriteZero).into()),
                n => IoSlice::advance_slices(&mut left, n),
            }
        }
        Ok(())
    }

    /// Makes Windows ask again which disks there are.
    fn disks_changed(&self) -> Result<()> {
        let mut now = self.now.lock();
        if !now.signed_in {
            return Ok(());
        }
        let mut p = Pdu { head: [0; 48], data: OTHER_DISKS.data().into() };
        p.head[..2].copy_from_slice(&[op::NEWS, 0x80]);
        p.put(16, NO_TAG);
        self.write_in(&mut now, &mut [p])
    }
}

/// What went wrong with a command.
struct Sense(u8, u8, u8);

impl Sense {
    fn data(&self) -> Vec<u8> {
        vec![0, 18, 0x70, 0, self.0, 0, 0, 0, 0, 10, 0, 0, 0, 0, self.1, self.2, 0, 0, 0, 0]
    }
}

const BAD_COMMAND: Sense = Sense(5, 0x20, 0);
const BAD_FIELD: Sense = Sense(5, 0x24, 0);
const BAD_PLACE: Sense = Sense(5, 0x21, 0);
const NO_DISK: Sense = Sense(5, 0x25, 0);
const READ_FAILED: Sense = Sense(3, 0x11, 0);
const WRITE_FAILED: Sense = Sense(3, 0x0c, 0);
const PROTECTED: Sense = Sense(7, 0x27, 0);
/// Not an error: the list of disks is another one now.
const OTHER_DISKS: Sense = Sense(6, 0x3f, 0x0e);

/// A command with its data, when it has all of it.
struct Job {
    cmd: Pdu<'static>,
    data: Vec<u8>,
}

/// A write that waits for its data.
struct Coming {
    job: Job,
    got: usize,
    /// Where the part that was asked for ends.
    end: usize,
    round: u32,
}

struct Conn<'a> {
    t: &'a Target,
    w: &'a Wire,
    their_max: usize,
    max_burst: usize,
    from: Mutex<Incoming<'a>>,
    /// Who waits to read the next command, and how many there are.
    idle: AtomicUsize,
    workers: AtomicUsize,
    failed: Mutex<Option<anyhow::Error>>,
}

/// What comes in. Who holds it reads the next command, and lets go of it before
/// doing what that asks.
struct Incoming<'a> {
    c: BufReader<&'a TcpStream>,
    asked: u32,
    /// By the tag of the command.
    writes: HashMap<u32, Coming>,
    end: bool,
}

fn pairs(data: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(data);
    text.split('\0').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect()
}

fn text_of(kv: &[(String, String)]) -> Vec<u8> {
    kv.iter().map(|(k, v)| format!("{k}={v}\0")).collect::<String>().into_bytes()
}

impl Incoming<'_> {
    /// The next PDU without its data, and how much that is.
    fn head(&mut self) -> Result<(Pdu<'static>, usize)> {
        let mut p = Pdu { head: [0; 48], data: Cow::default() };
        self.c.read_exact(&mut p.head)?;
        let n = be(&p.head[5..8]) as usize;
        if n > MAX_RECV + 4096 {
            bail!("a PDU of {n} bytes is too large");
        }
        self.skip(usize::from(p.head[4]) * 4)?;
        Ok((p, n))
    }

    fn skip(&mut self, n: usize) -> Result<()> {
        copy(&mut (&mut self.c).take(n as u64), &mut sink())?;
        Ok(())
    }

    fn read(&mut self) -> Result<Pdu<'static>> {
        let (mut p, n) = self.head()?;
        self.rest(&mut p, n)?;
        Ok(p)
    }

    fn rest(&mut self, p: &mut Pdu, n: usize) -> Result<()> {
        let mut b = vec![0; n];
        self.c.read_exact(&mut b)?;
        p.data = b.into();
        self.skip(n.next_multiple_of(4) - n)
    }

    /// Puts data in the write that asked for it, and tells its tag when that
    /// was all of what it asked.
    fn data_out(&mut self, p: &Pdu, n: usize) -> Result<Option<u32>> {
        let (tag, at) = (p.u32(16), p.u32(40) as usize);
        let Some(w) = self.writes.get_mut(&tag) else {
            // Data outside a write that asked for it.
            self.skip(n.next_multiple_of(4))?;
            return Ok(None);
        };
        let to = w.job.data.get_mut(at..at + n).context("write data falls outside the command")?;
        self.c.read_exact(to)?;
        w.got = w.got.max(at + n);
        let all = w.got >= w.end || p.head[1] & 0x80 != 0;
        self.skip(n.next_multiple_of(4) - n)?;
        Ok(all.then_some(tag))
    }
}

/// How many bytes come with a command, or None when it is not a write.
fn written(cmd: &Pdu) -> Option<usize> {
    let sent = cmd.u32(20) as usize;
    if !matches!(cmd.head[32], 0x0a | 0x2a | 0x8a) {
        return None;
    }
    let (_, count) = place(&cmd.head[32..48]);
    let most = MOST as usize * BLOCK;
    Some(if count <= MOST { sent.min(count as usize * BLOCK) } else if sent <= most { sent } else { 0 })
}

/// The first block and how many there are.
fn place(c: &[u8]) -> (u64, u64) {
    match c[0] {
        0x08 | 0x0a => (be(&c[1..4]) & 0x1f_ffff, if c[4] == 0 { 256 } else { c[4].into() }),
        0x28 | 0x2a => (be(&c[2..6]), be(&c[7..9])),
        _ => (be(&c[2..10]), be(&c[10..14])),
    }
}

impl<'a> Conn<'a> {
    fn new(t: &'a Target, w: &'a Wire) -> Self {
        let from = Incoming { c: BufReader::with_capacity(64 << 10, &w.c), asked: 0, writes: HashMap::new(), end: false };
        Conn { t, w, their_max: 8192, max_burst: MAX_BURST, from: from.into(), idle: 0.into(), workers: 1.into(), failed: Mutex::default() }
    }

    /// older gives the connections from before this one.
    fn run(&mut self, older: impl Fn() -> Vec<Arc<Wire>>) -> Result<()> {
        let _ = self.w.c.set_nodelay(true);
        ack_at_once(&self.w.c);
        self.login()?;
        // Windows sends again what was not answered on the connection before.
        // What that one still does ends first: it would undo later writes.
        for w in older() {
            w.over.store(true, SeqCst);
            let _ = end_now(&w.c);
        }
        let _mine = loop {
            match self.t.turn.try_lock_for(Duration::from_millis(100)) {
                Some(g) => break g,
                None if self.w.over.load(SeqCst) => return Ok(()),
                None => {}
            }
        };
        self.w.now.lock().signed_in = true;
        let me = &*self;
        std::thread::scope(|s| me.work(s));
        self.failed.get_mut().take().map_or(Ok(()), Err)
    }

    /// Reads a command and does it, over and over. While it does that, another
    /// one reads the next.
    fn work<'s>(&'s self, s: &'s Scope<'s, '_>) {
        let mut room = Vec::new();
        loop {
            self.idle.fetch_add(1, SeqCst);
            let mut from = self.from.lock();
            let idle = self.idle.fetch_sub(1, SeqCst) - 1;
            if from.end {
                return;
            }
            let job = match self.next(&mut from) {
                Ok(Some(job)) => job,
                end => {
                    from.end = true;
                    return self.fail(end.err());
                }
            };
            drop(from);
            if idle == 0 && self.workers.load(SeqCst) < WORKERS {
                self.workers.fetch_add(1, SeqCst);
                s.spawn(move || self.work(s));
            }
            let done = self.command(&job, &mut room);
            self.w.now.lock().busy -= 1;
            self.w.change.notify_all();
            if let Err(e) = done {
                self.fail(Some(e));
            }
        }
    }

    /// Ends the connection; the first error is the one that counts.
    fn fail(&self, e: Option<anyhow::Error>) {
        if let Some(e) = e {
            self.failed.lock().get_or_insert(e);
        }
        let _ = end_now(&self.w.c);
    }

    /// The next command that has all its data, or None at the end.
    fn next(&self, from: &mut Incoming) -> Result<Option<Job>> {
        loop {
            let (mut p, n) = from.head()?;
            if p.op() == op::DATA_OUT {
                if let Some(tag) = from.data_out(&p, n)?
                    && let Some(job) = self.ask_more(from, tag)?
                {
                    return Ok(Some(job));
                }
                continue;
            }
            from.rest(&mut p, n)?;
            if !p.urgent() && p.op() != op::NOP_OUT {
                let mut now = self.w.now.lock();
                if p.u32(24) == now.command {
                    now.command = now.command.wrapping_add(1);
                    now.open += 1;
                }
            }
            match p.op() {
                op::NOP_OUT => self.nop(p)?,
                op::COMMAND => {
                    let Some(len) = written(&p) else { return Ok(Some(self.begin(Job { cmd: p, data: vec![] }))) };
                    // Small writes come along with their command.
                    let mut data = std::mem::take(&mut p.data).into_owned();
                    let got = data.len().min(len);
                    data.resize(len, 0);
                    let tag = p.u32(16);
                    from.writes.insert(tag, Coming { job: Job { cmd: p, data }, got, end: got, round: 0 });
                    if let Some(job) = self.ask_more(from, tag)? {
                        return Ok(Some(job));
                    }
                }
                op::TASK => {
                    // Stops one write, or all of them. What has its data already
                    // is finished instead.
                    let one = p.u32(20);
                    from.writes.retain(|tag, w| {
                        let stays = p.head[1] & 0x7f == 1 && *tag != one;
                        if !stays {
                            self.answered(&w.job.cmd);
                        }
                        stays
                    });
                    self.settle();
                    self.answer(&p, Pdu::to(&p, op::TASK_DONE, 0x80, vec![]))?;
                }
                op::LOGOUT => {
                    self.settle();
                    self.answer(&p, Pdu::to(&p, op::LOGOUT_DONE, 0x80, vec![]))?;
                    return Ok(None);
                }
                _ => {
                    let mut r = Pdu { head: [0; 48], data: p.head.to_vec().into() };
                    r.head[..3].copy_from_slice(&[op::REJECT, 0x80, 0x04]);
                    r.put(16, NO_TAG);
                    self.answer(&p, r)?;
                }
            }
        }
    }

    fn begin(&self, job: Job) -> Job {
        self.w.now.lock().busy += 1;
        job
    }

    /// Waits until everything that is being done is done.
    fn settle(&self) {
        let mut now = self.w.now.lock();
        while now.busy > 0 {
            self.w.change.wait(&mut now);
        }
    }

    /// Asks for the next part of the data of a write. When all of it is here,
    /// the write can be done.
    fn ask_more(&self, from: &mut Incoming, tag: u32) -> Result<Option<Job>> {
        let Some(w) = from.writes.get_mut(&tag) else { return Ok(None) };
        let len = w.job.data.len();
        if w.got >= len {
            return Ok(from.writes.remove(&tag).map(|w| self.begin(w.job)));
        }
        from.asked = from.asked.wrapping_add(1);
        let want = (len - w.got).min(self.max_burst);
        let mut r = Pdu::to(&w.job.cmd, op::ASK_DATA, 0x80, vec![]).with_lun(&w.job.cmd);
        r.put(20, from.asked);
        r.put(36, w.round);
        r.put(40, w.got as u32);
        r.put(44, want as u32);
        w.round += 1;
        w.end = w.got + want;
        self.w.write(r)?;
        Ok(None)
    }

    /// Makes room for another command.
    fn answered(&self, cmd: &Pdu) {
        if !cmd.urgent() {
            let mut now = self.w.now.lock();
            now.open = now.open.saturating_sub(1);
        }
    }

    /// Sends the last PDU of a command.
    fn answer(&self, cmd: &Pdu, r: Pdu) -> Result<()> {
        self.answered(cmd);
        self.w.write(r)
    }

    fn nop(&self, p: Pdu) -> Result<()> {
        if p.u32(16) == NO_TAG {
            return Ok(());
        }
        let mut r = Pdu::to(&p, op::NOP_IN, 0x80, &*p.data).with_lun(&p);
        r.put(20, NO_TAG);
        self.w.write(r)
    }

    /// Ends a login that may not go on.
    fn refuse(&mut self, mut r: Pdu, why: &str) -> Result<()> {
        (r.head[36], r.head[37]) = (2, 1);
        self.w.write(r)?;
        bail!("{why}")
    }

    fn login(&mut self) -> Result<()> {
        let question = crate::util::random::<17>();
        let answer = Md5::new().chain_update(&question[..1]).chain_update(&self.t.secret).chain_update(&question[1..]).finalize();
        let mut proved = false;
        let mut told = false;
        let mut pending = Vec::new();
        loop {
            let p = self.from.get_mut().read()?;
            if p.op() != op::LOGIN {
                bail!("expected a login, got opcode {:#x}", p.op());
            }
            pending.extend_from_slice(&p.data);
            if pending.len() > 64 << 10 {
                bail!("a login of {} bytes is too large", pending.len());
            }
            let flags = p.head[1];
            let mut r = Pdu::to(&p, op::LOGIN_DONE, flags & 0x0c, vec![]).with_lun(&p);
            {
                let mut now = self.w.now.lock();
                if now.status == 0 {
                    now.status = p.u32(28);
                }
                now.command = p.u32(24);
            }
            if flags & 0x40 != 0 {
                // More text follows.
                self.w.write(r)?;
                continue;
            }
            let mut reply = Vec::new();
            let mut wrong = false;
            for (k, v) in pairs(&std::mem::take(&mut pending)) {
                let n = v.parse::<usize>().ok();
                let say = match k.as_str() {
                    "InitiatorName" | "InitiatorAlias" | "TargetName" | "CHAP_N" => continue,
                    "SessionType" => {
                        wrong |= v != "Normal";
                        continue;
                    }
                    "MaxRecvDataSegmentLength" => {
                        self.their_max = n.unwrap_or(8192).max(BLOCK);
                        continue;
                    }
                    "AuthMethod" => {
                        wrong |= !v.split(',').any(|m| m == "CHAP");
                        "CHAP".into()
                    }
                    "CHAP_A" => {
                        // 5 is MD5, the only one that Windows always has.
                        wrong |= !v.split(',').any(|m| m == "5");
                        reply.push(("CHAP_I".into(), question[0].to_string()));
                        reply.push(("CHAP_C".into(), format!("0x{}", hex::encode(&question[1..]))));
                        "5".into()
                    }
                    "CHAP_R" => {
                        let said = v.get(2..).and_then(|v| hex::decode(v).ok()).unwrap_or_default();
                        proved = said.ct_eq(&answer).into();
                        wrong |= !proved;
                        continue;
                    }
                    "HeaderDigest" | "DataDigest" => "None".into(),
                    "MaxConnections" | "MaxOutstandingR2T" => "1".into(),
                    "InitialR2T" | "DataPDUInOrder" | "DataSequenceInOrder" => "Yes".into(),
                    // Small writes come along with their command.
                    "ImmediateData" => v,
                    "MaxBurstLength" => {
                        self.max_burst = n.unwrap_or(MAX_BURST).clamp(BLOCK, MAX_BURST);
                        self.max_burst.to_string()
                    }
                    "FirstBurstLength" => n.unwrap_or(65536).clamp(BLOCK, MAX_BURST).to_string(),
                    "DefaultTime2Wait" => n.unwrap_or(2).max(2).to_string(),
                    "DefaultTime2Retain" | "ErrorRecoveryLevel" => "0".into(),
                    "IFMarker" | "OFMarker" => "No".into(),
                    _ => "NotUnderstood".into(),
                };
                reply.push((k, say));
            }
            if !std::mem::replace(&mut told, true) {
                reply.push(("TargetPortalGroupTag".into(), "1".into()));
                reply.push(("MaxRecvDataSegmentLength".into(), MAX_RECV.to_string()));
            }
            // The first stage is signing in; nothing goes on without that.
            if wrong || flags & 0x0c != 0 && !proved {
                return self.refuse(r, "a sign-in without the right secret");
            }
            let (go, next) = (flags & 0x80 != 0 && proved, flags & 3);
            let done = go && next == 3;
            if go {
                r.head[1] |= 0x80 | next;
            }
            if done {
                r.head[15] = 1;
            }
            r.data = text_of(&reply).into();
            self.w.write(r)?;
            if done {
                return Ok(());
            }
        }
    }

    fn respond(&self, cmd: &Pdu, r: std::result::Result<usize, Sense>) -> Result<()> {
        let mut p = Pdu::to(cmd, op::RESPONSE, 0x80, vec![]);
        match r {
            Ok(0) => {}
            Ok(short) => {
                p.head[1] |= 2;
                p.put(44, short as u32);
            }
            Err(sense) => {
                p.head[3] = 2;
                p.data = sense.data().into();
            }
        }
        self.answered(cmd);
        self.w.write_soon(p)
    }

    /// Sends data for a command, ending with its status.
    fn data_in(&self, cmd: &Pdu, data: &[u8]) -> Result<()> {
        let want = cmd.u32(20) as usize;
        let data = &data[..data.len().min(want)];
        let short = want - data.len();
        if data.is_empty() {
            return self.respond(cmd, Ok(short));
        }
        let size = self.their_max;
        let part = |(i, part): (usize, _)| {
            let mut r = Pdu::to(cmd, op::DATA_IN, 0, part).with_lun(cmd);
            r.put(20, NO_TAG);
            r.put(36, i as u32);
            r.put(40, (i * size) as u32);
            r
        };
        let mut all: Vec<Pdu> = data.chunks(size).enumerate().map(part).collect();
        if let Some(r) = all.last_mut() {
            r.head[1] = 0x81;
            if short > 0 {
                r.head[1] |= 2;
                r.put(44, short as u32);
            }
        }
        self.answered(cmd);
        if data.len() <= SMALL && all.len() == 1 {
            return all.pop().map_or(Ok(()), |p| self.w.write_soon(Pdu { head: p.head, data: p.data.into_owned().into() }));
        }
        for some in all.chunks_mut(TOGETHER) {
            self.w.write_in(&mut self.w.now.lock(), some)?;
        }
        Ok(())
    }

    fn flush(&self, disk: &dyn Disk) -> std::result::Result<usize, Sense> {
        disk.flush().map(|()| 0).map_err(|e| {
            (self.t.log)(format!("flush failed: {e:#}"));
            WRITE_FAILED
        })
    }

    /// room is kept for the next command.
    fn command(&self, job: &Job, room: &mut Vec<u8>) -> Result<()> {
        let cmd = &job.cmd;
        let c = &cmd.head[32..48];
        let lun = be(&cmd.head[8..16]);
        let last = self.t.size / BLOCK as u64 - 1;
        // Whether it can be written, and that it can write at once when asked.
        let how = if self.t.read_only { 0x90 } else { 0x10 };
        let cut = |mut b: Vec<u8>, most: u64| {
            b.truncate(most as usize);
            b
        };
        let t = self.t;
        let inside = t.disk.read();
        if c[0] == 0xa0 {
            // The list of disks.
            let all = if inside.is_some() { [&[0, 0, 0, 8][..], &[0; 12]].concat() } else { vec![0; 8] };
            return self.data_in(cmd, &cut(all, be(&c[6..10])));
        }
        let disk = inside.as_ref().filter(|_| lun == 0);
        if c[0] == 0x12 {
            return match self.inquiry(c, disk.is_some()) {
                Some(b) => self.data_in(cmd, &cut(b, be(&c[3..5]))),
                None => self.respond(cmd, Err(BAD_FIELD)),
            };
        }
        let Some(disk) = disk else { return self.respond(cmd, Err(NO_DISK)) };
        let data = match c[0] {
            // Ready, start and stop, prevent removal, verify.
            0x00 | 0x1b | 0x1e | 0x2f | 0x8f => return self.respond(cmd, Ok(0)),
            // What went wrong last.
            0x03 => vec![0x70, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            // The size.
            0x25 => [u32::try_from(last).unwrap_or(!0).to_be_bytes(), (BLOCK as u32).to_be_bytes()].concat(),
            0x9e if c[1] & 0x1f == 0x10 => [&last.to_be_bytes()[..], &(BLOCK as u32).to_be_bytes(), &[0; 20]].concat(),
            // These say that there is a write cache, so Windows asks for a
            // flush when data must be safe.
            0x1a => {
                let page = caching_page(c[2]);
                cut([&[3 + page.len() as u8, 0, how, 0][..], &page].concat(), c[4].into())
            }
            0x5a => {
                let page = caching_page(c[2]);
                cut([&[0, 6 + page.len() as u8, 0, how, 0, 0, 0, 0][..], &page].concat(), be(&c[7..9]))
            }
            0x35 | 0x91 => {
                let r = self.flush(&**disk);
                drop(inside);
                return self.respond(cmd, r);
            }
            0x08 | 0x28 | 0x88 => {
                let r = self.read_blocks(cmd, &**disk, room);
                drop(inside);
                return match r {
                    Ok(()) => self.data_in(cmd, room),
                    Err(e) => self.respond(cmd, Err(e)),
                };
            }
            0x0a | 0x2a | 0x8a => {
                let r = self.write_blocks(cmd, &**disk, &job.data);
                drop(inside);
                return self.respond(cmd, r);
            }
            _ => return self.respond(cmd, Err(BAD_COMMAND)),
        };
        self.data_in(cmd, &data)
    }

    /// Where the blocks of a command are in bytes, and how many.
    fn bytes(&self, cmd: &Pdu) -> std::result::Result<(u64, usize), Sense> {
        let (first, count) = place(&cmd.head[32..48]);
        let fits = first.checked_add(count).is_some_and(|end| end <= self.t.size / BLOCK as u64);
        if fits && count <= MOST { Ok((first * BLOCK as u64, count as usize * BLOCK)) } else { Err(BAD_PLACE) }
    }

    fn read_blocks(&self, cmd: &Pdu, disk: &dyn Disk, to: &mut Vec<u8>) -> std::result::Result<(), Sense> {
        let (at, len) = self.bytes(cmd)?;
        to.resize(len, 0);
        disk.read_at(to, at).map_err(|e| {
            (self.t.log)(format!("read at block {} failed: {e:#}", at / BLOCK as u64));
            READ_FAILED
        })
    }

    fn write_blocks(&self, cmd: &Pdu, disk: &dyn Disk, data: &[u8]) -> std::result::Result<usize, Sense> {
        let (at, len) = self.bytes(cmd)?;
        if data.len() < len {
            return Err(BAD_FIELD);
        }
        if self.t.read_only {
            return Err(PROTECTED);
        }
        disk.write_at(data, at).map_err(|e| {
            (self.t.log)(format!("write at block {} failed: {e:#}", at / BLOCK as u64));
            WRITE_FAILED
        })?;
        // Some writes are to be saved at once.
        let c = &cmd.head[32..48];
        if c[0] != 0x0a && c[1] & 8 != 0 { self.flush(disk) } else { Ok(0) }
    }

    /// Who this disk is.
    fn inquiry(&self, c: &[u8], there: bool) -> Option<Vec<u8>> {
        let kind = if there { 0 } else { 0x7f };
        if c[1] & 1 == 0 {
            let name = format!("{VENDOR:<8}{:<16}{:<4}", "Vault", "1.0");
            return (c[2] == 0).then(|| [&[kind, 0, 5, 2, 31, 0, 0, 2][..], name.as_bytes()].concat());
        }
        let page = match c[2] {
            0x00 => vec![0x00, 0x80, 0x83, 0xb0],
            0x80 => self.t.serial.clone().into_bytes(),
            0x83 => {
                let id = format!("{VENDOR}{}", self.t.serial);
                [&[2, 1, 0, id.len() as u8], id.as_bytes()].concat()
            }
            0xb0 => {
                let mut p = vec![0; 60];
                // The best size to ask for is a multiple of 4 KB, and the
                // largest is what fits in one go.
                p[3] = 8;
                p[4..8].copy_from_slice(&((self.max_burst / BLOCK) as u32).to_be_bytes());
                p
            }
            _ => return None,
        };
        Some([&[kind, c[2], (page.len() >> 8) as u8, page.len() as u8][..], &page].concat())
    }
}

/// The page that tells of the write cache, when it is asked for.
fn caching_page(ask: u8) -> Vec<u8> {
    if ![0x08, 0x3f].contains(&(ask & 0x3f)) {
        return vec![];
    }
    let mut page = vec![0; 20];
    (page[0], page[1]) = (8, 18);
    // 1 asks which bits can be changed: none.
    page[2] = if ask >> 6 == 1 { 0 } else { 4 };
    page
}

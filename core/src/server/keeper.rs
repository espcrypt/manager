//! A keeper is a small process that holds one open server vault. espcrypt
//! itself may stop at any moment (force quit, a crash): the keeper then locks
//! the vault, sends what is left to the server and gives it free. Without it
//! the drive would be gone while programs still write to it.
//!
//! It has a key of its own for this vault only, so it also finds its way back
//! after a network change, without the espvault.
//!
//! It is started before the vault is taken. Until it hears that it is, it only
//! does what changes nothing: it goes to the server, and makes the key of the
//! vault from headers that were read ahead. Those are compared with the vault
//! itself before anything else is read.
//!
//! The same process, started as a guard, locks the vaults on this computer when
//! espcrypt stops without doing so.

use super::containers::ContainerConfig;
use super::fail::{Common, Fail};
use super::lease::{CONTAINERS, Disk, LastWords, new_session};
use super::live::{Grip, LiveDisk};
use super::session::{Later, Link, Session, new_key};
use super::ssh::Stream;
use super::traffic::now_ms;
use super::{Conn, Servers};
use crate::drive::Held;
use crate::proc::Ctx;
use crate::util::{self, process_alive};
use crate::vault::{self, Key, Manager, NoBoard, Ready, Vault, Why, still_mounted};
use crate::{apart, veracrypt};
use anyhow::{Result, anyhow};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const KEEPER: &str = "--espcrypt-vault-keeper";
/// How long a keeper without espcrypt tries to reach the server: nobody is
/// waiting, and giving up loses changes.
const ORPHAN: Duration = Duration::from_secs(12 * 3600);

/// The first line for this process.
#[derive(Serialize, Deserialize)]
struct Begin {
    guard: bool,
    parent: u32,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Job {
    name: String,
    size: i64,
    held: PathBuf,
    note: PathBuf,
    key: Key,
    /// Under what other processes find the drive.
    path: String,
}

/// What stands at which place in a vault.
type Pieces = Vec<(u64, Vec<u8>)>;
/// The headers of a vault, while they are being read.
pub(super) type Headers = JoinHandle<Result<Pieces>>;

/// What espcrypt tells the keeper, one per line.
#[derive(Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase")]
enum Order {
    /// Go to the server, which does not know the key of this session yet.
    Reach { session: Session },
    /// What to open, once it is ours.
    Open { job: Job },
    /// The headers of the vault, as they were a moment ago.
    Headers { list: Pieces },
    /// The vault is ours, and the server knows the key.
    Taken,
    /// Where the disk service has it; empty when it does not run yet.
    Served { disks: Vec<Disk> },
    Close,
}

/// What the keeper tells espcrypt, one per line.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "lowercase")]
enum News {
    Ready { open: Ready, pid: u32 },
    /// early: before it had the disk.
    Failed { why: Why, text: String, early: bool },
    Log { level: String, text: String },
    Moved(Stand),
    Taken,
    Closed { error: Option<String> },
}

/// What went over the network so far.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Stand {
    pub read: i64,
    pub written: i64,
    pub ms: f64,
    pub up: bool,
    pub at: i64,
}

/// The main function of a keeper.
pub fn run_keeper() -> i32 {
    let mut from = BufReader::new(std::io::stdin());
    let mut line = String::new();
    let begin = from.read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Begin>(&line).ok());
    let Some(Begin { guard, parent }) = begin else { return 1 };
    let (say, words) = channel();
    let (tell, end) = channel();
    let k = Arc::new(Keeper {
        session: Told::default(),
        job: Told::default(),
        taken: Told::default(),
        served: Told::default(),
        soon: Arc::default(),
        say,
        tell,
        gone: AtomicBool::new(false),
        connecting: Ctx::new(),
        disk: OnceLock::new(),
        lost: AtomicBool::new(false),
        over: Mutex::new(false),
    });
    std::thread::spawn(move || speak(words));
    let me = k.clone();
    std::thread::spawn(move || me.listen(from));
    let me = k.clone();
    std::thread::spawn(move || {
        // For when another program holds the pipe of espcrypt open.
        while process_alive(parent) {
            util::sleep_ms(2000);
        }
        me.leave();
    });
    let me = k.clone();
    apart::on_stop(move || me.leave());
    if guard {
        k.guard(&end);
        return 0;
    }
    k.run(&end)
}

enum Word {
    News(News),
    /// Answered when everything before it is out.
    End(Sender<()>),
}

fn speak(words: Receiver<Word>) {
    let mut out = std::io::stdout();
    for w in words {
        match w {
            Word::News(n) => {
                let line = serde_json::to_string(&n).unwrap_or_default();
                let _ = writeln!(out, "{line}").and_then(|()| out.flush());
            }
            Word::End(done) => drop(done.send(())),
        }
    }
}

/// Something that espcrypt is going to tell, or None when it never will.
struct Told<T>(OnceLock<Option<T>>);

impl<T> Default for Told<T> {
    fn default() -> Self {
        Told(OnceLock::new())
    }
}

impl<T> Told<T> {
    fn set(&self, x: Option<T>) {
        let _ = self.0.set(x);
    }

    fn get(&self) -> Option<&T> {
        self.0.get()?.as_ref()
    }

    fn wait(&self) -> Option<&T> {
        self.0.wait().as_ref()
    }
}

/// The vault before it is connected: its headers can be here already, and
/// everything else waits for the vault itself.
#[derive(Default)]
struct Soon {
    now: Mutex<SoonNow>,
    change: Condvar,
}

#[derive(Default)]
struct SoonNow {
    headers: Pieces,
    /// They are being compared, so other ones come too late.
    late: bool,
    disk: Option<Result<Arc<LiveDisk>, Common>>,
}

impl Soon {
    fn headers(&self, list: Pieces) {
        let mut now = self.now.lock();
        if !now.late {
            now.headers = list;
            self.change.notify_all();
        }
    }

    /// Whether the headers that were read ahead are still the ones of the
    /// vault.
    fn fits(&self, disk: &LiveDisk) -> bool {
        let headers = {
            let mut now = self.now.lock();
            now.late = true;
            now.headers.clone()
        };
        headers.iter().all(|(at, was)| {
            let mut is = vec![0; was.len()];
            disk.read_at(&mut is, *at).is_ok() && is == *was
        })
    }

    fn set(&self, disk: Result<Arc<LiveDisk>, Common>) {
        self.now.lock().disk.get_or_insert(disk);
        self.change.notify_all();
    }

    /// Waits for the vault, or for first to find what it needs.
    fn wait(&self, mut first: impl FnMut(&Pieces) -> bool) -> Result<Option<Arc<LiveDisk>>> {
        let mut now = self.now.lock();
        loop {
            match &now.disk {
                Some(d) => return Ok(Some(d.clone()?)),
                None if first(&now.headers) => return Ok(None),
                None => self.change.wait(&mut now),
            }
        }
    }

    fn disk(&self) -> Result<Arc<LiveDisk>> {
        self.wait(|_| false)?.ok_or_else(|| Fail::Closed.into())
    }
}

impl veracrypt::Disk for Soon {
    fn read_at(&self, b: &mut [u8], at: u64) -> Result<()> {
        let disk = self.wait(|headers| {
            let found = headers.iter().find(|(place, h)| *place == at && h.len() == b.len());
            found.map(|(_, h)| b.copy_from_slice(h)).is_some()
        })?;
        disk.map_or(Ok(()), |d| d.read_at(b, at))
    }

    fn write_at(&self, b: &[u8], at: u64) -> Result<()> {
        self.disk()?.write_at(b, at)
    }

    fn flush(&self) -> Result<()> {
        self.disk()?.flush()
    }
}

/// The vault as a drive, while its key is being made.
type Opening = JoinHandle<Result<(Arc<Held>, Ready)>>;

struct Keeper {
    session: Told<Session>,
    job: Told<Job>,
    taken: Told<()>,
    served: Told<Vec<Disk>>,
    soon: Arc<Soon>,
    say: Sender<Word>,
    /// Hears when it is time to close.
    tell: Sender<()>,
    gone: AtomicBool,
    /// Stops connecting the vault once nobody waits for it.
    connecting: Ctx,
    disk: OnceLock<Arc<LiveDisk>>,
    lost: AtomicBool,
    /// Everything is closed, so there is nothing to say about it any more.
    over: Mutex<bool>,
}

impl Keeper {
    fn say(&self, n: News) {
        let _ = self.say.send(Word::News(n));
    }

    /// Waits a moment until the last words are out.
    fn finish(&self) {
        let (done, end) = channel();
        let _ = self.say.send(Word::End(done));
        let _ = end.recv_timeout(Duration::from_secs(3));
    }

    fn log(&self, level: &str, text: String) {
        self.say(News::Log { level: level.into(), text });
    }

    fn listen(&self, mut from: impl BufRead) {
        loop {
            let mut line = Zeroizing::new(String::new());
            if !from.read_line(&mut line).is_ok_and(|n| n > 0) {
                break;
            }
            match serde_json::from_str(&line) {
                Ok(Order::Reach { session }) => self.session.set(Some(session)),
                Ok(Order::Open { job }) => self.job.set(Some(job)),
                Ok(Order::Headers { list }) => self.soon.headers(list),
                Ok(Order::Taken) => self.taken.set(Some(())),
                Ok(Order::Served { disks }) => self.served.set(Some(disks)),
                Ok(Order::Close) => drop(self.tell.send(())),
                Err(_) => {}
            }
        }
        self.leave();
    }

    fn gone(&self) -> bool {
        self.gone.load(SeqCst)
    }

    /// espcrypt is gone.
    fn leave(&self) {
        if self.gone.swap(true, SeqCst) {
            return;
        }
        self.session.set(None);
        self.job.set(None);
        self.taken.set(None);
        self.served.set(None);
        let over = self.over.lock();
        if !*over && let (Some(job), Some(())) = (self.job.get(), self.taken.get()) {
            let _ = std::fs::write(&job.held, format!("{} closing", std::process::id()));
        }
        drop(over);
        if let Some(d) = self.disk.get() {
            d.be_patient(ORPHAN);
        }
        self.connecting.cancel();
        let _ = self.tell.send(());
    }

    /// Makes the key of the vault, and opens it as a drive of this computer.
    fn open(self: &Arc<Self>, disk: Arc<dyn veracrypt::Disk>) -> Result<(Arc<Held>, Ready)> {
        let me = self.clone();
        let log = Arc::new(move |text| me.log("warn", format!("[Server] {text}")));
        let job = self.job.get().ok_or(Fail::Closed)?;
        job.key.open(&self.connecting, disk, job.size.max(0) as u64, &job.path, log)
    }

    /// Connects the vault on the server, for opening that waits for it.
    fn start(self: &Arc<Self>, link: &Arc<Link>, job: &Job, opening: Opening) -> Result<(Arc<LiveDisk>, Arc<Held>, Ready), (bool, anyhow::Error)> {
        let (me, l) = (self.clone(), link.clone());
        let dial = move |again: bool| -> Later<Result<Stream>> {
            let (me, link) = (me.clone(), l.clone());
            Box::pin(async move {
                if me.lost.load(SeqCst) {
                    return Err(Fail::Lost.into());
                }
                link.disk("disk")().await.map_err(|e: anyhow::Error| {
                    if !again {
                        return Fail::NoForward.with(format_args!(" ({e:#})"));
                    }
                    if link.up() {
                        // Signed in, but the disk service is gone: start it
                        // again.
                        link.break_now();
                    }
                    e
                })
            })
        };
        let me = self.clone();
        let log = Arc::new(move |level: &str, text| me.log(level, text));
        let disk = LiveDisk::open(&self.connecting, &job.name, &link.session.token, job.size, false, Box::new(dial), log).map_err(|e| (true, e))?;
        disk.get_ready();
        let _ = self.disk.set(disk.clone());
        let fits = self.soon.fits(&disk);
        self.soon.set(if fits { Ok(disk.clone()) } else { Err(Common::new(Fail::Closed.into())) });
        let mut open = opening.join().unwrap_or_else(|_| Err(anyhow!("it stopped at once")));
        if !fits {
            // Another computer changed the headers just before this one took
            // the vault, so that key says nothing.
            open = self.open(disk.clone());
        }
        match open {
            Ok((held, open)) => Ok((disk, held, open)),
            Err(e) => {
                let _ = disk.close();
                Err((false, e))
            }
        }
    }

    fn run(self: &Arc<Self>, end: &Receiver<()>) -> i32 {
        // Nothing changes until this vault is taken, so when that does not
        // happen there is nothing to end either.
        let Some(session) = self.session.wait() else { return 1 };
        let me = self.clone();
        let link = Link::new(session.clone(), true, move |text| me.log("info", format!("[Server] {text}")));
        let (me, l) = (self.clone(), link.clone());
        let way = std::thread::spawn(move || l.reach(&me.connecting));
        let Some(job) = self.job.wait() else { return 1 };
        let me = self.clone();
        let opening = std::thread::spawn(move || me.open(me.soon.clone()));
        if self.taken.wait().is_none() {
            return 1;
        }
        let _ = way.join();
        let keep = Ctx::new();
        let served = || self.served.wait().cloned().unwrap_or_default();
        let connected = link.connect_to(&self.connecting, served).map_err(|e| (true, e)).and_then(|()| {
            let (me, l, keep) = (self.clone(), link.clone(), keep.clone());
            std::thread::spawn(move || {
                if l.keep(&keep).is_err() && !keep.done() {
                    me.lost.store(true, SeqCst);
                    me.say(News::Taken);
                }
            });
            self.start(&link, job, opening)
        });
        let (disk, held, open) = match connected {
            Ok(x) => x,
            Err((early, e)) => {
                keep.cancel();
                if self.gone() && self.release(&link).is_ok() {
                    let _ = std::fs::remove_file(&job.held);
                }
                link.close();
                self.say(News::Failed { why: Why::of(&e), text: format!("{e:#}"), early });
                self.finish();
                return 1;
            }
        };
        self.say(News::Ready { open, pid: std::process::id() });
        let (me, l, d, more) = (self.clone(), link.clone(), disk.clone(), keep.clone());
        std::thread::spawn(move || {
            while more.sleep(Duration::from_secs(1)) {
                let (read, written) = d.moved().both();
                me.say(News::Moved(Stand { read, written, ms: l.ms(), up: l.up(), at: now_ms() }));
            }
        });

        // Whether told to or alone. Programs get a moment to finish what they
        // write, then it goes by force: nobody can lock it any more.
        let _ = end.recv();
        link.get_ready();
        let late = Ctx::new().within(Duration::from_secs(8));
        while !held.close(late.done()).unwrap_or(late.done()) {
            util::sleep_ms(1000);
        }
        if self.gone() {
            disk.be_patient(ORPHAN);
        }
        let mut closed = disk.close();
        keep.cancel();
        if !self.lost.load(SeqCst) {
            closed = closed.and(self.release(&link));
        }
        link.close();
        if closed.is_ok() {
            let mut over = self.over.lock();
            *over = true;
            let _ = std::fs::remove_file(&job.held);
        }
        let error = closed.err().map(|e| format!("{e:#}"));
        let alone = self.gone();
        self.say(News::Closed { error: error.clone() });
        if alone {
            let words = LastWords { name: job.name.clone(), error: error.unwrap_or_default() };
            let _ = job.note.parent().map(crate::util::private_folder);
            let _ = std::fs::write(&job.note, serde_json::to_vec(&words).unwrap_or_default());
        }
        self.finish();
        0
    }

    fn release(&self, link: &Link) -> Result<()> {
        let wait = if self.gone() { 600 } else { 30 };
        link.release(&Ctx::new().within(Duration::from_secs(wait)))
    }

    /// Locks the vaults on this computer once espcrypt is gone. Never by force:
    /// their files are here, so an open one loses nothing.
    fn guard(&self, end: &Receiver<()>) {
        let _ = end.recv();
        let vaults = Manager::new(Arc::new(NoBoard));
        let here = |v: &Vault| v.server.is_empty() && still_mounted(v);
        let mut left: Vec<String> = vaults.registry().into_iter().filter(here).map(|v| v.id).collect();
        let start = Instant::now();
        while !left.is_empty() && start.elapsed() < Duration::from_secs(60) {
            left.retain(|id| vaults.lock(&Ctx::new().within(Duration::from_secs(40)), id, false).is_err());
            if !left.is_empty() {
                util::sleep_ms(3000);
            }
        }
    }
}

/// The side of espcrypt: what it knows of a keeper.
pub(super) struct Watcher {
    /// The lines for it.
    to: Mutex<Option<Sender<Zeroizing<String>>>>,
    now: Mutex<Known>,
    change: Condvar,
    /// It was told to close.
    pub ended: AtomicBool,
}

#[derive(Default)]
struct Known {
    ready: Option<Result<(Ready, u32), (bool, Why, String)>>,
    closed: Option<Option<String>>,
    last: Option<Stand>,
    gone: bool,
}

type Say = Box<dyn Fn(&str, String) + Send>;

impl Watcher {
    /// Starts the process without waiting for it, because that takes a moment.
    /// The second tells whether it worked.
    fn start(guard: bool, log: Say, taken: Box<dyn Fn() + Send>) -> (Arc<Watcher>, JoinHandle<Result<()>>) {
        let (to, lines) = channel::<Zeroizing<String>>();
        let w = Arc::new(Watcher { to: Mutex::new(Some(to)), now: Mutex::default(), change: Condvar::new(), ended: AtomicBool::new(false) });
        let me = w.clone();
        let started = std::thread::spawn(move || {
            let begin = Begin { guard, parent: std::process::id() };
            let (mut to, from) = apart::start(KEEPER, &begin).inspect_err(|e| {
                me.now.lock().ready = Some(Err((true, Why::Other, format!("{e:#}"))));
                me.end();
            })?;
            std::thread::spawn(move || me.hear(from, &log, &taken));
            std::thread::spawn(move || lines.iter().all(|line| to.write_all(line.as_bytes()).is_ok()));
            Ok(())
        });
        (w, started)
    }

    fn end(&self) {
        self.now.lock().gone = true;
        self.change.notify_all();
    }

    fn hear(&self, from: impl Read, log: &Say, taken: &dyn Fn()) {
        for line in BufReader::new(from).lines() {
            let Ok(line) = line else { break };
            let Ok(n) = serde_json::from_str::<News>(&line) else { continue };
            let mut now = self.now.lock();
            match n {
                News::Ready { open, pid } => now.ready = Some(Ok((open, pid))),
                News::Failed { why, text, early } => now.ready = Some(Err((early, why, text))),
                News::Closed { error } => now.closed = Some(error),
                News::Moved(s) => now.last = Some(s),
                News::Taken => {
                    drop(now);
                    taken();
                }
                News::Log { level, text } => {
                    drop(now);
                    log(&level, text);
                }
            }
            self.change.notify_all();
        }
        self.end();
    }

    fn tell(&self, o: &Order) {
        if let (Some(to), Ok(line)) = (&*self.to.lock(), serde_json::to_string(o)) {
            let _ = to.send(Zeroizing::new(line + "\n"));
        }
    }

    /// Leaves the keeper alone, which makes it close what it has.
    pub fn drop_it(&self) {
        *self.to.lock() = None;
    }

    pub fn is_gone(&self) -> bool {
        self.now.lock().gone
    }

    /// Waits until the keeper ended.
    pub fn wait_gone(&self) {
        let mut now = self.now.lock();
        while !now.gone {
            self.change.wait(&mut now);
        }
    }

    /// Asks the keeper to lock and waits until it did.
    pub fn close(&self) -> Result<()> {
        self.ended.store(true, SeqCst);
        self.tell(&Order::Close);
        let mut now = self.now.lock();
        while now.closed.is_none() && !now.gone {
            self.change.wait(&mut now);
        }
        let end = now.closed.clone();
        drop(now);
        self.drop_it();
        match end {
            None => Err(anyhow!("the part of espcrypt that holds this vault stopped")),
            Some(Some(error)) => Err(anyhow!(error)),
            Some(None) => Ok(()),
        }
    }

    pub fn stand(&self) -> Stand {
        self.now.lock().last.unwrap_or_else(|| Stand { up: true, at: now_ms(), ..Default::default() })
    }
}

/// A keeper for a vault that is not taken yet. It ends by itself when this is
/// dropped before the vault is open.
pub(super) struct Early {
    w: Arc<Watcher>,
    conn: Arc<Conn>,
    server: String,
    session: Session,
    /// Its key, for the server.
    pub public: String,
    /// It was told where the server is.
    goes: AtomicBool,
    stays: bool,
}

impl Drop for Early {
    fn drop(&mut self) {
        if !self.stays {
            self.w.drop_it();
        }
    }
}

impl Servers {
    pub(super) fn early(&self, server: &str, id: &str) -> Result<Early> {
        let (r, conn) = self.open(server)?;
        let ((seed, public), m) = (new_key()?, self.me.upgrade().ok_or(Fail::Closed)?);
        let session = r.session(CONTAINERS, id, &new_session(), seed);
        let (a, server, id) = (m.clone(), r.id.clone(), id.to_string());
        let log = Box::new(move |level: &str, text| a.log(level, text));
        let taken = Box::new(move || m.hooks.taken(&server, &id));
        let (w, _) = Watcher::start(false, log, taken);
        let k = Early { w, conn, server: r.id.clone(), session, public, goes: AtomicBool::new(false), stays: false };
        // Before the first connection it is not known which encryption is fast
        // on that server.
        if k.conn.connected() {
            k.reach();
            k.conn.get_ready();
        }
        Ok(k)
    }
}

impl Early {
    pub fn session(&self) -> &str {
        &self.session.token
    }

    fn reach(&self) {
        if !self.goes.swap(true, SeqCst) {
            self.w.tell(&Order::Reach { session: self.conn.tuned(self.session.clone()) });
        }
    }

    /// Tells what to open, once it is taken.
    pub fn open(&self, m: &Servers, config: &ContainerConfig, key: &Key) {
        self.reach();
        let job = Job {
            name: config.name.clone(),
            size: config.size,
            held: m.held_file(self.session()),
            note: m.note_file(self.session()),
            key: key.clone(),
            path: vault::live_path(&self.server, &self.session.id),
        };
        self.w.tell(&Order::Open { job });
    }

    /// Hands the headers over as soon as they are here.
    pub fn headers(&self, list: Headers) {
        let w = self.w.clone();
        std::thread::spawn(move || {
            if let Ok(Ok(list)) = list.join() {
                w.tell(&Order::Headers { list });
            }
        });
    }

    pub fn taken(&self) {
        self.w.tell(&Order::Taken);
    }

    pub fn served(&self, disks: Vec<Disk>) {
        self.w.tell(&Order::Served { disks });
    }
}

impl Grip {
    /// Waits until the keeper of this vault has opened it. The error tells
    /// whether the vault can still be opened without one.
    pub(super) fn keep(&self, ctx: &Ctx, mut early: Early) -> Result<(Arc<Watcher>, Ready), (bool, anyhow::Error)> {
        let w = early.w.clone();
        let mut now = w.now.lock();
        while now.ready.is_none() && !now.gone {
            if ctx.done() {
                drop(now);
                w.drop_it();
                let start = Instant::now();
                while !w.is_gone() && start.elapsed() < Duration::from_secs(20) {
                    util::sleep_ms(50);
                }
                return Err((false, ctx.check().err().unwrap_or_else(|| anyhow!("it was stopped"))));
            }
            w.change.wait_for(&mut now, Duration::from_millis(100));
        }
        let ready = now.ready.clone();
        drop(now);
        match ready {
            Some(Ok((open, pid))) => {
                early.stays = true;
                self.lease.lend(pid);
                Ok((w, open))
            }
            other => {
                w.drop_it();
                w.wait_gone();
                let said = other.and_then(Result::err);
                Err(said.map_or_else(|| (true, anyhow!("it stopped at once")), |(early, why, text)| (early, why.error(text))))
            }
        }
    }
}

/// Starts the process that locks the vaults on this computer when espcrypt
/// stops without doing so. More than one call does nothing.
pub fn guard() -> Result<()> {
    static NOW: Mutex<Option<Arc<Watcher>>> = Mutex::new(None);
    let mut now = NOW.lock();
    if !now.as_ref().is_some_and(|w| !w.is_gone()) {
        let (w, started) = Watcher::start(true, Box::new(|_, _| {}), Box::new(|| {}));
        started.join().map_err(|_| anyhow!("it stopped at once"))??;
        *now = Some(w);
    }
    Ok(())
}

impl Servers {
    /// Where a keeper without espcrypt says how it ended.
    fn note_file(&self, session: &str) -> PathBuf {
        self.work_dir.join("closed").join(session)
    }

    /// Tells how vaults were closed after espcrypt stopped by itself.
    pub(super) fn last_time(&self) {
        for f in util::files_like(&self.work_dir.join("closed"), "", "") {
            let words = std::fs::read(&f).ok().and_then(|b| util::from_json::<LastWords>(&b).ok());
            let _ = std::fs::remove_file(&f);
            let Some(LastWords { name, error }) = words else { continue };
            if error.is_empty() {
                let text = "It was locked, and everything was saved on the server";
                self.log("info", format!("[Server] espcrypt was stopped while {name} was open. {text}"));
                continue;
            }
            let text = "It was locked, but the server did not confirm the last changes";
            self.log("warn", format!("[Server] espcrypt was stopped while {name} was open. {text}: {error}"));
            let body = format!("espcrypt was stopped while it was open, and the server did not confirm the last changes: {error}");
            self.hooks.notice(&format!("{name} may not be fully saved"), &body);
        }
    }
}

//! A keeper is a small process that is the disk of one server vault. espcrypt
//! itself may stop at any moment (force quit, a crash): the keeper then sends
//! what is left to the server, locks the vault and gives it free. Without it
//! the disk would be gone while the vault is still open.
//!
//! It has a key of its own for this vault only, so it also finds its way back
//! after a network change, without the espvault.
//!
//! The same process, started as a guard, locks the vaults on this computer when
//! espcrypt stops without doing so.

use super::attach::{self, attach};
use super::fail::Fail;
use super::lease::{CONTAINERS, LastWords, process_alive};
use super::live::{Grip, LiveDisk};
use super::session::{Later, Link, Session};
use super::ssh::{Stream, runtime};
use super::traffic::now_ms;
use super::Servers;
use crate::proc::Ctx;
use crate::vault::{Manager, NoBoard, Vault, still_mounted};
use crate::{util, veracrypt};
use anyhow::{Result, anyhow};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const KEEPER: &str = "--espcrypt-vault-keeper";
/// Starts the keeper and ends at once. Windows ends all children of a program
/// together with it; a grandchild is not one of them.
const START: &str = "--espcrypt-vault-keeper-start";
/// How long a keeper without espcrypt tries to reach the server: nobody is
/// waiting, and giving up loses changes.
const ORPHAN: Duration = Duration::from_secs(12 * 3600);

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Job {
    guard: bool,
    session: Session,
    name: String,
    size: i64,
    held: PathBuf,
    note: PathBuf,
    parent: u32,
}

/// What espcrypt tells the keeper, one per line.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase")]
enum Order {
    Mounted { drive: String },
    Close,
}

/// What the keeper tells espcrypt, one per line.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "lowercase")]
enum News {
    Ready { device: String, pid: u32 },
    /// early: before the vault was a disk.
    Failed { text: String, early: bool },
    Log { level: String, text: String },
    Moved(Stand),
    Taken,
    Closed { detach: Option<String>, error: Option<String> },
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

/// Whether this process was started to be a keeper.
pub fn is_keeper(args: &[String]) -> bool {
    args.first().is_some_and(|a| a == KEEPER || a == START)
}

/// The main function of a keeper.
pub fn run_keeper(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == START) {
        let run = || own_process(Command::new(std::env::current_exe()?).arg(KEEPER)).current_dir(std::env::temp_dir()).spawn();
        return i32::from(run().is_err());
    }
    let mut from = BufReader::new(std::io::stdin());
    let mut line = Zeroizing::new(String::new());
    let job = from.read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Job>(&line).ok());
    let Some(job) = job else { return 1 };
    let (say, words) = channel();
    let (tell, events) = channel();
    let k = Arc::new(Keeper {
        job,
        say,
        tell,
        gone: AtomicBool::new(false),
        connecting: Ctx::new(),
        disk: OnceLock::new(),
        lost: AtomicBool::new(false),
    });
    std::thread::spawn(move || speak(words));
    let me = k.clone();
    std::thread::spawn(move || me.listen(from));
    let me = k.clone();
    std::thread::spawn(move || {
        // For when another program holds the pipe of espcrypt open.
        while process_alive(me.job.parent) {
            util::sleep_ms(2000);
        }
        me.leave();
    });
    let me = k.clone();
    runtime().spawn(async move {
        asked_to_stop().await;
        me.leave();
    });
    if k.job.guard {
        k.guard(&events);
        return 0;
    }
    k.run(&events)
}

#[cfg(unix)]
async fn asked_to_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    let on = |k| signal(k);
    let (Ok(mut a), Ok(mut b), Ok(mut c)) = (on(SignalKind::interrupt()), on(SignalKind::terminate()), on(SignalKind::hangup())) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = a.recv() => {}
        _ = b.recv() => {}
        _ = c.recv() => {}
    }
}

#[cfg(windows)]
async fn asked_to_stop() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let (Ok(mut a), Ok(mut b), Ok(mut c), Ok(mut d), Ok(mut e)) = (ctrl_c(), ctrl_break(), ctrl_close(), ctrl_logoff(), ctrl_shutdown()) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = a.recv() => {}
        _ = b.recv() => {}
        _ = c.recv() => {}
        _ = d.recv() => {}
        _ = e.recv() => {}
    }
}

/// Keeps Ctrl-C and the end of espcrypt away from the keeper. On Linux it stays
/// in the same session, because sudo remembers a password for the terminal.
fn own_process(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(target_os = "linux")]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    #[cfg(target_os = "macos")]
    // SAFETY: setsid may be called between fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(cmd, || {
            libc::setsid();
            Ok(())
        });
    }
    cmd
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

enum Event {
    Order(Order),
    /// espcrypt is gone.
    Alone,
}

struct Keeper {
    job: Job,
    say: Sender<Word>,
    tell: Sender<Event>,
    gone: AtomicBool,
    /// Stops connecting the vault once nobody waits for it.
    connecting: Ctx,
    disk: OnceLock<Arc<LiveDisk>>,
    lost: AtomicBool,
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
        let mut line = String::new();
        while from.read_line(&mut line).is_ok_and(|n| n > 0) {
            if let Ok(o) = serde_json::from_str::<Order>(&line) {
                let _ = self.tell.send(Event::Order(o));
            }
            line.clear();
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
        if !self.job.held.as_os_str().is_empty() {
            let _ = std::fs::write(&self.job.held, format!("{} closing", std::process::id()));
        }
        if let Some(d) = self.disk.get() {
            d.be_patient(ORPHAN);
        }
        self.connecting.cancel();
        let _ = self.tell.send(Event::Alone);
    }

    /// Connects the vault as a disk of this computer.
    fn start(self: &Arc<Self>, link: &Arc<Link>) -> Result<(Arc<LiveDisk>, attach::Attached), (bool, anyhow::Error)> {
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
        let (ctx, job) = (&self.connecting, &self.job);
        let disk = LiveDisk::open(ctx, &job.name, &job.session.token, job.size, Box::new(dial), log).map_err(|e| (true, e))?;
        let _ = self.disk.set(disk.clone());
        let me = self.clone();
        let a = attach(ctx, &job.session.id, &job.name, &disk, move |text| me.log("warn", format!("[Server] {text}")));
        let a = a.map_err(|e| {
            let _ = disk.close();
            (false, e)
        })?;
        Ok((disk, a))
    }

    fn run(self: &Arc<Self>, events: &Receiver<Event>) -> i32 {
        let me = self.clone();
        let link = Link::new(self.job.session.clone(), true, move |text| me.log("info", format!("[Server] {text}")));
        let keep = Ctx::new();
        let connected = link.connect(&self.connecting).map_err(|e| (true, e)).and_then(|()| {
            let (me, l, keep) = (self.clone(), link.clone(), keep.clone());
            std::thread::spawn(move || {
                if l.keep(&keep).is_err() && !keep.done() {
                    me.lost.store(true, SeqCst);
                    me.say(News::Taken);
                }
            });
            self.start(&link)
        });
        let (disk, attached) = match connected {
            Ok(x) => x,
            Err((early, e)) => {
                keep.cancel();
                if self.gone() && self.release(&link).is_ok() {
                    let _ = std::fs::remove_file(&self.job.held);
                }
                link.close();
                self.say(News::Failed { text: format!("{e:#}"), early });
                self.finish();
                return 1;
            }
        };
        let device = attached.device;
        self.say(News::Ready { device: device.clone(), pid: std::process::id() });
        let (me, l, d, more) = (self.clone(), link.clone(), disk.clone(), keep.clone());
        std::thread::spawn(move || {
            while more.sleep(Duration::from_secs(1)) {
                let (read, written) = d.moved().both();
                me.say(News::Moved(Stand { read, written, ms: l.ms(), up: l.up(), at: now_ms() }));
            }
        });

        let mut drive = String::new();
        loop {
            match events.recv() {
                Ok(Event::Order(Order::Mounted { drive: d })) => {
                    attach::mounted(&device, &d);
                    drive = d;
                }
                Ok(Event::Order(Order::Close)) => break,
                Ok(Event::Alone) | Err(_) => {
                    // What espcrypt said just before it stopped still counts.
                    for e in events.try_iter() {
                        if let Event::Order(Order::Mounted { drive: d }) = e {
                            drive = d;
                        }
                    }
                    dismount(&device, &drive);
                    break;
                }
            }
        }
        let detach = (attached.detach)().err().map(|e| format!("{e:#}"));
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
            let _ = std::fs::remove_file(&self.job.held);
        }
        let error = closed.err().map(|e| format!("{e:#}"));
        let alone = self.gone();
        self.say(News::Closed { detach, error: error.clone() });
        if alone {
            let words = LastWords { name: self.job.name.clone(), error: error.unwrap_or_default() };
            let _ = self.job.note.parent().map(std::fs::create_dir_all);
            let _ = std::fs::write(&self.job.note, serde_json::to_vec(&words).unwrap_or_default());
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
    fn guard(&self, events: &Receiver<Event>) {
        while !matches!(events.recv(), Ok(Event::Alone) | Err(_)) {}
        let vaults = Manager::new(Arc::new(NoBoard));
        let here = |v: &Vault| v.server.is_empty() && !(v.letter.is_empty() && v.mount_dir.is_empty()) && still_mounted(v);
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

/// Makes VeraCrypt let go of the vault: first in the normal way, so that
/// programs finish what they write, then by force, because without espcrypt
/// nobody can lock it any more.
fn dismount(device: &str, drive: &str) {
    let at = Vault { letter: drive.into(), mount_dir: drive.into(), path: device.into(), ..Default::default() };
    let there = || !drive.is_empty() && still_mounted(&at);
    let info = veracrypt::detect();
    let vaults = Manager::new(Arc::new(NoBoard));
    for i in 0..8 {
        let ctx = Ctx::new().within(Duration::from_secs(40));
        let done = if drive.is_empty() {
            vaults.release(&ctx, device).is_ok()
        } else {
            !there() || {
                let _ = veracrypt::dismount(&ctx, &info, drive, i >= 4);
                !there()
            }
        };
        if done {
            break;
        }
        util::sleep_ms(2000);
    }
    if drive.contains(std::path::MAIN_SEPARATOR) && !there() {
        // The empty folder it was mounted on.
        let _ = std::fs::remove_dir(drive);
    }
}

/// The side of espcrypt: what it knows of a keeper.
pub(super) struct Watcher {
    to: Mutex<Option<File>>,
    now: Mutex<Known>,
    change: Condvar,
    /// It was told to close.
    pub ended: AtomicBool,
}

#[derive(Default)]
struct Known {
    ready: Option<Result<(String, u32), (bool, String)>>,
    closed: Option<(Option<String>, Option<String>)>,
    last: Option<Stand>,
    gone: bool,
}

type Say = Box<dyn Fn(&str, String) + Send>;

impl Watcher {
    fn start(job: &Job, log: Say, taken: Box<dyn Fn() + Send>) -> Result<Arc<Watcher>> {
        let line = Zeroizing::new(serde_json::to_string(job)? + "\n");
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg(if cfg!(windows) { START } else { KEEPER }).current_dir(std::env::temp_dir());
        let mut child = own_process(&mut cmd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        let (Some(to), Some(from)) = (child.stdin.take(), child.stdout.take()) else { return Err(anyhow!("it has no pipes")) };
        std::thread::spawn(move || child.wait());
        #[cfg(windows)]
        let mut to = File::from(std::os::windows::io::OwnedHandle::from(to));
        #[cfg(unix)]
        let mut to = File::from(std::os::fd::OwnedFd::from(to));
        to.write_all(line.as_bytes())?;
        let w = Arc::new(Watcher { to: Mutex::new(Some(to)), now: Mutex::default(), change: Condvar::new(), ended: AtomicBool::new(false) });
        let me = w.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(from).lines() {
                let Ok(line) = line else { break };
                let Ok(n) = serde_json::from_str::<News>(&line) else { continue };
                let mut now = me.now.lock();
                match n {
                    News::Ready { device, pid } => now.ready = Some(Ok((device, pid))),
                    News::Failed { text, early } => now.ready = Some(Err((early, text))),
                    News::Closed { detach, error } => now.closed = Some((detach, error)),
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
                me.change.notify_all();
            }
            me.now.lock().gone = true;
            me.change.notify_all();
        });
        Ok(w)
    }

    fn tell(&self, o: &Order) {
        if let Some(to) = &mut *self.to.lock() {
            let _ = serde_json::to_string(o).map(|line| writeln!(to, "{line}"));
        }
    }

    pub fn mounted(&self, drive: &str) {
        self.tell(&Order::Mounted { drive: drive.into() });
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

    /// Asks the keeper to lock and waits until it did. Gives what went wrong
    /// with the disk, and with closing.
    pub fn close(&self) -> (Result<()>, Result<()>) {
        self.ended.store(true, SeqCst);
        self.tell(&Order::Close);
        let mut now = self.now.lock();
        while now.closed.is_none() && !now.gone {
            self.change.wait(&mut now);
        }
        let end = now.closed.clone();
        drop(now);
        self.drop_it();
        let Some((detach, error)) = end else { return (Ok(()), Err(anyhow!("the part of espcrypt that holds this vault stopped"))) };
        let said = |s: Option<String>| s.map_or(Ok(()), |s| Err(anyhow!(s)));
        (said(detach), said(error))
    }

    pub fn stand(&self) -> Stand {
        self.now.lock().last.unwrap_or_else(|| Stand { up: true, at: now_ms(), ..Default::default() })
    }
}

impl Grip {
    /// Starts a keeper for this vault, and gives its device. The error tells
    /// whether the vault can still be opened without one.
    pub(super) fn keep(&self, ctx: &Ctx) -> Result<(Arc<Watcher>, String), (bool, anyhow::Error)> {
        let (m, token) = (&self.m, &self.lease.session);
        let session = self.r.session(CONTAINERS, &self.id, token, self.seed.clone().unwrap_or_default());
        let job = Job {
            guard: false,
            session: self.conn.tuned(session),
            name: self.config.name.clone(),
            size: self.config.size,
            held: m.held_file(token),
            note: m.note_file(token),
            parent: std::process::id(),
        };
        let (a, b, server, id) = (m.clone(), m.clone(), self.r.id.clone(), self.id.clone());
        let log = Box::new(move |level: &str, text| a.log(level, text));
        let taken = Box::new(move || b.hooks.taken(&server, &id));
        let w = Watcher::start(&job, log, taken).map_err(|e| (true, e))?;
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
            Some(Ok((device, pid))) => {
                self.lease.lend(pid);
                Ok((w, device))
            }
            other => {
                w.drop_it();
                w.wait_gone();
                Err(other.and_then(Result::err).map_or_else(|| (true, anyhow!("it stopped at once")), |(early, text)| (early, anyhow!(text))))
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
        let job = Job { guard: true, parent: std::process::id(), ..Default::default() };
        *now = Some(Watcher::start(&job, Box::new(|_, _| {}), Box::new(|| {}))?);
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

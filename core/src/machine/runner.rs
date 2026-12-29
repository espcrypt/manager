//! A machine from a server runs in a process of its own, which connects its
//! disk. So it goes on when espcrypt closes.

use super::file::one_of;
use super::fit::Host;
use super::images::{DISK, HALF, SAFE, VARS, VARS_SIZE, disk_size, spec};
use super::manager::new_setup;
use super::monitor::Tail;
use super::process::detached;
use super::qemu::{Paths, build_launch, detect};
use super::running::{Proc, SECOND, press_any_key, put_stick, watch_setup};
use super::secrets::Secrets;
use super::stick::windows_stick;
use super::{ID, Share, Vm, bundle, cache_dir, folder, seed, uefi};
use crate::httpd;
use crate::proc::Ctx;
use crate::server::{Ahead, Bridge, Fail, Link, MACHINES, Moved, Session, Stash, human, is, new_session, now_ms, seal_config};
use crate::time::stamp_now;
use crate::util::{self, hidden, unix_now};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Makes espcrypt such a process.
pub const ARG: &str = "--espcrypt-machine-runner";

const SETUP: &str = "setup";
const RUNNING: &str = "running";
const WAITING: &str = "waiting";
const PAUSED: &str = "paused";
const STOPPING: &str = "stopping";

const DISK_MARK: &str = "@espcrypt-disk";
const VARS_MARK: &str = "@espcrypt-vars";

/// So much stays free on this computer when it keeps a new system for a while.
const KEEP_FREE: i64 = 5 << 30;
const ENOUGH: i64 = 2 << 30;
/// Switching off during a setup waits so long until the server has the rest.
/// After that, the next start begins the setup again.
const REST: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize)]
pub struct Job {
    /// Read the way the store reads it, or that code would be in here twice.
    #[serde(deserialize_with = "vm")]
    pub vm: Vm,
    pub server: String,
    pub server_name: String,
    pub session: Session,
    pub config_key: Vec<u8>,
    pub disk_key: String,
    pub vars_key: String,
    /// The disk has no system on it yet.
    pub blank: bool,
    pub shares: Vec<Share>,
    pub board: String,
    pub in_app: bool,
}

fn vm<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vm, D::Error> {
    serde_json::from_value(serde_json::Value::deserialize(d)?).map_err(serde::de::Error::custom)
}

/// How to reach the process of a machine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RunState {
    pub id: String,
    pub server: String,
    pub server_name: String,
    pub name: String,
    pub board: String,
    pub session: String,
    pub pid: u32,
    pub qemu: u32,
    pub port: u16,
    pub token: String,
    pub screen: String,
    pub agent: String,
    pub started: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RunStatus {
    pub state: String,
    pub text: String,
    /// Why the automatic setup does not go on.
    pub stalled: String,
    /// How many seconds ago it was asked to switch off.
    pub stopping: i64,
    /// What the disk moved over the network; at is 0 from an older version.
    pub read: i64,
    pub written: i64,
    pub ms: f64,
    pub up: bool,
    pub at: i64,
}

/// What happened while nobody looked.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Note {
    pub name: String,
    pub message: String,
    pub bad: bool,
}

pub fn run_file(id: &str) -> PathBuf {
    folder("vm-running").join(format!("{id}.json"))
}

pub fn note_file(id: &str) -> PathBuf {
    folder("vm-running").join(format!("{id}.note"))
}

pub fn log_file(id: &str) -> PathBuf {
    folder("vm-running").join(format!("{id}.log"))
}

pub fn write_json(path: &Path, v: &impl Serialize) -> Result<()> {
    util::write_file(path, &serde_json::to_vec(v)?)
}

/// The machines of servers that run on this computer, or left a file behind.
pub fn running() -> Vec<RunState> {
    let files = util::files_like(&folder("vm-running"), "", ".json");
    let read = |p: &PathBuf| util::from_json::<RunState>(&std::fs::read(p).ok()?).ok().filter(|s| ID.is_match(&s.id));
    files.iter().filter_map(read).collect()
}

pub fn find_run(id: &str) -> Option<RunState> {
    running().into_iter().find(|s| s.id == id)
}

impl RunState {
    fn call(&self, method: &str, target: &str) -> Result<Vec<u8>> {
        httpd::call(self.port, method, target, &self.token, 3 * SECOND)
    }

    /// None when the process is gone.
    pub fn status(&self) -> Option<RunStatus> {
        util::from_json(&self.call("GET", "/status").ok()?).ok()
    }

    /// soft asks the system, force does not, lock does the first and then the
    /// second.
    pub fn stop(&self, how: &str) -> Result<()> {
        self.call("POST", &format!("/stop?how={how}")).map(drop)
    }

    pub fn wait(&self, ctx: &Ctx) {
        while find_run(&self.id).is_some_and(|s| s.status().is_some()) && ctx.sleep(Duration::from_millis(300)) {}
    }
}

pub fn runs_here(id: &str) -> bool {
    find_run(id).is_some_and(|s| s.status().is_some())
}

pub fn any_running() -> bool {
    running().iter().any(|s| s.status().is_some())
}

/// Switches machines off and waits for that. Gives how many there were.
pub fn stop_running(ctx: &Ctx, which: impl Fn(&RunState) -> bool) -> usize {
    let list: Vec<RunState> = running().into_iter().filter(|s| which(s) && s.stop("lock").is_ok()).collect();
    list.iter().for_each(|s| s.wait(ctx));
    list.len()
}

// Starting it.

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Answer {
    ok: bool,
    error: String,
    lost: bool,
}

/// Starts a machine in a process of its own, and waits until it runs.
pub fn spawn(job: &Job) -> Result<()> {
    let mut line = Zeroizing::new(serde_json::to_vec(job)?);
    line.push(b'\n');
    let mut cmd = std::process::Command::new(std::env::current_exe()?);
    cmd.arg(ARG).current_dir(std::env::temp_dir()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = detached(&mut cmd).spawn()?;
    let sent = child.stdin.take().context("no way in")?.write_all(&line);
    let mut said = String::new();
    let heard = child.stdout.take().map(|o| BufReader::new(o).read_line(&mut said));
    std::thread::spawn(move || child.wait());
    sent?;
    let a = heard.and_then(Result::ok).and_then(|_| serde_json::from_str::<Answer>(&said).ok());
    match a {
        Some(a) if a.ok => Ok(()),
        Some(a) if a.lost => Err(Fail::Lost.into()),
        Some(a) => Err(anyhow!(a.error)),
        None => bail!("the machine stopped before it was started"),
    }
}

// The process itself.

struct Now {
    state: &'static str,
    text: String,
    run: RunState,
    proc: Option<Arc<Proc>>,
    stopping: bool,
    /// Paused by us, because the server does not answer.
    held: bool,
    moved: Option<Arc<Moved>>,
    /// Keeps the system here while it is set up.
    stash: Option<Arc<Kept>>,
    /// What that moved, when it is gone.
    before: (i64, i64),
    /// Nobody wants to wait for the rest of it.
    given_up: bool,
}

struct Runner {
    job: Mutex<Job>,
    link: Arc<Link>,
    log: Arc<dyn Fn(String) + Send + Sync>,
    now: Mutex<Now>,
    /// Why the disk is no longer ours.
    dead: Mutex<Option<anyhow::Error>>,
    /// An ARM Windows, whose disk cannot wait for the server by itself.
    nvme: bool,
}

fn say(a: &Answer) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{}", serde_json::to_string(a).unwrap_or_default()).and_then(|()| out.flush());
}

pub fn run_runner() -> i32 {
    let mut line = Zeroizing::new(String::new());
    let job = std::io::stdin().lock().read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Job>(&line).ok());
    let Some(job) = job.filter(|j| ID.is_match(&j.vm.id)) else {
        say(&Answer { error: "the machine could not be started: no settings received".into(), ..Default::default() });
        return 1;
    };
    let file = Mutex::new(std::fs::File::create(log_file(&job.vm.id)).ok());
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |text| {
        if let Some(f) = file.lock().as_mut() {
            let _ = writeln!(f, "{} {text}", stamp_now());
        }
    });
    let l = log.clone();
    let link = Link::new(job.session.clone(), false, move |t| l(t));
    let run = RunState {
        id: job.vm.id.clone(),
        server: job.server.clone(),
        server_name: job.server_name.clone(),
        name: job.vm.name.clone(),
        board: job.board.clone(),
        session: job.session.token.clone(),
        pid: std::process::id(),
        token: new_session(),
        started: unix_now(),
        ..Default::default()
    };
    let nvme = job.vm.windows() && job.vm.arm();
    let now = Now { state: "starting", text: String::new(), run, proc: None, stopping: false, held: false, moved: None, stash: None, before: (0, 0), given_up: false };
    Arc::new(Runner { job: Mutex::new(job), link, log, now: Mutex::new(now), dead: Mutex::default(), nvme }).main()
}

/// The two disks, as doors for QEMU.
struct Disks {
    disk: Bridge,
    vars: Bridge,
}

/// What this computer keeps of them during the first setup.
struct Kept {
    disk: Arc<Stash>,
    vars: Arc<Stash>,
}

impl Kept {
    fn left(&self) -> (u64, String) {
        let ((disk, trouble), (vars, other)) = (self.disk.left(), self.vars.left());
        (disk + vars, if trouble.is_empty() { other } else { trouble })
    }

    fn moved(&self) -> (i64, i64) {
        self.disk.moved().both()
    }

    fn drop_it(&self) {
        self.disk.drop_it();
        self.vars.drop_it();
    }
}

impl Runner {
    fn log(&self, text: impl std::fmt::Display) {
        (self.log)(text.to_string());
    }

    fn id(&self) -> String {
        self.now.lock().run.id.clone()
    }

    fn set(&self, state: &'static str, text: &str) {
        let mut n = self.now.lock();
        if n.state != state {
            self.log(format_args!("{state} {text}"));
        }
        (n.state, n.text) = (state, text.into());
    }

    fn status(&self) -> RunStatus {
        let n = self.now.lock();
        let mut st = RunStatus { state: n.state.into(), text: n.text.clone(), ..Default::default() };
        if let Some(p) = &n.proc {
            st.stopping = p.stopping_for();
            if n.state == SETUP {
                (st.text, st.stalled) = (p.setup_text(), p.stalled().into());
            }
        } else if n.stash.is_some() && n.stopping {
            st.stopping = 1;
        }
        if let Some((_, trouble)) = n.stash.as_ref().map(|s| s.left()).filter(|(_, t)| !t.is_empty()) {
            st.stalled = trouble;
        }
        if let Some(m) = &n.moved {
            let (now, stash) = (m.both(), n.stash.as_ref().map_or(n.before, |s| s.moved()));
            (st.read, st.written) = (now.0 + stash.0, now.1 + stash.1);
            (st.up, st.ms, st.at) = (self.link.up(), self.link.ms(), now_ms());
        }
        st
    }

    fn note(&self, message: &str) {
        let n = self.now.lock();
        let _ = write_json(&note_file(&n.run.id), &Note { name: n.run.name.clone(), message: message.into(), bad: true });
    }

    fn save_run(&self, f: impl FnOnce(&mut RunState)) -> Result<()> {
        let mut n = self.now.lock();
        f(&mut n.run);
        write_json(&run_file(&n.run.id), &n.run)
    }

    fn main(self: &Arc<Self>) -> i32 {
        let id = self.id();
        let _ = std::fs::remove_file(note_file(&id));
        let forget = || {
            let _ = std::fs::remove_file(run_file(&id));
        };
        let mut told = false;
        let mut started = |r: &Result<()>| match r {
            Ok(()) => {
                if !std::mem::replace(&mut told, true) {
                    say(&Answer { ok: true, ..Default::default() });
                }
                true
            }
            Err(_) if told => true,
            Err(e) => {
                self.log(format_args!("{e:#}"));
                if self.link.release(&Ctx::new().within(30 * SECOND)).is_ok() {
                    forget();
                }
                say(&Answer { error: format!("{e:#}"), lost: is(e, Fail::Lost), ok: false });
                false
            }
        };
        let open = || -> Result<_> {
            let served = self.listen()?;
            self.link.connect(&Ctx::new())?;
            let disks = Disks { disk: Bridge::new(self.link.disk(DISK))?, vars: Bridge::new(self.link.disk(VARS))? };
            self.now.lock().moved = Some(disks.disk.moved.clone());
            Ok((served, disks))
        };
        let (_served, disks) = match open() {
            Ok(o) => o,
            Err(e) => {
                started(&Err(e));
                return 1;
            }
        };
        let ctx = Ctx::new();
        let (me, keep) = (self.clone(), ctx.clone());
        std::thread::spawn(move || {
            if let Err(e) = me.link.keep(&keep) {
                *me.dead.lock() = Some(e);
            }
        });
        loop {
            let mut ready = || {
                started(&Ok(()));
            };
            match self.once(&ctx, &disks, &mut ready) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    let lost = is(&e, Fail::Lost);
                    let text = format!("{e:#}");
                    if !started(&Err(e)) {
                        return 1;
                    }
                    self.log(&text);
                    if lost {
                        self.note("Another computer took this machine over, so it stopped here. Changes from that moment on are not on the server.");
                        forget();
                        return 1;
                    }
                    self.note(&text);
                    break;
                }
            }
        }
        self.set(STOPPING, "Closing the disk on the server");
        disks.disk.close();
        disks.vars.close();
        ctx.cancel();
        if let Err(e) = self.link.release(&Ctx::new().within(180 * SECOND)) {
            self.log(format_args!("the lock on the server stays: {e:#}"));
            self.note("The server did not answer when this machine stopped, so other computers still see it as in use. Starting it here again solves that.");
            return 1;
        }
        forget();
        0
    }

    fn listen(self: &Arc<Self>) -> Result<httpd::Served> {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let port = l.local_addr()?.port();
        self.save_run(|r| r.port = port)?;
        let me = self.clone();
        let want = format!("Bearer {}", self.now.lock().run.token);
        httpd::serve(l, 0, move |q| {
            let have = q.headers.get("authorization").map(String::as_str).unwrap_or_default();
            let allowed = bool::from(have.as_bytes().ct_eq(want.as_bytes()));
            match (allowed, q.method.as_str(), q.path.as_str()) {
                (true, "GET", "/status") => serde_json::to_string(&me.status()).unwrap_or_default().into(),
                (true, "POST", "/stop") => {
                    let (me, how) = (me.clone(), one_of(q.query.strip_prefix("how=").unwrap_or_default(), &["soft", "force", "lock"]).to_string());
                    std::thread::spawn(move || me.stop(&how));
                    204.into()
                }
                _ => 403.into(),
            }
        })
    }

    fn stop(&self, how: &str) {
        let p = {
            let mut n = self.now.lock();
            n.stopping = true;
            n.given_up |= n.proc.is_none() && how == "force";
            n.proc.clone()
        };
        let Some(p) = p else { return };
        let r = match how {
            "force" => p.force(),
            "lock" => {
                let _ = p.shut_down();
                if p.gone(25 * SECOND) { Ok(()) } else { p.end() }
            }
            _ => p.shut_down(),
        };
        if let Err(e) = r {
            self.log(format_args!("{e:#}"));
        }
    }

    /// Puts the disks on the server in the place of the marks.
    fn connect(&self, args: Vec<String>, disk: &Bridge, vars: &Bridge) -> Result<Vec<String>> {
        let token = &self.link.session.token;
        // QEMU itself waits only shortly, and then pauses the machine; that way
        // it can still be switched off. NVMe has no such pause.
        let disk = if self.nvme { spec(disk, "ecdisk", token, 86400) } else { spec(disk, "ecdisk", token, 10) + ",werror=stop,rerror=stop" };
        let vars = spec(vars, "ecvars", token, 86400);
        let mut found = 0;
        let mut put = |a: String| {
            if let Some(head) = a.strip_suffix(&format!("format=qcow2,file={DISK_MARK}")) {
                found += 1;
                return format!("{head}{disk}");
            }
            if a.starts_with("if=pflash") && a.ends_with(&format!(",file={VARS_MARK}")) {
                return format!("if=pflash,unit=1,{vars}");
            }
            a
        };
        let out: Vec<String> = args.into_iter().map(&mut put).collect();
        if found != 1 || out.iter().any(|a| a.contains("@espcrypt")) {
            bail!("the disk of this machine could not be connected");
        }
        Ok(out)
    }

    /// Runs the machine once. True when it has to start again: after its setup.
    fn once(self: &Arc<Self>, ctx: &Ctx, disks: &Disks, ready: &mut dyn FnMut()) -> Result<bool> {
        let Some(stash) = self.stash(ctx)? else { return self.straight(ctx, disks, ready) };
        self.now.lock().stash = Some(stash.clone());
        let token = &self.link.session.token;
        let ran = stash.disk.door(token).and_then(|disk| {
            let vars = stash.vars.door(token)?;
            let r = self.run(ctx, &disk, &vars, ready);
            disk.close();
            vars.close();
            r
        });
        let there = self.bring(ctx, &stash);
        stash.drop_it();
        let mut n = self.now.lock();
        (n.stash, n.before) = (None, stash.moved());
        Ok(ran? && there? && !n.stopping)
    }

    /// Runs the machine with its disk on the server. The firmware of x86 saves
    /// its settings in thousands of steps at each start, so it does not wait for
    /// the server at every one. The firmware of ARM has only a few.
    fn straight(self: &Arc<Self>, ctx: &Ctx, disks: &Disks, ready: &mut dyn FnMut()) -> Result<bool> {
        let (arm, name) = {
            let j = self.job.lock();
            (j.vm.arm(), j.vm.name.clone())
        };
        if arm {
            return self.run(ctx, &disks.disk, &disks.vars, ready);
        }
        let (l, token) = (self.log.clone(), &self.link.session.token);
        let log = Arc::new(move |_: &str, text| l(text));
        let vars = Ahead::open(&ctx.within(60 * SECOND), &name, token, VARS_SIZE, self.link.disk(VARS), log)?;
        let ran = vars.door(token).and_then(|door| {
            let r = self.run(ctx, &disks.disk, &door, ready);
            door.close();
            r
        });
        if self.dead.lock().is_some() {
            // Nothing can be saved there any more.
            return ran;
        }
        let saved = vars.close().context("the settings of the firmware could not be saved on the server");
        ran.and_then(|again| saved.map(|()| again))
    }

    /// A place on this computer for a system that is set up for the first time,
    /// so that it does not wait for the server all the time. Until bring says
    /// that everything is there, the settings on the server say that its disks
    /// are not whole.
    fn stash(&self, ctx: &Ctx) -> Result<Option<Arc<Kept>>> {
        let vm = self.job.lock().vm.clone();
        if !vm.fresh || vm.seeded || !vm.auto || self.now.lock().stopping {
            return Ok(None);
        }
        let make = || -> Result<Arc<Kept>> {
            let dir = cache_dir();
            std::fs::create_dir_all(&dir)?;
            let room = crate::vault::free_space(&dir).unwrap_or_default() - KEEP_FREE;
            if room < ENOUGH {
                bail!("this computer has too little room for that");
            }
            let open = |name: &str, size: i64, most: i64| {
                let l = self.log.clone();
                let log = Arc::new(move |_: &str, text| l(text));
                Stash::open(&ctx.within(60 * SECOND), &vm.name, &self.link.session.token, size, self.link.disk(name), log, &dir, most as u64)
            };
            let disk = open(DISK, disk_size(vm.disk_gb), room)?;
            let vars = open(VARS, VARS_SIZE, VARS_SIZE).inspect_err(|_| disk.drop_it())?;
            Ok(Arc::new(Kept { disk, vars }))
        };
        let stash = make().inspect_err(|e| self.log(format_args!("the setup goes straight to the server, which is slower: {e:#}"))).ok();
        // What goes straight to the server is never made again by itself:
        // somebody may use it before the server knows that it is ready.
        let mark = |j: &mut Job| if stash.is_some() { j.vm.layout = HALF } else { j.vm.fresh = false };
        if let Err(e) = self.save(ctx, mark) {
            stash.iter().for_each(|s| s.drop_it());
            return Err(e);
        }
        Ok(stash)
    }

    /// Waits until the server has everything that was kept here. False when it
    /// was switched off before that: then the setup starts over next time.
    fn bring(&self, ctx: &Ctx, stash: &Kept) -> Result<bool> {
        let mut stopped: Option<Instant> = None;
        let mut wait = [&stash.disk, &stash.vars].into_iter().peekable();
        loop {
            self.taken()?;
            let (stopping, given_up) = {
                let n = self.now.lock();
                (n.stopping, n.given_up)
            };
            if stopping {
                stopped.get_or_insert_with(Instant::now);
            }
            let ready = self.job.lock().vm.seeded;
            if given_up || !ready && stopped.is_some_and(|s| s.elapsed() > REST) {
                self.log("not everything was on the server in time, so the setup starts over next time");
                return Ok(false);
            }
            // At 0 the last part is still on its way.
            let text = match stash.left().0 {
                0 => "Closing the disk on the server".into(),
                left => format!("Saving on the server · {} left", human(left as i64)),
            };
            self.set(SETUP, &text);
            match wait.peek() {
                Some(s) => {
                    if let Some(r) = s.wait(SECOND / 3) {
                        r.context("the new system could not be saved on the server, so its setup starts over next time")?;
                        wait.next();
                    }
                }
                // Without this mark it would be made again, so it may not be
                // used before the server has it.
                None if self.save(ctx, |j| j.vm.layout = SAFE).is_ok() => return Ok(true),
                None => std::thread::sleep(SECOND),
            }
        }
    }

    /// Fails when the disk is no longer ours.
    fn taken(&self) -> Result<()> {
        match &*self.dead.lock() {
            None => Ok(()),
            Some(e) if is(e, Fail::Restarted) => bail!("the server restarted, so this machine was switched off to protect its disk. Start it again"),
            Some(_) => Err(Fail::Lost.with(", so this machine was switched off here")),
        }
    }

    fn run(self: &Arc<Self>, ctx: &Ctx, disk: &Bridge, vars: &Bridge, ready: &mut dyn FnMut()) -> Result<bool> {
        // Switched off during its restart.
        if self.now.lock().stopping {
            return Ok(false);
        }
        let (vm, blank, shares, in_app) = {
            let j = self.job.lock();
            (j.vm.clone(), j.blank, j.shares.clone(), j.in_app)
        };
        let mut paths = Paths { disk: DISK_MARK.into(), disc_first: blank || vm.boot_disc, shares, ..Default::default() };
        paths.iso = Path::new(&vm.iso).is_file().then(|| vm.iso.clone());
        let stick = windows_stick(&vm, paths.disc_first);
        if !stick.is_empty() && paths.iso.is_some() {
            paths.unattend = Some(put_stick(&vm, &stick)?);
        }
        paths.uefi = uefi::find(&vm.arch)?;
        paths.vars = (paths.uefi.code.is_some() && paths.uefi.vars > 0).then(|| VARS_MARK.into());
        let (mut launched, notes) = Host::here(detect()).fit(&vm);
        notes.iter().for_each(|n| self.log(n));
        let first = vm.auto && !vm.seeded;
        let setup = first.then(|| new_setup(&mut launched));
        let served = setup.as_ref().map(|s| seed::serve(&vm, 0, s.clone())).transpose().context("could not prepare the automatic install")?;
        let port = served.as_ref().map(|s| s.port);
        let mut launch = build_launch(&launched, &paths, first, port, setup.as_ref().and_then(|s| s.serial.as_deref()))?;
        let sockets = launch.sockets(&vm, in_app);
        let gone = super::manager::Undo(
            || {
                sockets.close();
                for f in setup.iter().filter_map(|s| s.serial.as_ref()) {
                    let _ = std::fs::remove_file(f);
                }
                if let Some(d) = &paths.unattend {
                    let _ = std::fs::remove_dir_all(d);
                }
            },
            true,
        );
        let args = self.connect(std::mem::take(&mut launch.args), disk, vars)?;
        let (disk_key, vars_key) = {
            let j = self.job.lock();
            (Zeroizing::new(j.disk_key.clone()), Zeroizing::new(j.vars_key.clone()))
        };
        let secrets = Secrets::new(&[("ecdisk", disk_key.as_str()), ("ecvars", vars_key.as_str())])?;
        let mut cmd = hidden(bundle::binary(&launch.binary, &vm));
        secrets.give(&mut cmd);
        cmd.args(bundle::args(&launch.binary, args)).args(secrets.objects().flat_map(|o| ["-object".into(), o]));
        let said = Arc::<Tail>::default();
        let p = Proc::start(&mut cmd, sockets.clone(), setup.clone(), Some(said.clone()))?;
        let stopping = {
            let mut n = self.now.lock();
            (n.proc, n.held) = (Some(p.clone()), false);
            n.stopping
        };
        let _ = self.save_run(|r| (r.qemu, r.screen, r.agent) = (p.pid, sockets.screen.clone(), sockets.agent.clone()));
        if stopping {
            let _ = p.end();
            return Ok(false);
        }
        self.boot(&p, &said)?;
        drop(secrets);
        self.set(if first { SETUP } else { RUNNING }, "");
        if first {
            let p = p.clone();
            std::thread::spawn(move || watch_setup(&p, true));
        }
        ready();
        if vm.windows() && paths.iso.is_some() && paths.disc_first {
            let p = p.clone();
            std::thread::spawn(move || press_any_key(&p));
        }
        if vm.boot_disc {
            let _ = self.save(ctx, |j| j.vm.boot_disc = false);
        }
        let watch = ctx.child();
        let _end = super::manager::Undo(|| watch.cancel(), true);
        let (me, seen, looked) = (self.clone(), p.clone(), watch.clone());
        std::thread::spawn(move || me.watch_disk(&looked, &seen, first));
        let mut again = false;
        while !p.gone(Duration::from_millis(150)) {
            if let Err(e) = self.taken() {
                p.kill();
                p.ended.wait();
                return Err(e);
            }
            if !again && setup.as_ref().is_some_and(|s| s.ready.load(SeqCst)) {
                again = true;
                self.log("the system is set up; restarting into it");
                let ready = |j: &mut Job| (j.vm.seeded, j.vm.fresh, j.blank) = (true, false, false);
                if self.now.lock().stash.is_some() {
                    // bring saves it, when it is there.
                    ready(&mut self.job.lock());
                } else {
                    let _ = self.save(ctx, ready);
                }
                let p = p.clone();
                std::thread::spawn(move || p.end_setup());
            }
        }
        drop(gone);
        let stopping = {
            let mut n = self.now.lock();
            n.proc = None;
            n.stopping
        };
        if !stopping
            && !again
            && let Some(s) = p.exit.get().filter(|s| !s.success())
        {
            bail!("the machine stopped by itself: {}", said.last(&s.to_string()));
        }
        Ok(again && !stopping)
    }

    /// Waits until QEMU runs.
    fn boot(&self, p: &Proc, said: &Tail) -> Result<()> {
        let till = Instant::now() + 60 * SECOND;
        let kill = || {
            p.kill();
            p.ended.wait();
        };
        loop {
            if p.gone(Duration::from_millis(150)) {
                std::thread::sleep(Duration::from_millis(50));
                bail!("QEMU did not start: {}", said.last("it stopped right away"));
            }
            if let Err(e) = self.taken() {
                kill();
                return Err(e);
            }
            if p.qmp.as_ref().is_some_and(|q| q.status().is_some()) {
                return Ok(());
            }
            if Instant::now() > till {
                kill();
                bail!("QEMU did not answer");
            }
        }
    }

    /// Saves a change of the settings on the server.
    fn save(&self, ctx: &Ctx, change: impl FnOnce(&mut Job)) -> Result<()> {
        let mut j = self.job.lock();
        change(&mut j);
        let vm = j.vm.next();
        let sealed = seal_config(&j.config_key, MACHINES, &vm.id, &vm.saved(vm.layout.max(super::images::OLD)));
        let saved = sealed.and_then(|s| self.link.config(&ctx.within(60 * SECOND), &s)).context("the settings could not be saved");
        match &saved {
            Ok(()) => j.vm = vm,
            Err(e) => self.log(format_args!("{e:#}")),
        }
        saved
    }

    /// Lets the machine wait while the server does not answer, and go on after.
    fn watch_disk(&self, ctx: &Ctx, p: &Arc<Proc>, setup: bool) {
        let mut tries = 0;
        while !p.gone(SECOND) && !ctx.done() {
            let (stopping, held, stash) = {
                let n = self.now.lock();
                (n.stopping, n.held, n.stash.is_some())
            };
            let Some(q) = &p.qmp else { return };
            // With a stash it goes on meanwhile.
            if !self.link.up() && !stash {
                if stopping {
                    continue;
                }
                let why = match self.link.reason() {
                    r if r.is_empty() => r,
                    r => format!(" ({r})"),
                };
                self.set(WAITING, &format!("The server does not answer. The machine waits and goes on by itself{why}"));
                if self.nvme && !held {
                    self.now.lock().held = true;
                    let p = p.clone();
                    std::thread::spawn(move || p.run("stop"));
                }
                continue;
            }
            match q.status().as_deref() {
                Some(s) if s == "io-error" || held && s == "paused" => {
                    tries += 1;
                    self.now.lock().held = false;
                    if tries > 5 {
                        self.set(PAUSED, "The disk on the server gives an error. It may be full. The machine waits and tries again");
                        if tries % 5 != 0 {
                            continue;
                        }
                    }
                    let _ = q.run("cont");
                }
                Some("running") => {
                    tries = 0;
                    self.set(if setup { SETUP } else { RUNNING }, "");
                }
                _ => {}
            }
        }
    }
}

/// Files that a machine which did not end well left behind.
pub fn forget(id: &str) {
    for f in [run_file(id), note_file(id), log_file(id), cache_dir().join(format!("serial-{id}.log"))] {
        let _ = std::fs::remove_file(f);
    }
}

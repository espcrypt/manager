//! A machine that runs on this computer: what is known about it, switching it
//! off, and following the setup of a new system.

use super::gate::Gate;
use super::monitor::{Monitor, Tail, run_at};
use super::process::{self, began, is_qemu};
use super::screen::Sockets;
use super::{CONTROL, ID, folder, re, socket};
use crate::util::{self, unix_now};
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant};

pub const SECOND: Duration = Duration::from_secs(1);

/// What this computer remembers about a machine that runs, so that it can
/// always be switched off: also from another espcrypt than the one that started
/// it, and after that one crashed or was closed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Here {
    pub id: String,
    pub qemu: u32,
    pub began: String,
    pub owner: u32,
    pub owner_began: String,
    pub dir: String,
    pub control: String,
    pub screen: String,
    pub agent: String,
    pub serial: String,
    pub seed: u16,
    pub setup: bool,
    pub slow: bool,
    pub started: i64,
}

impl Here {
    fn file(id: &str) -> PathBuf {
        folder("vm-here").join(format!("{id}.json"))
    }

    pub fn all() -> Vec<Here> {
        let files = util::files_like(&folder("vm-here"), "", ".json");
        let read = |p: &PathBuf| util::from_json::<Here>(&std::fs::read(p).ok()?).ok().filter(|h| ID.is_match(&h.id) && *p == Here::file(&h.id));
        files.iter().filter_map(read).collect()
    }

    pub fn alive(&self) -> bool {
        is_qemu(self.qemu) && (self.began.is_empty() || self.began == began(self.qemu))
    }

    /// Whether the espcrypt that looks after it still runs.
    pub fn owned(&self) -> bool {
        self.owner > 0 && process::alive(self.owner) && self.owner_began == began(self.owner)
    }

    /// This program looks after it from now on.
    pub fn take(&mut self) {
        self.owner = std::process::id();
        self.owner_began = began(self.owner);
        let _ = serde_json::to_vec(self).map(|b| util::write_file(&Here::file(&self.id), &b));
    }

    /// Cleans up after a machine that no longer runs.
    pub fn forget(&self) {
        let _ = std::fs::remove_file(Here::file(&self.id));
        let dir = Path::new(&self.dir);
        // Only a folder that was made for sockets.
        if util::base(&self.dir).starts_with("ecs") && dir.parent().is_some_and(|p| util::same_path(&p.to_string_lossy(), &std::env::temp_dir().to_string_lossy())) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// The cheap check of every moment, with a thorough one now and then.
    pub fn is_still(&self, round: u32) -> bool {
        if round % 14 == 13 { self.alive() } else { process::alive(self.qemu) }
    }
}

/// How the setup of a new system goes.
#[derive(Default)]
pub struct Setup {
    /// What the system says while it starts. Without it the machine shows its
    /// own screen, and espcrypt does not tell how it goes.
    pub serial: Option<PathBuf>,
    /// In Unix time.
    pub since: i64,
    pub slow: bool,
    pub fetched: AtomicBool,
    pub ready: AtomicBool,
    pub stalled: Mutex<&'static str>,
}

pub struct Proc {
    pub pid: u32,
    /// Of a machine that another program started.
    pub other: Option<Here>,
    pub sockets: Sockets,
    pub setup: Option<Arc<Setup>>,
    pub qmp: Option<Monitor>,
    /// When it was asked to switch off, in Unix time.
    stopping: AtomicI64,
    pub ended: Gate,
    pub exit: OnceLock<ExitStatus>,
}

impl Proc {
    /// Starts QEMU. What it says goes to said.
    pub fn start(cmd: &mut Command, sockets: Sockets, setup: Option<Arc<Setup>>, said: Option<Arc<Tail>>) -> Result<Arc<Proc>> {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(if said.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn()?;
        if let (Some(t), Some(e)) = (&said, child.stderr.take()) {
            t.follow(e);
        }
        let qmp = child.stdin.take().zip(child.stdout.take()).map(|(to, from)| Monitor::new(to, from, said));
        let p = Arc::new(Proc { pid: child.id(), other: None, sockets, setup, qmp, stopping: AtomicI64::new(0), ended: Gate::default(), exit: OnceLock::new() });
        let me = p.clone();
        std::thread::spawn(move || {
            if let Ok(s) = child.wait() {
                let _ = me.exit.set(s);
            }
            me.ended.open();
        });
        Ok(p)
    }

    /// A machine that another program started.
    pub fn found(h: &Here) -> Arc<Proc> {
        let setup = Setup { serial: (!h.serial.is_empty()).then(|| h.serial.clone().into()), since: h.started, slow: h.slow, ..Default::default() };
        let sockets = Sockets { dir: h.dir.clone(), control: h.control.clone(), screen: h.screen.clone(), agent: h.agent.clone() };
        Arc::new(Proc {
            pid: h.qemu,
            other: Some(h.clone()),
            sockets,
            setup: h.setup.then(|| Arc::new(setup)),
            qmp: None,
            stopping: AtomicI64::new(0),
            ended: Gate::default(),
            exit: OnceLock::new(),
        })
    }

    pub fn run(&self, command: &str) -> Result<()> {
        match &self.qmp {
            Some(q) if q.run(command).is_ok() => Ok(()),
            _ => run_at(Path::new(&self.sockets.control), command),
        }
    }

    pub fn gone(&self, within: Duration) -> bool {
        self.ended.within(within)
    }

    pub fn kill(&self) {
        // Its number can be of another program once it ended.
        if self.other.as_ref().map_or(!self.ended.is_open(), Here::alive) {
            process::kill(self.pid);
        }
    }

    /// Switches it off at once because somebody asked for that.
    pub fn force(self: &Arc<Self>) -> Result<()> {
        self.mark();
        self.end()
    }

    /// Switches a machine off at once, whatever it is doing.
    pub fn end(self: &Arc<Self>) -> Result<()> {
        let me = self.clone();
        std::thread::spawn(move || me.run("quit"));
        if self.gone(3 * SECOND) {
            return Ok(());
        }
        self.kill();
        if !self.gone(8 * SECOND) {
            bail!("the machine could not be switched off: this computer does not end its QEMU");
        }
        Ok(())
    }

    fn mark(&self) {
        let _ = self.stopping.compare_exchange(0, unix_now(), SeqCst, SeqCst);
    }

    /// Asks the system in a machine to shut down: with its power button, and
    /// when it does not listen to that, through its agent. While it is still
    /// being set up nothing is lost yet, so then the power goes off after a while.
    pub fn shut_down(self: &Arc<Self>) -> Result<()> {
        self.mark();
        let r = self.run("system_powerdown");
        let me = self.clone();
        std::thread::spawn(move || {
            if me.gone(6 * SECOND) {
                return;
            }
            agent_shutdown(&me.sockets.agent);
            if me.shown().is_some() && !me.gone(14 * SECOND) {
                let _ = me.end();
            }
        });
        if r.is_err() && self.shown().is_none() && self.sockets.agent.is_empty() {
            bail!("the machine does not react. Switch it off with Force stop");
        }
        Ok(())
    }

    /// Restarts it into the system that was just set up: only the first half,
    /// which ends it.
    pub fn end_setup(self: &Arc<Self>) -> Result<()> {
        let _ = self.run("system_powerdown");
        if self.gone(10 * SECOND) {
            return Ok(());
        }
        agent_shutdown(&self.sockets.agent);
        if self.gone(50 * SECOND) { Ok(()) } else { self.end() }
    }

    /// How many seconds ago it was asked to switch off, at least 1, or 0 when it
    /// was not.
    pub fn stopping_for(&self) -> i64 {
        match self.stopping.load(SeqCst) {
            0 => 0,
            at => (unix_now() - at).max(1),
        }
    }

    /// The setup, when espcrypt tells how it goes instead of the machine.
    pub fn shown(&self) -> Option<&Arc<Setup>> {
        self.setup.as_ref().filter(|s| s.serial.is_some())
    }

    pub fn stalled(&self) -> &'static str {
        self.shown().map_or("", |s| *s.stalled.lock())
    }

    pub fn setup_text(&self) -> String {
        let Some(s) = &self.setup else { return String::new() };
        if self.stopping.load(SeqCst) > 0 {
            return "Turning off".into();
        }
        let text = format!("Setting up · {} min", (unix_now() - s.since) / 60);
        match s.serial.as_deref().and_then(last_line) {
            Some(l) => format!("{text} · {l}"),
            None => text,
        }
    }
}

/// Gives no answer: the agent has none either when it works.
fn agent_shutdown(path: &str) {
    let ask = || -> Result<()> {
        let c = socket::connect(Path::new(path), 2 * SECOND)?;
        c.set_read_timeout(Some(4 * SECOND))?;
        (&c).write_all(b"{\"execute\":\"guest-shutdown\",\"arguments\":{\"mode\":\"powerdown\"}}\n")?;
        BufReader::new(&c).fill_buf()?;
        Ok(())
    };
    if !path.is_empty() {
        let _ = ask();
    }
}

static FINISHED: LazyLock<Regex> = LazyLock::new(|| re(r"Cloud-init v\. \S+ finished at .*Datasource (DataSource\w+)"));
static PREFIX: LazyLock<Regex> = LazyLock::new(|| re(r"^(\[\s*[0-9.]+\]\s*)?(cloud-init\[\d+\]:\s*)?"));
/// Colours, and everything else that a terminal does not show.
static COLOURS: LazyLock<Regex> = LazyLock::new(|| re(r"\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*\x07?|[()].|[^\[\]()])"));

const NO_SETTINGS: &str = "The system started, but it did not pick up its settings, so there is no user in it yet. Turn it off and start it again.";
const NO_PROGRESS: &str = "Nothing happened for a long time. Turn it off and start it again: the setup then begins anew.";
const NO_SYSTEM: &str = "Nothing on its drive can start, so there is nothing to wait for. This happens when the processor type was changed after the machine was made. Delete it and make a new one.";
/// What the UEFI firmware says when it has tried everything.
const NO_BOOT: &str = "No bootable option or device was found";

fn serial_tail(path: &Path, most: u64) -> (String, u64) {
    let read = || -> Result<(String, u64)> {
        let f = std::fs::File::open(path)?;
        let size = f.metadata()?.len();
        let from = size.saturating_sub(most);
        let mut buf = vec![0; (size - from) as usize];
        let n = util::read_at(&f, &mut buf, from)?;
        Ok((COLOURS.replace_all(&String::from_utf8_lossy(&buf[..n]), "").into_owned(), size))
    };
    read().unwrap_or_default()
}

fn last_line(serial: &Path) -> Option<String> {
    let clean = |l: &str| CONTROL.replace_all(&PREFIX.replace(l.trim(), ""), " ").split_whitespace().collect::<Vec<_>>().join(" ");
    let text = serial_tail(serial, 4096).0;
    // Something that counts writes its line again and again, each time from the
    // start. What comes after the last end is still being written.
    let ends = ['\r', '\n'];
    let (whole, _) = text.rsplit_once(ends)?;
    // The prompt to sign in is no news: the setup goes on behind it.
    let line = whole.rsplit(ends).map(clean).find(|l| l.len() > 6 && !l.ends_with(" login:"))?;
    Some(line.chars().take(90).collect())
}

/// Notices that a setup is ready when the machine could not tell, and that it
/// will never be. Only with act it also says that it is ready.
pub fn watch_setup(p: &Proc, act: bool) {
    let Some((s, serial)) = p.setup.as_ref().and_then(|s| Some((s, s.serial.as_deref()?))) else { return };
    let patience = if s.slow { 5 } else { 1 };
    let (mut size, mut grew) = (0, Instant::now());
    let (mut ready, mut idle): (Option<Instant>, Option<Instant>) = (None, None);
    while !p.gone(2 * SECOND) {
        let (text, now) = serial_tail(serial, 64 << 10);
        if now != size {
            (size, grew) = (now, Instant::now());
        }
        if text.contains("DataSourceNoCloud") {
            s.fetched.store(true, SeqCst);
        }
        let source = FINISHED.captures(&text).map_or("", |c| c.get(1).map_or("", |m| m.as_str()));
        let mut why = "";
        // It can have asked for its settings and still go on without them.
        if text.contains(NO_BOOT) {
            why = NO_SYSTEM;
        } else if s.fetched.load(SeqCst) && source != "DataSourceNone" {
            if source.starts_with("DataSourceNoCloud") && ready.get_or_insert_with(Instant::now).elapsed() > 20 * SECOND {
                if act {
                    s.ready.store(true, SeqCst);
                }
                return;
            }
            if grew.elapsed() > patience * 45 * 60 * SECOND {
                why = NO_PROGRESS;
            }
        } else {
            if idle.is_none() && (!source.is_empty() || text.contains(" login:")) {
                idle = Some(Instant::now());
            }
            if idle.is_some_and(|i| i.elapsed() > patience * 45 * SECOND) || unix_now() - s.since > i64::from(patience) * 600 {
                why = NO_SETTINGS;
            }
        }
        *s.stalled.lock() = why;
    }
}

/// The disc of Windows only starts when somebody presses a key.
pub fn press_any_key(p: &Proc) {
    const LOADING: i64 = 32 << 20;
    let Some(q) = &p.qmp else { return };
    let read = || -> Option<i64> {
        let all = q.ask("query-blockstats", None).ok()?;
        all.as_array()?.iter().find(|d| d["device"] == "cd0")?["stats"]["rd_bytes"].as_i64()
    };
    let key = serde_json::json!({ "keys": [{ "type": "qcode", "data": "spc" }] });
    let till = Instant::now() + 40 * SECOND;
    while Instant::now() < till && !p.gone(Duration::from_millis(600)) && read().unwrap_or(0) <= LOADING {
        let _ = q.ask("send-key", Some(&key));
    }
}

/// A folder of files for a start, or the reason why it cannot be made.
pub fn put_stick(vm: &super::Vm, files: &super::stick::Files) -> Result<PathBuf> {
    let dir = super::cache_dir().join(format!("unattend-{}", vm.id));
    super::stick::write_stick(&dir, files).context("could not prepare the Windows setup files")?;
    Ok(dir)
}

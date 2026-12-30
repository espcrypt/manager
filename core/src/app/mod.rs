//! The app without its pages. Pages call the methods of App from a thread of
//! their own, since most of them wait for a board; what they have to show again
//! comes as an Event.

mod agent;
mod away;
mod backups;
mod boards;
mod browser;
mod cards;
mod copies;
mod extension;
mod files;
mod firmware;
mod front;
mod harden;
mod items;
mod keys;
mod lock;
mod mirror;
mod passkeys;
mod passwords;
mod screen;
mod servers;
mod settings;
mod system;
mod tailnet;
mod update;
mod vaults;
mod wireless;
mod work;

pub use agent::{AgentStatus, SshCertificate, SshItem, SshKind};
pub use backups::{DailyBackups, Outline, RestoreChoice};
pub use boards::{BoardView, Chosen, Entry, remember_touch_board, touch_board_known};
pub use browser::{BACKGROUND, browser_origin, run_host};
pub use cards::CardView;
pub use extension::{BrowserKind, Install};
pub use files::*;
pub use firmware::{ChipInfo, FlashPort, Rescue, RescueStep};
pub use front::{Cancelled, Event, Files, Front, Line};
pub use harden::{Harden, HardenStep};
pub use items::SlotSetup;
pub use keys::{Confirmed, FirmwareKey, KeyFile, ProgramKey, SignedFile};
pub use lock::QuickUnlock;
pub use mirror::{MirrorBoard, MirrorState, MirrorStatus};
pub use passkeys::PasskeyBoard;
pub use servers::Probed;
pub use settings::{MirrorConfig, ServerBackup, Settings, WirelessPairing};
pub use tailnet::{Door, Far, MOST as MOST_FAR, Reached, TailnetChoice, TailnetView, Through};
pub use update::Update;
pub use wireless::{Network, Problem, Searching, Wireless, WirelessChange};

use crate::proc::Ctx;
use crate::{drive, firmware as fw, machine, server, time, vault};
use anyhow::Result;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Writes to the log that people see.
macro_rules! say {
    ($a:expr, $level:literal, $($x:tt)*) => { $a.log($level, format!($($x)*)) };
}
use say;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

pub struct App {
    me: Weak<App>,
    front: Arc<dyn Front>,
    /// The pages are shown by espcrypt --web, which is not the installed app: it
    /// does not start itself at sign-in, updates itself in another way, and
    /// leaves the browser extension to the app.
    pub web: bool,
    pub ctx: Ctx,
    started: Instant,
    /// See step_aside and keep_open.
    aside: AtomicBool,
    keeps_open: AtomicBool,

    settings: Mutex<Settings>,
    settings_file: Mutex<()>,
    log: Mutex<VecDeque<Line>>,
    /// When the page last heard of a job.
    told: Mutex<HashMap<String, Instant>>,

    boards: Mutex<boards::Boards>,
    /// One board at a time comes or goes.
    switching: Mutex<()>,
    lock: lock::Lock,
    known: Mutex<Option<HashSet<String>>>,
    /// Something has the USB port of a board for itself.
    rom: AtomicUsize,
    /// A board that only has its recovery now.
    rescue: Mutex<Option<Rescue>>,
    rescuing: Mutex<()>,
    search: Mutex<wireless::Search>,
    /// One copy between the boards of the mirror at a time.
    mirror: Mutex<()>,
    mirror_error: Mutex<String>,
    agent: Mutex<Option<crate::ssh::agent::Agent>>,
    files: files::SealedFiles,
    backups: backups::Backups,
    /// A private key from a file, until it is on the board.
    picked_key: Mutex<Zeroizing<Vec<u8>>>,
    passwords: Mutex<passwords::Open>,
    browsers: Mutex<browser::Browsers>,
    /// By board, for those with a screen.
    desks: Mutex<HashMap<String, screen::Desk>>,
    works: Mutex<work::Works>,
    /// A vault or machine that was double-clicked.
    pending_vault: Mutex<String>,
    update: Mutex<Option<Update>>,
    updating: Mutex<()>,

    pub vaults: Arc<vault::Manager>,
    pub machines: Arc<machine::Manager>,
    pub servers: Arc<server::Servers>,
    pub drives: Arc<server::Drives>,
    pub remote: Arc<machine::Remote>,
    server: Mutex<servers::Now>,
    copies: Mutex<copies::Copies>,
}

impl App {
    /// Whether somebody may be looking at the pages.
    pub fn in_view(&self) -> bool {
        self.front.in_view()
    }

    pub fn new(front: Arc<dyn Front>, web: bool) -> Arc<App> {
        let settings = Settings::load();
        if !web {
            crate::i18n::choose(&settings.language);
        }
        Arc::new_cyclic(|me: &Weak<App>| {
            let hooks = Arc::new(Hooks(me.clone()));
            let vaults = Arc::new(vault::Manager::new(hooks.clone()));
            let machines = machine::Manager::new(vaults.clone(), hooks.clone());
            let servers = server::Servers::new(hooks.clone(), crate::config::dir().join("server-files"));
            App {
                me: me.clone(),
                front,
                web,
                ctx: Ctx::new(),
                started: Instant::now(),
                aside: AtomicBool::new(false),
                keeps_open: AtomicBool::new(false),
                settings: Mutex::new(settings),
                settings_file: Mutex::default(),
                log: Mutex::default(),
                told: Mutex::default(),
                boards: Mutex::default(),
                switching: Mutex::default(),
                lock: lock::Lock::default(),
                known: Mutex::default(),
                rom: AtomicUsize::new(0),
                rescue: Mutex::default(),
                rescuing: Mutex::default(),
                search: Mutex::default(),
                mirror: Mutex::default(),
                mirror_error: Mutex::default(),
                agent: Mutex::default(),
                files: files::SealedFiles::new(me.clone()),
                backups: Default::default(),
                picked_key: Mutex::default(),
                passwords: Mutex::default(),
                browsers: Mutex::default(),
                desks: Mutex::default(),
                works: Mutex::default(),
                pending_vault: Mutex::default(),
                update: Mutex::default(),
                updating: Mutex::default(),
                remote: machine::Remote::new(servers.clone(), machines.clone(), hooks),
                drives: Arc::new(server::Drives { servers: servers.clone(), vaults: vaults.clone(), apart: true }),
                vaults,
                machines,
                servers,
                server: Mutex::default(),
                copies: Mutex::default(),
            }
        })
    }

    fn me(&self) -> Arc<App> {
        self.me.upgrade().expect("it is in use")
    }

    /// Does something on its own, without anybody waiting for it.
    pub fn go(&self, f: impl FnOnce(Arc<App>) + Send + 'static) {
        let a = self.me();
        std::thread::spawn(move || f(a));
    }

    pub fn start(&self) {
        say!(self, "info", "espcrypt started");
        if !self.web {
            self.settle_system();
            self.open_door();
            self.go(|a| a.report_update());
            self.go(|a| a.watch_updates());
        }
        if !self.aside() {
            self.go(|_| drive::clean_up());
            #[cfg(target_os = "macos")]
            self.go(|a| a.clean_fuse_t());
            self.go(|a| a.sweep_files());
            self.go(|a| a.watch_servers());
            self.go(|a| a.keep_servers());
        }
        self.go(|a| {
            // Vaults that are open already need the same care.
            if a.vaults.list().iter().any(|v| v.mounted && v.server.is_empty()) {
                a.guard("a vault");
            }
        });
        self.go(|a| a.watch_ports());
        self.go(|a| a.watch_mirror());
        self.go(|a| a.watch_backups());
        self.go(|a| a.watch_network());
        self.go(|a| a.watch_links());
        self.go(|a| a.watch_tailnet());
        self.go(|a| a.watch_status());
        self.go(|a| a.watch_away());
        self.go(|a| a.watch_screens());
        self.go(|a| a.watch_machines());
        self.go(|a| a.watch_copies());
        self.go(|_| drop(fw::dir()));
        if self.settings().agent_autostart
            && let Err(e) = self.start_agent()
        {
            say!(self, "error", "SSH agent could not start: {e:#}");
        }
    }

    /// Takes away what VeraCrypt left behind, for as long as there is any of it.
    #[cfg(target_os = "macos")]
    fn clean_fuse_t(&self) {
        loop {
            match drive::fuse_t::clean_up(&self.ctx) {
                Ok(None) => return,
                Ok(Some(n)) if n > 0 => say!(self, "info", "[Vault] Cleaned up {n} leftover FUSE-T share(s) of VeraCrypt"),
                _ => {}
            }
            if !self.ctx.sleep(secs(60)) {
                return;
            }
        }
    }

    /// Locks and closes everything.
    pub fn stop(&self) {
        if !self.web {
            Self::close_door();
        }
        self.close_server_setup();
        // Vaults of a server first, by force if needed: their disk is espcrypt itself.
        self.close_servers("", false);
        // Those on an SD card as well.
        self.vaults.close_cards();
        if let (_, Err(e)) = self.vaults.lock_all(&Ctx::new()) {
            say!(self, "error", "Could not lock open vaults during shutdown: {e:#}");
        }
        self.stop_agent();
        self.ctx.cancel();
        let boards = std::mem::take(&mut *self.boards.lock());
        within(secs(10), boards.list.into_values().map(|e| {
            let own = self.paired_as(&e.serial);
            move || {
                let _ = e.device.leave_or_lock(&own);
                e.device.close();
            }
        }));
    }

    /// Vaults stay open when this one ends, as after a command.
    pub fn keep_open(&self) {
        self.keeps_open.store(true, SeqCst);
    }

    /// Ends without locking the boards or the vaults on this computer.
    pub fn leave(&self) {
        self.close_server_setup();
        // Their disk is espcrypt itself.
        self.close_servers("", false);
        self.stop_agent();
        self.ctx.cancel();
        let boards = std::mem::take(&mut *self.boards.lock());
        within(secs(5), boards.list.into_values().map(|e| move || e.device.close()));
    }

    pub fn log(&self, level: &'static str, text: String) {
        let mut l = self.log.lock();
        l.push_back(Line { time: time::second(crate::util::unix_now())[11..].into(), level, text });
        if l.len() > 1000 {
            l.pop_front();
        }
        drop(l);
        self.emit(Event::Log);
    }

    pub fn log_lines(&self) -> Vec<Line> {
        self.log.lock().iter().cloned().collect()
    }

    pub fn clear_log(&self) {
        self.log.lock().clear();
        self.emit(Event::Log);
    }

    /// Tells the page how far a job is, five times a second at most: a copy
    /// reports every block, and no page keeps up with that.
    pub fn progress(&self, task: &'static str, done: i64, total: i64, text: &str) {
        if matches!(task, "vault" | "vm" | "server") {
            self.step(done, total, text);
        }
        if total > 0 {
            let key = format!("{task}|{text}");
            let mut told = self.told.lock();
            if done >= total {
                told.remove(&key);
            } else if told.get(&key).is_some_and(|t| t.elapsed() < Duration::from_millis(200)) {
                return;
            } else {
                told.insert(key, Instant::now());
            }
        }
        self.emit(Event::Progress { task, done, total, text: text.into() });
    }

    /// Keeps the program that looks after open vaults running, for when this one
    /// is stopped by force.
    fn guard(&self, name: &str) {
        if self.keeps_open.load(SeqCst) {
            return;
        }
        if let Err(e) = server::guard() {
            say!(self, "warn", "[Vault] When espcrypt is stopped by force, {name} stays open: {e:#}");
        }
    }

    fn use_rom(&self) -> Rom<'_> {
        self.rom.fetch_add(1, SeqCst);
        Rom(self)
    }

    fn rom_busy(&self) -> bool {
        self.rom.load(SeqCst) > 0
    }
}

struct Rom<'a>(&'a App);

impl Drop for Rom<'_> {
    fn drop(&mut self) {
        self.0.rom.fetch_sub(1, SeqCst);
    }
}

/// Does things at the same time, and waits for them no longer than t.
fn within<F: FnOnce() + Send + 'static>(t: Duration, jobs: impl Iterator<Item = F>) {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    for f in jobs {
        let tx = tx.clone();
        std::thread::spawn(move || {
            f();
            drop(tx);
        });
    }
    drop(tx);
    let _ = rx.recv_timeout(t);
}

/// What the parts of the core tell the app.
struct Hooks(Weak<App>);

impl vault::Hooks for Hooks {
    fn device(&self) -> Option<vault::Store> {
        self.0.upgrade()?.key_store().ok()
    }
    fn devices(&self) -> Vec<vault::Store> {
        self.0.upgrade().map_or(vec![], |a| a.entries().iter().map(|e| vault::store(&e.device)).collect())
    }
    fn progress(&self, text: &str) {
        vault::Hooks::step(self, 0, 0, text);
    }
    fn step(&self, done: i64, total: i64, text: &str) {
        self.with(|a| a.progress("vault", done, total, text));
    }
    fn log(&self, level: &str, text: String) {
        self.say(level, text);
    }
    fn notice(&self, title: &str, body: &str) {
        server::Hooks::notice(self, title, body);
    }
    fn same_data(&self, a: &str, b: &str) -> bool {
        self.0.upgrade().is_some_and(|app| app.mirror_partners(a, b))
    }
    fn changed(&self) {
        self.with(|a| a.emit(Event::Vaults));
    }
    fn before_lock(&self, ctx: &Ctx, id: &str) -> Result<()> {
        self.with(|a| a.machines.stop_for_vault(ctx, id));
        Ok(())
    }
    fn after_lock(&self, ctx: &Ctx, v: &vault::Vault) -> Result<()> {
        self.with(|a| {
            if !v.server.is_empty() {
                a.drives.after_lock(ctx, v);
                a.look_at_copies();
            }
        });
        Ok(())
    }
    fn after_open(&self, v: &vault::Vault) {
        self.with(|a| {
            if v.server.is_empty() {
                a.guard(&v.name);
            }
        });
    }
    fn servers(&self) -> Option<Arc<server::Servers>> {
        self.0.upgrade().map(|a| a.servers.clone())
    }
    fn used_elsewhere(&self, v: &vault::Vault) -> Option<String> {
        self.0.upgrade()?.drives.uses_keyfile(v)
    }
}

impl machine::Hooks for Hooks {
    fn progress(&self, stage: &str, done: i64, total: i64) {
        self.with(|a| a.progress("vm", done, total, stage));
    }
    fn log(&self, level: &str, text: String) {
        self.say(level, text);
    }
    fn changed(&self) {
        self.with(|a| a.emit(Event::Machines));
    }
    fn in_app(&self) -> bool {
        true
    }
}

impl server::Hooks for Hooks {
    fn boards(&self) -> Vec<server::Board> {
        self.0.upgrade().map_or(vec![], |a| a.entries().iter().map(|e| server::Board(e.device.clone())).collect())
    }
    fn chosen(&self) -> Option<Result<server::Board>> {
        let e = self.0.upgrade().and_then(|a| a.active());
        Some(e.map(|e| server::Board(e.device.clone())).ok_or(server::Fail::NoBoard.into()))
    }
    fn active(&self) -> Result<server::Board> {
        let a = self.0.upgrade().ok_or(server::Fail::NoBoard)?;
        a.key_store()?;
        a.active().map(|e| server::Board(e.device.clone())).ok_or(server::Fail::NoBoard.into())
    }
    fn log(&self, level: &str, text: String) {
        self.say(level, text);
    }
    fn changed(&self) {
        self.with(|a| a.emit(Event::Servers));
    }
    fn transfer(&self, t: &server::Transfer) {
        self.with(|a| {
            if t.state != server::State::Running {
                a.look_at_copies();
            }
            a.emit(Event::Transfer(t.clone()));
        });
    }
    fn work(&self, f: &server::OpenFile) {
        self.with(|a| {
            if f.state == server::WorkState::Conflict {
                a.notify(&format!("{} was also changed on another computer", f.name), &f.message, "servers");
            }
            a.emit(Event::TransferFile(f.clone()));
        });
    }
    fn taken(&self, server: &str, id: &str) {
        self.with(|a| a.vault_taken(server, id));
    }
    fn progress(&self, text: &str, done: i64, total: i64) {
        self.with(|a| a.progress("server", done, total, text));
    }
    fn notice(&self, title: &str, body: &str) {
        self.with(|a| {
            a.notify(title, body, "vaults");
            a.emit(Event::Warn(format!("{title}. {body}")));
        });
    }
    fn waits(&self, server: &str) {
        self.with(|a| a.recover_later(server));
    }
}

impl Hooks {
    fn with(&self, f: impl FnOnce(&App)) {
        if let Some(a) = self.0.upgrade() {
            f(&a);
        }
    }

    fn say(&self, level: &str, text: String) {
        let level = ["debug", "info", "warn", "error"].into_iter().find(|l| *l == level).unwrap_or("info");
        self.with(|a| a.log(level, text));
    }
}

//! What all pages share: the boards, what is open over a page, and the work
//! that goes on. The thread that draws never waits; work runs in threads of its
//! own and may ask the user something in between, as in `if !d.ask(..) { return }`.

use crate::jobs::Jobs;
use crate::kit;
use crate::pane::{Handed, Pane};
use anyhow::Result;
use espcrypt_core::app::{App, BoardView, Cancelled, Chosen, Entry, Event, Problem, Received, Searching};
use espcrypt_core::board::Status;
use espcrypt_core::esp::PortInfo;
use espcrypt_core::i18n::tr;
use espcrypt_core::{config, errors, t, util};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum Tab {
    #[default]
    Home,
    Vaults,
    Servers,
    Machines,
    Send,
    Codes,
    Passkeys,
    Keys,
    Ssh,
    Rsa,
    CodeSign,
    Device,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
pub enum VaultTab {
    #[default]
    Vaults,
    Files,
    Keyfiles,
}

/// What can change without the user doing something here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Topic {
    /// Anything that the user changed on these pages.
    Edit,
    Vaults,
    Files,
    Servers,
    Machines,
    Receive,
    Mirror,
    Backup,
    Transfers,
    Setup,
}

const TOPICS: usize = Topic::Setup as usize + 1;

/// How the chosen board is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Phase {
    #[default]
    Boot,
    None,
    Searching,
    Reading,
    /// It has no storage or no passphrase yet.
    Storage,
    Setup,
    Locked,
    Unlocked,
}

impl Phase {
    /// There is a board that answers.
    pub fn connected(self) -> bool {
        matches!(self, Phase::Reading | Phase::Storage | Phase::Setup | Phase::Locked | Phase::Unlocked)
    }
}

pub struct Toast {
    pub id: u64,
    pub text: String,
    pub bad: bool,
    pub until: Instant,
}

/// Whether the board has to agree, and when.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum OnBoard {
    #[default]
    No,
    /// Before the step: BOOT, then BOOT held for two seconds. Boards that
    /// cannot do that use the button.
    Confirm,
    /// The board asks for it itself after the button.
    After,
}

#[derive(Default)]
pub struct Ask {
    pub title: String,
    pub message: String,
    pub confirm: String,
    pub danger: bool,
    pub board: OnBoard,
    /// Something from outside asks this. Enter does not agree, and it is
    /// refused when the window closes. The text is on the button that refuses.
    pub careful: Option<String>,
}

pub enum Kind {
    Yes,
    Choose(Vec<(String, String)>),
    Type { secret: bool },
}

/// A question that some work waits for.
pub struct Question {
    pub id: u64,
    pub ask: Ask,
    pub kind: Kind,
    pub text: String,
    pub waiting: bool,
    pub on_screen: bool,
    pub error: String,
    answer: Sender<Option<String>>,
}

impl Question {
    pub fn answer(self, yes: bool) {
        let _ = self.answer.send(yes.then_some(self.text));
    }
}

/// Asks to unlock a board.
pub struct Unlock {
    pub reason: String,
    /// Another board than the chosen one.
    pub board: Option<(String, String)>,
    answers: Vec<Sender<bool>>,
}

pub struct Open {
    pub id: u64,
    pub pane: Box<dyn Pane>,
}

#[derive(Default)]
pub struct State {
    pub tab: Tab,
    /// The page inside a page, such as "firmware".
    pub screen: &'static str,
    pub booted: bool,
    pub chosen: Option<Chosen>,
    pub boards: Vec<BoardView>,
    pub ports: Vec<PortInfo>,
    pub search: Searching,
    pub unlocking: HashSet<String>,
    pub busy: HashMap<String, usize>,
    pub toasts: Vec<Toast>,
    pub questions: Vec<Question>,
    pub unlock: Option<Unlock>,
    pub sheet: Option<Open>,
    /// The sheet that is being drawn, so not in its place.
    pub drawing: Option<u64>,
    /// Files for the sheet that encrypts or decrypts.
    pub handed: Vec<(Handed, Vec<String>)>,
    /// A file that somebody sent, for the page that shows it.
    pub received: Option<Received>,
    /// The board that was asked to be unlocked with Windows Hello or Touch ID.
    pub asked_for: String,
    pub flash_port: String,
    pub restarting: Option<Instant>,
    pub updating: bool,
    pub later: bool,
    pub vault_tab: VaultTab,
    /// How far the check for leaked passwords is.
    pub checked: (usize, usize),
    /// The command to run on a machine to give it an SSH key.
    pub machine_ssh: Option<(String, String)>,
    /// What another page asked the one for machines or servers to show.
    pub machine: Option<String>,
    pub server: Option<String>,
    /// A server to show on its page, and one of its vaults.
    pub show_server: Option<(String, String)>,
    pub setup: Setup,
}

/// The setup of a new board over the pages.
#[derive(Default)]
pub struct Setup {
    pub running: bool,
    pub done: bool,
    pub board: String,
    pub round: u64,
    pub ready: String,
}

pub struct Inner {
    pub app: Arc<App>,
    /// The window, while there is one.
    ctx: Mutex<Option<egui::Context>>,
    state: Mutex<State>,
    pub jobs: Mutex<Jobs>,
    prefs: Mutex<BTreeMap<String, String>>,
    turns: [AtomicU64; TOPICS],
    ids: AtomicU64,
    /// Nothing is read and nothing runs: the pages only show what they got.
    still: bool,
    looking: AtomicBool,
    pub web: bool,
}

#[derive(Clone)]
pub struct Desk(Arc<Inner>);

impl std::ops::Deref for Desk {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

fn prefs_file() -> std::path::PathBuf {
    config::dir().join("pages.json")
}

/// Counts as busy for as long as it lives.
pub struct Busy(Desk, String);

impl Drop for Busy {
    fn drop(&mut self) {
        let mut s = self.0.state.lock();
        if let Some(n) = s.busy.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                s.busy.remove(&self.1);
            }
        }
        drop(s);
        self.0.wake();
    }
}

/// The error without what is only for the app.
pub fn clean(e: &anyhow::Error) -> String {
    clean_text(&errors::text(e))
}

pub fn clean_text(s: &str) -> String {
    let own = |w: &str| w.len() > 5 && w.contains('_') && w.chars().all(|c| c.is_ascii_uppercase() || c == '_');
    let rest = match s.split_once(": ") {
        Some((first, rest)) if own(first.split('[').next().unwrap_or("")) => rest,
        _ => s,
    };
    tr(rest).into_owned()
}

pub fn starts(e: &anyhow::Error, prefix: &str) -> bool {
    errors::text(e).starts_with(prefix)
}

fn cancelled(e: &anyhow::Error) -> bool {
    e.is::<Cancelled>() || errors::text(e) == "cancelled"
}

pub fn stamp(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

impl Desk {
    pub fn new(app: Arc<App>, web: bool, still: bool) -> Desk {
        let jobs = if still { Jobs::default() } else { Jobs::load() };
        Desk(Arc::new(Inner {
            app,
            ctx: Mutex::default(),
            state: Mutex::default(),
            jobs: Mutex::new(jobs),
            prefs: Mutex::new(std::fs::read(prefs_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()),
            turns: Default::default(),
            ids: AtomicU64::new(1),
            still,
            looking: AtomicBool::new(false),
            web,
        }))
    }

    /// Where to say that something has to be drawn again.
    pub fn attach(&self, ctx: &egui::Context) {
        *self.ctx.lock() = Some(ctx.clone());
    }

    /// The window is gone; the rest goes on without it.
    pub fn detach(&self) {
        *self.ctx.lock() = None;
    }

    pub fn wake(&self) {
        if let Some(c) = &*self.ctx.lock() {
            c.request_repaint();
        }
    }

    pub fn open_url(&self, url: &str) {
        if !self.web {
            return self.app.open_path(url);
        }
        if let Some(c) = &*self.ctx.lock() {
            c.open_url(egui::OpenUrl::new_tab(url));
        }
    }

    /// Whether somebody may be looking.
    pub fn in_view(&self) -> bool {
        self.app.in_view()
    }

    pub fn still(&self) -> bool {
        self.still
    }

    pub fn see<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.state.lock())
    }

    pub fn set<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let r = f(&mut self.state.lock());
        self.wake();
        r
    }

    /// The same for the thread that draws: it does not ask to draw again.
    pub fn hold<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock())
    }

    fn next(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed)
    }

    // ---- the boards

    /// What can be a board with a touch screen that was never here before. It is
    /// not asked by itself: many other things have the same USB chip.
    pub fn strangers(&self) -> Vec<String> {
        self.see(|s| s.ports.iter().filter(|p| p.bridge && !p.known).map(|p| p.name.clone()).collect())
    }

    /// Where one was before that says nothing now. Most of the time it turned
    /// itself off.
    pub fn asleep(&self) -> Option<String> {
        self.see(|s| s.ports.iter().find(|p| p.bridge && p.known && !s.boards.iter().any(|b| b.board.port == p.name)).map(|p| p.name.clone()))
    }

    /// A button to connect what is on a port.
    pub fn connect(&self, ui: &mut egui::Ui, button: kit::Button, port: String) {
        let busy = self.is_busy("connect");
        if button.spin(busy).on(!busy).show(ui) {
            let now = self.busy("connect");
            self.flow(move |d| {
                d.run("", |a| a.connect(&port));
                d.look();
                drop(now);
            });
        }
    }

    /// Reads which boards there are and how the chosen one is.
    pub fn look(&self) {
        if self.still || self.looking.swap(true, Ordering::AcqRel) {
            return;
        }
        let (chosen, boards) = (self.app.chosen(), self.app.list_boards());
        let (ports, search) = (self.app.list_ports().unwrap_or_default(), self.app.wireless_search());
        let unlocking = boards.iter().filter(|b| self.app.is_unlocking(&b.board.id)).map(|b| b.board.id.clone()).collect();
        self.looking.store(false, Ordering::Release);
        self.set(|s| {
            (s.chosen, s.boards, s.ports, s.search, s.unlocking, s.booted) = (chosen, boards, ports, search, unlocking, true);
            s.settle();
        });
    }

    pub fn status(&self) -> Status {
        self.see(|s| s.status())
    }

    pub fn phase(&self) -> Phase {
        self.see(|s| s.phase())
    }

    pub fn unlocked(&self) -> bool {
        self.phase() == Phase::Unlocked
    }

    pub fn is_unlocking(&self, id: &str) -> bool {
        self.see(|s| s.is_unlocking(id))
    }

    // ---- what the app says

    pub fn event(&self, e: Event) {
        match e {
            Event::Progress { task, done, total, text } => {
                self.jobs.lock().progress(task, done, total, &text);
                self.wake();
            }
            Event::Say(s) => self.toast(&s),
            Event::Warn(s) => self.warn(&s),
            Event::Go(page) => self.go(page),
            // Nobody is there: do not leave a password on the screen.
            Event::Away => self.set(|s| {
                if s.sheet.as_ref().is_some_and(|o| o.pane.private()) {
                    s.sheet = None;
                }
            }),
            Event::Unlock { board, why } => {
                let dev = self.see(|s| s.boards.iter().find(|b| b.board.id == board && !b.active).map(|b| (b.board.id.clone(), b.board.label.clone())));
                self.set(|s| s.ask_unlock(tr(&why).into_owned(), dev, None));
            }
            Event::Boards | Event::Unlocking | Event::Searching => {
                let d = self.clone();
                self.spawn(move || d.look());
            }
            Event::Pending => crate::flows::files::take_pending(self),
            Event::OpenVault => crate::flows::vaults::open_pending(self),
            Event::Checked { done, total } => self.set(|s| s.checked = (done, total)),
            Event::MachineSsh { id, command } => self.set(|s| s.machine_ssh = Some((id, command))),
            Event::Vaults => self.turn(Topic::Vaults),
            Event::Files => self.turn(Topic::Files),
            Event::Servers => self.turn(Topic::Servers),
            Event::Machines => self.turn(Topic::Machines),
            Event::Receive => self.turn(Topic::Receive),
            Event::Mirror => self.turn(Topic::Mirror),
            Event::Backup(_) => self.turn(Topic::Backup),
            Event::Transfer(_) | Event::TransferFile(_) => self.turn(Topic::Transfers),
            Event::Setup => self.turn(Topic::Setup),
            Event::Copies | Event::Update | Event::Log => self.wake(),
        }
    }

    /// Something changed; what the pages show is read again.
    pub fn changed(&self) {
        let d = self.clone();
        self.spawn(move || d.look());
        self.turn(Topic::Edit);
    }

    pub fn turn(&self, t: Topic) {
        self.turns[t as usize].fetch_add(1, Ordering::Relaxed);
        self.wake();
    }

    /// How often these changed, to know when to read something again.
    pub fn turns(&self, topics: &[Topic]) -> u64 {
        [Topic::Edit].iter().chain(topics).map(|t| self.turns[*t as usize].load(Ordering::Relaxed)).sum()
    }

    // ---- where the user is

    pub fn go(&self, page: &str) {
        let (tab, screen) = match page {
            "home" | "dashboard" => (Tab::Home, ""),
            "vaults" | "keyfiles" | "files" => (Tab::Vaults, ""),
            "servers" => (Tab::Servers, ""),
            "machines" => (Tab::Machines, ""),
            "send" => (Tab::Send, ""),
            "accounts" | "codes" | "slots" | "totp" => (Tab::Codes, ""),
            "passkeys" => (Tab::Passkeys, ""),
            "keys" => (Tab::Keys, ""),
            "ssh" => (Tab::Ssh, ""),
            "rsa" => (Tab::Rsa, ""),
            "codesign" => (Tab::CodeSign, ""),
            "esp32" => (Tab::Device, "firmware"),
            "security" => (Tab::Device, "passphrase"),
            "mirror" | "backup" => (Tab::Device, "backup"),
            "wireless" => (Tab::Device, "wireless"),
            "tailnet" => (Tab::Device, "tailnet"),
            "agent" => (Tab::Device, "agent"),
            "device" => (Tab::Device, ""),
            "settings" => (Tab::Settings, ""),
            "log" => (Tab::Settings, "activity"),
            _ => return,
        };
        self.set(|s| {
            (s.sheet, s.drawing) = (None, None);
            if tab == Tab::Vaults {
                s.vault_tab = match page {
                    "files" => VaultTab::Files,
                    "keyfiles" => VaultTab::Keyfiles,
                    _ => VaultTab::Vaults,
                };
            }
            (s.tab, s.screen) = (tab, screen);
        });
    }

    /// The sheet that is open, or 0.
    pub fn sheet_id(&self) -> u64 {
        self.see(|s| s.drawing.or(s.sheet.as_ref().map(|o| o.id)).unwrap_or(0))
    }

    pub fn open(&self, pane: impl Pane + 'static) {
        let id = self.next();
        self.set(|s| (s.sheet, s.drawing) = (Some(Open { id, pane: Box::new(pane) }), None));
    }

    /// Closes this sheet, when it is still the one that is open.
    pub fn close(&self, sheet: u64) {
        if self.sheet_id() == sheet {
            self.close_sheet();
        }
    }

    pub fn close_sheet(&self) {
        self.set(|s| (s.sheet, s.drawing) = (None, None));
    }

    // ---- what the user chose on these pages

    /// Something that a page keeps for next time, empty when it does not.
    pub fn pref(&self, key: &str) -> String {
        self.prefs.lock().get(key).cloned().unwrap_or_default()
    }

    pub fn keep(&self, key: &str, value: &str) {
        let all = {
            let mut p = self.prefs.lock();
            if p.get(key).is_some_and(|v| v == value) {
                return;
            }
            p.insert(key.into(), value.into());
            p.clone()
        };
        self.spawn(move || {
            let _ = serde_json::to_vec(&all).map(|b| util::write_file(&prefs_file(), &b));
        });
    }

    // ---- saying something

    pub fn toast(&self, text: &str) {
        self.pop(tr(text).into_owned(), false);
    }

    pub fn warn(&self, text: &str) {
        self.pop(clean_text(text), true);
    }

    fn pop(&self, text: String, bad: bool) {
        let id = self.next();
        let until = Instant::now() + Duration::from_millis(if bad { 8000 } else { 3200 });
        self.set(|s| {
            s.toasts.retain(|t| t.text != text);
            s.toasts.push(Toast { id, text: kit::capital(&text), bad, until });
            let extra = s.toasts.len().saturating_sub(4);
            s.toasts.drain(..extra);
        });
    }

    // ---- work

    /// Runs work in a thread of its own.
    pub fn flow(&self, f: impl FnOnce(&Desk) + Send + 'static) {
        let d = self.clone();
        self.spawn(move || f(&d));
    }

    fn spawn(&self, f: impl FnOnce() + Send + 'static) {
        if !self.still {
            std::thread::spawn(f);
        }
    }

    pub fn busy(&self, id: &str) -> Busy {
        self.set(|s| *s.busy.entry(id.into()).or_default() += 1);
        Busy(self.clone(), id.into())
    }

    pub fn is_busy(&self, id: &str) -> bool {
        self.see(|s| s.busy.contains_key(id))
    }

    /// Does something with a bar at the bottom. job is a name from jobs.rs, or
    /// nothing for what is quick.
    pub fn job<T>(&self, job: &'static str, f: impl FnOnce(&App) -> Result<T>) -> Result<T> {
        if job.is_empty() {
            return f(&self.app);
        }
        let sheet = self.sheet_id();
        let id = self.jobs.lock().begin(job, sheet);
        self.wake();
        let r = f(&self.app);
        self.jobs.lock().end(id, r.is_ok());
        self.wake();
        r
    }

    /// The same, and shows what went wrong.
    pub fn run<T>(&self, job: &'static str, f: impl FnOnce(&App) -> Result<T>) -> Option<T> {
        match self.job(job, f) {
            Ok(v) => Some(v),
            Err(e) => {
                self.failed(&e);
                None
            }
        }
    }

    /// The same, and says when it went well.
    pub fn run_say<T>(&self, job: &'static str, said: &str, f: impl FnOnce(&App) -> Result<T>) -> Option<T> {
        let r = self.run(job, f);
        if r.is_some() {
            self.toast(said);
        }
        r
    }

    pub fn failed(&self, e: &anyhow::Error) {
        let text = errors::text(e);
        if text.starts_with("VAULT_LOCKED") {
            self.look();
        }
        let gone = ["not configured", "reading ESP32", "unplugged", "did not respond", "no such device", "closed", "was lost"];
        let restarting = self.see(|s| s.restarting.is_some_and(|t| Instant::now() < t)) && gone.iter().any(|g| text.contains(g));
        if !cancelled(e) && !restarting {
            self.warn(&text);
        }
    }

    /// Does something that needs an open espvault, and asks to unlock it when
    /// that is so. Err is that a password is needed too.
    pub fn with_pin<T>(&self, job: &'static str, reason: &str, f: impl Fn(&App) -> Result<T>) -> Result<Option<T>> {
        for _ in 0..4 {
            let e = match self.job(job, &f) {
                Ok(v) => return Ok(Some(v)),
                Err(e) => e,
            };
            let text = errors::text(&e);
            if text.starts_with("PASSWORD_REQUIRED") {
                return Err(e);
            }
            if text.starts_with("VAULT_LOCKED") {
                if !self.need_open(reason) {
                    return Ok(None);
                }
                continue;
            }
            let other = text.strip_prefix("VAULT_DEVICE_LOCKED[").and_then(|r| r.split_once("]: "));
            if let Some((key, why)) = other {
                self.look();
                let Some(b) = self.see(|s| s.boards.iter().find(|b| b.board.key() == key).cloned()) else {
                    self.failed(&e);
                    return Ok(None);
                };
                if !self.need_board(&b, &tr(why)) {
                    return Ok(None);
                }
                continue;
            }
            self.failed(&e);
            return Ok(None);
        }
        Ok(None)
    }

    /// The same, and shows what went wrong.
    pub fn open_and<T>(&self, job: &'static str, reason: &str, f: impl Fn(&App) -> Result<T>) -> Option<T> {
        self.with_pin(job, reason, f).unwrap_or_else(|e| {
            self.failed(&e);
            None
        })
    }

    /// Asks to unlock the chosen board and waits for it.
    pub fn need_open(&self, reason: &str) -> bool {
        self.look();
        if self.unlocked() {
            return true;
        }
        self.wait_unlock(reason.into(), None)
    }

    fn need_board(&self, b: &BoardView, reason: &str) -> bool {
        if b.unlocked {
            return true;
        }
        let board = (!b.active).then(|| (b.board.id.clone(), b.board.label.clone()));
        self.wait_unlock(kit::capital(reason), board)
    }

    fn wait_unlock(&self, reason: String, board: Option<(String, String)>) -> bool {
        let (tx, rx) = channel();
        self.set(|s| s.ask_unlock(reason, board, Some(tx)));
        rx.recv().unwrap_or(false)
    }

    pub fn ask_unlock(&self) {
        self.set(|s| s.ask_unlock(String::new(), None, None));
    }

    /// The question about unlocking is over.
    pub fn unlock_done(&self, ok: bool) {
        for a in self.set(|s| s.unlock.take()).map(|u| u.answers).unwrap_or_default() {
            let _ = a.send(ok);
        }
    }

    // ---- questions; these wait for their answer

    fn question(&self, ask: Ask, kind: Kind, text: String) -> Option<String> {
        let (answer, rx) = channel();
        let q = Question { id: self.next(), ask, kind, text, waiting: false, on_screen: false, error: String::new(), answer };
        self.set(|s| s.questions.push(q));
        rx.recv().ok().flatten()
    }

    /// Says no to what is asked from outside: nobody sees it any more.
    pub fn refuse(&self) {
        self.hold(|s| s.questions.retain(|q| q.ask.careful.is_none()));
    }

    pub fn ask(&self, ask: Ask) -> bool {
        self.question(ask, Kind::Yes, String::new()).is_some()
    }

    /// Asks to type a text.
    pub fn prompt(&self, title: &str, now: &str, message: &str, confirm: &str) -> Option<String> {
        self.question(ask(title, message, confirm), Kind::Type { secret: false }, now.into())
    }

    /// Asks for a password.
    pub fn secret(&self, title: &str, message: &str, confirm: &str) -> Option<String> {
        self.question(ask(title, message, confirm), Kind::Type { secret: true }, String::new())
    }

    pub fn choose(&self, title: &str, choices: Vec<(String, String)>, message: &str, confirm: &str) -> Option<String> {
        let first = choices.first().map(|c| c.0.clone()).unwrap_or_default();
        self.question(ask(title, message, confirm), Kind::Choose(choices), first)
    }
}

/// A question to say yes to.
pub fn ask(title: impl Into<String>, message: impl Into<String>, confirm: impl Into<String>) -> Ask {
    Ask { title: title.into(), message: message.into(), confirm: confirm.into(), ..Default::default() }
}

impl Ask {
    pub fn danger(self) -> Ask {
        Ask { danger: true, ..self }
    }

    pub fn careful(self, no: &str) -> Ask {
        Ask { careful: Some(no.into()), ..self }
    }

    pub fn board(self, board: OnBoard) -> Ask {
        Ask { board, ..self }
    }
}

impl State {
    pub fn status(&self) -> Status {
        self.chosen.as_ref().map(|c| c.status.clone()).unwrap_or_default()
    }

    pub fn board(&self) -> Option<&Arc<Entry>> {
        self.chosen.as_ref().map(|c| &c.board)
    }

    pub fn serial(&self) -> String {
        self.board().map(|b| b.serial.clone()).unwrap_or_default()
    }

    /// Another number for every connection with the chosen board, 0 without one.
    pub fn link(&self) -> usize {
        self.chosen.as_ref().map_or(0, |c| Arc::as_ptr(&c.board) as usize)
    }

    pub fn phase(&self) -> Phase {
        if !self.booted {
            return Phase::Boot;
        }
        let Some(c) = &self.chosen else {
            let looks = !self.search.connecting.is_empty() || self.search.now || !self.search.waiting.is_empty() || self.search.paired > 0;
            return if looks { Phase::Searching } else { Phase::None };
        };
        if !c.answers {
            return Phase::Reading;
        }
        if !c.status.storage_ready {
            Phase::Storage
        } else if !c.status.initialized {
            Phase::Setup
        } else if c.status.unlocked {
            Phase::Unlocked
        } else {
            Phase::Locked
        }
    }

    /// Boards with other firmware than ours have no SSH keys.
    pub fn can_ssh(&self) -> bool {
        self.chosen.as_ref().is_none_or(|c| !c.answers || c.status.passkey || c.status.ssh || matches!(c.firmware, "" | "espcrypt" | "vaultkey"))
    }

    pub fn is_unlocking(&self, id: &str) -> bool {
        let id = if id.is_empty() { self.board().map_or("", |b| &b.id) } else { id };
        !id.is_empty() && self.unlocking.contains(id)
    }

    /// The setup belongs to one board: another one that needs it starts it
    /// anew, and one that is set up already closes it. A board that was set up
    /// and now has no passphrase was reset: it starts over too.
    pub fn settle(&mut self) {
        let phase = self.phase();
        let needed = matches!(phase, Phase::Storage | Phase::Setup);
        if phase == Phase::Unlocked {
            self.asked_for.clear();
        }
        if !needed && !matches!(phase, Phase::Locked | Phase::Unlocked) {
            return;
        }
        let serial = self.serial();
        let reset = phase == Phase::Setup && serial == self.setup.ready;
        self.setup.ready = if needed { String::new() } else { serial.clone() };
        if serial != self.setup.board || reset {
            self.setup.running = false;
            if needed {
                self.setup = Setup { board: serial, round: self.setup.round + 1, ..Default::default() };
            }
        }
        if needed && !self.setup.done {
            self.setup.running = true;
        }
    }

    pub fn ask_unlock(&mut self, reason: String, board: Option<(String, String)>, answer: Option<Sender<bool>>) {
        let same = self.unlock.as_ref().is_some_and(|u| u.board.as_ref().map(|b| &b.0) == board.as_ref().map(|b| &b.0));
        let mut answers = if same { self.unlock.take().map(|u| u.answers).unwrap_or_default() } else { Vec::new() };
        answers.extend(answer);
        self.unlock = Some(Unlock { reason, board, answers });
    }

    /// What went wrong with the search over the air, when there is more to say
    /// than that nobody answered.
    pub fn problem(&self) -> Option<&str> {
        match &self.search.problem {
            Problem::Said(s) => Some(s),
            _ => None,
        }
    }
}

// ---- things that are read in the background

struct Cell<T> {
    data: Option<Arc<T>>,
    error: String,
    loading: bool,
    who: u64,
    stamp: u64,
    at: Option<Instant>,
    turn: u64,
    /// The connection it was read over.
    link: usize,
}

/// Something a page shows, read again when it may have changed. A page that
/// opens shows what is known right away.
pub struct Res<T>(Arc<Mutex<Cell<T>>>);

impl<T> Clone for Res<T> {
    fn clone(&self) -> Self {
        Res(self.0.clone())
    }
}

impl<T> Default for Res<T> {
    fn default() -> Self {
        Res(Arc::new(Mutex::new(Cell { data: None, error: String::new(), loading: false, who: 0, stamp: 0, at: None, turn: 0, link: 0 })))
    }
}

/// How it is now.
pub struct Seen<T> {
    pub data: Option<Arc<T>>,
    pub error: String,
    pub loading: bool,
}

impl<T> Seen<T> {
    /// Nothing is known and it is still being read.
    pub fn pending(&self) -> bool {
        self.data.is_none() && self.error.is_empty()
    }
}

const OLD: Duration = Duration::from_secs(300);

impl<T: Send + Sync + 'static> Res<T> {
    /// who: a change of this forgets what was known, such as another board.
    /// stamp: a change of this reads it again.
    pub fn see(&self, d: &Desk, who: impl Hash, stamp: impl Hash, fetch: impl FnOnce(&App) -> Result<T> + Send + 'static) -> Seen<T> {
        self.every(d, who, stamp, OLD, fetch)
    }

    pub fn every(&self, d: &Desk, who: impl Hash, stamp: impl Hash, old: Duration, fetch: impl FnOnce(&App) -> Result<T> + Send + 'static) -> Seen<T> {
        let link = d.see(|s| s.link());
        let mut c = self.0.lock();
        if d.still() {
            return Seen { data: c.data.clone(), error: c.error.clone(), loading: false };
        }
        let (who, stamp) = (self::stamp(who), self::stamp(stamp));
        if c.who != who {
            let turn = c.turn + 1;
            *c = Cell { data: None, error: String::new(), loading: false, who, stamp, at: None, turn, link };
        }
        // What went wrong over a connection that was lost may go well over the
        // next one.
        let old = if c.error.contains("was lost") { old.min(Duration::from_secs(5)) } else { old };
        let better = !c.error.is_empty() && link != 0 && c.link != link;
        let due = c.at.is_none_or(|at| at.elapsed() >= old) || c.stamp != stamp || better;
        if due && !c.loading {
            (c.loading, c.stamp, c.turn, c.link) = (true, stamp, c.turn + 1, link);
            let (turn, me, d) = (c.turn, self.clone(), d.clone());
            std::thread::spawn(move || {
                let r = fetch(&d.app);
                let mut c = me.0.lock();
                if c.turn != turn {
                    return;
                }
                (c.loading, c.at) = (false, Some(Instant::now()));
                match r {
                    Ok(v) => (c.data, c.error) = (Some(Arc::new(v)), String::new()),
                    Err(e) if starts(&e, "VAULT_LOCKED") => {
                        drop(c);
                        d.look();
                    }
                    Err(e) => c.error = clean(&e),
                }
                d.wake();
            });
        }
        if old < OLD {
            if let Some(ctx) = &*d.ctx.lock() {
                ctx.request_repaint_after(old);
            }
        }
        Seen { data: c.data.clone(), error: c.error.clone(), loading: c.loading }
    }

    /// What is known, without reading it.
    pub fn now(&self) -> Option<Arc<T>> {
        self.0.lock().data.clone()
    }

    pub fn put(&self, v: T) {
        let mut c = self.0.lock();
        (c.data, c.error, c.at) = (Some(Arc::new(v)), String::new(), Some(Instant::now()));
    }

    /// Read it again at the next look.
    pub fn again(&self) {
        self.0.lock().at = None;
    }

    pub fn forget(&self) {
        let turn = self.0.lock().turn + 1;
        *self.0.lock() = Cell { data: None, error: String::new(), loading: false, who: 0, stamp: 0, at: None, turn, link: 0 };
    }
}

/// Whether the work of a sheet goes on.
#[derive(Clone, Default)]
pub struct Flag(Arc<AtomicBool>);

impl Flag {
    pub fn on(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    /// Does the work, unless it goes on already. It gets the number of the
    /// sheet it was started from, to close it.
    pub fn flow(&self, d: &Desk, f: impl FnOnce(&Desk, u64) + Send + 'static) {
        if d.still() || self.0.swap(true, Ordering::AcqRel) {
            return;
        }
        let (me, sheet) = (self.clone(), d.sheet_id());
        d.flow(move |d| {
            f(d, sheet);
            me.0.store(false, Ordering::Release);
            d.wake();
        });
    }
}

/// One thing at a time on a page, by its name.
#[derive(Clone, Default)]
pub struct Doing(Arc<Mutex<(&'static str, Option<&'static str>)>>);

impl Doing {
    /// What goes on, or nothing.
    pub fn now(&self) -> &'static str {
        self.0.lock().0
    }

    pub fn on(&self) -> bool {
        !self.now().is_empty()
    }

    pub fn is(&self, name: &str) -> bool {
        self.now() == name
    }

    /// What went well since the last time this was asked.
    pub fn done(&self) -> Option<&'static str> {
        self.0.lock().1.take()
    }

    /// Does the work, which gives whether it went well.
    pub fn flow(&self, d: &Desk, name: &'static str, f: impl FnOnce(&Desk) -> bool + Send + 'static) {
        {
            let mut now = self.0.lock();
            if d.still() || !now.0.is_empty() {
                return;
            }
            now.0 = name;
        }
        let me = self.clone();
        d.flow(move |d| {
            let good = f(d);
            *me.0.lock() = ("", good.then_some(name));
            d.wake();
        });
    }
}

/// Something that is done once because the user asked, in a sheet.
pub struct Work<T>(Arc<Mutex<(bool, Option<Result<T, String>>)>>);

impl<T> Default for Work<T> {
    fn default() -> Self {
        Work(Arc::new(Mutex::new((false, None))))
    }
}

impl<T> Clone for Work<T> {
    fn clone(&self) -> Self {
        Work(self.0.clone())
    }
}

impl<T: Send + 'static> Work<T> {
    pub fn start(&self, d: &Desk, job: &'static str, f: impl FnOnce(&App) -> Result<T> + Send + 'static) {
        if d.still() || std::mem::replace(&mut self.0.lock().0, true) {
            return;
        }
        let me = self.clone();
        d.flow(move |d| {
            let r = d.job(job, f).map_err(|e| if cancelled(&e) { String::new() } else { clean(&e) });
            *me.0.lock() = (false, Some(r));
            d.wake();
        });
    }

    pub fn busy(&self) -> bool {
        self.0.lock().0
    }

    /// The result, once. An empty error is that the user stopped it.
    pub fn take(&self) -> Option<Result<T, String>> {
        self.0.lock().1.take()
    }
}

pub fn unlock_words() -> &'static str {
    t!("Unlock your espvault to continue.")
}

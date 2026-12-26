//! The pages in a terminal: walk through them with the keys, and with : every
//! command of espcrypt works on the boards that are open here.

mod command;
mod front;
mod input;
mod pages;
mod search;
mod snap;
mod style;
mod view;

use anyhow::Result;
use crossterm::event::{self, Event as Term, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use espcrypt_core::app::{App, Cancelled, Event};
use espcrypt_core::firmware::Release;
use input::{Info, Over};
use pages::{PAGES, Page};
use parking_lot::Mutex;
use ratatui::style::Style;
use ratatui::text::Span;
use snap::{Read, Reader, Snap};
use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(110);
const LOOK_AGAIN: Duration = Duration::from_secs(4);
const TOAST: Duration = Duration::from_secs(6);

pub enum Msg {
    Event(Event),
    Ask { title: String, message: String, buttons: usize, answer: Sender<usize> },
    Path { title: String, now: String, answer: Sender<String> },
    Snap(Box<Snap>),
    Done(Result<Box<dyn Any + Send>>),
    Releases(Vec<Release>),
    Quit,
}

pub type Act = Rc<dyn Fn(&mut Model)>;

#[derive(Clone, Default)]
pub struct Row {
    pub label: String,
    pub detail: Vec<Span<'static>>,
    pub style: Option<Style>,
    pub enter: Option<Act>,
    pub keys: Vec<(char, Act)>,
}

impl Row {
    pub fn new(label: impl Into<String>, detail: impl Into<String>) -> Row {
        Row { label: label.into(), ..Default::default() }.also(detail)
    }

    /// More after the name.
    pub fn also(self, detail: impl Into<String>) -> Row {
        self.part(detail, style::muted())
    }

    pub fn part(mut self, detail: impl Into<String>, style: Style) -> Row {
        let text = detail.into();
        if !text.is_empty() {
            self.detail.push(Span::styled(text, style));
        }
        self
    }

    pub fn styled(self, style: Style) -> Row {
        Row { style: Some(style), ..self }
    }

    /// Something to do, not something that is there.
    pub fn action(label: impl Into<String>, detail: impl Into<String>, enter: impl Fn(&mut Model) + 'static) -> Row {
        Row::new(label, detail).styled(style::accent()).enter(enter)
    }

    pub fn enter(self, f: impl Fn(&mut Model) + 'static) -> Row {
        Row { enter: Some(Rc::new(f)), ..self }
    }

    pub fn key(mut self, key: char, f: impl Fn(&mut Model) + 'static) -> Row {
        self.keys.push((key, Rc::new(f)));
        self
    }

    /// A key, or with a line end enter, that does something with what the row is
    /// about.
    pub fn with<T: 'static>(self, key: char, it: &Rc<T>, f: impl Fn(&mut Model, &T) + 'static) -> Row {
        let it = it.clone();
        let act = move |m: &mut Model| f(m, &it);
        if key == '\n' { self.enter(act) } else { self.key(key, act) }
    }

    /// As with, for a command.
    pub fn line(self, key: char, line: String) -> Row {
        self.with(key, &Rc::new(line), |m, line| m.run_line(line))
    }

    /// As line, for a command that the user finishes first.
    pub fn ask(self, key: char, line: String) -> Row {
        self.with(key, &Rc::new(line), |m, line| m.ask_line(line))
    }
}

#[derive(Default)]
struct Progress {
    done: i64,
    total: i64,
}

struct Toast {
    text: String,
    good: bool,
    at: Instant,
}

type Then = Box<dyn FnOnce(&mut Model, Box<dyn Any + Send>)>;

/// A command for the real terminal.
pub struct Outside {
    line: String,
    words: Option<Vec<String>>,
}

pub struct Model {
    pub app: Arc<App>,
    to: Sender<Msg>,
    reader: Arc<Mutex<Reader>>,
    /// A thread reads; and what has to be read once it is done.
    reading: bool,
    again: Option<Read>,
    read_at: Instant,

    page: Page,
    /// The keys go to the page, not to the menu.
    focus: bool,
    cursor: HashMap<Page, usize>,
    pub snap: Snap,
    loaded: bool,

    busy: String,
    progress: Progress,
    then: Option<Then>,
    over: Over,
    /// What wants to stand over the pages once there is room.
    waiting: VecDeque<Box<dyn FnOnce(&mut Model)>>,
    toast: Option<Toast>,
    phase: usize,
    quit: bool,
    outside: Option<Outside>,

    releases: Vec<Release>,
    asked_releases: bool,
    radio: HashMap<String, Result<espcrypt_core::board::Radio, String>>,
    nearby: Vec<String>,
}

impl Model {
    pub fn new(app: Arc<App>, to: Sender<Msg>) -> Model {
        Model {
            app,
            to,
            reader: Arc::default(),
            reading: false,
            again: None,
            read_at: Instant::now(),
            page: Page::Home,
            focus: false,
            cursor: HashMap::new(),
            snap: Snap::default(),
            loaded: false,
            busy: String::new(),
            progress: Progress::default(),
            then: None,
            over: Over::Nothing,
            waiting: VecDeque::new(),
            toast: None,
            phase: 0,
            quit: false,
            outside: None,
            releases: vec![],
            asked_releases: false,
            radio: HashMap::new(),
            nearby: vec![],
        }
    }

    // ---- What pages use ----

    pub fn notify(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast { text: text.into(), good: true, at: Instant::now() });
    }

    pub fn fail(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast { text: text.into(), good: false, at: Instant::now() });
    }

    fn failed(&mut self, e: &anyhow::Error) {
        if e.is::<Cancelled>() || e.is::<espcrypt_core::quick_unlock::Cancelled>() {
            return;
        }
        let text = App::plain(e);
        // The core may have told already.
        if !self.app.log_lines().iter().rev().take(5).any(|l| l.text.contains(&text)) {
            self.app.log("error", text.clone());
        }
        self.fail(text);
    }

    /// Goes on with what worked, and tells what did not.
    pub fn check<T>(&mut self, r: Result<T>) -> Option<T> {
        r.inspect_err(|e| self.failed(e)).ok()
    }

    /// Does something that takes a while, and then something with what it gave.
    pub fn work<T: Send + 'static>(
        &mut self,
        label: impl Into<String>,
        f: impl FnOnce(&Arc<App>) -> Result<T> + Send + 'static,
        then: impl FnOnce(&mut Model, T) + 'static,
    ) {
        if self.then.is_some() {
            return self.fail("Something else is still busy");
        }
        (self.busy, self.progress) = (label.into(), Progress::default());
        self.then = Some(Box::new(|m, out| {
            if let Ok(out) = out.downcast() {
                then(m, *out);
            }
        }));
        let (app, to) = (self.app.clone(), self.to.clone());
        std::thread::spawn(move || {
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&app)));
            let done = done.unwrap_or_else(|_| Err(anyhow::anyhow!("espcrypt made a mistake here")));
            let _ = to.send(Msg::Done(done.map(|t| Box::new(t) as Box<dyn Any + Send>)));
        });
    }

    /// As work, for something that changes a board and tells how that went.
    pub fn run(&mut self, label: impl Into<String>, f: impl FnOnce(&Arc<App>) -> Result<String> + Send + 'static) {
        self.work(label, f, |m, said| {
            m.notify(said);
            m.refresh(Read::Changed);
        });
    }

    /// Reads what the pages show again, in the background.
    pub fn refresh(&mut self, how: Read) {
        if self.reading {
            if self.again.is_none_or(|a| a < how) {
                self.again = Some(how);
            }
            return;
        }
        (self.reading, self.read_at) = (true, Instant::now());
        let (app, to, reader) = (self.app.clone(), self.to.clone(), self.reader.clone());
        std::thread::spawn(move || {
            let snap = reader.lock().read(&app, how);
            let _ = to.send(Msg::Snap(Box::new(snap)));
        });
    }

    pub fn go(&mut self, page: Page) {
        (self.page, self.focus) = (page, true);
    }

    /// Tells to stop the app before its settings change here.
    pub fn app_blocks(&mut self) -> bool {
        if self.snap.app_runs {
            self.fail("quit the espcrypt app first: it writes its own settings back");
        }
        self.snap.app_runs
    }

    // ---- What happens ----

    fn free(&self) -> bool {
        matches!(self.over, Over::Nothing)
    }

    fn later(&mut self, f: impl FnOnce(&mut Model) + 'static) {
        self.waiting.push_back(Box::new(f));
    }

    fn message(&mut self, msg: Msg) {
        match msg {
            Msg::Event(e) => self.event(e),
            Msg::Ask { title, message, buttons, answer } => {
                self.later(move |m| m.ask(front::question(title, message, buttons, answer)));
            }
            Msg::Path { title, now, answer } => self.later(move |m| m.open(front::path_form(title, &now, answer))),
            Msg::Snap(s) => {
                (self.snap, self.loaded, self.reading) = (*s, true, false);
                if !self.snap.boards.is_empty() && !std::mem::replace(&mut self.asked_releases, true) {
                    let (app, to) = (self.app.clone(), self.to.clone());
                    std::thread::spawn(move || to.send(Msg::Releases(app.firmware_releases())));
                }
                if let Some(how) = self.again.take() {
                    self.refresh(how);
                }
            }
            Msg::Releases(l) => self.releases = l,
            Msg::Done(done) => {
                self.busy.clear();
                let then = self.then.take();
                match (self.check(done), then) {
                    (Some(out), Some(then)) => then(self, out),
                    _ => self.refresh(Read::Changed),
                }
            }
            Msg::Quit => self.quit = true,
        }
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Progress { done, total, text, .. } => {
                self.progress = Progress { done, total };
                if !text.is_empty() && !self.busy.is_empty() {
                    self.busy = text;
                }
            }
            Event::Checked { done, total } => self.progress = Progress { done: done as i64, total: total as i64 },
            Event::Say(t) => self.notify(t),
            Event::Warn(t) => self.fail(t),
            Event::Away => {
                self.snap.forget();
                if matches!(&self.over, Over::Info(i) if i.secret) || matches!(&self.over, Over::Form(_)) {
                    self.over = Over::Nothing;
                }
                self.refresh(Read::Changed);
            }
            Event::Unlock { board, why } => {
                self.fail(why);
                self.later(move |m| {
                    let id = if board.is_empty() { m.app.active().map(|e| e.id.clone()).unwrap_or_default() } else { board };
                    if m.app.entry(&id).is_some_and(|e| e.status(2).is_ok_and(|s| !s.unlocked)) {
                        m.unlock_board(&id, |_| {});
                    }
                });
            }
            Event::Boards => self.refresh(Read::Changed),
            Event::Vaults | Event::Servers | Event::Machines | Event::Mirror | Event::Backup(_) => self.refresh(Read::Look),
            _ => {}
        }
    }

    fn tick(&mut self) {
        self.phase += 1;
        self.toast.take_if(|t| t.at.elapsed() > TOAST);
        let still = self.busy.is_empty() && !matches!(self.over, Over::Form(_) | Over::Confirm(_));
        if still && self.read_at.elapsed() > LOOK_AGAIN {
            // The codes on the page run out.
            self.refresh(if self.page == Page::Codes && self.snap.expired() { Read::Codes } else { Read::Look });
        }
    }

    // ---- Keys ----

    fn key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            self.quit = true;
            return;
        }
        match std::mem::take(&mut self.over) {
            Over::Nothing if self.busy.is_empty() => self.key_page(k),
            Over::Nothing => {}
            Over::Form(f) => self.key_form(f, k),
            Over::Confirm(c) => self.key_confirm(c, k),
            Over::Info(i) => self.key_info(i, k),
            Over::Search(s) => self.key_search(s, k),
        }
    }

    fn key_info(&mut self, i: Info, k: KeyEvent) {
        match k.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => return,
            KeyCode::Char('c') => {
                let copied = if i.secret { self.app.copy_secret(&i.copy()) } else { self.app.copy(&i.copy()) };
                match copied {
                    Ok(()) => self.notify("Copied to clipboard"),
                    Err(e) => self.fail(format!("Could not copy: {e:#}")),
                }
            }
            _ => {}
        }
        self.over = Over::Info(i);
    }

    fn key_page(&mut self, k: KeyEvent) {
        let rows = self.rows();
        let at = self.cursor.get(&self.page).copied().unwrap_or(0).min(rows.len().saturating_sub(1));
        let row = rows.into_iter().nth(at);
        // The letters of a page go first, so j and k only move without one.
        if let KeyCode::Char(c) = k.code
            && self.focus
        {
            let own = row.iter().flat_map(|r| &r.keys).find(|(k, _)| *k == c).map(|(_, f)| f.clone());
            if let Some(f) = own.or_else(|| self.page_key(c)) {
                return f(self);
            }
        }
        match k.code {
            KeyCode::Char('/') => self.over = Over::Search(search::Search::default()),
            KeyCode::Char(':') => self.ask_line(""),
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('R') if !self.focus => {
                self.notify("Looking for boards over the air…");
                self.refresh(Read::Changed);
            }
            KeyCode::Char('r') if !self.focus => self.refresh(Read::All),
            KeyCode::Tab | KeyCode::BackTab => self.focus = !self.focus,
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::Right | KeyCode::Enter if !self.focus => self.focus = true,
            KeyCode::Left | KeyCode::Esc => self.focus = false,
            KeyCode::Enter => {
                if let Some(f) = row.and_then(|r| r.enter) {
                    f(self);
                }
            }
            KeyCode::Char('0') if !self.focus => self.page = Page::Activity,
            KeyCode::Char(c @ '1'..='9') if !self.focus => self.page = PAGES[c as usize - '1' as usize].page,
            _ => {}
        }
    }

    fn move_by(&mut self, by: isize) {
        if self.focus {
            let last = self.rows().len().saturating_sub(1);
            let at = self.cursor.entry(self.page).or_default();
            *at = (*at).min(last).saturating_add_signed(by).min(last);
        } else {
            let n = PAGES.len() as isize;
            self.page = PAGES[(self.page as isize + by.signum()).rem_euclid(n) as usize].page;
        }
    }
}

/// What espcrypt without arguments opens.
pub fn run() -> Result<()> {
    let (to, from) = channel();
    let term = Arc::new(front::Term::new(to.clone()));
    let app = App::new(term.clone(), true);
    app.step_aside(front::app_runs());
    app.keep_open();
    app.start();
    let mut m = Model::new(app.clone(), to);
    m.refresh(Read::All);
    let done = show(&mut m, &from, &term);
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    app.leave();
    done
}

fn open_terminal() -> Result<ratatui::DefaultTerminal> {
    let t = ratatui::try_init()?;
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    Ok(t)
}

fn show(m: &mut Model, from: &Receiver<Msg>, term: &front::Term) -> Result<()> {
    let mut screen = open_terminal()?;
    let (mut ticked, mut changed) = (Instant::now(), true);
    while !m.quit {
        if std::mem::take(&mut changed) {
            screen.draw(|f| m.draw(f))?;
        }
        // Messages wait no longer than this for a key.
        let wait = TICK.saturating_sub(ticked.elapsed()).min(Duration::from_millis(30));
        if event::poll(wait)? {
            changed = true;
            match event::read()? {
                Term::Key(k) if k.kind != KeyEventKind::Release => {
                    *term.typed.lock() = Instant::now();
                    m.key(k);
                }
                Term::Paste(text) => m.paste(&text),
                _ => {}
            }
        }
        while let Ok(msg) = from.try_recv() {
            m.message(msg);
            changed = true;
        }
        if ticked.elapsed() >= TICK {
            (ticked, changed) = (Instant::now(), true);
            m.tick();
        }
        if m.free()
            && let Some(f) = m.waiting.pop_front()
        {
            f(m);
        }
        if let Some(o) = m.outside.take() {
            let _ = execute!(std::io::stdout(), DisableBracketedPaste);
            ratatui::restore();
            command::outside(&m.app, term, &o);
            screen = open_terminal()?;
            changed = true;
            m.refresh(Read::Changed);
        }
    }
    Ok(())
}

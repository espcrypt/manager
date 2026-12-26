//! What the core asks of whatever shows it, here in a terminal.

use super::Msg;
use super::input::{Confirm, Field, Form};
use crate::common::whole_path;
use anyhow::{Context, Result, bail};
use arboard::Clipboard;
use espcrypt_core::app::{Event, Files, Front};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

pub struct Term {
    to: Sender<Msg>,
    clipboard: Mutex<Option<Clipboard>>,
    /// When a key was last pressed, also by somebody who is signed in from
    /// another computer.
    pub typed: Mutex<Instant>,
    /// A command has the terminal, and the pages wait.
    pub outside: AtomicBool,
}

/// A path that the user gave before the core asks for it.
#[derive(Clone)]
pub enum Given {
    File(String),
    /// The core proposes the name of the file in it.
    Folder(String),
}

thread_local! {
    static GIVEN: RefCell<Option<Given>> = const { RefCell::new(None) };
}

/// Does something that asks for a path, and answers that with this one.
pub fn given<T>(path: Given, f: impl FnOnce() -> T) -> T {
    GIVEN.set(Some(path));
    let out = f();
    GIVEN.set(None);
    out
}

/// Asks a line on the terminal, while the pages are away.
pub fn read_line(what: &str) -> String {
    eprint!("{what}");
    let _ = std::io::stderr().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().into()
}

impl Term {
    pub fn new(to: Sender<Msg>) -> Term {
        Term { to, clipboard: Mutex::default(), typed: Mutex::new(Instant::now()), outside: AtomicBool::new(false) }
    }

    fn path(&self, f: Files, new: bool) -> Result<Option<String>> {
        let place = |dir: &str| Path::new(dir).join(&f.name).to_string_lossy().into_owned();
        let path = match GIVEN.take() {
            Some(Given::File(p)) => p,
            Some(Given::Folder(dir)) => place(&dir),
            None if self.outside.load(SeqCst) => read_line(&format!("{}: ", f.title)),
            None => {
                let (tx, rx) = channel();
                let now = match (f.folder.as_str(), f.name.as_str()) {
                    ("", "") => String::new(),
                    ("", _) => place(&std::env::home_dir().unwrap_or_default().to_string_lossy()),
                    (dir, _) => place(dir),
                };
                let _ = self.to.send(Msg::Path { title: f.title.clone(), now, answer: tx });
                rx.recv().unwrap_or_default()
            }
        };
        let path = whole_path(&path);
        if new && !path.is_empty() && !Path::new(&path).parent().is_some_and(Path::is_dir) {
            bail!("the folder of {path} is not there");
        }
        Ok(Some(path).filter(|p| !p.is_empty()))
    }

    fn with_clipboard<T>(&self, f: impl FnOnce(&mut Clipboard) -> Result<T, arboard::Error>) -> Result<T> {
        let mut c = self.clipboard.lock();
        if c.is_none() {
            *c = Some(Clipboard::new().context("the clipboard cannot be used")?);
        }
        let Some(open) = c.as_mut() else { bail!("the clipboard cannot be used") };
        Ok(f(open)?)
    }
}

/// The form for a path that the core asks for.
pub fn path_form(title: String, now: &str, answer: Sender<String>) -> Form {
    Form::new(title, vec![Field::text("Path", "drag the file into the terminal").with(now)], move |_, v| {
        let _ = answer.send(v[0].clone());
    })
}

/// The question of the core as one of the pages.
pub fn question(title: String, message: String, buttons: usize, answer: Sender<usize>) -> Confirm {
    let no = answer.clone();
    let yes = move |_: &mut super::Model| _ = answer.send(0);
    Confirm::new(title, message, yes).or_else(move || _ = no.send(buttons - 1))
}

impl Front for Term {
    fn emit(&self, e: Event) {
        if self.outside.load(SeqCst) {
            match &e {
                Event::Say(t) | Event::Warn(t) => eprintln!("{t}"),
                Event::Progress { done, total, text, .. } if *total > 0 && !text.is_empty() => {
                    eprint!("\r{text} {:3}%  {}", done * 100 / total, if done >= total { "\n" } else { "" });
                }
                Event::Progress { text, .. } if !text.is_empty() => eprintln!("{text}"),
                _ => {}
            }
        }
        let _ = self.to.send(Msg::Event(e));
    }

    fn open_file(&self, f: Files) -> Result<Option<String>> {
        self.path(f, false)
    }

    fn open_files(&self, f: Files) -> Result<Vec<String>> {
        Ok(self.path(f, false)?.into_iter().collect())
    }

    fn open_folder(&self, f: Files) -> Result<Option<String>> {
        self.path(f, false)
    }

    fn save_file(&self, f: Files) -> Result<Option<String>> {
        self.path(f, true)
    }

    fn ask(&self, title: &str, message: &str, buttons: &[&str]) -> usize {
        let last = buttons.len() - 1;
        if self.outside.load(SeqCst) {
            eprintln!("{title}\n{message}");
            return if read_line("[y/N] ").to_lowercase().starts_with('y') { 0 } else { last };
        }
        let (tx, rx) = channel();
        let _ = self.to.send(Msg::Ask { title: title.into(), message: message.into(), buttons: buttons.len(), answer: tx });
        rx.recv_timeout(Duration::from_secs(60)).unwrap_or(last)
    }

    fn clipboard(&self) -> Result<String> {
        match self.with_clipboard(Clipboard::get_text) {
            Err(e) if matches!(e.downcast_ref(), Some(arboard::Error::ContentNotAvailable)) => Ok(String::new()),
            r => r,
        }
    }

    fn set_clipboard(&self, text: &str, secret: bool) -> Result<()> {
        self.with_clipboard(|c| {
            if text.is_empty() {
                return c.clear();
            }
            let set = c.set();
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                if secret { set.exclude_from_cloud().exclude_from_history() } else { set }
            };
            #[cfg(target_os = "macos")]
            let set = {
                use arboard::SetExtApple;
                if secret { set.exclude_from_history() } else { set }
            };
            #[cfg(target_os = "linux")]
            let set = {
                use arboard::SetExtLinux;
                if secret { set.exclude_from_history() } else { set }
            };
            set.text(text)
        })
    }

    fn in_view(&self) -> bool {
        true
    }

    fn show(&self) {}

    fn close(&self) {}

    fn quit(&self) {
        let _ = self.to.send(Msg::Quit);
    }

    fn notifications(&self) -> Result<()> {
        bail!("a terminal shows no notifications")
    }

    fn notify(&self, _: &str, _: &str, _: &'static str) -> Result<()> {
        self.notifications()
    }

    fn last_used(&self) -> Option<Duration> {
        Some(self.typed.lock().elapsed())
    }
}

/// The app itself runs on this computer. It holds this file for as long.
pub fn app_runs() -> bool {
    let lock: PathBuf = espcrypt_core::config::dir().join("app.lock");
    let held = std::fs::File::open(lock).map(|f| f.try_lock_shared());
    matches!(held, Ok(Err(std::fs::TryLockError::WouldBlock)))
}

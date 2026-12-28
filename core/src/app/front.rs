//! What the app needs from whatever shows its pages: the window of the app, or
//! a browser with espcrypt --web.

use super::{App, say};
use crate::i18n::tr;
use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Line {
    pub time: String,
    pub level: &'static str,
    pub text: String,
}

/// Something that the pages may have to show.
#[derive(Clone, Debug)]
pub enum Event {
    Log,
    /// How far a job is; a total of 0 is not known.
    Progress { task: &'static str, done: i64, total: i64, text: String },
    /// Which boards there are, or whether one is open.
    Boards,
    Unlocking,
    /// Passwords and codes on the pages must go: nobody is there.
    Away,
    /// Something needs an open espvault: the chosen one, or this one.
    Unlock { board: String, why: String },
    Searching,
    Vaults,
    Files,
    /// Files were handed in from outside, see App::take_pending.
    Pending,
    OpenVault,
    Receive,
    Mirror,
    /// A backup was made, or none was needed.
    Backup(usize),
    Servers,
    Setup,
    Transfer(crate::server::Transfer),
    TransferFile(crate::server::OpenFile),
    Machines,
    /// Something that is kept the same on two servers, see App::twins.
    Copies,
    MachineSsh { id: String, command: String },
    Checked { done: usize, total: usize },
    Update,
    Go(&'static str),
    Say(String),
    Warn(String),
}

#[derive(Clone, Debug, Default)]
pub struct Files {
    pub title: String,
    /// Where to start.
    pub folder: String,
    /// The name to propose for a new file.
    pub name: String,
    /// Name and pattern, "*.pem;*.crt".
    pub filters: Vec<(String, String)>,
    pub hidden: bool,
    /// The file itself is used or changed, so a copy will not do.
    pub in_place: bool,
    /// The file is read again after the call that asks for it.
    pub later: bool,
}

impl Files {
    pub fn new(title: &str) -> Files {
        Files { title: tr(title).into(), ..Default::default() }
    }

    pub fn named(self, name: impl Into<String>) -> Files {
        Files { name: name.into(), ..self }
    }

    pub fn at(self, folder: impl Into<String>) -> Files {
        Files { folder: folder.into(), ..self }
    }

    pub fn only(mut self, name: &str, pattern: &str) -> Files {
        self.filters.push((tr(name).into(), pattern.into()));
        self
    }

    pub fn in_place(self) -> Files {
        Files { in_place: true, ..self }
    }

    pub fn later(self) -> Files {
        Files { later: true, ..self }
    }
}

const CONNECTED: &str = "espvault connected";

/// The questions wait for their answer: never ask from the thread that draws.
/// None is that nothing was chosen.
pub trait Front: Send + Sync {
    fn emit(&self, e: Event);

    fn open_file(&self, f: Files) -> Result<Option<String>>;
    fn open_files(&self, f: Files) -> Result<Vec<String>>;
    fn open_folder(&self, f: Files) -> Result<Option<String>>;
    fn save_file(&self, f: Files) -> Result<Option<String>>;
    /// Which button was chosen; the last one is the safe one.
    fn ask(&self, title: &str, message: &str, buttons: &[&str]) -> usize;

    fn clipboard(&self) -> Result<String>;
    /// secret: it stays out of the history of the clipboard, and on this computer.
    fn set_clipboard(&self, text: &str, secret: bool) -> Result<()>;

    /// Whether the window is in front of the user.
    fn in_view(&self) -> bool;
    fn show(&self);
    /// Puts the app away while it goes on in the background.
    fn close(&self);
    fn quit(&self);

    /// Why notifications cannot be shown.
    fn notifications(&self) -> Result<()>;
    /// page is where a click on it leads.
    fn notify(&self, title: &str, body: &str, page: &'static str) -> Result<()>;

    /// Shows the screen of a machine that is on this socket, in a window of its own.
    fn screen(&self, _id: &str, _name: &str, _path: &str) -> Result<()> {
        anyhow::bail!("the screen of a machine cannot be shown here")
    }

    /// Goes on with a drag outside the window, while the mouse button is down.
    /// The files are still empty; fetch fills them when they are let go over
    /// another program. False when that did not happen.
    fn drag_out(&self, _files: &[std::path::PathBuf], _fetch: &(dyn Fn() -> Result<()> + Sync)) -> Result<bool> {
        Ok(false)
    }

    /// How long ago somebody used the app from another place than the keyboard
    /// of this computer.
    fn last_used(&self) -> Option<std::time::Duration> {
        None
    }
}

impl App {
    pub fn emit(&self, e: Event) {
        self.front.emit(e);
    }

    pub fn show(&self, page: &'static str) {
        self.front.show();
        if !page.is_empty() {
            self.emit(Event::Go(page));
        }
    }

    pub fn notify(&self, title: &str, body: &str, page: &'static str) {
        match self.front.notify(&tr(title), &tr(body), page) {
            Ok(()) => self.log("debug", format!("Notification shown: {title}")),
            Err(e) => self.log("debug", format!("Notifications unavailable: {e:#}")),
        }
    }

    /// Tells that a board is here, when the user does not see that already.
    pub(super) fn connected(&self, e: &super::Entry) {
        if self.started.elapsed() > std::time::Duration::from_secs(15) && !self.front.in_view() {
            self.notify(CONNECTED, "Click to manage your encrypted vaults.", "dashboard");
        }
        say!(self, "debug", "{} is here", e.label);
    }

    pub fn try_notifications(&self) -> Result<()> {
        self.front.notifications()?;
        self.front.notify(&tr(CONNECTED), &tr("Click to manage your encrypted vaults."), "dashboard")
    }

    pub(super) fn sure(&self, title: &str, message: &str) -> bool {
        self.front.ask(&tr(title), &tr(message), &[&tr("Yes"), &tr("No")]) == 0
    }

    pub(super) fn pick(&self, f: Files) -> Result<String> {
        self.front.open_file(f).context(DIALOG)?.ok_or(Cancelled.into())
    }

    pub(super) fn pick_many(&self, f: Files) -> Result<Vec<String>> {
        let l = self.front.open_files(f).context(DIALOG)?;
        if l.is_empty() { Err(Cancelled.into()) } else { Ok(l) }
    }

    pub(super) fn pick_folder(&self, f: Files) -> Result<String> {
        self.front.open_folder(f).context(DIALOG)?.ok_or(Cancelled.into())
    }

    /// Asks where something goes that is written later.
    pub(super) fn choose_new(&self, f: Files) -> Result<String> {
        self.front.save_file(f).context(DIALOG)?.ok_or(Cancelled.into())
    }

    /// Asks where something goes, and writes it.
    pub(super) fn save_as(&self, f: Files, data: &[u8]) -> Result<String> {
        let path = self.choose_new(f)?;
        crate::util::write_file(path.as_ref(), data)?;
        say!(self, "info", "Saved: {path}");
        Ok(path)
    }

    pub fn copy(&self, text: &str) -> Result<()> {
        self.front.set_clipboard(text, false)
    }

    /// Copies something secret, and takes it off the clipboard again after half a
    /// minute when it is still there.
    pub fn copy_secret(&self, text: &str) -> Result<()> {
        self.front.set_clipboard(text, true)?;
        let text = zeroize::Zeroizing::new(text.to_string());
        self.go(move |a| {
            std::thread::sleep(super::secs(30));
            if a.front.clipboard().is_ok_and(|now| now == *text) {
                let _ = a.front.set_clipboard("", false);
            }
        });
        Ok(())
    }
}

/// The user closed the dialog. Pages say nothing then.
#[derive(Debug, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

const DIALOG: &str = "could not open the file dialog";

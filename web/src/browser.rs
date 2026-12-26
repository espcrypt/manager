//! What the app asks of its window, when that is a browser. Choosing a file is
//! done by the page itself; questions are in the pages, as in the app.

use crate::files::{Files as Copies, token};
use crate::hub::Hub;
use anyhow::{Result, bail};
use espcrypt_core::app::{Event, Files, Front};
use espcrypt_core::util;
use espcrypt_ui::Desk;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const DIALOG: Duration = Duration::from_secs(15 * 60);
const QUESTION: Duration = Duration::from_secs(2 * 60);

#[derive(Default)]
struct Answer {
    paths: Vec<PathBuf>,
    download: bool,
}

struct Dialog {
    kind: &'static str,
    hidden: bool,
    note: Value,
    answer: Sender<Answer>,
}

/// The machine whose screen has to be shown.
pub struct Machine {
    pub name: String,
    pub path: String,
}

pub struct Browser {
    pub hub: Arc<Hub>,
    pub files: Arc<Copies>,
    pub machine: Mutex<Option<Machine>>,
    desk: OnceLock<Desk>,
    dialogs: Mutex<HashMap<String, Dialog>>,
    clipboard: Mutex<String>,
}

/// Why a request of a page is refused, with its number for HTTP.
pub type Refused = (u16, String);

fn refuse<T>(status: u16, text: &str) -> Result<T, Refused> {
    Err((status, text.into()))
}

impl Browser {
    pub fn new(hub: Arc<Hub>) -> Result<Arc<Browser>> {
        let to = hub.clone();
        let files = Copies::new(move |id, name| {
            to.tell_one(json!({ "download": { "id": id, "name": name } }));
        })?;
        Ok(Arc::new(Browser {
            hub,
            files: Arc::new(files),
            machine: Mutex::default(),
            desk: OnceLock::new(),
            dialogs: Mutex::default(),
            clipboard: Mutex::default(),
        }))
    }

    /// Looks after questions that nobody can answer any more.
    pub fn begin(self: &Arc<Self>, desk: Desk) {
        let _ = self.desk.set(desk);
        let me = Arc::downgrade(self);
        std::thread::spawn(move || {
            while let Some(b) = me.upgrade().filter(|b| !b.hub.ended()) {
                if b.hub.left() {
                    b.refuse_all();
                }
                drop(b);
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }

    pub fn refuse_all(&self) {
        self.dialogs.lock().clear();
        if let Some(d) = self.desk.get() {
            d.refuse();
        }
    }

    /// What a page that opens has to show.
    pub fn open(&self) -> Vec<Value> {
        self.dialogs.lock().values().map(|d| d.note.clone()).collect()
    }

    fn choose(&self, kind: &'static str, f: Files) -> Result<Vec<String>> {
        if !self.hub.anybody() {
            bail!("open the page of espcrypt first");
        }
        let copy = !f.in_place && kind != "folder";
        let folder = if f.folder.is_empty() { std::env::home_dir().unwrap_or_default().to_string_lossy().into_owned() } else { f.folder };
        let id = token();
        let note = json!({ "dialog": { "id": id, "kind": kind, "title": f.title, "folder": folder, "name": f.name, "copy": copy } });
        let (answer, answered) = channel();
        self.dialogs.lock().insert(id.clone(), Dialog { kind, hidden: f.hidden, note: note.clone(), answer });
        self.hub.tell(note);
        // An error is that there will be no answer.
        let a = answered.recv_timeout(DIALOG).unwrap_or_default();
        self.dialogs.lock().remove(&id);
        self.hub.tell(json!({ "answered": id }));
        if a.download && copy && kind == "save" {
            return Ok(vec![self.files.save(&f.name)?.to_string_lossy().into_owned()]);
        }
        a.paths.iter().for_each(|p| self.files.chosen(p, f.later));
        Ok(a.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect())
    }

    /// The answer to a dialog.
    pub fn answer(&self, raw: &[u8]) -> Result<(), Refused> {
        let Ok(v) = serde_json::from_slice::<Value>(raw) else { return refuse(400, "invalid request") };
        let all = self.dialogs.lock();
        let Some(d) = v["id"].as_str().and_then(|id| all.get(id)) else { return refuse(410, "this question was already answered") };
        let mut a = Answer { download: v["download"] == true, ..Default::default() };
        for p in v["paths"].as_array().into_iter().flatten().take(if d.kind == "files" { usize::MAX } else { 1 }) {
            match p.as_str().map(PathBuf::from) {
                Some(p) if p.is_absolute() => a.paths.push(p.components().collect()),
                _ => return refuse(400, "choose a file first"),
            }
        }
        let _ = d.answer.send(a);
        Ok(())
    }

    /// Lists a folder of this computer, only while a dialog asks for a file.
    pub fn folder(&self, dialog: &str, path: &str) -> Result<Value, Refused> {
        let Some((only_folders, hidden)) = self.dialogs.lock().get(dialog).map(|d| (d.kind == "folder", d.hidden)) else {
            return refuse(403, "no file is asked for");
        };
        if path.is_empty() && cfg!(windows) {
            let drives = ('A'..='Z').map(|c| format!("{c}:\\")).filter(|d| Path::new(d).exists());
            let all: Vec<Value> = drives.map(|d| json!({ "name": d, "path": d, "folder": true, "size": "" })).collect();
            return Ok(json!({ "path": "", "parent": "", "top": true, "entries": all }));
        }
        let dir = Path::new(if path.is_empty() { "/" } else { path });
        if !dir.is_absolute() {
            return refuse(400, "not a full path");
        }
        // The folder to start in can still have to be made.
        let dir: PathBuf = dir.ancestors().find(|d| d.exists()).unwrap_or(dir).components().collect();
        let list = std::fs::read_dir(&dir).map_err(|e| (404, format!("this folder cannot be opened: {e}")))?;
        let mut all: Vec<(bool, String, u64)> = Vec::new();
        for e in list.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // Follows links.
            let Ok(about) = std::fs::metadata(e.path()) else { continue };
            if (hidden || !name.starts_with('.')) && (about.is_dir() || !only_folders) {
                all.push((!about.is_dir(), name, about.len()));
            }
        }
        all.sort_by_cached_key(|e| (e.0, e.1.to_lowercase()));
        let entries: Vec<Value> = all
            .iter()
            .map(|(file, name, size)| json!({ "name": name, "path": dir.join(name), "folder": !file, "size": if *file { util::size_text(*size as i64) } else { String::new() } }))
            .collect();
        let parent = dir.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let top = parent.is_empty() && !cfg!(windows);
        Ok(json!({ "path": dir, "parent": parent, "top": top, "entries": entries, "separator": std::path::MAIN_SEPARATOR_STR }))
    }

    /// Puts a text on the clipboard of the computer with the browser.
    pub fn copy(&self, text: &str) -> bool {
        let old = std::mem::replace(&mut *self.clipboard.lock(), text.into());
        self.hub.tell_one(json!({ "copy": { "text": text, "old": old } }))
    }
}

impl Front for Browser {
    fn emit(&self, e: Event) {
        let e = match e {
            Event::Say(s) => Event::Say(self.files.tidy(&s)),
            Event::Warn(s) => Event::Warn(self.files.tidy(&s)),
            e => e,
        };
        if let Some(d) = self.desk.get() {
            d.event(e);
        }
    }

    fn open_file(&self, f: Files) -> Result<Option<String>> {
        Ok(self.choose("file", f)?.into_iter().next())
    }

    fn open_files(&self, f: Files) -> Result<Vec<String>> {
        self.choose("files", f)
    }

    fn open_folder(&self, f: Files) -> Result<Option<String>> {
        Ok(self.choose("folder", f)?.into_iter().next())
    }

    fn save_file(&self, f: Files) -> Result<Option<String>> {
        Ok(self.choose("save", f)?.into_iter().next())
    }

    fn ask(&self, title: &str, message: &str, buttons: &[&str]) -> usize {
        let last = buttons.len() - 1;
        let Some(d) = self.desk.get().cloned() else { return last };
        let (end, ended) = channel::<()>();
        let wait = d.clone();
        std::thread::spawn(move || {
            if ended.recv_timeout(QUESTION) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                wait.refuse();
            }
        });
        let yes = d.ask(espcrypt_ui::desk::ask(title, message, buttons[0]).careful(buttons[last]));
        drop(end);
        if yes { 0 } else { last }
    }

    /// A page may not read the one of its computer, so what was put there last
    /// is remembered here.
    fn clipboard(&self) -> Result<String> {
        Ok(self.clipboard.lock().clone())
    }

    fn set_clipboard(&self, text: &str, _: bool) -> Result<()> {
        if !self.copy(text) {
            bail!("open the page of espcrypt first");
        }
        Ok(())
    }

    fn in_view(&self) -> bool {
        self.hub.in_view()
    }

    fn show(&self) {}

    fn close(&self) {}

    fn quit(&self) {}

    fn notifications(&self) -> Result<()> {
        Ok(())
    }

    fn notify(&self, title: &str, body: &str, _: &'static str) -> Result<()> {
        if let Some(d) = self.desk.get() {
            d.toast(&self.files.tidy(&format!("{title}. {body}")));
        }
        Ok(())
    }

    fn screen(&self, _: &str, name: &str, path: &str) -> Result<()> {
        if !self.hub.anybody() {
            bail!("open the page of espcrypt first");
        }
        *self.machine.lock() = Some(Machine { name: name.into(), path: path.into() });
        self.hub.draw_after(Duration::ZERO);
        Ok(())
    }

    fn last_used(&self) -> Option<Duration> {
        Some(self.hub.last_used())
    }
}

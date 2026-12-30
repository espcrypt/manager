//! The files of a vault on a server, or of the SD card in an espvault.

use super::transfers::Transfers;
use crate::desk::{Desk, Topic, ask, clean_text};
use crate::flows::servers::transfer;
use crate::flows::vaults::open_path;
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::{Align2, Event, Id, Key, Modifiers, Rect, ScrollArea, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2};
use espcrypt_core::server::{Entry, LOCAL, TransferRequest, What, card_of};
use espcrypt_core::vault::EXT;
use espcrypt_core::{errors, t};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ROW: f32 = 28.0;
const UP: &str = "..";

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

fn parent(dir: &str) -> String {
    match dir.trim_end_matches('/').rfind('/') {
        None | Some(0) => "/".into(),
        Some(i) => dir[..i].into(),
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
enum By {
    #[default]
    Name,
    Size,
    Changed,
}

/// Names as people order them: 2 before 10.
fn order(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut a, mut b) = (a.chars().flat_map(char::to_lowercase).peekable(), b.chars().flat_map(char::to_lowercase).peekable());
    loop {
        match (a.peek().copied(), b.peek().copied()) {
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let number = |i: &mut dyn Iterator<Item = char>| i.collect::<String>().trim_start_matches('0').to_string();
                let x = number(&mut std::iter::from_fn(|| a.next_if(char::is_ascii_digit)));
                let y = number(&mut std::iter::from_fn(|| b.next_if(char::is_ascii_digit)));
                match x.len().cmp(&y.len()).then_with(|| x.cmp(&y)) {
                    std::cmp::Ordering::Equal => {}
                    o => return o,
                }
            }
            (x, y) if x == y => {
                if x.is_none() {
                    return std::cmp::Ordering::Equal;
                }
                a.next();
                b.next();
            }
            (x, y) => return x.cmp(&y),
        }
    }
}

/// The folder as it was read last.
#[derive(Default)]
struct Folder {
    dir: String,
    list: Arc<Vec<Entry>>,
    error: String,
    loading: bool,
    round: u64,
    /// To choose when it is read, and to give another name.
    choose: Option<(String, bool)>,
    moved: bool,
    /// How much still goes on a card.
    free: Option<i64>,
}

/// What was cut or copied, for every place.
#[derive(Default)]
struct Clip {
    cut: bool,
    place: String,
    paths: Vec<String>,
}

static CLIP: Mutex<Clip> = Mutex::new(Clip { cut: false, place: String::new(), paths: Vec::new() });

struct Rename {
    from: String,
    text: String,
    began: bool,
}

pub struct Browser {
    place: String,
    name: String,
    folder: Arc<Mutex<Folder>>,
    chosen: HashSet<String>,
    anchor: String,
    sort: (By, bool),
    rename: Option<Rename>,
    /// The paths that are being dragged, and the folder under the pointer.
    dragged: Vec<String>,
    over: Option<String>,
    follow: bool,
    /// The transfers that were running, to read the folder again after them.
    running: HashMap<String, bool>,
    command: Option<Instant>,
}

fn load(d: &Desk, place: &str, folder: &Arc<Mutex<Folder>>, to: Option<String>, choose: Option<(String, bool)>) {
    let (place, folder) = (place.to_string(), folder.clone());
    let round = {
        let mut f = folder.lock();
        f.round += 1;
        f.loading = true;
        f.round
    };
    d.flow(move |d| {
        let r = (|| {
            let dir = match to {
                Some(dir) => dir,
                None => d.app.place_home(&place)?,
            };
            let dir = if dir.is_empty() { "/".into() } else { dir };
            anyhow::Ok((d.app.list_folder(&place, &dir), dir))
        })();
        let free = card_of(&place).and_then(|_| d.app.card_space(&place).ok()).map(|s| s.free);
        let mut f = folder.lock();
        if f.round != round {
            return;
        }
        (f.loading, f.free) = (false, free);
        let (dir, r) = match r {
            Ok((l, dir)) => (Some(dir), l),
            Err(e) => (None, Err(e)),
        };
        match r {
            Ok(l) => {
                f.moved = dir.as_ref() != Some(&f.dir);
                f.dir = dir.unwrap_or_default();
                f.list = Arc::new(l);
                f.error.clear();
                f.choose = choose;
            }
            Err(e) => {
                f.error = capital(&clean_text(&errors::text(&e)));
                if f.list.is_empty() {
                    f.dir = dir.unwrap_or_else(|| "/".into());
                }
            }
        }
        d.wake();
    });
}

/// "24 Dec 2026, 14:05" as this language writes it.
fn moment(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    let t = espcrypt_core::time::local(unix);
    format!("{} {:02}:{:02}", date(unix), t.hour(), t.minute())
}

fn items(n: usize) -> String {
    if n == 1 { t!("1 item").into() } else { t!("{0} items", n) }
}

impl Browser {
    pub fn new(place: &str, name: &str) -> Browser {
        Browser {
            place: place.into(),
            name: name.into(),
            folder: Arc::default(),
            chosen: HashSet::new(),
            anchor: String::new(),
            sort: (By::Name, true),
            rename: None,
            dragged: Vec::new(),
            over: None,
            follow: false,
            running: HashMap::new(),
            command: None,
        }
    }

    /// For showing it without a server.
    pub fn put(&mut self, dir: &str, list: Vec<Entry>) {
        let mut f = self.folder.lock();
        (f.dir, f.list, f.round) = (dir.into(), Arc::new(list), 1);
    }

    fn dir(&self) -> String {
        self.folder.lock().dir.clone()
    }

    fn go(&self, d: &Desk, to: String) {
        load(d, &self.place, &self.folder, Some(to), None);
    }

    fn again(&self, d: &Desk) {
        self.go(d, self.dir());
    }

    pub fn dropped(&mut self, d: &Desk, paths: Vec<String>) {
        let dir = self.dir();
        let to = match self.over.as_deref() {
            Some(UP) => parent(&dir),
            Some(name) if name.starts_with('/') => name.into(),
            Some(name) => join(&dir, name),
            None => dir,
        };
        self.upload(d, paths, to);
    }

    fn on_card(&self) -> bool {
        card_of(&self.place).is_some()
    }

    fn send(&self, d: &Desk, r: TransferRequest) {
        d.flow(move |d| {
            transfer(d, r);
        });
    }

    fn upload(&self, d: &Desk, paths: Vec<String>, dir: String) {
        if !paths.is_empty() {
            self.send(d, TransferRequest { kind: What::Copy, from: LOCAL.into(), paths, to: self.place.clone(), dir, ..Default::default() });
        }
    }

    fn choose_upload(&self, d: &Desk, folder: bool) {
        let (place, dir) = (self.place.clone(), self.dir());
        d.flow(move |d| {
            if let Some(paths) = d.run("", |a| a.choose_uploads(folder)).filter(|p| !p.is_empty()) {
                transfer(d, TransferRequest { kind: What::Copy, from: LOCAL.into(), paths, to: place, dir, ..Default::default() });
            }
        });
    }

    fn paths(&self, l: &[&Entry]) -> Vec<String> {
        let dir = self.dir();
        l.iter().map(|e| join(&dir, &e.name)).collect()
    }

    fn download(&self, d: &Desk, l: &[&Entry]) {
        let (place, paths) = (self.place.clone(), self.paths(l));
        if paths.is_empty() {
            return;
        }
        d.flow(move |d| {
            if let Some(dir) = d.run("", |a| a.choose_download_folder()) {
                transfer(d, TransferRequest { kind: What::Copy, from: place, paths, to: LOCAL.into(), dir, ..Default::default() });
            }
        });
    }

    /// Into a vault that is open on this computer.
    fn to_vault(&self, d: &Desk, l: &[&Entry]) {
        let (from, paths) = (self.place.clone(), self.paths(l));
        let what = match l {
            [] => return,
            [one] => one.name.clone(),
            _ => items(l.len()),
        };
        d.flow(move |d| {
            let mut open = d.app.open_vaults();
            if open.is_empty() {
                return d.toast(t!("Open a vault on this computer first. Then these files can go into it."));
            }
            let mut at = 0;
            if open.len() > 1 {
                let all = open.iter().enumerate().map(|(i, v)| (i.to_string(), format!("{} · {}", v.0, v.1))).collect();
                let Some(chosen) = d.choose(&t!("Put {0} in a vault", what), all, t!("These vaults are open on this computer."), t!("Continue")) else { return };
                at = chosen.parse().unwrap_or(0);
            }
            let (name, dir) = open.swap_remove(at);
            let ways = [("copy", t!("Copy: the original stays on the SD card")), ("move", t!("Move: the original is removed from the SD card"))];
            let about = t!("The copy is read again and compared with what came from the SD card. Only when it is the same does moving remove the original.");
            let how = d.choose(&t!("Put {0} in {1}", what, name), ways.map(|(k, n)| (k.into(), n.into())).to_vec(), about, t!("Continue"));
            let kind = match how.as_deref() {
                Some("move") => What::Move,
                Some(_) => What::Copy,
                None => return,
            };
            transfer(d, TransferRequest { kind, from, paths, to: LOCAL.into(), dir, ..Default::default() });
        });
    }

    fn remove(&self, d: &Desk, l: &[&Entry]) {
        let (place, paths, dir) = (self.place.clone(), self.paths(l), self.dir());
        let what = match l {
            [] => return,
            [one] => one.name.clone(),
            _ => items(l.len()),
        };
        let why = if self.on_card() {
            t!("It is deleted from the SD card for good. Folders are deleted with everything in them.")
        } else {
            t!("It is deleted from the server for good. Folders are deleted with everything in them.")
        };
        d.flow(move |d| {
            if d.ask(ask(t!("Delete {0}?", what), why, t!("Delete")).danger()) {
                transfer(d, TransferRequest { kind: What::Delete, from: place.clone(), paths, to: place, dir, ..Default::default() });
            }
        });
    }

    fn copy(&self, d: &Desk, l: &[&Entry], cut: bool) {
        let what = match l {
            [] => return,
            [one] => one.name.clone(),
            _ => items(l.len()),
        };
        *CLIP.lock() = Clip { cut, place: self.place.clone(), paths: self.paths(l) };
        let key = format!("{}V", crate::frame::command_key());
        d.toast(&if cut { t!("{0} cut. Paste with {1}.", what, key) } else { t!("{0} copied. Paste with {1}.", what, key) });
    }

    fn paste(&self, d: &Desk) {
        let (place, dir) = (self.place.clone(), self.dir());
        d.flow(move |d| {
            let (cut, from, paths) = {
                let c = CLIP.lock();
                (c.cut, c.place.clone(), c.paths.clone())
            };
            if !paths.is_empty() {
                let kind = if cut { What::Move } else { What::Copy };
                if transfer(d, TransferRequest { kind, from, paths, to: place, dir, ..Default::default() }) && cut {
                    *CLIP.lock() = Clip::default();
                }
                return;
            }
            let files = d.app.clipboard_files();
            if files.is_empty() {
                d.toast(t!("Nothing to paste. Copy files here or in your file manager first."));
            } else {
                transfer(d, TransferRequest { kind: What::Copy, from: LOCAL.into(), paths: files, to: place, dir, ..Default::default() });
            }
        });
    }

    fn open(&self, d: &Desk, e: &Entry) {
        let path = join(&self.dir(), &e.name);
        if e.dir {
            return self.go(d, path);
        }
        // From a slow card there is no working copy that is saved back.
        if self.on_card() && e.name.to_lowercase().ends_with(EXT) {
            let path = format!("{}:{path}", self.place);
            return d.flow(move |d| open_path(d, &path));
        }
        if self.on_card() {
            return self.download(d, &[e]);
        }
        let (place, name) = (self.place.clone(), e.name.clone());
        d.flow(move |d| {
            let _busy = d.busy("server file");
            if d.run("", |a| a.open_server_file(&place, &path)).is_some() {
                d.toast(&t!("{0} is open. Changes go back to the server when you save.", name));
                d.turn(Topic::Transfers);
            }
        });
    }

    fn new_folder(&self, d: &Desk, list: &[Entry]) {
        let there = |n: &str| list.iter().any(|e| e.name == n);
        let mut name = t!("New folder").to_string();
        let mut i = 2;
        while there(&name) {
            name = t!("New folder {0}", i);
            i += 1;
        }
        let (place, folder, dir) = (self.place.clone(), self.folder.clone(), self.dir());
        d.flow(move |d| {
            if let Some(name) = d.run("", |a| a.make_folder(&place, &dir, &name)) {
                load(d, &place, &folder, Some(dir), Some((name, true)));
            }
        });
    }

    fn end_rename(&mut self, d: &Desk, list: &[Entry], keep: bool) {
        let Some(r) = self.rename.take() else { return };
        let name = r.text.trim().to_string();
        if !keep || name.is_empty() || name == r.from {
            return;
        }
        if list.iter().any(|e| e.name == name) {
            return d.warn(&t!("{0} is here already", name));
        }
        let (place, folder, dir) = (self.place.clone(), self.folder.clone(), self.dir());
        d.flow(move |d| {
            if let Some(name) = d.run("", |a| a.rename_entry(&place, &join(&dir, &r.from), &name)) {
                load(d, &place, &folder, Some(dir), Some((name, false)));
            }
        });
    }

    fn begin_rename(&mut self, l: &[&Entry]) {
        if let [one] = l {
            self.rename = Some(Rename { from: one.name.clone(), text: one.name.clone(), began: false });
        }
    }

    fn pick(&mut self, m: Modifiers, l: &[&Entry], name: &str) {
        if m.shift && !self.anchor.is_empty() {
            let at = |n: &str| l.iter().position(|e| e.name == n);
            if let (Some(a), Some(b)) = (at(&self.anchor), at(name)) {
                if !m.command {
                    self.chosen.clear();
                }
                self.chosen.extend(l[a.min(b)..=a.max(b)].iter().map(|e| e.name.clone()));
                return;
            }
        }
        if m.command {
            if !self.chosen.remove(name) {
                self.chosen.insert(name.into());
            }
        } else {
            self.chosen = HashSet::from([name.to_string()]);
        }
        self.anchor = name.into();
    }

    fn step(&mut self, l: &[&Entry], by: isize, extend: bool) {
        if l.is_empty() {
            return;
        }
        let last = l.iter().position(|e| e.name == self.anchor && self.chosen.contains(&e.name)).map_or(if by > 0 { -1 } else { l.len() as isize }, |i| i as isize);
        let next = &l[last.saturating_add(by).clamp(0, l.len() as isize - 1) as usize].name;
        if !extend {
            self.chosen.clear();
        }
        self.chosen.insert(next.clone());
        self.anchor.clone_from(next);
        self.follow = true;
    }

    /// The keys that a file manager has too. Gives whether to go back.
    fn keys(&mut self, ui: &Ui, d: &Desk, l: &[&Entry], all: &[Entry]) -> bool {
        let ctx = ui.ctx();
        if self.rename.is_some() || sheet_open(ctx) || ctx.any_popup_open() || ctx.memory(|m| m.focused().is_some()) || d.see(|s| !s.questions.is_empty() || s.unlock.is_some() || s.sheet.is_some()) {
            return false;
        }
        let mac = cfg!(target_os = "macos");
        let chosen: Vec<&Entry> = l.iter().copied().filter(|e| self.chosen.contains(&e.name)).collect();
        let events = ui.input(|i| i.events.clone());
        let now = Instant::now();
        if ui.input(|i| i.modifiers.command) {
            self.command = Some(now);
        }
        for e in events {
            match e {
                Event::Copy => self.copy(d, &chosen, false),
                Event::Cut => self.copy(d, &chosen, true),
                Event::Paste(_) => {
                    self.command = None;
                    self.paste(d);
                }
                // Files that were copied are no text, and then there is only
                // the key that goes up again.
                Event::Key { key: Key::V, pressed: false, .. } if self.command.is_some_and(|t| now - t < Duration::from_millis(400)) => {
                    self.command = None;
                    self.paste(d);
                }
                Event::Key { key, pressed: true, modifiers: m, .. } => match key {
                    Key::A if m.command => self.chosen = l.iter().map(|e| e.name.clone()).collect(),
                    Key::N if m.command && m.shift => self.new_folder(d, all),
                    Key::R if m.command => self.again(d),
                    Key::F5 => self.again(d),
                    Key::D if m.command && !mac => self.download(d, &chosen),
                    Key::Backspace if mac && m.command => self.remove(d, &chosen),
                    Key::Delete if !mac => self.remove(d, &chosen),
                    Key::Enter if mac && !m.command => self.begin_rename(&chosen),
                    Key::F2 if !mac => self.begin_rename(&chosen),
                    Key::O | Key::ArrowDown if mac && m.command => {
                        if let [one] = chosen[..] {
                            self.open(d, one);
                        }
                    }
                    Key::Enter if !mac => {
                        if let [one] = chosen[..] {
                            self.open(d, one);
                        }
                    }
                    Key::ArrowUp if if mac { m.command } else { m.alt } => self.go(d, parent(&self.dir())),
                    Key::Backspace if !mac => self.go(d, parent(&self.dir())),
                    Key::ArrowDown => self.step(l, 1, m.shift),
                    Key::ArrowUp => self.step(l, -1, m.shift),
                    Key::Home => self.step(l, isize::MIN / 2, m.shift),
                    Key::End => self.step(l, isize::MAX / 2, m.shift),
                    Key::PageDown => self.step(l, 10, m.shift),
                    Key::PageUp => self.step(l, -10, m.shift),
                    Key::Escape => {
                        ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape));
                        if self.chosen.is_empty() {
                            return true;
                        }
                        self.chosen.clear();
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        false
    }

    /// Reads the folder again when something was copied to it or from it.
    fn after_transfers(&mut self, d: &Desk, t: &Transfers) {
        let mut again = false;
        for t in t.list.now().iter().flat_map(|l| l.iter()) {
            let runs = t.state == espcrypt_core::server::TransferState::Running;
            let was = self.running.insert(t.id.clone(), runs);
            again |= !runs && was != Some(false) && (t.to == self.place || t.from == self.place);
        }
        if again {
            self.again(d);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk, transfers: &mut Transfers) -> bool {
        if self.folder.lock().round == 0 {
            load(d, &self.place, &self.folder, None, None);
        }
        self.after_transfers(d, transfers);
        let (dir, all, error, loading, free) = {
            let mut f = self.folder.lock();
            if std::mem::take(&mut f.moved) {
                self.chosen.clear();
                self.anchor.clear();
            }
            if let Some((name, again)) = f.choose.take() {
                self.chosen = HashSet::from([name.clone()]);
                self.anchor.clone_from(&name);
                self.follow = true;
                if again {
                    self.rename = Some(Rename { from: name.clone(), text: name, began: false });
                }
            }
            self.chosen.retain(|n| f.list.iter().any(|e| e.name == *n));
            (f.dir.clone(), f.list.clone(), f.error.clone(), f.loading, f.free)
        };
        let mut l: Vec<&Entry> = all.iter().collect();
        l.sort_by(|a, b| {
            let o = match self.sort.0 {
                By::Name => order(&a.name, &b.name),
                By::Size => a.size.cmp(&b.size),
                By::Changed => a.modified.cmp(&b.modified),
            }
            .then_with(|| order(&a.name, &b.name));
            b.dir.cmp(&a.dir).then(if self.sort.1 { o } else { o.reverse() })
        });
        let chosen: Vec<&Entry> = l.iter().copied().filter(|e| self.chosen.contains(&e.name)).collect();
        let mut back = self.keys(ui, d, &l, &all);

        let name = self.name.clone();
        back |= back_head(ui, &name, loading || d.is_busy("server file"), |ui| {
            let some = !chosen.is_empty();
            let mac = cfg!(target_os = "macos");
            if icon_button(icon::TRASH, t!("Delete")).look(Look::Quiet).on(some).show(ui) {
                self.remove(d, &chosen);
            }
            if icon_button(icon::EDIT, t!("Rename ({0})", if mac { "Return" } else { "F2" })).look(Look::Quiet).on(chosen.len() == 1).show(ui) {
                self.begin_rename(&chosen);
            }
            if icon_button(icon::DOWNLOAD, t!("Download the selection")).look(Look::Quiet).on(some).show(ui) {
                self.download(d, &chosen);
            }
            if self.on_card() && icon_button(icon::LOCK, t!("Put in a vault")).look(Look::Quiet).on(some).show(ui) {
                self.to_vault(d, &chosen);
            }
            if icon_button(icon::REFRESH, t!("Refresh")).look(Look::Quiet).show(ui) {
                self.again(d);
            }
            if icon_button(icon::FOLDER, t!("Upload a folder")).show(ui) {
                self.choose_upload(d, true);
            }
            if button(t!("Upload")).icon(icon::UPLOAD).show(ui) {
                self.choose_upload(d, false);
            }
            if icon_button(icon::PLUS, t!("New folder ({0})", if mac { "⇧⌘N" } else { "Ctrl+Shift+N" })).show(ui) {
                self.new_folder(d, &all);
            }
        });

        // The files that go to and from it stay in sight.
        let below = if transfers.list.now().is_some_and(|l| !l.is_empty()) || transfers.files.now().is_some_and(|l| !l.is_empty()) { 190.0 } else { 0.0 };
        let area = ui.available_rect_before_wrap();
        let card = Rect::from_min_max(area.min + vec2(24.0, 4.0), area.max - vec2(24.0, 20.0 + below));
        ui.painter().rect(card, 12.0, SURFACE, Stroke::new(1.0, LINE), StrokeKind::Inside);
        let mut inside = ui.new_child(egui::UiBuilder::new().id_salt("files").max_rect(card.shrink(1.0)));
        inside.spacing_mut().item_spacing = Vec2::ZERO;
        inside.shrink_clip_rect(card);
        self.table(&mut inside, d, &dir, &l, &chosen, &all, &error, loading, free);
        ui.advance_cursor_after_rect(card);
        if below > 0.0 {
            body(ui, "transfers", |ui| transfers.show(ui, d));
        } else {
            // Read in the background, to know when one begins.
            let mut unseen = ui.new_child(egui::UiBuilder::new().id_salt("unseen").max_rect(Rect::from_min_size(card.left_bottom(), vec2(card.width(), 1.0))).invisible());
            transfers.show(&mut unseen, d);
        }
        back
    }

    #[allow(clippy::too_many_arguments)]
    fn table(&mut self, ui: &mut Ui, d: &Desk, dir: &str, l: &[&Entry], chosen: &[&Entry], all: &[Entry], error: &str, loading: bool, free: Option<i64>) {
        let wide = ui.available_width();
        let mut over = None;
        let pointer = ui.input(|i| i.pointer.latest_pos());
        let under = |r: Rect| pointer.is_some_and(|p| r.contains(p));

        // The folders above this one.
        let (line, _) = ui.allocate_exact_size(vec2(wide, 36.0), Sense::hover());
        let mut crumbs = ui.new_child(egui::UiBuilder::new().id_salt("crumbs").max_rect(line.shrink2(vec2(10.0, 0.0))).layout(egui::Layout::left_to_right(egui::Align::Center)));
        ScrollArea::horizontal().id_salt("crumbs").stick_to_right(true).scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden).show(&mut crumbs, |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let mut at = String::from("/");
            let mut parts = vec![("/".to_string(), at.clone())];
            for p in dir.split('/').filter(|p| !p.is_empty()) {
                at = join(&at, p);
                parts.push((p.into(), at.clone()));
            }
            let last = parts.len() - 1;
            for (i, (name, path)) in parts.into_iter().enumerate() {
                let w = words(&name).size(12.5).color(if i == last { INK } else { MUTE }).one();
                let size = vec2(w.width(ui).ceil() + 12.0, 24.0);
                let (rect, r) = ui.allocate_exact_size(size, Sense::click());
                let target = !self.dragged.is_empty() && under(rect) && path != dir;
                if target {
                    over = Some(path.clone());
                }
                if r.hovered() || target {
                    ui.painter().rect_filled(rect, 5.0, if target { part(ACCENT, 20) } else { white(0x0d) });
                }
                w.paint(ui, rect.shrink2(vec2(6.0, 0.0)));
                if r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    self.go(d, path);
                }
                if i > 0 && i < last {
                    words("/").size(12.5).color(FAINT).show(ui);
                }
            }
        });
        ui.painter().hline(line.x_range(), line.bottom(), Stroke::new(1.0, LINE));

        let (size_wide, date_wide) = (92.0, 142.0);
        let columns = |r: Rect| {
            let date = Rect::from_min_max(pos2(r.right() - 14.0 - date_wide, r.top()), pos2(r.right() - 14.0, r.bottom()));
            let size = Rect::from_min_max(pos2(date.left() - size_wide, r.top()), pos2(date.left() - 8.0, r.bottom()));
            let name = Rect::from_min_max(pos2(r.left() + 14.0, r.top()), pos2(size.left() - 8.0, r.bottom()));
            (name, size, date)
        };
        let right = |ui: &Ui, r: Rect, w: Words| {
            let wide = w.width(ui).ceil().min(r.width());
            w.paint(ui, r.with_min_x(r.right() - wide));
        };
        let (names, _) = ui.allocate_exact_size(vec2(wide, 26.0), Sense::hover());
        let (a, b, c) = columns(names);
        for (rect, by, text) in [(a, By::Name, t!("Name")), (b, By::Size, t!("Size")), (c, By::Changed, t!("Changed"))] {
            let r = ui.interact(rect, ui.scope_id().with(("sort", text)), Sense::click());
            let on = self.sort.0 == by;
            let arrow = if !on { "" } else if self.sort.1 { " ↑" } else { " ↓" };
            let w = words(format!("{text}{arrow}")).size(11.5).color(if r.hovered() { INK } else { MUTE }).one();
            if by == By::Name {
                w.paint(ui, rect);
            } else {
                right(ui, rect, w);
            }
            if r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                self.sort = (by, !on || !self.sort.1);
            }
        }
        ui.painter().hline(names.x_range(), names.bottom(), Stroke::new(1.0, LINE));

        let foot = 30.0;
        let room = ui.available_rect_before_wrap();
        let list = room.with_max_y(room.bottom() - foot);
        let empty_space = ui.interact(list, ui.scope_id().with("space"), Sense::click());
        if empty_space.clicked() {
            self.chosen.clear();
            ui.memory_mut(|m| m.stop_text_input());
        }
        let mut inner = ui.new_child(egui::UiBuilder::new().id_salt("list").max_rect(list));
        inner.shrink_clip_rect(list);
        if !error.is_empty() {
            let pad = egui::Frame::new().inner_margin(14);
            if pad.show(&mut inner, |ui| failed(ui, error)).inner {
                self.again(d);
            }
        }
        let up = dir != "/" && error.is_empty();
        let rows = l.len() + usize::from(up);
        let mut act: Option<(usize, bool)> = None;
        let mut finish = None;
        let area = ScrollArea::vertical().id_salt(("rows", dir)).auto_shrink(false);
        area.show_viewport(&mut inner, |ui, view| {
            ui.set_height(rows as f32 * ROW + 6.0);
            let top = ui.min_rect().top() + 3.0;
            let left = ui.min_rect().left();
            let rect = |i: usize| Rect::from_min_size(pos2(left, top + i as f32 * ROW), vec2(wide, ROW));
            if std::mem::take(&mut self.follow) {
                if let Some(i) = l.iter().position(|e| e.name == self.anchor) {
                    ui.scroll_to_rect(rect(i + usize::from(up)), None);
                }
            }
            let first = (view.top() / ROW).floor().max(0.0) as usize;
            let last = ((view.bottom() / ROW).ceil() as usize + 1).min(rows);
            let clip = CLIP.lock();
            for i in first..last {
                let at = rect(i);
                let e = if up { i.checked_sub(1).map(|i| l[i]) } else { Some(l[i]) };
                let name = e.map_or(UP, |e| &e.name);
                let id = ui.scope_id().with(("file", name));
                let on = e.is_some() && self.chosen.contains(name);
                let still = self.rename.as_ref().is_none_or(|r| r.from != name);
                let r = ui.interact(at, id, if still { Sense::click_and_drag() } else { Sense::hover() });
                let folder = e.is_none_or(|e| e.dir);
                let target = folder && !self.dragged.is_empty() && under(at) && !self.dragged.contains(&join(dir, name));
                let box_ = at.shrink2(vec2(5.0, 1.0));
                if target {
                    over = Some(name.to_string());
                    ui.painter().rect(box_, 6.0, part(ACCENT, 15), Stroke::new(1.0, ACCENT), StrokeKind::Inside);
                } else if on {
                    ui.painter().rect_filled(box_, 6.0, part(ACCENT, 16));
                } else if r.hovered() {
                    ui.painter().rect_filled(box_, 6.0, white(0x0a));
                }
                let faded = clip.cut && clip.place == self.place && clip.paths.contains(&join(dir, name));
                let fade = |c: egui::Color32| if faded { part(c, 50) } else { c };
                let (names, size, date) = columns(at);
                let mark = Rect::from_center_size(pos2(names.left() + 8.0, at.center().y), Vec2::splat(15.0));
                let text = names.with_min_x(names.left() + 24.0);
                let Some(e) = e else {
                    icon::BACK.paint(ui, mark, MUTE);
                    words(UP).color(MUTE).one().paint(ui, text);
                    if r.double_clicked() {
                        act = Some((i, true));
                    }
                    continue;
                };
                if e.dir { icon::FOLDER } else { icon::FILE }.paint(ui, mark, fade(if e.dir { ACCENT } else { MUTE }));
                if let Some(r) = self.rename.as_mut().filter(|r| r.from == e.name) {
                    let id = Id::unique(("rename", &r.from));
                    let mut child = ui.new_child(egui::UiBuilder::new().id_salt("rename").max_rect(text.expand2(vec2(8.0, -1.0))));
                    let edit = egui::TextEdit::singleline(&mut r.text).id(id).font(Face::Regular.at(13.0)).text_color(INK).margin(egui::Margin::symmetric(8, 0)).align(Align2([egui::Align::Min, egui::Align::Center])).background_color(FIELD);
                    let edit = child.add_sized(text.expand2(vec2(8.0, -1.0)).size(), edit);
                    if !std::mem::replace(&mut r.began, true) {
                        edit.request_focus();
                        let dot = r.text.rfind('.').filter(|i| *i > 0 && !e.dir);
                        let end = dot.map_or(r.text.chars().count(), |i| r.text[..i].chars().count());
                        let mut state = egui::TextEdit::load_state(ui.ctx(), id).unwrap_or_default();
                        state.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(0), egui::text::CCursor::new(end))));
                        state.store(ui.ctx(), id);
                    } else if edit.lost_focus() {
                        finish = Some(!ui.input(|i| i.key_pressed(Key::Escape)));
                    }
                } else {
                    let mut beside = 0.0;
                    if e.link || e.protected {
                        beside = 44.0;
                    }
                    let g = words(&e.name).color(fade(if on { INK } else { TEXT })).one().paint(ui, text.with_max_x(text.right() - beside));
                    let end = text.left() + g.size().x + 8.0;
                    if e.link {
                        words(t!("link")).size(11.5).color(FAINT).one().paint(ui, text.with_min_x(end));
                    }
                    if e.protected {
                        icon::LOCK.paint(ui, Rect::from_center_size(pos2(end + if e.link { 34.0 } else { 6.0 }, at.center().y), Vec2::splat(12.0)), FAINT);
                    }
                }
                if !e.dir {
                    right(ui, size, words(bytes(e.size)).size(12.0).color(fade(MUTE)).one());
                }
                right(ui, date, words(moment(e.modified)).size(12.0).color(fade(MUTE)).one());
                if r.double_clicked() {
                    act = Some((i, true));
                } else if r.clicked() {
                    act = Some((i, false));
                }
                if r.drag_started() && !e.protected {
                    if !on {
                        self.chosen = HashSet::from([e.name.clone()]);
                        self.anchor.clone_from(&e.name);
                    }
                    self.dragged = l.iter().filter(|e| self.chosen.contains(&e.name)).map(|e| join(dir, &e.name)).collect();
                }
            }
            if !loading && error.is_empty() && l.is_empty() {
                let at = Rect::from_min_size(pos2(left, top + rows as f32 * ROW), vec2(wide, 90.0));
                let text = t!("Empty folder. Drop files here, or paste them with {0}V.", crate::frame::command_key());
                words(text).size(12.5).color(MUTE).center().one().paint(ui, at);
            }
        });
        if let Some(keep) = finish {
            self.end_rename(d, all, keep);
        }
        if let Some((i, open)) = act {
            let e = if up { i.checked_sub(1).map(|i| l[i]) } else { Some(l[i]) };
            match e {
                None => self.go(d, parent(dir)),
                Some(e) if open => self.open(d, e),
                Some(e) => {
                    let m = ui.input(|i| i.modifiers);
                    self.pick(m, l, &e.name);
                }
            }
        }
        self.drop_here(ui, d, dir, over);

        let bottom = Rect::from_min_max(pos2(room.left(), list.bottom()), room.max);
        ui.painter().hline(bottom.x_range(), bottom.top(), Stroke::new(1.0, LINE));
        let mut text = if chosen.is_empty() { items(l.len()) } else { t!("{0} of {1} selected", chosen.len(), l.len()) };
        let size: i64 = chosen.iter().filter(|e| !e.dir).map(|e| e.size).sum();
        if chosen.iter().any(|e| !e.dir) {
            text += &format!(" · {}", bytes(size));
        }
        if let Some(free) = free {
            text += &format!(" · {}", t!("{0} free", bytes(free)));
        }
        let inner = bottom.shrink2(vec2(14.0, 0.0));
        let g = words(text).size(11.5).color(MUTE).one().paint(ui, inner);
        let tips = words(tips()).size(11.5).color(FAINT).one();
        let free = inner.with_min_x(inner.left() + g.size().x + 24.0);
        let wide = tips.width(ui).ceil().min(free.width());
        tips.paint(ui, free.with_min_x(free.right() - wide));
    }

    /// Something that was dragged is let go.
    fn drop_here(&mut self, ui: &Ui, d: &Desk, dir: &str, over: Option<String>) {
        self.over = over;
        if self.dragged.is_empty() {
            return;
        }
        let (down, copy, at) = ui.input(|i| (i.pointer.any_down(), if cfg!(target_os = "macos") { i.modifiers.alt } else { i.modifiers.command }, i.pointer.latest_pos()));
        if ui.input(|i| i.key_pressed(Key::Escape)) {
            self.dragged.clear();
        } else if down {
            // Outside the window the system goes on with it.
            if cfg!(windows) && !d.web && at.is_some_and(|p| !ui.ctx().content_rect().contains(p)) {
                let (place, paths) = (self.place.clone(), std::mem::take(&mut self.dragged));
                let folder = self.folder.clone();
                d.flow(move |d| {
                    let l: Vec<(String, bool)> = {
                        let f = folder.lock();
                        let is = |p: &str| f.list.iter().any(|e| e.dir && p.rsplit('/').next() == Some(&*e.name));
                        paths.into_iter().map(|p| (is(&p), p)).map(|(dir, p)| (p, dir)).collect()
                    };
                    d.run("", |a| a.drag_out(&place, &l));
                });
                return;
            }
            if let Some(at) = at {
                let text = match &self.dragged[..] {
                    [one] => one.rsplit('/').next().unwrap_or(one).to_string(),
                    all => items(all.len()),
                };
                let w = words(text).size(12.5).color(INK).one();
                let size = vec2(w.width(ui).ceil().min(260.0) + 20.0, 28.0);
                let p = ui.ctx().layer_painter(egui::LayerId::new(egui::Order::Tooltip, Id::unique("dragged")));
                let rect = Rect::from_min_size(at + vec2(14.0, 10.0), size);
                p.rect(rect, 7.0, MENU, Stroke::new(1.0, EDGE), StrokeKind::Inside);
                p.galley(rect.min + vec2(10.0, 5.0), w.galley(ui, 260.0), INK);
                ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
            }
        } else {
            let paths = std::mem::take(&mut self.dragged);
            let to = match self.over.as_deref() {
                None => return,
                Some(UP) => parent(dir),
                Some(path) if path.starts_with('/') => path.into(),
                Some(name) => join(dir, name),
            };
            let paths: Vec<String> = paths.into_iter().filter(|p| *p != to && parent(p) != to).collect();
            if !paths.is_empty() {
                let kind = if copy { What::Copy } else { What::Move };
                self.send(d, TransferRequest { kind, from: self.place.clone(), paths, to: self.place.clone(), dir: to, ..Default::default() });
            }
        }
    }
}

fn tips() -> String {
    if cfg!(target_os = "macos") {
        t!("⌘A all · ⌘C copy · ⌘X cut · ⌘V paste · Return rename · ⌘⌫ delete · ⌘↓ open · ⌘↑ up").into()
    } else {
        t!("Ctrl+A all · Ctrl+C copy · Ctrl+X cut · Ctrl+V paste · F2 rename · Enter open · Alt+↑ up").into()
    }
}

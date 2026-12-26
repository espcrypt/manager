//! Putting a backup back on a board: its passphrase, what goes on the board, and
//! then everything on the board is replaced. The backup is opened here in the
//! app. A board with less room or memory (an ESP32-C3) only takes what fits.

use crate::desk::{Desk, Work};
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::{Outline, RestoreChoice};
use espcrypt_core::backup::{Budget, Entry, Kind};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;

pub struct Restore {
    board: String,
    name: String,
    file: Outline,
    budget: Option<Budget>,
    pass: String,
    /// What is in it, when it is open.
    pub entries: Option<Vec<Entry>>,
    chosen: Vec<usize>,
    passkeys: bool,
    slots: bool,
    own: String,
    again: String,
    typed: String,
    opening: Work<Vec<Entry>>,
    /// That of a board without a passphrase opens by itself.
    tried: bool,
    putting: Work<String>,
    error: String,
}

/// The header, the tag and the brackets around the entries.
const AROUND: usize = 32 + 16 + 1;

fn kind(k: Kind) -> &'static str {
    match k {
        Kind::Keyfile => t!("Keyfile"),
        Kind::Ssh => t!("SSH key"),
        Kind::Slot => t!("Slot (old)"),
        Kind::Key => t!("Static key"),
        Kind::Server => t!("Server"),
        Kind::Files => t!("Key for files"),
        Kind::Other => t!("Entry"),
    }
}

impl Restore {
    pub fn new(board: &str, name: &str, file: Outline, budget: Option<Budget>) -> Restore {
        Restore {
            board: board.into(),
            name: name.into(),
            passkeys: file.passkeys,
            slots: file.slots > 0,
            file,
            budget,
            pass: String::new(),
            entries: None,
            chosen: Vec::new(),
            own: String::new(),
            again: String::new(),
            typed: String::new(),
            opening: Work::default(),
            tried: false,
            putting: Work::default(),
            error: String::new(),
        }
    }

    fn size(&self, chosen: &[usize]) -> usize {
        let all = self.entries.as_deref().unwrap_or_default();
        if !all.is_empty() && chosen.len() == all.len() {
            return self.file.bytes;
        }
        AROUND + all.iter().filter(|e| chosen.contains(&e.index)).map(|e| e.bytes).sum::<usize>()
    }

    fn fits(&self, chosen: &[usize], e: &Entry) -> bool {
        let Some(b) = &self.budget else { return true };
        let more: Vec<usize> = chosen.iter().copied().chain([e.index]).collect();
        chosen.len() < b.max_entries && self.size(&more) as i64 <= b.bytes
    }

    /// Everything that fits is chosen first, in order.
    pub fn opened(&mut self, list: Vec<Entry>) {
        self.entries = Some(list.clone());
        let mut chosen = Vec::new();
        for e in &list {
            if self.fits(&chosen, e) {
                chosen.push(e.index);
            }
        }
        self.chosen = chosen;
        self.pass.clear();
        self.error.clear();
    }

    fn open(&mut self, d: &Desk) {
        if !self.pass.is_empty() {
            let pass = self.pass.clone();
            self.error.clear();
            self.opening.start(d, "", move |a| a.decrypt_backup(&pass));
        }
    }

    /// The board keeps its own passphrase; one without gets a new one.
    fn good_pass(&self) -> bool {
        let b = self.budget.as_ref();
        b.is_some_and(|b| b.no_pass) || (4..=64).contains(&self.own.len()) && (b.is_none_or(|b| b.has_pass) || self.own == self.again)
    }

    fn ready(&self) -> bool {
        !self.chosen.is_empty() && self.good_pass() && self.typed.trim().eq_ignore_ascii_case("restore")
    }

    fn put_back(&mut self, d: &Desk) {
        if !self.ready() {
            return;
        }
        let choice = RestoreChoice { board: self.board.clone(), entries: self.chosen.clone(), passkeys: self.passkeys, slots: self.slots, passphrase: self.own.clone() };
        self.error.clear();
        self.putting.start(d, "Restore", move |a| a.restore(&choice));
    }

    fn list(&mut self, ui: &mut Ui) {
        let all = self.entries.clone().unwrap_or_default();
        let used = bytes(self.size(&self.chosen) as i64);
        let (n, of) = (self.chosen.len(), all.len());
        hint(match &self.budget {
            Some(b) => t!("{0} of {1} chosen · {2} of {3}", n, of, used, bytes(b.bytes)),
            None => t!("{0} of {1} chosen · {2}", n, of, used),
        })
        .show(ui);
        let busy = self.putting.busy();
        sheet_list(ui, "entries", 190.0, |g| {
            for e in &all {
                let on = self.chosen.contains(&e.index);
                let can = !busy && (on || self.fits(&self.chosen, e));
                let row = Row::new(&e.label).tick(on).sub(format!("{} · {}", kind(e.kind), bytes(e.bytes as i64)));
                if g.line(row.press(can).plain().on(can)) {
                    if on {
                        self.chosen.retain(|i| *i != e.index);
                    } else {
                        self.chosen.push(e.index);
                        self.chosen.sort_unstable();
                    }
                }
            }
        });
        let (takes_passkeys, takes_slots) = self.budget.as_ref().map_or((false, false), |b| (b.passkeys, b.slots));
        if self.file.passkeys {
            ui.add_enabled_ui(takes_passkeys && !busy, |ui| {
                check(ui, &mut self.passkeys, if takes_passkeys { t!("Passkeys") } else { t!("Passkeys (need an S3)") });
            });
        }
        if self.file.slots > 0 {
            let n = self.file.slots;
            let name = if takes_slots { t!("Codes and passwords ({0})", n) } else { t!("Codes and passwords ({0}, need an S3)", n) };
            ui.add_enabled_ui(takes_slots && !busy, |ui| check(ui, &mut self.slots, &name));
        }
    }
}

impl Pane for Restore {
    fn title(&self) -> String {
        t!("Restore to {0}", self.name)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        if !std::mem::replace(&mut self.tried, true) {
            self.opening.start(d, "", |a| Ok(a.decrypt_backup("").unwrap_or_default()));
        }
        match self.opening.take() {
            Some(Ok(l)) if !l.is_empty() => self.opened(l),
            Some(Err(e)) => self.error = e,
            _ => {}
        }
        match self.putting.take() {
            Some(Ok(said)) => {
                d.toast(&tr(&said));
                d.look();
                return d.close_sheet();
            }
            Some(Err(e)) => self.error = e,
            None => {}
        }
        hint(format!("{} · {} · {}", self.file.name, self.file.created.get(..10).unwrap_or_default(), bytes(self.file.bytes as i64))).show(ui);
        if self.entries.is_none() {
            let busy = self.opening.busy();
            ui.add_enabled_ui(!busy, |ui| {
                if password(&mut self.pass).large().id("backup").focus().hint(t!("Passphrase of the backup")).show(ui).changed() {
                    self.error.clear();
                }
            });
            if busy {
                working(ui, t!("Opening the backup…"));
            }
            if let Some(b) = self.budget.as_ref().filter(|b| self.file.bytes as i64 > b.bytes) {
                words(t!("Too large for this espvault ({0}); you choose what to restore next.", bytes(b.bytes))).size(12.5).color(WARN).show(ui);
            }
        } else {
            self.list(ui);
            let (no_pass, has_pass) = self.budget.as_ref().map_or((false, true), |b| (b.no_pass, b.has_pass));
            ui.add_enabled_ui(!self.putting.busy(), |ui| {
                roomy(ui);
                if !no_pass {
                    password(&mut self.own).id("own").hint(if has_pass { t!("Passphrase of this espvault") } else { t!("New passphrase") }).show(ui);
                }
                if !no_pass && !has_pass {
                    password(&mut self.again).id("again").hint(t!("Repeat passphrase")).show(ui);
                }
                field(ui, t!("Everything on it is replaced. Type RESTORE."), |ui| input(&mut self.typed).id("typed").show(ui));
            });
        }
        if !self.error.is_empty() {
            words(capital(&tr(&self.error))).size(12.5).color(BAD).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let (opening, putting) = (self.opening.busy(), self.putting.busy());
        if f.show(button(t!("Cancel")).on(!putting)) {
            self.closed(d);
            d.close_sheet();
        }
        if self.entries.is_none() {
            if f.main(t!("Open"), !self.pass.is_empty() && !opening, opening) {
                self.open(d);
            }
            return;
        }
        let name = match self.chosen.len() {
            _ if putting => t!("Restoring…").to_string(),
            1 => t!("Restore 1 item").into(),
            n => t!("Restore {0} items", n),
        };
        if f.alarm(&name, self.ready() && !putting, putting) {
            self.put_back(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.entries.is_none() { self.open(d) } else { self.put_back(d) }
    }

    fn can_close(&self) -> bool {
        !self.putting.busy()
    }

    fn closed(&mut self, d: &Desk) {
        d.app.close_backup();
    }
}

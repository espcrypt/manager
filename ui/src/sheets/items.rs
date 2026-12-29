//! Codes and passwords that the board types, and small secrets.

use crate::desk::{Desk, Flag, Res};
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::SlotSetup;
use espcrypt_core::slots::{ImportItem, MAX, MAX_PASSWORD, Slot};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

// ---- a static key

#[derive(Default)]
pub struct NewStatic {
    name: String,
    value: String,
    busy: Flag,
}

impl Pane for NewStatic {
    fn title(&self) -> String {
        t!("New static key").into()
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        field(ui, t!("Name (optional)"), |ui| {
            input(&mut self.name).hint(t!("e.g. OpenAI")).limit(64).show(ui);
        });
        field(ui, t!("Value"), |ui| {
            input(&mut self.value).hint(t!("Paste the key or token")).limit(4096).show(ui);
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.cancel() {
            d.close_sheet();
        }
        if f.main(t!("Save"), !self.value.trim().is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.value.trim().is_empty() {
            return;
        }
        let (name, value) = (self.name.clone(), self.value.clone());
        self.busy.flow(d, move |d, sheet| {
            if d.run_say("SaveItem", t!("Key saved"), |a| a.add_static_key(&name, &value)).is_some() {
                if d.sheet_id() == sheet {
                    d.go("keys");
                }
                d.changed();
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn private(&self) -> bool {
        true
    }
}

// ---- a keyfile

pub struct NewKeyfile {
    name: String,
    size: usize,
    busy: Flag,
}

impl Default for NewKeyfile {
    fn default() -> Self {
        NewKeyfile { name: String::new(), size: 64, busy: Flag::default() }
    }
}

impl Pane for NewKeyfile {
    fn title(&self) -> String {
        t!("New keyfile").into()
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        field(ui, t!("Name"), |ui| {
            input(&mut self.name).hint(t!("Name")).limit(64).show(ui);
        });
        field(ui, t!("Size"), |ui| {
            select(ui, &mut self.size, &[(64, t!("64 bytes (standard)").into()), (256, t!("256 bytes").into()), (1024, "1 KB".into())]);
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.cancel() {
            d.close_sheet();
        }
        if f.main(t!("Generate"), !self.name.trim().is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.name.trim().is_empty() {
            return;
        }
        let (name, size) = (self.name.clone(), self.size);
        self.busy.flow(d, move |d, sheet| {
            if d.run_say("MakeKeyfile", t!("Keyfile created"), |a| a.create_keyfile(&name, size)).is_some() {
                if d.sheet_id() == sheet {
                    d.go("keyfiles");
                }
                d.changed();
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- what BOOT types

const HOLDS: [i64; 3] = [0, 1000, 2000];

fn hold_name(ms: i64) -> &'static str {
    match ms {
        0 => t!("short press"),
        1000 => t!("hold 1 s"),
        _ => t!("hold 2 s"),
    }
}

fn times(n: i64) -> String {
    match n {
        1 => t!("press once").into(),
        2 => t!("press twice").into(),
        n => t!("press {0} times", n),
    }
}

/// How many codes still fit. With a screen they are items like all others.
fn room_for(d: &Desk, have: usize) -> usize {
    if d.status().screen { 500 } else { MAX.saturating_sub(have) }
}

/// The first way to press BOOT that nothing uses.
fn free_press(used: &[(i64, i64)]) -> Option<(i64, i64)> {
    HOLDS.into_iter().flat_map(|h| (1..=MAX as i64).map(move |n| (n, h))).find(|p| !used.contains(p))
}

pub struct SlotSheet {
    slot: Option<Slot>,
    code: bool,
    label: String,
    secret: String,
    password: String,
    enter: bool,
    more: bool,
    algorithm: String,
    digits: i64,
    period: String,
    press: Option<(i64, i64)>,
    slots: Res<Vec<Slot>>,
    /// The board has a list to tap on: nothing is typed with BOOT.
    screen: bool,
    busy: Flag,
}

/// How a one-time code is made, for the few sites that do it differently.
pub fn code_settings(ui: &mut Ui, open: &mut bool, algorithm: &mut String, digits: &mut i64, period: &mut String) {
    disclosure(ui, open, t!("Code settings"));
    if !*open {
        return;
    }
    ui.spacing_mut().item_spacing.x = 8.0;
    ui.columns_const(|[a, b, c]| {
        field(a, t!("Algorithm"), |ui| {
            let all = ["SHA1", "SHA256", "SHA512"].map(|s| (s.to_string(), s.to_string()));
            select(ui, algorithm, &all);
        });
        field(b, t!("Digits"), |ui| {
            select(ui, digits, &[6, 7, 8].map(|n| (n, n.to_string())));
        });
        field(c, t!("Seconds"), |ui| {
            input(period).limit(3).show(ui);
        });
    });
    ui.spacing_mut().item_spacing.x = 0.0;
    period.retain(|c| c.is_ascii_digit());
}

pub fn period_of(text: &str) -> i64 {
    text.parse().unwrap_or(30).clamp(15, 120)
}

impl SlotSheet {
    pub fn new(code: bool) -> SlotSheet {
        SlotSheet {
            slot: None,
            code,
            label: String::new(),
            secret: String::new(),
            password: String::new(),
            enter: false,
            more: false,
            algorithm: "SHA1".into(),
            digits: 6,
            period: "30".into(),
            press: None,
            slots: Res::default(),
            screen: false,
            busy: Flag::default(),
        }
    }

    pub fn edit(s: &Slot) -> SlotSheet {
        SlotSheet { slot: Some(s.clone()), label: s.label.clone(), enter: s.enter, press: Some((s.boot_presses, s.boot_hold_ms)), ..SlotSheet::new(s.kind == "totp") }
    }

    fn used(&self) -> Option<Vec<(i64, i64)>> {
        let own = self.slot.as_ref().map(|s| s.id);
        let all = self.slots.now()?;
        Some(all.iter().filter(|s| Some(s.id) != own).map(|s| (s.boot_presses, s.boot_hold_ms)).collect())
    }

    fn full(&self) -> bool {
        !self.screen && self.slot.is_none() && self.slots.now().is_some_and(|l| l.len() >= MAX)
    }

    fn good(&self) -> bool {
        let filled = self.slot.is_some() || if self.code { !self.secret.trim().is_empty() } else { !self.password.is_empty() };
        let free = self.screen || self.used().is_some_and(|u| self.press.is_some_and(|p| !u.contains(&p)));
        free && filled && !self.full() && !self.label.trim().is_empty()
    }
}

impl Pane for SlotSheet {
    fn title(&self) -> String {
        match &self.slot {
            Some(s) => t!("Edit {0}", s.label),
            None if self.code => t!("New one-time code").into(),
            None => t!("New password").into(),
        }
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        self.slots.see(d, 0, 0, |a| a.slots());
        self.screen = d.status().screen;
        let used = self.used();
        if let (None, Some(u)) = (self.press, &used) {
            self.press = free_press(u);
        }
        field(ui, t!("Name"), |ui| {
            input(&mut self.label).hint(if self.code { t!("e.g. GitHub") } else { t!("e.g. Laptop login") }).limit(64).show(ui);
        });
        if self.code && self.slot.is_none() {
            field(ui, t!("Secret key"), |ui| {
                password(&mut self.secret).hint(t!("From “can't scan the QR code?”")).show(ui);
            });
            code_settings(ui, &mut self.more, &mut self.algorithm, &mut self.digits, &mut self.period);
        } else if !self.code {
            field(ui, t!("Password"), |ui| {
                let hint = if self.slot.is_some() { t!("Empty keeps the current one") } else { t!("Up to 64 characters") };
                password(&mut self.password).hint(hint).limit(MAX_PASSWORD).show(ui);
            });
            check(ui, &mut self.enter, t!("Press Enter after typing"));
        }
        if self.screen {
            return;
        }
        field(ui, t!("Type it by pressing BOOT"), |ui| {
            let (mut n, mut hold) = self.press.unwrap_or((1, 0));
            halves(ui, |[a, b]| {
                select(a, &mut n, &(1..=MAX as i64).map(|n| (n, times(n))).collect::<Vec<_>>());
                select(b, &mut hold, &HOLDS.map(|h| (h, hold_name(h).to_string())));
            });
            if self.press.is_some() {
                self.press = Some((n, hold));
            }
        });
        let bad = |ui: &mut Ui, s: String| {
            words(s).size(12.0).color(WARN).show(ui);
        };
        if used.is_some_and(|u| self.press.is_some_and(|p| u.contains(&p))) {
            bad(ui, t!("Another slot already uses this pattern.").into());
        }
        if self.full() {
            bad(ui, t!("All {0} places are in use. Delete one first.", MAX));
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(if self.slot.is_some() { t!("Save") } else { t!("Add") }, self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (boot_presses, boot_hold_ms) = self.press.unwrap_or((1, 0));
        let s = SlotSetup { label: self.label.trim().into(), enter: self.enter && !self.code, boot_presses, boot_hold_ms };
        let code = ImportItem {
            label: s.label.clone(),
            secret: self.secret.clone(),
            algorithm: self.algorithm.clone(),
            digits: self.digits,
            period: period_of(&self.period),
        };
        let (id, is_code, password) = (self.slot.as_ref().map(|s| s.id), self.code, self.password.clone());
        self.busy.flow(d, move |d, sheet| {
            let (said, r) = match id {
                Some(id) => (t!("Saved"), d.run("SaveItem", |a| a.update_slot(id, &s, if is_code { "" } else { &password }))),
                None if is_code => (t!("Code added"), d.run("SaveItem", |a| a.add_code(&s, &code))),
                None => (t!("Password added"), d.run("SaveItem", |a| a.add_typed_password(&s, &password))),
            };
            if r.is_none() {
                return;
            }
            d.toast(said);
            if d.sheet_id() == sheet {
                d.go("codes");
            }
            d.changed();
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn private(&self) -> bool {
        true
    }
}

// ---- codes from another program

struct Incoming {
    item: ImportItem,
    twice: bool,
    on: bool,
}

#[derive(Default)]
pub struct ImportCodes {
    slots: Arc<Mutex<Vec<Slot>>>,
    items: Arc<Mutex<Option<Vec<Incoming>>>>,
    started: bool,
    busy: Flag,
}

impl ImportCodes {
    fn read(&self, d: &Desk) {
        let (slots, items) = (self.slots.clone(), self.items.clone());
        let sheet = d.sheet_id();
        d.flow(move |d| {
            let Some(have) = d.run("", |a| a.slots()) else { return d.close(sheet) };
            let Some(found) = d.run("", |a| a.pick_codes()).filter(|l| !l.is_empty()) else { return d.close(sheet) };
            let mut room = room_for(d, have.len());
            let list = found.into_iter().map(|item| {
                let twice = have.iter().any(|s| s.label.trim().eq_ignore_ascii_case(item.label.trim()));
                let on = !twice && room > 0;
                room -= usize::from(on);
                Incoming { item, twice, on }
            });
            *items.lock() = Some(list.collect());
            *slots.lock() = have;
            d.wake();
        });
    }

    fn chosen(&self) -> usize {
        self.items.lock().as_ref().map_or(0, |l| l.iter().filter(|i| i.on).count())
    }
}

impl Pane for ImportCodes {
    fn title(&self) -> String {
        t!("Import codes").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let have = self.slots.lock().len();
        let free = room_for(d, have);
        if !std::mem::replace(&mut self.started, true) {
            self.read(d);
        }
        let mut items = self.items.lock();
        let Some(items) = items.as_mut() else { return busy(ui, t!("Choose the export file…"), 0) };
        hint(if free > MAX { t!("{0} found.", items.len()) } else if free == 1 { t!("{0} found, 1 place free.", items.len()) } else { t!("{0} found, {1} places free.", items.len(), free) }).show(ui);
        let mut left = free.saturating_sub(items.iter().filter(|i| i.on).count());
        sheet_list(ui, "codes", 320.0, |g| {
            for i in items {
                g.item(|ui| {
                    ui.horizontal(|ui| {
                        if !i.on && left == 0 {
                            ui.disable();
                        }
                        if check(ui, &mut i.on, &i.item.label) {
                            left = if i.on { left.saturating_sub(1) } else { left + 1 };
                        }
                        if i.twice {
                            ui.add_space(8.0);
                            hint(t!("already added")).show(ui);
                        }
                    });
                });
            }
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        let n = self.chosen();
        if f.main(&t!("Import {0}", n), n > 0, self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.chosen() == 0 {
            return;
        }
        let todo: Vec<ImportItem> = self.items.lock().iter().flatten().filter(|i| i.on).map(|i| i.item.clone()).collect();
        let mut used: Vec<_> = self.slots.lock().iter().map(|s| (s.boot_presses, s.boot_hold_ms)).collect();
        self.busy.flow(d, move |d, sheet| {
            let mut done = 0;
            for item in todo {
                let Some((n, hold)) = free_press(&used).or(d.status().screen.then_some((1, 0))) else { break };
                let s = SlotSetup { label: item.label.clone(), enter: false, boot_presses: n, boot_hold_ms: hold };
                if d.run("SaveItem", |a| a.add_code(&s, &item)).is_none() {
                    break;
                }
                used.push((n, hold));
                done += 1;
            }
            if d.sheet_id() == sheet {
                d.go("codes");
            }
            d.changed();
            match done {
                0 => {}
                1 => d.toast(t!("Imported 1 account")),
                n => d.toast(&t!("Imported {0} accounts", n)),
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn private(&self) -> bool {
        true
    }
}

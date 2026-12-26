//! Accounts: a password, a username and a one-time code together.

use super::items::{code_settings, period_of};
use crate::desk::{Desk, Flag, Res};
use crate::flows::{browse, change_url};
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::i18n::tr;
use espcrypt_core::passwords::{Account, Row as Found, Totp, Would};
use espcrypt_core::{t, util};
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Default)]
struct Form {
    a: Account,
    url: String,
    more_urls: Vec<String>,
    secret: String,
    algorithm: String,
    digits: i64,
    period: String,
    /// Where the password can be changed on the site itself.
    change: Option<String>,
}

impl Form {
    fn of(a: Account) -> Form {
        let t = a.totp.clone().unwrap_or(Totp { secret: String::new(), algorithm: "SHA1".into(), digits: 6, period: 30 });
        Form {
            url: a.urls.first().cloned().unwrap_or_default(),
            more_urls: a.urls.iter().skip(1).cloned().collect(),
            secret: t.secret,
            algorithm: t.algorithm,
            digits: t.digits,
            period: t.period.to_string(),
            change: if a.password.is_empty() { None } else { change_url(a.id, &a.urls) },
            a,
        }
    }

    fn account(&self) -> Account {
        let secret = self.secret.trim();
        let clean = |s: &str| s.trim().to_string();
        Account {
            title: clean(&self.a.title),
            username: clean(&self.a.username),
            email: clean(&self.a.email),
            folder: clean(&self.a.folder),
            urls: [clean(&self.url)].into_iter().chain(self.more_urls.clone()).filter(|u| !u.is_empty()).collect(),
            totp: (!secret.is_empty()).then(|| Totp { secret: secret.into(), algorithm: self.algorithm.clone(), digits: self.digits, period: period_of(&self.period) }),
            updated: 0,
            ..self.a.clone()
        }
    }
}

pub struct LoginSheet {
    old: Option<(i64, String)>,
    form: Arc<Mutex<Option<Form>>>,
    tags: Res<Vec<String>>,
    started: bool,
    more: bool,
    from_chip: Arc<Mutex<bool>>,
    busy: Flag,
}

impl LoginSheet {
    pub fn new() -> LoginSheet {
        LoginSheet {
            old: None,
            form: Arc::new(Mutex::new(Some(Form::of(Account::default())))),
            tags: Res::default(),
            started: false,
            more: false,
            from_chip: Arc::default(),
            busy: Flag::default(),
        }
    }

    pub fn edit(id: i64, title: &str) -> LoginSheet {
        LoginSheet { old: Some((id, title.into())), form: Arc::default(), ..LoginSheet::new() }
    }

    fn good(&self) -> bool {
        self.form.lock().as_ref().is_some_and(|f| !f.a.title.trim().is_empty())
    }

    fn generate(&self, d: &Desk) {
        let (form, from_chip) = (self.form.clone(), self.from_chip.clone());
        d.flow(move |d| {
            let made = d.app.generate_password(24);
            *from_chip.lock() = made.is_ok();
            let made = made.unwrap_or_else(|_| {
                const SET: &[u8; 64] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?+=";
                util::random::<24>().map(|b| SET[b as usize & 63] as char).iter().collect()
            });
            if let Some(f) = form.lock().as_mut() {
                f.a.password = made;
            }
            d.wake();
        });
    }
}

impl Default for LoginSheet {
    fn default() -> Self {
        LoginSheet::new()
    }
}

impl Pane for LoginSheet {
    fn title(&self) -> String {
        self.old.as_ref().map_or_else(|| t!("New account").into(), |(_, title)| t!("Edit {0}", title))
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        if !std::mem::replace(&mut self.started, true) {
            if let Some((id, _)) = self.old {
                let (form, sheet) = (self.form.clone(), d.sheet_id());
                d.flow(move |d| {
                    match d.run("", |a| a.account(id)) {
                        Some(a) => *form.lock() = Some(Form::of(a)),
                        None => d.close(sheet),
                    }
                    d.wake();
                });
            }
        }
        let tags = self.tags.see(d, 0, 0, |a| {
            let mut l: Vec<String> = a.accounts()?.into_iter().map(|a| a.folder).filter(|f| !f.is_empty()).collect();
            l.sort_by_key(|s| s.to_lowercase());
            l.dedup();
            Ok(l)
        });
        let mut form = self.form.lock();
        let Some(f) = form.as_mut() else {
            gap(ui, 32.0);
            centered(ui, |ui| spinner(ui, 20.0, ACCENT));
            gap(ui, 32.0);
            return;
        };
        field(ui, t!("Name"), |ui| {
            input(&mut f.a.title).hint(t!("e.g. GitHub")).limit(128).show(ui);
        });
        field(ui, t!("Website"), |ui| {
            input(&mut f.url).hint("github.com").show(ui);
        });
        halves(ui, |[a, b]| {
            field(a, t!("Username"), |ui| {
                input(&mut f.a.username).show(ui);
            });
            field(b, t!("Email"), |ui| {
                input(&mut f.a.email).show(ui);
            });
        });
        let mut generate = false;
        field(ui, t!("Password"), |ui| {
            ui.horizontal(|ui| {
                password(&mut f.a.password).id("password").width(ui.available_width() - 44.0).show(ui);
                ui.add_space(8.0);
                let tip = if *self.from_chip.lock() { t!("Made by the chip of your espvault") } else { t!("Make a strong password with the random generator of your espvault") };
                generate = icon_button(icon::REFRESH, tip).look(Look::Plain).height(36.0).show(ui);
            });
            if let Some(url) = &f.change {
                gap(ui, 8.0);
                hint(t!("With the browser extension: opens the right page of the site, makes a new password there and saves it here.")).show(ui);
                gap(ui, 8.0);
                if button(t!("Change on the site")).icon(icon::EXTERNAL).on(!self.busy.on()).show(ui) {
                    // Open, this sheet would put the old password back over the new one.
                    browse(d, url);
                    d.close_sheet();
                }
            }
        });
        field(ui, t!("One-time code secret"), |ui| {
            password(&mut f.secret).id("secret").hint(t!("Optional: the key behind the QR code")).show(ui);
        });
        if !f.secret.trim().is_empty() {
            code_settings(ui, &mut self.more, &mut f.algorithm, &mut f.digits, &mut f.period);
        }
        field(ui, t!("Tag"), |ui| {
            combo(ui, &mut f.a.folder, tags.data.as_deref().map_or(&[], |l| l), t!("Optional, e.g. Work"), 64);
        });
        let mut gone = None;
        for (i, x) in f.a.fields.iter_mut().enumerate() {
            let name = if x.name.is_empty() { t!("Field").to_string() } else { x.name.clone() };
            field(ui, &name, |ui| {
                ui.horizontal(|ui| {
                    password(&mut x.value).id(("field", i)).width(ui.available_width() - 44.0).show(ui);
                    ui.add_space(8.0);
                    if icon_button(icon::TRASH, t!("Remove")).look(Look::Plain).height(36.0).show(ui) {
                        gone = Some(i);
                    }
                });
            });
        }
        if let Some(i) = gone {
            f.a.fields.remove(i);
        }
        field(ui, t!("Notes"), |ui| {
            input(&mut f.a.notes).rows(4).show(ui);
        });
        drop(form);
        if generate {
            self.generate(d);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(if self.old.is_some() { t!("Save") } else { t!("Add") }, self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() {
            return;
        }
        let Some(account) = self.form.lock().as_ref().map(Form::account) else { return };
        let said = if self.old.is_some() { t!("Saved") } else { t!("Account added") };
        self.busy.flow(d, move |d, sheet| {
            if d.run_say("SaveAccount", said, |a| a.save_account(account)).is_some() {
                d.close(sheet);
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

// ---- from another program

#[derive(Default)]
struct Import {
    format: String,
    rows: Vec<(Found, bool)>,
    skipped: Vec<String>,
}

pub struct ImportLogins {
    found: Arc<Mutex<Option<Import>>>,
    started: bool,
    passwords: bool,
    codes: bool,
    busy: Flag,
}

impl Default for ImportLogins {
    fn default() -> Self {
        ImportLogins { found: Arc::default(), started: false, passwords: true, codes: true, busy: Flag::default() }
    }
}

impl ImportLogins {
    fn usable(&self, r: &Found) -> bool {
        self.passwords && (r.has_password || !r.username.is_empty() || !r.email.is_empty()) || self.codes && r.has_totp
    }

    fn chosen(&self) -> Vec<usize> {
        self.found.lock().iter().flat_map(|f| &f.rows).filter(|(r, on)| *on && self.usable(r)).map(|(r, _)| r.index).collect()
    }
}

/// A word to press that is on or off.
fn chip(ui: &mut Ui, on: &mut bool, mark: icon::Icon, text: &str, n: usize) {
    let b = button(format!("{text} {n}")).icon(mark).look(if *on { Look::Plain } else { Look::Quiet });
    if b.show(ui) {
        *on = !*on;
    }
}

impl Pane for ImportLogins {
    fn title(&self) -> String {
        t!("Import passwords and codes").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        if !std::mem::replace(&mut self.started, true) {
            let (found, sheet) = (self.found.clone(), d.sheet_id());
            d.flow(move |d| {
                let Some((format, rows, skipped)) = d.run("", |a| a.pick_passwords()).filter(|r| !r.1.is_empty()) else { return d.close(sheet) };
                let rows = rows.into_iter().map(|r| {
                    let on = r.status != Would::Same;
                    (r, on)
                });
                *found.lock() = Some(Import { format, rows: rows.collect(), skipped });
                d.wake();
            });
        }
        let found = self.found.clone();
        let mut found = found.lock();
        let Some(f) = found.as_mut() else { return busy(ui, t!("Choose the export file…"), 0) };
        hint(if f.rows.len() == 1 {
            t!("{0}: 1 account found. Choose what goes on your espvault.", f.format)
        } else {
            t!("{0}: {1} accounts found. Choose what goes on your espvault.", f.format, f.rows.len())
        })
        .show(ui);
        let count = |f: &Import, what: fn(&Found) -> bool| f.rows.iter().filter(|(r, _)| what(r)).count();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            chip(ui, &mut self.passwords, icon::PASSWORD, t!("Passwords"), count(f, |r| r.has_password));
            chip(ui, &mut self.codes, icon::CLOCK, t!("2FA codes"), count(f, |r| r.has_totp));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (name, on) in [(t!("None"), false), (t!("All"), true)] {
                    if quiet(name).show(ui) {
                        f.rows.iter_mut().for_each(|r| r.1 = on);
                    }
                }
            });
        });
        sheet_list(ui, "accounts", 288.0, |g| {
            for (r, on) in &mut f.rows {
                let usable = self.usable(r);
                let status = match r.status {
                    Would::New => "",
                    Would::Adds => t!("adds to existing"),
                    Would::Same => t!("already there"),
                };
                let who = if r.username.is_empty() { &r.email } else { &r.username };
                let sub = [who, r.url.as_str(), status].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
                let line = g.row(Row::new(&r.title).sub(sub).press(usable).on(usable).plain().tick(*on), |ui| {
                    for (show, mark, color) in [(r.has_totp, icon::CLOCK, ACCENT), (r.has_password, icon::PASSWORD, MUTE)] {
                        if show {
                            mark.show(ui, 14.0, color);
                        }
                    }
                });
                if line.clicked() {
                    *on = !*on;
                }
            }
        });
        for s in &f.skipped {
            hint(t!("Skipped {0}.", tr(s))).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            self.closed(d);
            d.close_sheet();
        }
        let n = self.chosen().len();
        if f.main(&t!("Import {0}", n), n > 0, self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        let list = self.chosen();
        if list.is_empty() {
            return;
        }
        let (passwords, codes) = (self.passwords, self.codes);
        self.busy.flow(d, move |d, sheet| {
            let Some(sum) = d.run("StoreAccounts", |a| a.import_passwords(&list, passwords, codes)) else { return };
            d.close(sheet);
            d.changed();
            let mut parts = Vec::new();
            if sum.added > 0 {
                parts.push(t!("{0} added", sum.added));
            }
            if sum.merged > 0 {
                parts.push(t!("{0} merged", sum.merged));
            }
            if sum.duplicate > 0 {
                parts.push(t!("{0} already there", sum.duplicate));
            }
            d.toast(if parts.is_empty() { t!("Nothing to import").to_string() } else { parts.join(", ") }.as_str());
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn closed(&mut self, d: &Desk) {
        d.app.cancel_import();
    }

    fn private(&self) -> bool {
        true
    }
}

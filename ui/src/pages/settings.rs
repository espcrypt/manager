//! How the app behaves, and what it did.

use crate::desk::{Desk, Res, Work};
use crate::flows::copy;
use crate::frame::command_key;
use crate::icon;
use crate::kit::*;
use crate::sheets::ExtensionSheet;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::{BrowserKind, Install, QuickUnlock, Settings, Update};
use espcrypt_core::i18n::{self, tr};
use espcrypt_core::release::VERSION;
use espcrypt_core::t;
use espcrypt_core::webext::{self, Browser};
use parking_lot::Mutex;
use std::sync::Arc;

const MAC: bool = cfg!(target_os = "macos");

#[derive(Default)]
pub struct SettingsPage {
    pub quick: Res<QuickUnlock>,
    update: Work<Update>,
    install: Work<()>,
    /// Why looking for an update did not work.
    wrong: String,
    looked: bool,
    problems: bool,
    pub browsers: Browsers,
}

/// Changes what the user chose.
pub fn set(d: &Desk, f: impl FnOnce(&mut Settings) + Send + 'static) {
    d.flow(move |d| {
        d.run("", |a| a.set(f));
        d.wake();
    });
}

pub fn system() -> &'static str {
    if MAC { t!("your Mac") } else if cfg!(windows) { "Windows" } else { t!("your computer") }
}

impl SettingsPage {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if d.see(|s| s.screen) == "activity" {
            return self.activity(ui, d);
        }
        let s = d.app.settings();
        page_head(ui, t!("Settings"), t!("How espcrypt behaves"), |_| {});
        body(ui, "settings", |ui| {
            if !d.web {
                self.background(ui, d, &s);
            }
            self.unlocking(ui, d, &s);
            self.away(ui, d, &s);
            if !d.web {
                self.extension(ui, d, &s);
            }
            self.app(ui, d, &s);
        });
    }

    fn background(&mut self, ui: &mut Ui, d: &Desk, s: &Settings) {
        head(ui, t!("Background"));
        group(ui, |g| {
            if let Some(v) = g.toggle(s.run_in_background, t!("Keep running when closed"), t!("The icon next to the clock brings the window back"), true) {
                set(d, move |s| s.run_in_background = v);
            }
            if let Some(v) = g.toggle(s.run_in_background && !s.no_start_at_login, &t!("Start when you sign in to {0}", system()), "", s.run_in_background) {
                set(d, move |s| s.no_start_at_login = !v);
            }
            if let Some(v) = g.toggle(s.notify_on_connect, t!("Notify when an espvault connects"), "", true) {
                set(d, move |s| s.notify_on_connect = v);
            }
            if cfg!(windows) {
                let why = t!("“Encrypt with espcrypt” in the menu of your files and folders. Windows 11 keeps it under “Show more options”");
                if let Some(v) = g.toggle(!s.no_file_menu, t!("Encrypt with the right mouse button"), why, true) {
                    set(d, move |s| s.no_file_menu = !v);
                }
            }
        });
    }

    fn unlocking(&mut self, ui: &mut Ui, d: &Desk, s: &Settings) {
        let q = self.quick.see(d, 0, s.no_quick_unlock, |a| Ok(a.quick_unlock_status(""))).data;
        head(ui, t!("Unlocking and vaults"));
        group(ui, |g| {
            if let Some(q) = q.filter(|q| q.available || q.kept > 0) {
                let name = espcrypt_core::quick_unlock::NAME;
                if q.available {
                    let why = t!("You choose it with a check mark when you unlock. Turning this off erases every passphrase kept here");
                    if let Some(v) = g.toggle(!s.no_quick_unlock, &t!("Unlock with {0}", name), why, true) {
                        set(d, move |s| s.no_quick_unlock = !v);
                    }
                }
                let kept = match q.kept {
                    0 => t!("None").to_string(),
                    1 => t!("Of 1 espvault, behind {0}", name),
                    n => t!("Of {0} espvaults, behind {1}", n, name),
                };
                g.row(Row::new(t!("Passphrases kept on this computer")).sub(kept), |ui| {
                    if button(t!("Erase")).small().on(q.kept > 0).show(ui) {
                        let quick = self.quick.clone();
                        d.flow(move |d| {
                            d.run_say("", t!("Erased from this computer"), |a| a.forget_quick_unlock());
                            quick.again();
                            d.wake();
                        });
                    }
                });
            }
            if let Some(v) = g.toggle(s.auto_connect, t!("Connect automatically"), "", true) {
                set(d, move |s| s.auto_connect = v);
            }
            let why = if s.lock_on_sleep { t!("Unlocks by itself after a restart, without asking") } else { t!("Unlocks by itself after a restart or sleep, without asking") };
            if let Some(v) = g.toggle(s.stay_unlocked, t!("Stay unlocked"), why, true) {
                set(d, move |s| s.stay_unlocked = v);
            }
            if let Some(v) = g.toggle(s.open_after_unlock, t!("Open a vault after unlocking"), "", true) {
                set(d, move |s| s.open_after_unlock = v);
            }
            if let Some(v) = g.toggle(s.lock_on_remove, t!("Lock vaults when disconnected"), t!("When the espvault is unplugged, or gone from Wi-Fi or Bluetooth"), true) {
                set(d, move |s| s.lock_on_remove = v);
            }
        });
    }

    fn away(&mut self, ui: &mut Ui, d: &Desk, s: &Settings) {
        head(ui, t!("Lock when you are away"));
        group(ui, |g| {
            if let Some(v) = g.toggle(s.lock_on_screen_lock, t!("When the screen is locked"), "", true) {
                set(d, move |s| s.lock_on_screen_lock = v);
            }
            if let Some(v) = g.toggle(s.lock_on_sleep, t!("When the computer goes to sleep"), "", true) {
                set(d, move |s| s.lock_on_sleep = v);
            }
            g.row(Row::new(t!("When you do nothing for a while")).sub(t!("No key or mouse, in any program")), |ui| {
                // A number set with the espcrypt command stays in the list.
                let mut all = vec![0, 1, 2, 5, 10, 15, 30, 60, 120, s.lock_after_minutes];
                all.sort_unstable();
                all.dedup();
                let choices: Vec<_> = all.into_iter().map(|n| (n, minutes(n))).collect();
                let mut now = s.lock_after_minutes;
                ui.set_max_width(150.0);
                if select(ui, &mut now, &choices) {
                    set(d, move |s| s.lock_after_minutes = now);
                }
            });
        });
        below(ui, t!("Closes open vaults and locks the espvault until you unlock it, also with Stay unlocked on. While another computer uses the espvault, it stays open for that one and locks when nobody uses it any more. A vault that is still in use closes when that is done."));
    }

    fn extension(&mut self, ui: &mut Ui, d: &Desk, s: &Settings) {
        head(ui, t!("Browser extension"));
        group(ui, |g| {
            let why = t!("You allow each browser once. Restart the app after changing this");
            if let Some(v) = g.toggle(!s.no_browser_extension, t!("Let the browser extension use this app"), why, true) {
                set(d, move |s| s.no_browser_extension = !v);
            }
            for name in d.app.trusted_browsers() {
                g.row(Row::new(tr(name)).sub(t!("May use this app while your espvault is unlocked")), |ui| {
                    if button(t!("Take back")).small().show(ui) {
                        d.flow(move |d| _ = d.run("", |a| a.forget_browser(name)));
                    }
                });
                for c in d.app.browser_copies(name) {
                    let old = webext::is_old(&c.origin, &c.version);
                    // The one of the store is only as new as the store is.
                    let store = old && c.origin == webext::STORE;
                    let text = match c.origin.as_str() {
                        _ if !old => t!("Up to date"),
                        webext::STORE => t!("This is an old version. Close the browser completely and open it again. When it stays old, load the new one from the folder of this app, then remove the old one"),
                        webext::CHROME => t!("This is an old version. Close the pages of the extension, or restart the browser"),
                        _ => t!("This is an old version. Restart the browser, or add the extension again below"),
                    };
                    let row = Row::new(t!("Extension in {0}", tr(&c.browser))).value(webext::number(&c.version)).explain(text);
                    g.row(row, |ui| {
                        if store && button(t!("Load")).small().on(!self.browsers.work.busy()).show(ui) {
                            self.browsers.load(d);
                        }
                    });
                }
            }
        });
        gap(ui, 14.0);
        self.browsers.show(ui, d);
    }

    fn app(&mut self, ui: &mut Ui, d: &Desk, s: &Settings) {
        match self.update.take() {
            Some(Ok(_)) => (self.looked, self.wrong) = (true, String::new()),
            Some(Err(e)) => self.wrong = e,
            None => {}
        }
        match self.install.take() {
            Some(Ok(())) => d.toast(t!("Installing; espcrypt restarts")),
            Some(Err(e)) if !e.is_empty() => d.warn(&e),
            _ => {}
        }
        let found = d.app.update();
        let new = found.as_ref().filter(|u| u.available);
        let (looking, installing) = (self.update.busy(), self.install.busy() || d.see(|s| s.updating));
        let state = match new {
            _ if installing => t!("Installing…").to_string(),
            _ if looking => t!("Checking…").into(),
            _ if !self.wrong.is_empty() => tr(&self.wrong).into_owned(),
            Some(u) => t!("{0} is available", u.latest),
            None if self.looked => t!("You have the latest version, {0}", VERSION),
            None if VERSION == "dev" => t!("Development version").into(),
            None => t!("Version {0}", VERSION),
        };
        head(ui, t!("App"));
        group(ui, |g| {
            g.row(Row::new(t!("Language")), |ui| {
                let mut now = s.language.clone();
                let mut all = vec![(String::new(), if d.web { t!("As in this browser") } else { t!("As on this computer") }.to_string())];
                all.extend(i18n::LANGUAGES.map(|(id, name)| (id.to_string(), name.to_string())));
                ui.set_max_width(200.0);
                if select(ui, &mut now, &all) {
                    set(d, move |s| s.language = now);
                }
            });
            g.row(Row::new(t!("Updates")).sub(state), |ui| {
                let busy = looking || installing;
                match new {
                    Some(_) if !d.web => {
                        if primary(t!("Update")).small().spin(busy).on(!busy).show(ui) {
                            self.install.start(d, "InstallUpdate", |a| a.install_update());
                        }
                    }
                    _ => {
                        if button(t!("Check")).small().spin(busy).on(!busy).show(ui) {
                            self.update.start(d, "", |a| a.check_for_update());
                        }
                    }
                }
            });
            if let Some(v) = g.toggle(!s.no_auto_update, t!("Check for updates automatically"), "", true) {
                set(d, move |s| s.no_auto_update = !v);
            }
            if g.line(Row::new(t!("Activity log")).press(true)) {
                d.hold(|s| s.screen = "activity");
            }
        });
        gap(ui, 20.0);
        if !d.web {
            halves(ui, |[a, b]| {
                if button(t!("Hide window")).on(s.run_in_background).full(a).show(a) {
                    d.flow(|d| d.app.hide_window());
                }
                if button(t!("Quit espcrypt")).full(b).show(b) {
                    d.flow(|d| d.app.quit());
                }
            });
            gap(ui, 16.0);
        }
        let k = command_key();
        let mut keys = t!("{0}K search · {0}L lock · {0}R refresh · {0}1–9 pages", k);
        if !d.web && s.run_in_background {
            keys += &format!(" · {}", t!("{0}W hide", k));
        }
        hint(keys).center().show(ui);
    }

    fn activity(&mut self, ui: &mut Ui, d: &Desk) {
        let all = d.app.log_lines();
        let back = back_head(ui, t!("Activity"), false, |ui| {
            if quiet(t!("Clear")).show(ui) {
                d.app.clear_log();
            }
            if quiet(t!("Copy")).icon(icon::COPY).show(ui) {
                copy(d, all.iter().map(|l| format!("{} [{}] {}", l.time, l.level, l.text)).collect::<Vec<_>>().join("\n"));
            }
        });
        if back {
            d.hold(|s| s.screen = "");
        }
        body(ui, "activity", |ui| {
            seg(ui, &mut self.problems, &[(false, t!("Everything").to_string()), (true, t!("Problems").into())]);
            gap(ui, 14.0);
            let bad = |level: &str| matches!(level, "warn" | "error");
            let shown: Vec<_> = all.iter().rev().filter(|l| if self.problems { bad(l.level) } else { l.level != "debug" }).collect();
            if shown.is_empty() {
                gap(ui, 24.0);
                hint(if self.problems { t!("No problems.") } else { t!("Nothing yet.") }).center().show(ui);
                return;
            }
            group(ui, |g| {
                for l in shown {
                    g.item(|ui| {
                        let color = match l.level {
                            "error" => BAD,
                            "warn" => WARN,
                            _ => TEXT,
                        };
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            words(&l.text).size(12.5).color(color).select().show(ui);
                            words(&l.time).size(11.0).color(FAINT).show(ui);
                        });
                    });
                }
            });
        });
    }
}

fn minutes(n: i64) -> String {
    match n {
        0 => t!("Never").into(),
        1 => t!("1 minute").into(),
        60 => t!("1 hour").into(),
        n if n % 60 == 0 => t!("{0} hours", n / 60),
        n => t!("{0} minutes", n),
    }
}

/// The browsers there is an extension for, and what is left to do in one after
/// the app did its part.
#[derive(Default)]
pub struct Browsers {
    pub list: Res<Vec<BrowserKind>>,
    now: Option<Browser>,
    work: Work<Install>,
    steps: Arc<Mutex<Vec<&'static str>>>,
    /// Something was added.
    pub done: bool,
}

impl Browsers {
    /// The extension of the app itself, in the place of an old one.
    fn load(&mut self, d: &Desk) {
        self.now = None;
        self.work.start(d, "", |a| a.extension_in_folder());
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        match self.work.take() {
            Some(Ok(Install::Steps(l))) => (*self.steps.lock(), self.done) = (l, true),
            Some(Ok(Install::Folder(f))) => {
                self.steps.lock().clear();
                self.done = true;
                d.open(ExtensionSheet(f));
            }
            Some(Err(e)) if !e.is_empty() => d.warn(&e),
            _ => {}
        }
        let Some(list) = self.list.see(d, 0, 0, |a| Ok(a.browsers())).data else { return };
        let busy = self.work.busy();
        group(ui, |g| {
            for b in list.iter() {
                let mut row = Row::new(tr(b.name));
                if !b.found {
                    row = row.sub(t!("Not found on this computer"));
                }
                let mine = self.now == Some(b.browser);
                g.row(row, |ui| {
                    if button(t!("Add")).small().spin(busy && mine).on(!busy).show(ui) {
                        let which = b.browser;
                        self.now = Some(which);
                        self.steps.lock().clear();
                        self.work.start(d, "", move |a| a.install_extension(which));
                    }
                });
                let steps = self.steps.lock();
                if mine && !steps.is_empty() {
                    g.under(0.0, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        for (i, s) in steps.iter().enumerate() {
                            words(format!("{}. {}", i + 1, tr(s))).size(13.0).color(MUTE).show(ui);
                        }
                    });
                }
            }
        });
    }
}

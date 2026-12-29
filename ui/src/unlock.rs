//! Typing the passphrase of a board, or asking Windows Hello or Touch ID.

use crate::desk::{Desk, Phase, Res};
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::QuickUnlock;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Instant;

#[derive(Default)]
struct Try {
    since: Option<Instant>,
    error: String,
    done: bool,
}

/// The fields to unlock a board with, in a sheet or on a page.
#[derive(Default)]
pub struct Fields {
    pass: String,
    /// Off every time: on someone else's computer nothing may be kept unasked.
    keep: bool,
    asked: bool,
    quick: Res<QuickUnlock>,
    now: Arc<Mutex<Try>>,
}

/// What this computer calls it.
fn quick_name() -> &'static str {
    if cfg!(target_os = "macos") { "Touch ID" } else { "Windows Hello" }
}

impl Fields {
    /// auto: it was asked for, so Windows Hello may come up by itself.
    /// Gives true when the board is open.
    pub fn show(&mut self, ui: &mut Ui, d: &Desk, board: &str, name: &str, auto: bool) -> bool {
        let (here, way, serial, tries) = d.see(|s| {
            let b = s.boards.iter().find(|b| if board.is_empty() { b.active } else { b.board.id == board });
            (b.is_some(), b.map_or("USB", |b| b.board.way()), s.serial(), s.status())
        });
        let id = board.to_string();
        let quick = self.quick.see(d, (board, here), &serial, move |a| Ok(a.quick_unlock_status(&id))).data.unwrap_or_default();
        let (since, error, done) = {
            let t = self.now.lock();
            (t.since, t.error.clone(), t.done)
        };
        let busy = since.is_some() || d.is_unlocking(board);
        let front = ui.input(|i| i.focused);
        let on_page = if serial.is_empty() { "board".into() } else { serial.clone() };
        if !self.asked && front && quick.saved && here && !busy && (auto || !quick.held && d.see(|s| s.asked_for != on_page)) {
            self.asked = true;
            d.set(|s| s.asked_for = on_page);
            self.quick_unlock(d, board);
        }

        ui.spacing_mut().item_spacing.y = 10.0;
        if quick.saved {
            let text = if busy { t!("Unlocking…").to_string() } else { t!("Unlock with {0}", quick_name()) };
            if primary(text).icon(icon::SHIELD).spin(busy).tall().on(!busy && here).full(ui).show(ui) {
                self.quick_unlock(d, board);
            }
            centered(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                words(format!("{} ", t!("or type your passphrase ·"))).size(12.5).color(MUTE).show(ui);
                if link(ui, t!("forget it on this computer"), 12.5) && !busy {
                    let quick = self.quick.clone();
                    d.flow(move |d| {
                        d.run_say("", t!("Your passphrase is erased from this computer"), |a| a.forget_quick_unlock());
                        quick.again();
                    });
                }
            });
        }
        let field = ui.add_enabled_ui(!busy, |ui| {
            let f = password(&mut self.pass).large().center().hint(t!("Passphrase")).id(("passphrase", board));
            if quick.saved { f.show(ui) } else { f.focus().show(ui) }
        });
        if field.inner.changed() {
            self.now.lock().error.clear();
        }
        let enter = entered(ui, &field.inner);
        if !error.is_empty() {
            words(error).size(12.0).color(BAD).center().show(ui);
        }
        if !here {
            words(t!("Connect {0} first.", name)).size(12.0).color(WARN).center().show(ui);
        }
        if quick.enabled && !quick.saved {
            centered(ui, |ui| check(ui, &mut self.keep, &t!("Next time unlock with {0}", quick_name())));
            if self.keep {
                hint(t!("Keeps your passphrase on this computer, behind {0}. Only do this on your own computer.", quick_name())).center().show(ui);
            }
        }
        if !self.pass.is_empty() || !quick.saved {
            let look = if quick.saved { Look::Plain } else { Look::Primary };
            let text = if busy { t!("Unlocking…") } else { t!("Unlock") };
            let ready = !self.pass.is_empty() && !busy && here;
            if (button(text).look(look).spin(busy && !quick.saved).tall().on(ready).full(ui).show(ui) || enter) && ready {
                let (pass, keep, board) = (std::mem::take(&mut self.pass), self.keep, board.to_string());
                self.attempt(d, move |d| d.app.unlock(&board, &pass, keep));
            }
        }
        if busy {
            meter(ui, None, 6.0, ACCENT);
            let seconds = since.map_or(0, |s| s.elapsed().as_secs());
            ui.horizontal(|ui| {
                let text = if way == "USB" { t!("Checking your passphrase on the espvault…").into() } else { t!("Checking your passphrase on the espvault over {0}…", espcrypt_core::i18n::tr(way)) };
                let end = ui.max_rect().right();
                hint(text).one().show(ui);
                let left = format!("{seconds} s");
                let wide = hint(left.clone()).width(ui);
                ui.add_space((end - wide - ui.cursor().left()).max(4.0));
                hint(left).show(ui);
            });
            if seconds > 8 {
                hint(t!("Still working. After wrong tries it waits up to a minute first.")).show(ui);
            }
        }
        let _ = tries;
        ui.spacing_mut().item_spacing.y = 0.0;
        done
    }

    fn quick_unlock(&self, d: &Desk, board: &str) {
        let board = board.to_string();
        self.attempt(d, move |d| d.app.quick_unlock(&board));
    }

    fn attempt(&self, d: &Desk, work: impl FnOnce(&Desk) -> anyhow::Result<()> + Send + 'static) {
        {
            let mut t = self.now.lock();
            if t.since.is_some() {
                return;
            }
            *t = Try { since: Some(Instant::now()), ..Default::default() };
        }
        let (now, quick) = (self.now.clone(), self.quick.clone());
        d.flow(move |d| {
            let r = work(d);
            d.look();
            let mut t = now.lock();
            t.since = None;
            match r {
                Ok(()) => t.done = true,
                Err(e) => {
                    let text = crate::desk::clean(&e);
                    t.error = if text == "cancelled" { String::new() } else { capital(&text) };
                    quick.again();
                }
            }
            drop(t);
            d.wake();
        });
    }
}

/// What a page shows while the espvault is not unlocked. text: why it is needed.
pub fn locked(ui: &mut Ui, d: &Desk, fields: &mut Fields, text: &str) {
    match d.phase() {
        Phase::Locked => {
            let high = ui.available_height();
            ui.add_space(((high - 330.0) / 2.0 - 30.0).max(16.0));
            narrow(ui, 384.0, |ui| {
                card_with(ui, egui::Margin::symmetric(28, 32), |ui| {
                    big_mark(ui, icon::LOCK, 56.0);
                    gap(ui, 16.0);
                    words(t!("Your espvault is locked")).size(16.0).bold().color(INK).center().show(ui);
                    if !text.is_empty() {
                        gap(ui, 4.0);
                        words(text).color(MUTE).apart(1.6).center().show(ui);
                    }
                    gap(ui, 20.0);
                    fields.show(ui, d, "", t!("your espvault"), false);
                });
            });
        }
        p @ (Phase::None | Phase::Searching) => offline(ui, d, p == Phase::Searching),
        p @ (Phase::Setup | Phase::Storage) => {
            gap(ui, 40.0);
            narrow(ui, 384.0, |ui| {
                card_with(ui, egui::Margin::same(24), |ui| {
                    let text = if p == Phase::Storage { t!("Prepare the storage first") } else { t!("Choose a passphrase first") };
                    words(text).size(13.5).color(INK).center().show(ui);
                    gap(ui, 12.0);
                    centered(ui, |ui| {
                        if primary(t!("Continue")).show(ui) {
                            d.set(|s| (s.setup.done, s.setup.running) = (false, true));
                        }
                    });
                });
            });
        }
        _ => busy(ui, t!("Reading your espvault…"), 3),
    }
}

/// The same as one line above things that can be shown already.
pub fn locked_line(ui: &mut Ui, d: &Desk, text: &str) {
    let locked = d.phase() == Phase::Locked;
    let first = if locked { t!("Your espvault is locked.") } else { t!("Your espvault is not connected.") };
    let icon = if locked { icon::LOCK } else { icon::USB };
    note_with(ui, Tone::Plain, Some(icon), &format!("{first} {text}"), |ui| {
        if locked && primary(t!("Unlock")).small().show(ui) {
            d.ask_unlock();
        }
    });
}

pub fn offline(ui: &mut Ui, d: &Desk, searching: bool) {
    use espcrypt_core::app::Problem;
    let search = d.see(|s| s.search.clone());
    let joining = search.connecting.join(", ");
    // On the cable, so it goes before a board that is looked for over the air.
    let new = d.strangers().into_iter().next();
    let known = new.is_none();
    let here = if joining.is_empty() { new.or_else(|| d.asleep()) } else { None };
    let searching = searching && here.is_none();
    let problem = if searching && joining.is_empty() { search.problem.clone() } else { Problem::None };
    let title = match &problem {
        _ if !searching => t!("Not connected"),
        Problem::Blocked => t!("Local network is blocked"),
        Problem::Silent | Problem::Far if search.both => t!("No answer on Wi-Fi or Bluetooth"),
        Problem::Silent => t!("No answer on Wi-Fi"),
        Problem::Far => t!("Not within reach of Bluetooth"),
        Problem::Said(_) if search.on_ble => t!("Bluetooth is not working well"),
        Problem::Said(_) => t!("Wi-Fi is not working well"),
        Problem::None if !joining.is_empty() => t!("Connecting…"),
        Problem::None if search.both => t!("Checking Wi-Fi and Bluetooth…"),
        Problem::None if search.ble => t!("Checking Bluetooth…"),
        Problem::None => t!("Checking Wi-Fi…"),
    };
    let title = here.as_ref().map_or_else(|| title.to_string(), |port| t!("USB device on {0}", port));
    let text = match problem {
        _ if here.is_some() && known => t!("Is the screen of your espvault off? Touch it, then it connects by itself.").into(),
        _ if here.is_some() => t!("An espvault with a touch screen? Then connect it. A new board gets its firmware first.").into(),
        _ if !searching => t!("Plug in your espvault by USB. It connects by itself.").to_string(),
        Problem::Blocked => t!("Allow espcrypt in System Settings → Privacy & Security → Local Network, then open the app again.").into(),
        Problem::Silent => t!("Still trying. Check that the espvault has power, Wi-Fi is on for it and this computer is on the same network.").into(),
        Problem::Far => t!("Still trying. Check that the espvault has power and is near this computer.").into(),
        Problem::Said(s) => espcrypt_core::i18n::tr(&s).into_owned(),
        Problem::None if !joining.is_empty() => t!("Connecting to {0}…", joining),
        Problem::None => {
            let what = if search.paired > 1 { t!("{0} paired espvaults", search.paired) } else { "espvault".into() };
            t!("Looking for your {0}. Or plug it in by USB.", what)
        }
    };
    let high = ui.available_height();
    gap(ui, ((high - 230.0) / 2.0 - 20.0).max(16.0));
    let mark = if !searching { icon::USB } else if search.ble || search.both { icon::BLUETOOTH } else { icon::WIFI };
    let at = big_mark(ui, mark, 64.0);
    if searching {
        let c = at.right_bottom() - egui::vec2(8.0, 8.0);
        ui.painter().circle_filled(c, 14.0, BG);
        spin(ui, egui::Rect::from_center_size(c, egui::Vec2::splat(16.0)), ACCENT);
    }
    gap(ui, 16.0);
    words(title).size(17.0).bold().color(INK).center().show(ui);
    gap(ui, 4.0);
    narrow(ui, 320.0, |ui| words(text).color(MUTE).center().show(ui));
    gap(ui, 16.0);
    centered(ui, |ui| {
        let look = if here.is_some() { Look::Plain } else { Look::Primary };
        if let Some(port) = here {
            d.connect(ui, primary(t!("Connect")).icon(icon::USB), port);
        }
        if button(t!("Go to firmware")).look(look).icon(icon::CHIP).show(ui) {
            d.go("esp32");
        }
    });
}

//! The board as a security key: its PIN and its button.

use super::{connect_first, nothing, page};
use crate::desk::{Desk, Doing, Res, ask, clean_text};
use crate::icon;
use crate::kit::*;
use crate::sheets::PamSheet;
use egui::Ui;
use espcrypt_core::app::PasskeyBoard;
use espcrypt_core::i18n::tr;
use espcrypt_core::t;

#[derive(Default)]
pub struct SecurityKey {
    pub keys: Res<Vec<PasskeyBoard>>,
    /// The port of the one that is shown, and of the board that was chosen then.
    at: String,
    chosen: String,
    pin: [String; 3],
    doing: Doing,
}

impl SecurityKey {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if self.doing.done() == Some("pin") {
            self.pin = Default::default();
        }
        let port = d.see(|s| s.board().map(|b| b.port.clone()).unwrap_or_default());
        let seen = self.keys.see(d, 0, (self.doing.on(), &port), |a| Ok(a.passkey_boards()));
        let busy = self.doing.on();
        if let Some(l) = &seen.data {
            let has = |p: &str| l.iter().any(|k| k.at == p);
            if self.chosen != port && has(&port) || !has(&self.at) {
                self.at = if has(&port) { port.clone() } else { l.first().map(|k| k.at.clone()).unwrap_or_default() };
            }
            self.chosen = port;
        }
        page(ui, d, t!("Security key"), busy, |_| {}, |ui| {
            let Some(l) = seen.data else { return crate::kit::busy(ui, t!("Looking for security keys…"), 2) };
            let Some(k) = l.iter().find(|k| k.at == self.at) else {
                return if d.phase().connected() { nothing(ui, t!("Passkeys need an espvault with espcrypt on an ESP32-S3 or with a touch screen.")) } else { connect_first(ui) };
            };
            if l.len() > 1 {
                let all: Vec<_> = l.iter().map(|k| (k.at.clone(), k.label.clone())).collect();
                if select(ui, &mut self.at, &all) {
                    let at = self.at.clone();
                    d.flow(move |d| {
                        let id = d.see(|s| s.boards.iter().find(|b| b.board.port == at).map(|b| b.board.id.clone()));
                        if let Some(id) = id {
                            d.run("", |a| a.choose(&id));
                            d.look();
                        }
                    });
                }
                gap(ui, 14.0);
            }
            if !k.error.is_empty() {
                if failed(ui, &tr(&clean_text(&k.error))) {
                    self.keys.again();
                }
                return;
            }
            self.rows(ui, d, k, busy);
            self.pin(ui, d, k, busy);
            gap(ui, 16.0);
            if danger(if self.doing.is("reset") { t!("Confirm on the board…") } else { t!("Erase security key") }).on(!busy).full(ui).show(ui) {
                self.erase(d);
            }
        });
    }

    fn rows(&self, ui: &mut Ui, d: &Desk, k: &PasskeyBoard, busy: bool) {
        let st = &k.status;
        group(ui, |g| {
            let pin = match st.pin_retries {
                _ if !st.pin_set => t!("No PIN yet").to_string(),
                1 => t!("PIN set · 1 try left").into(),
                n => t!("PIN set · {0} tries left", n),
            };
            g.row(Row::new(t!("{0} of {1} passkeys", st.credentials, st.max_credentials)).icon(icon::KEY).sub(pin), |ui| {
                if button(t!("Blink")).tip(t!("The LED of the board blinks")).show(ui) {
                    let at = k.at.clone();
                    d.flow(move |d| {
                        d.run("", |a| a.wink(&at));
                    });
                }
            });
            if g.line(Row::new(t!("Show the passkeys")).press(true)) {
                d.go("passkeys");
            }
            let has = |e: &str| st.extensions.iter().any(|x| x == e);
            if !st.extensions.is_empty() {
                let mut can = vec![t!("Passkeys")];
                can.extend(has("hmac-secret").then_some(t!("unlocking password managers (PRF)")));
                can.extend(has("credProtect").then_some(t!("PIN-protected passkeys")));
                can.extend(has("largeBlobKey").then_some(t!("small data stored per passkey (largeBlob)")));
                g.line(Row::new(t!("Works with")).explain(can.join(", ")));
            }
            if g.line(Row::new(t!("Sign in to sudo with the espvault")).sub(t!("Linux and macOS, with pam-u2f")).press(true)) {
                d.open(PamSheet::default());
            }
            // One with a screen always asks.
            if d.status().screen {
                return;
            }
            if let Some(on) = g.toggle(st.touch == "button", t!("Press BOOT to sign in"), "", !busy) {
                let at = k.at.clone();
                self.doing.flow(d, "touch", move |d| {
                    let said = if on { t!("Button press required") } else { t!("Button press is now optional") };
                    d.run_say("", said, |a| a.set_passkey_touch(&at, if on { "button" } else { "auto" })).is_some()
                });
            }
        });
    }

    fn pin(&mut self, ui: &mut Ui, d: &Desk, k: &PasskeyBoard, busy: bool) {
        let set = k.status.pin_set;
        let mut go = false;
        head(ui, if set { t!("Change PIN") } else { t!("Set a PIN") });
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            let [old, new, again] = &mut self.pin;
            ui.add_enabled_ui(!busy, |ui| {
                ui.spacing_mut().item_spacing.y = 10.0;
                if set {
                    password(old).id("old").hint(t!("Current PIN")).show(ui);
                }
                password(new).id("new").hint(t!("New PIN (4–63)")).show(ui);
                let r = password(again).id("again").hint(t!("Repeat new PIN")).show(ui);
                go = entered(ui, &r);
            });
            let on = !busy && (4..=63).contains(&new.len()) && (!set || !old.is_empty());
            go = primary(if set { t!("Change PIN") } else { t!("Set PIN") }).spin(self.doing.is("pin")).on(on).full(ui).show(ui) || go && on;
        });
        if !go {
            return;
        }
        if self.pin[1] != self.pin[2] {
            return d.warn(t!("The PINs do not match"));
        }
        let ([old, new, _], at) = (self.pin.clone(), k.at.clone());
        self.doing.flow(d, "pin", move |d| {
            let said = if set { t!("PIN changed") } else { t!("PIN set") };
            d.run_say("", said, |a| a.set_passkey_pin(&at, set.then_some(&old), &new)).is_some()
        });
    }

    fn erase(&self, d: &Desk) {
        let (at, doing) = (self.at.clone(), self.doing.clone());
        d.flow(move |d| {
            let why = t!("Every passkey and the PIN on this key are erased for good. Accounts that use it for sign-in or 2FA need another method. Then confirm it on the espvault, within 30 seconds.");
            if d.ask(ask(t!("Erase all passkeys?"), why, t!("Erase, then confirm")).danger()) {
                doing.flow(d, "reset", move |d| d.run_say("", t!("Security key erased"), |a| a.reset_passkeys(&at)).is_some());
            }
        });
    }
}

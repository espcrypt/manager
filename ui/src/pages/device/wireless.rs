//! The board on Wi-Fi or Bluetooth, and the computers that may use it there.

use super::{connect_first, page};
use crate::desk::{Desk, Doing, OnBoard, Res, ask, clean_text};
use crate::icon;
use crate::kit::*;
use egui::Ui;
use espcrypt_core::app::{Network, Wireless, WirelessChange};
use espcrypt_core::board::{BLUETOOTH, Radio, RadioClient, WIFI};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct WirelessPage {
    pub now: Res<Wireless>,
    /// What is on the page, and whether the user changed it: WIFI, BLUETOOTH or
    /// nothing.
    on: &'static str,
    ssid: String,
    password: String,
    typed: bool,
    /// The same for the network for when that one is not there.
    spare: Network,
    spare_typed: bool,
    /// What was read when the fields were filled.
    from: Option<(String, &'static str, String, Option<String>)>,
    /// The code on the screen of a board.
    code: String,
    doing: Doing,
}

/// The board restarts with what was saved.
fn restarts(d: &Desk, now: &Res<Wireless>) {
    d.set(|s| s.restarting = Some(Instant::now() + Duration::from_secs(25)));
    now.forget();
}

impl WirelessPage {
    fn change(&self, d: &Desk, name: &'static str, id: String, change: WirelessChange, said: &'static str) {
        let now = self.now.clone();
        self.doing.flow(d, name, move |d| {
            let done = d.run_say("Wireless", said, |a| a.set_wireless(&id, change)).is_some();
            if done {
                restarts(d, &now);
            }
            done
        });
    }

    /// Whether the second network is another one now, or has another password.
    /// It is saved with its password, so a new name needs that too.
    fn other_spare(&self, r: &Radio) -> bool {
        r.spare.as_ref().is_some_and(|spare| self.spare.ssid.trim() != spare || self.spare_typed && !spare.is_empty())
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if let Some(done) = self.doing.done() {
            self.from = None;
            if done == "code" {
                self.code.clear();
            }
        }
        let busy = self.doing.on();
        let board = d.see(|s| s.board().cloned());
        let restarting = d.see(|s| s.restarting.is_some_and(|t| Instant::now() < t));
        page(ui, d, t!("Wireless"), busy, |_| {}, |ui| {
            let Some(b) = board else {
                if restarting {
                    return crate::kit::busy(ui, t!("The espvault restarts…"), 2);
                }
                connect_first(ui);
                return self.with_code(ui, d, busy);
            };
            let every = Duration::from_secs(if restarting { 3 } else { 30 });
            let id = b.id.clone();
            let seen = self.now.every(d, &b.id, 0, every, move |a| a.wireless(&id));
            let Some(w) = seen.data else {
                if restarting {
                    crate::kit::busy(ui, t!("The espvault restarts…"), 2);
                } else if seen.error.is_empty() {
                    crate::kit::busy(ui, t!("Reading the settings…"), 2);
                } else if failed(ui, &tr(&clean_text(&seen.error))) {
                    self.now.again();
                }
                return;
            };
            let air = b.remote();
            let Some(r) = &w.radio else {
                return note(ui, Tone::Warn, if air { t!("Plug the espvault in by USB to see these settings.") } else { t!("This firmware has no Wi-Fi or Bluetooth.") });
            };
            // Not over what is being typed.
            let from = (b.id.clone(), r.mode(), r.ssid.clone(), r.spare.clone());
            if self.from.as_ref() != Some(&from) {
                (self.on, self.ssid, self.typed) = (from.1, from.2.clone(), false);
                self.password.clear();
                self.spare = Network { ssid: from.3.clone().unwrap_or_default(), ..Default::default() };
                self.spare_typed = false;
                self.from = Some(from);
            }
            let can = !busy && !air;
            self.radio(ui, d, &b.id, &w, r, can);
            self.computers(ui, d, &b.id, &w, r, can);
            if !d.status().screen {
                self.with_code(ui, d, busy);
            }
        });
    }

    fn radio(&mut self, ui: &mut Ui, d: &Desk, id: &str, w: &Wireless, r: &Radio, can: bool) {
        let ble = r.mode() == BLUETOOTH;
        let signal = match r.rssi {
            0 => String::new(),
            -60.. => format!(" · {}", t!("good signal")),
            -72..=-61 => format!(" · {}", t!("fair signal")),
            _ if ble => format!(" · {}", t!("weak signal, put it closer to this computer")),
            _ => format!(" · {}", t!("weak signal, put it closer to the router")),
        };
        let state = if r.wifi_connected {
            t!("On {0} · {1}", r.network(), r.ip) + &signal
        } else if ble && r.ble_connected {
            t!("Bluetooth on, connected").to_string() + &signal
        } else if ble {
            t!("Bluetooth on").into()
        } else if r.mode() == WIFI {
            t!("Not on the network yet").into()
        } else {
            t!("Wireless off").into()
        };
        group(ui, |g| {
            g.row(Row::new(&r.name).icon(if ble { icon::BLUETOOTH } else { icon::WIFI }).sub(state), |ui| {
                if button(t!("New name")).on(can).show(ui) {
                    let (id, now, doing) = (id.to_string(), self.now.clone(), self.doing.clone());
                    d.flow(move |d| {
                        let why = t!("The name is how this espvault shows up on your network and over Bluetooth.");
                        if !d.ask(ask(t!("Give this espvault a new random name?"), why, t!("New name"))) {
                            return;
                        }
                        doing.flow(d, "name", move |d| {
                            let change = WirelessChange { new_name: true, ..Default::default() };
                            let done = d.run_say("Wireless", t!("New name set; the espvault restarts"), |a| a.set_wireless(&id, change)).is_some();
                            if done {
                                restarts(d, &now);
                            }
                            done
                        });
                    });
                }
            });
        });
        gap(ui, 14.0);
        if w.board.remote() {
            note(ui, Tone::Plain, &t!("Connected over {0}. Changing these needs the espvault on USB.", tr(w.board.way())));
            gap(ui, 14.0);
        }
        if r.safe_mode {
            note_with(ui, Tone::Warn, None, t!("Wireless is off after three crashes."), |ui| {
                // The same settings saved again end it.
                if button(t!("Turn it back on")).small().on(can).show(ui) {
                    let change = WirelessChange { features: r.only(r.mode()), ..Default::default() };
                    self.change(d, "retry", id.into(), change, t!("Radio turned back on; the espvault restarts"));
                }
            });
            gap(ui, 14.0);
        }
        if r.too_warm {
            note(ui, Tone::Warn, t!("Wireless is off for a while because the espvault got too warm. It comes back by itself; over USB it keeps working."));
            gap(ui, 14.0);
        }
        if !w.last_crash.is_empty() {
            note(ui, Tone::Warn, &t!("Last crash: {0}", w.last_crash));
            gap(ui, 14.0);
        }
        let mut save = false;
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            ui.add_enabled_ui(can, |ui| {
                ui.spacing_mut().item_spacing.y = 10.0;
                let mut all = vec![("", t!("Off").to_string()), (WIFI, "Wi-Fi".into())];
                if r.has_bluetooth() {
                    all.push((BLUETOOTH, "Bluetooth".into()));
                }
                seg(ui, &mut self.on, &all);
                if self.on == BLUETOOTH {
                    hint(t!("Cooler and uses less power than Wi-Fi, but slower and only near the computer. It needs no network.")).show(ui);
                }
                if self.on == WIFI {
                    input(&mut self.ssid).id("ssid").hint(t!("Network name (2.4 GHz)")).show(ui);
                    let field = password(&mut self.password).id("wifi").hint(if r.ssid.is_empty() { t!("Wi-Fi password") } else { t!("Password unchanged") }).show(ui);
                    self.typed |= field.changed();
                    save = entered(ui, &field);
                    if let Some(spare) = &r.spare {
                        gap(ui, 4.0);
                        label(t!("Spare network or hotspot")).show(ui);
                        hint(t!("The espvault uses this one when the first network is not there, such as the hotspot of your phone. Leave the name empty for none.")).show(ui);
                        input(&mut self.spare.ssid).id("spare").hint(t!("Network name (2.4 GHz)")).show(ui);
                        let same = !spare.is_empty() && self.spare.ssid.trim() == spare;
                        let field = password(&mut self.spare.password).id("spare-wifi").hint(if same { t!("Password unchanged") } else { t!("Wi-Fi password") }).show(ui);
                        self.spare_typed |= field.changed();
                        save |= entered(ui, &field);
                    }
                }
            });
            let changed = self.on != r.mode() || self.on == WIFI && (self.ssid.trim() != r.ssid || self.typed || self.other_spare(r));
            if changed {
                let on = can && (self.on != WIFI || !self.ssid.trim().is_empty());
                save = primary(t!("Save")).spin(self.doing.is("save")).on(on).full(ui).show(ui) || save && on;
            } else {
                save = false;
            }
        });
        if r.button {
            below(ui, t!("On a charger, without a computer, one click on BOOT changes between Wi-Fi, Bluetooth and off. The espvault restarts and is locked then."));
        }
        if save {
            let change = WirelessChange {
                features: r.only(self.on),
                ssid: (self.on == WIFI).then(|| self.ssid.clone()),
                password: (self.on == WIFI && self.typed).then(|| self.password.clone()),
                spare: (self.on == WIFI && self.other_spare(r)).then(|| self.spare.clone()),
                new_name: false,
            };
            self.change(d, "save", id.into(), change, t!("Saved; the espvault restarts"));
        }
    }

    fn computers(&mut self, ui: &mut Ui, d: &Desk, id: &str, w: &Wireless, r: &Radio, can: bool) {
        head(ui, t!("Paired computers"));
        group(ui, |g| {
            for c in &r.clients {
                let mine = w.paired.as_ref() == Some(&c.key_id);
                g.row(Row::new(&c.label).icon(icon::KEY).sub(if mine { t!("This computer") } else { &c.key_id }), |ui| {
                    if icon_button(icon::TRASH, t!("Remove")).look(Look::Quiet).on(can).show(ui) {
                        self.unpair(d, id, c, mine);
                    }
                });
            }
            if r.clients.is_empty() {
                g.item(|ui| hint(t!("No computer is paired yet.")).show(ui));
            }
        });
        gap(ui, 10.0);
        let pairing = self.doing.is("pair");
        let name = if pairing {
            t!("Pairing…")
        } else if w.paired.is_some() {
            t!("Pair this computer again")
        } else {
            t!("Pair this computer")
        };
        let look = if w.paired.is_some() { Look::Plain } else { Look::Primary };
        if d.status().screen && can {
            hint(t!("The espvault asks for a yes on its screen.")).center().show(ui);
            gap(ui, 8.0);
        }
        if button(name).look(look).spin(pairing).on(can).full(ui).show(ui) {
            let (id, now) = (id.to_string(), self.now.clone());
            self.doing.flow(d, "pair", move |d| {
                let done = d.run_say("Pair", t!("This computer is paired"), |a| a.pair_wireless(&id)).is_some();
                if done {
                    restarts(d, &now);
                }
                done
            });
        }
    }

    /// For a board with a screen, which then never has to be on a cable.
    fn with_code(&mut self, ui: &mut Ui, d: &Desk, busy: bool) {
        head(ui, t!("With a code on its screen"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            hint(t!("On an espvault with a touch screen: turn on Wi-Fi or Bluetooth, open Computers in its settings and add a computer. Type the code from its screen here.")).show(ui);
            let mut go = false;
            ui.add_enabled_ui(!busy, |ui| {
                let r = input(&mut self.code).id("code").limit(29).hint(t!("The code of 20 signs")).show(ui);
                go = entered(ui, &r);
            });
            let pairing = self.doing.is("code");
            let on = !busy && self.code.chars().filter(char::is_ascii_alphanumeric).count() == 20;
            if primary(if pairing { t!("Pairing…") } else { t!("Pair with this code") }).spin(pairing).on(on).full(ui).show(ui) || go && on {
                let (code, now) = (self.code.clone(), self.now.clone());
                self.doing.flow(d, "code", move |d| {
                    let done = d.run_say("Pair", t!("This computer is paired"), |a| a.pair_with_code(&code)).is_some();
                    now.forget();
                    d.look();
                    done
                });
            }
        });
    }

    fn unpair(&self, d: &Desk, id: &str, c: &RadioClient, mine: bool) {
        let (id, c, now, doing) = (id.to_string(), c.clone(), self.now.clone(), self.doing.clone());
        d.flow(move |d| {
            let (name, why) = if mine {
                (t!("Unpair this computer?").to_string(), t!("This computer then reaches the espvault only over USB, until you pair it again.").to_string())
            } else {
                (t!("Remove {0}?", c.label), t!("{0} can no longer reach this espvault over the air. The espvault restarts.", c.label))
            };
            if !d.ask(ask(name, why, t!("Remove")).danger().board(OnBoard::Confirm)) {
                return;
            }
            doing.flow(d, "unpair", move |d| {
                let done = d.run_say("Unpair", t!("Pairing removed"), |a| a.unpair_wireless(&id, Some(&c.key_id))).is_some();
                if done {
                    restarts(d, &now);
                }
                done
            });
        });
    }
}

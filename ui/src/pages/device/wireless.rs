//! The board on Wi-Fi, and the computers that may use it there.

use super::{connect_first, page};
use crate::desk::{Desk, Doing, OnBoard, Res, ask, clean_text};
use crate::icon;
use crate::kit::*;
use egui::Ui;
use espcrypt_core::app::{Wireless, WirelessChange};
use espcrypt_core::board::{Radio, RadioClient};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use std::time::{Duration, Instant};

const FEATURE: &str = "wifiMirror";

#[derive(Default)]
pub struct WirelessPage {
    pub now: Res<Wireless>,
    /// What is on the page, and whether the user changed it.
    on: bool,
    ssid: String,
    password: String,
    typed: bool,
    /// What was read when the fields were filled.
    from: Option<(String, bool, String)>,
    doing: Doing,
}

fn has_wifi(r: &Radio) -> bool {
    r.features.get(FEATURE).copied().unwrap_or_default()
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

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if self.doing.done().is_some() {
            self.from = None;
        }
        let busy = self.doing.on();
        let board = d.see(|s| s.board().cloned());
        let restarting = d.see(|s| s.restarting.is_some_and(|t| Instant::now() < t));
        page(ui, d, t!("Wireless"), busy, |_| {}, |ui| {
            let Some(b) = board else {
                return if restarting { crate::kit::busy(ui, t!("The espvault restarts…"), 2) } else { connect_first(ui) };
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
            let air = b.wifi();
            let Some(r) = &w.radio else {
                return note(ui, Tone::Warn, if air { t!("Plug the espvault in by USB to see these settings.") } else { t!("This firmware has no Wi-Fi.") });
            };
            // Not over what is being typed.
            let from = (b.id.clone(), has_wifi(r), r.ssid.clone());
            if self.from.as_ref() != Some(&from) {
                (self.on, self.ssid, self.typed) = (from.1, from.2.clone(), false);
                self.password.clear();
                self.from = Some(from);
            }
            let can = !busy && !air;
            self.radio(ui, d, &b.id, &w, r, can);
            self.computers(ui, d, &b.id, &w, r, can);
        });
    }

    fn radio(&mut self, ui: &mut Ui, d: &Desk, id: &str, w: &Wireless, r: &Radio, can: bool) {
        let signal = match r.rssi {
            0 => String::new(),
            -60.. => format!(" · {}", t!("good signal")),
            -72..=-61 => format!(" · {}", t!("fair signal")),
            _ => format!(" · {}", t!("weak signal, put it closer to the router")),
        };
        let state = if r.wifi_connected {
            t!("On {0} · {1}", r.ssid, r.ip) + &signal
        } else if has_wifi(r) {
            t!("Not on the network yet").into()
        } else {
            t!("Wi-Fi off").into()
        };
        group(ui, |g| {
            g.row(Row::new(&r.name).icon(icon::WIFI).sub(state), |ui| {
                if button(t!("New name")).on(can).show(ui) {
                    let (id, now, doing) = (id.to_string(), self.now.clone(), self.doing.clone());
                    d.flow(move |d| {
                        let why = t!("The name is how this espvault shows up on your network.");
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
        if w.board.wifi() {
            note(ui, Tone::Plain, t!("Connected over Wi-Fi. Changing these needs the espvault on USB."));
            gap(ui, 14.0);
        }
        if r.safe_mode {
            note_with(ui, Tone::Warn, None, t!("Wi-Fi is off after three crashes."), |ui| {
                // The same settings saved again end it.
                if button(t!("Turn it back on")).small().on(can).show(ui) {
                    let change = WirelessChange { features: [(FEATURE.into(), has_wifi(r))].into(), ..Default::default() };
                    self.change(d, "retry", id.into(), change, t!("Radio turned back on; the espvault restarts"));
                }
            });
            gap(ui, 14.0);
        }
        if r.too_warm {
            note(ui, Tone::Warn, t!("Wi-Fi is off for a while because the espvault got too warm. It comes back by itself; over USB it keeps working."));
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
                seg(ui, &mut self.on, &[(false, t!("Off").to_string()), (true, "Wi-Fi".into())]);
                if self.on {
                    input(&mut self.ssid).id("ssid").hint(t!("Network name (2.4 GHz)")).show(ui);
                    let r = password(&mut self.password).id("wifi").hint(if r.ssid.is_empty() { t!("Wi-Fi password") } else { t!("Password unchanged") }).show(ui);
                    self.typed |= r.changed();
                    save = entered(ui, &r);
                }
            });
            let changed = self.on != has_wifi(r) || self.on && (self.ssid.trim() != r.ssid || self.typed);
            if changed {
                let on = can && (!self.on || !self.ssid.trim().is_empty());
                save = primary(t!("Save")).spin(self.doing.is("save")).on(on).full(ui).show(ui) || save && on;
            } else {
                save = false;
            }
        });
        if save {
            let change = WirelessChange {
                features: [(FEATURE.into(), self.on)].into(),
                ssid: Some(self.ssid.clone()),
                password: self.typed.then(|| self.password.clone()),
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

    fn unpair(&self, d: &Desk, id: &str, c: &RadioClient, mine: bool) {
        let (id, c, now, doing) = (id.to_string(), c.clone(), self.now.clone(), self.doing.clone());
        d.flow(move |d| {
            let (name, why) = if mine {
                (t!("Unpair this computer?").to_string(), t!("This computer then reaches the espvault only over USB, until you pair it again.").to_string())
            } else {
                (t!("Remove {0}?", c.label), t!("{0} can no longer reach this espvault over Wi-Fi. The espvault restarts.", c.label))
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

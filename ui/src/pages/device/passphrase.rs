//! The passphrase of a board, whether it asks for BOOT, and how full it is.

use super::{connect_first, good_new, over_air, page};
use crate::desk::{Desk, Doing, Phase, ask};
use crate::kit::*;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::t;

#[derive(Default)]
pub struct Passphrase {
    old: String,
    new: String,
    again: String,
    /// To turn it off.
    off: String,
    doing: Doing,
}

const PART: &str = "\n\n";

impl Passphrase {
    /// Sets, changes or turns on the passphrase.
    fn save(&self, d: &Desk, how: &'static str) {
        if self.new != self.again {
            return d.warn(t!("The passphrases do not match"));
        }
        let (old, new) = (self.old.clone(), self.new.clone());
        self.doing.flow(d, how, move |d| {
            let done = match how {
                "setup" => d.run_say("", t!("Passphrase set"), |a| a.set_up_pin(&new)),
                "on" => d.run_say("", t!("Passphrase set"), |a| a.turn_on_pin(&new)),
                _ => d.run_say("", t!("Passphrase changed"), |a| a.change_pin(&old, &new)),
            };
            d.look();
            done.is_some()
        });
    }

    fn turn_off(&self, d: &Desk, pin: String) {
        let doing = self.doing.clone();
        d.flow(move |d| {
            let mut why = t!("Then anyone who has this espvault can use everything on it: vault keyfiles, passwords, SSH keys and the rest. Nobody is asked for a passphrase anymore.").to_string();
            why += PART;
            why += if d.status().chip_key.is_some_and(|k| k.state == "on") {
                t!("Its data stays sealed with its chip, so a copy of the flash is useless elsewhere.")
            } else {
                t!("Tip: turn on the chip key (Device → Firmware) so a copy of its flash cannot be read elsewhere.")
            };
            why += PART;
            why += t!("After you confirm, press BOOT on the board, then hold BOOT for 2 seconds.");
            if d.ask(ask(t!("Use without a passphrase?"), why, t!("Turn passphrase off")).danger()) {
                doing.flow(d, "off", move |d| {
                    let done = d.run_say("", t!("This espvault works without a passphrase now"), |a| a.turn_off_pin(&pin));
                    d.look();
                    done.is_some()
                });
            }
        });
    }

    fn confirm(&self, d: &Desk, on: bool) {
        let doing = self.doing.clone();
        d.flow(move |d| {
            let why = t!("Deleting keys, exporting private keys and similar steps then no longer ask you to press BOOT on the espvault. A program on this computer could then do them without you noticing.\n\nTurning on the chip key and secure boot always asks for BOOT.\n\nAfter you confirm, press BOOT on the board one last time, then hold BOOT for 2 seconds.");
            if on || d.ask(ask(t!("Stop asking for BOOT?"), why, t!("Turn off")).danger()) {
                doing.flow(d, "confirm", move |d| {
                    let said = if on { t!("The espvault asks for BOOT again") } else { t!("BOOT confirmation is off") };
                    let done = d.run_say("", said, |a| a.set_board_confirm(on));
                    d.look();
                    done.is_some()
                });
            }
        });
    }

    /// The fields for a new passphrase and the button under them. Gives whether
    /// it was pressed.
    fn fields(&mut self, ui: &mut Ui, how: &str, ready: bool, screen: bool) -> bool {
        let busy = self.doing.on();
        let mut enter = false;
        ui.add_enabled_ui(!busy, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            if how == "change" {
                password(&mut self.old).id("old").hint(t!("Current passphrase")).show(ui);
            }
            let first = if how == "setup" { t!("Passphrase") } else { t!("New passphrase") };
            password(&mut self.new).id("new").hint(first).show(ui);
            let r = password(&mut self.again).id("again").hint(t!("Repeat passphrase")).show(ui);
            enter = entered(ui, &r);
        });
        if screen && !self.new.is_empty() && !good_new(&self.new, screen) {
            words(t!("Only digits, 4 to 64: the screen of this espvault has no letters for it.")).size(12.0).color(WARN).show(ui);
        }
        let name = match how {
            "change" if self.doing.is(how) => t!("Re-encrypting…"),
            "change" => t!("Change passphrase"),
            "on" if self.doing.is(how) => t!("Confirm on the board…"),
            _ if self.doing.is(how) => t!("Setting…"),
            _ => t!("Set passphrase"),
        };
        let on = ready && !busy && good_new(&self.new, screen) && (how != "change" || !self.old.is_empty());
        primary(name).spin(self.doing.is(how)).on(on).full(ui).show(ui) || enter && on
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if self.doing.done().is_some() {
            for f in [&mut self.old, &mut self.new, &mut self.again, &mut self.off] {
                f.clear();
            }
        }
        let (phase, st, air) = (d.phase(), d.status(), over_air(d));
        let busy = self.doing.on();
        // A board with a screen always has a passphrase, and always asks.
        let options = st.board_options && !air && !st.screen;
        page(ui, d, t!("Passphrase & safety"), busy, |_| {}, |ui| {
            if !phase.connected() {
                return connect_first(ui);
            }
            card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 10.0;
                if phase == Phase::Storage {
                    hint(t!("Its storage is prepared once. Nothing is erased.")).show(ui);
                    if primary(t!("Prepare storage")).spin(busy).on(!busy).full(ui).show(ui) {
                        self.doing.flow(d, "storage", |d| {
                            let done = d.run_say("", t!("Storage prepared"), |a| a.prepare_storage());
                            d.look();
                            done.is_some()
                        });
                    }
                } else if phase == Phase::Setup {
                    hint(if st.screen { t!("4 to 64 digits. There is no recovery.") } else { t!("4 to 64 characters. There is no recovery.") }).show(ui);
                    if self.fields(ui, "setup", true, st.screen) {
                        self.save(d, "setup");
                    }
                    let off = self.doing.is("off");
                    if options && quiet(if off { t!("Confirm on the board…") } else { t!("Use without a passphrase") }).spin(off).on(!busy).full(ui).show(ui) {
                        self.turn_off(d, String::new());
                    }
                } else if st.no_passphrase {
                    hint(t!("This espvault has no passphrase: whoever has it can use it. Set one to protect it.")).show(ui);
                    if self.fields(ui, "on", options, st.screen) {
                        self.save(d, "on");
                    }
                } else if self.fields(ui, "change", true, st.screen) {
                    self.save(d, "change");
                }
            });
            if options && phase != Phase::Setup && phase != Phase::Storage && !st.no_passphrase {
                head(ui, t!("Without a passphrase"));
                card(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    ui.add_enabled_ui(!busy, |ui| password(&mut self.off).id("off").hint(t!("Current passphrase")).show(ui));
                    let off = self.doing.is("off");
                    let name = if off { t!("Confirm on the board…") } else { t!("Turn passphrase off") };
                    if danger(name).spin(off).on(!busy && self.off.len() >= 4).full(ui).show(ui) {
                        self.turn_off(d, self.off.clone());
                    }
                });
            }
            if busy {
                gap(ui, 10.0);
                hint(t!("Keep the espvault connected.")).center().show(ui);
            }
            if st.board_options && !st.screen {
                head(ui, t!("Safety"));
                group(ui, |g| {
                    let why = if st.skip_confirm { t!("Off: deleting and exporting happen without a press on the board") } else { t!("On: deleting and exporting ask for BOOT on the board") };
                    if let Some(on) = g.toggle(!st.skip_confirm, t!("Confirm dangerous steps with BOOT"), why, !busy && !air) {
                        self.confirm(d, on);
                    }
                });
                if air {
                    below(ui, t!("Connect the espvault with USB to change these."));
                }
            }
            if let Some((used, all)) = st.storage.room() {
                head(ui, t!("Storage"));
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        words(t!("Keys, passwords and passkeys together")).size(12.5).color(TEXT).show(ui);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            words(t!("{0} of {1}", bytes(used), bytes(all))).size(12.5).color(MUTE).show(ui);
                        });
                    });
                    gap(ui, 8.0);
                    room(ui, used, all);
                });
            }
            let sealed = st.chip_key.as_ref().is_some_and(|k| k.state == "on");
            below(ui, match (st.no_passphrase, sealed) {
                (true, true) => t!("Without a passphrase, keys and codes are protected only by having the board and its chip key. Keep the espvault with you."),
                (true, false) => t!("Without a passphrase, keys and codes are protected only by having the board. Keep the espvault with you."),
                _ => t!("Keys and codes are encrypted with your passphrase. The flash itself is not hardware-encrypted: keep the espvault with you."),
            });
        });
    }
}

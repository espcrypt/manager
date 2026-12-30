//! The board itself.

mod agent;
mod backup;
mod firmware;
mod key;
mod led;
mod passphrase;
mod tailnet;
mod wireless;

use crate::desk::{Desk, Phase, Res};
use crate::frame::short_port;
use crate::icon;
use crate::kit::*;
use crate::pages::firmware_name;
use egui::{Ui, vec2};
use espcrypt_core::app::AgentStatus;
use espcrypt_core::board::has_led;
use espcrypt_core::t;
use std::time::Duration;

#[derive(Default)]
pub struct Device {
    pub agent: agent::Agent,
    pub backup: backup::BackupPage,
    pub firmware: firmware::FirmwarePage,
    pub key: key::SecurityKey,
    pub led: led::LedPage,
    pub passphrase: passphrase::Passphrase,
    pub tailnet: tailnet::TailnetPage,
    pub wireless: wireless::WirelessPage,
    ssh: Res<AgentStatus>,
}

/// A page inside this one, with a way back.
fn page(ui: &mut Ui, d: &Desk, name: &str, busy: bool, right: impl FnOnce(&mut Ui), add: impl FnOnce(&mut Ui)) {
    if back_head(ui, name, busy, right) {
        d.hold(|s| s.screen = "");
    }
    body(ui, name, add);
}

/// Text in the middle, for a page that has nothing to show.
fn nothing(ui: &mut Ui, text: &str) {
    gap(ui, 32.0);
    hint(text).center().show(ui);
}

fn connect_first(ui: &mut Ui) {
    nothing(ui, t!("Connect your espvault first."));
}

/// Whether a passphrase has a length that a board takes.
pub fn good_length(pass: &str) -> bool {
    (4..=64).contains(&pass.len())
}

/// Whether a board takes it as a new one. A board with a screen has a keyboard
/// with only digits.
pub fn good_new(pass: &str, only_digits: bool) -> bool {
    good_length(pass) && (!only_digits || pass.bytes().all(|b| b.is_ascii_digit()))
}

/// The chosen board is used over the air.
fn over_air(d: &Desk) -> bool {
    d.see(|s| s.board().is_some_and(|b| b.remote()))
}

impl Device {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        match d.see(|s| s.screen) {
            "passphrase" => self.passphrase.show(ui, d),
            "firmware" => self.firmware.show(ui, d),
            "wireless" => self.wireless.show(ui, d),
            "tailnet" => self.tailnet.show(ui, d),
            "backup" => self.backup.show(ui, d),
            "key" => self.key.show(ui, d),
            "agent" => self.agent.show(ui, d),
            "led" => self.led.show(ui, d),
            _ => self.all(ui, d),
        }
    }

    fn all(&mut self, ui: &mut Ui, d: &Desk) {
        page_head(ui, t!("Device"), t!("Your espvault"), |_| {});
        body(ui, "device", |ui| {
            let (phase, st) = (d.phase(), d.status());
            let connected = phase.connected();
            self.board(ui, d, phase);
            let open = |g: &mut Group, row: Row, on: bool, screen: &'static str| {
                if g.line(row.press(on).on(on)) {
                    d.hold(|s| s.screen = screen);
                }
            };
            let (way, chip) = d.see(|s| s.board().map_or(("USB", String::new()), |b| (b.way(), b.chip.clone())));
            head(ui, t!("Manage"));
            group(ui, |g| {
                let safety = match phase {
                    Phase::Setup => t!("Not set yet"),
                    _ if st.no_passphrase => t!("No passphrase"),
                    _ if st.screen => t!("Passphrase and storage"),
                    _ => t!("Passphrase, BOOT confirmation, storage"),
                };
                open(g, Row::new(t!("Passphrase & safety")).icon(icon::SHIELD).sub(safety), connected, "passphrase");
                open(g, Row::new(t!("Firmware")).icon(icon::CHIP).sub(t!("Update, or set up a new board")), true, "firmware");
                let air = if way == "USB" { t!("Wi-Fi, Bluetooth and paired computers").into() } else { t!("Connected over {0}", espcrypt_core::i18n::tr(way)) };
                open(g, Row::new(t!("Wireless")).icon(if way == "Bluetooth" { icon::BLUETOOTH } else { icon::WIFI }).sub(air), connected, "wireless");
                if st.tailnet {
                    open(g, Row::new("Tailnet").icon(icon::EXTERNAL).sub(t!("Reach it when it is somewhere else")), connected, "tailnet");
                }
                open(g, Row::new(t!("Backup and sync")).icon(icon::SYNC).sub(t!("Backup file or a second espvault")), true, "backup");
                if has_led(&chip) {
                    open(g, Row::new(t!("LED")).icon(icon::BOLT).sub(t!("On, off and brightness per state")), connected, "led");
                }
            });
            head(ui, t!("Sign in with it"));
            group(ui, |g| {
                if d.see(|s| s.can_ssh()) {
                    let on = self.ssh.every(d, 0, 0, Duration::from_secs(3), |a| Ok(a.agent_status())).data.is_some_and(|a| a.running);
                    open(g, Row::new(t!("SSH agent")).icon(icon::TERMINAL).sub(if on { t!("On") } else { t!("Off") }), true, "agent");
                }
                open(g, Row::new(t!("Security key")).icon(icon::KEY).sub(t!("Passkey PIN and button")), true, "key");
            });
        });
    }

    fn board(&self, ui: &mut Ui, d: &Desk, phase: Phase) {
        if !phase.connected() {
            group(ui, |g| {
                let (name, sub) = if phase == Phase::None {
                    (t!("None connected"), t!("Plug it in by USB. A new ESP32 board is set up under Firmware."))
                } else {
                    (t!("Looking for your espvault…"), "")
                };
                let row = Row::new(name).explain(sub);
                g.line(if phase == Phase::None { row } else { row.mark(Mark::Busy) });
                strangers(g, d);
                if let Some(port) = d.asleep() {
                    offer(g, d, port, t!("Is the screen of your espvault off? Touch it or press Connect."));
                }
            });
            return;
        }
        let Some(b) = d.see(|s| s.board().cloned()) else { return };
        let st = d.status();
        card(ui, |ui| {
            ui.allocate_ui(vec2(ui.available_width(), 44.0), |ui| {
                let way = if b.transport() == "wifi" { format!("Wi-Fi {}", short_port(&b.port)) } else { b.way().into() };
                let warm = st.temperature().map_or(String::new(), |t| format!(" · {t} °C"));
                let left = st.battery.as_ref().map_or(String::new(), |b| {
                    let state = if !b.cable { "" } else if b.percent == 100 { t!("full") } else { t!("charging") };
                    format!(" · {} {}%{}{state}", t!("battery"), b.percent, if state.is_empty() { "" } else { ", " })
                });
                group_bare(ui, |g| {
                    let row = Row::new(crate::frame::board_name(&b)).icon(icon::CHIP).sub(format!("{} {} · {way}{warm}{left}", firmware_name(&st.firmware), st.version));
                    g.row(row, |ui| {
                        if button(t!("Disconnect")).show(ui) {
                            let id = b.id.clone();
                            d.flow(move |d| {
                                d.run("", |a| a.disconnect(&id));
                                d.look();
                            });
                        }
                    });
                });
            });
            if let Some((used, all)) = st.storage.room() {
                gap(ui, 14.0);
                room(ui, used, all);
                gap(ui, 8.0);
                sub(t!("{0} free of {1}", bytes(all - used), bytes(all))).show(ui);
            }
        });
        strange(ui, d);
    }
}

fn strange(ui: &mut Ui, d: &Desk) {
    if !d.strangers().is_empty() {
        gap(ui, 12.0);
        group(ui, |g| strangers(g, d));
    }
}

/// What can be a board with a touch screen, to connect it.
fn strangers(g: &mut Group, d: &Desk) {
    for port in d.strangers() {
        offer(g, d, port, t!("An espvault with a touch screen? Then connect it."));
    }
}

fn offer(g: &mut Group, d: &Desk, port: String, why: &str) {
    g.row(Row::new(t!("USB device on {0}", port)).icon(icon::CHIP).sub(why), |ui| d.connect(ui, button(t!("Connect")), port));
}

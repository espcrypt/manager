//! New firmware, the locks of the chip, a reset, and setting up a new board.

use super::{over_air, page};
use crate::desk::{Desk, Doing, OnBoard, Res, Work, ask};
use crate::flows::name_of;
use crate::frame::short_port;
use crate::kit::*;
use crate::pages::firmware_name;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::{App, ChipInfo, FlashPort, Harden, HardenStep};
use espcrypt_core::board::Status;
use espcrypt_core::esp::{PortInfo, Reset};
use espcrypt_core::firmware::{CYD, FULL, LITE, Release, default_for, newer, release_for};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FULL_CHIP: &str = "ESP32-S3";

#[derive(Default)]
struct Files {
    factory: Option<String>,
    update: Option<String>,
}

pub struct FirmwarePage {
    pub releases: Res<Vec<Release>>,
    pub harden: Res<Harden>,
    port: String,
    /// Since when the chosen board is gone; it may be starting again.
    gone: Option<Instant>,
    reset: Option<Reset>,
    pub chip: Option<(String, ChipInfo)>,
    look: Work<(String, ChipInfo)>,
    /// Which firmware to install, and whether the user chose it.
    kind: &'static str,
    by_hand: bool,
    touch: bool,
    more: bool,
    files: Arc<Mutex<Files>>,
    doing: Doing,
}

impl Default for FirmwarePage {
    fn default() -> Self {
        FirmwarePage {
            releases: Res::default(),
            harden: Res::default(),
            port: String::new(),
            gone: None,
            reset: None,
            chip: None,
            look: Work::default(),
            kind: LITE,
            by_hand: false,
            touch: true,
            more: false,
            files: Arc::default(),
            doing: Doing::default(),
        }
    }
}

fn small(text: &str) -> Words {
    words(text).size(12.5).apart(1.5)
}

/// What the page says about how a board keeps its secrets.
fn locks(st: &Status) -> Option<(String, bool)> {
    let state = st.chip_key.as_ref().map_or("", |k| k.state.as_str());
    let sealed = !matches!(state, "" | "absent");
    if !sealed && !st.secure_boot {
        return None;
    }
    let mut parts = Vec::new();
    if sealed {
        parts.push(match state {
            "on" => t!("Data sealed with its chip"),
            "partial" => t!("Some data is not sealed with its chip yet"),
            "fault" => t!("Its chip key cannot be used: nothing sealed is read or replaced"),
            _ => t!("Chip key state unknown"),
        });
    }
    parts.push(if st.secure_boot { t!("secure boot on") } else { t!("secure boot off") });
    if st.jtag_disabled {
        parts.push(t!("JTAG off"));
    }
    let mut text = parts.join(" · ");
    let note = st.chip_key.as_ref().map_or("", |k| k.note.as_str());
    if !note.is_empty() {
        text += &format!(" ({})", tr(note));
    }
    Some((capital(&text), matches!(state, "fault" | "partial")))
}

/// Boards that can do the chip key and secure boot themselves.
fn hardens(chip: &str) -> bool {
    matches!(chip, FULL_CHIP | "ESP32-C3")
}

/// A new security key wants a button press for every sign-in; the user chose not
/// to have that. It takes a while to start.
fn press_optional(d: &Desk) {
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(1500));
        let new = |k: &&espcrypt_core::app::PasskeyBoard| k.error.is_empty() && k.status.credentials == 0 && k.status.touch == "button";
        if let Some(k) = d.app.passkey_boards().iter().find(new) {
            d.run_say("", t!("Security key ready: button press is optional"), |a| a.set_passkey_touch(&k.at, "auto"));
            return;
        }
    }
}

impl FirmwarePage {
    /// Keeps to the board that was chosen, also while it starts again, and
    /// otherwise takes the one that was probably meant.
    fn follow(&mut self, d: &Desk) -> Vec<PortInfo> {
        let (ports, used, active, asked) = d.hold(|s| {
            let used: Vec<String> = s.boards.iter().map(|b| b.board.port.clone()).collect();
            (s.ports.clone(), used, s.board().map(|b| b.port.clone()).unwrap_or_default(), std::mem::take(&mut s.flash_port))
        });
        let has = |p: &str| ports.iter().any(|x| x.name == p);
        if !asked.is_empty() {
            self.choose(asked);
        }
        if !self.port.is_empty() && !has(&self.port) && (self.doing.on() || self.gone.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(6)) {
            return ports;
        }
        self.gone = None;
        if self.port.is_empty() || !has(&self.port) {
            let new = ports.iter().find(|p| p.likely && (!p.passkey || p.vault) && !used.contains(&p.name));
            let any = || ports.iter().find(|p| p.likely).map(|p| p.name.clone());
            let next = new.map(|p| p.name.clone()).or_else(|| has(&active).then_some(active)).or_else(any);
            self.choose(next.unwrap_or_default());
        }
        ports
    }

    fn choose(&mut self, port: String) {
        if port != self.port {
            (self.port, self.chip, self.by_hand) = (port, None, false);
        }
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if let Some(Ok(found)) = self.look.take().map(|r| r.map_err(|e| d.warn(&e))) {
            (self.chip, self.by_hand) = (Some(found), false);
        }
        match self.doing.done() {
            Some("flash" | "reset") => self.chip = None,
            _ => {}
        }
        let ports = self.follow(d);
        let busy = self.doing.on() || self.look.busy();
        let list = self.releases.see(d, 0, 0, |a| Ok(a.firmware_releases())).data;
        let board = d.see(|s| s.board().cloned());
        page(ui, d, t!("Firmware"), busy, |_| {}, |ui| {
            if let Some(b) = &board {
                let st = d.status();
                self.yours(ui, d, &b.chip, &st, list.as_deref(), busy);
                if hardens(&b.chip) {
                    self.chip_locks(ui, d, &b.id, &st, busy);
                }
            }
            if board.is_some() || self.doing.is("reset") {
                self.wipe(ui, d, busy);
            }
            self.new_board(ui, d, &ports, list.as_deref(), busy);
        });
    }

    fn yours(&mut self, ui: &mut Ui, d: &Desk, chip: &str, st: &Status, list: Option<&Vec<Release>>, busy: bool) {
        let own = self.files.lock().update.clone();
        let release = list.and_then(|l| release_for(l, chip, st));
        let better = release.is_some_and(|r| !r.version.is_empty() && newer(&r.version, &st.version));
        let boots = release.is_some_and(|r| r.bootable);
        let air = over_air(d);
        head(ui, t!("Your espvault"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;
            title(format!("{} {}", firmware_name(&st.firmware), st.version)).show(ui);
            sub(match (&own, release) {
                (Some(f), _) => name_of(f).to_string(),
                _ if list.is_none() => t!("Checking for updates…").into(),
                (_, Some(r)) if better => t!("{0} is available", r.version),
                (_, Some(_)) if boots => t!("Up to date").into(),
                _ => t!("No release for {0}", chip),
            }).show(ui);
            let updating = self.doing.is("update");
            let name = match release {
                _ if updating => t!("Updating…").to_string(),
                _ if own.is_some() => t!("Install file").into(),
                Some(r) if better => t!("Update to {0}", r.version),
                _ => t!("Reinstall").into(),
            };
            let look = if better || own.is_some() { Look::Primary } else { Look::Plain };
            let air = air && !st.air_updates;
            if button(name).look(look).spin(updating).on(!busy && !air && (own.is_some() || boots)).full(ui).show(ui) {
                self.update(d, st, own.clone(), release);
            }
            if air {
                small(t!("Plug it in by USB to update.")).color(WARN).show(ui);
            } else {
                small(t!("Everything on it is kept.")).color(MUTE).show(ui);
            }
            if let Some((text, bad)) = locks(st) {
                small(&text).color(if bad { WARN } else { MUTE }).show(ui);
                if st.sealed() {
                    small(t!("Backups and syncs of its vault data need it unlocked. It only takes signed updates from this app, never older firmware.")).color(MUTE).show(ui);
                }
            }
        });
    }

    fn update(&self, d: &Desk, st: &Status, own: Option<String>, release: Option<&Release>) {
        let what = match (&own, release) {
            (Some(f), _) => name_of(f).to_string(),
            (_, Some(r)) => format!("{} {}", firmware_name(&st.firmware), r.version),
            _ => firmware_name(&st.firmware).into(),
        };
        let (name, doing) = (d.see(|s| s.board().map(|b| b.label.clone()).unwrap_or_default()), self.doing.clone());
        d.flow(move |d| {
            let why = t!("Install {0} on the active espvault. Keyfiles, SSH keys, slots and the passphrase are kept. The espvault checks the signature, restarts and reconnects; open vaults are locked first.", what);
            // Only the boards with a screen take one over the air, and they ask.
            let board = if over_air(d) { OnBoard::After } else { OnBoard::No };
            if d.ask(ask(t!("Update {0}", name), why, t!("Update")).board(board)) {
                doing.flow(d, "update", move |d| {
                    let done = d.run_say("UpdateBoard", t!("Update accepted; the espvault is restarting"), |a| a.update_board(own.as_deref()));
                    d.look();
                    done.is_some()
                });
            }
        });
    }

    /// The chip key and secure boot: the board does both steps itself after its
    /// own checks and a BOOT press, and then starts again.
    fn chip_locks(&mut self, ui: &mut Ui, d: &Desk, id: &str, st: &Status, busy: bool) {
        let state = st.chip_key.as_ref().map(|k| k.state.clone());
        let seen = self.harden.see(d, id, (st.unlocked, &st.version, st.secure_boot, state, self.doing.on()), |a| a.harden());
        let (step, blocked, text) = match &seen.data {
            Some(h) => {
                let chip_key = h.step == HardenStep::ChipKey;
                let ready = h.ready();
                let text = match h.step {
                    HardenStep::ChipKey if ready => t!("Step 1 of 2: the chip key. A random secret is burned into the chip; from then on its data is sealed with it and opens on this chip only.").to_string(),
                    HardenStep::SecureBoot if ready => t!("Step 2 of 2: secure boot. From then on the chip only starts firmware signed by espcrypt.").into(),
                    HardenStep::ChipKey => t!("The chip key cannot be turned on: {0}", tr(&h.reason)),
                    HardenStep::SecureBoot => t!("Secure boot cannot be turned on: {0}", tr(&h.reason)),
                    HardenStep::Done => t!("Chip key and secure boot are on.").into(),
                    _ => tr(&h.reason).into_owned(),
                };
                (ready.then_some(chip_key), !ready && !matches!(h.step, HardenStep::Done | HardenStep::Unlock | HardenStep::Usb | HardenStep::Update), text)
            }
            None if !seen.error.is_empty() => (None, true, capital(&tr(&seen.error))),
            None => return,
        };
        head(ui, t!("Secure boot"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            small(&text).color(if blocked { WARN } else { MUTE }).show(ui);
            let now = self.doing.is("harden");
            if let Some(chip_key) = step {
                let name = match chip_key {
                    _ if now => t!("Confirm on the board…"),
                    true => t!("Turn on chip key"),
                    false => t!("Turn on secure boot"),
                };
                if danger(name).spin(now).on(!busy && !over_air(d)).full(ui).show(ui) {
                    self.turn_on(d, chip_key);
                }
            }
            if now {
                small(t!("The board restarts after BOOT; it reconnects by itself. Do not unplug it.")).color(MUTE).show(ui);
            }
        });
    }

    fn turn_on(&self, d: &Desk, chip_key: bool) {
        let doing = self.doing.clone();
        d.flow(move |d| {
            let (name, why, said) = if chip_key {
                (
                    t!("Turn on the chip key"),
                    t!("This is permanent: the eFuses of this chip can never be changed back. Its data stays, but is sealed with the chip: a backup restores on any espvault, the raw flash only on this one."),
                    t!("Chip key on; the data is sealed with the chip"),
                )
            } else {
                (
                    t!("Turn on secure boot"),
                    t!("This is permanent: this chip will only ever start firmware signed by espcrypt. Updates and a reset from this app keep working."),
                    t!("Secure boot is on"),
                )
            };
            let then = t!("Make sure you have a recent backup. After you confirm, press BOOT on the board, then hold BOOT for 2 seconds (within 30 seconds; older firmware wants one press). It restarts; leave it plugged in until the app sees it again.");
            if d.ask(ask(name, format!("{why}\n\n{then}"), t!("Turn on")).danger().board(OnBoard::After)) {
                doing.flow(d, "harden", move |d| {
                    let done = d.run_say("", said, |a| if chip_key { a.enable_chip_key() } else { a.enable_secure_boot() });
                    d.look();
                    done.is_some()
                });
            }
        });
    }

    /// A reset for the next owner. The board erases itself, so it also works with
    /// secure boot on and without the passphrase.
    fn wipe(&self, ui: &mut Ui, d: &Desk, busy: bool) {
        let (st, air, now) = (d.status(), over_air(d), self.doing.is("reset"));
        let connected = d.phase().connected();
        head(ui, t!("Factory reset"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            small(t!("Erases everything on this espvault, for its next owner or when the passphrase is lost. The firmware stays.")).color(MUTE).show(ui);
            if st.secure_boot {
                small(t!("Secure boot stays on too: it is burned into the chip for good. The next owner does not notice it.")).color(MUTE).show(ui);
            }
            if danger(if now { t!("Erasing…") } else { t!("Reset this espvault") }).spin(now).on(connected && !busy && !air && st.factory_reset).full(ui).show(ui) {
                let doing = self.doing.clone();
                d.flow(move |d| {
                    let Some(b) = d.see(|s| s.board().cloned()) else { return };
                    let mut why = t!("Everything on this espvault is erased for good: keyfiles, SSH keys, passwords, codes, passkeys, Wi-Fi and the passphrase. A vault whose keyfile is only on this espvault can never be opened again. Backups on this computer stay.").to_string();
                    why += "\n\n";
                    why += if d.status().screen { t!("After you confirm, hold the button on its screen.") } else { t!("After you confirm, press BOOT on the board, then hold BOOT for 5 seconds.") };
                    if d.ask(ask(t!("Reset {0}?", b.label), why, t!("Erase everything")).danger()) {
                        doing.flow(d, "reset", move |d| {
                            let done = d.run_say("", t!("Everything is erased: this espvault is as good as new"), |a| a.reset_board(&b.id));
                            if done.is_some() {
                                d.set(|s| s.setup.done = false);
                            }
                            d.look();
                            done.is_some()
                        });
                    }
                });
            }
            if now {
                small(if st.screen { t!("Hold the button on its screen. It restarts and erases itself, which can take two minutes. Do not unplug it.") } else { t!("Press BOOT on the board, then hold BOOT for 5 seconds. It restarts and erases itself, which can take two minutes. Do not unplug it.") }).color(MUTE).show(ui);
            } else if air {
                small(t!("Plug it in by USB to reset it.")).color(WARN).show(ui);
            } else if connected && !st.factory_reset {
                small(t!("Update the firmware above first.")).color(MUTE).show(ui);
            }
        });
    }

    fn new_board(&mut self, ui: &mut Ui, d: &Desk, ports: &[PortInfo], list: Option<&Vec<Release>>, busy: bool) {
        let boards = d.see(|s| s.boards.clone());
        let mine = boards.iter().find(|b| b.board.port == self.port);
        let old_key = ports.iter().any(|p| p.name == self.port && p.passkey && !p.vault);
        let chip = match (&self.chip, mine) {
            (Some((_, c)), _) => c.chip.clone(),
            (_, Some(b)) => b.board.chip.clone(),
            _ if old_key => FULL_CHIP.into(),
            _ => String::new(),
        };
        if !self.by_hand && !chip.is_empty() {
            self.kind = default_for(&chip);
        }
        let (custom, custom_update) = {
            let f = self.files.lock();
            (f.factory.clone(), f.update.clone())
        };
        let of_kind = |r: &&Release| r.firmware == self.kind;
        let built = list.and_then(|l| l.iter().filter(of_kind).find(|r| r.chip == chip));
        let ready = custom.is_some() || if chip.is_empty() { list.is_some_and(|l| l.iter().filter(of_kind).any(|r| r.bootable)) } else { built.is_some_and(|r| r.bootable) };
        let belongs = default_for(&chip);
        // Lite also runs on an ESP32-S3.
        let wrong = !chip.is_empty() && self.kind != belongs && !(self.kind == LITE && belongs == FULL);
        let info = self.chip.as_ref().map(|(_, c)| c.clone());
        let blocked = info.as_ref().is_some_and(|c| !c.blocked.is_empty());

        // One that has the firmware already does not have to be set up again.
        super::strange(ui, d);
        head(ui, t!("Set up a board (erases it)"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 12.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let looking = self.look.busy();
                let b = button(t!("Identify")).height(36.0).spin(looking).on(!busy && !self.port.is_empty());
                let wide = b.size(ui).x;
                ui.scope(|ui| {
                    ui.set_width(ui.available_width() - wide - 8.0);
                    let mut all = vec![(String::new(), if ports.is_empty() { t!("Plug a board in by USB") } else { t!("Choose a board") }.to_string())];
                    all.extend(ports.iter().map(|p| {
                        let what = match boards.iter().find(|b| b.board.port == p.name) {
                            Some(b) => format!("espvault {}", b.board.chip),
                            None if p.passkey && !p.vault => t!("security key").into(),
                            None if p.likely => t!("ESP32 board").into(),
                            None => p.kind.clone(),
                        };
                        (p.name.clone(), format!("{} · {what}", short_port(&p.name)))
                    }));
                    if !self.port.is_empty() && !ports.iter().any(|p| p.name == self.port) {
                        all.push((self.port.clone(), format!("{} · {}", short_port(&self.port), t!("restarting…"))));
                    }
                    let mut port = self.port.clone();
                    ui.add_enabled_ui(!busy, |ui| {
                        if select(ui, &mut port, &all) {
                            self.pick(d, port);
                        }
                    });
                });
                ui.add_space(8.0);
                if b.show(ui) {
                    let at = self.at();
                    self.look.start(d, "Chip", move |a| Ok((at.port.clone(), a.chip_info(&at)?)));
                }
            });
            if let Some(c) = &info {
                hint(t!("{0} · {1} MB flash", c.chip, c.flash_mb)).show(ui);
            }
            ui.add_enabled_ui(!busy, |ui| {
                if seg(ui, &mut self.kind, &[(LITE, t!("Lite · C3, C6").to_string()), (FULL, t!("Full · S3").into()), (CYD, t!("CYD · touch screen").into())]) {
                    self.by_hand = true;
                }
            });
            hint(match self.kind {
                FULL => t!("Everything, plus passkeys and typing codes with BOOT."),
                CYD => t!("For the 2.8 inch ESP32 board with a touch screen of Freenove (FNK0114). It works on its own, with a passphrase of digits."),
                _ => t!("Vaults, SSH and static keys; codes are copied from the app."),
            }).show(ui);
            if self.kind == FULL {
                check(ui, &mut self.touch, t!("BOOT press for every passkey sign-in"));
            }
            if wrong {
                small(&t!("This board is an {0}: choose {1}.", chip, match belongs { FULL => "Full", CYD => "CYD", _ => "Lite" })).color(WARN).show(ui);
            } else if list.is_some() && !chip.is_empty() && built.is_none() && custom.is_none() {
                small(&t!("There is no build for {0}.", chip)).color(WARN).show(ui);
            } else if list.is_some() && !ready {
                small(t!("No firmware downloaded yet. Connect to the internet or choose a file below.")).color(WARN).show(ui);
            }
            if let Some(c) = &info {
                if blocked {
                    small(&tr(&c.blocked)).color(BAD).show(ui);
                } else if c.secure_boot {
                    small(t!("Secure boot is on and stays on. Everything else is erased. Afterwards, unplug the board and plug it in again.")).color(MUTE).show(ui);
                }
            }
            if mine.is_some() {
                small(t!("This board is an espvault. Everything on it is erased.")).color(WARN).show(ui);
            }
            let now = self.doing.is("flash");
            let name = if now { t!("Installing…") } else if mine.is_some() { t!("Erase and install") } else { t!("Install") };
            let look = if mine.is_some() { Look::Alarm } else { Look::Primary };
            if button(name).look(look).spin(now).on(!busy && !self.port.is_empty() && !blocked && !wrong && ready).full(ui).show(ui) {
                self.flash(d, mine.map(|b| b.board.label.clone()), old_key, custom.clone());
            }
            disclosure(ui, &mut self.more, t!("Advanced options"));
        });
        if !self.more {
            return;
        }
        gap(ui, 10.0);
        group(ui, |g| {
            for (update, name, now) in [(false, t!("Factory image"), &custom), (true, t!("Update image"), &custom_update)] {
                let file = now.as_deref().map_or(t!("Latest release"), name_of).to_string();
                g.row(Row::new(name).sub(file), |ui| {
                    if button(t!("Choose")).show(ui) {
                        self.choose_file(d, update);
                    }
                    if now.is_some() && button(t!("Use the latest release")).show(ui) {
                        let mut f = self.files.lock();
                        if update { f.update = None } else { f.factory = None }
                    }
                });
            }
            g.row(Row::new(t!("Bootloader reset")), |ui| {
                ui.set_max_width(220.0);
                let all = [(None, t!("Automatic")), (Some(Reset::UsbJtag), t!("Native USB")), (Some(Reset::Classic), "USB-UART"), (Some(Reset::Manual), t!("Already in download mode"))];
                select(ui, &mut self.reset, &all.map(|(v, n)| (v, n.to_string())));
            });
            let other = !self.port.is_empty() && mine.is_none_or(|b| !b.active);
            if other && g.line(Row::new(if mine.is_some() { t!("Make this espvault active") } else { t!("Connect this board") }).press(true).on(!busy)) {
                let (port, id) = (self.port.clone(), mine.map(|b| b.board.id.clone()));
                self.doing.flow(d, "connect", move |d| {
                    let done = match id {
                        Some(id) => d.run_say("", t!("Active espvault selected"), |a| a.choose(&id)),
                        None => d.run_say("", t!("espvault connected"), |a| a.connect(&port)),
                    };
                    d.look();
                    done.is_some()
                });
            }
        });
    }

    fn at(&self) -> FlashPort {
        FlashPort { port: self.port.clone(), reset: self.reset, baud: 460_800 }
    }

    /// Another board in the list; one that is an espvault becomes the active one.
    fn pick(&mut self, d: &Desk, port: String) {
        let id = d.see(|s| s.boards.iter().find(|b| b.board.port == port && !b.active).map(|b| b.board.id.clone()));
        self.choose(port);
        if let Some(id) = id {
            d.flow(move |d| {
                d.run("", |a| a.choose(&id));
                d.look();
            });
        }
    }

    fn choose_file(&self, d: &Desk, update: bool) {
        let files = self.files.clone();
        d.flow(move |d| {
            let Some(f) = d.run("", App::pick_firmware) else { return };
            d.toast(&t!("Chosen: {0}", name_of(&f)));
            let mut now = files.lock();
            if update { now.update = Some(f) } else { now.factory = Some(f) }
        });
    }

    /// mine: the board is an espvault with this name.
    fn flash(&self, d: &Desk, mine: Option<String>, old_key: bool, file: Option<String>) {
        let (at, name, touch, doing) = (self.at(), self.kind, self.touch, self.doing.clone());
        d.flow(move |d| {
            let port = short_port(&at.port).to_string();
            let mut why = match &file {
                Some(f) => t!("The custom image {0} is installed on the ESP32 on {1}.", name_of(f), port),
                None => t!("The latest {0} is installed on the ESP32 on {1}.", name, port),
            };
            why += "\n\n";
            why += &match mine {
                Some(label) => t!("{0} is an espvault ({1}). Its stored data and passphrase are erased for good.", port, label),
                None if old_key => t!("{0} runs legacy security-key firmware. Its passkeys and PIN are erased for good; sites that use them will no longer accept this key.", port),
                None => t!("Everything on the board is erased.").into(),
            };
            why += " ";
            why += if name == CYD {
                t!("Afterwards the board is an espvault running espcrypt CYD, which you use on its own touch screen, with or without this computer. No eFuses are programmed.")
            } else if name == FULL {
                t!("Afterwards the board is an espvault running espcrypt: vaults, SSH keys, slots and passkeys. No eFuses are programmed.")
            } else {
                t!("Afterwards the board is an espvault running espcrypt lite: vaults, SSH keys and slots. No eFuses are programmed.")
            };
            if !d.ask(ask(t!("Install {0} on {1}", name, port), why, t!("Erase and install")).danger()) {
                return;
            }
            doing.flow(d, "flash", move |d| {
                let done = d.run_say("Flash", &t!("{0} installed; the espvault restarts and connects", name), |a| a.flash(&at, name, file.as_deref(), false)).is_some();
                if done && name == FULL && !touch {
                    d.flow(press_optional);
                }
                d.look();
                done
            });
        });
    }
}

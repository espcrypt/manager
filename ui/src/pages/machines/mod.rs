//! Virtual machines, on this computer and with their disk on a server.

pub mod edit;
pub mod form;
pub mod parts;

use super::remote::Remote;
use crate::desk::{Desk, Phase, Res, Topic, clean_text};
use crate::flows::copies::{self, InUse, Place, Places};
use crate::flows::{copy, machines as flow, name_of};
use crate::icon;
use crate::kit::*;
use crate::live::{self, Meters};
use crate::theme::*;
use crate::unlock::{Fields, locked, locked_line};
use edit::Edit;
use egui::{Rect, Sense, Stroke, Ui, UiBuilder, Vec2, pos2, vec2};
use espcrypt_core::i18n::tr;
use espcrypt_core::machine::ServerMachine;
use espcrypt_core::server::MACHINES;
use espcrypt_core::t;
use form::Form;
use parts::{Overview, gb};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// A machine that does not switch off after this many seconds may be stuck.
const STUCK: i64 = 15;

#[derive(Default)]
pub struct Machines {
    pub here: Res<Overview>,
    pub there: HashMap<String, Res<Vec<ServerMachine>>>,
    form: Option<Form>,
    edit: Option<Edit>,
    /// Machines of a board that is not here are shown too.
    others: bool,
    serial: String,
    fields: Fields,
}

/// The mark of a system.
pub fn brand(os: &str, distro: &str) -> &'static str {
    match (os, distro) {
        ("windows", _) => "windows",
        ("macos", _) => "apple",
        (_, "ubuntu") => "ubuntu",
        (_, "debian") => "debian",
        (_, "fedora") => "fedora",
        (_, "mint") => "linuxmint",
        (_, "arch") => "archlinux",
        (_, "opensuse") => "opensuse",
        (_, "kali") => "kalilinux",
        (_, "alpine") => "alpinelinux",
        ("linux", _) => "linux",
        _ => "",
    }
}

fn emulated(m: &ServerMachine) -> bool {
    m.notes.iter().any(|n| n.contains("emulated"))
}

/// What there is to say about a machine besides its name.
fn about(m: &ServerMachine, all: Option<&Places>) -> String {
    let state = if !m.server.is_empty() {
        let on = t!("on {0}", all.map_or(m.server_name.clone(), |p| p.names()));
        match () {
            _ if m.running => format!("{on} · {}", t!("running here")),
            _ if flow::elsewhere(m) => format!("{on} · {}", t!("in use on {0}", flow::owner(m))),
            _ => on,
        }
    } else {
        match () {
            _ if m.running => t!("running").into(),
            _ if !m.exists => t!("file not found").into(),
            _ if m.unlocked => t!("drive open").into(),
            _ if m.other_board => t!("of {0}", m.board),
            _ => t!("locked").into(),
        }
    };
    let system = capital(&tr(if m.distro.is_empty() { &m.os } else { &m.distro }));
    format!("{system} · {} CPU · {} · {} GB · {state}", m.cpus, gb(m.memory_mb), m.disk_gb)
}

impl Machines {
    /// For showing the pages without a machine.
    pub fn edit(&mut self, e: Edit) {
        self.edit = Some(e);
    }

    pub fn make(&mut self, f: Form) {
        self.form = Some(f);
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk, meters: &mut Meters, remote: &Remote) {
        let phase = d.phase();
        let ready = phase == Phase::Unlocked;
        let serial = d.see(|s| s.serial());
        if ready && serial != self.serial {
            if !self.serial.is_empty() {
                (self.form, self.edit, self.others) = (None, None, false);
            }
            self.serial.clone_from(&serial);
        }
        let stamp = d.turns(&[Topic::Machines, Topic::Vaults]);
        let here = self.here.every(d, 0, stamp, Duration::from_secs(4), |a| Ok(Overview::read(a))).data;
        self.there.retain(|id, _| remote.host(id).is_some());
        let mut far: Vec<(&str, Option<Arc<Vec<ServerMachine>>>, String)> = Vec::new();
        // The servers that did not answer the last time.
        let mut down: Vec<&str> = Vec::new();
        for h in &remote.hosts {
            let id = h.s.id.clone();
            let turn = d.turns(&[Topic::Machines, Topic::Servers]);
            let list = self.there.entry(id.clone()).or_default();
            let seen = list.every(d, &serial, turn, Duration::from_secs(12), move |a| a.list_server_machines(&id));
            if !seen.error.is_empty() {
                down.push(&h.s.id);
            }
            far.push((&h.s.name, seen.data, clean_text(&seen.error)));
        }
        let Some(ov) = here else {
            page_head(ui, t!("Virtual machines"), t!("Whole computers inside espcrypt, each on its own encrypted drive"), |_| {});
            return body(ui, "machines", |ui| busy(ui, t!("Looking for your machines…"), 3));
        };
        let all: Vec<&ServerMachine> = ov.machines.iter().chain(far.iter().flat_map(|(_, l, _)| l.iter().flat_map(|l| l.iter()))).collect();
        if let Some(e) = &mut self.edit {
            if e.show(ui, d, &ov, remote, &all) {
                self.edit = None;
            }
            return;
        }
        self.form.take_if(|f| f.made());
        if let Some(f) = &mut self.form {
            let taken: Vec<String> = all.iter().map(|m| m.name.clone()).collect();
            if f.show(ui, d, &ov, remote, &taken, ready) {
                self.form = None;
            }
            return;
        }

        // A board that is connected but not chosen has its machines behind "Choose".
        let boards = d.see(|s| s.boards.iter().map(|b| (b.board.label.clone(), b.board.id.clone())).collect::<Vec<_>>());
        let mut others: Vec<(String, Option<String>, usize)> = Vec::new();
        for m in ov.machines.iter().filter(|m| !m.own && !m.running) {
            match others.iter_mut().find(|o| o.0 == m.board) {
                Some(o) => o.2 += 1,
                None => {
                    let id = boards.iter().find(|(label, _)| *label == m.board).map(|b| b.1.clone());
                    others.push((m.board.clone(), id, 1));
                }
            }
        }
        let gone = |board: &str| others.iter().any(|o| o.0 == board && o.1.is_none());
        let twins = d.app.twins();
        let seen = |p: &Place| {
            let m = all.iter().find(|m| m.server == p.at.id && m.id == p.id)?;
            let well = m.error.is_empty() && !down.contains(&p.at.id.as_str());
            Some(InUse { here: m.running || m.here || d.is_busy(&flow::key(m)), away: flow::elsewhere(m), well })
        };
        let mut shown: Vec<(&ServerMachine, Option<Places>)> = Vec::new();
        for m in &all {
            if !m.server.is_empty() {
                shown.extend(copies::shown(&twins, MACHINES, &m.server, &m.id, seen).map(|p| (*m, p)));
            } else if m.own || m.running || m.unlocked || self.others && gone(&m.board) {
                shown.push((m, None));
            }
        }

        let mut make = false;
        page_head(ui, t!("Virtual machines"), t!("Whole computers inside espcrypt, each on its own encrypted drive"), |ui| {
            if ov.qemu.installed && ready && !shown.is_empty() {
                make |= primary(t!("New machine")).icon(icon::PLUS).show(ui);
                let opening = d.is_busy("machine");
                if button(t!("Open file")).icon(icon::FOLDER).spin(opening).on(!opening).show(ui) {
                    flow::open_file(d);
                }
            }
        });
        if !ready && shown.is_empty() && ov.qemu.installed {
            return body(ui, "machines", |ui| locked(ui, d, &mut self.fields, t!("It holds the keyfiles of your machines.")));
        }
        body(ui, "machines", |ui| {
            if !ov.qemu.installed {
                return install(ui, d, &ov);
            }
            if !ready {
                locked_line(ui, d, t!("Unlock it to start your machines."));
                gap(ui, 14.0);
            }
            for (name, _, error) in far.iter().filter(|(_, l, e)| ready && l.is_none() && !e.is_empty()) {
                note(ui, Tone::Warn, &t!("The machines on {0} cannot be shown: {1}", name, tr(error)));
                gap(ui, 12.0);
            }
            if shown.is_empty() {
                if !remote.listed || far.iter().any(|(_, l, e)| l.is_none() && e.is_empty()) {
                    busy(ui, t!("Looking on your servers…"), 2);
                } else {
                    let text = t!("Run Linux, Windows or anything else, safely locked away on an encrypted drive.");
                    empty(ui, icon::VM, t!("No machines yet"), text, |ui| {
                        make |= primary(t!("Make your first machine")).icon(icon::PLUS).show(ui);
                        ui.add_space(8.0);
                        if button(t!("Open a .vm32 file")).icon(icon::FOLDER).on(!d.is_busy("machine")).show(ui) {
                            flow::open_file(d);
                        }
                    });
                }
            }
            for (m, places) in &shown {
                self.machine(ui, d, meters, m, places.as_ref(), ready);
                gap(ui, 12.0);
            }
            for (board, id, n) in &others {
                self.other(ui, d, board, id.as_deref(), *n);
            }
        });
        if make {
            self.form = Some(Form::new(&ov));
        }
    }

    fn other(&mut self, ui: &mut Ui, d: &Desk, board: &str, id: Option<&str>, n: usize) {
        let text = if n == 1 { t!("1 machine of another espvault: {0}.", board) } else { t!("{0} machines of another espvault: {1}.", n, board) };
        let name = if id.is_some() { t!("Choose") } else if self.others { t!("Hide") } else { t!("Show") };
        centered(ui, |ui| {
            hint(text).one().show(ui);
            ui.add_space(6.0);
            if link(ui, name, 12.5) {
                match id {
                    Some(id) => {
                        let id = id.to_string();
                        d.flow(move |d| {
                            d.run("", |a| a.choose(&id));
                            d.changed();
                        });
                    }
                    None => self.others = !self.others,
                }
            }
        });
    }

    fn machine(&mut self, ui: &mut Ui, d: &Desk, meters: &mut Meters, m: &ServerMachine, places: Option<&Places>, ready: bool) {
        let busy = d.is_busy(&flow::key(m)) || d.is_busy("machine");
        let far = !m.server.is_empty();
        card(ui, |ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::hover());
            let mark = Rect::from_min_size(rect.min, Vec2::splat(44.0));
            ui.painter().rect_filled(mark, 11.0, if m.running { part(ACCENT, 15) } else { RAISED });
            let inside = Rect::from_center_size(mark.center(), Vec2::splat(22.0));
            match brand(&m.os, &m.distro) {
                "" => icon::VM.paint(ui, inside, if m.running { ACCENT } else { MUTE }),
                b => icon::brand(ui, b, inside),
            }
            let mut child = ui.new_child(UiBuilder::new().id_salt(("machine", &m.id)).max_rect(rect).layout(egui::Layout::right_to_left(egui::Align::Center)));
            child.spacing_mut().item_spacing.x = 8.0;
            self.buttons(&mut child, d, m, ready, busy);
            let end = child.min_rect().left().min(rect.right()) - 12.0;
            let left = mark.right() + 12.0;
            words(&m.name).size(15.0).bold().color(INK).one().paint(ui, Rect::from_min_max(pos2(left, rect.top() + 1.0), pos2(end, rect.top() + 23.0)));
            words(about(m, places)).size(12.5).color(MUTE).one().paint(ui, Rect::from_min_max(pos2(left, rect.top() + 24.0), pos2(end, rect.top() + 42.0)));
            under(ui, d, m, places, busy, ready);
            if far && m.running {
                meters.look(d);
                if let Some(now) = meters.now.get(&live::key("machine", &m.server, &m.id)) {
                    gap(ui, 12.0);
                    let at = ui.cursor().min;
                    ui.painter().hline(at.x..=at.x + ui.available_width(), at.y, Stroke::new(1.0, LINE));
                    gap(ui, 10.0);
                    now.show(ui);
                }
            }
        });
    }

    /// From right to left.
    fn buttons(&mut self, ui: &mut Ui, d: &Desk, m: &ServerMachine, ready: bool, busy: bool) {
        let away = flow::elsewhere(m);
        let far = !m.server.is_empty();
        if m.setup {
            if m.stopping > 0 {
                if danger(t!("Force stop")).icon(icon::POWER).tip(t!("Cut the power now")).show(ui) {
                    flow::stop(d, m, true);
                }
            } else if button(t!("Turn off")).icon(icon::POWER).tip(t!("The next start begins its setup again")).show(ui) {
                flow::stop(d, m, false);
            }
            if m.stalled.is_empty() {
                spinner(ui, 16.0, ACCENT);
            }
            return;
        }
        if m.running {
            let stopping = m.stopping > 0 && m.stopping < STUCK;
            menu(ui, |x| {
                if flow::can_ssh(m) && x.item(icon::TERMINAL, if m.ssh_command.is_empty() { t!("Set up SSH") } else { t!("Change SSH") }) {
                    flow::ssh(d, m);
                }
                if x.danger(icon::POWER, t!("Force stop")) {
                    flow::stop(d, m, true);
                }
            });
            if button(t!("Shut down")).icon(icon::POWER).spin(stopping).on(!stopping).show(ui) {
                flow::stop(d, m, false);
            }
            if m.screen && primary(t!("Connect")).icon(icon::VM).tip(t!("Show its screen in a window of its own")).show(ui) {
                flow::show(d, m);
            }
            return;
        }
        menu(ui, |x| {
            if !busy && x.item(icon::EDIT, t!("Edit")) {
                self.edit = Some(Edit::new(m));
            }
            if m.exists && !away && flow::can_ssh(m) && x.item(icon::TERMINAL, if m.ssh_command.is_empty() { t!("Set up SSH") } else { t!("Change SSH") }) {
                flow::ssh(d, m);
            }
            if far && x.item(icon::DOWNLOAD, t!("Bring to this computer")) {
                flow::bring_here(d, m);
            }
            if far && !busy && m.error.is_empty() {
                copies::menu(x, d, &flow::copied(m));
            }
            if !far && m.exists {
                if x.item(icon::UPLOAD, t!("Put on a server")) {
                    flow::to_server(d, m);
                }
                if x.item(icon::FILE, t!("Show file")) {
                    flow::reveal(d, m);
                }
            }
            if !busy && x.danger(icon::TRASH, t!("Delete…")) {
                flow::delete(d, m);
            }
        });
        if away {
            if button(t!("Take over")).spin(busy).on(ready && !busy).show(ui) {
                flow::start(d, m);
            }
        } else if !m.error.is_empty() {
            hint(capital(&tr(&m.error))).one().show(ui);
        } else if m.exists {
            if primary(t!("Start")).icon(icon::PLAY).spin(busy).on(ready && !busy).show(ui) {
                flow::start(d, m);
            }
        } else if primary(t!("Find file")).icon(icon::SEARCH).on(ready && !busy).show(ui) {
            flow::open_file(d);
        }
    }
}

/// What else there is to know about a machine.
fn under(ui: &mut Ui, d: &Desk, m: &ServerMachine, places: Option<&Places>, busy: bool, ready: bool) {
    let say = |ui: &mut Ui, text: &str| {
        gap(ui, 8.0);
        hint(text).show(ui);
    };
    if m.server.is_empty() && !m.file.is_empty() {
        let file = name_of(&m.file);
        let text = if m.exists { format!("{file} · {}", bytes(m.size)) } else { t!("{0} was moved, or its disk is not connected", file) };
        gap(ui, 8.0);
        hint(text).one().show(ui).on_hover_text(&m.file);
    }
    if m.server.is_empty() && m.exists && !m.running {
        if m.storage == "local" {
            gap(ui, 10.0);
            let system = if cfg!(target_os = "macos") { "macOS" } else if cfg!(windows) { "Windows" } else { "Linux" };
            let need = (m.disk_gb as f64 * 1.05 + 1.0).ceil();
            note_with(ui, Tone::Plain, None, &t!("This drive only opens on {0}. A portable copy opens everywhere and needs about {1} GB.", system, need), |ui| {
                if button(t!("Make portable")).small().on(ready && !busy).show(ui) {
                    flow::make_portable(d, m);
                }
            });
        } else if !m.portable {
            say(ui, t!("Start it once: then its disk and settings are together in one .vm32 file that opens on Mac, Windows and Linux."));
        }
    }
    if let Some((text, _)) = places.map(|p| p.stand(&m.server, &m.id)).or_else(|| copies::about(d, MACHINES, &m.server, &m.id)) {
        say(ui, &capital(&text));
    }
    for n in &m.notes {
        say(ui, &capital(&tr(n)));
    }
    if m.running && !m.setup && m.stopping >= STUCK {
        gap(ui, 10.0);
        note(ui, Tone::Warn, &t!("{0} does not shut down yet. Its system may be asking something on its screen, or be stuck. Force stop cuts the power; what is not saved is lost.", m.name));
    }
    if m.setup && !m.stalled.is_empty() && m.stopping == 0 {
        gap(ui, 10.0);
        note(ui, Tone::Warn, &tr(&m.stalled));
    } else if m.setup && m.stopping > 0 {
        say(ui, &tr(&m.setup_text));
    } else if m.setup {
        gap(ui, 10.0);
        let system = capital(&m.distro);
        words(if m.desktop { t!("Setting up {0} with its desktop…", system) } else { t!("Setting up {0}…", system) }).medium().color(INK).show(ui);
        gap(ui, 2.0);
        hint(tr(&m.setup_text)).one().show(ui);
        let long = if m.desktop { t!("10 to 20") } else { t!("2 to 5") };
        let text = if emulated(m) { t!("It imitates another processor here, so this takes many times longer than the usual {0} minutes.", long) } else { t!("This takes about {0} minutes. After that you can connect to its screen.", long) };
        gap(ui, 2.0);
        hint(text).show(ui);
    }
    if m.running && !m.setup && m.distro == "alpine" && !m.iso.is_empty() {
        say(ui, t!("Alpine asks “localhost login:” when it is ready. Sign in as root, without a password, and type setup-alpine to install it."));
    }
    if m.running && !m.setup && !m.ssh_command.is_empty() {
        gap(ui, 10.0);
        if command(ui, &m.ssh_command) {
            copy(d, m.ssh_command.clone());
        }
    }
    if m.auto && !m.running && !m.seeded {
        say(ui, if m.desktop {
            t!("The first start sets the system up by itself and then installs the desktop. That takes 10 to 20 minutes.")
        } else {
            t!("The first start sets the system up by itself. It takes a few minutes before you can log in.")
        });
    }
}

fn install(ui: &mut Ui, d: &Desk, ov: &Overview) {
    card(ui, |ui| {
        words(t!("One thing first: QEMU")).size(15.0).bold().color(INK).show(ui);
        gap(ui, 4.0);
        hint(t!("QEMU is the free, open source program that runs the machines. It works on Mac, Windows and Linux.")).show(ui);
        gap(ui, 14.0);
        if ov.qemu.can_install {
            let busy = d.is_busy("qemu");
            if primary(t!("Install QEMU")).icon(icon::DOWNLOAD).spin(busy).on(!busy).show(ui) {
                d.flow(|d| {
                    let _busy = d.busy("qemu");
                    d.run_say("InstallQEMU", t!("QEMU installed"), |a| a.install_qemu());
                    d.turn(Topic::Machines);
                });
            }
            gap(ui, 14.0);
            hint(t!("Or run this in a terminal:")).show(ui);
            gap(ui, 6.0);
        }
        if command(ui, &ov.qemu.install) {
            copy(d, ov.qemu.install.clone());
        }
    });
}

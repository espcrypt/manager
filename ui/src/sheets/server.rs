//! The sheets of a server: its addresses, taking it out, and the key of a
//! vault that is a folder.

use crate::desk::{Desk, Flag, Res, Topic, ask};
use crate::flows::servers::check;
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::i18n::tr;
use espcrypt_core::server::{Address, Contents, RemoveOptions, VaultKey, View as Server};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

/// Where a server is, as it is typed.
#[derive(Clone)]
pub struct Where {
    pub host: String,
    pub port: String,
    pub outside: String,
    pub outside_port: String,
}

impl Default for Where {
    fn default() -> Self {
        Where { host: String::new(), port: "22".into(), outside: String::new(), outside_port: "22".into() }
    }
}

pub fn port(text: &str) -> i64 {
    text.trim().parse().unwrap_or(0)
}

impl Where {
    pub fn good(&self) -> bool {
        let fine = |host: &str, p: &str| host.trim().is_empty() || (1..=65535).contains(&port(p));
        !(self.host.trim().is_empty() && self.outside.trim().is_empty()) && fine(&self.host, &self.port) && fine(&self.outside, &self.outside_port)
    }

    pub fn show(&mut self, ui: &mut Ui) {
        let line = |ui: &mut Ui, name: &str, example: &str, host: &mut String, port: &mut String| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.vertical(|ui| {
                    ui.set_width(ui.available_width() - 88.0);
                    field(ui, name, |ui| {
                        input(host).id(name).hint(example).show(ui);
                    });
                });
                ui.vertical(|ui| {
                    field(ui, t!("Port"), |ui| {
                        input(port).id((name, "port")).limit(5).show(ui);
                    });
                });
            });
        };
        line(ui, t!("Internal address, in your own network"), t!("nas.local or 192.168.1.20"), &mut self.host, &mut self.port);
        line(ui, t!("External address, from anywhere else"), t!("Public IP address, domain name or VPN address"), &mut self.outside, &mut self.outside_port);
        hint(t!("One is enough. With both, espcrypt checks which one reaches your server each time it connects, and changes over by itself when you go to another network.")).show(ui);
    }
}

pub struct ServerAddress {
    server: Server,
    at: Where,
    note: Arc<Mutex<Option<String>>>,
    busy: Flag,
}

impl ServerAddress {
    pub fn new(s: &Server) -> ServerAddress {
        // A server with one address has it in the box where it belongs.
        let at = if s.inside {
            let outside_port = if s.outside_port == 0 { 22 } else { s.outside_port };
            Where { host: s.host.clone(), port: s.port.to_string(), outside: s.outside.clone(), outside_port: outside_port.to_string() }
        } else {
            Where { outside: s.host.clone(), outside_port: s.port.to_string(), ..Default::default() }
        };
        ServerAddress { server: s.clone(), at, note: Arc::default(), busy: Flag::default() }
    }

    fn save(&self, d: &Desk) {
        if !self.at.good() {
            return;
        }
        let (id, at, note) = (self.server.id.clone(), self.at.clone(), self.note.clone());
        self.busy.flow(d, move |d, sheet| {
            let inside = Address::new(at.host.trim(), port(&at.port));
            let outside = Address::new(at.outside.trim(), port(&at.outside_port));
            let Some(said) = d.run("", |a| a.servers.set_addresses(&a.ctx, &id, &inside, &outside)) else { return };
            check(d, &id);
            if said.is_empty() {
                d.close(sheet);
            } else {
                *note.lock() = Some(said);
            }
        });
    }
}

impl Pane for ServerAddress {
    fn title(&self) -> String {
        t!("Addresses of {0}", self.server.name)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        let said = self.note.lock().clone();
        ui.add_enabled_ui(!self.busy.on() && said.is_none(), |ui| self.at.show(ui));
        if let Some(said) = said {
            note(ui, Tone::Plain, t!("Saved."));
            note(ui, Tone::Warn, &capital(&tr(&said)));
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if self.note.lock().is_some() {
            if f.main(t!("Close"), true, false) {
                d.close_sheet();
            }
            return;
        }
        let busy = self.busy.on();
        if f.show(button(t!("Cancel")).on(!busy)) {
            d.close_sheet();
        }
        if f.main(if busy { t!("Checking…") } else { t!("Save") }, self.at.good(), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.note.lock().is_some() { d.close_sheet() } else { self.save(d) }
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

/// Takes a server out of espcrypt, with what is on it or without.
pub struct RemoveServer {
    server: Server,
    contents: Res<Contents>,
    server_key: bool,
    board_key: bool,
    data: bool,
    busy: Flag,
}

impl RemoveServer {
    pub fn new(s: &Server) -> RemoveServer {
        // The data goes too, so that adding this server later starts clean.
        RemoveServer { server: s.clone(), contents: Res::default(), server_key: true, board_key: true, data: true, busy: Flag::default() }
    }

    fn reachable(&self) -> Option<Contents> {
        self.contents.now().map(|c| *c)
    }

    fn remove(&self, d: &Desk) {
        let Some(c) = self.reachable() else { return };
        let o = RemoveOptions { server_key: self.server_key && c.reachable, board_key: self.board_key, data: self.data && c.reachable };
        let s = self.server.clone();
        self.busy.flow(d, move |d, sheet| {
            let why = t!("All vaults, machines and files that espcrypt keeps in its folder on this server are deleted. This cannot be undone.");
            if o.data && !d.ask(ask(t!("Delete everything on {0}?", s.name), why, t!("Delete for good")).danger()) {
                return;
            }
            if d.open_and("RemoveServer", "", |a| a.remove_server(&s.id, o)).is_some() {
                d.toast(&t!("{0} removed", s.name));
                d.close(sheet);
                d.turn(Topic::Servers);
            }
        });
    }
}

impl Pane for RemoveServer {
    fn title(&self) -> String {
        t!("Remove {0} from espcrypt?", self.server.name)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let id = self.server.id.clone();
        self.contents.see(d, 0, 0, move |a| Ok(a.servers.contents(&a.ctx, &id).unwrap_or_default()));
        let there = self.reachable();
        match &there {
            None => working(ui, t!("Looking at what is on it…")),
            Some(c) if c.reachable => {
                let vaults = match c.vaults + c.containers {
                    1 => t!("1 vault").to_string(),
                    n => t!("{0} vaults", n),
                };
                let machines = if c.machines == 1 { t!("1 machine").to_string() } else { t!("{0} machines", c.machines) };
                words(t!("On the server: {0}, {1}.", vaults, machines)).show(ui);
                if c.busy {
                    note(ui, Tone::Warn, t!("Something is in use on another computer right now."));
                }
            }
            Some(_) => note(ui, Tone::Warn, t!("The server cannot be reached, so nothing can be taken off it now.")),
        }
        let on = there.is_some_and(|c| c.reachable);
        let (mut key, mut data) = (self.server_key && on, self.data && on);
        ui.add_enabled_ui(on, |ui| {
            if check_box(ui, &mut key, t!("Take the espvault key off the server (from authorized_keys)")) {
                self.server_key = key;
            }
        });
        check_box(ui, &mut self.board_key, t!("Delete the SSH key from my espvault"));
        ui.add_enabled_ui(on, |ui| {
            if check_box(ui, &mut data, t!("Also delete the vaults and machines on the server; backups of your espvault stay")) {
                self.data = data;
            }
        });
        if there.is_some() && !data {
            hint(t!("The encrypted data stays on the server. Without this espvault nobody can read it.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        if f.show(button(t!("Cancel")).on(!busy)) {
            d.close_sheet();
        }
        if f.alarm(t!("Remove"), self.reachable().is_some(), busy) {
            self.remove(d);
        }
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

fn check_box(ui: &mut Ui, on: &mut bool, text: &str) -> bool {
    crate::kit::check(ui, on, text)
}

/// What opens a folder vault without espcrypt.
pub struct FolderKey {
    name: String,
    key: VaultKey,
}

impl FolderKey {
    pub fn new(name: &str, key: VaultKey) -> FolderKey {
        FolderKey { name: name.into(), key }
    }
}

impl Pane for FolderKey {
    fn title(&self) -> String {
        t!("The key of {0}", self.name)
    }

    fn private(&self) -> bool {
        true
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        field(ui, t!("Password"), |ui| {
            if command(ui, &self.key.password) {
                let p = self.key.password.clone();
                d.flow(move |d| {
                    d.run_say("", t!("Copied, clears in 30 s"), |a| a.copy_secret(&p));
                });
            }
        });
        field(ui, t!("Open it on the server with"), |ui| {
            let line = format!("gocryptfs \"{}\" /mnt/vault", self.key.folder);
            if command(ui, &line) {
                crate::flows::copy(d, line);
            }
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.main(t!("Close"), true, false) {
            d.close_sheet();
        }
    }

    fn enter(&mut self, d: &Desk) {
        d.close_sheet();
    }
}

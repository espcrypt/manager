//! The pages.

pub mod lists;
pub mod remote;
pub mod servers;

use crate::desk::{Desk, Tab};
use crate::flows;
use crate::live::Meters;
use egui::{Context, Ui};
use espcrypt_core::t;

#[derive(Default)]
pub struct Pages {
    pub lists: lists::Lists,
    pub remote: remote::Remote,
    pub servers: servers::ServersPage,
}

/// What the firmware on a board is called.
pub fn firmware_name(id: &str) -> &'static str {
    match id {
        "vaultkey" | "espcrypt" => "espcrypt",
        "passkey" => t!("legacy passkey firmware"),
        _ => "espcrypt lite",
    }
}

impl Pages {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, tab: Tab) {
        self.remote.look(d);
        match tab {
            Tab::Servers => self.servers.show(ui, d, m, &self.remote),
            Tab::Machines | Tab::Send | Tab::CodeSign | Tab::Device | Tab::Settings => {}
            tab => self.lists.show(ui, d, m, &self.remote, tab),
        }
    }

    /// The keys for searching were pressed.
    pub fn search(&mut self, _: &Desk) {
        self.lists.search();
    }

    /// Files were dropped on the window.
    pub fn files(&mut self, d: &Desk, paths: Vec<String>) {
        match d.see(|s| s.tab) {
            Tab::Vaults => flows::files::dropped(d, paths),
            Tab::Servers => self.servers.files(d, paths),
            _ => {}
        }
    }

    pub fn setup(&mut self, _ctx: &Context, _d: &Desk, _round: u64) {}
}

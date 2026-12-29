//! The pages.

pub mod codesign;
pub mod device;
pub mod lists;
pub mod machines;
pub mod remote;
pub mod rescue;
pub mod send;
pub mod servers;
pub mod settings;
pub mod setup;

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
    pub machines: machines::Machines,
    pub send: send::Send,
    pub codesign: codesign::CodeSign,
    pub settings: settings::SettingsPage,
    pub device: device::Device,
    pub setup: setup::SetupPage,
    pub rescue: rescue::RescuePage,
}

/// What the firmware on a board is called.
pub fn firmware_name(id: &str) -> &'static str {
    match id {
        "vaultkey" | "espcrypt" => "espcrypt",
        "passkey" => t!("legacy passkey firmware"),
        "espcrypt cyd" => "espcrypt cyd",
        _ => "espcrypt lite",
    }
}

impl Pages {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, tab: Tab) {
        self.remote.look(d);
        match tab {
            Tab::Servers => self.servers.show(ui, d, m, &self.remote),
            Tab::Machines => self.machines.show(ui, d, m, &self.remote),
            Tab::Send => self.send.show(ui, d),
            Tab::CodeSign => self.codesign.show(ui, d),
            Tab::Settings => self.settings.show(ui, d),
            Tab::Device => self.device.show(ui, d),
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
            Tab::Send => self.send.files(d, paths),
            _ => {}
        }
    }

    /// A new board is set up over the pages.
    pub fn first(&mut self, ctx: &Context, d: &Desk, round: u64) {
        self.setup.show(ctx, d, round, &mut self.settings.browsers);
    }
}

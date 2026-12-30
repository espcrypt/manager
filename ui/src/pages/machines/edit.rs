//! Changing a machine that is off.

use super::parts::*;
use crate::desk::{Desk, Flag, Res, Topic, ask};
use crate::flows::machines as flow;
use crate::icon;
use crate::kit::*;
use crate::pages::remote::Remote;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::machine::{self, ServerMachine, UsbDevice, Vm};
use espcrypt_core::t;
use espcrypt_core::vault::View;
use parking_lot::Mutex;
use std::sync::Arc;

pub struct Edit {
    m: ServerMachine,
    vm: Vm,
    forwards: String,
    iso: Picked,
    usb: Res<Vec<UsbDevice>>,
    /// A keyboard or mouse that somebody really wants to give away.
    given: Arc<Mutex<Vec<String>>>,
    vaults: Res<Vec<View>>,
    expert: bool,
    busy: Flag,
    done: Arc<Mutex<bool>>,
}

impl Edit {
    pub fn new(m: &ServerMachine) -> Edit {
        Edit {
            vm: m.vm.clone(),
            forwards: m.forwards.join("\n"),
            iso: Picked::default(),
            usb: Res::default(),
            given: Arc::default(),
            vaults: Res::default(),
            expert: false,
            busy: Flag::default(),
            done: Arc::default(),
            m: m.clone(),
        }
    }

    /// For showing the page with everything on it.
    pub fn open(mut self) -> Edit {
        self.expert = true;
        self
    }

    fn save(&self, d: &Desk) {
        let mut vm = self.vm.clone();
        vm.forwards = self.forwards.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        let (m, done) = (self.m.clone(), self.done.clone());
        self.busy.flow(d, move |d, _| {
            if d.run_say("SaveMachine", t!("Saved"), |a| a.update_machine(flow::place(&m), &vm)).is_some() {
                if vm.name != m.name {
                    flow::rename_mirrors(d, &m, &vm.name);
                }
                *done.lock() = true;
            }
            d.turn(Topic::Machines);
        });
    }

    fn again(&self, d: &Desk) {
        let (m, desktop, done) = (self.m.clone(), self.vm.desktop, self.done.clone());
        self.busy.flow(d, move |d, _| {
            if flow::set_up_again(d, &m, desktop) {
                *done.lock() = true;
            }
        });
    }

    /// Gives whether it is over.
    pub fn show(&mut self, ui: &mut Ui, d: &Desk, ov: &Overview, remote: &Remote, all: &[&ServerMachine]) -> bool {
        if let Some(f) = self.iso.take() {
            self.vm.iso = f;
        }
        self.vm.usb.append(&mut self.given.lock());
        let busy = self.busy.on();
        let mut over = back_head(ui, &self.m.name, busy, |_| {}) && !busy;
        body(ui, "edit machine", |ui| {
            narrow(ui, 620.0, |ui| {
                card(ui, |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        roomy(ui);
                        self.fields(ui, d, ov, remote, all);
                    });
                    gap(ui, 14.0);
                    halves(ui, |[a, b]| {
                        if button(t!("Cancel")).on(!busy).full(a).show(a) {
                            over = true;
                        }
                        if primary(t!("Save")).on(!busy && !self.vm.name.trim().is_empty()).spin(busy).full(b).show(b) {
                            self.save(d);
                        }
                    });
                });
                let locks = t!("When your espvault locks or is unplugged, a running machine is shut down first, then its drive locks. The size of the drive cannot change.");
                let along = if self.m.server.is_empty() { "" } else { t!("These settings travel along with the machine, encrypted, so every computer starts it the same way.") };
                below(ui, format!("{locks} {along}").trim_end());
            });
        });
        over || std::mem::take(&mut *self.done.lock())
    }

    fn fields(&mut self, ui: &mut Ui, d: &Desk, ov: &Overview, remote: &Remote, all: &[&ServerMachine]) {
        let vm = &mut self.vm;
        field(ui, t!("Name"), |ui| {
            input(&mut vm.name).id("name").show(ui);
        });
        power(ui, ov, &mut vm.cpus, &mut vm.memory_mb);
        devices(ui, ov, &mut vm.network, &mut vm.bridge, &mut vm.gpu, &mut vm.pci);
        field(ui, t!("Installer disc (ISO)"), |ui| {
            let pick = || self.iso.ask(d, |a| a.choose_iso());
            if chosen(ui, &vm.iso, t!("No disc inserted"), if vm.iso.is_empty() { t!("Select ISO…") } else { t!("Change…") }, pick) {
                vm.iso.clear();
            }
        });
        if vm.auto {
            if ov.qemu.arches.len() > 1 {
                hint(t!("Processor type: {0}. It cannot change, because the system on the drive is made for it. For another type, make a new machine.", vm.arch)).show(ui);
            }
        } else {
            wrong_disc(ui, ov, &vm.iso, &mut vm.arch);
            processor(ui, ov, &mut vm.arch);
        }
        if vm.linux() && !cfg!(windows) {
            self.shares(ui, d, remote, all);
        }
        let vm = &mut self.vm;
        if vm.windows() {
            check(ui, &mut vm.bypass, t!("Skip the TPM and Secure Boot checks of Windows 11"));
        }
        if self.m.server.is_empty() {
            check(ui, &mut vm.lock_after, t!("Lock the drive again when the machine stops"));
        }
        if vm.auto {
            check(ui, &mut vm.desktop, t!("Install a desktop when the system is set up"));
        }
        if vm.auto || !self.m.iso.is_empty() {
            let name = match (vm.auto, vm.desktop) {
                (true, true) => t!("Set it up again, with its desktop"),
                (true, false) => t!("Set it up again"),
                _ => t!("Start from the installer disc next time"),
            };
            if button(name).icon(icon::REFRESH).full(ui).show(ui) {
                self.again(d);
            }
        }
        disclosure(ui, &mut self.expert, t!("Expert settings"));
        if self.expert {
            self.expert(ui, d);
        }
    }

    /// The vaults that the machine sees as folders.
    fn shares(&mut self, ui: &mut Ui, d: &Desk, remote: &Remote, all: &[&ServerMachine]) {
        let local = self.vaults.see(d, 0, d.turns(&[Topic::Vaults]), |a| Ok(a.list_vaults())).data;
        let mut list: Vec<(String, String)> = Vec::new();
        for v in local.iter().flat_map(|l| l.iter()).filter(|v| v.own && v.server.is_empty() && !all.iter().any(|m| m.vault_id == v.id)) {
            list.push((machine::share_key(v), format!("{} · {}", v.name, t!("this computer"))));
        }
        for h in &remote.hosts {
            for c in h.there.iter().flat_map(|t| t.drives.iter()).filter(|c| c.own) {
                list.push((format!("{}/{}", h.s.id, c.item.id), format!("{} · {}", c.item.name, h.s.name)));
            }
        }
        for k in &self.vm.shares {
            if !list.iter().any(|(x, _)| x == k) {
                list.push((k.clone(), t!("A vault that is not here now").into()));
            }
        }
        field(ui, t!("Vaults this machine can use"), |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            if list.is_empty() {
                hint(t!("You have no vaults yet.")).show(ui);
            }
            for (key, name) in &list {
                ticked(ui, &mut self.vm.shares, key, name);
            }
            hint(t!("The machine can read and change everything in a vault you tick, when that vault is open before the machine starts.")).show(ui);
        });
    }

    fn expert(&mut self, ui: &mut Ui, d: &Desk) {
        field(ui, t!("USB devices for the machine"), |ui| self.devices(ui, d));
        let vm = &mut self.vm;
        halves(ui, |[a, b]| {
            field(a, t!("Processor model"), |ui| {
                input(&mut vm.cpu_model).id("model").mono().hint(t!("automatic (host)")).show(ui);
            });
            field(b, t!("Threads per core"), |ui| {
                select(ui, &mut vm.threads, &[(0, t!("Automatic").to_string()), (1, "1".into()), (2, t!("2 (hyper-threading)").into())]);
            });
        });
        field(ui, t!("Network card address (MAC)"), |ui| {
            input(&mut vm.mac).id("mac").mono().hint(t!("automatic, e.g. {0}", "52:54:00:12:34:56")).show(ui);
        });
        if vm.network == "nat" {
            field(ui, t!("Ports of this computer that lead into the machine"), |ui| {
                input(&mut self.forwards).id("forwards").mono().rows(3).hint("tcp:8080:80").show(ui);
                gap(ui, 6.0);
                hint(t!("One on each line: tcp:8080:80 leads port 8080 of this computer to port 80 of the machine.")).show(ui);
            });
        }
        field(ui, t!("Extra QEMU arguments"), |ui| {
            input(&mut vm.extra).id("extra").mono().rows(3).hint("-device usb-audio -boot menu=on").show(ui);
            gap(ui, 6.0);
            hint(t!("Added at the end of the QEMU command, so you can add devices or override settings. A wrong argument can stop the machine from starting.")).show(ui);
        });
    }

    fn devices(&mut self, ui: &mut Ui, d: &Desk) {
        ui.spacing_mut().item_spacing.y = 6.0;
        let Some(list) = self.usb.see(d, 0, 0, |_| Ok(machine::list_usb())).data else {
            return working(ui, t!("Looking for USB devices…"));
        };
        let away = self.vm.usb.iter().filter(|id| !list.iter().any(|x| x.id == **id));
        let away: Vec<UsbDevice> = away.map(|id| UsbDevice { id: id.clone(), name: t!("Not connected now").into(), ..Default::default() }).collect();
        if list.is_empty() && away.is_empty() {
            hint(t!("No USB devices found.")).show(ui);
        }
        for x in list.iter().chain(&away) {
            let on = self.vm.usb.contains(&x.id);
            ui.add_enabled_ui(on || !x.last, |ui| {
                let name = if x.last { t!("{0} (your only keyboard or mouse)", x.name) } else { x.name.clone() };
                let mut now = on;
                if !check(ui, &mut now, &format!("{name} · {}", x.id)) {
                    return;
                }
                if !now {
                    self.vm.usb.retain(|id| *id != x.id);
                } else if !x.input {
                    self.vm.usb.push(x.id.clone());
                } else {
                    // This computer cannot type or point with it any more.
                    let (x, given) = (x.clone(), self.given.clone());
                    d.flow(move |d| {
                        let why = t!("It is a keyboard or mouse of this computer. As long as it is ticked here it only works in the machine.");
                        if d.ask(ask(t!("Give {0} to the machine?", x.name), why, t!("Give it"))) {
                            given.lock().push(x.id);
                            d.wake();
                        }
                    });
                }
            });
        }
        if button(t!("Refresh")).icon(icon::REFRESH).small().show(ui) {
            self.usb.forget();
        }
        let why = match () {
            _ if cfg!(windows) => t!("A ticked device is for the machine only. Take the tick away and this computer has it back. When you save, Windows asks once whether espcrypt may do that."),
            _ if cfg!(target_os = "linux") => t!("The machine takes the device over while it runs; this computer cannot use it then. The first time, your system asks for your password."),
            _ => t!("The machine takes the device over while it runs; this computer cannot use it then."),
        };
        words(why).size(12.5).color(MUTE).show(ui);
    }
}

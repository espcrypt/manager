//! What making a machine and changing one have in common.

use crate::desk::Desk;
use crate::flows::name_of;
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::App;
use espcrypt_core::machine::{self, Info, PciDevice, ServerMachine, iso_arch};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

/// What this computer can do, and the machines on it.
pub struct Overview {
    pub qemu: Info,
    pub machines: Vec<ServerMachine>,
    pub pci: Vec<PciDevice>,
    pub cpus: i64,
    pub memory_mb: i64,
    pub free_gb: Option<i64>,
}

impl Overview {
    pub fn read(a: &App) -> Overview {
        Overview {
            qemu: machine::detect(),
            machines: a.list_machines().into_iter().map(|status| ServerMachine { status, ..Default::default() }).collect(),
            pci: machine::list_pci(),
            cpus: std::thread::available_parallelism().map_or(1, |n| n.get() as i64),
            memory_mb: machine::memory_mb(),
            free_gb: machine::free_gb(""),
        }
    }

    pub fn max_memory(&self) -> i64 {
        if self.memory_mb > 0 { (self.memory_mb / 1024).max(2) * 1024 } else { 64 * 1024 }
    }
}

/// A file or folder that somebody chose, for the page to take over.
#[derive(Clone, Default)]
pub struct Picked(Arc<Mutex<Option<String>>>);

impl Picked {
    pub fn ask(&self, d: &Desk, f: impl FnOnce(&App) -> anyhow::Result<String> + Send + 'static) {
        let me = self.clone();
        d.flow(move |d| {
            if let Some(path) = d.run("", f) {
                *me.0.lock() = Some(path);
                d.wake();
            }
        });
    }

    pub fn take(&self) -> Option<String> {
        self.0.lock().take()
    }
}

pub fn gb(mb: i64) -> String {
    if mb % 1024 == 0 { format!("{} GB", mb / 1024) } else { format!("{:.1} GB", mb as f64 / 1024.0) }
}

fn amount(ui: &mut Ui, name: &str, now: &mut i64, min: i64, max: i64, step: i64) {
    field(ui, name, |ui| {
        let max = max.max(min);
        *now = (*now).clamp(min, max);
        let wide = (max - min).max(1) as f32;
        let (new, _) = slider(ui, (*now - min) as f32 / wide, ui.available_width(), step as f32 / wide);
        if let Some(t) = new {
            *now = (min + ((t * wide) as f64 / step as f64).round() as i64 * step).clamp(min, max);
        }
    });
}

pub fn power(ui: &mut Ui, ov: &Overview, cpus: &mut i64, memory: &mut i64) {
    halves(ui, |[a, b]| {
        amount(a, &t!("Processors: {0}", cpus), cpus, 1, ov.cpus, 1);
        amount(b, &t!("Memory: {0}", gb(*memory)), memory, 1024, ov.max_memory(), 512);
    });
}

/// The network and the graphics.
pub fn devices(ui: &mut Ui, ov: &Overview, network: &mut String, bridge: &mut String, gpu: &mut String, pci: &mut Vec<String>) {
    let named = |l: &[(&str, &str)]| l.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
    halves(ui, |[a, b]| {
        field(a, t!("Network"), |ui| {
            let mut ways = vec![("nat", t!("Internet only (NAT)"))];
            if ov.qemu.can_bridge {
                ways.push(("bridged", t!("On my network (bridged)")));
            }
            ways.extend([("hostonly", t!("Only this computer")), ("none", t!("No network"))]);
            select(ui, network, &named(&ways));
        });
        field(b, t!("Graphics"), |ui| {
            let mut ways = vec![("std", t!("Standard")), ("virtio", t!("Fast (virtio)")), ("vga", t!("Compatible (VGA)"))];
            if ov.qemu.can_gl {
                ways.push(("virtio-gl", t!("Fast with 3D")));
            }
            if ov.qemu.can_pci || gpu == "passthrough" {
                ways.push(("passthrough", t!("Real graphics card (passthrough)")));
            }
            ways.push(("none", t!("None (headless)")));
            select(ui, gpu, &named(&ways));
        });
    });
    if network == "bridged" {
        let mac = cfg!(target_os = "macos");
        field(ui, if mac { t!("Network interface") } else { t!("Bridge") }, |ui| {
            input(bridge).id("bridge").hint(if mac { "en0" } else { "br0" }).show(ui);
        });
    }
    if gpu == "passthrough" {
        field(ui, t!("Cards for the machine"), |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            hint(t!("Choose the card and its audio. They must use the vfio-pci driver and sit in their own IOMMU group.")).show(ui);
            for c in ov.pci.iter().filter(|c| matches!(c.class, "GPU" | "Audio")) {
                let driver = if c.driver.is_empty() { t!("no driver") } else { &c.driver };
                ticked(ui, pci, &c.address, &format!("{} · {} {} ({driver})", c.address, c.class, c.name));
            }
        });
    }
}

/// A box for something that is in the list or not. Gives whether it was pressed.
pub fn ticked(ui: &mut Ui, list: &mut Vec<String>, id: &str, text: &str) -> bool {
    let mut on = list.iter().any(|x| x == id);
    let pressed = check(ui, &mut on, text);
    if pressed {
        if on { list.push(id.into()) } else { list.retain(|x| x != id) }
    }
    pressed
}

/// A file or folder with a button to choose it. Gives whether it was taken away.
pub fn chosen(ui: &mut Ui, now: &str, none: &str, name: &str, pick: impl FnOnce()) -> bool {
    let mut gone = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        if button(name).show(ui) {
            pick();
        }
        let room = ui.available_width() - if now.is_empty() { 0.0 } else { 40.0 };
        let (rect, r) = ui.allocate_exact_size(egui::vec2(room, 32.0), egui::Sense::hover());
        let (text, color) = if now.is_empty() { (none, MUTE) } else { (name_of(now), TEXT) };
        words(text).size(12.5).color(color).one().paint(ui, rect);
        if !now.is_empty() {
            r.on_hover_text(now);
            gone = icon_button(icon::X, t!("Remove")).look(Look::Quiet).show(ui);
        }
    });
    gone
}

pub fn processor(ui: &mut Ui, ov: &Overview, arch: &mut String) {
    let here = ov.qemu.host_arch;
    if ov.qemu.arches.len() < 2 {
        return;
    }
    field(ui, t!("Processor type"), |ui| {
        let kinds: Vec<_> = ov.qemu.arches.iter().map(|a| (a.to_string(), if *a == here { t!("{0} (this computer, fast)", a) } else { t!("{0} (emulated, slow)", a) })).collect();
        select(ui, arch, &kinds);
    });
    if arch != here && !arch.is_empty() {
        note(ui, Tone::Warn, &t!("This computer has to imitate that processor, so everything is many times slower. Choose {0} unless you really need {1}.", here, arch));
    }
}

/// The disc is for another kind of processor than the machine has.
pub fn wrong_disc(ui: &mut Ui, ov: &Overview, iso: &str, arch: &mut String) {
    let right = iso_arch(iso);
    if right.is_empty() || right == arch || iso.is_empty() {
        return;
    }
    let text = if right == "aarch64" { t!("This disc is for ARM processors, but the machine is not.") } else { t!("This disc is for Intel and AMD processors, but the machine is not.") };
    note_with(ui, Tone::Warn, None, text, |ui| {
        if ov.qemu.has(right) && button(t!("Change the machine")).small().show(ui) {
            *arch = right.into();
        }
    });
}

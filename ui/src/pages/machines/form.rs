//! Making a machine.

use super::parts::*;
use crate::desk::{Desk, Doing, Res};
use crate::flows::server_title;
use crate::icon;
use crate::kit::*;
use crate::pages::remote::Remote;
use crate::sheets::ssh_choice;
use crate::theme::*;
use egui::{Rect, Stroke, StrokeKind, Ui, Vec2, pos2, vec2};
use espcrypt_core::i18n::tr;
use espcrypt_core::machine::{self, DISTROS, Distro, KEY, OPEN, Request, iso_arch};
use espcrypt_core::t;

const MAC: bool = cfg!(target_os = "macos");

pub struct Form {
    r: Request,
    /// The server that keeps the disk, or empty.
    place: String,
    iso: Picked,
    folder: Picked,
    /// The free space in another folder.
    free: Res<Option<i64>>,
    more: bool,
    doing: Doing,
}

impl Form {
    pub fn new(ov: &Overview) -> Form {
        let r = Request {
            os: "linux".into(),
            distro: "ubuntu".into(),
            storage: "any".into(),
            cipher: "fast".into(),
            ssh: KEY.into(),
            disk_gb: 40,
            memory_mb: 4096,
            cpus: 2.min(ov.cpus),
            network: "nat".into(),
            gpu: "virtio".into(),
            arch: ov.qemu.host_arch.into(),
            ..Default::default()
        };
        Form { r, place: String::new(), iso: Picked::default(), folder: Picked::default(), free: Res::default(), more: false, doing: Doing::default() }
    }

    /// For showing the page with everything on it.
    pub fn open(mut self) -> Form {
        (self.more, self.r.auto) = (true, true);
        self
    }

    fn distro(&self) -> Option<&'static Distro> {
        DISTROS.iter().find(|d| self.r.os == "linux" && self.r.iso.is_empty() && d.id == self.r.distro)
    }

    /// The name when none is typed: the system and the kind of processor, that
    /// no other machine has.
    fn auto_name(&self, taken: &[String]) -> String {
        let os = match self.r.os.as_str() {
            "linux" => self.distro().map_or("Linux", |d| d.name),
            "windows" => "Windows",
            _ => t!("Machine"),
        };
        let base = format!("{os} {}", self.r.arch);
        let names = std::iter::once(base.clone()).chain((2..).map(|n| format!("{base} {n}")));
        names.into_iter().find(|n| !taken.iter().any(|t| t.eq_ignore_ascii_case(n))).unwrap_or_default()
    }

    /// Choices that do not go together are put right.
    fn settle(&mut self, ov: &Overview, remote: &Remote) {
        let r = &mut self.r;
        if let Some(f) = self.iso.take() {
            let arch = iso_arch(&f);
            if ov.qemu.has(arch) {
                r.arch = arch.into();
            }
            if r.os == "windows" && is_11(&f) {
                (r.win11, r.bypass) = (true, true);
            }
            r.iso = f;
        }
        if let Some(f) = self.folder.take() {
            r.folder = f;
        }
        let fits = |d: &&Distro| d.arches.contains(&r.arch.as_str());
        if r.os != "linux" {
            (r.distro, r.auto) = (String::new(), false);
            if r.gpu == "virtio" {
                r.gpu = "std".into();
            }
        } else if !r.iso.is_empty() {
            r.distro.clear();
        } else if !DISTROS.iter().filter(fits).any(|d| d.id == r.distro) {
            r.distro = DISTROS.iter().find(fits).map_or("", |d| d.id).into();
        }
        if r.os != "windows" {
            (r.win11, r.bypass) = (false, false);
        }
        if remote.host(&self.place).is_none() {
            self.place.clear();
        }
        if !self.distro().is_some_and(|d| d.auto) {
            self.r.auto = false;
        }
    }

    fn good(&self) -> bool {
        let r = &self.r;
        (r.os == "linux" || !r.iso.is_empty()) && (!r.auto || !r.user.trim().is_empty() && (r.ssh == OPEN || !r.password.is_empty()))
    }

    fn create(&mut self, d: &Desk, name: String) {
        let mut r = self.r.clone();
        r.name = r.name.trim().to_string();
        if r.name.is_empty() {
            r.name = name;
        }
        if r.gpu != "passthrough" {
            r.pci.clear();
        }
        let place = self.place.clone();
        self.doing.flow(d, "make", move |d| {
            let place = Some(place.as_str()).filter(|p| !p.is_empty());
            let (job, said) = if place.is_some() { ("MakeServerMachine", t!("Machine ready on the server")) } else { ("MakeMachine", t!("Machine ready")) };
            let made = d.open_and(job, t!("Unlock your espvault to make the machine."), |a| a.create_machine(place, r.clone())).is_some();
            if made {
                d.toast(said);
            }
            d.changed();
            made
        });
    }

    /// Whether the machine was made, also when that was while the user looked at
    /// another page.
    pub fn made(&self) -> bool {
        self.doing.done().is_some()
    }

    /// Gives whether it is over.
    pub fn show(&mut self, ui: &mut Ui, d: &Desk, ov: &Overview, remote: &Remote, taken: &[String], ready: bool) -> bool {
        self.settle(ov, remote);
        let busy = self.doing.on();
        let mut over = back_head(ui, t!("New machine"), busy, |_| {}) && !busy;
        body(ui, "new machine", |ui| {
            narrow(ui, 620.0, |ui| {
                card(ui, |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        roomy(ui);
                        self.fields(ui, d, ov, remote, taken);
                    });
                    gap(ui, 14.0);
                    halves(ui, |[a, b]| {
                        if button(t!("Cancel")).on(!busy).full(a).show(a) {
                            over = true;
                        }
                        if primary(t!("Create machine")).on(ready && !busy && self.good()).spin(busy).full(b).show(b) {
                            let name = self.auto_name(taken);
                            self.create(d, name);
                        }
                    });
                });
                let speed = if ov.qemu.accel == "tcg" { t!("No hardware acceleration was found, so it will be slow.").to_string() } else { t!("It runs with {0} hardware acceleration.", ov.qemu.accel.to_uppercase()) };
                below(ui, &format!("{} {speed}", t!("Disk and settings go into one encrypted .vm32 file with its keyfile on your espvault, so the machine only starts while your espvault is unlocked.")));
            });
        });
        over
    }

    fn fields(&mut self, ui: &mut Ui, d: &Desk, ov: &Overview, remote: &Remote, taken: &[String]) {
        let name = self.auto_name(taken);
        field(ui, t!("Name"), |ui| {
            input(&mut self.r.name).id("name").hint(name).show(ui);
        });
        field(ui, t!("System"), |ui| {
            seg(ui, &mut self.r.os, &[("linux", "Linux"), ("windows", "Windows"), ("other", t!("Other"))].map(|(a, b)| (a.to_string(), b.to_string())));
        });
        let linux = self.r.os == "linux";
        if linux {
            field(ui, t!("Which Linux"), |ui| self.systems(ui));
        }
        field(ui, if linux { t!("Or your own ISO file") } else { t!("ISO file (the installer)") }, |ui| {
            let none = if linux { t!("Not needed when you pick a Linux above") } else { t!("Required") };
            let pick = || self.iso.ask(d, |a| a.choose_iso());
            if chosen(ui, &self.r.iso, none, if self.r.iso.is_empty() { t!("Select ISO…") } else { t!("Change…") }, pick) {
                self.r.iso.clear();
            }
        });
        wrong_disc(ui, ov, &self.r.iso, &mut self.r.arch);
        if self.r.os == "windows" {
            check(ui, &mut self.r.win11, t!("This is Windows 11"));
            if self.r.win11 {
                check(ui, &mut self.r.bypass, t!("Skip its TPM and Secure Boot checks, without which it refuses to install"));
            }
        }
        if self.distro().is_some_and(|d| d.auto) {
            self.automatic(ui);
        }
        power(ui, ov, &mut self.r.cpus, &mut self.r.memory_mb);
        self.drive(ui, d, ov, remote);
        disclosure(ui, &mut self.more, t!("More options"));
        if self.more {
            devices(ui, ov, &mut self.r.network, &mut self.r.bridge, &mut self.r.gpu, &mut self.r.pci);
            processor(ui, ov, &mut self.r.arch);
            if self.place.is_empty() {
                self.storage(ui, d);
            }
        }
    }

    fn systems(&mut self, ui: &mut Ui) {
        let all: Vec<&Distro> = DISTROS.iter().filter(|d| d.arches.contains(&self.r.arch.as_str())).collect();
        for pair in all.chunks(2) {
            halves(ui, |both| {
                for (ui, x) in both.iter_mut().zip(pair) {
                    let on = self.r.distro == x.id && self.r.iso.is_empty();
                    let size = vec2(ui.available_width(), 50.0);
                    let pressed = press(ui, size, "", |ui, rect, over| {
                        let (back, edge) = if on { (part(ACCENT, 10), ACCENT) } else { (if over { HOVER } else { RAISED }, LINE) };
                        ui.painter().rect(rect, 8.0, back, Stroke::new(1.0, edge), StrokeKind::Inside);
                        icon::brand(ui, super::brand("linux", x.id), Rect::from_center_size(pos2(rect.left() + 24.0, rect.center().y), Vec2::splat(20.0)));
                        let text = rect.with_min_x(rect.left() + 46.0).with_max_x(rect.right() - 8.0);
                        words(x.name).medium().color(INK).one().paint(ui, Rect::from_min_size(text.min + vec2(0.0, 7.0), vec2(text.width(), 18.0)));
                        let about = if x.auto { format!("{} · {}", tr(x.note), t!("automatic")) } else { tr(x.note).into_owned() };
                        words(about).size(11.5).color(MUTE).one().paint(ui, Rect::from_min_size(text.min + vec2(0.0, 26.0), vec2(text.width(), 16.0)));
                    });
                    if pressed {
                        self.r.distro = x.id.into();
                        self.r.iso.clear();
                    }
                }
            });
            gap(ui, 8.0);
        }
    }

    fn automatic(&mut self, ui: &mut Ui) {
        check(ui, &mut self.r.auto, t!("Install it automatically, with the user you choose"));
        if !self.r.auto {
            return;
        }
        halves(ui, |[a, b]| {
            field(a, t!("User name"), |ui| {
                input(&mut self.r.user).id("user").show(ui);
            });
            if self.r.ssh != OPEN {
                field(b, t!("Password"), |ui| {
                    password(&mut self.r.password).id("password").show(ui);
                });
            }
        });
        ssh_choice(ui, &mut self.r.ssh, &self.r.user);
        check(ui, &mut self.r.desktop, t!("With a desktop (takes a few more minutes the first time)"));
        self.r.desktop = self.r.desktop && self.r.auto;
    }

    fn drive(&mut self, ui: &mut Ui, d: &Desk, ov: &Overview, remote: &Remote) {
        if !remote.hosts.is_empty() {
            field(ui, t!("Keep the disk on"), |ui| {
                let mut places = vec![(String::new(), t!("This computer").to_string())];
                places.extend(remote.hosts.iter().map(|h| {
                    let name = server_title(&h.s);
                    (h.s.id.clone(), if h.s.health.connected { name } else { t!("{0} (not reachable)", name) })
                }));
                select(ui, &mut self.place, &places);
            });
        }
        let there = remote.host(&self.place);
        let free = match (&there, self.r.folder.is_empty()) {
            (Some(h), _) => Some(h.s.health.free >> 30).filter(|f| *f > 0),
            (None, true) => ov.free_gb,
            (None, false) => {
                let folder = self.r.folder.clone();
                self.free.see(d, &self.r.folder, 0, move |_| Ok(machine::free_gb(&folder))).data.and_then(|f| *f)
            }
        };
        // Here the drive is a bit larger than what fits in it.
        let most = free.map_or(512, |f| {
            let fits = if there.is_some() { f - 2 } else { ((f - 2) as f64 / 1.07) as i64 };
            (fits / 4 * 4).clamp(8, 4096)
        });
        size_slider(ui, &mut self.r.disk_gb, 8, most, t!("Size of its drive"));
        if there.is_some() {
            hint(t!("The machine runs on this computer; only its disk lives on the server, encrypted here before it leaves. It runs on one computer at a time. Use a network cable for the best speed.")).show(ui);
        } else if let Some(free) = free {
            hint(t!("{0} GB is free there. The drive takes its full size right away.", free)).show(ui);
        }
    }

    fn storage(&mut self, ui: &mut Ui, d: &Desk) {
        let here = if MAC { "macOS Extended" } else if cfg!(windows) { "NTFS" } else { "ext4" };
        halves(ui, |[a, b]| {
            field(a, t!("Use this machine on"), |ui| {
                select(ui, &mut self.r.storage, &[("any".to_string(), t!("This and other computers (exFAT)").to_string()), ("local".into(), t!("Only this computer ({0})", here))]);
            });
            field(b, t!("Drive encryption"), |ui| {
                select(ui, &mut self.r.cipher, &[("fast".to_string(), t!("AES-256, fast (recommended)").to_string()), ("max".into(), t!("AES + Twofish + Serpent, slower").into())]);
            });
        });
        let kind = if self.r.storage == "local" { t!("{0} is faster and has full file permissions, but only this kind of computer can open the drive.", here) } else { t!("exFAT opens on Mac, Windows and Linux, so you can take the machine along.").into() };
        let cipher = if self.r.cipher == "fast" { t!("AES-256 runs on special hardware in your processor, so the machine does not slow down.") } else { t!("Three ciphers in a row protect better against a future break, but the disk is noticeably slower.") };
        hint(format!("{kind} {cipher}")).show(ui);
        field(ui, t!("Store the drive on"), |ui| {
            let pick = || self.folder.ask(d, |a| a.choose_drive_folder());
            if chosen(ui, &self.r.folder, t!("This computer (default)"), if self.r.folder.is_empty() { t!("Another disk or folder…") } else { t!("Change…") }, pick) {
                self.r.folder.clear();
            }
        });
    }
}

/// The name of the disc says that it is Windows 11.
fn is_11(path: &str) -> bool {
    let n = crate::flows::name_of(path).to_lowercase().replace([' ', '_', '.', '-'], "");
    n.contains("win11") || n.contains("windows11") || n.contains("w11")
}

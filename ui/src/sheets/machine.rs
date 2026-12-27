//! SSH in a machine: with a key on the board, a password, or without.

use crate::desk::{Desk, Flag, Topic, unlock_words};
use crate::flows::{copy, machines};
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::machine::{KEY, OFF, OPEN, PASSWORD, ServerMachine, SshSetup};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// How somebody signs in with SSH. account is whose name is in the text.
pub fn ssh_choice(ui: &mut Ui, mode: &mut String, account: &str) {
    field(ui, t!("Signing in with SSH"), |ui| {
        let ways = [(KEY, t!("Key")), (PASSWORD, t!("Password")), (OPEN, t!("No password")), (OFF, t!("Off"))];
        seg(ui, mode, &ways.map(|(m, n)| (m.to_string(), n.to_string())));
        gap(ui, 6.0);
        match mode.as_str() {
            KEY => drop(hint(t!("espcrypt makes an SSH key on your espvault, only for this machine. Nothing to type, and nobody gets in without your espvault. Safest.")).show(ui)),
            PASSWORD => drop(hint(t!("You sign in with the password of your account in the machine.")).show(ui)),
            OPEN => {
                let who = if account.is_empty() { t!("Your account") } else { account };
                note(ui, Tone::Warn, &t!("Every program on this computer can sign in to the machine. {0} gets no password at all, so the login screen of the machine does not ask for one either. Other computers cannot sign in this way.", who));
            }
            _ => drop(hint(t!("No SSH. You can still turn it on later, in the menu of the machine.")).show(ui)),
        }
    });
}

pub struct MachineSsh {
    m: ServerMachine,
    mode: String,
    user: String,
    password: String,
    /// What the user signs in with in the machine now.
    login: String,
    /// It starts over with that when what goes on now has ended.
    again: bool,
    busy: Flag,
    running: Arc<AtomicBool>,
    /// The command that works, when it is done.
    line: Arc<Mutex<String>>,
}

impl MachineSsh {
    pub fn new(m: &ServerMachine) -> MachineSsh {
        let mode = if m.ssh.is_empty() { KEY } else { &m.ssh };
        MachineSsh {
            mode: mode.into(),
            user: m.user.clone(),
            password: String::new(),
            login: String::new(),
            again: false,
            busy: Flag::default(),
            running: Arc::new(AtomicBool::new(m.running)),
            line: Arc::default(),
            m: m.clone(),
        }
    }

    fn command(&self, d: &Desk) -> Option<String> {
        d.see(|s| s.machine_ssh.clone()).filter(|(id, c)| *id == self.m.id && !c.is_empty()).map(|(_, c)| c)
    }

    fn save(&mut self, d: &Desk) {
        if !self.line.lock().is_empty() {
            return;
        }
        d.hold(|s| s.machine_ssh = None);
        let (m, mode, user) = (self.m.clone(), self.mode.clone(), self.user.trim().to_string());
        let password = Zeroizing::new(if mode == PASSWORD { self.password.clone() } else { String::new() });
        let login = Zeroizing::new(std::mem::take(&mut self.login));
        let (running, line) = (self.running.clone(), self.line.clone());
        self.busy.flow(d, move |d, sheet| {
            if !running.load(Ordering::Relaxed) {
                if !machines::start_and_wait(d, &m, false) {
                    return;
                }
                running.store(true, Ordering::Relaxed);
                d.wake();
                // The system in the machine needs time to start.
                std::thread::sleep(Duration::from_secs(25));
            }
            let set_up = |a: &espcrypt_core::app::App| {
                a.set_up_machine_ssh(machines::place(&m), &m.id, SshSetup { mode: mode.clone(), user: user.clone(), password: password.clone(), login: login.clone(), ..Default::default() })
            };
            let got = d.open_and("", unlock_words(), set_up);
            d.set(|s| s.machine_ssh = None);
            d.turn(Topic::Machines);
            match got {
                Some(l) if l.is_empty() => {
                    d.toast(&t!("SSH is off in {0}", m.name));
                    d.close(sheet);
                }
                Some(l) => *line.lock() = l,
                None => {}
            }
        });
    }
}

impl Pane for MachineSsh {
    fn title(&self) -> String {
        t!("SSH in {0}", self.m.name)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let line = self.line.lock().clone();
        if !line.is_empty() {
            words(t!("SSH works: espcrypt just signed in to check it. Use this in a terminal on this computer:")).show(ui);
            if command(ui, &line) {
                copy(d, line);
            }
            if self.mode == KEY {
                hint(t!("Keep espcrypt open and your espvault unlocked: that is where the key is.")).show(ui);
            }
            return;
        }
        let busy = self.busy.on();
        if self.again && !busy {
            self.again = false;
            self.save(d);
        }
        let user = self.user.clone();
        let wait = self.command(d);
        ui.add_enabled_ui(!busy, |ui| {
            roomy(ui);
            ssh_choice(ui, &mut self.mode, &user);
            // With the command shown they are at the bottom, next to why.
            if self.mode != OFF && wait.is_none() {
                field(ui, t!("User name in the machine"), |ui| {
                    input(&mut self.user).id("user").hint(t!("found automatically")).show(ui);
                });
            }
            // A system that espcrypt made lets it in already.
            if !self.m.auto && wait.is_none() {
                field(ui, t!("Your password in the machine now"), |ui| {
                    password(&mut self.login).id("login").show(ui);
                });
                hint(t!("With this and your user name espcrypt signs in one time and does the rest by itself. It does not keep it.")).show(ui);
            }
            if self.mode == PASSWORD {
                field(ui, t!("New password (empty keeps the one it has)"), |ui| {
                    password(&mut self.password).id("password").show(ui);
                });
            }
        });
        let running = self.running.load(Ordering::Relaxed);
        if let Some(c) = &wait {
            words(t!("Let espcrypt do it")).bold().color(crate::theme::INK).show(ui);
            ui.add_enabled_ui(!self.again, |ui| {
                roomy(ui);
                field(ui, t!("User name in the machine"), |ui| {
                    input(&mut self.user).id("user").show(ui);
                });
                field(ui, t!("Your password in the machine now"), |ui| {
                    password(&mut self.login).id("login").show(ui);
                });
            });
            hint(t!("With this and your user name espcrypt signs in one time and does the rest by itself. It does not keep it.")).show(ui);
            let can = !self.user.trim().is_empty() && !self.login.is_empty();
            if primary(t!("Sign in and set up SSH")).spin(self.again).on(can && !self.again).full(ui).show(ui) {
                self.again = true;
                d.flow(|d| d.app.stop_machine_ssh());
            }
            words(t!("Or one step in the machine")).bold().color(crate::theme::INK).show(ui);
            hint(t!("espcrypt cannot get into this system by itself. Open a terminal in the machine, run this line there and type your password when it asks. This page goes on by itself.")).show(ui);
            if command(ui, c) {
                copy(d, c.clone());
            }
            if self.m.screen || !self.m.running {
                if button(t!("Open its screen")).icon(icon::VM).show(ui) {
                    machines::show(d, &self.m);
                }
                hint(t!("In the screen of the machine, “Type clipboard” types the copied line for you.")).show(ui);
            }
        }
        if busy {
            working(ui, if wait.is_some() { t!("Waiting for the machine…") } else if running { t!("Setting up SSH in the machine… This can take a minute.") } else { t!("Starting the machine…") });
        } else if !running {
            hint(t!("The machine is started first.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if !self.line.lock().is_empty() {
            if f.main(t!("Done"), true, false) {
                d.close_sheet();
            }
            return;
        }
        if f.cancel() {
            d.close_sheet();
        }
        if f.main(if self.mode == OFF { t!("Turn SSH off") } else { t!("Set up SSH") }, true, self.busy.on()) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.line.lock().is_empty() { self.save(d) } else { d.close_sheet() }
    }

    fn closed(&mut self, d: &Desk) {
        if self.busy.on() {
            d.flow(|d| d.app.stop_machine_ssh());
        }
    }
}

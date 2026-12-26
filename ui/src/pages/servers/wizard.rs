//! Adding a server.

use crate::desk::{Desk, Flag, Res, Topic};
use crate::flows::servers::rate;
use crate::icon;
use crate::kit::*;
use crate::sheets::{Where, port, sign_in};
use crate::theme::*;
use egui::{Rect, Sense, Ui, Vec2, pos2, vec2};
use espcrypt_core::app::Probed;
use espcrypt_core::i18n::tr;
use espcrypt_core::server::{Ask, BoardKey, Method, SetupRequest, SetupState, StepState};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Default)]
struct Answer {
    method: Method,
    password: String,
    key_path: Arc<Mutex<String>>,
    key_passphrase: String,
    sudo: String,
    folder: String,
}

#[derive(Default)]
pub struct Wizard {
    at: Where,
    user: String,
    name: String,
    folder: String,
    method: Method,
    password: String,
    key_path: Arc<Mutex<String>>,
    key_passphrase: String,
    use_key: String,
    keys: Res<Vec<BoardKey>>,
    probe: Arc<Mutex<Option<Probed>>>,
    busy: Flag,
    /// The folder of the setup that goes on.
    begun: Arc<Mutex<String>>,
    pub state: Res<Option<SetupState>>,
    answer: Answer,
}

/// What was typed, wiped where it was.
fn take(s: &mut String) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(std::mem::take(s))
}

impl Wizard {
    fn request(&self) -> SetupRequest {
        SetupRequest {
            name: self.name.trim().into(),
            host: self.at.host.trim().into(),
            port: port(&self.at.port),
            outside: self.at.outside.trim().into(),
            outside_port: port(&self.at.outside_port),
            user: self.user.trim().into(),
            folder: self.folder.trim().into(),
            ..Default::default()
        }
    }

    fn check(&self, d: &Desk) {
        if !self.at.good() || self.user.trim().is_empty() {
            return;
        }
        let (r, probe) = (self.request(), self.probe.clone());
        self.busy.flow(d, move |d, _| {
            if let Some(p) = d.run("", |a| a.probe_server(r)) {
                *probe.lock() = Some(p);
            }
        });
    }

    fn begin(&mut self, d: &Desk) {
        let Some(p) = &*self.probe.lock() else { return };
        let mut r = SetupRequest { method: self.method, name: self.name.trim().into(), folder: self.folder.trim().into(), ..p.request.clone() };
        match self.method {
            Method::Password => r.password = take(&mut self.password),
            Method::KeyFile => {
                r.key_path = self.key_path.lock().clone();
                r.key_passphrase = take(&mut self.key_passphrase);
            }
            Method::Board => r.use_key = self.use_key.clone(),
        }
        let begun = self.begun.clone();
        self.busy.flow(d, move |d, _| {
            let folder = r.folder.clone();
            if d.open_and("", t!("Unlock your espvault: the key for this server is made on it."), |a| a.start_server_setup(r.clone())).is_some() {
                *begun.lock() = folder;
                d.turn(Topic::Setup);
            }
        });
    }

    fn retry(&mut self, d: &Desk, need: Option<Ask>) {
        let a = &mut self.answer;
        let mut r = SetupRequest { method: a.method, password: take(&mut a.password), key_passphrase: take(&mut a.key_passphrase), sudo_password: take(&mut a.sudo), ..Default::default() };
        if need == Some(Ask::Folder) {
            *self.begun.lock() = a.folder.trim().into();
        }
        r.folder = self.begun.lock().clone();
        if need != Some(Ask::Password) || r.method != Method::KeyFile {
            r.key_path.clear();
        } else {
            r.key_path = a.key_path.lock().clone();
        }
        self.answer = Answer::default();
        d.flow(move |d| {
            d.run("", |a| a.retry_server_setup(r));
            d.turn(Topic::Setup);
        });
    }

    /// Gives the id of the new server when it is over, empty when nothing was
    /// added.
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) -> Option<String> {
        let turn = d.turns(&[Topic::Setup]);
        let state = self.state.see(d, 0, turn, |a| Ok(a.server_setup())).data.and_then(|s| (*s).clone());
        let running = state.as_ref().is_some_and(|s| s.running);
        let done = state.as_ref().filter(|s| s.done).map(|s| s.server_id.clone());
        let mut over = back_head(ui, t!("Add a server"), running, |_| {}) && !running;
        body(ui, "wizard", |ui| {
            narrow(ui, 620.0, |ui| match &state {
                None => over |= self.form(ui, d),
                Some(s) => over |= self.steps(ui, d, s),
            });
        });
        over.then(|| {
            d.flow(|d| d.app.close_server_setup());
            done.unwrap_or_default()
        })
    }

    fn form(&mut self, ui: &mut Ui, d: &Desk) -> bool {
        let mut stop = false;
        let known: Vec<(String, String)> = self.keys.see(d, 0, 0, |a| a.servers.board_keys()).data.unwrap_or_default().iter().map(|k| (k.line.clone(), format!("{} · {}", k.label, k.kind))).collect();
        hint(t!("A Linux computer you can reach over SSH. espcrypt signs in once, puts a key from your espvault on it, installs what it needs and tests it. After that it only signs in with that key, and the password is never stored.")).show(ui);
        gap(ui, 14.0);
        let probed = self.probe.lock().as_ref().map(|p| (p.fingerprint.clone(), p.note.clone(), p.known.clone()));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;
            let working = self.busy.on();
            ui.add_enabled_ui(probed.is_none() && !working, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                self.at.show(ui);
            });
            halves(ui, |[a, b]| {
                a.add_enabled_ui(probed.is_none() && !working, |ui| {
                    field(ui, t!("User name"), |ui| {
                        input(&mut self.user).id("user").show(ui);
                    });
                });
                field(b, t!("Name in espcrypt"), |ui| {
                    let example = [self.at.host.as_str(), &self.at.outside, t!("Home server")].into_iter().find(|s| !s.is_empty()).unwrap_or_default().to_string();
                    input(&mut self.name).id("name").hint(example).show(ui);
                });
            });
            field(ui, t!("Storage folder on the server"), |ui| {
                input(&mut self.folder).id("folder").hint(t!("espcrypt (in the user's home folder)")).show(ui);
            });
            field(ui, t!("First sign-in with"), |ui| {
                let mut ways = vec![(Method::Password, t!("Password").to_string()), (Method::KeyFile, t!("A key file").into())];
                if !known.is_empty() {
                    ways.push((Method::Board, t!("A key on my espvault").into()));
                }
                seg(ui, &mut self.method, &ways);
            });
            sign_in(ui, d, self.method, &mut self.password, &self.key_path, &mut self.key_passphrase, &mut self.use_key, &known);
            if let Some((fingerprint, said, known)) = &probed {
                words(t!("Is this your server? It shows this host key:")).medium().color(INK).show(ui);
                if command(ui, fingerprint) {
                    crate::flows::copy(d, fingerprint.clone());
                }
                hint(t!("Compare it with “ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub” on the server. espcrypt remembers it and refuses the server if it ever changes.")).show(ui);
                if !said.is_empty() {
                    note(ui, Tone::Warn, &capital(&tr(said)));
                }
                if let Some(known) = known {
                    note(ui, Tone::Warn, &t!("This server is on your espvault already as {0}. Going on sets it up again; that is safe.", known));
                }
            }
            let good = self.at.good() && !self.user.trim().is_empty();
            let can = match self.method {
                Method::KeyFile => !self.key_path.lock().is_empty(),
                Method::Board => !self.use_key.is_empty(),
                Method::Password => true,
            };
            let typed = !working && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !sheet_open(ui.ctx());
            halves(ui, |[a, b]| {
                if probed.is_some() {
                    if button(t!("Back")).on(!working).full(a).show(a) {
                        *self.probe.lock() = None;
                    }
                    if primary(t!("Trust it and set up")).on(can && !working).spin(working).full(b).show(b) {
                        self.begin(d);
                    }
                } else {
                    stop = button(t!("Cancel")).full(a).show(a);
                    if primary(t!("Connect")).on(good && !working).spin(working).full(b).show(b) || typed && good {
                        self.check(d);
                    }
                }
            });
        });
        gap(ui, 12.0);
        hint(t!("From outside your home, reach the server through WireGuard instead of opening SSH to the internet. Virtual machines run best over a network cable. ZFS or Btrfs snapshots on the server protect against deleting the wrong thing.")).show(ui);
        stop
    }

    fn steps(&mut self, ui: &mut Ui, d: &Desk, s: &SetupState) -> bool {
        let mut stop = false;
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            for step in &s.steps {
                ui.horizontal_top(|ui| {
                    let (at, _) = ui.allocate_exact_size(vec2(26.0, 18.0), Sense::hover());
                    let mark = Rect::from_center_size(pos2(at.left() + 8.0, at.center().y), Vec2::splat(16.0));
                    match step.state {
                        StepState::Running => spin(ui, mark.shrink(1.0), ACCENT),
                        StepState::Done => icon::CHECK.paint(ui, mark, FAST),
                        StepState::Failed => icon::WARNING.paint(ui, mark, BAD),
                        StepState::Waiting => {
                            ui.painter().circle_filled(mark.center(), 3.0, FAINT);
                        }
                    }
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width());
                        ui.spacing_mut().item_spacing.y = 2.0;
                        words(tr(step.title)).color(if step.state == StepState::Waiting { MUTE } else { INK }).show(ui);
                        if !step.detail.is_empty() && step.state != StepState::Failed {
                            hint(tr(&step.detail)).show(ui);
                        }
                        if !step.error.is_empty() {
                            words(capital(&tr(&step.error))).size(12.0).color(BAD).show(ui);
                        }
                    });
                });
            }
        });
        let failed = s.steps.iter().find(|s| s.state == StepState::Failed);
        if let Some(f) = failed.filter(|_| !s.running) {
            gap(ui, 14.0);
            card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 12.0;
                let a = &mut self.answer;
                match f.need {
                    Some(Ask::Password) => {
                        seg(ui, &mut a.method, &[(Method::Password, t!("Password").into()), (Method::KeyFile, t!("A key file").into())]);
                        sign_in(ui, d, a.method, &mut a.password, &a.key_path, &mut a.key_passphrase, &mut String::new(), &[]);
                    }
                    Some(Ask::Passphrase) => field(ui, t!("Passphrase of the key file"), |ui| {
                        password(&mut a.key_passphrase).id("again").focus().show(ui);
                    }),
                    Some(Ask::Sudo) => field(ui, t!("sudo password"), |ui| {
                        password(&mut a.sudo).id("sudo").focus().show(ui);
                    }),
                    Some(Ask::Folder) => field(ui, t!("Another folder"), |ui| {
                        input(&mut a.folder).id("other").hint("espcrypt-2").focus().show(ui);
                    }),
                    Some(Ask::Root) => {
                        hint(t!("Install those programs on the server yourself, then try again.")).show(ui);
                    }
                    Some(Ask::Fingerprint) => {
                        hint(t!("Stop here unless you changed the server yourself. Then start again and approve the new key.")).show(ui);
                    }
                    None => {}
                }
                let can = match f.need {
                    Some(Ask::Sudo) => !a.sudo.is_empty(),
                    Some(Ask::Passphrase) => !a.key_passphrase.is_empty(),
                    Some(Ask::Password) if a.method == Method::KeyFile => !a.key_path.lock().is_empty(),
                    Some(Ask::Password) => !a.password.is_empty(),
                    Some(Ask::Fingerprint) => false,
                    _ => true,
                };
                let typed = can && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !sheet_open(ui.ctx());
                halves(ui, |[a, b]| {
                    stop = button(t!("Stop")).full(a).show(a);
                    if f.need != Some(Ask::Fingerprint) && (primary(t!("Try again")).on(can).full(b).show(b) || typed) {
                        self.retry(d, f.need);
                    }
                });
            });
        }
        if s.done {
            gap(ui, 14.0);
            card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                words(t!("The server is ready")).size(15.0).bold().color(INK).show(ui);
                if let Some(v) = &s.speed {
                    let files = t!("Files: {0} up, {1} down.", rate(v.upload), rate(v.download));
                    let disks = t!("Machine disks: {0} read, {1} write.", rate(v.disk_read), rate(v.disk_write));
                    words(format!("{files} {disks} {}", t!("Delay {0} ms.", format!("{:.1}", v.latency)))).color(MUTE).show(ui);
                    if v.disk_read < 40.0 {
                        hint(t!("That is slow for virtual machines: they will feel sluggish. A network cable or a faster link helps. Files and vaults work fine.")).show(ui);
                    }
                }
                hint(t!("Any computer with espcrypt and this espvault sees the server by itself.")).show(ui);
                gap(ui, 4.0);
                stop |= primary(t!("Done")).full(ui).show(ui);
            });
        }
        stop
    }
}

//! SSH keys: making one, putting it on a server, and what else it can sign.

use super::keys::making;
use crate::desk::{Desk, Flag, Res};
use crate::flows::{self, server_address};
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::{Probed, SshCertificate, SshItem, SshKind};
use espcrypt_core::i18n::tr;
use espcrypt_core::keys::Alg;
use espcrypt_core::server::{AddKeyRequest, AddedKey, BoardKey, Method, SetupRequest, View as Server};
use espcrypt_core::sign::git;
use espcrypt_core::ssh::cert;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

// ---- a new one

#[derive(Default)]
pub struct SshNew {
    name: String,
    kind: Option<usize>,
    kinds: Vec<SshKind>,
    since: Option<Instant>,
    busy: Flag,
}

impl SshNew {
    fn picked(&self) -> Option<&SshKind> {
        self.kinds.get(self.kind?).filter(|k| k.here)
    }

    fn good(&self) -> bool {
        self.picked().is_some() && !self.name.trim().is_empty()
    }
}

impl Pane for SshNew {
    fn title(&self) -> String {
        t!("New SSH key").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let busy = self.busy.on();
        if self.kinds.is_empty() {
            self.kinds = d.app.ssh_kinds();
            let of = |a: Alg| self.kinds.iter().position(|k| k.alg == a && k.here);
            self.kind = of(Alg::Ed25519).or_else(|| of(Alg::P256));
        }
        ui.add_enabled_ui(!busy, |ui| {
            roomy(ui);
            field(ui, t!("Name"), |ui| {
                input(&mut self.name).hint(t!("e.g. laptop or github")).limit(64).show(ui);
            });
            field(ui, t!("Type"), |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                for (i, k) in self.kinds.iter().enumerate() {
                    ui.add_enabled_ui(k.here, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let name = if k.alg == Alg::Ed25519 { format!("{} · {}", k.name, t!("recommended")) } else { k.name.clone() };
                        let mut now = self.kind.unwrap_or(usize::MAX);
                        if radio(ui, &mut now, i, &name) {
                            self.kind = Some(i);
                        }
                        ui.horizontal(|ui| {
                            ui.add_space(27.0);
                            hint(if k.here { tr(k.note) } else { t!("Update the firmware for this type").into() }).show(ui);
                        });
                    });
                }
            });
        });
        hint(t!("Made on your espvault and kept in its encrypted storage; the private key never leaves the board unless you export it (confirmed on the board).")).show(ui);
        making(ui, self.since.filter(|_| busy));
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Generate"), self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() || self.busy.on() {
            return;
        }
        let Some(k) = self.picked() else { return };
        let (name, alg, bits, kind) = (self.name.clone(), k.alg, k.bits, k.name.clone());
        self.since = Some(Instant::now());
        self.busy.flow(d, move |d, sheet| {
            if d.open_and("MakeSSH", t!("Unlock your espvault to continue."), |a| a.new_ssh_key(&name, alg, bits)).is_some() {
                d.toast(&t!("{0} SSH key made on the espvault", kind));
                if d.sheet_id() == sheet {
                    d.go("ssh");
                }
                d.changed();
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- on a server

/// Puts a public key on a server.
pub struct AddToServer {
    label: String,
    line: String,
    /// A key that is not used for SSH yet, so it has to be first.
    make_ssh: Option<i64>,
    servers: Res<Vec<Server>>,
    keys: Res<Vec<BoardKey>>,
    /// The id of a server of espcrypt, or empty for another one.
    server: Option<String>,
    host: String,
    user: String,
    port: String,
    method: Method,
    password: String,
    key_path: Arc<Mutex<String>>,
    key_passphrase: String,
    use_key: String,
    probe: Arc<Mutex<Option<Probed>>>,
    added: Arc<Mutex<Option<AddedKey>>>,
    busy: Flag,
}

impl AddToServer {
    pub fn new(label: &str, line: &str, make_ssh: Option<i64>) -> AddToServer {
        AddToServer {
            label: label.into(),
            line: line.into(),
            make_ssh,
            servers: Res::default(),
            keys: Res::default(),
            server: None,
            host: String::new(),
            user: String::new(),
            port: "22".into(),
            method: Method::Password,
            password: String::new(),
            key_path: Arc::default(),
            key_passphrase: String::new(),
            use_key: String::new(),
            probe: Arc::default(),
            added: Arc::default(),
            busy: Flag::default(),
        }
    }

    fn ours(&self) -> Option<&str> {
        self.server.as_deref().filter(|s| !s.is_empty())
    }

    fn good(&self) -> bool {
        self.ours().is_some()
            || !self.host.trim().is_empty()
                && (!self.user.trim().is_empty() || self.host.contains('@'))
                && self.port.parse::<u16>().is_ok_and(|p| p > 0)
                && match self.method {
                    Method::Password => !self.password.is_empty(),
                    Method::KeyFile => !self.key_path.lock().is_empty(),
                    Method::Board => !self.use_key.is_empty(),
                }
    }

    fn other(&mut self, ui: &mut Ui, d: &Desk) {
        let asked = self.probe.lock().as_ref().map(|p| p.fingerprint.clone());
        ui.add_enabled_ui(asked.is_none(), |ui| {
            halves(ui, |[a, b]| {
                field(a, t!("Address"), |ui| {
                    input(&mut self.host).hint("nas.local").show(ui);
                });
                b.spacing_mut().item_spacing.x = 8.0;
                b.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width() - 76.0);
                        field(ui, t!("User name"), |ui| {
                            input(&mut self.user).hint("root").show(ui);
                        });
                    });
                    field(ui, t!("Port"), |ui| {
                        input(&mut self.port).limit(5).width(68.0).show(ui);
                    });
                });
            });
        });
        let known: Vec<(String, String)> = self.keys.now().unwrap_or_default().iter().filter(|k| !self.line.starts_with(&k.line)).map(|k| (k.line.clone(), format!("{} · {}", k.label, k.kind))).collect();
        field(ui, t!("Sign in this once with"), |ui| {
            let mut ways = vec![(Method::Password, t!("Password").to_string()), (Method::KeyFile, t!("A key file").into())];
            if !known.is_empty() {
                ways.push((Method::Board, t!("Another key here").into()));
            }
            seg(ui, &mut self.method, &ways);
        });
        sign_in(ui, d, self.method, &mut self.password, &self.key_path, &mut self.key_passphrase, &mut self.use_key, &known);
        if let Some(f) = asked {
            if host_key(ui, &f) {
                *self.probe.lock() = None;
            }
        }
    }
}

/// How to sign in to a server this once.
#[allow(clippy::too_many_arguments)]
pub fn sign_in(ui: &mut Ui, d: &Desk, how: Method, secret: &mut String, key_path: &Arc<Mutex<String>>, key_passphrase: &mut String, use_key: &mut String, known: &[(String, String)]) {
    match how {
        Method::Password => field(ui, t!("Password (never saved)"), |ui| {
            password(secret).id("sign in").show(ui);
        }),
        Method::KeyFile => {
            ui.horizontal(|ui| {
                if button(t!("Choose key file…")).icon(icon::KEY).show(ui) {
                    let path = key_path.clone();
                    d.flow(move |d| {
                        if let Some(p) = d.run("", |a| a.choose_server_key()) {
                            *path.lock() = p;
                        }
                    });
                }
                ui.add_space(8.0);
                let path = key_path.lock();
                hint(if path.is_empty() { t!("For example ~/.ssh/id_ed25519") } else { path.as_str() }).one().show(ui);
            });
            field(ui, t!("Passphrase of the key file, if it has one"), |ui| {
                password(key_passphrase).id("key passphrase").show(ui);
            });
        }
        Method::Board => field(ui, t!("SSH key that this server already knows"), |ui| {
            let mut all = vec![(String::new(), t!("Choose…").to_string())];
            all.extend(known.iter().cloned());
            select(ui, use_key, &all);
        }),
    }
}

/// Asks whether this is the server. Gives whether the address is wrong.
pub fn host_key(ui: &mut Ui, fingerprint: &str) -> bool {
    let mut back = false;
    card_with(ui, egui::Margin::same(12), |ui| {
        words(t!("Is this your server? It shows this host key:")).show(ui);
        gap(ui, 6.0);
        words(fingerprint).mono().size(12.0).color(INK).select().show(ui);
        gap(ui, 8.0);
        back = quiet(t!("Change the address")).small().show(ui);
    });
    back
}

impl Pane for AddToServer {
    fn title(&self) -> String {
        t!("Add to a server · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        if let Some(a) = &*self.added.lock() {
            let mut text = if a.already { t!("{0} knew this key already.", a.server) } else { t!("The key is on {0} now.", a.server) };
            if a.works {
                text += " ";
                text += t!("Signing in with it works.");
            }
            note(ui, Tone::Plain, &text);
            if !a.note.is_empty() {
                note(ui, Tone::Warn, &capital(&tr(&a.note)));
            }
            return;
        }
        let servers = self.servers.see(d, 0, 0, |a| a.servers.list()).data.unwrap_or_default();
        self.keys.see(d, 0, 0, |a| a.servers.board_keys());
        if self.server.is_none() && self.host.is_empty() {
            self.server = servers.first().map(|s| s.id.clone());
        }
        hint(t!("espcrypt signs in, puts the public key in ~/.ssh/authorized_keys and tries it.")).show(ui);
        if self.make_ssh.is_some() {
            hint(t!("The key is used for SSH from then on.")).show(ui);
        }
        if self.busy.on() {
            ui.disable();
        }
        if !servers.is_empty() {
            field(ui, t!("Server"), |ui| {
                let mut all: Vec<_> = servers.iter().map(|s| (s.id.clone(), format!("{} · {}@{}", s.name, s.user, server_address(s)))).collect();
                all.push((String::new(), t!("Another server…").into()));
                let mut now = self.server.clone().unwrap_or_default();
                if select(ui, &mut now, &all) {
                    *self.probe.lock() = None;
                }
                self.server = Some(now);
            });
        }
        if self.ours().is_none() {
            self.other(ui, d);
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            hint(t!("For GitHub and the like: copy the public key and paste it there.")).show(ui);
            if link(ui, t!("Copy public key"), 12.0) {
                flows::copy(d, self.line.clone());
            }
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let added = self.added.lock().is_some();
        if f.show(button(if added { t!("Close") } else { t!("Cancel") }).on(!self.busy.on())) {
            d.close_sheet();
        }
        if added {
            return;
        }
        let name = match (self.ours(), self.probe.lock().is_some()) {
            (Some(_), _) => t!("Add key"),
            (None, true) => t!("Trust it and add key"),
            (None, false) => t!("Connect"),
        };
        if f.main(name, self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() || self.added.lock().is_some() {
            return;
        }
        let server = self.ours().unwrap_or_default().to_string();
        let known = self.probe.lock().clone();
        let to = SetupRequest { host: self.host.trim().into(), port: self.port.parse().unwrap_or(22), user: self.user.trim().into(), ..Default::default() };
        let mut setup = SetupRequest::default();
        if let (true, Some(p)) = (server.is_empty(), &known) {
            let only = |how: Method, s: &str| Zeroizing::new(if self.method == how { s.to_string() } else { String::new() });
            setup = SetupRequest {
                method: self.method,
                password: only(Method::Password, &self.password),
                key_path: only(Method::KeyFile, &self.key_path.lock()).to_string(),
                key_passphrase: only(Method::KeyFile, &self.key_passphrase),
                use_key: only(Method::Board, &self.use_key).to_string(),
                ..p.request.clone()
            };
        }
        let (probe, added, make_ssh) = (self.probe.clone(), self.added.clone(), self.make_ssh.take());
        let request = AddKeyRequest { key: self.line.clone(), name: self.label.clone(), server_id: server.clone(), setup };
        if server.is_empty() && known.is_none() {
            self.make_ssh = make_ssh;
            return self.busy.flow(d, move |d, _| {
                if let Some(p) = d.run("", |a| a.probe_server(to)) {
                    *probe.lock() = Some(p);
                }
            });
        }
        self.busy.flow(d, move |d, _| {
            // ssh only offers a key that is used for SSH.
            if let Some(id) = make_ssh {
                if d.run("", |a| a.use_for_ssh(id, true)).is_none() {
                    return;
                }
            }
            if let Some(r) = d.run("", |a| a.servers.add_key(&a.ctx, request)) {
                *added.lock() = Some(r);
                d.changed();
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn private(&self) -> bool {
        true
    }
}

// ---- commits

pub struct GitSign {
    id: i64,
    label: String,
    line: String,
    git: Res<git::Status>,
    email: Option<String>,
    busy: Flag,
}

impl GitSign {
    pub fn new(k: &SshItem) -> GitSign {
        GitSign { id: k.key.id, label: k.key.label.clone(), line: k.line.clone(), git: Res::default(), email: None, busy: Flag::default() }
    }

    fn good(&self) -> bool {
        self.email.as_ref().is_some_and(|e| !e.trim().is_empty()) && self.git.now().is_some_and(|g| g.git)
    }
}

impl Pane for GitSign {
    fn title(&self) -> String {
        t!("Git commit signing · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let Some(g) = self.git.see(d, 0, 0, |a| Ok(a.git_signing())).data else { return busy(ui, t!("Looking…"), 0) };
        if !g.git {
            return note(ui, Tone::Warn, t!("Git is not installed."));
        }
        hint(t!("Git signs every commit and tag with this key through the espvault's SSH agent (confirm on it when asked). GitHub and GitLab show them as Verified once you add the key there as a signing key.")).show(ui);
        if g.sign && g.format == "ssh" {
            let key = g.key.strip_prefix("key::").unwrap_or(&g.key).split(' ').nth(1).unwrap_or("\0");
            note(ui, Tone::Plain, if self.line.contains(key) { t!("Git signs with this key now.") } else { t!("Git signs with another SSH key now; this replaces it.") });
        }
        let email = self.email.get_or_insert_with(|| g.email.clone());
        field(ui, t!("E-mail of your commits"), |ui| {
            input(email).hint("you@example.com").show(ui);
        });
        hint(t!("Sets in your global Git settings: gpg.format ssh, user.signingkey, commit.gpgsign and tag.gpgsign true, and an allowed signers file so git log --show-signature checks them.")).show(ui);
        if !g.env_set {
            let how = if cfg!(windows) { t!("Set it once for your account (new programs see it):") } else { t!("Add this line to ~/.profile or ~/.zshrc:") };
            note(ui, Tone::Plain, &format!("{} {how}", t!("Signing reaches the agent through SSH_AUTH_SOCK.")));
            if command(ui, &g.env_line) {
                flows::copy(d, g.env_line.clone());
            }
            if cfg!(windows) && button(t!("Set it for me")).show(ui) {
                let git = self.git.clone();
                d.flow(move |d| {
                    d.run_say("", t!("SSH_AUTH_SOCK set; restart your terminal"), |a| a.set_agent_environment());
                    git.again();
                });
            }
        }
        hint(t!("The app's SSH agent must be on (Device → SSH agent).")).show(ui);
        if g.sign && quiet(t!("Stop signing commits")).show(ui) {
            let git = self.git.clone();
            d.flow(move |d| {
                d.run_say("", t!("Git no longer signs commits"), |a| a.stop_git());
                git.again();
            });
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Sign commits with this key"), self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() {
            return;
        }
        let (id, email, git) = (self.id, self.email.clone().unwrap_or_default(), self.git.clone());
        self.busy.flow(d, move |d, _| {
            d.run_say("", t!("Git signs your commits with this key now"), |a| a.set_up_git(id, email.trim()));
            git.again();
        });
    }
}

// ---- certificates for SSH

pub struct SshCert {
    id: i64,
    label: String,
    key: String,
    host: bool,
    who: String,
    days: String,
    name: String,
    made: Arc<Mutex<Option<SshCertificate>>>,
    busy: Flag,
}

impl SshCert {
    pub fn new(k: &SshItem) -> SshCert {
        SshCert {
            id: k.key.id,
            label: k.key.label.clone(),
            key: String::new(),
            host: false,
            who: String::new(),
            days: "30".into(),
            name: String::new(),
            made: Arc::default(),
            busy: Flag::default(),
        }
    }

    fn good(&self) -> bool {
        !self.key.trim().is_empty() && !self.who.trim().is_empty()
    }
}

impl Pane for SshCert {
    fn title(&self) -> String {
        t!("SSH certificate · CA {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let made = self.made.lock().clone();
        if let Some(c) = made {
            note(ui, Tone::Plain, &c.summary);
            let mut line = c.line.clone();
            input(&mut line).id("certificate").mono().rows(5).show(ui);
            halves(ui, |[a, b]| {
                if button(t!("Copy")).icon(icon::COPY).full(a).show(a) {
                    flows::copy(d, c.line.clone());
                }
                if button(t!("Save -cert.pub")).icon(icon::DOWNLOAD).full(b).show(b) {
                    let line = c.line.clone();
                    d.flow(move |d| {
                        d.run_say("", t!("Saved"), |a| a.save_ssh_certificate(&line));
                    });
                }
            });
            hint(&c.on_server).select().show(ui);
            hint(&c.on_client).select().show(ui);
            if quiet(t!("Certify another key")).show(ui) {
                *self.made.lock() = None;
            }
            return;
        }
        if self.busy.on() {
            ui.disable();
        }
        hint(t!("“{0}” acts as certificate authority: servers that trust it let in every key it certified, with no authorized_keys per key, and the certificate runs out by itself.", self.label)).show(ui);
        field(ui, t!("Public key to certify"), |ui| {
            input(&mut self.key).mono().rows(4).hint(t!("ssh-ed25519 AAAA… (from someone's .pub file)")).show(ui);
        });
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            for (host, name) in [(false, t!("User")), (true, t!("Host (server)"))] {
                let wide = words(name).width(ui) + 28.0;
                ui.allocate_ui(egui::vec2(wide, 20.0), |ui| radio(ui, &mut self.host, host, name));
            }
        });
        field(ui, if self.host { t!("Host names") } else { t!("User names on the servers") }, |ui| {
            input(&mut self.who).hint(if self.host { "nuc.local, nuc" } else { "sam, root" }).show(ui);
        });
        halves(ui, |[a, b]| {
            field(a, t!("Valid (days)"), |ui| {
                input(&mut self.days).limit(4).show(ui);
            });
            field(b, t!("Name in logs (optional)"), |ui| {
                input(&mut self.name).hint("laptop").show(ui);
            });
        });
        self.days.retain(|c| c.is_ascii_digit());
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let made = self.made.lock().is_some();
        if f.show(button(if made { t!("Close") } else { t!("Cancel") }).on(!self.busy.on())) {
            d.close_sheet();
        }
        if !made && f.main(if self.busy.on() { t!("Confirm on the board…") } else { t!("Sign certificate") }, self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() || self.made.lock().is_some() {
            return;
        }
        let r = cert::Request {
            public_key: self.key.clone(),
            host: self.host,
            principals: vec![self.who.clone()],
            days: self.days.parse().unwrap_or(0),
            key_id: self.name.clone(),
        };
        let (id, made) = (self.id, self.made.clone());
        self.busy.flow(d, move |d, _| {
            if let Some(c) = d.run("SignCertificate", |a| a.sign_ssh_certificate(id, &r)) {
                *made.lock() = Some(c);
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

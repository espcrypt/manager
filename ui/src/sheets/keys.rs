//! Making and bringing in keys.

use crate::desk::{Desk, Flag};
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use anyhow::anyhow;
use egui::Ui;
use espcrypt_core::app::KeyFile;
use espcrypt_core::i18n::tr;
use espcrypt_core::keys::Alg;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long making a key takes so far.
pub fn making(ui: &mut Ui, since: Option<Instant>) {
    let Some(at) = since else { return };
    words(t!("Making the key on the espvault… {0} s", at.elapsed().as_secs())).size(12.0).color(ACCENT).show(ui);
    ui.ctx().request_repaint_after(Duration::from_millis(500));
}

pub fn alg_name(a: Alg) -> &'static str {
    match a {
        Alg::Rsa => "RSA",
        Alg::Ed25519 => "Ed25519",
        Alg::P256 => "ECDSA P-256",
        Alg::P384 => "ECDSA P-384",
    }
}

// ---- made on the board

pub struct NewKey {
    name: String,
    alg: Alg,
    bits: i64,
    since: Option<Instant>,
    busy: Flag,
}

impl Default for NewKey {
    fn default() -> Self {
        NewKey { name: String::new(), alg: Alg::Rsa, bits: 2048, since: None, busy: Flag::default() }
    }
}

impl Pane for NewKey {
    fn title(&self) -> String {
        t!("Generate key").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let busy = self.busy.on();
        let kinds = d.app.key_kinds();
        ui.scope(|ui| {
            if busy {
                ui.disable();
            }
            field(ui, t!("Name"), |ui| {
                input(&mut self.name).hint(t!("e.g. code signing or backup server")).limit(64).show(ui);
            });
            field(ui, t!("Type"), |ui| {
                select(ui, &mut self.alg, &kinds.iter().map(|a| (*a, alg_name(*a).to_string())).collect::<Vec<_>>());
            });
            if self.alg == Alg::Rsa {
                field(ui, t!("Size"), |ui| {
                    select(ui, &mut self.bits, &[(2048, t!("2048 bits (standard)").into()), (3072, t!("3072 bits").into()), (4096, t!("4096 bits").into())]);
                });
            }
        });
        hint(match self.alg {
            Alg::Rsa => t!("Works everywhere: TLS, code signing, PGP, older systems."),
            Alg::Ed25519 => t!("Small and fast. SSH, modern signing; not for PGP here, and not every CA takes it."),
            Alg::P256 => t!("Small and fast, widely supported: TLS, code signing, PGP, passkeys."),
            Alg::P384 => t!("Like P-256 with a larger margin; asked for by some governments and CAs."),
        })
        .show(ui);
        hint(t!("The key is made on your espvault and kept in its encrypted storage. The private key stays on the board unless you export it, which you confirm on the board.")).show(ui);
        hint(match (self.alg, self.bits) {
            (Alg::Rsa, 2048) => t!("This takes a few seconds."),
            (Alg::Rsa, 3072) => t!("This takes up to half a minute."),
            (Alg::Rsa, _) => t!("This takes up to a few minutes."),
            _ => t!("This takes a moment."),
        })
        .show(ui);
        making(ui, self.since.filter(|_| busy));
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Generate"), !self.name.trim().is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.name.trim().is_empty() || self.busy.on() {
            return;
        }
        self.since = Some(Instant::now());
        let (name, alg, bits) = (self.name.clone(), self.alg, self.bits);
        self.busy.flow(d, move |d, sheet| {
            if d.run_say("MakeKey", &t!("{0} key made on the espvault", alg_name(alg)), |a| a.new_key(&name, alg, bits)).is_some() {
                if d.sheet_id() == sheet {
                    d.go("rsa");
                }
                d.changed();
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- from a file

#[derive(Default)]
struct Picked {
    from_file: bool,
    info: Option<KeyFile>,
    name: String,
}

/// Brings in a key. A chosen file is kept by the app, never here.
#[derive(Default)]
pub struct ImportKey {
    ssh: bool,
    text: String,
    /// What was described last, and since when the text is as it is.
    read: String,
    typed: Option<Instant>,
    passphrase: String,
    at: Arc<Mutex<Picked>>,
    busy: Flag,
}

impl ImportKey {
    pub fn ssh() -> ImportKey {
        ImportKey { ssh: true, ..Default::default() }
    }

    fn pick(&mut self, d: &Desk) {
        self.text.clear();
        self.read.clear();
        self.passphrase.clear();
        let at = self.at.clone();
        d.flow(move |d| {
            if let Some(f) = d.run("", |a| a.pick_key_file()) {
                let mut at = at.lock();
                if at.name.trim().is_empty() {
                    at.name = f.name.clone();
                }
                (at.from_file, at.info) = (true, Some(f));
            }
        });
    }

    /// Looks at what was pasted when it stays the same for a moment.
    fn look(&mut self, ui: &Ui, d: &Desk) {
        if self.text == self.read {
            return;
        }
        let since = *self.typed.get_or_insert_with(Instant::now);
        if since.elapsed() < Duration::from_millis(250) {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
            return;
        }
        self.read = self.text.clone();
        self.typed = None;
        let mut at = self.at.lock();
        if self.text.trim().is_empty() {
            if !at.from_file {
                at.info = None;
            }
            return;
        }
        if std::mem::take(&mut at.from_file) {
            d.app.forget_picked_key();
        }
        let info = d.app.describe_key(&self.text);
        if at.name.trim().is_empty() {
            at.name = info.name.clone();
        }
        at.info = Some(info);
    }

    fn good(&self) -> bool {
        let at = self.at.lock();
        !at.name.trim().is_empty() && at.info.as_ref().is_some_and(|i| i.error.is_empty())
    }
}

impl Pane for ImportKey {
    fn title(&self) -> String {
        if self.ssh { t!("Import SSH key") } else { t!("Import key") }.into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        if self.busy.on() {
            ui.disable();
        }
        let before = self.text.len();
        ui.horizontal(|ui| {
            if button(t!("Choose key file")).icon(icon::UPLOAD).show(ui) {
                self.pick(d);
            }
            ui.add_space(8.0);
            let at = self.at.lock();
            let name = at.info.as_ref().filter(|_| at.from_file).map(|i| if i.name.is_empty() { t!("File chosen").to_string() } else { i.name.clone() });
            let kinds = if self.ssh { t!("id_ed25519, id_ecdsa, id_rsa or .pem") } else { t!(".pem, .der, .key, id_rsa, id_ed25519, .pub or a certificate") };
            hint(name.unwrap_or_else(|| kinds.into())).show(ui);
        });
        field(ui, if self.ssh { t!("Or paste the private key") } else { t!("Or paste the key") }, |ui| {
            let like = if self.ssh { "-----BEGIN OPENSSH PRIVATE KEY-----" } else { "-----BEGIN PRIVATE KEY-----" };
            input(&mut self.text).mono().rows(5).hint(like).show(ui);
        });
        if self.text.len() != before {
            self.typed = None;
        }
        self.look(ui, d);
        let mut at = self.at.lock();
        if let Some(i) = &at.info {
            if !i.error.is_empty() {
                note(ui, Tone::Warn, &tr(&i.error));
            } else if i.needs_passphrase {
                field(ui, t!("Passphrase of the key file"), |ui| {
                    password(&mut self.passphrase).show(ui);
                });
            } else {
                let what = match (i.private, i.has_cert) {
                    (true, false) => t!("private key"),
                    (true, true) => t!("private key with its certificate"),
                    (false, _) if self.ssh => t!("public key only: an SSH key needs its private key"),
                    (false, false) => t!("public key"),
                    (false, true) => t!("public key with its certificate"),
                };
                let color = if self.ssh && !i.private { WARN } else { ACCENT };
                words(format!("{} {what}", i.kind)).size(12.0).color(color).show(ui);
            }
            if !self.ssh && i.private && i.error.is_empty() {
                hint(t!("The private key is kept in the encrypted storage of your espvault (passphrase and, on boards with a chip key, the chip). Remove the file afterwards if you no longer need it.")).show(ui);
            }
        }
        field(ui, t!("Name"), |ui| {
            input(&mut at.name).id("name").hint(t!("Name on the espvault")).limit(64).show(ui);
        });
        if self.ssh {
            hint(t!("After this the key works from the espvault, with the same public key servers already trust. Delete the file afterwards if you no longer need it.")).show(ui);
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            self.closed(d);
            d.close_sheet();
        }
        if f.main(t!("Store"), self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() {
            return;
        }
        let at = self.at.lock();
        let (name, from_file) = (at.name.clone(), at.from_file);
        if self.ssh && at.info.as_ref().is_some_and(|i| !i.private && !i.needs_passphrase) {
            return d.failed(&anyhow!("An SSH key needs its private key; this is a public key only."));
        }
        drop(at);
        let (ssh, text, passphrase) = (self.ssh, self.text.clone(), self.passphrase.clone());
        self.busy.flow(d, move |d, sheet| {
            let Some(k) = d.run("StoreKey", |a| a.import_key(&name, (!from_file).then_some(&text), &passphrase)) else { return };
            if ssh && d.run("StoreKey", |a| a.use_for_ssh(k.id, true)).is_none() {
                return d.changed();
            }
            d.toast(if ssh { t!("SSH key stored on the espvault") } else { t!("Key stored") });
            if d.sheet_id() == sheet {
                d.go(if ssh { "ssh" } else { "rsa" });
            }
            d.changed();
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn closed(&mut self, d: &Desk) {
        d.app.forget_picked_key();
    }

    fn private(&self) -> bool {
        true
    }
}

//! Messages signed with PGP.

use crate::desk::{Desk, Flag, clean};
use crate::flows;
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::sign::pgp::Checked;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

pub struct PgpSign {
    id: i64,
    label: String,
    text: String,
    signed: Arc<Mutex<String>>,
    busy: Flag,
}

impl PgpSign {
    pub fn new(id: i64, label: &str) -> PgpSign {
        PgpSign { id, label: label.into(), text: String::new(), signed: Arc::default(), busy: Flag::default() }
    }
}

impl Pane for PgpSign {
    fn title(&self) -> String {
        t!("Sign a message · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        field(ui, t!("Message"), |ui| {
            input(&mut self.text).rows(6).hint(t!("The text to sign")).show(ui);
        });
        hint(t!("Signed on your espvault with “{0}” (OpenPGP, SHA-256). Others check it with its PGP public key (menu: Export PGP public key) in gpg, Kleopatra or this app.", self.label)).show(ui);
        let mut signed = self.signed.lock().clone();
        if !signed.is_empty() {
            field(ui, t!("Signed message"), |ui| {
                input(&mut signed).id("signed").mono().rows(8).show(ui);
            });
            if button(t!("Copy signed message")).icon(icon::COPY).show(ui) {
                flows::copy(d, self.signed.lock().clone());
            }
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Close")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Sign"), !self.text.trim().is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.text.trim().is_empty() {
            return;
        }
        self.signed.lock().clear();
        let (id, text, signed) = (self.id, self.text.clone(), self.signed.clone());
        self.busy.flow(d, move |d, _| {
            if let Some(s) = d.run("SignMessage", |a| a.pgp_sign(id, &text)) {
                *signed.lock() = s;
            }
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

#[derive(Default)]
pub struct PgpVerify {
    text: String,
    result: Arc<Mutex<Option<Result<Checked, String>>>>,
    busy: Flag,
}

impl Pane for PgpVerify {
    fn title(&self) -> String {
        t!("Verify a PGP message").into()
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        field(ui, t!("Signed message"), |ui| {
            input(&mut self.text).mono().rows(8).hint("-----BEGIN PGP SIGNED MESSAGE-----").show(ui);
        });
        hint(t!("Checked against the RSA and ECDSA keys on this espvault.")).show(ui);
        match &*self.result.lock() {
            None => {}
            Some(Err(e)) => note(ui, Tone::Warn, &capital(e)),
            Some(Ok(r)) if !r.valid => note(ui, Tone::Warn, &t!("NOT valid: the message was changed, or the signature does not belong to “{0}”.", r.key)),
            Some(Ok(r)) => {
                let who = if r.signed.is_empty() { t!("Valid signature by “{0}”.", r.key) } else { t!("Valid signature by “{0}”, signed {1}.", r.key, r.signed) };
                note(ui, Tone::Plain, &format!("{who}\n{}", r.fingerprint));
            }
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Close")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Verify"), !self.text.trim().is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.text.trim().is_empty() {
            return;
        }
        *self.result.lock() = None;
        let (text, result) = (self.text.clone(), self.result.clone());
        self.busy.flow(d, move |d, _| *result.lock() = Some(d.app.pgp_verify(&text).map_err(|e| clean(&e))));
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

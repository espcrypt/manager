//! Certificates of the keys on the board.

use crate::desk::{Desk, Flag, clean};
use crate::flows;
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use crate::theme::*;
use anyhow::{Result, bail};
use egui::Ui;
use espcrypt_core::app::{App, Cancelled};
use espcrypt_core::board::Key;
use espcrypt_core::certs::{self, Check, Request, View};
use espcrypt_core::i18n::tr;
use espcrypt_core::{errors, t};
use parking_lot::Mutex;
use std::sync::Arc;

/// The certificate of a key, to show.
pub fn view(k: &Key) -> Option<View> {
    k.cert.as_ref().and_then(|der| certs::Certificate::parse(der).ok()).map(|c| certs::view(&c))
}

/// Does the work of a sheet, and shows there what went wrong.
fn work<T>(busy: &Flag, d: &Desk, error: &Arc<Mutex<String>>, job: &'static str, f: impl FnOnce(&App) -> Result<T> + Send + 'static, then: impl FnOnce(&Desk, u64, T) + Send + 'static) {
    error.lock().clear();
    let error = error.clone();
    busy.flow(d, move |d, sheet| match d.job(job, f) {
        Ok(v) => then(d, sheet, v),
        Err(e) if e.is::<Cancelled>() || errors::text(&e) == "cancelled" => {}
        Err(e) => *error.lock() = capital(&clean(&e)),
    });
}

fn show_error(ui: &mut Ui, error: &Mutex<String>) {
    let e = error.lock();
    if !e.is_empty() {
        note(ui, Tone::Warn, &e);
    }
}

// ---- making one

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Make {
    SelfSigned,
    Ca,
    Request,
    /// Signed by a CA on this espvault.
    Issue,
    /// Signs a request from a file.
    SignRequest,
}

pub struct CertNew {
    key: Key,
    make: Make,
    r: Request,
    days: String,
    cas: Vec<(i64, String)>,
    ca: i64,
    error: Arc<Mutex<String>>,
    busy: Flag,
}

impl CertNew {
    pub fn new(key: &Key, make: Make, all: &[Key]) -> CertNew {
        let cas: Vec<_> = all.iter().filter(|k| k.private && k.id != key.id).filter_map(|k| {
            let c = view(k)?;
            (c.is_ca && !c.expired).then(|| (k.id, format!("{} · {}", k.label, c.common_name)))
        })
        .collect();
        let ca = make == Make::Ca;
        CertNew {
            r: Request { common_name: key.label.clone(), ca, ..Default::default() },
            days: if ca { "3650" } else { "365" }.into(),
            key: key.clone(),
            make,
            ca: cas.first().map_or(0, |c| c.0),
            cas,
            error: Arc::default(),
            busy: Flag::default(),
        }
    }

    fn good(&self) -> bool {
        self.make != Make::Issue || !self.cas.is_empty()
    }
}

impl Pane for CertNew {
    fn title(&self) -> String {
        let what = match self.make {
            Make::SelfSigned => t!("Self-signed certificate"),
            Make::Ca => t!("CA certificate"),
            Make::Request => t!("Certificate request (CSR)"),
            Make::Issue => t!("Certificate from a CA on this espvault"),
            Make::SignRequest => t!("Sign a certificate request"),
        };
        format!("{what} · {}", self.key.label)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        let make = self.make;
        let r = &mut self.r;
        ui.add_enabled_ui(!self.busy.on(), |ui| {
            roomy(ui);
            if make == Make::SignRequest {
                hint(t!("Pick a .csr file next. Its name and addresses come from the request; “{0}” signs it as the CA. The certificate is saved with the CA certificate after it.", self.key.label)).show(ui);
            } else {
                if make == Make::Issue {
                    if self.cas.is_empty() {
                        note(ui, Tone::Warn, t!("There is no CA key on this espvault yet. Make one first: generate a key, then “Make CA certificate”."));
                    } else {
                        field(ui, t!("Signed by (CA)"), |ui| {
                            select(ui, &mut self.ca, &self.cas);
                        });
                    }
                }
                let line = |ui: &mut Ui, name: &str, text: &mut String, hint: &str| {
                    field(ui, name, |ui| {
                        input(text).hint(hint).show(ui);
                    });
                };
                line(ui, t!("Name (common name)"), &mut r.common_name, t!("example.com, or your own name"));
                halves(ui, |[a, b]| {
                    line(a, t!("Organization"), &mut r.organization, "");
                    field(b, t!("Country (2 letters)"), |ui| {
                        input(&mut r.country).hint("NL").limit(2).show(ui);
                    });
                });
                if make != Make::Ca {
                    line(ui, t!("Domain names"), &mut r.dns, "example.com, www.example.com");
                    halves(ui, |[a, b]| {
                        line(a, t!("IP addresses"), &mut r.ips, "192.168.1.10");
                        line(b, t!("Email addresses"), &mut r.emails, "");
                    });
                }
            }
            if make != Make::Request {
                halves(ui, |[a, b]| {
                    field(a, t!("Valid for (days)"), |ui| {
                        input(&mut self.days).limit(5).show(ui);
                    });
                    if make != Make::Ca {
                        field(b, t!("Used for"), |ui| {
                            if r.ca {
                                ui.disable();
                            }
                            let all = [
                                ("", t!("TLS server and client")),
                                ("server", t!("TLS server (website)")),
                                ("client", t!("TLS client (log in)")),
                                ("code", t!("Code signing")),
                                ("email", t!("Email (S/MIME)")),
                            ];
                            select(ui, &mut r.usage, &all.map(|(v, t)| (v.to_string(), t.to_string())));
                        });
                    }
                });
                self.days.retain(|c| c.is_ascii_digit());
                if matches!(make, Make::SignRequest | Make::Issue) {
                    check(ui, &mut r.ca, t!("It may sign certificates itself (intermediate CA)"));
                }
            }
        });
        let label = &self.key.label;
        match make {
            Make::Request => hint(t!("The request is signed on your espvault; the private key stays there. Send the .csr to your CA (or sign it with a CA key on this espvault) and import the certificate you get back.")).show(ui),
            Make::Ca => hint(t!("A CA certificate lets “{0}” sign certificates for your own servers, devices and other keys. Add the CA certificate to the trusted certificates of your computers to make them trusted.", label)).show(ui),
            Make::SelfSigned => hint(t!("Signed by the key itself: fine for testing, your own servers and code signing among your own computers. Browsers warn unless you trust it by hand.")).show(ui),
            _ => ui.label(""),
        };
        show_error(ui, &self.error);
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        let name = match self.make {
            Make::Request => t!("Save request"),
            Make::SignRequest => t!("Choose request and sign"),
            _ => t!("Make certificate"),
        };
        if f.main(name, self.good(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if !self.good() {
            return;
        }
        let r = Request { days: self.days.parse().unwrap_or(0), ..self.r.clone() };
        let (id, ca, make) = (self.key.id, self.ca, self.make);
        let (job, said) = match make {
            Make::Request => ("MakeCertificate", t!("Certificate request saved; send it to your CA")),
            Make::SignRequest => ("SignCertificate", t!("Certificate signed and saved")),
            _ => ("MakeCertificate", t!("Certificate made and attached")),
        };
        let f = move |a: &App| match make {
            Make::Request => a.request_certificate(id, &r).map(drop),
            Make::SignRequest => a.sign_request(id, &r).map(drop),
            Make::Issue => a.make_certificate(id, Some(ca), &r).map(drop),
            _ => a.make_certificate(id, None, &r).map(drop),
        };
        work(&self.busy, d, &self.error, job, f, move |d, sheet, ()| {
            d.toast(said);
            d.close(sheet);
            d.changed();
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- looking at one

pub struct CertView {
    id: i64,
    label: String,
    c: View,
}

impl CertView {
    pub fn new(k: &Key, c: View) -> CertView {
        CertView { id: k.id, label: k.label.clone(), c }
    }
}

impl Pane for CertView {
    fn title(&self) -> String {
        t!("Certificate · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let c = &self.c;
        let valid = if c.expired {
            t!("{0} to {1} · no longer valid", c.not_before, c.not_after)
        } else {
            t!("{0} to {1} · {2} days left", c.not_before, c.not_after, c.days_left)
        };
        let tone = if c.expired { BAD } else if c.days_left < 30 { WARN } else { TEXT };
        let none = |s: &str| if s.is_empty() { "—".to_string() } else { s.to_string() };
        let lines = [
            (t!("Name"), none(&c.common_name), TEXT),
            (t!("Subject"), c.subject.clone(), TEXT),
            (t!("Issued by"), if c.self_signed { t!("itself (self-signed)").into() } else { c.issuer.clone() }, TEXT),
            (t!("Valid"), valid, tone),
            (t!("For"), c.names.join(", "), TEXT),
            (t!("Use"), c.usage.iter().map(|u| tr(u)).collect::<Vec<_>>().join(", "), TEXT),
            (t!("Signature"), c.sig_alg.clone(), TEXT),
        ];
        let codes = [(t!("Serial"), &c.serial), ("SHA-256", &c.fingerprint)];
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for (name, text, tone) in lines.into_iter().filter(|l| !l.1.is_empty()) {
                fact(ui, name, words(text).color(tone).size(12.5));
            }
            for (name, text) in codes {
                fact(ui, name, words(text).mono().size(11.0).color(TEXT));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
            if button(t!("Copy PEM")).icon(icon::COPY).show(ui) {
                flows::copy(d, c.pem.clone());
            }
            for (name, format) in [(".crt", "pem"), (".cer (DER)", "der"), (t!("Chain"), "chain")] {
                if (format != "chain" || !c.self_signed) && button(name).icon(icon::DOWNLOAD).show(ui) {
                    let id = self.id;
                    d.flow(move |d| {
                        d.run_say("", t!("Exported"), |a| a.export_certificate(id, format));
                    });
                }
            }
        });
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.main(t!("Close"), true, false) {
            d.close_sheet();
        }
    }

    fn enter(&mut self, d: &Desk) {
        d.close_sheet();
    }
}

// ---- from a file

pub struct CertImport {
    id: i64,
    label: String,
    text: String,
    error: Arc<Mutex<String>>,
    busy: Flag,
}

impl CertImport {
    pub fn new(k: &Key) -> CertImport {
        CertImport { id: k.id, label: k.label.clone(), text: String::new(), error: Arc::default(), busy: Flag::default() }
    }
}

impl Pane for CertImport {
    fn title(&self) -> String {
        t!("Import certificate · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        field(ui, t!("Paste the certificate, or leave empty to choose a file"), |ui| {
            input(&mut self.text).mono().rows(6).hint("-----BEGIN CERTIFICATE-----").show(ui);
        });
        hint(t!("The certificate must hold the public key of “{0}”. In a file with a chain, the right one is picked.", self.label)).show(ui);
        show_error(ui, &self.error);
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(if self.text.trim().is_empty() { t!("Choose file") } else { t!("Attach") }, true, self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        let (id, text) = (self.id, self.text.clone());
        let f = move |a: &App| a.import_certificate(id, Some(text.as_str()).filter(|t| !t.trim().is_empty()));
        work(&self.busy, d, &self.error, "StoreCertificate", f, |d, sheet, _| {
            d.toast(t!("Certificate attached"));
            d.close(sheet);
            d.changed();
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

// ---- key and certificate in one file

pub struct P12 {
    id: i64,
    label: String,
    password: String,
    again: String,
    error: Arc<Mutex<String>>,
    busy: Flag,
}

impl P12 {
    pub fn new(k: &Key) -> P12 {
        P12 { id: k.id, label: k.label.clone(), password: String::new(), again: String::new(), error: Arc::default(), busy: Flag::default() }
    }
}

impl Pane for P12 {
    fn title(&self) -> String {
        t!("Export .p12 · {0}", self.label)
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        words(t!("The private key, its certificate and the CA certificates above it go into one .p12 file, for Windows, macOS, browsers and mail programs. The file is protected with this password.")).apart(1.5).show(ui);
        for (id, name, text) in [(1, t!("Password for the file"), &mut self.password), (2, t!("Again"), &mut self.again)] {
            field(ui, name, |ui| {
                password(text).id(id).show(ui);
            });
        }
        hint(t!("After you choose where to save it, confirm on the espvault: press BOOT, then hold BOOT for 2 seconds.")).show(ui);
        if self.busy.on() {
            words(t!("Waiting for the board…")).size(12.0).color(ACCENT).show(ui);
        }
        show_error(ui, &self.error);
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Cancel")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.alarm(t!("Export"), !self.password.is_empty(), self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        if self.password.is_empty() {
            return;
        }
        let (id, password, same) = (self.id, self.password.clone(), self.password == self.again);
        let f = move |a: &App| {
            if password.chars().count() < 8 {
                bail!("Use a password of at least 8 characters.");
            }
            if !same {
                bail!("The two passwords are not the same.");
            }
            a.export_p12(id, &password)
        };
        work(&self.busy, d, &self.error, "", f, |d, sheet, _| {
            d.toast(t!("Saved as .p12"));
            d.close(sheet);
        });
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn private(&self) -> bool {
        true
    }
}

// ---- checking one

#[derive(Default)]
pub struct CertCheck {
    found: Arc<Mutex<Option<Check>>>,
    error: Arc<Mutex<String>>,
    busy: Flag,
}

impl Pane for CertCheck {
    fn title(&self) -> String {
        t!("Check a certificate").into()
    }

    fn body(&mut self, ui: &mut Ui, _: &Desk) {
        roomy(ui);
        hint(t!("Checks a certificate (and the chain in its file) against the CA certificates on this espvault.")).show(ui);
        if let Some(c) = &*self.found.lock() {
            if c.valid {
                let chain: Vec<String> = c.chain.iter().enumerate().map(|(i, s)| format!("{}. {s}", i + 1)).collect();
                note(ui, Tone::Plain, &format!("{}\n{}", t!("Valid: {0}", c.subject), chain.join("\n")));
            } else {
                let what = if c.subject.is_empty() { t!("NOT valid").to_string() } else { t!("NOT valid: {0}", c.subject) };
                note(ui, Tone::Warn, &format!("{what}. {}", capital(&tr(&c.problem))));
            }
        }
        show_error(ui, &self.error);
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Close")).on(!self.busy.on())) {
            d.close_sheet();
        }
        if f.main(t!("Choose certificate"), true, self.busy.on()) {
            self.enter(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        let found = self.found.clone();
        *found.lock() = None;
        work(&self.busy, d, &self.error, "", |a| a.verify_certificate(), move |_, _, c| *found.lock() = Some(c));
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }
}

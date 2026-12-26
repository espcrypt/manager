//! Signing Windows programs and ESP32 firmware with a key on the board.

use crate::desk::{Desk, Phase, Res, Topic, Work, clean_text};
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use crate::unlock::{Fields, locked};
use egui::Ui;
use espcrypt_core::app::{FirmwareKey, ProgramKey, SignedFile};
use espcrypt_core::i18n::tr;
use espcrypt_core::sign::windows::TIMESTAMP_URL;
use espcrypt_core::t;

pub struct CodeSign {
    pub keys: Res<(Vec<ProgramKey>, Vec<FirmwareKey>)>,
    firmware: bool,
    key: i64,
    chip: i64,
    about: String,
    stamp: bool,
    service: String,
    work: Work<Vec<SignedFile>>,
    check: Work<SignedFile>,
    results: Vec<SignedFile>,
    checked: Option<SignedFile>,
    problems: bool,
    fields: Fields,
}

impl Default for CodeSign {
    fn default() -> Self {
        CodeSign {
            keys: Res::default(),
            firmware: false,
            key: 0,
            chip: 0,
            about: String::new(),
            stamp: true,
            service: TIMESTAMP_URL.into(),
            work: Work::default(),
            check: Work::default(),
            results: Vec::new(),
            checked: None,
            problems: false,
            fields: Fields::default(),
        }
    }
}

fn update_first(ui: &mut Ui, d: &Desk, text: &str) {
    note_with(ui, Tone::Warn, None, text, |ui| {
        if button(t!("Firmware")).small().show(ui) {
            d.go("esp32");
        }
    });
}

impl CodeSign {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        match self.work.take() {
            Some(Ok(l)) => (self.results, self.checked) = (l, None),
            Some(Err(e)) if !e.is_empty() => d.warn(&e),
            _ => {}
        }
        match self.check.take() {
            Some(Ok(f)) => (self.results, self.checked) = (Vec::new(), Some(f)),
            Some(Err(e)) if !e.is_empty() => d.warn(&e),
            _ => {}
        }
        let phase = d.phase();
        page_head(ui, t!("Code signing"), t!("Sign programs and ESP32 firmware with a key on your espvault"), |ui| {
            if button(t!("Check a file")).icon(icon::CHECK).on(!self.check.busy()).show(ui) {
                self.check.start(d, "", |a| a.check_program());
            }
        });
        if phase != Phase::Unlocked {
            return body(ui, "sign", |ui| {
                self.outcome(ui);
                locked(ui, d, &mut self.fields, t!("It holds the keys that sign your programs."));
            });
        }
        let st = d.status();
        let who = d.see(|s| s.serial());
        body(ui, "sign", |ui| {
            if !st.certificates {
                return update_first(ui, d, t!("The firmware of this espvault has no certificates yet. Update it first."));
            }
            let seen = self.keys.see(d, who, d.turns(&[Topic::Edit]), |a| Ok((a.program_keys()?, a.firmware_keys()?)));
            if !seen.error.is_empty() && seen.data.is_none() {
                if failed(ui, &tr(&clean_text(&seen.error))) {
                    self.keys.again();
                }
                return;
            }
            let Some(keys) = seen.data else { return busy(ui, t!("Reading your keys…"), 2) };
            let working = self.work.busy();
            ui.add_enabled_ui(!working, |ui| {
                if seg(ui, &mut self.firmware, &[(false, t!("Windows programs").to_string()), (true, t!("ESP32 firmware").into())]) {
                    (self.results, self.checked) = (Vec::new(), None);
                }
            });
            gap(ui, 14.0);
            card(ui, |ui| {
                roomy(ui);
                if self.firmware { self.chips(ui, d, &keys.1, st.pss, working) } else { self.programs(ui, d, &keys.0, working) }
            });
            self.outcome(ui);
            below(ui, if self.firmware {
                t!("For secure boot on the ESP32-S3, C3 and C6, the same as espsecure.py makes. A chip with secure boot only starts firmware that is signed with a key it knows. The private key never leaves the espvault.")
            } else {
                t!("Windows trusts the signature when it trusts the certificate: a code-signing certificate from a public CA, or your own CA certificate added to “Trusted Root Certification Authorities” (and the certificate to “Trusted Publishers”) on your computers. The private key never leaves the espvault.")
            });
        });
    }

    fn programs(&mut self, ui: &mut Ui, d: &Desk, keys: &[ProgramKey], working: bool) {
        let good: Vec<&ProgramKey> = keys.iter().filter(|k| k.problem.is_empty()).collect();
        if !good.iter().any(|k| k.id == self.key) {
            self.key = good.first().map_or(0, |k| k.id);
        }
        if let Some(k) = good.iter().find(|k| k.id == self.key) {
            ui.add_enabled_ui(!working, |ui| {
                roomy(ui);
                field(ui, t!("Sign with"), |ui| {
                    let all: Vec<_> = good.iter().map(|k| (k.id, format!("{} · {} · {}", k.label, k.subject, k.kind))).collect();
                    select(ui, &mut self.key, &all);
                    gap(ui, 6.0);
                    hint(if k.self_signed { t!("The certificate “{0}” is issued by itself and valid until {1}.", k.subject, k.until) } else { t!("The certificate “{0}” is issued by {1} and valid until {2}.", k.subject, k.issuer, k.until) }).show(ui);
                });
                field(ui, t!("Description in the signature (optional)"), |ui| {
                    input(&mut self.about).id("about").hint(t!("e.g. My tool")).show(ui);
                });
                check(ui, &mut self.stamp, t!("Add a timestamp, so the signature stays valid after the certificate expires"));
                if self.stamp {
                    field(ui, t!("Timestamp service"), |ui| {
                        input(&mut self.service).id("service").mono().show(ui);
                    });
                }
            });
            let on = !working && (!self.stamp || !self.service.trim().is_empty());
            if primary(t!("Choose programs and sign")).icon(icon::EDIT).spin(working).on(on).show(ui) {
                let (id, service, about) = (self.key, if self.stamp { self.service.clone() } else { String::new() }, self.about.clone());
                self.work.start(d, "", move |a| a.sign_programs(id, &service, &about));
            }
            hint(t!("For .exe, .dll, .sys and .efi. They are signed in place, and each signature is made on the espvault.")).show(ui);
        } else {
            words(t!("No key can sign programs yet. It needs an RSA or ECDSA P-256 key with a certificate for code signing.")).medium().color(INK).show(ui);
            hint(t!("Generate the key under Keys & certs. Then choose “Make self-signed certificate” in its menu, used for code signing, for your own computers. Or choose “Make certificate request” and send that to a CA that issues code-signing certificates, which every Windows computer trusts.")).show(ui);
            if button(t!("Keys & certs")).icon(icon::SHIELD).show(ui) {
                d.go("rsa");
            }
        }
        if keys.iter().any(|k| !k.problem.is_empty()) {
            disclosure(ui, &mut self.problems, t!("Keys with a certificate that cannot sign programs"));
            if self.problems {
                for k in keys.iter().filter(|k| !k.problem.is_empty()) {
                    fact(ui, &k.label, words(capital(&tr(&k.problem))).size(12.5));
                }
            }
        }
    }

    fn chips(&mut self, ui: &mut Ui, d: &Desk, keys: &[FirmwareKey], pss: bool, working: bool) {
        if !pss {
            update_first(ui, d, t!("The firmware of this espvault cannot sign ESP32 firmware yet. Update it first."));
        }
        if !keys.iter().any(|k| k.id == self.chip) {
            self.chip = keys.first().map_or(0, |k| k.id);
        }
        let Some(k) = keys.iter().find(|k| k.id == self.chip) else {
            words(t!("No key can sign ESP32 firmware yet. It needs an RSA key of 3072 bits with its private part.")).medium().color(INK).show(ui);
            if button(t!("Keys & certs")).icon(icon::SHIELD).show(ui) {
                d.go("rsa");
            }
            return;
        };
        ui.add_enabled_ui(!working, |ui| {
            field(ui, t!("Sign with"), |ui| {
                select(ui, &mut self.chip, &keys.iter().map(|k| (k.id, format!("{} · RSA 3072", k.label))).collect::<Vec<_>>());
            });
        });
        field(ui, t!("Key digest in the chip"), |ui| {
            if command(ui, &k.digest) {
                crate::flows::copy(d, k.digest.clone());
            }
        });
        if primary(t!("Choose firmware and sign")).icon(icon::EDIT).spin(working).on(pss && !working).show(ui) {
            let id = self.chip;
            self.work.start(d, "", move |a| a.sign_firmware(id));
        }
        hint(t!("For .bin files. They are signed in place, and an older signature is replaced.")).show(ui);
    }

    fn outcome(&self, ui: &mut Ui) {
        let all = self.results.iter().chain(&self.checked);
        if all.clone().next().is_none() {
            return;
        }
        head(ui, if self.checked.is_some() { t!("Checked") } else { t!("Signed") });
        group(ui, |g| {
            for f in all {
                let mut said = capital(&tr(&f.message));
                if f.ok && f.timestamped {
                    said += &format!(" · {}", t!("timestamped"));
                }
                let mark = if f.ok { Mark::Done } else { Mark::Icon(icon::WARNING) };
                g.row(Row::new(&f.name).mark(mark).explain(said).tone(if f.ok { MUTE } else { WARN }), |_| {}).on_hover_text(&f.path);
            }
        });
        gap(ui, 14.0);
    }
}

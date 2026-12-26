//! Files for somebody else with an espvault, and what they sent.

use crate::desk::{Desk, Flag, Res, Topic, ask, clean};
use crate::flows::{copy, files, folder_of, name_of};
use crate::icon::{self, Icon};
use crate::kit::*;
use crate::theme::*;
use egui::{Rect, Stroke, StrokeKind, Ui, pos2, vec2};
use espcrypt_core::app::{FileDone, ReceiveCode, Received};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Way {
    #[default]
    Choose,
    Send,
    Receive,
}

/// What the work in the background fills in.
#[derive(Default)]
struct Shared {
    code: Option<String>,
    paths: Vec<String>,
    done: Vec<FileDone>,
    made: Option<ReceiveCode>,
    saved: String,
}

#[derive(Default)]
pub struct Send {
    pub way: Way,
    code: String,
    /// The check words of the code, and whether it is of this computer.
    to: Option<Result<(String, bool), String>>,
    now: Arc<Mutex<Shared>>,
    busy: Flag,
    pub codes: Res<Vec<ReceiveCode>>,
    pub got: Option<Received>,
    saving: Flag,
    name: String,
    making: Flag,
    details: bool,
}

fn number(ui: &mut Ui, check: &str) {
    ui.horizontal(|ui| {
        hint(t!("Check number")).show(ui);
        ui.add_space(10.0);
        secret(check).select().show(ui);
    });
}

/// One of the two things to do here.
fn tile(ui: &mut Ui, mark: Icon, name: &str, text: &str) -> bool {
    let wide = ui.available_width();
    let about = words(text).size(13.0).color(MUTE).apart(1.5);
    let g = about.galley(ui, wide - 40.0);
    press(ui, vec2(wide, 112.0 + g.size().y), "", |ui, rect, over| {
        ui.painter().rect(rect, 12.0, if over { RAISED } else { SURFACE }, Stroke::new(1.0, if over { EDGE } else { LINE }), StrokeKind::Inside);
        let inside = rect.shrink(20.0);
        let at = Rect::from_min_size(inside.min, vec2(44.0, 44.0));
        ui.painter().rect_filled(at, 11.0, part(ACCENT, 12));
        mark.paint(ui, at.shrink(12.0), ACCENT);
        words(name).size(15.0).bold().color(INK).one().paint(ui, Rect::from_min_size(pos2(inside.left(), at.bottom() + 12.0), vec2(inside.width(), 20.0)));
        ui.painter().galley(pos2(inside.left(), at.bottom() + 36.0), g, MUTE);
    })
}

impl Send {
    /// Files were dropped on the window.
    pub fn files(&mut self, d: &Desk, paths: Vec<String>) {
        if self.way != Way::Send {
            let (sealed, plain): (Vec<_>, Vec<_>) = paths.into_iter().partition(|p| files::is_sealed(p));
            if plain.is_empty() {
                if let Some(p) = sealed.first() {
                    files::open(d, p);
                }
                return;
            }
            self.way = Way::Send;
            return self.add(plain);
        }
        self.add(paths);
    }

    fn add(&self, paths: Vec<String>) {
        add_to(&self.now, paths);
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        // What came from somebody is shown here, wherever it was opened.
        if let Some(r) = d.hold(|s| s.received.take()) {
            (self.way, self.got) = (Way::Receive, Some(r));
            self.now.lock().saved.clear();
        }
        let code = self.now.lock().code.take();
        if let Some(code) = code {
            self.code = code;
            self.check(d);
        }
        let name = match self.way {
            Way::Choose => {
                page_head(ui, t!("Send"), t!("End-to-end encrypted files and folders between espvaults"), |_| {});
                return body(ui, "send", |ui| self.choose(ui));
            }
            Way::Send => t!("Encrypt for someone"),
            Way::Receive => t!("Receive"),
        };
        if back_head(ui, name, false, |_| {}) {
            (self.way, self.got) = (Way::Choose, None);
            return;
        }
        body(ui, name, |ui| if self.way == Way::Send { self.send(ui, d) } else { self.receive(ui, d) });
    }

    fn choose(&mut self, ui: &mut Ui) {
        halves(ui, |[a, b]| {
            if tile(a, icon::UPLOAD, t!("Encrypt for someone"), t!("Encrypt files or folders with the public key of the recipient.")) {
                self.way = Way::Send;
            }
            if tile(b, icon::DOWNLOAD, t!("Receive"), t!("Create a receive code, or decrypt what was sent to you.")) {
                self.way = Way::Receive;
            }
        });
        gap(ui, 14.0);
        disclosure(ui, &mut self.details, t!("Technical details"));
        if self.details {
            gap(ui, 6.0);
            card(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                for l in [
                    t!("A receive code holds a new public key, derived on the espvault for each request. It can encrypt, not decrypt."),
                    t!("Key exchange: X25519 and ML-KEM-1024 (FIPS 203) combined, resistant to quantum computers. Content: AES-256-GCM."),
                    t!("Every file has its own key. The sender cannot decrypt the file afterwards."),
                    t!("The private key never leaves the espvault, except encrypted in a backup."),
                ] {
                    words(l).size(13.0).apart(1.5).show(ui);
                }
            });
        }
    }

    // ---- for somebody else

    fn check(&mut self, d: &Desk) {
        let code = self.code.trim();
        self.to = (!code.is_empty()).then(|| d.app.check_receive_code(code).map_err(|e| clean(&e)));
    }

    fn encrypt(&self, d: &Desk) {
        let (code, now) = (self.code.trim().to_string(), self.now.clone());
        self.busy.flow(d, move |d, _| {
            let paths = now.lock().paths.clone();
            let Some(list) = d.run("EncryptFiles", |a| a.send_files(&code, &paths)) else { return };
            let (done, bad): (Vec<_>, Vec<_>) = list.into_iter().partition(|f| f.error.is_empty());
            {
                let mut n = now.lock();
                n.paths.retain(|p| !done.iter().any(|f| f.path == *p));
                n.done.extend(done);
            }
            for f in bad {
                d.warn(&f.error);
            }
        });
    }

    fn send(&mut self, ui: &mut Ui, d: &Desk) {
        let (paths, done) = {
            let n = self.now.lock();
            (n.paths.clone(), n.done.clone())
        };
        let busy = self.busy.on();
        let good = matches!(&self.to, Some(Ok((_, own))) if !own);
        card(ui, |ui| {
            step(ui, 1, t!("Receive code of the recipient"), good);
            gap(ui, 14.0);
            if let Some(Ok((check, false))) = &self.to {
                number(ui, check);
                gap(ui, 4.0);
                hint(t!("Compare it with the recipient over another channel to rule out a swapped code.")).show(ui);
                gap(ui, 14.0);
                if button(t!("Other code")).on(!busy).show(ui) {
                    (self.code, self.to) = (String::new(), None);
                    let mut n = self.now.lock();
                    n.paths.clear();
                    n.done.clear();
                }
                return;
            }
            if input(&mut self.code).id("code").mono().rows(4).hint("ESPCODE-…").show(ui).changed() {
                self.check(d);
            }
            let wrong = match &self.to {
                Some(Ok(_)) => t!("This receive code is your own. Use the code of the recipient.").to_string(),
                Some(Err(e)) => capital(&tr(e)),
                None => String::new(),
            };
            if !wrong.is_empty() {
                gap(ui, 12.0);
                note(ui, Tone::Warn, &wrong);
            }
            gap(ui, 12.0);
            if button(t!("Open code from a file")).icon(icon::FOLDER).show(ui) {
                let now = self.now.clone();
                d.flow(move |d| {
                    if let Some(code) = d.run("", |a| a.open_receive_code()) {
                        now.lock().code = Some(code);
                        d.wake();
                    }
                });
            }
        });
        gap(ui, 14.0);
        card(ui, |ui| {
            step(ui, 2, t!("Files"), !done.is_empty() && paths.is_empty());
            gap(ui, 12.0);
            if !paths.is_empty() {
                group_bare(ui, |g| {
                    for p in &paths {
                        g.row(Row::new(name_of(p)).mark(Mark::Dim(icon::FILE)).sub(folder_of(p)), |ui| {
                            if !busy && icon_button(icon::X, t!("Leave out")).look(Look::Quiet).show(ui) {
                                self.now.lock().paths.retain(|x| x != p);
                            }
                        });
                    }
                });
                gap(ui, 12.0);
            }
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let some = !paths.is_empty();
                if button(if some { t!("More files") } else { t!("Choose files") }).icon(icon::FILE).on(!busy).show(ui) {
                    self.pick(d, false);
                }
                if button(if some { t!("Another folder") } else { t!("Choose a folder") }).icon(icon::FOLDER).on(!busy).show(ui) {
                    self.pick(d, true);
                }
                if !some && !d.web {
                    hint(t!("or drop them here")).show(ui);
                }
            });
            gap(ui, 14.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let name = if busy { t!("Encrypting…") } else { t!("Encrypt") };
                if primary(name).icon(icon::LOCK).spin(busy).on(good && !paths.is_empty() && !busy).show(ui) {
                    self.encrypt(d);
                }
                if busy {
                    if button(t!("Stop")).show(ui) {
                        d.flow(|d| d.app.stop_files());
                    }
                } else if !good {
                    hint(t!("Receive code required")).show(ui);
                }
            });
        });
        if done.is_empty() {
            return;
        }
        gap(ui, 14.0);
        card(ui, |ui| {
            step(ui, 3, t!("Encrypted result"), false);
            gap(ui, 12.0);
            group_bare(ui, |g| {
                for f in &done {
                    g.row(Row::new(name_of(&f.out)).icon(icon::LOCK).sub(folder_of(&f.out)), |ui| {
                        if !d.web && button(t!("Show in folder")).icon(icon::FOLDER).show(ui) {
                            let p = f.out.clone();
                            d.flow(move |d| d.app.reveal(&p));
                        }
                    });
                }
            });
            gap(ui, 12.0);
            hint(t!("Safe to share over any channel; only the espvault of the recipient can decrypt it. The originals are unchanged.")).show(ui);
        });
    }

    fn pick(&self, d: &Desk, folder: bool) {
        let now = self.now.clone();
        d.flow(move |d| {
            if let Some(l) = d.run("", |a| a.pick_to_seal(folder)) {
                add_to(&now, l);
                d.wake();
            }
        });
    }

    // ---- from somebody else

    fn receive(&mut self, ui: &mut Ui, d: &Desk) {
        if let Some(got) = self.got.clone() {
            self.received(ui, d, &got);
            gap(ui, 14.0);
        }
        let st = d.status();
        let connected = d.phase().connected();
        let old = connected && !st.version.is_empty() && !st.send;
        if old {
            note_with(ui, Tone::Warn, None, t!("The firmware on your espvault cannot receive files yet. Update it first."), |ui| {
                if button(t!("Firmware")).small().show(ui) {
                    d.go("esp32");
                }
            });
            gap(ui, 14.0);
        }
        let made = self.now.lock().made.clone();
        card(ui, |ui| {
            step(ui, 1, t!("Receive code"), made.is_some());
            gap(ui, 14.0);
            match &made {
                Some(c) => self.code_of(ui, d, c),
                None => self.new_code(ui, d, connected && !old),
            }
        });
        gap(ui, 14.0);
        card(ui, |ui| {
            step(ui, 2, t!("Decrypt"), false);
            gap(ui, 14.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if button(t!("Open file")).icon(icon::FOLDER).on(connected).show(ui) {
                    files::pick(d);
                }
                if !d.web {
                    hint(t!("A file that ends in .ef32. You can also drop it here.")).show(ui);
                }
            });
        });
        let codes = self.codes.see(d, 0, d.turns(&[Topic::Receive]), |a| a.receive_codes()).data.unwrap_or_default();
        if codes.is_empty() {
            return;
        }
        head(ui, t!("Your receive codes"));
        group(ui, |g| {
            for c in codes.iter() {
                let about = if c.used > 0 { t!("Last used {0}", ago(c.used)) } else { t!("Made {0}, not used yet", ago(c.made)) };
                g.row(Row::new(&c.name).mark(Mark::Dim(icon::DOWNLOAD)).sub(about), |ui| {
                    menu(ui, |m| {
                        if m.item(icon::COPY, t!("Copy code")) {
                            copy(d, c.code.clone());
                        }
                        if m.item(icon::X, t!("Remove from list")) {
                            self.forget(d, c);
                        }
                    });
                    if button(t!("Show")).show(ui) {
                        self.now.lock().made = Some(c.clone());
                    }
                });
            }
        });
    }

    fn forget(&self, d: &Desk, c: &ReceiveCode) {
        let (c, now) = (c.clone(), self.now.clone());
        d.flow(move |d| {
            let why = t!("What was sent with it can still be opened. The app only forgets who the code was for.");
            if d.ask(ask(t!("Remove the code of {0}?", c.name), why, t!("Remove"))) && d.run("", |a| a.forget_receive_code(&c.id)).is_some() {
                let mut n = now.lock();
                if n.made.as_ref().is_some_and(|m| m.id == c.id) {
                    n.made = None;
                }
            }
        });
    }

    fn code_of(&mut self, ui: &mut Ui, d: &Desk, c: &ReceiveCode) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 76.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 8.0, FIELD);
        words(&c.code).mono().size(12.0).color(TEXT).lines(4).paint(ui, rect.shrink2(vec2(12.0, 8.0)));
        gap(ui, 12.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if primary(t!("Copy code")).icon(icon::COPY).show(ui) {
                copy(d, c.code.clone());
            }
            if button(t!("Save as file")).icon(icon::FILE).show(ui) {
                let id = c.id.clone();
                d.flow(move |d| {
                    d.run_say("", t!("Saved"), |a| a.save_receive_code(&id));
                });
            }
            if button(t!("New code")).show(ui) {
                self.now.lock().made = None;
            }
        });
        gap(ui, 12.0);
        number(ui, &c.check);
        gap(ui, 4.0);
        hint(t!("For {0}. It only holds the public key, so any channel will do. Compare the check number to rule out a swapped code.", c.name)).show(ui);
    }

    fn new_code(&mut self, ui: &mut Ui, d: &Desk, can: bool) {
        let busy = self.making.on();
        let on = can && !busy && !self.name.trim().is_empty();
        let mut make = false;
        field(ui, t!("Who will send you something"), |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                let b = primary(t!("Create receive code")).icon(icon::PLUS).height(36.0).spin(busy).on(on);
                let wide = b.size(ui).x;
                let r = input(&mut self.name).id("sender").limit(60).hint(t!("Their name")).width(ui.available_width() - wide - 8.0).show(ui);
                ui.add_space(8.0);
                make = b.show(ui) || on && entered(ui, &r);
            });
        });
        gap(ui, 8.0);
        hint(if can { t!("A label for your own list, stored on this computer only.") } else { t!("Connect your espvault first.") }).show(ui);
        if make {
            let (name, now) = (std::mem::take(&mut self.name), self.now.clone());
            self.making.flow(d, move |d, _| {
                if let Some(c) = d.open_and("MakeCode", t!("Unlock your espvault to make a receive code."), |a| a.make_receive_code(&name)) {
                    now.lock().made = Some(c);
                }
            });
        }
    }

    fn save(&self, d: &Desk, got: &Received, elsewhere: bool) {
        let (got, now) = (got.clone(), self.now.clone());
        self.saving.flow(d, move |d, _| {
            let mut dir = got.save_in;
            if elsewhere {
                let Some(other) = d.run("", |a| a.pick_save_folder(&dir)) else { return };
                dir = other;
            }
            if let Some(out) = d.open_and("DecryptFiles", "", |a| a.save_received(&got.path, &dir)) {
                now.lock().saved = out;
            }
        });
    }

    fn received(&mut self, ui: &mut Ui, d: &Desk, got: &Received) {
        let saved = self.now.lock().saved.clone();
        let saving = self.saving.on();
        card(ui, |ui| {
            let from = match &got.from {
                Some(name) => t!("Sent with the receive code of {0}", name),
                None => t!("Sent with a receive code that is not on your list").into(),
            };
            let row = Row::new(&got.about.name).icon(if got.about.folder { icon::FOLDER } else { icon::FILE }).sub(format!("{from} · {}", bytes(got.about.size as i64)));
            group_bare(ui, |g| {
                g.row(row, |ui| {
                    if icon_button(icon::X, t!("Close")).look(Look::Quiet).show(ui) {
                        self.got = None;
                    }
                });
            });
            gap(ui, 12.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if !saved.is_empty() {
                    if !d.web && primary(t!("Show in folder")).icon(icon::FOLDER).show(ui) {
                        let p = saved.clone();
                        d.flow(move |d| d.app.reveal(&p));
                    }
                    hint(t!("Saved as {0}", saved)).one().show(ui);
                    return;
                }
                if primary(t!("Save in {0}", name_of(&got.save_in))).icon(icon::DOWNLOAD).spin(saving).on(!saving).show(ui) {
                    self.save(d, got, false);
                }
                if saving {
                    if button(t!("Stop")).show(ui) {
                        d.flow(|d| d.app.stop_files());
                    }
                } else if button(t!("Choose a folder")).icon(icon::FOLDER).show(ui) {
                    self.save(d, got, true);
                }
            });
            gap(ui, 12.0);
            hint(t!("The sender is not verified: anyone with the receive code can encrypt for you.")).show(ui);
        });
    }
}

fn add_to(now: &Mutex<Shared>, paths: Vec<String>) {
    let mut n = now.lock();
    for p in paths {
        if !n.paths.contains(&p) {
            n.paths.push(p);
        }
    }
}

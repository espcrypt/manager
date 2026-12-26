//! Encrypting and decrypting files without a vault.

use crate::desk::{Desk, Flag, Phase};
use crate::flows::{self, folder_of, name_of};
use crate::icon;
use crate::kit::*;
use crate::pane::{Handed, Pane};
use crate::theme::*;
use egui::Ui;
use espcrypt_core::app::FileToSeal;
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Default)]
struct Files {
    paths: Vec<String>,
    known: HashMap<String, FileToSeal>,
    failed: HashMap<String, String>,
}

impl Files {
    fn add(&mut self, new: Vec<String>) {
        for p in new {
            if !self.paths.contains(&p) {
                self.paths.push(p);
            }
        }
    }

    /// The ones that can be used.
    fn good(&self) -> Vec<String> {
        self.paths.iter().filter(|p| self.known.get(*p).is_none_or(|f| f.error.is_empty())).cloned().collect()
    }
}

pub struct FilesSheet {
    encrypt: bool,
    remove: Option<bool>,
    files: Arc<Mutex<Files>>,
    busy: Flag,
}

impl FilesSheet {
    pub fn new(encrypt: bool, paths: Vec<String>) -> FilesSheet {
        let me = FilesSheet { encrypt, remove: None, files: Arc::default(), busy: Flag::default() };
        me.files.lock().add(paths);
        me
    }

    fn pref(&self) -> &'static str {
        if self.encrypt { "remove original" } else { "remove encrypted" }
    }

    fn pick(&self, d: &Desk, folder: bool) {
        let files = self.files.clone();
        d.flow(move |d| {
            if let Some(l) = d.run("", |a| a.pick_to_seal(folder)) {
                files.lock().add(l);
            }
        });
    }

    fn save(&self, d: &Desk) {
        let todo = self.files.lock().good();
        if todo.is_empty() || matches!(d.phase(), Phase::None | Phase::Searching) {
            return;
        }
        let (encrypt, remove, files) = (self.encrypt, self.remove.unwrap_or_default(), self.files.clone());
        files.lock().failed.clear();
        self.busy.flow(d, move |d, sheet| {
            let why = match (&todo[..], encrypt) {
                ([one], true) => t!("Unlock your espvault to encrypt {0}.", name_of(one)),
                ([one], false) => t!("Unlock your espvault to decrypt {0}.", name_of(one)),
                (_, true) => t!("Unlock your espvault to encrypt these files.").into(),
                (_, false) => t!("Unlock your espvault to decrypt these files.").into(),
            };
            let job = if encrypt { "EncryptFiles" } else { "DecryptFiles" };
            let Some(list) = d.open_and(job, &why, |a| if encrypt { a.encrypt_files(&todo, remove) } else { a.decrypt_files(&todo, remove) }) else { return };
            let mut f = files.lock();
            let mut good = Vec::new();
            for r in &list {
                if !r.error.is_empty() {
                    f.failed.insert(r.path.clone(), tr(&r.error).into_owned());
                    continue;
                }
                if !r.kept.is_empty() {
                    d.warn(&r.kept);
                }
                f.paths.retain(|p| *p != r.path);
                good.push(name_of(&r.out));
            }
            drop(f);
            match &good[..] {
                [] => {}
                [one] => d.toast(&t!("{0} is ready", one)),
                more => d.toast(&t!("{0} files are ready", more.len())),
            }
            if good.len() == list.len() && d.sheet_id() == sheet {
                d.go("files");
            }
        });
    }
}

impl Pane for FilesSheet {
    fn title(&self) -> String {
        if self.encrypt { t!("Encrypt files") } else { t!("Decrypt files") }.into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let busy = self.busy.on();
        words(if self.encrypt {
            t!("An encrypted file comes next to each one. Only your espvault can open it, or another one with its backup.")
        } else {
            t!("The original comes next to the encrypted file, and anyone who uses this computer can read it then.")
        })
        .show(ui);

        let mut f = self.files.lock();
        let new: Vec<_> = f.paths.iter().filter(|p| !f.known.contains_key(*p)).cloned().collect();
        if self.encrypt && !new.is_empty() && !d.still() {
            f.known.extend(new.iter().map(|p| (p.clone(), FileToSeal { path: p.clone(), name: name_of(p).into(), ..Default::default() })));
            let files = self.files.clone();
            d.flow(move |d| {
                let found = d.app.look_at_files(&new);
                files.lock().known.extend(found.into_iter().map(|f| (f.path.clone(), f)));
                d.wake();
            });
        }

        let any = !f.paths.is_empty();
        let mut out = None;
        if any {
            sheet_list(ui, "files", 256.0, |g| {
                for p in &f.paths {
                    let k = f.known.get(p);
                    let wrong = f.failed.get(p).cloned().or_else(|| k.filter(|k| !k.error.is_empty()).map(|k| tr(&k.error).into_owned()));
                    let size = k.filter(|k| k.size > 0).map(|k| bytes(k.size as i64));
                    let sub = wrong.clone().unwrap_or_else(|| size.into_iter().chain([folder_of(p).to_string()]).collect::<Vec<_>>().join(" · "));
                    let mark = Mark::Dim(if k.is_some_and(|k| k.folder) { icon::FOLDER } else { icon::FILE });
                    g.row(Row::new(name_of(p)).mark(mark).sub(sub).tone(if wrong.is_some() { WARN } else { MUTE }), |ui| {
                        if !busy && icon_button(icon::X, t!("Leave out")).show(ui) {
                            out = Some(p.clone());
                        }
                    });
                }
            });
        }
        if let Some(p) = out {
            f.paths.retain(|x| *x != p);
        }
        let one = f.good().len() == 1;
        drop(f);

        if self.encrypt && !busy {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if button(if any { t!("More files") } else { t!("Choose files") }).icon(icon::FILE).show(ui) {
                    self.pick(d, false);
                }
                if button(if any { t!("Another folder") } else { t!("Choose a folder") }).icon(icon::FOLDER).show(ui) {
                    self.pick(d, true);
                }
                if !any && !d.web {
                    hint(t!("or drop them here")).show(ui);
                }
            });
        }
        if any {
            let pref = self.pref();
            let mut remove = *self.remove.get_or_insert_with(|| d.pref(pref) == "1");
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                if busy {
                    ui.disable();
                }
                let text = match (self.encrypt, one) {
                    (true, true) => t!("Delete the original afterwards"),
                    (true, false) => t!("Delete the originals afterwards"),
                    (false, true) => t!("Delete the encrypted file afterwards"),
                    (false, false) => t!("Delete the encrypted files afterwards"),
                };
                if check(ui, &mut remove, text) {
                    self.remove = Some(remove);
                    d.keep(pref, if remove { "1" } else { "" });
                }
                if self.encrypt {
                    ui.horizontal(|ui| {
                        ui.add_space(27.0);
                        hint(t!("For good, not to the recycle bin. Only after the encrypted file was read back and is the same.")).show(ui);
                    });
                }
            });
            if matches!(d.phase(), Phase::None | Phase::Searching) {
                note(ui, Tone::Warn, t!("Connect your espvault first."));
            }
        }
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        let busy = self.busy.on();
        if f.show(button(if busy { t!("Stop") } else { t!("Cancel") })) {
            if busy {
                d.app.stop_files();
            } else {
                d.close_sheet();
            }
        }
        let files = self.files.lock();
        let good = files.good();
        let total: u64 = good.iter().filter_map(|p| files.known.get(p)).map(|k| k.size).sum();
        drop(files);
        let name = match (self.encrypt, busy) {
            (true, true) => t!("Encrypting…"),
            (false, true) => t!("Decrypting…"),
            (true, false) => t!("Encrypt"),
            (false, false) => t!("Decrypt"),
        };
        let name = if total > 0 && !busy { format!("{name} {}", bytes(total as i64)) } else { name.into() };
        if f.main(&name, !good.is_empty() && !matches!(d.phase(), Phase::None | Phase::Searching), busy) {
            self.save(d);
        }
    }

    fn enter(&mut self, d: &Desk) {
        self.save(d);
    }

    fn can_close(&self) -> bool {
        !self.busy.on()
    }

    fn files(&mut self, d: &Desk, how: Handed, paths: Vec<String>) -> Option<Vec<String>> {
        match how {
            Handed::Dropped => flows::files::dropped(d, paths),
            _ if self.busy.on() || self.encrypt != (how == Handed::Encrypt) => return Some(paths),
            _ => self.files.lock().add(paths),
        }
        None
    }
}

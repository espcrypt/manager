//! Codes, static keys and keyfiles.

use super::super::front::{Given, given};
use super::super::input::{Confirm, Field, Form, Info, Over};
use super::super::snap::{On, short};
use super::super::style::{dim, ok, warn};
use super::super::{Model, Row};
use super::{at, number};
use crate::common::typed_path;
use crate::codes::free_pattern;
use anyhow::{Context, Result};
use espcrypt_core::app::{App, SlotSetup};
use espcrypt_core::board::{DataObject, MAX_KEYFILE_BYTES};
use espcrypt_core::slots::{self, ImportItem, Slot};
use espcrypt_core::util::{safe_file_name, unb32, unix_now};
use espcrypt_core::{static_keys, vault};
use std::rc::Rc;
use std::sync::Arc;

/// The ways the last BOOT press can be held, as in the app.
const HOLDS: [i64; 3] = [0, 1000, 2000];

/// These have to stay the last two fields of a form.
fn boot_fields(types: bool, (presses, hold): (i64, i64)) -> [Field; 2] {
    let mut holds = HOLDS.to_vec();
    if !holds.contains(&hold) {
        holds.push(hold);
    }
    [
        Field::choice("BOOT presses", (1..=8).map(|n| n.to_string())).at(&presses.to_string()).when(move |_| types),
        Field::choice("Hold the last press (ms)", holds.iter().map(ToString::to_string)).at(&hold.to_string()).when(move |_| types),
    ]
}

fn setup(v: &[String], enter: bool) -> SlotSetup {
    let n = v.len();
    SlotSetup { label: v[0].clone(), enter, boot_presses: number(&v[n - 2]), boot_hold_ms: number(&v[n - 1]) }
}

impl Model {
    // ---- Codes and typed passwords ----

    pub(super) fn code_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.slots.iter().map(|s| self.code_row(s)).collect();
        for (id, e) in &self.snap.slot_errors {
            out.push(Row::new(format!("Board {}", short(id)), "").part(e, warn()).styled(warn()));
        }
        if out.is_empty() {
            out.push(Row::new("No codes", "add a 2FA account or a password").styled(dim()));
        }
        out.push(Row::action("+ 2FA account", "the secret key behind the QR code", Model::add_code));
        out.push(Row::action("+ Password", "up to 64 characters", Model::add_password));
        let from = "otpauth links from an export (Aegis, 2FAS, 1Password, Bitwarden, iCloud …)";
        out.push(Row::action("↗ Import 2FA file…", from, Model::import_codes));
        out
    }

    fn code_row(&self, s: &On<Slot>) -> Row {
        let x = &s.it;
        let row = Row::new(&x.label, "");
        let mut row = if x.kind == "password" {
            row.also(format!("password · {} characters{}", x.length, if x.enter { " + Enter" } else { "" }))
        } else {
            let left = (x.remaining - self.snap.at.elapsed().as_secs() as i64).max(0);
            let code = if left > 0 { &x.code } else { "······" };
            row.part(code, ok()).also(format!(" {left:2} s · {} {} digits", x.algorithm, x.digits))
        };
        if self.types(&s.board) {
            row = row.also(format!(" · BOOT {}×", x.boot_presses));
            if x.boot_hold_ms > 0 {
                row = row.also(format!(" + hold {:.1} s", x.boot_hold_ms as f64 / 1000.));
            }
        }
        if self.snap.boards.len() > 1 {
            row = row.also(format!(" · {}", short(&s.board)));
        }
        let s = Rc::new(s.clone());
        row.with('\n', &s, Model::copy_code).with('c', &s, Model::copy_code).with('e', &s, Model::edit_code).with('x', &s, |m, s| {
            let (id, slot, label) = (s.board.clone(), s.it.id, s.it.label.clone());
            let ask = Confirm::new(
                format!("Delete {label}?"),
                "It is erased from the board. A 2FA secret cannot be read back: keep another way to sign in.",
                move |m| m.run("Deleting…", move |a| at(a, &id)?.delete_slot(slot).map(|()| format!("{label} deleted"))),
            );
            m.ask(ask.danger());
        })
    }

    fn copy_code(&mut self, s: &On<Slot>) {
        let (id, slot) = (s.board.clone(), s.it.id);
        let what = if s.it.kind == "password" { "Password" } else { "Code" };
        self.work(format!("Reading {}…", s.it.label), move |a| at(a, &id)?.copy_slot(slot), move |m, ()| m.copied(what));
    }

    pub(super) fn copied(&mut self, what: &str) {
        self.notify(format!("{what} copied; cleared from the clipboard in 30 s"));
    }

    /// The board types codes itself when BOOT is pressed.
    fn types(&self, id: &str) -> bool {
        self.snap.board(id).is_some_and(|b| b.types())
    }

    fn patterns(&self, id: &str) -> Vec<(i64, i64)> {
        self.snap.slots.iter().filter(|s| s.board == id).map(|s| (s.it.boot_presses, s.it.boot_hold_ms)).collect()
    }

    /// The BOOT fields with the first pattern that is free.
    fn free_fields(&self, id: &str) -> [Field; 2] {
        boot_fields(self.types(id), free_pattern(&self.patterns(id)).unwrap_or((1, 0)))
    }

    fn code_board(&mut self, next: impl FnOnce(&mut Model, &str) + 'static) {
        self.pick_board(self.snap.boards.clone(), "Connect a board first", next);
    }

    pub(super) fn add_password(&mut self) {
        self.code_board(|m, id| {
            let mut fields =
                vec![Field::text("Name", "e.g. Laptop login"), Field::secret("Password", "up to 64 characters"), Field::no("Press Enter after typing")];
            fields.extend(m.free_fields(id));
            let id = id.to_string();
            let form = Form::new("New password", fields, move |m, v| {
                m.run("Saving…", move |a| {
                    at(a, &id)?.add_typed_password(&setup(&v, v[2] == "yes"), &v[1])?;
                    Ok(format!("Password {} saved", v[0]))
                });
            });
            m.open(form.note("US keyboard layout: letters, digits, spaces and US symbols only."));
        });
    }

    pub(super) fn add_code(&mut self) {
        self.code_board(|m, id| {
            let mut fields = vec![
                Field::text("Name", "e.g. GitHub"),
                Field::secret("Secret", "Base32, e.g. JBSWY3DPEHPK3PXP"),
                Field::choice("Algorithm", ["SHA1", "SHA256", "SHA512"]),
                Field::choice("Digits", ["6", "7", "8"]),
                Field::choice("Period (s)", ["30", "60", "15", "90", "120"]),
            ];
            fields.extend(m.free_fields(id));
            let id = id.to_string();
            let form = Form::new("New 2FA account", fields, move |m, v| {
                m.run("Saving…", move |a| {
                    let code = ImportItem {
                        label: v[0].clone(),
                        secret: v[1].clone(),
                        algorithm: v[2].clone(),
                        digits: number(&v[3]),
                        period: number(&v[4]),
                    };
                    at(a, &id)?.add_code(&setup(&v, false), &code)?;
                    Ok(format!("2FA account {} saved", v[0]))
                });
            });
            m.open(form.note("The secret is the Base32 text behind the QR code."));
        });
    }

    pub(super) fn import_codes(&mut self) {
        self.code_board(|m, id| {
            let id = id.to_string();
            let form = Form::new("Import 2FA accounts", vec![Field::text("File", "path to the export")], move |m, v| {
                let read = move |a: &Arc<App>| given(Given::File(v[0].clone()), || a.pick_codes());
                m.work("Reading the file…", read, move |m, items| m.pick_import(id, items));
            });
            m.open(form.note("An export file with otpauth:// links. Drag it into the terminal."));
        });
    }

    /// Which accounts of a file to add. Each gets the next free BOOT pattern.
    fn pick_import(&mut self, id: String, items: Vec<ImportItem>) {
        let have: Vec<&Slot> = self.snap.slots.iter().filter(|s| s.board == id).map(|s| &s.it).collect();
        // The secret of a code cannot be read back, but the code of now can be compared.
        let read = unix_now() - self.snap.at.elapsed().as_secs() as i64;
        let added = |i: &ImportItem| {
            let secret = slots::normalize_secret(&i.secret).and_then(|s| unb32(&s)).unwrap_or_default();
            let code = slots::make_totp(&secret, &i.algorithm, i.digits, i.period, read).0;
            have.iter().any(|s| !s.code.is_empty() && s.code == code)
        };
        // With a screen they are items like all others.
        let screen = self.snap.board(&id).is_some_and(|b| b.st.screen);
        let free = if screen { usize::MAX } else { slots::MAX.saturating_sub(have.len()) };
        let mut left = free;
        let mut field = |i: &ImportItem| {
            if added(i) {
                return Field::yes(format!("{} (already added)", i.label)).at("no");
            }
            let full = left == 0;
            left = left.saturating_sub(1);
            Field::yes(&i.label).at(if full { "no" } else { "yes" })
        };
        let fields = items.iter().map(&mut field).collect();
        let mut used = self.patterns(&id);
        let form = Form::new(format!("Found {} account(s)", items.len()), fields, move |m, v| {
            let chosen: Vec<ImportItem> = items.into_iter().zip(&v).filter(|(_, v)| *v == "yes").map(|(i, _)| i).collect();
            if chosen.is_empty() || chosen.len() > free {
                return m.fail(format!("{} chosen, {free} places are free", chosen.len()));
            }
            m.run("Importing…", move |a| {
                let a = at(a, &id)?;
                for i in &chosen {
                    let (boot_presses, boot_hold_ms) = free_pattern(&used).or(screen.then_some((1, 0))).context("every BOOT pattern is in use")?;
                    a.add_code(&SlotSetup { label: i.label.clone(), enter: false, boot_presses, boot_hold_ms }, i)?;
                    used.push((boot_presses, boot_hold_ms));
                }
                Ok(format!("Imported {} account(s)", chosen.len()))
            });
        });
        let room = if screen { String::new() } else { format!("{free} of {} places are free. ", slots::MAX) };
        self.open(form.note(format!("{room}Choose which to add (←→).")));
    }

    fn edit_code(&mut self, s: &On<Slot>) {
        let (x, password) = (s.it.clone(), s.it.kind == "password");
        let mut fields = vec![Field::text("Name", &x.label).with(&x.label)];
        if password {
            fields.push(Field::secret("New password", "empty = keep it"));
            fields.push(Field::no("Press Enter after typing").at(if x.enter { "yes" } else { "no" }));
        }
        fields.extend(boot_fields(self.types(&s.board), (x.boot_presses, x.boot_hold_ms)));
        let id = s.board.clone();
        let form = Form::new(format!("Edit {}", x.label), fields, move |m, v| {
            m.run("Saving…", move |a| {
                let (new, enter) = if password { (v[1].as_str(), v[2] == "yes") } else { ("", false) };
                at(a, &id)?.update_slot(x.id, &setup(&v, enter), new)?;
                Ok(format!("{} saved", v[0]))
            });
        });
        self.open(form.note("A 2FA secret cannot be changed; add the account again for that."));
    }

    // ---- Static keys ----

    pub(super) fn static_rows(&self) -> Vec<Row> {
        let row = |k: &On<DataObject>| {
            let row = Row::new(&k.it.label, format!("{} characters · board {}", k.it.size, short(&k.board)));
            let k = Rc::new(k.clone());
            row.with('\n', &k, Model::copy_static_key)
                .with('c', &k, Model::copy_static_key)
                .with('i', &k, |m, k| {
                    let (id, key, label) = (k.board.clone(), k.it.id, k.it.label.clone());
                    let read = move |a: &Arc<App>| static_keys::value(&vault::store(&a.board(&id)?.device), key);
                    m.work(format!("Reading {label}…"), read, move |m, v| m.over = Over::Info(Info { secret: true, ..Info::new(label, &v) }));
                })
                .with('r', &k, |m, k| m.rename_object("static key", k))
                .with('x', &k, |m, k| {
                    let (id, key) = (k.board.clone(), k.it.id);
                    let ask = Confirm::new(
                        format!("Delete static key {}", k.it.label),
                        "It is erased from the board and cannot be read back.",
                        move |m| m.run("Deleting…", move |a| at(a, &id)?.delete_static_key(key).map(|()| "Static key deleted".into())),
                    );
                    m.ask(ask.typed("DELETE"));
                })
        };
        let mut out: Vec<Row> = self.snap.static_keys.iter().map(row).collect();
        if out.is_empty() {
            let none = if self.snap.unlocked().is_empty() {
                "unlock a board to see its static keys"
            } else {
                "API keys, licence keys, recovery codes: any text to keep safe"
            };
            out.push(Row::new("No static keys", none).styled(dim()));
        }
        out.push(Row::action("+ New static key", "kept on the board, read back only while it is unlocked", Model::new_static_key));
        out
    }

    fn copy_static_key(&mut self, k: &On<DataObject>) {
        let (id, key, label) = (k.board.clone(), k.it.id, k.it.label.clone());
        self.work(format!("Reading {label}…"), move |a| at(a, &id)?.copy_static_key(key), move |m, ()| m.copied(&label));
    }

    pub(super) fn new_static_key(&mut self) {
        let fields = vec![Field::text("Name", "e.g. OpenAI"), Field::secret("Value", "paste it here")];
        self.on_a_board("New static key", "An API key, licence key or any other text.", fields, |a, id, v| {
            at(a, id)?.add_static_key(&v[0], &v[1]).map(|()| format!("Static key {} saved", v[0]))
        });
    }

    pub(super) fn rename_object(&mut self, what: &'static str, k: &On<DataObject>) {
        self.rename_on_board(what, &k.board, k.it.id, &k.it.label);
    }

    /// Gives something that a board keeps another name.
    pub(super) fn rename_on_board(&mut self, what: &'static str, board: &str, item: i64, label: &str) {
        let id = board.to_string();
        self.open(Form::new(format!("Rename {what}"), vec![Field::text("Name", label).with(label)], move |m, v| {
            let name = v[0].trim().to_string();
            if name.is_empty() {
                return m.fail(format!("Give the {what} a name"));
            }
            m.run("Renaming…", move |a| a.board(&id)?.device.rename_data_object(item, &name).map(|()| "Renamed".into()));
        }));
    }

    // ---- Keyfiles ----

    pub(super) fn keyfile_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.keyfiles.iter().map(|k| self.keyfile_row(k)).collect();
        if out.is_empty() {
            out.push(Row::new("No keyfiles", "unlock a board to list its keyfiles").styled(dim()));
        }
        out.push(Row::action("+ New keyfile", "random bytes made on the board", Model::new_keyfile));
        out.push(Row::action("↗ Import keyfile…", "store an existing VeraCrypt keyfile on the board", Model::import_keyfile));
        out
    }

    fn keyfile_row(&self, k: &On<DataObject>) -> Row {
        let with = self.snap.vaults.iter().filter(|v| !k.it.fid.is_empty() && v.keyfile_fid == k.it.fid);
        let used = with.map(|v| v.name.as_str()).collect::<Vec<_>>().join(", ");
        let by = if used.is_empty() { "not used by a known vault".into() } else { format!("used by {used}") };
        let row = Row::new(&k.it.label, format!("{} bytes · board {} · {by}", k.it.size, short(&k.board)));
        let k = Rc::new(k.clone());
        row.with('r', &k, |m, k| m.rename_object("keyfile", k)).with('e', &k, Model::export_keyfile).with('x', &k, move |m, k| {
            let mut text = "The keyfile is erased from the board for ever.".to_string();
            if !used.is_empty() {
                text += &format!(" {used} can then never be opened again, unless you exported the keyfile.");
            }
            let (id, key) = (k.board.clone(), k.it.id);
            let run = move |m: &mut Model| m.run("Deleting…", move |a| at(a, &id)?.delete_object(key).map(|()| "Keyfile deleted".into()));
            m.ask(Confirm::new(format!("Delete keyfile {}", k.it.label), text, run).typed("DELETE"));
        })
    }

    fn export_keyfile(&mut self, k: &On<DataObject>) {
        let (id, key, label) = (k.board.clone(), k.it.id, k.it.label.clone());
        let path = std::env::home_dir().unwrap_or_default().join(safe_file_name(&label) + ".key");
        let fields = vec![Field::text("Save as", "").with(&path.to_string_lossy())];
        let form = Form::new(format!("Export {label}"), fields, move |m, v| {
            m.run("Exporting…", move |a| given(Given::File(v[0].clone()), || at(a, &id)?.export_keyfile(key, &label)).map(|p| format!("Saved {p}")));
        });
        self.open(form.note("Anyone with this file and the vault can open it: keep it safe."));
    }

    pub(super) fn new_keyfile(&mut self) {
        let fields = vec![Field::text("Name", "e.g. Photos"), Field::choice("Size (bytes)", ["64", "128", "256", "512", "1024"])];
        self.on_a_board("New keyfile", "", fields, |a, id, v| {
            at(a, id)?.create_keyfile(&v[0], number(&v[1]) as usize).map(|_| format!("Keyfile {} created", v[0]))
        });
    }

    pub(super) fn import_keyfile(&mut self) {
        let fields = vec![Field::text("File", "path to the keyfile"), Field::text("Name", "empty = the file name")];
        let note = format!("1 to {MAX_KEYFILE_BYTES} bytes. Drag the file into the terminal.");
        self.on_a_board("Import keyfile", note, fields, |a, id, v| -> Result<String> {
            given(Given::File(typed_path(&v[0])), || at(a, id)?.import_keyfile(&v[1])).map(|_| "Keyfile imported".into())
        });
    }
}

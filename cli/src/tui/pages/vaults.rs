//! Vaults.

use crate::common::whole_path;
use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Read, short};
use super::super::style::{dim, ok, warn};
use super::super::{Model, Row};
use super::{Page, number};
use crate::vaults::parse_size;
use espcrypt_core::app::App;
use espcrypt_core::util::{ext, size_text};
use espcrypt_core::vault::{CreateRequest, EXT, KeyfileChoice, Opened, View, default_dir};
use espcrypt_core::{machine, veracrypt};
use std::rc::Rc;
use std::sync::Arc;
use zeroize::Zeroizing;

const LENGTHS: [&str; 3] = ["64 bytes, recommended", "32 bytes, short", "256 bytes, extra long"];
const SIZES: [&str; 6] = ["1 GB", "100 MB", "5 GB", "20 GB", "50 GB", "Custom"];

/// The bytes of one of LENGTHS.
fn length(choice: &str) -> usize {
    choice.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(64)
}

fn opened(v: &View) -> String {
    format!("{} open at {}", v.name, v.mount_point)
}

impl Model {
    pub(super) fn vault_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.vaults.iter().map(vault_row).collect();
        out.push(Row::action("+ New vault", "name, size, optional password; the keyfile is made on the board", Model::new_vault));
        out.push(Row::action("↗ Open vault file…", "open any .hc32 vault; its keyfile is found on the board", Model::open_vault_file));
        if !self.snap.vaults.is_empty() {
            out.push(Row::action("■ Close all", "dismount every open vault", Model::close_all));
        }
        out
    }

    /// Unlocks the board that a vault needs, asks for its password and opens it.
    /// One that is open already is shown.
    pub(super) fn open_vault(&mut self, v: &View, password: &str) {
        if v.mounted {
            self.app.open_path(&v.mount_point);
            return self.notify(format!("Opened {}", v.mount_point));
        }
        if let Some(id) = self.snap.board_of(v).filter(|b| !b.st.unlocked).map(|b| b.id.clone()) {
            let (v, password) = (v.clone(), password.to_string());
            return self.unlock_board(&id, move |m| m.open_vault(&v, &password));
        }
        if v.has_password && password.is_empty() {
            let v = v.clone();
            let form = Form::new(format!("Open {}", v.name), vec![Field::secret("Password", "vault password")], move |m, typed| {
                if typed[0].is_empty() { m.fail("Enter the vault password") } else { m.open_vault(&v, &typed[0]) }
            });
            return self.open(form.note("This vault also has a password."));
        }
        let (id, password) = (v.id.clone(), Zeroizing::new(password.to_string()));
        self.run(format!("Opening {}…", v.name), move |a| a.unlock_vault(&id, &password).map(|v| opened(&v) + if v.asks_new() { "; press t to transfer it to the new version" } else { "" }));
    }

    fn close_vault(&mut self, v: &View) {
        if !v.mounted {
            return self.fail(format!("{} is not open", v.name));
        }
        let (id, name) = (v.id.clone(), v.name.clone());
        self.run(format!("Closing {name}…"), move |a| a.lock_vault(&id, false).map(|()| format!("{name} closed")));
    }

    pub(super) fn close_all(&mut self) {
        let n = self.snap.open_vaults();
        self.run("Closing all vaults…", move |a| a.lock_all_vaults().map(|()| format!("Closed {n} vault(s)")));
    }

    pub(super) fn new_vault(&mut self) {
        self.need_unlocked(|m| {
            let or_default = |label: &str, list: &[&str]| Field::choice(label, ["default"].iter().chain(list).copied());
            let more = |f: &Form| f.is(5, "yes");
            let fields = vec![
                Field::text("Name", "e.g. Personal"),
                Field::choice("Size", SIZES),
                Field::text("Custom size", "e.g. 750 MB, 2.5 GB, 3G").when(|f| f.is(1, "Custom")),
                Field::secret("Password (optional)", "leave empty for keyfile only"),
                Field::secret("Password again", "repeat it").when(|f| !f.is(3, "")),
                Field::no("More options"),
                Field::text("File", format!("empty = {}", default_dir().display())).when(more),
                or_default("Encryption", &veracrypt::ENCRYPTIONS).when(more),
                or_default("Hash", &veracrypt::HASHES).when(more),
                or_default("Filesystem", veracrypt::FILESYSTEMS).when(more),
                Field::text("PIM", "empty = default").when(more),
                Field::no("Full format (slower, hides how much is used)").when(more),
                Field::choice("Keyfile length", LENGTHS),
            ];
            m.open(Form::new("New vault", fields, Model::create_vault).note("A keyfile is generated on your board. The password is optional."));
        });
    }

    fn create_vault(&mut self, v: Vec<String>) {
        let size = parse_size(if v[1] == "Custom" { &v[2] } else { &v[1] });
        let Some(size_mb) = self.check(size) else { return };
        if v[3] != v[4] && !v[3].is_empty() {
            return self.fail("the two passwords differ");
        }
        let name = v[0].clone();
        let mut r = CreateRequest {
            name: v[0].clone(),
            size_mb,
            password: Zeroizing::new(v[3].clone()),
            keyfile_size: length(&v[12]),
            ..Default::default()
        };
        if v[5] == "yes" {
            let pick = |i: usize| if v[i] == "default" { String::new() } else { v[i].clone() };
            (r.encryption, r.hash, r.filesystem) = (pick(7), pick(8), pick(9));
            (r.pim, r.full_format) = (number(&v[10]), v[11] == "yes");
            if !v[6].trim().is_empty() {
                r.path = whole_path(&v[6]);
            }
        }
        let create = move |a: &Arc<App>| {
            a.create_vault(None, r)?;
            let at = a.list_vaults().into_iter().rev().find(|v| v.name == name && v.mounted).map(|v| v.mount_point).unwrap_or_default();
            Ok(if at.is_empty() { format!("Vault {name:?} created") } else { format!("Vault {name:?} created and open at {at}") })
        };
        self.work("Creating vault…", create, |m, said| {
            m.notify(said);
            m.refresh(Read::Changed);
            m.go(Page::Vaults);
        });
    }

    pub(super) fn open_vault_file(&mut self) {
        self.need_unlocked(|m| {
            let hint = default_dir().join(format!("Vault{EXT}"));
            let fields = vec![Field::text("File", hint.to_string_lossy()), Field::secret("Password (if any)", "leave empty for keyfile only")];
            let form = Form::new("Open a vault file", fields, |m, v| {
                let path = whole_path(&v[0]);
                if ext(&path).eq_ignore_ascii_case(machine::EXT) {
                    return m.run_line(&format!("vm open {}", super::super::command::quoted(&path)));
                }
                m.open_file(path, v[1].clone(), None);
            });
            m.open(form.note("Drag a .hc32 folder or file into this terminal or type its path."));
        });
    }

    fn open_file(&mut self, path: String, password: String, keyfile: Option<i64>) {
        let (file, pw) = (path.clone(), password.clone());
        let open = move |a: &Arc<App>| a.open_vault_file(&file, &pw, keyfile, !pw.is_empty());
        self.work("Opening vault…", open, move |m, got| match got {
            Opened::Vault(v) => {
                m.notify(opened(&v) + if v.asks_new() { "; press t to transfer it to the new version" } else { "" });
                m.refresh(Read::Changed);
            }
            Opened::Choose(list) => m.choose_keyfile(path, password, list),
        });
    }

    fn choose_keyfile(&mut self, path: String, password: String, list: Vec<KeyfileChoice>) {
        let field = Field::choice("Keyfile", list.iter().map(|k| k.label.clone()));
        self.open(Form::new("Which keyfile opens this vault?", vec![field], move |m, v| {
            let id = list.iter().find(|k| k.label == v[0]).map(|k| k.id);
            m.open_file(path, password, id);
        }));
    }

    fn rename_vault(&mut self, v: &View) {
        let id = v.id.clone();
        self.open(Form::new("Rename vault", vec![Field::text("Name", &v.name).with(&v.name)], move |m, v| {
            m.run("Renaming…", move |a| a.rename_vault(&id, &v[0]).map(|()| "Renamed".into()));
        }));
    }

    fn change_vault_password(&mut self, v: &View) {
        let mut fields = vec![Field::secret("New password", "empty = keyfile only")];
        if v.has_password {
            fields.insert(0, Field::secret("Current password", ""));
        }
        let (id, title) = (v.id.clone(), format!("Vault password: {}", v.name));
        self.need_unlocked(move |m| {
            m.open(Form::new(title, fields, move |m, mut v| {
                let new = Zeroizing::new(v.pop().unwrap_or_default());
                let old = Zeroizing::new(v.pop().unwrap_or_default());
                m.run("Changing the password…", move |a| a.change_vault_password(&id, &old, &new).map(|()| "Password updated".into()));
            }));
        });
    }

    fn new_vault_keyfile(&mut self, v: &View) {
        let mut fields = vec![Field::choice("Length", LENGTHS)];
        if v.has_password {
            fields.push(Field::secret("Password of the vault", ""));
        }
        let (id, name) = (v.id.clone(), v.name.clone());
        self.need_unlocked(move |m| {
            let form = Form::new(format!("New keyfile: {name}"), fields, move |m, v| {
                m.run("Making a new keyfile…", move |a| {
                    let left = a.new_vault_keyfile(&id, v.get(1).map_or("", String::as_str), length(&v[0]))?;
                    Ok(format!("{name} has a new keyfile{}", left.map(|l| format!("; {l}")).unwrap_or_default()))
                });
            });
            m.open(form.note(
                "Your files stay as they are. The old keyfile is deleted: copies of the vault file you made yourself no longer open.",
            ));
        });
    }

    fn expand_vault(&mut self, v: &View) {
        if !v.server.is_empty() {
            return self.fail("A vault on a server cannot be made larger");
        }
        let mut fields = vec![Field::text("New size", "e.g. 20 GB")];
        if v.has_password {
            fields.push(Field::secret("Password of the vault", ""));
        }
        let (id, name, now) = (v.id.clone(), v.name.clone(), size_text(v.size));
        self.need_unlocked(move |m| {
            let form = Form::new(format!("Expand {name}"), fields, move |m, v| {
                let Some(mb) = m.check(parse_size(&v[0])) else { return };
                m.run("Making the vault larger…", move |a| {
                    a.expand_vault(&id, v.get(1).map_or("", String::as_str), mb)?;
                    Ok(format!("{name} is {} now", size_text(mb << 20)))
                });
            });
            m.open(form.note(format!(
                "It is {now} now. A larger copy is made, compared and put in its place. The recycle bin in it is not copied, and a hidden volume made with VeraCrypt itself is lost."
            )));
        });
    }

    /// Only an open vault needs its password, to open it again.
    fn transfer_vault(&mut self, v: &View) {
        if !v.is_old() {
            return self.fail(if v.server.is_empty() { "This vault is of the new version already" } else { "A vault on a server stays as it is" });
        }
        let ask = v.mounted && v.has_password;
        let fields = if ask { vec![Field::secret("Password of the vault", "")] } else { Vec::new() };
        let (id, name) = (v.id.clone(), v.name.clone());
        let go = move |m: &mut Model, v: Vec<String>| {
            m.run("Writing the vault again…", move |a| {
                a.transfer_vault(&id, v.first().map_or("", String::as_str))?;
                Ok(format!("{name} is a vault of the new version now"))
            });
        };
        let title = format!("Transfer {} to the new version", v.name);
        let why = "The vault becomes a folder with an index and its parts. All of it is written again next to the old one and checked, and only then that goes. VeraCrypt and espcrypt before 0.0.182 do not open it.";
        if ask {
            return self.need_unlocked(move |m| m.open(Form::new(title, fields, go).note(why)));
        }
        self.ask(Confirm::new(title + "?", why, move |m| go(m, Vec::new())));
    }

    fn forget_vault(&mut self, v: &View) {
        let id = v.id.clone();
        let ask = Confirm::new(
            format!("Remove {} from the list?", v.name),
            "The vault file and its keyfile on the board are kept.",
            move |m| m.run("Removing…", move |a| a.vaults.forget(&id).map(|()| "Removed from the list".into())),
        );
        self.ask(ask);
    }
}

fn vault_row(v: &View) -> Row {
    let row = Row::new(&v.name, "");
    let row = if !v.exists {
        row.part("file missing", warn()).also(format!(" · {}", v.path))
    } else {
        let row = if v.mounted { row.part("open", ok()).also(format!(" → {}", v.mount_point)) } else { row.part("closed", dim()) };
        let lock = if v.has_password { "keyfile + password" } else { "keyfile" };
        let board = if v.device_serial.is_empty() { String::new() } else { format!(" · {}", short(&v.device_serial)) };
        row.also(format!(" · {lock} · {}{board}", size_text(v.size)))
    };
    let v = Rc::new(v.clone());
    row.with('\n', &v, |m, v| m.open_vault(v, ""))
        .with('c', &v, |m, v| m.close_vault(v))
        .with('r', &v, |m, v| m.rename_vault(v))
        .with('p', &v, |m, v| m.change_vault_password(v))
        .with('k', &v, |m, v| m.new_vault_keyfile(v))
        .with('e', &v, |m, v| m.expand_vault(v))
        .with('t', &v, |m, v| m.transfer_vault(v))
        .with('s', &v, |m, v| {
            let shown = m.app.reveal_vault(&v.id);
            m.check(shown);
        })
        .with('d', &v, |m, v| m.forget_vault(v))
        .with('i', &v, |m, v| {
            let mut body = format!(
                "File      {}\nSize      {}\nCreated   {}\nBoard     {}\nKeyfile   {}",
                v.path,
                size_text(v.size),
                v.created,
                v.device_serial,
                v.keyfile_id
            );
            if v.mounted {
                body += &format!("\nOpen at   {}", v.mount_point);
            }
            m.info(&v.name, &body);
        })
}

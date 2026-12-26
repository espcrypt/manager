//! Backups of a board to a file, and putting them back.

use super::super::front::{Given, given};
use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Board, short};
use super::super::style::dim;
use super::super::{Model, Row};
use super::at;
use crate::common::typed_path;
use espcrypt_core::app::{App, Outline, RestoreChoice};
use espcrypt_core::backup::Entry;
use std::rc::Rc;
use std::sync::Arc;

const OWN: &str = "The board's own passphrase (or a new one if it has none)";
const PASS: &str = "Backup passphrase";
const FILE: &str = "path to the .espcrypt file";

fn read(file: String, pass: String) -> impl FnOnce(&Arc<App>) -> anyhow::Result<(Outline, Vec<Entry>)> + Send {
    move |a| Ok((given(Given::File(file), || a.open_backup())?, a.decrypt_backup(&pass)?))
}

impl Model {
    pub(super) fn backup_rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for b in &self.snap.boards {
            let (name, b) = (b.name(), Rc::new(b.clone()));
            let row = |label: String, detail: &str, f: fn(&mut Model, &Board)| Row::action(label, detail, |_| {}).with('\n', &b, f);
            out.push(row(format!("Back up {name}"), "save everything on it to a file (sealed with its passphrase)", Model::back_up));
            out.push(row(format!("Restore a backup to {name}"), "replace what is on it with a whole backup", Model::restore_all));
            let part = "open a backup with its passphrase and choose entries";
            out.push(row(format!("Restore part of a backup to {name}"), part, Model::restore_part));
        }
        if !self.snap.unlocked().is_empty() {
            let folder = self.app.daily_backups().folder;
            let detail = format!("in {}; every day by itself: Settings", folder.display());
            out.push(Row::action("Daily backup of the unlocked boards now", detail, |m| {
                m.run("Saving the board…", |a| a.back_up_now());
            }));
        }
        if out.is_empty() {
            out.push(Row::new("No board", "connect the board to back up or restore").styled(dim()));
        }
        out
    }

    fn back_up(&mut self, b: &Board) {
        let folder = std::env::home_dir().unwrap_or_default().join("Documents");
        let id = b.id.clone();
        let fields = vec![Field::text("Save in folder", "").with(&folder.to_string_lossy())];
        let form = Form::new(format!("Back up {}", short(&b.id)), fields, move |m, v| {
            let folder = Given::Folder(typed_path(&v[0]));
            m.run("Reading the board…", move |a| given(folder, || at(a, &id)?.back_up(&id)).map(|p| format!("Saved {p}")));
        });
        self.open(form.note("The file opens only with the board's passphrase. Unlock the board first to include passkeys and codes."));
    }

    fn restore_all(&mut self, b: &Board) {
        let id = b.id.clone();
        let fields = vec![Field::text("Backup file", FILE), Field::secret(PASS, "the one in use when it was made"), Field::secret(OWN, "")];
        let form = Form::new(format!("Restore a backup to {}", short(&b.id)), fields, move |m, v| {
            let own = v[2].clone();
            m.work("Opening the backup…", read(v[0].clone(), v[1].clone()), move |m, (o, list)| {
                let text = format!(
                    "The backup of {} {} from {} replaces all keyfiles, SSH keys, passkeys and codes on the board. Vaults that use the board are closed first.",
                    o.chip,
                    short(&o.device_id),
                    o.created
                );
                let ask = Confirm::new(format!("Replace everything on {}?", short(&id)), text, move |m| {
                    let entries = list.iter().map(|e| e.index).collect();
                    m.restore(RestoreChoice { board: id, entries, passkeys: o.passkeys, slots: o.slots > 0, passphrase: own });
                });
                let app = m.app.clone();
                m.ask(ask.typed("RESTORE").or_else(move || app.close_backup()));
            });
        });
        self.open(form.note("Everything on the board is replaced. The board keeps its own passphrase; what is put back is sealed with it."));
    }

    fn restore_part(&mut self, b: &Board) {
        let id = b.id.clone();
        let fields = vec![Field::text("Backup file", FILE), Field::secret(PASS, "")];
        let form = Form::new("Restore part of a backup", fields, move |m, v| {
            m.work("Opening the backup…", read(v[0].clone(), v[1].clone()), move |m, (o, list)| m.choose_entries(id, &o, list));
        });
        self.open(form.note("First the backup's passphrase: the one in use when it was made (empty if it had none)."));
    }

    fn choose_entries(&mut self, board: String, o: &Outline, list: Vec<Entry>) {
        let mut fields: Vec<Field> =
            list.iter().map(|e| Field::yes(format!("{} · {} · {} bytes", e.label, crate::backups::kind(e.kind), e.bytes))).collect();
        let (n, passkeys, slots) = (list.len(), o.passkeys, o.slots > 0);
        if passkeys {
            fields.push(Field::yes("Passkeys"));
        }
        if slots {
            fields.push(Field::yes(format!("{} codes and passwords", o.slots)));
        }
        fields.push(Field::secret(OWN, ""));
        let form = Form::new(format!("Restore to {}: choose (←→)", short(&board)), fields, move |m, mut v| {
            let passphrase = v.pop().unwrap_or_default();
            let entries = list.iter().zip(&v).filter(|(_, v)| *v == "yes").map(|(e, _)| e.index).collect();
            let slots = slots && v[n + usize::from(passkeys)] == "yes";
            m.restore(RestoreChoice { board, entries, passkeys: passkeys && v[n] == "yes", slots, passphrase });
        });
        let app = self.app.clone();
        self.open(
            form.note("The board keeps its own passphrase; the chosen entries are sealed with it. Everything else on the board is replaced.")
                .or_else(move || app.close_backup()),
        );
    }

    fn restore(&mut self, c: RestoreChoice) {
        self.run("Restoring…", move |a| {
            let done = a.restore(&c);
            a.close_backup();
            done
        });
    }
}

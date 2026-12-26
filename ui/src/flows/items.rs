//! Renaming, exporting and deleting what is on the board.

use crate::desk::{Desk, OnBoard, ask};
use espcrypt_core::app::{App, SshItem};
use espcrypt_core::board::{DataObject, Key};
use espcrypt_core::passkey::Credential;
use espcrypt_core::passwords::View as Login;
use espcrypt_core::slots::Slot;
use espcrypt_core::t;

fn after(d: &Desk, job: &'static str, said: &str, f: impl FnOnce(&App) -> anyhow::Result<()>) {
    if d.run(job, f).is_some() && !said.is_empty() {
        d.toast(said);
    }
    d.changed();
}

/// Asks for another name and gives it when it is one.
fn new_name(d: &Desk, title: &str, old: &str, message: &str) -> Option<String> {
    d.prompt(title, old, message, t!("Save")).map(|n| n.trim().to_string()).filter(|n| !n.is_empty() && n != old)
}

fn sure(d: &Desk, title: String, message: impl Into<String>, confirm: &str) -> bool {
    d.ask(ask(title, message, confirm).danger().board(OnBoard::Confirm))
}

pub fn remove_account(d: &Desk, a: &Login) {
    let (id, title) = (a.id, a.title.clone());
    d.flow(move |d| {
        let why = t!("The password and any one-time code are erased from the espvault. Make sure you can still sign in another way.");
        if sure(d, t!("Delete {0}?", title), why, t!("Delete")) {
            after(d, "DeleteAccount", t!("Deleted"), |a| a.delete_account(id));
        }
    });
}

pub fn remove_slot(d: &Desk, s: &Slot) {
    let s = s.clone();
    d.flow(move |d| {
        let why = if s.kind == "totp" {
            t!("The secret is erased from the espvault. Make sure you can still sign in to this account another way.")
        } else {
            t!("The password is erased from the espvault.")
        };
        if sure(d, t!("Delete {0}?", s.label), why, t!("Delete")) {
            after(d, "Delete", t!("Deleted"), |a| a.delete_slot(s.id));
        }
    });
}

pub fn rename_object(d: &Desk, id: i64, label: &str, title: &'static str) {
    let label = label.to_string();
    d.flow(move |d| {
        if let Some(name) = new_name(d, title, &label, "") {
            after(d, "Rename", "", |a| a.rename_object(id, &name));
        }
    });
}

pub fn remove_static(d: &Desk, id: i64, label: &str) {
    let label = label.to_string();
    d.flow(move |d| {
        if sure(d, t!("Delete {0}?", label), t!("The value is erased from the espvault and cannot be read back."), t!("Delete")) {
            after(d, "Delete", t!("Deleted"), |a| a.delete_static_key(id));
        }
    });
}

pub fn rename_ssh(d: &Desk, k: &SshItem) {
    let k = k.key.clone();
    d.flow(move |d| {
        if let Some(name) = new_name(d, t!("Rename SSH key"), &k.label, "") {
            after(d, "Rename", "", |a| a.rename_ssh_key(k.id, &name));
        }
    });
}

pub fn use_for_ssh(d: &Desk, id: i64, label: &str, on: bool) {
    let label = label.to_string();
    d.flow(move |d| {
        let why = t!("“{0}” stays in Keys & certificates; the SSH agent just no longer offers it.", label);
        if !on && !d.ask(ask(t!("Stop using for SSH"), why, t!("Stop"))) {
            return;
        }
        let said = if on { t!("“{0}” is now an SSH key", label) } else { t!("No longer used for SSH").into() };
        after(d, "Save", &said, |a| a.use_for_ssh(id, on));
    });
}

pub fn remove_ssh(d: &Desk, k: &SshItem) {
    let (id, label, board) = (k.key.id, k.key.label.clone(), k.board.label.clone());
    d.flow(move |d| {
        let why = t!("“{0}” is erased from {1}. The private key exists nowhere else, so servers that only trust it will no longer let you in.", label, board);
        if sure(d, t!("Delete SSH key").into(), why, t!("Delete")) {
            after(d, "DeleteSSH", t!("SSH key deleted"), |a| a.delete_ssh_key(id));
        }
    });
}

pub fn rename_key(d: &Desk, k: &Key) {
    let k = k.clone();
    d.flow(move |d| {
        if let Some(name) = new_name(d, t!("Rename key"), &k.label, "") {
            after(d, "Rename", "", |a| a.rename_key(k.id, &name));
        }
    });
}

pub fn remove_key(d: &Desk, k: &Key) {
    let k = k.clone();
    d.flow(move |d| {
        let why = if k.private {
            t!("The private key of “{0}” is erased from the espvault. Unless you kept a copy, or it is in a backup, everything that only trusts this key stops working.", k.label)
        } else {
            t!("The public key “{0}” is erased from the espvault.", k.label)
        };
        if sure(d, t!("Delete key").into(), why, t!("Delete forever")) {
            after(d, "DeleteKey", t!("Key deleted"), |a| a.delete_key(k.id));
        }
    });
}

pub fn export_private(d: &Desk, id: i64, label: &str, ssh: bool) {
    let label = label.to_string();
    d.flow(move |d| {
        let why = t!("The private key of “{0}” is saved to a file WITHOUT any protection: whoever gets that file can sign as you and use it everywhere this key is trusted. Only do this for a backup or a move, and keep the file on encrypted storage. You choose where to save it; then confirm on the espvault (press BOOT, then hold BOOT for 2 seconds).", label);
        if d.ask(ask(t!("Export private key"), why, t!("Export private key")).danger().board(OnBoard::After)) {
            d.run_say("", t!("Private key exported"), |a| a.export_private(id, ssh));
        }
    });
}

pub fn remove_certificate(d: &Desk, k: &Key) {
    let k = k.clone();
    d.flow(move |d| {
        let why = t!("The certificate of “{0}” is taken off the espvault. The key itself stays. Export the certificate first if you have no other copy.", k.label);
        if sure(d, t!("Remove certificate").into(), why, t!("Remove")) {
            after(d, "RemoveCertificate", t!("Certificate removed"), |a| a.remove_certificate(k.id));
        }
    });
}

// ---- keyfiles

pub fn export_keyfile(d: &Desk, o: &DataObject) {
    let o = o.clone();
    d.flow(move |d| {
        let why = t!("The exported copy is not protected by your espvault. Keep it as an offline backup, preferably on encrypted storage.");
        if d.ask(ask(t!("Export keyfile"), why, t!("Export…"))) {
            d.run_say("", t!("Exported"), |a| a.export_keyfile(o.id, &o.label));
        }
    });
}

/// The vault that a keyfile was made for, from its name.
fn vault_of(label: &str) -> Option<&str> {
    let (first, rest) = label.split_at_checked(6)?;
    let rest = first.eq_ignore_ascii_case("vault:").then(|| rest.trim())?;
    let bare = ["(key 1 of 2)", "(key 2 of 2)"].iter().find_map(|end| rest.strip_suffix(end)).unwrap_or(rest).trim_end();
    (!bare.is_empty()).then_some(bare)
}

pub fn remove_keyfile(d: &Desk, o: &DataObject, used: Vec<String>) {
    let o = o.clone();
    d.flow(move |d| {
        let why = if !used.is_empty() {
            t!("This keyfile opens: {0}.\nWithout it (or a backup) these vaults can NEVER be opened again.", used.join(", "))
        } else if let Some(name) = vault_of(&o.label) {
            t!("This keyfile was made for the vault “{0}”. That vault may be on another computer, but this keyfile can be its ONLY key.", name)
        } else {
            t!("Anything protected with this keyfile can never be opened again without a backup.").into()
        };
        if sure(d, t!("Delete keyfile").into(), why, t!("Delete forever")) {
            after(d, "Delete", t!("Deleted"), |a| a.delete_object(o.id));
        }
    });
}

pub fn import_keyfile(d: &Desk) {
    d.flow(|d| {
        let Some(name) = d.prompt(t!("Import a keyfile"), "", t!("Give it a name, then pick the file."), t!("Choose file")) else { return };
        after(d, "", t!("Keyfile imported"), |a| a.import_keyfile(&name).map(drop));
    });
}

// ---- passkeys

pub fn rename_passkey(d: &Desk, at: &str, c: &Credential) {
    let (at, c) = (at.to_string(), c.clone());
    d.flow(move |d| {
        let old = if c.display_name.is_empty() { &c.user_name } else { &c.display_name };
        let why = t!("The name shown for this passkey on {0}. Sites keep their own name for the account.", c.rp_id);
        if let Some(name) = new_name(d, t!("Rename passkey"), old, &why) {
            after(d, "Rename", t!("Passkey renamed"), |a| a.rename_passkey(&at, &c.id, &name));
        }
    });
}

pub fn remove_passkey(d: &Desk, at: &str, c: &Credential) {
    let (at, c) = (at.to_string(), c.clone());
    d.flow(move |d| {
        let who = [c.user_name.as_str(), c.display_name.as_str(), t!("This account")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
        let why = t!("{0} on {1} can no longer sign in with this security key.", who, c.rp_id);
        if sure(d, t!("Delete passkey for {0}?", c.rp_id), why, t!("Delete")) {
            after(d, "DeletePasskey", t!("Passkey deleted"), |a| a.delete_passkey(&at, &c.id));
        }
    });
}

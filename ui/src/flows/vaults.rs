//! Opening, locking, moving and deleting vaults, here and on servers.

use super::{copies, server_title};
use crate::desk::{Desk, ask, starts};
use crate::kit::ago;
use crate::sheets;
use anyhow::{Result, anyhow};
use espcrypt_core::app::{App, Cancelled};
use espcrypt_core::board::CardError;
use espcrypt_core::server::{CONTAINERS, DriveView, vault_on_card};
use espcrypt_core::t;
use espcrypt_core::vault::{self, Opened, View};
use espcrypt_core::veracrypt::{self, Doubt};
use espcrypt_core::{machine, util};

/// A server, as far as its vaults need it.
#[derive(Clone, Default)]
pub struct At {
    pub id: String,
    pub name: String,
}

pub fn unlock(d: &Desk, v: &View) {
    let v = v.clone();
    d.flow(move |d| unlock_now(d, &v));
}

fn unlock_now(d: &Desk, v: &View) {
    let mut password = String::new();
    if v.has_password {
        let Some(p) = d.secret(&t!("Unlock {0}", v.name), t!("This vault also has a password."), t!("Unlock")) else { return };
        password = p;
    }
    let busy = d.busy(&v.id);
    let open = d.open_and("OpenVault", &t!("Unlock your espvault to open {0}.", v.name), |a| a.unlock_vault(&v.id, &password));
    drop(busy);
    d.changed();
    if let Some(v) = open {
        is_open(d, &v, &password);
    }
}

/// Says that a vault is open. An old one can become one of the new version.
fn is_open(d: &Desk, v: &View, password: &str) {
    d.toast(&t!("{0} is open", v.name));
    if v.asks_new() && d.sheet_id() == 0 {
        d.open(sheets::Transfer::offer(v, password));
    }
}

pub fn lock(d: &Desk, v: &View) {
    lock_id(d, &v.id, &v.name);
}

pub fn lock_id(d: &Desk, id: &str, name: &str) {
    let (id, name) = (id.to_string(), name.to_string());
    d.flow(move |d| {
        let attempt = |force: bool| {
            let _busy = d.busy(&id);
            let r = d.job("LockVault", |a| a.lock_vault(&id, force));
            d.changed();
            match r {
                Ok(()) => d.toast(&t!("{0} is locked", name)),
                Err(e) if !force && starts(&e, "VAULT_IN_USE") => return true,
                Err(e) => d.failed(&e),
            }
            false
        };
        let why = t!("A program or a background service of your computer has it open. Save and close the files in this vault first; changes that are not saved yet are lost when you lock it anyway.");
        if attempt(false) && d.ask(ask(t!("{0} is still in use", name), why, t!("Lock anyway")).danger()) {
            attempt(true);
        }
    });
}

pub fn lock_all(d: &Desk) {
    d.flow(|d| {
        d.run_say("LockVaults", t!("All vaults locked"), |a| a.lock_all_vaults());
        d.changed();
    });
}

/// Deleting asks once more when a program or another computer still has it.
/// Gives whether it is deleted.
fn remove(d: &Desk, job: &'static str, id: &str, name: &str, work: impl Fn(&App, bool) -> Result<Option<String>>) -> bool {
    let blocked = std::cell::Cell::new("");
    let done = std::cell::Cell::new(false);
    let attempt = |force: bool| {
        let _busy = d.busy(id);
        blocked.set("");
        let left = d.open_and(job, &t!("Unlock your espvault to delete {0}.", name), |a| {
            work(a, force).map_err(|e| {
                let why = ["VAULT_IN_USE", "SERVER_IN_USE"].into_iter().find(|w| !force && starts(&e, w));
                match why {
                    Some(w) => {
                        blocked.set(w);
                        Cancelled.into()
                    }
                    None => e,
                }
            })
        });
        done.set(left.is_some());
        match left {
            Some(Some(left)) if !left.is_empty() => d.toast(&t!("{0} is deleted; {1}", name, left)),
            Some(_) => d.toast(&t!("{0} is deleted", name)),
            None => {}
        }
        d.changed();
    };
    attempt(false);
    let why = match blocked.get() {
        "" => return done.get(),
        "VAULT_IN_USE" => t!("A program on this computer still has files of this vault open."),
        _ => t!("Another computer has this vault open. It loses the vault at once."),
    };
    if d.ask(ask(t!("{0} is still in use", name), why, t!("Delete anyway")).danger()) {
        attempt(true);
    }
    done.get()
}

pub fn delete(d: &Desk, v: &View) {
    let v = v.clone();
    d.flow(move |d| {
        let what = t!("The vault file {0} and its keyfile on your espvault are deleted. Everything inside is gone for good.", vault_on_card(&v.path).map_or(v.path.as_str(), |(_, name)| name));
        if d.ask(ask(t!("Delete {0}?", v.name), what, t!("Delete")).danger()) {
            remove(d, "DeleteVault", &v.id, &v.name, |a, force| a.delete_vault(&v.id, force));
        }
    });
}

pub fn rename(d: &Desk, v: &View) {
    let (id, old) = (v.id.clone(), v.name.clone());
    d.flow(move |d| {
        let Some(name) = d.prompt(t!("Rename vault"), &old, "", t!("Save")).map(|n| n.trim().to_string()) else { return };
        if !name.is_empty() && name != old {
            d.run("RenameVault", |a| a.rename_vault(&id, &name));
            d.changed();
        }
    });
}

pub fn forget(d: &Desk, v: &View) {
    let (id, name) = (v.id.clone(), v.name.clone());
    d.flow(move |d| {
        let why = t!("The vault file and its keyfile are kept. Add it again with “Open file”.");
        if d.ask(ask(t!("Remove {0} from the list?", name), why, t!("Remove"))) {
            d.run_say("", t!("Removed from the list"), |a| a.vaults.forget(&id));
            d.changed();
        }
    });
}

pub fn change_password(d: &Desk, v: &View) {
    let v = v.clone();
    d.flow(move |d| new_password(d, &v.id, &v.name, v.has_password, v.pim, &v.hash, |a, old, new| a.change_vault_password(&v.id, old, new)));
}

/// Asks what VeraCrypt asks about a short password and a small PIM.
pub fn sure_of(d: &Desk, password: &str, pim: i64, hash: &str) -> bool {
    if let Err(e) = veracrypt::allowed(password, pim, hash) {
        d.failed(&e);
        return false;
    }
    let (title, why) = match veracrypt::doubt(password, pim, hash) {
        None => return true,
        Some(Doubt::Short) => (t!("Use a short password?"), t!("A short password is easy to guess for somebody who has the keyfile too. 20 characters or more is better.")),
        Some(Doubt::SmallPim) => (t!("Use a small PIM?"), t!("This PIM is smaller than usual, which makes guessing faster. Only do this with a strong password.")),
    };
    d.ask(ask(title, why, t!("Use it anyway")))
}

#[allow(clippy::too_many_arguments)]
fn new_password(d: &Desk, id: &str, name: &str, has: bool, pim: i64, hash: &str, work: impl Fn(&App, &str, &str) -> Result<()>) {
    let mut old = String::new();
    if has {
        let Some(p) = d.secret(t!("Current password"), &t!("Enter the current password of {0}.", name), t!("Next")) else { return };
        old = p;
    }
    let title = if has { t!("New password") } else { t!("Add a password") };
    let Some(new) = d.secret(title, t!("Leave empty to remove the password; the keyfile still protects the vault."), t!("Next")) else { return };
    if !new.is_empty() && d.secret(t!("Repeat new password"), "", t!("Change password")).as_ref() != Some(&new) {
        return d.failed(&anyhow!("The passwords do not match"));
    }
    if !sure_of(d, &new, pim, hash) {
        return;
    }
    let _busy = d.busy(id);
    if d.open_and("PasswordVault", t!("Unlock your espvault to continue."), |a| work(a, &old, &new)).is_some() {
        d.toast(if new.is_empty() { t!("Password removed") } else { t!("Password changed") });
    }
    d.changed();
}

// ---- opening a file

pub fn open_pending(d: &Desk) {
    d.flow(|d| {
        if let Some(path) = d.app.take_vault_to_open() {
            open_path(d, &path);
        }
    });
}

pub fn open_file(d: &Desk) {
    d.flow(|d| {
        if let Some(path) = d.run("", |a| a.pick_vault()) {
            open_path(d, &path);
        }
    });
}

pub fn open_path(d: &Desk, path: &str) {
    if path.to_lowercase().ends_with(machine::EXT) {
        return super::machines::open(d, path, None);
    }
    let path = &vault::whole(path);
    d.go("vaults");
    match d.app.list_vaults().into_iter().find(|v| util::same_path(&v.path, path)) {
        Some(v) if v.mounted => d.app.open_path(&v.mount_point),
        Some(v) => unlock_now(d, &v),
        None => try_open(d, path, "", None),
    }
}

pub fn try_open(d: &Desk, path: &str, password: &str, keyfile: Option<i64>) {
    let busy = d.busy("open");
    let r = d.with_pin("OpenVault", t!("Unlock your espvault to open the vault."), |a| a.open_vault_file(path, password, keyfile, !password.is_empty()));
    drop(busy);
    d.changed();
    match r {
        Ok(Some(Opened::Choose(l))) => return d.open(sheets::Chooser::vault(path, password, l)),
        Ok(Some(Opened::Vault(v))) => return is_open(d, &v, password),
        Ok(None) => {}
        Err(e) if e.is::<CardError>() => return d.failed(&e),
        Err(_) if password.is_empty() => {}
        Err(e) => d.failed(&e),
    }
    if password.is_empty() && d.unlocked() {
        let why = t!("The keyfile alone did not open it. Enter its password to try again.");
        let again = d.secret(t!("Does this vault have a password?"), why, t!("Unlock"));
        if let Some(p) = again.filter(|p| !p.is_empty()) {
            try_open(d, path, &p, keyfile);
        }
    }
}

// ---- vaults on a server

fn busy_key(s: &At, c: &DriveView) -> String {
    format!("{}{}", s.id, c.item.id)
}

/// A vault on a server, for what goes to another one.
pub fn copied(s: &At, c: &DriveView) -> copies::Item {
    copies::Item { kind: CONTAINERS, at: s.clone(), id: c.item.id.clone(), name: c.item.name.clone(), busy: busy_key(s, c) }
}

pub fn server_busy(d: &Desk, s: &At, c: &DriveView) -> bool {
    d.is_busy(&busy_key(s, c)) || !c.vault_id.is_empty() && d.is_busy(&c.vault_id)
}

/// Another computer has it open now.
pub fn elsewhere(c: &DriveView) -> bool {
    c.item.owner.as_ref().is_some_and(|o| !o.mine && !o.here && !c.mounted)
}

pub fn owner(c: &DriveView) -> String {
    match c.item.owner.as_ref().map(|o| o.pc.as_str()) {
        None | Some("") => t!("another computer").into(),
        Some(pc) => pc.into(),
    }
}

/// Asks whether to take something over that another computer has open.
pub fn ask_take(d: &Desk, name: &str, pc: &str, quiet: i64, what: &str) -> bool {
    let heard = ago(util::unix_now() - quiet);
    d.ask(ask(t!("{0} is open on {1}", name, pc), t!("{0} Last heard from it: {1}.", what, heard), t!("Take over")).danger())
}

pub fn open_on_server(d: &Desk, s: &At, c: &DriveView) {
    let (s, c) = (s.clone(), c.clone());
    d.flow(move |d| {
        let name = &c.item.name;
        let take = elsewhere(&c);
        if take {
            let heard = ago(util::unix_now() - c.item.owner.as_ref().map_or(0, |o| o.quiet));
            let why = t!("Only one computer can use a vault at a time. Take it over only if that computer crashed or is off: it loses the vault at once, and what it did not write yet is lost. Last heard from it: {0}.", heard);
            if !d.ask(ask(t!("{0} is open on {1}", name, owner(&c)), why, t!("Take over")).danger()) {
                return;
            }
        }
        let mut password = String::new();
        if c.has_password {
            let Some(p) = d.secret(&t!("Open {0}", name), t!("This vault also has a password."), t!("Open")) else { return };
            password = p;
        }
        let busy = d.busy(&busy_key(&s, &c));
        let reason = t!("Unlock your espvault to open {0}.", name);
        if d.open_and("OpenVault", &reason, |a| a.open_server_vault(&s.id, &c.item.id, take, &password)).is_some() {
            d.toast(&t!("{0} is open", name));
        }
        drop(busy);
        d.changed();
    });
}

pub fn rename_on_server(d: &Desk, s: &At, c: &DriveView) {
    let (s, c) = (s.clone(), c.clone());
    d.flow(move |d| {
        let Some(name) = d.prompt(t!("Rename vault"), &c.item.name, "", t!("Save")).map(|n| n.trim().to_string()) else { return };
        if !name.is_empty() && name != c.item.name {
            let _busy = d.busy(&busy_key(&s, &c));
            let mut all = vec![(s.id.clone(), c.item.id.clone())];
            all.extend(copies::places(d, CONTAINERS, &s.id, &c.item.id).iter().flat_map(|p| p.others(&s.id, &c.item.id)).map(|p| (p.at.id, p.id)));
            for (server, id) in &all {
                d.run("RenameVault", |a| a.drives_on(server)?.rename(&a.ctx, server, id, &name));
            }
            d.changed();
        }
    });
}

pub fn delete_on_server(d: &Desk, s: &At, c: &DriveView) {
    let (s, c) = (s.clone(), c.clone());
    d.flow(move |d| {
        if let Some(p) = copies::places(d, CONTAINERS, &s.id, &c.item.id) {
            let Some(list) = p.ask_delete(d, &c.item.name, &s.id, &c.item.id) else { return };
            let gone = |p: &copies::Place| remove(d, "DeleteServerVault", &format!("{}{}", p.at.id, p.id), &c.item.name, |a, force| a.delete_server_vault(&p.at.id, &p.id, force));
            let done: Vec<_> = list.into_iter().take_while(gone).collect();
            p.deleted(d, &done);
            return d.changed();
        }
        let away = elsewhere(&c);
        let what = t!("The vault is deleted from {0} and its keyfile from your espvault. Everything inside is gone for good, on every computer.", s.name);
        let what = if away { t!("It is open on {0} now, which loses it at once. {1}", owner(&c), what) } else { what };
        let confirm = if away { t!("Delete anyway") } else { t!("Delete") };
        if d.ask(ask(t!("Delete {0}?", c.item.name), what, confirm).danger()) {
            remove(d, "DeleteServerVault", &busy_key(&s, &c), &c.item.name, |a, force| a.delete_server_vault(&s.id, &c.item.id, force || away));
        }
    });
}

pub fn password_on_server(d: &Desk, s: &At, c: &DriveView) {
    let (s, c) = (s.clone(), c.clone());
    d.flow(move |d| {
        new_password(d, &busy_key(&s, &c), &c.item.name, c.has_password, 0, "", |a, old, new| a.change_server_vault_password(&s.id, &c.item.id, old, new));
    });
}

pub fn bring_here(d: &Desk, s: &At, c: &DriveView) {
    let (s, c) = (s.clone(), c.clone());
    d.flow(move |d| {
        let name = &c.item.name;
        let mirrored = copies::places(d, CONTAINERS, &s.id, &c.item.id);
        let mut choices = vec![("copy".into(), t!("Copy it: also stays on {0}", mirrored.as_ref().map_or(s.name.clone(), |p| p.names())))];
        if mirrored.is_none() {
            choices.insert(0, ("move".into(), t!("Move it: only on this computer afterwards").into()));
        }
        let title = t!("Bring {0} to this computer", name);
        let Some(how) = d.choose(&title, choices, t!("The whole vault file is downloaded and checked."), t!("Choose place…")) else { return };
        let Some(path) = d.run("", |a| a.choose_vault_file(name)) else { return };
        let _busy = d.busy(&busy_key(&s, &c));
        if d.open_and("VaultHere", t!("Unlock your espvault to continue."), |a| a.move_vault_here(&s.id, &c.item.id, &path, how == "copy")).is_some() {
            d.toast(&t!("{0} is on this computer now", name));
        }
        d.changed();
    });
}

pub fn put_on_server(d: &Desk, v: &View) {
    let v = v.clone();
    d.flow(move |d| {
        let servers = d.run("", |a| a.servers.list()).unwrap_or_default();
        let to = match &servers[..] {
            [] => {
                d.toast(t!("Add a server first"));
                return d.go("servers");
            }
            [one] => one.id.clone(),
            more => {
                let choices = more.iter().map(|s| (s.id.clone(), server_title(s))).collect();
                let Some(to) = d.choose(&t!("Which server for {0}?", v.name), choices, "", t!("Next")) else { return };
                to
            }
        };
        let Some(server) = servers.iter().find(|s| s.id == to) else { return };
        let choices = vec![("move".into(), t!("Move it: only on the server afterwards").into()), ("copy".into(), t!("Copy it: also stays on this computer").into())];
        let why = t!("The vault file is copied to the server and checked. It then opens live from there, on every computer with this espvault, one at a time.");
        let Some(how) = d.choose(&t!("Put {0} on {1}", v.name, server.name), choices, why, t!("Start")) else { return };
        let _busy = d.busy(&v.id);
        d.run_say("VaultToServer", &t!("{0} is on the server now", v.name), |a| a.move_vault_to_server(&v.id, &to, how == "copy"));
        d.changed();
    });
}

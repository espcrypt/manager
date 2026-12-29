//! What the buttons of a server, its folder vaults and its files do.

use super::copies;
use super::vaults::At;
use crate::desk::{Desk, Topic, ask};
use espcrypt_core::server::{Policy, TransferRequest, VAULTS, VaultInfo, View as Server};
use espcrypt_core::t;

pub fn check_key(id: &str) -> String {
    format!("check{id}")
}

/// Connects again and reads what is on it. Why it did not work is in the list.
pub fn check(d: &Desk, id: &str) {
    let id = id.to_string();
    if d.is_busy(&check_key(&id)) {
        return;
    }
    d.flow(move |d| {
        let _busy = d.busy(&check_key(&id));
        let _ = d.app.check_server(&id);
        d.turn(Topic::Servers);
    });
}

pub fn rename(d: &Desk, s: &Server) {
    let s = s.clone();
    d.flow(move |d| {
        let Some(name) = d.prompt(t!("Rename server"), &s.name, "", t!("Rename")).filter(|n| !n.is_empty() && *n != s.name) else { return };
        if d.run_say("", t!("Renamed"), |a| a.servers.rename(&s.id, &name)).is_some() {
            d.turn(Topic::Servers);
        }
    });
}

pub fn rate(n: f64) -> String {
    if n >= 10.0 { format!("{n:.0} MB/s") } else { format!("{n:.1} MB/s") }
}

pub fn measure(d: &Desk, s: &Server) {
    let s = s.clone();
    d.flow(move |d| {
        let _busy = d.busy(&check_key(&s.id));
        let say = |_: &str| {};
        if let Some(r) = d.run("MeasureServer", |a| a.servers.measure(&a.ctx, &s.id, &say)) {
            d.toast(&t!("{0}: files {1} up and {2} down, disks {3} read, {4} ms delay", s.name, rate(r.upload), rate(r.download), rate(r.disk_read), format!("{:.1}", r.latency)));
        }
    });
}

// ---- vaults that are a folder

/// For what goes to another server.
pub fn copied(s: &At, f: &VaultInfo) -> copies::Item {
    copies::Item { kind: VAULTS, at: s.clone(), id: f.id.clone(), name: f.name.clone(), busy: f.id.clone() }
}

pub fn close_folder(d: &Desk, s: &At, f: &VaultInfo) {
    let (s, f) = (s.clone(), f.clone());
    d.flow(move |d| {
        d.run_say("", &t!("{0} is closed", f.name), |a| a.servers.close_vault(&a.ctx, &s.id, &f.id));
        d.turn(Topic::Servers);
    });
}

pub fn rename_folder(d: &Desk, s: &At, f: &VaultInfo) {
    let (s, f) = (s.clone(), f.clone());
    d.flow(move |d| {
        let Some(name) = d.prompt(t!("Rename vault"), &f.name, "", t!("Rename")).filter(|n| !n.is_empty() && *n != f.name) else { return };
        let mut all = vec![(s.id.clone(), f.id.clone())];
        all.extend(copies::places(d, VAULTS, &s.id, &f.id).iter().flat_map(|p| p.others(&s.id, &f.id)).map(|p| (p.at.id, p.id)));
        for (server, id) in &all {
            d.run("", |a| a.servers.rename_vault(&a.ctx, server, id, &name));
        }
        d.turn(Topic::Servers);
    });
}

pub fn delete_folder(d: &Desk, s: &At, f: &VaultInfo) {
    let (s, f) = (s.clone(), f.clone());
    d.flow(move |d| {
        if let Some(p) = copies::places(d, VAULTS, &s.id, &f.id) {
            let Some(list) = p.ask_delete(d, &f.name, &s.id, &f.id) else { return };
            let gone = |p: &copies::Place| d.open_and("", "", |a| a.servers.delete_vault(&a.ctx, &p.at.id, &p.id)).is_some();
            let n = list.len();
            let done: Vec<_> = list.into_iter().take_while(gone).collect();
            p.deleted(d, &done);
            if done.len() == n {
                d.toast(&t!("{0} deleted", f.name));
            }
            return d.turn(Topic::Servers);
        }
        let why = t!("Every file in this vault is deleted from the server, for all computers. This cannot be undone.");
        if !d.ask(ask(t!("Delete {0}?", f.name), why, t!("Delete")).danger()) {
            return;
        }
        if d.open_and("", "", |a| a.servers.delete_vault(&a.ctx, &s.id, &f.id)).is_some() {
            d.toast(&t!("{0} deleted", f.name));
        }
        d.turn(Topic::Servers);
    });
}

pub fn show_key(d: &Desk, s: &At, f: &VaultInfo) {
    let (s, f) = (s.clone(), f.clone());
    d.flow(move |d| {
        let why = t!("With this password the official gocryptfs program opens the vault without espcrypt, for example on the server itself. Anyone who sees it can read the vault.");
        if !d.ask(ask(t!("Show the key of this vault?"), why, t!("Show"))) {
            return;
        }
        if let Some(k) = d.open_and("", "", |a| a.servers.vault_key(&s.id, &f.id)) {
            d.open(crate::sheets::FolderKey::new(&f.name, k));
        }
    });
}

// ---- files

/// Copies, moves or deletes, and asks what to do with files that are there
/// already. Gives whether it began.
pub fn transfer(d: &Desk, mut r: TransferRequest) -> bool {
    let Some(names) = d.run("", |a| a.servers.conflicts(&a.ctx, &r)) else { return false };
    if !names.is_empty() {
        let title = if names.len() == 1 { t!("{0} is there already", names[0]) } else { t!("{0} items are there already", names.len()) };
        let choices = [("keep", t!("Keep both")), ("replace", t!("Replace")), ("skip", t!("Skip these"))];
        let mut list = names.iter().take(12).cloned().collect::<Vec<_>>().join(", ");
        if names.len() > 12 {
            list += "…";
        }
        let about = if names.len() > 1 { list.as_str() } else { "" };
        match d.choose(&title, choices.map(|(k, n)| (k.into(), n.into())).to_vec(), about, t!("Continue")).as_deref() {
            Some("replace") => r.policy = Policy::Replace,
            Some("skip") => r.policy = Policy::Skip,
            Some(_) => r.policy = Policy::Keep,
            None => return false,
        }
    }
    let begun = d.run("", |a| a.servers.start_transfer(r)).is_some();
    d.turn(Topic::Transfers);
    begun
}

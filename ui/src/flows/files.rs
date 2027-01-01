//! Files that are encrypted without a vault.

use super::name_of;
use crate::desk::{Desk, Phase, ask};
use crate::pane::Handed;
use espcrypt_core::app::{OpenedFile, SealedFile};
use espcrypt_core::{t, vault};
use std::time::Duration;

const EXT: &str = ".ef32";

pub fn is_sealed(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(EXT)
}

/// The name of an encrypted file, or a path to one, without what we added.
pub fn plain(path: &str) -> String {
    let name = name_of(path);
    if is_sealed(name) { name[..name.len() - EXT.len()].into() } else { name.into() }
}

/// Opens the sheet to encrypt or decrypt; one that is open takes the files.
pub fn sheet(d: &Desk, how: Handed, paths: Vec<String>) {
    d.set(|s| s.handed.push((how, paths)));
}

/// Files were dropped on the window.
pub fn dropped(d: &Desk, paths: Vec<String>) {
    let (sealed, plain): (Vec<_>, Vec<_>) = paths.into_iter().partition(|p| is_sealed(p));
    if let [one] = &plain[..]
        && vault::is_vault_name(one.as_ref())
    {
        let path = one.clone();
        d.flow(move |d| super::vaults::open_path(d, &path));
    } else if !plain.is_empty() {
        sheet(d, Handed::Encrypt, plain);
    } else if let [one] = &sealed[..] {
        open(d, one);
    } else if !sealed.is_empty() {
        sheet(d, Handed::Decrypt, sealed);
    }
}

pub fn take_pending(d: &Desk) {
    d.flow(|d| {
        let p = d.app.take_pending();
        if p.encrypt.is_empty() && p.decrypt.is_empty() && p.open.is_empty() {
            return;
        }
        if d.sheet_id() == 0 {
            d.go("files");
        }
        if !p.encrypt.is_empty() {
            sheet(d, Handed::Encrypt, p.encrypt);
        } else if !p.decrypt.is_empty() {
            sheet(d, Handed::Decrypt, p.decrypt);
        }
        for path in p.open {
            open_now(d, &path);
        }
    });
}

pub fn open(d: &Desk, path: &str) {
    let path = path.to_string();
    d.flow(move |d| open_now(d, &path));
}

fn open_now(d: &Desk, path: &str) {
    if d.is_busy(path) {
        return;
    }
    let _busy = d.busy(path);
    // Just started by a double click: the espvault is still being connected.
    for _ in 0..40 {
        if !matches!(d.phase(), Phase::Boot | Phase::Searching | Phase::Reading) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let name = plain(path);
    match d.open_and("OpenFile", &t!("Unlock your espvault to open {0}.", name), |a| a.open_sealed(path)) {
        Some(OpenedFile::Received(r)) => {
            d.go("send");
            d.set(|s| s.received = Some(r));
        }
        Some(OpenedFile::Folder) => sheet(d, Handed::Decrypt, vec![path.into()]),
        Some(OpenedFile::File(_)) => d.toast(&t!("{0} is open. Changes are saved encrypted", name)),
        None => {}
    }
}

pub fn pick(d: &Desk) {
    d.flow(|d| {
        if let Some(path) = d.run("", |a| a.pick_sealed()) {
            open_now(d, &path);
        }
    });
}

pub fn close(d: &Desk, f: &SealedFile) {
    let Some(open) = f.open.clone() else { return };
    let (path, name) = (f.item.path.clone(), plain(&f.item.name));
    d.flow(move |d| {
        let _busy = d.busy(&path);
        d.run_say("CloseFile", &t!("{0} is closed", name), |a| a.close_sealed_file(&open.id));
    });
}

pub fn close_all(d: &Desk) {
    d.flow(|d| {
        d.run_say("CloseFile", t!("All files are closed"), |a| a.close_all_sealed());
    });
}

pub fn delete(d: &Desk, f: &SealedFile) {
    let (path, name) = (f.item.path.clone(), plain(&f.item.name));
    d.flow(move |d| {
        let why = t!("The encrypted file {0} is deleted for good, not to the recycle bin. If there is no other copy, what is in it is gone.", path);
        if d.ask(ask(t!("Delete {0}?", name), why, t!("Delete")).danger()) {
            d.run_say("", &t!("{0} is deleted", name), |a| a.delete_sealed(&path));
        }
    });
}

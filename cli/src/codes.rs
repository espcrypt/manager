//! The codes and passwords that a board can type.

use crate::common::*;
use crate::wireless::pick;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::board::Status;
use espcrypt_core::slots::{self, ImportItem, Slot, Slots};
use zeroize::Zeroizing;

/// Opens the codes of a board. Only older firmware and espcrypt lite keep them
/// in the vault, so the passphrase is asked when the board wants it.
fn open(b: &Board) -> Result<(Slots, Vec<Slot>)> {
    let read = || -> Result<(Slots, Vec<Slot>)> {
        let s = Slots::of(&b.dev, &|_, _| {})?;
        let list = s.list()?;
        Ok((s, list))
    };
    match read() {
        Err(e) if e.to_string().starts_with("VAULT_LOCKED") => {
            b.change(|s| s.unlocked = false);
            ensure_unlocked(b)?;
            read()
        }
        r => r,
    }
}

/// The first BOOT pattern that no slot uses.
pub fn free_pattern(used: &[(i64, i64)]) -> Option<(i64, i64)> {
    [0, 1000, 2000].into_iter().flat_map(|hold| (1..=8).map(move |n| (n, hold))).find(|p| !used.contains(p))
}

fn patterns(list: &[Slot]) -> Vec<(i64, i64)> {
    list.iter().map(|s| (s.boot_presses, s.boot_hold_ms)).collect()
}

/// Reads --presses and --hold, or takes the first free pattern.
fn boot_pattern(f: &Flags, list: &[Slot]) -> Result<(i64, i64)> {
    if f.has("presses") || f.has("hold") {
        return Ok((f.number("presses", 1)?, f.number("hold", 0)?));
    }
    free_pattern(&patterns(list)).ok_or_else(|| anyhow!("no free BOOT pattern left"))
}

pub fn pattern(presses: i64, hold: i64) -> String {
    let hold = if hold > 0 { format!(" + hold {:.1} s", hold as f64 / 1000.0) } else { String::new() };
    format!("BOOT {presses}×{hold}")
}

/// Whether the board types codes and passwords itself when BOOT is pressed.
pub fn can_type(st: &Status) -> bool {
    st.firmware == "espcrypt" || st.firmware == "vaultkey" || st.passkey
}

fn is_password(s: &Slot) -> bool {
    s.kind == "password"
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list show copy add edit delete import");
    let f = parse_flags(rest, "presses hold algorithm digits period name enter", "password all new-password")?;
    let listing = cmd.is_empty() || cmd == "list";
    let b = pick(bs, if listing { f.arg(0) } else { "" })?;
    let (store, list) = open(&b)?;
    let name = f.args.join(" ");
    match cmd {
        "import" => return import(&f, &store, &list),
        "add" => return add(&f, &b, &store, &list, &name),
        _ if listing => {
            show(&b, &list);
            return Ok(());
        }
        _ => {}
    }
    let s = find_named(&list, &name, "code", |s| s.label.clone(), |s| s.id)?;
    match cmd {
        "show" => out!("{}", store.value(s.id)?),
        "copy" => copy_out(&store.value(s.id)?, &s.label)?,
        "edit" => edit(&f, &store, &s)?,
        _ => {
            let more = if is_password(&s) { "" } else { " Make sure you can still sign in to this account another way." };
            sure_on(Some(&b), &format!("{} is erased from {}.{more}", s.label, b.label()))?;
            store.remove(s.id)?;
            out!("{} deleted", s.label);
        }
    }
    Ok(())
}

fn show(b: &Board, list: &[Slot]) {
    if list.is_empty() {
        out!("No codes or passwords yet (espcrypt codes add <name>).");
        return;
    }
    let types = can_type(&b.st());
    let row = |s: &Slot| {
        let value = if is_password(s) { format!("password\t{} characters", s.length) } else { format!("code\t{} ({} s)", s.code, s.remaining) };
        let press = if types { pattern(s.boot_presses, s.boot_hold_ms) } else { "-".into() };
        format!("{}\t{}\t{value}\t{press}", s.id, s.label)
    };
    table("ID\tNAME\tKIND\tVALUE\tTYPED BY", &list.iter().map(row).collect::<Vec<_>>());
}

fn edit(f: &Flags, store: &Slots, s: &Slot) -> Result<()> {
    let (presses, hold) = (f.number("presses", s.boot_presses)?, f.number("hold", s.boot_hold_ms)?);
    let enter = if f.has("enter") { on_off(f.val("enter"))? } else { s.enter };
    let mut pw = Zeroizing::default();
    if f.has("new-password") {
        if !is_password(s) {
            bail!("the secret of a code cannot be changed; add the account again");
        }
        pw = new_secret("New password: ", "")?;
        if pw.is_empty() {
            bail!("the new password is empty");
        }
    }
    out!("{} saved", store.update(s.id, f.get("name", &s.label), &pw, enter, presses, hold)?);
    Ok(())
}

fn add(f: &Flags, b: &Board, store: &Slots, list: &[Slot], name: &str) -> Result<()> {
    slots::check_label(name).map_err(|e| anyhow!("{e:#} (espcrypt codes add <name> [--password])"))?;
    let (presses, hold) = if b.st().screen { (1, 0) } else { boot_pattern(f, list)? };
    let name = if f.has("password") {
        let enter = f.has("enter") && on_off(f.val("enter"))?;
        let pw = new_secret("Password (up to 64 characters, US keyboard): ", "")?;
        store.add_password(name, &pw, enter, presses, hold)?
    } else {
        let (digits, period) = (f.number("digits", 6)?, f.number("period", 30)?);
        let key = secret("Secret key (Base32): ")?;
        store.add_totp(name, &key, f.get("algorithm", "SHA1"), digits, period, presses, hold)?
    };
    if can_type(&b.st()) {
        out!("{name} saved; {} types it", pattern(presses, hold));
    } else {
        out!("{name} saved");
    }
    Ok(())
}

fn import(f: &Flags, store: &Slots, list: &[Slot]) -> Result<()> {
    let Some((file, names)) = f.args.split_first() else { bail!("usage: espcrypt codes import <file> [name ...|--all]") };
    let data = Zeroizing::new(read_file(file)?);
    let (items, skipped) = slots::parse_import(&data)?;
    skipped.iter().for_each(|s| say!("skipped {s}"));
    let added = |i: &ImportItem| list.iter().any(|s| same(s.label.trim(), i.label.trim()));
    let (Slots::Board(d) | Slots::Vault(d)) = store;
    // With a screen they are items like all others.
    let free = if d.has_screen() { usize::MAX } else { slots::MAX.saturating_sub(list.len()) };
    if names.is_empty() && !f.has("all") {
        if free == usize::MAX {
            out!("{} found:", items.len());
        } else {
            out!("{} found, {free} of {} places free:", items.len(), slots::MAX);
        }
        items.iter().for_each(|i| out!("  {}{}", i.label, if added(i) { "  (already added)" } else { "" }));
        out!("Name the ones to add, or use --all.");
        return Ok(());
    }
    let chosen: Vec<ImportItem> = if f.has("all") {
        items.into_iter().filter(|i| !added(i)).collect()
    } else {
        names.iter().map(|n| find_named(&items, n, "account", |i| i.label.clone(), |_| -1)).collect::<Result<_>>()?
    };
    if chosen.len() > free {
        bail!("{} accounts chosen, but only {free} places are free: name the ones to add", chosen.len());
    }
    let (n, done) = add_imported(store, &chosen);
    out!("Imported {n} account(s)");
    done
}

/// Stores imported accounts, each with the next free BOOT pattern.
pub fn add_imported(store: &Slots, items: &[ImportItem]) -> (usize, Result<()>) {
    for (n, i) in items.iter().enumerate() {
        let one = || {
            let (Slots::Board(d) | Slots::Vault(d)) = store;
            let pattern = if d.has_screen() { Some((1, 0)) } else { free_pattern(&patterns(&store.list()?)) };
            let (presses, hold) = pattern.ok_or_else(|| anyhow!("no free BOOT pattern left"))?;
            let done = store.add_totp(&i.label, &i.secret, &i.algorithm, i.digits, i.period, presses, hold);
            done.map(drop).map_err(|e| e.context(i.label.clone()))
        };
        if let Err(e) = one() {
            return (n, Err(e));
        }
    }
    (items.len(), Ok(()))
}

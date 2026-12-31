//! Keeping the codes and passwords of a mirror the same.

use super::*;
use crate::backup;
use crate::board::{SlotEntry, Status};
use crate::passwords::{self, Passwords};
use crate::util::from_json;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Main,
    Backup,
    /// Has to be found out by comparing the two.
    Both,
}

/// What the mirror remembers about the codes and passwords of its two boards.
/// They are kept outside the passphrase container, so a container sync leaves
/// them out. Only change counters are saved, never anything made from secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncState {
    /// Copy from this side ("main" or "backup") whatever changed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pending: String,
    /// Both held the same at main and backup, the counters of then.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub synced: bool,
    /// The firmware of both had counters.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub counts: bool,
    #[serde(skip_serializing_if = "none")]
    pub main: u32,
    #[serde(skip_serializing_if = "none")]
    pub backup: u32,
}

fn none(n: &u32) -> bool {
    *n == 0
}

/// The counters, when both boards have them (firmware 0.1.50 and newer).
fn counters(m: &Status, b: &Status) -> Option<(u32, u32)> {
    m.slot_rev.zip(b.slot_rev)
}

pub fn holds(s: &Status) -> bool {
    s.totp || s.password_store
}

impl SyncState {
    /// The same with main and backup the other way round.
    pub fn swapped(mut self) -> SyncState {
        std::mem::swap(&mut self.main, &mut self.backup);
        self.pending = match self.pending.as_str() {
            "main" => "backup".into(),
            "backup" => "main".into(),
            _ => self.pending,
        };
        self
    }

    /// Which board has newer codes. None: in sync, or one cannot hold codes.
    pub fn side(&self, m: &Status, b: &Status) -> Option<Side> {
        if !holds(m) || !holds(b) {
            return None;
        }
        match self.pending.as_str() {
            "main" => return Some(Side::Main),
            "backup" => return Some(Side::Backup),
            "" if self.synced => {}
            _ => return Some(Side::Both),
        }
        let (mc, bc) = counters(m, b)?;
        match (mc != self.main, bc != self.backup) {
            _ if !self.counts => Some(Side::Both),
            (true, true) => Some(Side::Both),
            (true, false) => Some(Side::Main),
            (false, true) => Some(Side::Backup),
            (false, false) => None,
        }
    }
}

/// One side of a sync.
#[derive(Clone, Copy)]
pub struct SyncBoard<'a> {
    pub name: &'a str,
    pub dev: &'a Device,
}

/// No side can be copied without losing a code of the other.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Conflict(pub String);

fn failed(what: &str, name: &str, e: anyhow::Error) -> anyhow::Error {
    if is(&e, Known::NoSlotStore) || says(&e, "unknown command") {
        return anyhow!("update the firmware of {name} to sync its codes");
    }
    e.context(format!("{what} {name}"))
}

/// Makes the codes of both boards the same. Both must be unlocked and hold the
/// same container: the board seals the codes with its key. side is what
/// SyncState::side gave. Gives the new state and what was done. What is
/// replaced is saved in dir first.
pub fn sync(m: SyncBoard, b: SyncBoard, side: Option<Side>, dir: &Path) -> Result<(SyncState, Vec<String>)> {
    let (ms, bs) = (m.dev.status()?, b.dev.status()?);
    let mut done = Vec::new();
    if ms.totp && bs.totp {
        done.extend(sync_slots(m, b, side, dir)?);
    }
    if ms.password_store && bs.password_store {
        done.extend(sync_passwords(m, b, side, dir)?);
    }
    let mut out = SyncState { synced: true, ..Default::default() };
    if let Some((main, backup)) = counters(&m.dev.status()?, &b.dev.status()?) {
        (out.counts, out.main, out.backup) = (true, main, backup);
    }
    Ok((out, done))
}

fn sync_slots(m: SyncBoard, b: SyncBoard, side: Option<Side>, dir: &Path) -> Result<Option<String>> {
    let read = |x: SyncBoard| x.dev.list_slots().map_err(|e| failed("reading the codes of", x.name, e));
    let (ml, bl) = (read(m)?, read(b)?);
    if ml.len() == bl.len() && missing(&ml, &bl).is_empty() && missing(&bl, &ml).is_empty() {
        return Ok(None);
    }
    let both = side == Some(Side::Both);
    let (src, dst, old) = if side == Some(Side::Backup) || both && missing(&ml, &bl).is_empty() { (b, m, &ml) } else { (m, b, &bl) };
    if both && src.name == m.name {
        let extra = missing(&bl, &ml);
        if let Some(text) = clash(m.name, b.name, &ml, &extra) {
            return Err(Conflict(text).into());
        }
        for e in extra {
            let data = unb64(&e.data).map_err(|_| anyhow!("the code {:?} on {} cannot be read", e.label, b.name))?;
            m.dev.write_slot(0, &e.label, &Zeroizing::new(data)).map_err(|e| failed("writing the codes of", m.name, e))?;
        }
    }
    if !old.is_empty() {
        backup::save_before_sync(dst.dev, dir).with_context(|| format!("could not keep a copy of {} before syncing its codes", dst.name))?;
    }
    let (data, n) = src.dev.export_slots().map_err(|e| failed("reading the codes of", src.name, e))?;
    dst.dev.import_slots(&data).map_err(|e| failed("writing the codes of", dst.name, e))?;
    Ok(Some(format!("{n} codes copied from {} to {}", src.name, dst.name)))
}

/// What a has and b not.
fn missing<'a>(a: &'a [SlotEntry], b: &[SlotEntry]) -> Vec<&'a SlotEntry> {
    a.iter().filter(|e| !b.iter().any(|o| o.label == e.label && o.data == e.data)).collect()
}

/// How BOOT types a slot, when that can be read.
fn pattern(e: &SlotEntry) -> Option<(i64, i64)> {
    let r = from_json::<Record>(&Zeroizing::new(unb64(&e.data).ok()?)).ok()?;
    (r.boot_presses != 0).then_some((r.boot_presses, r.boot_hold_ms))
}

/// Why extra (on backup) cannot simply be added to what main has.
fn clash(m: &str, b: &str, main: &[SlotEntry], extra: &[&SlotEntry]) -> Option<String> {
    if main.len() + extra.len() > MAX {
        return Some(format!("{m} and {b} hold different codes, and together more than the {MAX} that fit."));
    }
    for e in extra {
        for o in main {
            if e.label.to_lowercase() == o.label.to_lowercase() {
                return Some(format!("The code {:?} is not the same on {m} and {b}.", e.label));
            }
            if pattern(e).is_some_and(|p| Some(p) == pattern(o)) {
                return Some(format!("{:?} on {b} and {:?} on {m} use the same BOOT pattern.", e.label, o.label));
            }
        }
    }
    None
}

fn sync_passwords(m: SyncBoard, b: SyncBoard, side: Option<Side>, dir: &Path) -> Result<Option<String>> {
    let read = |x: SyncBoard| passwords::load(x.dev).map_err(|e| failed("reading the passwords of", x.name, e));
    let (mdb, bdb) = (read(m)?, read(b)?);
    if mdb.same_as(&bdb) {
        return Ok(None);
    }
    let write = |to: SyncBoard, db: &Passwords, was: &Passwords| -> Result<()> {
        if db.same_as(was) {
            return Ok(());
        }
        if !was.accounts.is_empty() {
            backup::save_before_sync(to.dev, dir)
                .with_context(|| format!("could not keep a copy of {} before syncing its passwords", to.name))?;
        }
        passwords::save(&mut db.clone(), to.dev).map_err(|e| failed("writing the passwords of", to.name, e))
    };
    let copied = |n: usize, from: &str, to: &str| Ok(Some(format!("{n} passwords copied from {from} to {to}")));
    match side {
        Some(Side::Main) => {
            write(b, &mdb, &bdb)?;
            copied(mdb.accounts.len(), m.name, b.name)
        }
        Some(Side::Backup) => {
            write(m, &bdb, &mdb)?;
            copied(bdb.accounts.len(), b.name, m.name)
        }
        _ => {
            let (mut all, now) = (mdb.clone(), unix_now());
            for a in &bdb.accounts {
                all.merge(a.clone(), now);
            }
            write(m, &all, &mdb)?;
            write(b, &all, &bdb)?;
            Ok(Some(format!("{} passwords joined on {} and {}", all.accounts.len(), m.name, b.name)))
        }
    }
}

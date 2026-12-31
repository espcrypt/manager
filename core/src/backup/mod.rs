//! The backup file of an espvault: making one, restoring all of it, or opening
//! it with its passphrase and restoring part of it. The file itself is shared
//! with the browser.

mod keep;

pub use espcrypt_shared::backup::*;
pub use keep::*;

use crate::board::{Device, Status};
use crate::errors::{Known, is, says};
use crate::time;
use crate::util::unix_now;
use anyhow::{Context, Result, bail};

/// Everything of a board, and what is left out.
fn read(d: &Device, st: &Status, container: Vec<u8>, rev: u32) -> Result<(File, Vec<&'static str>)> {
    let mut f = File::new(st, container, rev);
    let mut without = Vec::new();
    if !st.unlocked {
        // The board only gives these while it is unlocked.
        let notes = [
            (st.passkey, "without passkeys: unlock the ESP32 to include them"),
            (st.totp, "without slots: unlock the espvault to include them"),
            (st.password_store, "without passwords: unlock the espvault to include them"),
        ];
        without.extend(notes.iter().filter(|(on, _)| *on).map(|(_, n)| *n));
        return Ok((f, without));
    }
    if st.passkey {
        (f.passkeys, f.passkey_rev) = d.export_passkeys()?;
    }
    if st.totp {
        match d.export_slots() {
            Ok((slots, n)) if n > 0 => (f.slots, f.slot_count) = (slots, n),
            Ok(_) => {}
            Err(e) if says(&e, "unknown command") => without.push("without slots: update the firmware to include them"),
            Err(e) => return Err(e),
        }
    }
    if st.password_store {
        match d.export_passwords() {
            Ok((p, n)) if n > 0 => (f.passwords, f.password_bytes) = (p, n),
            Err(e) if !is(&e, Known::NoPasswordStore) => return Err(e),
            _ => {}
        }
    }
    Ok((f, without))
}

pub struct Made {
    pub data: Vec<u8>,
    /// A file name for it.
    pub name: String,
    /// What it leaves out, or nothing.
    pub note: String,
}

/// Reads a backup from a board.
pub fn make(d: &Device) -> Result<Made> {
    let st = d.status()?;
    if st.leaves_unlocked() && !st.unlocked && st.initialized {
        bail!("unlock the espvault first: a backup can only be made while it is unlocked");
    }
    let (container, rev) = d.export_container()?;
    let (f, without) = read(d, &st, container, rev)?;
    Ok(Made {
        data: serde_json::to_vec_pretty(&f)?,
        name: name(&st),
        note: without.iter().map(|w| format!(" ({w})")).collect(),
    })
}

/// The key to seal with for this espvault.
fn target(d: &Device, st: &Status, pass: &str, label: &str) -> Result<Target> {
    check_passphrase(pass)?;
    if !st.initialized {
        return Ok(Target::fresh(pass));
    }
    if st.leaves_unlocked() && !st.unlocked {
        // Its data only leaves it unlocked, so the board checks the passphrase
        // itself (a wrong one counts as a failed attempt).
        d.unlock(pass).with_context(|| format!("{label} did not unlock"))?;
    }
    Target::of(&d.export_container()?.0, pass, label)
}

/// Seals the chosen entries of a backup (and the passkeys and codes, if asked)
/// with the passphrase of the espvault they go to.
pub fn build(o: &Opened, d: &Device, st: &Status, label: &str, chosen: &[usize], passkeys: bool, slots: bool, pass: &str) -> Result<Part> {
    o.check(st, chosen)?;
    let to = target(d, st, if st.no_passphrase { NO_PASSPHRASE } else { pass }, label)?;
    o.build(st, chosen, passkeys, slots, &to)
}

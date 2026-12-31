//! The password and TOTP slots of an espvault. A slot holds either a TOTP
//! secret or a fixed password; a BOOT press pattern on the board types it.

mod sync;

pub use espcrypt_shared::slots::*;
pub use sync::*;

use crate::board::Device;
use crate::errors::{Known, is, says, text};
use crate::util::{unb64, unix_now};
use crate::vault::{DEVICE_LOCKED, VAULT_LOCKED};
use anyhow::{Context, Result, anyhow};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Where the slots of a board are.
pub enum Slots {
    /// The firmware's own store, typed without unlocking and without the app.
    Board(Arc<Device>),
    /// Older firmware and espcrypt lite: data in the vault of the board.
    Vault(Arc<Device>),
}

impl Slots {
    /// Picks the store of a board. With the firmware slot store, slots that an
    /// older version put in the vault are moved over once, so they type without
    /// unlocking too.
    pub fn of(d: &Arc<Device>, log: &dyn Fn(&str, String)) -> Result<Slots> {
        match d.list_slots() {
            Err(e) if is(&e, Known::NoSlotStore) => Ok(Slots::Vault(d.clone())),
            Err(e) => Err(e),
            Ok(_) => {
                move_out(d, log);
                Ok(Slots::Board(d.clone()))
            }
        }
    }

    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        match self {
            Slots::Board(d) => {
                for e in d.list_slots()? {
                    let record = unb64(&e.data).ok().and_then(|b| decode(&Zeroizing::new(b)));
                    out.extend(record.map(|record| Entry { id: e.id, label: e.label, record }));
                }
            }
            Slots::Vault(d) => {
                for o in d.list_data_objects()?.into_iter().filter(|o| o.app == APP) {
                    let record = match d.peek_data_object(o.id) {
                        Err(e) if says(&e, DEVICE_LOCKED) || says(&e, VAULT_LOCKED) => return Err(e),
                        Err(_) => None,
                        Ok(b) => decode(&Zeroizing::new(b)),
                    };
                    out.extend(record.map(|record| Entry { id: o.id, label: o.label, record }));
                }
            }
        }
        Ok(out)
    }

    pub fn list(&self) -> Result<Vec<Slot>> {
        let now = unix_now();
        Ok(self.entries()?.into_iter().filter_map(|e| Slot::of(e, now)).collect())
    }

    pub fn find(&self, id: i64) -> Result<Entry> {
        self.entries()?.into_iter().find(|e| e.id == id).ok_or_else(|| anyhow!("slot not found"))
    }

    pub fn remove(&self, id: i64) -> Result<()> {
        match self {
            Slots::Board(d) => d.delete_slot(id),
            Slots::Vault(d) => d.delete_data_object(id),
        }
    }

    /// Creates a slot, or with replace rewrites that one.
    fn write(&self, replace: Option<i64>, label: &str, r: &Record) -> Result<()> {
        let (Slots::Board(d) | Slots::Vault(d)) = self;
        let r = fits(&self.entries()?, replace, r, d.has_screen())?;
        let data = Zeroizing::new(serde_json::to_vec(&r)?);
        match self {
            Slots::Board(d) => d.write_slot(replace.unwrap_or(0), label, &data).map(drop),
            // The vault has no update command: the new slot first, so the old
            // one stays when storing fails.
            Slots::Vault(d) => {
                d.create_data_object(label, APP, true, &data)?;
                match replace {
                    Some(id) => d.delete_data_object(id).context("the changed slot was saved, but the old one could not be removed"),
                    None => Ok(()),
                }
            }
        }
    }

    /// Checks and stores a code. Gives the name as it was stored.
    pub fn add_totp(&self, label: &str, secret: &str, hash: &str, digits: i64, period: i64, presses: i64, hold_ms: i64) -> Result<String> {
        let label = check_label(label)?;
        self.write(None, &label, &totp(secret, hash, digits, period, presses, hold_ms)?).map(|()| label)
    }

    pub fn add_password(&self, label: &str, password: &str, enter: bool, presses: i64, hold_ms: i64) -> Result<String> {
        let label = check_label(label)?;
        self.write(None, &label, &espcrypt_shared::slots::password(password, enter, presses, hold_ms)?).map(|()| label)
    }

    /// See `changed` for what can change.
    pub fn update(&self, id: i64, label: &str, password: &str, enter: bool, presses: i64, hold_ms: i64) -> Result<String> {
        let label = check_label(label)?;
        let r = changed(self.find(id)?.record, password, enter, presses, hold_ms)?;
        self.write(Some(id), &label, &r).map(|()| label)
    }

    /// What a slot types: the code of now or the password.
    pub fn value(&self, id: i64) -> Result<String> {
        let r = self.find(id)?.record;
        if r.is_password() { Ok(r.password) } else { r.code(unix_now()).map(|(c, _)| c) }
    }
}

fn move_out(d: &Device, log: &dyn Fn(&str, String)) {
    for o in d.list_data_objects().unwrap_or_default().into_iter().filter(|o| o.app == APP) {
        let Ok(data) = d.read_data_object(o.id).map(Zeroizing::new) else { continue };
        if let Err(e) = d.write_slot(0, &o.label, &data) {
            log("warn", format!("Could not move slot {:?} out of the vault: {}", o.label, text(&e)));
        } else if let Err(e) = d.delete_data_object(o.id) {
            log("warn", format!("Slot {:?} was copied, but the old copy in the vault could not be removed: {}", o.label, text(&e)));
        } else {
            log("info", format!("Slot {:?} now works without unlocking the espvault", o.label));
        }
    }
}

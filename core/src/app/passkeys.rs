//! The passkeys on the boards, and the setup of sudo with them.

use super::*;
use crate::errors::text;
use crate::passkey::{Credential, Passkeys, Status};
use crate::{esp, pam};
use anyhow::{Context, bail};

/// A board with passkeys.
#[derive(Clone, Debug)]
pub struct PasskeyBoard {
    pub at: String,
    pub label: String,
    pub status: Status,
    pub error: String,
}

impl App {
    pub fn passkey_boards(&self) -> Vec<PasskeyBoard> {
        if self.rom_busy() {
            return vec![];
        }
        let ports = esp::list_ports().unwrap_or_default();
        let plugged = ports.into_iter().filter(|p| p.passkey).map(|p| p.name);
        // Over the air they go through the same encrypted link as everything else.
        let far = self.entries().into_iter().filter(|e| e.status(15).is_ok_and(|s| s.passkey && (e.remote() || s.screen))).map(|e| e.port.clone());
        let look = |at: String| {
            let st = self.passkeys_at(&at).status();
            let label = self.by_port(&at).map_or_else(|| at.clone(), |e| e.label.clone());
            PasskeyBoard { at, label, error: st.as_ref().err().map(text).unwrap_or_default(), status: st.unwrap_or_default() }
        };
        let mut out: Vec<PasskeyBoard> = plugged.chain(far).map(look).collect();
        out.sort_by(|a, b| a.at.cmp(&b.at));
        out
    }

    fn passkeys_at(&self, at: &str) -> Passkeys {
        self.by_port(at).map_or_else(|| Passkeys::Port(at.into()), |e| Passkeys::Board(e.device.clone()))
    }

    fn passkeys_on(&self, at: &str) -> Result<Passkeys> {
        if at.trim().is_empty() {
            bail!("choose a security key");
        }
        Ok(self.passkeys_at(at))
    }

    pub fn passkeys(&self, at: &str) -> Result<Vec<Credential>> {
        self.passkeys_on(at)?.list()
    }

    pub fn rename_passkey(&self, at: &str, id: &str, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 {
            bail!("give the passkey a name (at most 64 characters)");
        }
        self.passkeys_on(at)?.rename(id, name)?;
        say!(self, "info", "[Passkey] Passkey renamed to {name:?} on {at}");
        Ok(())
    }

    pub fn delete_passkey(&self, at: &str, id: &str) -> Result<()> {
        self.passkeys_on(at)?.delete(id)?;
        say!(self, "warn", "[Passkey] Passkey deleted from the device on {at}");
        Ok(())
    }

    /// Sets the PIN, or changes the old one.
    pub fn set_passkey_pin(&self, at: &str, old: Option<&str>, new: &str) -> Result<()> {
        let d = self.passkeys_on(at)?;
        match old {
            Some(old) => d.change_pin(old, new)?,
            None => d.set_pin(new)?,
        }
        say!(self, "info", "[Passkey] PIN {} on {at}", if old.is_some() { "changed" } else { "set" });
        Ok(())
    }

    pub fn set_passkey_touch(&self, at: &str, mode: &str) -> Result<()> {
        self.passkeys_on(at)?.set_touch(mode)?;
        say!(self, "info", "[Passkey] Touch confirmation on {at}: {mode}");
        Ok(())
    }

    /// Erases all passkeys and the PIN.
    pub fn reset_passkeys(&self, at: &str) -> Result<()> {
        self.passkeys_on(at)?.reset()?;
        say!(self, "warn", "[Passkey] All passkeys and the PIN were erased on {at}");
        Ok(())
    }

    /// Has the board blink.
    pub fn wink(&self, at: &str) -> Result<()> {
        self.passkeys_on(at)?.wink()
    }

    /// For the older boards that are only a security key.
    pub fn update_passkey_firmware(&self, at: &str) -> Result<()> {
        const TEXT: &str = "Uploading signed Passkey firmware…";
        let _rom = self.use_rom();
        let d = self.passkeys_on(at)?;
        let st = d.status()?;
        if st.firmware != fw::PASSKEY || st.combined {
            bail!("select a standalone Passkey device; combined devices use the Vault firmware updater");
        }
        let image = fw::image(&st.chip, fw::PASSKEY, false, "ota")
            .with_context(|| format!("no Passkey OTA firmware is available for {} in the latest firmware release", st.chip))?;
        crate::firmware::check_image(&image, &st.chip)?;
        self.progress("passkeyupdate", 0, image.len() as i64, TEXT);
        d.update_firmware(&image, |n, all| self.progress("passkeyupdate", n as i64, all as i64, TEXT))?;
        say!(self, "info", "[Passkey] Signed Passkey firmware update accepted on {at}");
        Ok(())
    }

    // ---- sudo and the sign-in screen ----

    pub fn pam_status(&self) -> pam::Status {
        pam::status()
    }

    /// Adds this espvault, over USB, to the keys of the user; it blinks for a BOOT
    /// press.
    pub fn pam_register(&self) -> Result<usize> {
        let n = pam::register(&self.ctx).inspect_err(|e| say!(self, "warn", "[Passkey] sudo sign-in setup: {e:#}"))?;
        say!(self, "info", "[Passkey] espvault added for sudo sign-in ({n} key(s) for this user)");
        Ok(n)
    }
}

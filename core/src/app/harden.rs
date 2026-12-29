//! The two permanent steps that bind an ESP32-S3 or C3 to its own chip, and the
//! reset for its next owner. The board does each step itself, after its checks
//! and a BOOT press; it restarts, and the app waits for it.

use super::*;
use crate::board::Status;
use anyhow::{Context, anyhow, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardenStep {
    Unsupported,
    Update,
    Usb,
    Unlock,
    ChipKey,
    SecureBoot,
    Done,
}

#[derive(Clone)]
pub struct Harden {
    pub board: Arc<Entry>,
    pub version: String,
    pub chip_key: bool,
    pub secure_boot: bool,
    pub step: HardenStep,
    /// Why the step cannot be done now.
    pub reason: String,
}

impl Harden {
    /// The step can be done.
    pub fn ready(&self) -> bool {
        matches!(self.step, HardenStep::ChipKey | HardenStep::SecureBoot) && self.reason.is_empty()
    }
}

fn has_chip_key(st: &Status) -> bool {
    st.chip_key.as_ref().is_some_and(|k| k.state == "on")
}

fn known(e: anyhow::Error) -> anyhow::Error {
    if crate::errors::says(&e, "unknown command") { anyhow!("this firmware cannot do this yet; update it first") } else { e }
}

impl App {
    pub fn harden(&self) -> Result<Harden> {
        let e = self.chosen_board()?;
        let st = e.device.status()?;
        let (step, reason) = self.harden_step(&e, &st)?;
        Ok(Harden { board: e, version: st.version.clone(), chip_key: has_chip_key(&st), secure_boot: st.secure_boot, step, reason })
    }

    fn harden_step(&self, e: &Entry, st: &Status) -> Result<(HardenStep, String)> {
        use HardenStep::*;
        let say = |step, reason: &str| Ok((step, reason.to_string()));
        if st.secure_boot && has_chip_key(st) {
            return say(Done, "");
        }
        if fw::secure_boot_chip(&st.chip).is_none() {
            return say(Unsupported, "Only the ESP32-S3 and ESP32-C3 have the chip key and secure boot here.");
        }
        if !st.hardening {
            return Ok((Update, format!("Firmware {} cannot do this yet. Update the firmware first.", st.version)));
        }
        if e.remote() {
            return say(Usb, "Connect the board with USB: this is never done over the air.");
        }
        let h = e.device.harden_state()?;
        if !h.supported {
            return say(Unsupported, "This firmware build has no secure boot support.");
        }
        // One that was never set up (it has no passphrase yet, say because it is
        // going to be sold) can be done as it is.
        if !h.unlocked && !st.initialized && !st.board_options {
            return say(Unlock, "Update the firmware first: this version only does this once a passphrase is set.");
        }
        if !h.unlocked && st.initialized {
            return say(Unlock, "Unlock the board first.");
        }
        if !h.chip_key {
            return say(ChipKey, &h.chip_key_blocked);
        }
        if h.secure_boot {
            return say(Done, "");
        }
        let mut why = h.secure_boot_blocked;
        if !why.is_empty() && h.wr_dis != 0 {
            why += &format!(" (eFuse write protections: 0x{:08x})", h.wr_dis);
        }
        Ok((SecureBoot, why))
    }

    fn harden_ready(&self, step: HardenStep) -> Result<Arc<Entry>> {
        let h = self.harden()?;
        if h.step == step && h.ready() {
            return Ok(h.board);
        }
        if !h.reason.is_empty() {
            bail!(h.reason);
        }
        bail!("this step is not next ({:?})", h.step)
    }

    /// The first step. It is over once the board is back with its data sealed with
    /// the new chip key.
    pub fn enable_chip_key(&self) -> Result<()> {
        let e = self.harden_ready(HardenStep::ChipKey)?;
        say!(self, "info", "[ESP32] Turning on the chip key of {}: press BOOT on the board", e.label);
        e.device.burn_chip_key().map_err(known)?;
        say!(self, "info", "[ESP32] Chip key burned; {} restarts and seals its data", e.label);
        self.wait_hardened(&e, |st| {
            if !has_chip_key(st) {
                bail!("the board came back, but its chip key is {:?}", st.chip_key.as_ref().map_or("unknown", |k| &k.state));
            }
            Ok(())
        })
    }

    pub fn enable_secure_boot(&self) -> Result<()> {
        let e = self.harden_ready(HardenStep::SecureBoot)?;
        let (image, release) = fw::secure_bootloader(&e.chip)?;
        say!(self, "info", "[ESP32] Sending the secure boot bootloader of {release} to {}: press BOOT on the board", e.label);
        e.device.install_secure_bootloader(&image).map_err(known)?;
        say!(self, "info", "[ESP32] Bootloader written; {} restarts and turns secure boot on", e.label);
        self.wait_hardened(&e, |st| if st.secure_boot { Ok(()) } else { bail!("the board came back, but secure boot is not on") })
    }

    fn wait_hardened(&self, e: &Arc<Entry>, check: impl FnOnce(&Status) -> Result<()>) -> Result<()> {
        self.wait_restarted(e, secs(90), |st| {
            check(st)?;
            say!(self, "info", "[ESP32] {} is back: chip key {}, secure boot {}", e.label, has_chip_key(st), st.secure_boot);
            Ok(())
        })
    }

    /// Erases everything on an espvault, for its next owner. The board does that
    /// itself after BOOT is pressed and held for five seconds, so it also works
    /// with secure boot on and without the passphrase. It is over once the board
    /// is back and empty.
    pub fn reset_board(&self, id: &str) -> Result<()> {
        let e = self.board(id)?;
        if e.remote() {
            bail!("a reset only goes over USB: plug the espvault in with a cable");
        }
        let st = e.device.status()?;
        if !st.factory_reset {
            bail!("Firmware {} cannot do this yet. Update the firmware first.", st.version);
        }
        self.lock_vaults_of(&e.key()).with_context(|| format!("close the vaults that use {} first (files may be in use)", e.label))?;
        say!(self, "info", "[ESP32] Resetting {}: {}", e.label, if st.screen { e.confirms() } else { "press BOOT on the board, then hold it for 5 seconds" });
        e.device.factory_reset().map_err(known)?;
        say!(self, "info", "[ESP32] {} restarts and erases everything on it", e.label);
        self.forget_board(&e);
        self.wait_restarted(&e, secs(180), |st| {
            if st.initialized {
                bail!("the board came back, but it is not empty; reset it again");
            }
            say!(self, "info", "[ESP32] {} is empty and ready for its next owner", e.label);
            Ok(())
        })
    }

    /// Drops what this computer kept to use a board: the passphrase, the Wi-Fi
    /// pairing, and the mirror, which would fill it again.
    fn forget_board(&self, e: &Entry) {
        self.forget_passwords();
        self.forget_pin(&e.serial);
        crate::quick_unlock::forget(&e.serial);
        self.forget_pairing(&e.serial);
        self.leave_mirror(e);
    }
}

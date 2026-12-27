//! Installing and updating the firmware of boards.

use super::*;
use crate::board::Status;
use crate::errors::{Known, is, text};
use crate::esp::{self, Reset};
use anyhow::{Context, bail};

/// How to reach a board that has no firmware of us yet.
#[derive(Clone, Debug, Default)]
pub struct FlashPort {
    pub port: String,
    pub reset: Option<Reset>,
    pub baud: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ChipInfo {
    pub chip: String,
    pub mac: String,
    pub flash_mb: usize,
    pub flash_id: String,
    pub security_known: bool,
    pub secure_boot: bool,
    pub flash_encrypted: bool,
    pub secure_download: bool,
    pub chip_key: bool,
    /// Why this chip cannot be erased and installed.
    pub blocked: String,
}

const UPLOAD: &str = "Uploading signed firmware…";

impl App {
    /// The board on this port is let go of first; one with the old passkey
    /// firmware comes back on another port.
    fn free_port(&self, at: &FlashPort) -> Result<(String, Reset)> {
        if at.port.is_empty() {
            bail!("choose a serial port");
        }
        if let Some(e) = self.by_port(&at.port) {
            self.let_go(&e.id)?;
        }
        fw::leave_passkey(&at.port, at.reset.unwrap_or(Reset::Auto), &|s| say!(self, "info", "[ESP32] {s}"))
    }

    pub fn chip_info(&self, at: &FlashPort) -> Result<ChipInfo> {
        let _rom = self.use_rom();
        let (port, mode) = self.free_port(at)?;
        let log = |s: &str| say!(self, "info", "[ESP32] {s}");
        let mut l = fw::connect(&port, mode, at.baud, &log).inspect_err(|e| say!(self, "error", "[ESP32] {e:#}"))?;
        let info = ChipInfo {
            chip: l.chip.clone(),
            mac: l.mac.clone(),
            flash_mb: l.flash_len >> 20,
            flash_id: format!("{:06X}", l.flash_id),
            security_known: l.security_known,
            secure_boot: l.secure_boot,
            flash_encrypted: l.flash_encrypted,
            secure_download: l.secure_download,
            chip_key: l.chip_key,
            blocked: fw::check_loader(&l, false, false).err().map(|e| text(&e)).unwrap_or_default(),
        };
        l.hard_reset();
        Ok(info)
    }

    pub fn pick_firmware(&self) -> Result<String> {
        self.pick(Files::new("Choose firmware").only("Firmware (*.bin)", "*.bin").later())
    }

    pub fn firmware_releases(&self) -> Vec<fw::Release> {
        let list = fw::list().unwrap_or_else(|e| {
            say!(self, "warn", "[ESP32] {e:#}");
            vec![]
        });
        if let (Some(r), Some(e)) = (list.first(), fw::last_error()) {
            say!(self, "warn", "[ESP32] Could not check for a newer firmware release, showing {}: {e}", r.release);
        }
        list
    }

    /// Installs firmware on a board over USB: a release (none given is the one
    /// for the chip) or an own file. Without keep, everything on it is erased.
    pub fn flash(&self, at: &FlashPort, firmware: &str, file: Option<&str>, keep: bool) -> Result<()> {
        let _rom = self.use_rom();
        let own = file.map(std::fs::read).transpose()?;
        let is_own = own.is_some();
        let (port, mode) = self.free_port(at)?;
        let log = |s: &str| say!(self, "info", "[ESP32] {s}");
        let mut l = fw::connect(&port, mode, at.baud, &log).inspect_err(|e| say!(self, "error", "[ESP32] {e:#}"))?;
        let write = |l: &mut esp::Loader| -> Result<String> {
            fw::check_loader(l, keep, is_own)?;
            let (data, name) = fw::factory_for(l, firmware, own)?;
            if keep && name == fw::PASSKEY {
                bail!("data can only be kept when installing a Vault firmware");
            }
            if !is_own {
                say!(self, "info", "[ESP32] Using the latest {} firmware for {}", fw::display_name(&name), l.chip);
            }
            self.progress("flash", 0, 0, if keep { "Installing firmware (Vault data is kept)…" } else { "Erasing the board…" });
            fw::write_factory(l, &data, keep, |n, all| self.progress("flash", n as i64, all as i64, ""))?;
            Ok(name)
        };
        let done = write(&mut l);
        l.hard_reset();
        let (chip, download) = (l.chip.clone(), l.secure_download);
        drop(l);
        let name = done.inspect_err(|e| say!(self, "error", "[ESP32] {e:#}"))?;
        self.emit(Event::Boards);
        if download {
            say!(self, "info", "[ESP32] Firmware installed; unplug the board and plug it in again, without BOOT");
            self.progress("flash", 0, 0, "Installed. Unplug the board and plug it in again, without BOOT…");
            fw::wait_for_answer(secs(180))?;
            say!(self, "info", "[ESP32] The board started its new firmware");
            return Ok(());
        }
        if keep {
            say!(self, "info", "[ESP32] Firmware reinstalled on {chip}; the Vault data was kept");
        } else {
            say!(self, "info", "[ESP32] {} firmware flashed to {chip}; it restarts and connects by itself", fw::display_name(&name));
        }
        if chip == "ESP32-S3" && name == fw::FULL {
            fw::wait_for_board(secs(40)).inspect_err(|e| say!(self, "error", "[ESP32] Flash was written and verified, but the firmware did not start: {e:#}"))?;
            say!(self, "info", "[ESP32] Firmware restarted and enumerated over USB");
        }
        Ok(())
    }

    /// Sends signed firmware to the chosen board, which checks and installs it
    /// itself: that of the last release, or an own file. Its data stays.
    pub fn update_board(&self, file: Option<&str>) -> Result<()> {
        let rom = self.use_rom();
        let e = self.active().context("select a connected espvault first")?;
        if e.remote() {
            bail!("firmware updates only go over USB: plug the espvault in with a cable");
        }
        let st = e.device.status()?;
        let own = file.map(std::fs::read).transpose()?;
        let image = own.or_else(|| fw::image(&st.chip, fw::of(&st), "ota"));
        let image = image.with_context(|| format!("no Vault firmware for {} could be downloaded", st.chip))?;
        esp::check_image(&image, &st.chip)?;
        if !fw::has_app_descriptor(&image) {
            return Err(fw::not_bootable(&format!("The {} update for {}", fw::of(&st), st.chip)));
        }
        fw::reads(&st, &image)?;
        e.device.lock().context("could not lock Vault before update")?;
        self.lock_all_vaults().context("could not lock open vaults before update")?;
        self.progress("vaultupdate", 0, image.len() as i64, UPLOAD);
        // Nothing may open its port again while the recovery is on it.
        let left = || {
            self.take_off(&e);
            e.device.retire();
        };
        let done = fw::update(&e.device, &st, &image, left, |n, all| self.progress("vaultupdate", n as i64, all as i64, UPLOAD));
        self.take_off(&e);
        e.device.close();
        match done {
            Err(x) if is(&x, Known::NoUpdateReply) => {
                say!(self, "warn", "[ESP32] The board restarted before confirming; checking the firmware once it is back");
                drop(rom);
                self.confirm_update(&e.id, &image)
            }
            Err(x) => {
                say!(self, "error", "[ESP32] Signed Vault firmware update failed: {x:#}");
                Err(x)
            }
            Ok(()) => {
                say!(self, "info", "[ESP32] Signed firmware accepted by the device; it is restarting into the update");
                Ok(())
            }
        }
    }

    fn confirm_update(&self, id: &str, image: &[u8]) -> Result<()> {
        let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        let want = fw::app_description(image).1;
        let status = || -> Option<Status> { self.entry(id)?.device.status().ok() };
        // The first start with a new layout moves things around in flash.
        let end = Instant::now() + secs(75);
        while Instant::now() < end && self.ctx.sleep(secs(1)) {
            let Some(st) = status() else { continue };
            if want.is_empty() || words(&st.built) == words(&want) {
                say!(self, "info", "[ESP32] Update confirmed: {} runs firmware built {}", st.chip, st.built);
                self.emit(Event::Boards);
                return Ok(());
            }
            bail!("the board came back with its old firmware; the update did not take (built {:?} instead of {want:?})", st.built);
        }
        bail!("the board did not come back after the update; unplug and reconnect it")
    }
}

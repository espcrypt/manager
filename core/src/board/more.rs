//! Protection of the chip itself, the light, leaving, receiving files.

use super::*;
use espcrypt_shared::board::{Received, on_off, send_error};
use crate::util::{b64, unb64};
use std::collections::BTreeMap;

/// Whether a board was locked when this computer left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaving {
    Locked,
    /// Another computer uses it, so it stays open.
    Shared,
    /// Its firmware cannot tell whether another computer uses it, and one
    /// could, so it stays open.
    Unsure,
}

impl Device {
    pub fn harden_state(&self) -> Result<HardenState> {
        self.ask(req("harden_check"))
    }

    /// Turns the passphrase off (pin is the current one, empty on a board that
    /// was never set up) or on again. Both ask for BOOT on the board.
    pub fn set_passphrase(&self, on: bool, pin: &str, new_pin: &str) -> Result<()> {
        self.changes(|| self.run(Request { label: on_off(on), pin, new_pin, ..req("passphrase_mode") }))
    }

    /// Turns the BOOT confirmation of dangerous steps on or off. eFuse steps
    /// always ask.
    pub fn set_board_confirm(&self, on: bool) -> Result<()> {
        self.changes(|| self.run(Request { label: on_off(on), ..req("confirm_mode") }))
    }

    /// Has the board erase everything on it, after BOOT is pressed and then
    /// held for five seconds. Over USB only.
    pub fn factory_reset(&self) -> Result<()> {
        self.changes(|| self.run(req("factory_reset")))
    }

    /// Burns a random secret into the chip's eFuses, after a BOOT press.
    /// Permanent. The board restarts and seals its data.
    pub fn burn_chip_key(&self) -> Result<()> {
        self.run(req("chip_key_burn"))
    }

    /// Sends the release's signed secure boot bootloader. The board checks it,
    /// asks for a BOOT press, writes it and restarts. Permanent.
    pub fn install_secure_bootloader(&self, image: &[u8]) -> Result<()> {
        if image.len() < 8192 || image.len() > 0x8000 || !image.len().is_multiple_of(4096) {
            bail!("the secure boot bootloader has the wrong size");
        }
        self.run(Request { size: image.len() as i64, ..req("secure_boot_begin") })?;
        for part in image.chunks(4096) {
            if let Err(e) = self.run(Request { data: b64(part), ..req("secure_boot_write") }) {
                let _ = self.run(req("secure_boot_abort"));
                return Err(e);
            }
        }
        self.run(req("secure_boot_end"))
    }

    fn without_led(&self) -> bool {
        self.last_status(secs(3600)).or_else(|| self.status().ok()).is_some_and(|st| !has_led(&st.chip))
    }

    pub fn led_settings(&self) -> Result<LedSettings> {
        if self.without_led() {
            return Ok(LedSettings::default());
        }
        match self.ask(req("led_get")) {
            Err(e) if unknown_command(&e) => Ok(LedSettings::default()),
            other => other,
        }
    }

    pub fn set_led_brightness(&self, levels: &BTreeMap<String, i64>) -> Result<LedSettings> {
        if self.without_led() {
            bail!("this board has no LED to set");
        }
        self.ask(Request { data: serde_json::to_string(levels)?, ..req("led_set") })
    }

    pub fn radio(&self) -> Result<Radio> {
        self.ask(req("radio_get"))
    }

    /// Tells the board that nobody is at this computer. The open vault is the
    /// same one for every computer, so the board locks only when no other uses
    /// it. own is the key ID this computer is paired with, or "".
    pub fn leave(&self, own: &str) -> Result<Leaving> {
        match self.ask::<Received>(req("leave")) {
            Ok(o) if o.locked => {
                self.set_unlocked(false);
                return Ok(Leaving::Locked);
            }
            Ok(_) => return Ok(Leaving::Shared),
            Err(e) if !unknown_command(&e) => return Err(e),
            Err(_) => {}
        }
        // Older firmware. Another computer could be on the cable, or on the air.
        if self.link.is_some() {
            return Ok(Leaving::Unsure);
        }
        let radio = match self.radio() {
            Err(e) if !unknown_command(&e) => return Err(e),
            other => other.unwrap_or_default(),
        };
        if (radio.wifi_active || radio.ble_active) && radio.clients.iter().any(|c| !c.key_id.eq_ignore_ascii_case(own)) {
            return Ok(Leaving::Unsure);
        }
        self.lock().map(|()| Leaving::Locked)
    }

    /// For when this computer stops using the board.
    pub fn leave_or_lock(&self, own: &str) -> Result<()> {
        match self.leave(own) {
            Err(_) | Ok(Leaving::Unsure) => self.lock(),
            _ => Ok(()),
        }
    }

    /// Has the board make a key pair for something that somebody will send.
    /// Only the public half comes out, with the id to find it again.
    pub fn new_receive_code(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let o: Received = self.ask(req("send_key")).map_err(send_error)?;
        Ok((unb64(&o.id)?, unb64(&o.public)?))
    }

    /// The key of one file that was sent to this board.
    pub fn receive_key(&self, id: &[u8], sender: &[u8]) -> Result<Vec<u8>> {
        let o: Received = self.ask(Request { data: b64([id, sender].concat()), ..req("send_key") }).map_err(send_error)?;
        unb64(&o.key)
    }
}

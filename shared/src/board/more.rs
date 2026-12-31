use super::unknown_command;
use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The board's own answer to "can the next hardening step run": the chip key
/// (an eFuse secret that seals its data) and secure boot (only firmware signed
/// with the release key starts).
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct HardenState {
    pub supported: bool,
    pub chip_key: bool,
    pub chip_key_on: bool,
    pub secure_boot: bool,
    pub unlocked: bool,
    /// The board has a passphrase (or "no passphrase") set up.
    pub initialized: bool,
    pub chip_key_blocked: String,
    pub secure_boot_blocked: String,
    pub bootloader_max: i64,
    pub wr_dis: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LedSettings {
    pub adjustable: bool,
    /// One LED of one colour: on or off per state; any level above 0 is on.
    pub switchable: bool,
    pub default: i64,
    /// Per state, on firmware where not all of them start the same.
    pub defaults: BTreeMap<String, i64>,
    pub brightness: BTreeMap<String, i64>,
    /// Per state as #rrggbb.
    pub colors: BTreeMap<String, String>,
}

impl LedSettings {
    /// How bright a state is until somebody changes it.
    pub fn usual(&self, state: &str) -> i64 {
        self.defaults.get(state).copied().unwrap_or(self.default)
    }

    pub fn level(&self, state: &str) -> i64 {
        self.brightness.get(state).copied().unwrap_or_else(|| self.usual(state))
    }

    /// Whether the firmware has this state: older firmware shows the same for
    /// everything on a charger.
    pub fn has(&self, state: &str) -> bool {
        !["bluetooth", "radioOff"].contains(&state) || self.brightness.contains_key(state)
    }
}

/// Only the ESP32-S3 uses its LED.
pub fn has_led(chip: &str) -> bool {
    !matches!(chip, "ESP32" | "ESP32-C3" | "ESP32-C6")
}

pub fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Received {
    pub locked: bool,
    pub id: String,
    pub public: String,
    pub key: String,
}

pub fn send_error(e: anyhow::Error) -> anyhow::Error {
    if unknown_command(&e) {
        return anyhow!("the firmware on your espvault cannot receive files yet; update it first");
    }
    if crate::errors::says(&e, "nothing was ever asked for") {
        return anyhow!("this file was shared with another espvault; only that one can open it");
    }
    e
}

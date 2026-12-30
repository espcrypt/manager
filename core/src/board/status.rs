use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Everything a board says about itself. Older firmware leaves things out.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Status {
    pub chip: String,
    pub initialized: bool,
    pub unlocked: bool,
    pub serial: String,
    pub device_id: String,
    pub secure_boot: bool,
    pub flash_encrypted: bool,
    pub storage_ready: bool,
    pub secure_download: bool,
    pub jtag_disabled: bool,
    pub chip_key: Option<ChipKey>,
    pub passkey: bool,
    pub storage: Storage,
    pub rev: u32,
    pub passkey_rev: u32,
    /// Counts changes to the codes and passwords.
    pub slot_rev: Option<u32>,
    #[serde(rename = "pwStore")]
    pub password_store: bool,
    pub container_hash: String,
    pub uptime: f64,
    pub reset_reason: String,
    pub busy: bool,
    pub version: String,
    pub built: String,
    pub firmware: String,
    pub clock_set: bool,
    pub last_crash: String,
    pub totp: bool,
    pub heap_free: i64,
    /// What the last unlock used, "hardware" or "software".
    pub kdf: String,
    /// Said by firmware that has SSH keys built in (espcrypt lite); the full
    /// firmware always has them.
    pub ssh: bool,
    pub rsa_keys: bool,
    /// Private keys can be exported, after a BOOT press.
    pub rsa_export: bool,
    pub key_types: Vec<String>,
    pub certificates: bool,
    pub danger_confirm: bool,
    /// The board keeps a usage log.
    pub usage: bool,
    pub passkey_rename: bool,
    /// The app can use the passkeys for a website: after a press of BOOT
    /// ("button") or without one ("auto"). Empty when it cannot.
    pub passkey_use: String,
    /// It has a touch screen: it asks there instead of waiting for BOOT.
    pub screen: bool,
    /// That screen has letters for the passphrase; before, only digits.
    pub letters: bool,
    /// Whether there is a second passphrase that has the board erase itself.
    /// None while it is locked, or when the firmware does not know of it.
    pub wipe_code: Option<bool>,
    /// Questions can come in pieces, each with a checksum.
    pub pieces: bool,
    /// The passphrase and the BOOT confirmation can be turned off;
    /// no_passphrase and skip_confirm say whether they are.
    pub board_options: bool,
    pub factory_reset: bool,
    /// The board can receive files from others.
    #[serde(rename = "send2")]
    pub send: bool,
    /// The board can sign ESP32 firmware.
    pub pss: bool,
    pub no_passphrase: bool,
    /// The board keeps every item on its own and makes a backup itself, which
    /// it can only do unlocked.
    pub item_store: bool,
    /// One place for the firmware and a small recovery that writes it, over
    /// USB. recovery: that is what answers now.
    pub recovery_updates: bool,
    /// It takes an update over Wi-Fi and Bluetooth too.
    pub air_updates: bool,
    /// And then also packed, which is a good third shorter.
    pub air_packed: bool,
    /// It can be reached through the Tailscale network of its owner.
    pub tailnet: bool,
    /// The app can use its memory card, for files and small vaults.
    pub card: bool,
    /// The longest firmware that the board has room for; 0 when it is an older
    /// one, which does not say.
    pub slot_bytes: usize,
    pub recovery: bool,
    pub skip_confirm: bool,
    pub ssh_key_types: Vec<String>,
    /// The firmware can turn on the chip key and secure boot itself.
    pub hardening: bool,
    pub via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radio: Option<Radio>,
    /// What the firmware did with the last BOOT pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<Trigger>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diag: Option<Diag>,
    /// Only of a board with a battery.
    pub battery: Option<Battery>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Battery {
    pub percent: u8,
    /// There is power on its cable: it charges, or it is full.
    pub cable: bool,
}

/// What a board measures of itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Diag {
    /// In degrees Celsius. Only an ESP32-S3 says it.
    pub chip_temp: Option<f64>,
}

/// How the board keeps its secrets: "absent", "on" (sealed with a key only its
/// chip can make), "partial" (some data could not be sealed yet), "fault" (the
/// chip key cannot be used) or "unknown".
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChipKey {
    pub state: String,
    pub note: String,
    pub plain: i64,
    pub block: Option<i64>,
}

impl Status {
    /// Its passphrase can only have digits.
    pub fn only_digits(&self) -> bool {
        self.screen && !self.letters
    }

    /// Whether its layout is that with more room for firmware.
    pub fn wide(&self) -> bool {
        self.slot_bytes > crate::firmware::SMALL_SLOT
    }

    /// How warm the chip is, in whole degrees Celsius.
    pub fn temperature(&self) -> Option<i64> {
        // Outside of this the sensor did not measure anything.
        self.diag.as_ref()?.chip_temp.filter(|t| (5.0..125.0).contains(t)).map(|t| t.round() as i64)
    }

    /// A board whose data is bound to its chip: its passphrase container only
    /// leaves it unlocked, it takes no older firmware, and it is never written
    /// over USB download mode by this app.
    pub fn sealed(&self) -> bool {
        match &self.chip_key {
            None => false,
            // 255 is no key block: firmware from 0.1.70 on names it to keep
            // old app versions from writing over its storage.
            Some(k) if k.state.is_empty() || k.state == "absent" => k.block.is_some_and(|b| b != 255),
            Some(_) => true,
        }
    }

    /// What is on the board only leaves it while it is unlocked.
    pub fn leaves_unlocked(&self) -> bool {
        self.item_store || self.sealed()
    }

    pub fn hardened(&self) -> bool {
        self.secure_boot || self.flash_encrypted || self.sealed()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Trigger {
    pub seq: i64,
    pub presses: i64,
    pub hold_ms: i64,
    pub result: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Radio {
    pub supported: bool,
    pub name: String,
    pub features: BTreeMap<String, bool>,
    pub ssid: String,
    /// The network for when that one is not there, or empty. None on firmware
    /// that does not know of a second one.
    pub spare: Option<String>,
    pub on_spare: bool,
    pub wifi_connected: bool,
    pub ip: String,
    pub port: i64,
    pub wifi_active: bool,
    pub ble_active: bool,
    pub ble_connected: bool,
    /// Counters of the board, for the log: advertised, failed to advertise,
    /// connected, failed to connect, lost, why the last was lost, stopped,
    /// packets that had to wait, sessions that ended.
    pub ble_stats: Vec<u32>,
    pub passkey_supported: bool,
    pub rssi: i64,
    pub tx_power: i64,
    pub safe_mode: bool,
    /// Off until the chip has cooled down.
    pub too_warm: bool,
    /// On a charger a click on BOOT changes between Wi-Fi, Bluetooth and off.
    pub button: bool,
    pub clients: Vec<RadioClient>,
}

/// What the radio of a board can do for it. One at a time.
pub const WIFI: &str = "wifiMirror";
pub const BLUETOOTH: &str = "ble";

impl Radio {
    /// Whether this is turned on.
    pub fn on(&self, feature: &str) -> bool {
        self.features.get(feature).copied().unwrap_or_default()
    }

    /// The network it is on.
    pub fn network(&self) -> &str {
        self.spare.as_deref().filter(|_| self.on_spare).unwrap_or(&self.ssid)
    }

    /// Older firmware only has Wi-Fi.
    pub fn has_bluetooth(&self) -> bool {
        self.features.contains_key(BLUETOOTH)
    }

    /// WIFI, BLUETOOTH or nothing.
    pub fn mode(&self) -> &'static str {
        [WIFI, BLUETOOTH].into_iter().find(|f| self.on(f)).unwrap_or_default()
    }

    /// The settings with only this turned on, or with nothing everything off.
    pub fn only(&self, on: &str) -> BTreeMap<String, bool> {
        [WIFI, BLUETOOTH].into_iter().filter(|f| *f == WIFI || self.has_bluetooth()).map(|f| (f.into(), f == on)).collect()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadioClient {
    #[serde(rename = "kid")]
    pub key_id: String,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Storage {
    pub used_entries: i64,
    pub free_entries: i64,
    pub total_entries: i64,
    pub entry_bytes: i64,
    pub partition_bytes: i64,
    pub container_bytes: i64,
    pub max_container_bytes: i64,
    pub max_objects: i64,
    pub max_object_bytes: i64,
    pub objects: i64,
    /// Flash wear: pages taken into use since the storage was made, the page
    /// size and the erases a sector stands.
    pub pages_used: i64,
    pub page_bytes: i64,
    pub erase_cycles: i64,
}

impl Storage {
    /// How many bytes are used, and how many there are.
    pub fn room(&self) -> Option<(i64, i64)> {
        let entry = if self.entry_bytes > 0 { self.entry_bytes } else { 32 };
        let used = self.used_entries * entry;
        let all = used + self.free_entries * entry;
        if all > 0 {
            return Some((used, all));
        }
        (self.max_container_bytes > 0).then_some((self.container_bytes, self.max_container_bytes))
    }

    /// How full the storage is; everything on the board shares it.
    pub fn text(&self) -> String {
        format!("{} of {} KB", (self.used_entries * 32 + 512) / 1024, self.total_entries * 32 / 1024)
    }
}

pub fn supported_chip(chip: &str) -> bool {
    matches!(chip, "ESP32" | "ESP32-C3" | "ESP32-C6" | "ESP32-S3")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinStatus {
    pub verified: bool,
    pub not_initialized: bool,
    pub text: &'static str,
}

impl PinStatus {
    pub fn from(st: Option<&Status>) -> PinStatus {
        let (verified, not_initialized, text) = match st {
            None => (false, false, "Not responding"),
            Some(s) if !s.storage_ready => (false, true, "Vault storage not initialized"),
            Some(s) if !s.initialized => (false, true, "Passphrase not set"),
            Some(s) if s.unlocked => (true, false, "Unlocked"),
            Some(_) => (false, false, "Locked"),
        };
        PinStatus { verified, not_initialized, text }
    }
}

/// How often something on the board was used, when last (Unix seconds, 0 when
/// the board had no clock yet) and over which connection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Usage {
    pub uses: i64,
    pub last_used: i64,
    pub last_via: String,
}

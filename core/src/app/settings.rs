//! What this computer remembers.

use super::*;
use crate::board::{Pairing, SshKeyRecord};
use crate::slots::SyncState;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub stay_unlocked: bool,
    pub no_browser_extension: bool,
    /// The extensions that the user allowed to use this app, see webext::ORIGINS.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub browsers: Vec<String>,
    pub confirm_sign: bool,
    pub agent_autostart: bool,
    pub auto_connect: bool,
    #[serde(rename = "activeVaultDevice")]
    pub active: String,

    pub lock_on_remove: bool,
    pub open_after_unlock: bool,
    pub notify_on_connect: bool,
    pub run_in_background: bool,
    /// On by default, so an espvault gets its clock, and slots type, without
    /// opening the app.
    pub no_start_at_login: bool,
    pub no_quick_unlock: bool,
    pub no_auto_update: bool,
    pub no_file_menu: bool,
    /// "nl" and so on, or nothing for that of the computer.
    pub language: String,

    /// Locking when nobody is there; 0 minutes is never.
    pub lock_on_screen_lock: bool,
    pub lock_on_sleep: bool,
    pub lock_after_minutes: i64,

    pub mirror: MirrorConfig,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ssh_keys: BTreeMap<String, Vec<SshKeyRecord>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub wireless: BTreeMap<String, WirelessPairing>,
    /// Boards that are somewhere else can call this computer, see tailnet.rs.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub tailnet: bool,

    /// When each espvault (by its ID) was last saved to a backup file.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub backups: BTreeMap<String, String>,
    pub auto_backup: bool,
    pub backup_folder: String,
    pub backup_keep: i64,
    /// The server that gets the daily backups too, with its name for while the
    /// espvault is locked.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backup_server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub backup_server_name: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub server_backups: BTreeMap<String, ServerBackup>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            stay_unlocked: false,
            no_browser_extension: false,
            browsers: Vec::new(),
            confirm_sign: false,
            agent_autostart: false,
            auto_connect: true,
            active: String::new(),
            lock_on_remove: true,
            open_after_unlock: true,
            notify_on_connect: true,
            run_in_background: true,
            no_start_at_login: false,
            no_quick_unlock: false,
            no_auto_update: false,
            no_file_menu: false,
            language: String::new(),
            lock_on_screen_lock: false,
            lock_on_sleep: false,
            lock_after_minutes: 0,
            mirror: MirrorConfig::default(),
            ssh_keys: BTreeMap::new(),
            wireless: BTreeMap::new(),
            tailnet: false,
            backups: BTreeMap::new(),
            auto_backup: false,
            backup_folder: String::new(),
            backup_keep: 0,
            backup_server: String::new(),
            backup_server_name: String::new(),
            server_backups: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WirelessPairing {
    #[serde(flatten)]
    pub pairing: Pairing,
    pub chip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_ip: String,
    pub wifi: bool,
    /// It uses Bluetooth instead of Wi-Fi.
    pub ble: bool,
    /// Its button changes that, and nobody tells it here.
    #[serde(skip_serializing_if = "crate::util::no")]
    pub switches: bool,
}

/// Two boards that are kept the same.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MirrorConfig {
    pub main: String,
    pub backup: String,
    pub rev: u32,
    pub passkey_rev: u32,
    pub hash: String,
    pub passkeys_pending: bool,
    pub passkey_from: String,
    pub last_sync: String,
    /// The codes and passwords, which are not in the container.
    pub slots: SyncState,
    /// A sync by itself would have removed what only one board holds; it waits
    /// for the user to choose which board to keep.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub conflict: String,
}

impl MirrorConfig {
    pub fn on(&self) -> bool {
        !self.main.is_empty() && !self.backup.is_empty()
    }
}

/// The last backup of an espvault on the server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerBackup {
    pub server: String,
    pub file: String,
    /// When the backup itself was made.
    pub made: i64,
    pub at: String,
}

impl Settings {
    pub fn load() -> Settings {
        let dir = crate::config::dir();
        let old = dir.with_file_name("PicoHSM Manager");
        [dir, &old]
            .iter()
            .find_map(|d| std::fs::read(d.join("settings.json")).ok())
            .map(|b| Settings::read(&b))
            .unwrap_or_default()
    }

    /// One part that cannot be read does not take the others along, such as
    /// when the boards lock.
    fn read(b: &[u8]) -> Settings {
        use serde_json::{Map, Value};
        if let Ok(s) = crate::util::from_json(b) {
            return s;
        }
        let Ok(all) = crate::util::from_json::<Map<String, Value>>(b) else { return Settings::default() };
        let mut good = Map::new();
        for (k, v) in all {
            good.insert(k.clone(), v);
            if Settings::deserialize(&Value::Object(good.clone())).is_err() {
                good.remove(&k);
            }
        }
        serde_json::from_value(Value::Object(good)).unwrap_or_default()
    }
}

impl App {
    pub fn settings(&self) -> Settings {
        self.settings.lock().clone()
    }

    /// The app runs as well. It has the settings, the mirror and the daily
    /// backups, so a terminal leaves those alone for as long.
    pub fn step_aside(&self, on: bool) {
        if self.aside.swap(on, SeqCst) && !on {
            *self.settings.lock() = Settings::load();
        }
    }

    pub fn aside(&self) -> bool {
        self.aside.load(SeqCst)
    }

    /// Changes what is remembered, and keeps it.
    pub fn change(&self, f: impl FnOnce(&mut Settings)) -> Result<()> {
        let _one = self.settings_file.lock();
        if self.aside() {
            f(&mut self.settings.lock());
            return Ok(());
        }
        let data = {
            let mut s = self.settings.lock();
            f(&mut s);
            serde_json::to_vec_pretty(&*s)?
        };
        crate::util::write_file(&crate::config::dir().join("settings.json"), &data)
    }

    /// As change, for what works also when it is not kept.
    pub(super) fn remember(&self, f: impl FnOnce(&mut Settings)) {
        if let Err(e) = self.change(f) {
            say!(self, "error", "Could not save the settings: {e:#}");
        }
    }

    /// Changes what the user set on a page.
    pub fn set(&self, f: impl FnOnce(&mut Settings)) -> Result<()> {
        self.change(f)?;
        let s = self.settings();
        if s.no_quick_unlock {
            let _ = crate::quick_unlock::forget_all();
        }
        if !self.web {
            crate::i18n::choose(&s.language);
        }
        self.settle_system();
        Ok(())
    }
}

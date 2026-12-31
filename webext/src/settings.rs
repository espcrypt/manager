//! What somebody chose, kept in the browser.

use crate::api;
use anyhow::Result;
use espcrypt_shared::air::Pairing;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// "auto", "manager" (only with the app) or "direct" (never with it).
    pub mode: String,
    /// Without the app: "wifi" or "usb".
    pub link: String,
    pub host: String,
    pub pairing: Option<Pairing>,
    /// How many minutes what was read stays in memory, without the app.
    pub auto_lock: u32,
    /// Show the logins under a field.
    pub menu: bool,
    /// Offer to save a login that was typed, but not on the sites in never.
    pub ask: bool,
    pub never: Vec<String>,
    /// Make and use passkeys on the espvault when a website asks for one.
    pub passkeys: bool,
    /// Before 0.2.1 the panel offered "directly" whenever the app could not be
    /// found, and it could never be found on Windows. The app goes first again.
    pub app_first: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            mode: "auto".into(),
            link: "wifi".into(),
            host: String::new(),
            pairing: None,
            auto_lock: 5,
            menu: true,
            ask: true,
            never: Vec::new(),
            passkeys: true,
            app_first: false,
        }
    }
}

impl Settings {
    pub async fn read() -> Settings {
        let mut s: Settings = api::lenient(api::kept("local", "settings").await);
        if !s.app_first && s.mode == "direct" {
            s.mode = "auto".into();
        }
        s.app_first = true;
        s
    }

    /// Changes something in what is there now.
    pub async fn change(f: impl FnOnce(&mut Settings)) -> Result<Settings> {
        let mut s = Settings::read().await;
        f(&mut s);
        api::keep("local", "settings", json!(s)).await?;
        Ok(s)
    }

    /// The part that the connection is made with.
    pub fn connection(&self) -> Settings {
        Settings { menu: true, ask: true, never: Vec::new(), passkeys: true, ..self.clone() }
    }
}

//! What the background tells its pages.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How it is with the espvault.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct State {
    /// "manager": by the app. "direct": without it.
    pub mode: String,
    /// "unlocked", "locked", "setup", "offline" or "approval".
    pub state: String,
    pub name: String,
    pub version: String,
    pub via: String,
    pub error: String,
    pub board: String,
    /// What the app unlocks it with, without typing. None: it does not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quick: Option<String>,
    /// The version of the app.
    pub app: String,
    pub passkeys: String,
    pub passkey_rev: Value,
    pub screen: bool,
    pub others: Vec<Other>,
    /// A question is open in the app.
    pub asking: bool,
    /// A new version of the extension waits.
    pub update: bool,
    pub extension: Extension,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Other {
    pub id: String,
    pub name: String,
    pub via: String,
    pub open: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extension {
    pub old: bool,
}

impl State {
    pub fn offline(mode: &str, error: String) -> State {
        State { mode: mode.into(), state: "offline".into(), error, ..Default::default() }
    }

    pub fn open(&self) -> bool {
        self.state == "unlocked"
    }

    pub fn locked(&self) -> bool {
        matches!(self.state.as_str(), "locked" | "approval")
    }

    /// Whether the app opens the espvault by itself: with Windows Hello or Touch
    /// ID, or after its own question. An app of before 0.0.155 always does.
    /// Otherwise somebody types the passphrase in the panel.
    pub fn by_app(&self) -> bool {
        self.mode == "manager" && (self.state == "approval" || self.quick.as_deref() != Some(""))
    }

    /// Whether a page can stay as it is.
    pub fn same(&self, o: &State) -> bool {
        let shown = |s: &State| State { version: String::new(), passkeys: String::new(), passkey_rev: Value::Null, screen: false, extension: Extension::default(), ..s.clone() };
        shown(self) == shown(o)
    }

    pub fn from(v: Value) -> State {
        crate::api::lenient(v)
    }
}

/// An account without its secrets.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct View {
    pub id: i64,
    pub title: String,
    pub username: String,
    pub email: String,
    pub folder: String,
    pub urls: Vec<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_notes: bool,
    pub fields: usize,
    pub updated: i64,
    #[serde(skip_serializing)]
    pub code: String,
    #[serde(skip_serializing)]
    pub remaining: i64,
    #[serde(skip_serializing)]
    pub period: i64,
}

impl View {
    /// Who signs in.
    pub fn who(&self) -> &str {
        if self.username.is_empty() { &self.email } else { &self.username }
    }

    pub fn found(&self, query: &str) -> bool {
        format!("{} {} {} {} {}", self.title, self.username, self.email, self.folder, self.urls.join(" ")).to_lowercase().contains(query)
    }

    pub fn is(&self, name: &str) -> bool {
        [&self.username, &self.email].iter().any(|v| !v.is_empty() && v.to_lowercase() == name)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Code {
    pub id: i64,
    pub code: String,
    pub remaining: i64,
    pub period: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Made {
    pub password: String,
    /// "chip" or "browser".
    pub source: String,
}

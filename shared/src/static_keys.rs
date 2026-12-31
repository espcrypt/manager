//! The rules of the static keys (API keys, tokens) of an espvault.

use crate::{FILES_APP, SEND_APP, SERVER_APP, slots};
use anyhow::{Result, bail};

pub const APP: &str = "APIKEY";
pub const MAX_VALUE: usize = 4096;

/// Tells keyfiles apart from the other data objects in the vault.
pub fn is_keyfile(app: &str) -> bool {
    ![APP, slots::APP, SERVER_APP, FILES_APP, SEND_APP].contains(&app)
}

/// Checks a new key; an empty name gets "Key N". Gives the name to use.
pub fn check_new(label: &str, value: &str, taken: &[&str]) -> Result<String> {
    let label = label.trim();
    if value.is_empty() || value.len() > MAX_VALUE {
        bail!("the value must contain 1 to {MAX_VALUE} characters");
    }
    if label.len() > 64 {
        bail!("the name can contain at most 64 characters");
    }
    if label.is_empty() {
        let free = (taken.len() + 1..).map(|n| format!("Key {n}")).find(|n| !taken.contains(&n.as_str()));
        return Ok(free.unwrap_or_default());
    }
    Ok(label.into())
}

//! What a board says about its passkeys.

use crate::board::{Storage, Usage};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Status {
    pub firmware: String,
    pub version: String,
    pub chip: String,
    pub device_id: String,
    pub ready: bool,
    pub pin_set: bool,
    pub pin_retries: i64,
    pub credentials: i64,
    pub max_credentials: i64,
    pub touch: String,
    pub rgb_led: bool,
    pub rename: bool,
    pub usage: bool,
    pub extensions: Vec<String>,
    pub credential_bytes: i64,
    pub storage: Storage,
    /// Passkeys together with a vault on one board.
    pub combined: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Credential {
    pub id: String,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
    pub created: i64,
    /// credProtect: 1 none, 2 not found without the PIN unless the site names
    /// it, 3 only with the PIN.
    pub protect: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

//! How a question to a board and its answer look.

use crate::errors::Known;
use crate::util::drop_nulls;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[derive(Default, Serialize)]
pub struct Request<'a> {
    pub id: u64,
    pub command: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub pin: &'a str,
    #[serde(rename = "newPin", skip_serializing_if = "str::is_empty")]
    pub new_pin: &'a str,
    #[serde(rename = "objectId", skip_serializing_if = "crate::util::zero")]
    pub object: i64,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub label: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub app: &'a str,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub private: bool,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub size: i64,
    /// How long firmware is when it was packed for the way to the board.
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub whole: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub rev: i64,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub time: i64,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub peek: bool,
}

pub fn req(command: &str) -> Request<'_> {
    Request { command, ..Default::default() }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Response {
    pub id: u64,
    pub ok: bool,
    pub error: Option<String>,
    pub result: Value,
}

/// What the board itself said when it did not do something.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct Refusal(pub String);

/// How long a command can take; what it is about counts for the memory card.
pub fn patience(q: &Request) -> Duration {
    match (q.command, q.label) {
        // Only a few sectors: a drive of this computer waits for it.
        ("card", "get" | "put" | "read" | "write" | "look") => secs(15),
        // All that is in a folder.
        ("card", "delete" | "move") => secs(180),
        _ => reply_timeout(q.command),
    }
}

pub fn reply_timeout(command: &str) -> Duration {
    match command {
        "status" => secs(3),
        "passkey_reset" | "radio_pair" | "radio_set" => secs(40),
        // A BOOT press, then re-encrypting with the new passphrase.
        "passphrase_mode" => secs(180),
        // The wait after wrong tries, a yes on the board, and three keys.
        "wipe_code" => secs(180),
        // Waits up to 30 s for a BOOT press, then burns or writes.
        "chip_key_burn" | "secure_boot_end" | "danger_confirm" | "rsa_export" | "confirm_mode" | "factory_reset" | "tailnet" => secs(90),
        "unlock" | "setup_pin" => secs(95),
        // With a wipe code that is made again too.
        "change_pin" => secs(150),
        // A 4096-bit key can take a few minutes on the slower chips.
        "rsa_generate" => secs(360),
        _ => secs(45),
    }
}

/// None while the line is not the answer to this request.
pub fn match_response(line: &[u8], id: u64) -> Option<Result<Value>> {
    let mut r: Response = serde_json::from_slice(line).ok()?;
    if r.id != id {
        return None;
    }
    if r.ok {
        drop_nulls(&mut r.result);
        return Some(Ok(r.result));
    }
    Some(Err(match r.error.as_deref().unwrap_or("") {
        "" => anyhow!("device rejected the command"),
        "locked" => anyhow!("VAULT_LOCKED: unlock your espvault with its PIN"),
        e => anyhow!(Refusal(e.into())),
    }))
}

pub fn unknown_command(e: &anyhow::Error) -> bool {
    crate::errors::says(e, "unknown command")
}

/// An error of firmware that does not know a command, in words.
pub fn or_unknown(e: anyhow::Error, known: Known) -> anyhow::Error {
    if unknown_command(&e) { known.into() } else { e }
}

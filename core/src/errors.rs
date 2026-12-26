//! The errors that other code looks for. All others are only text.

use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    #[error("the board does not know this app (pair it again over USB)")]
    UnknownClient,
    #[error("the board failed authentication; it is not the paired board")]
    BadHandshake,
    #[error("the board restarted before confirming the update")]
    NoUpdateReply,
    #[error("this firmware keeps slots in the passphrase vault")]
    NoSlotStore,
    #[error("update the firmware of this espvault to keep passwords on it")]
    NoPasswordStore,
    #[error("this key file is protected with a passphrase")]
    PassphraseNeeded,
}

/// The whole error in one line, as people see it.
pub fn text(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

pub fn is(e: &anyhow::Error, what: Known) -> bool {
    e.chain().any(|c| c.downcast_ref::<Known>() == Some(&what))
}

pub fn says(e: &anyhow::Error, part: &str) -> bool {
    text(e).contains(part)
}

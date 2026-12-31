//! The memory card of a board with a screen.

use super::{Refusal, Request, req};
use crate::errors::text;
use crate::util::b64;
use anyhow::{Result, bail};
use thiserror::Error;

/// The most that goes over in one go; a board has little memory.
pub const PIECE: usize = 4096;
/// The largest file that fits on such a card.
pub const LARGEST: u64 = u32::MAX as u64;

/// Why the board did not do it.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CardError {
    #[error("VAULT_LOCKED: unlock your espvault with its passphrase")]
    Locked,
    #[error("there is no SD card in the espvault")]
    NoCard,
    #[error("the espvault cannot read this SD card: it needs FAT32")]
    Unreadable,
    #[error("something with this name is there already")]
    Exists,
    #[error("the SD card is full")]
    Full,
    #[error("the espvault has too little memory free now; try again")]
    Memory,
    #[error("this name or file cannot be used on the SD card")]
    NotUsable,
    #[error("this file on the SD card is not whole, or something else changed it")]
    Damaged,
    #[error("another computer has this vault open; close it there, or wait a minute")]
    InUse,
    #[error("the espvault could not do this on its SD card")]
    Other,
    #[error("update the firmware of this espvault to use its SD card from here")]
    Unknown,
}

/// The errors of the board, as it says them.
pub const SAID: [(&str, CardError); 11] = [
    ("the vault is locked", CardError::Locked),
    ("there is no memory card in the board", CardError::NoCard),
    ("the board cannot read this memory card: it needs FAT32", CardError::Unreadable),
    ("something with this name is on the card already", CardError::Exists),
    ("the memory card is full", CardError::Full),
    ("not enough free memory; try again", CardError::Memory),
    ("this name or file cannot be used on the card", CardError::NotUsable),
    ("this file on the card is not whole", CardError::Damaged),
    ("another computer uses this file", CardError::InUse),
    ("this did not work on the memory card", CardError::Other),
    ("unknown command", CardError::Unknown),
];

/// What the board said, when it was the board that did not do it.
pub fn said(e: anyhow::Error) -> anyhow::Error {
    let Some(Refusal(text)) = e.downcast_ref::<Refusal>() else {
        return if text(&e).starts_with("VAULT_LOCKED") { CardError::Locked.into() } else { e };
    };
    SAID.iter().find(|(own, _)| own == text).map_or(e, |(_, what)| (*what).into())
}

/// The board answered, and did not do it. Anything else is the connection.
pub fn card_refused(e: &anyhow::Error) -> bool {
    e.is::<CardError>() || e.is::<Refusal>()
}

/// Something on the card.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardFile {
    pub name: String,
    pub folder: bool,
    pub size: u64,
    /// In seconds since 1970.
    pub changed: i64,
}

pub type Row = (String, i64, i64);

pub fn row((name, size, changed): Row) -> CardFile {
    CardFile { name, folder: size < 0, size: size.max(0) as u64, changed }
}

/// In bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CardSpace {
    pub free: i64,
    pub total: i64,
}

pub fn about<'a>(what: &'a str, path: &'a str) -> Request<'a> {
    Request { label: what, app: path, ..req("card") }
}

pub fn at(offset: u64) -> Result<Option<usize>> {
    if offset > LARGEST { bail!("a file on an SD card can be 4 GB at most") } else { Ok(Some(offset as usize)) }
}

pub fn pieces<'a>(what: &'a str, path: &'a str, from: u64, bytes: &[u8]) -> Result<Vec<Request<'a>>> {
    at(from + bytes.len() as u64)?;
    if bytes.is_empty() {
        return Ok(vec![Request { offset: Some(from as usize), ..about(what, path) }]);
    }
    let one = |(i, part): (usize, &[u8])| Request { offset: Some(from as usize + i * PIECE), data: b64(part), ..about(what, path) };
    Ok(bytes.chunks(PIECE).enumerate().map(one).collect())
}

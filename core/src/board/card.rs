//! The memory card of a board with a screen: the files on it, and one of them as
//! a disk. The board does this only while it is open.

use super::*;
use crate::util::{b64, unb64};
use thiserror::Error;
use zeroize::Zeroizing;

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
const SAID: [(&str, CardError); 11] = [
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
fn said(e: anyhow::Error) -> anyhow::Error {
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

type Row = (String, i64, i64);

fn row((name, size, changed): Row) -> CardFile {
    CardFile { name, folder: size < 0, size: size.max(0) as u64, changed }
}

/// In bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CardSpace {
    pub free: i64,
    pub total: i64,
}

fn about<'a>(what: &'a str, path: &'a str) -> Request<'a> {
    Request { label: what, app: path, ..req("card") }
}

fn at(offset: u64) -> Result<Option<usize>> {
    if offset > LARGEST { bail!("a file on an SD card can be 4 GB at most") } else { Ok(Some(offset as usize)) }
}

fn pieces<'a>(what: &'a str, path: &'a str, from: u64, bytes: &[u8]) -> Result<Vec<Request<'a>>> {
    at(from + bytes.len() as u64)?;
    if bytes.is_empty() {
        return Ok(vec![Request { offset: Some(from as usize), ..about(what, path) }]);
    }
    let one = |(i, part): (usize, &[u8])| Request { offset: Some(from as usize + i * PIECE), data: b64(part), ..about(what, path) };
    Ok(bytes.chunks(PIECE).enumerate().map(one).collect())
}

impl Device {
    fn card(&self, q: Request) -> Result<Value> {
        self.call(q).map_err(said)
    }

    /// How much is free on the card. Also what tells whether there is one.
    pub fn card_space(&self) -> Result<CardSpace> {
        let v = self.card(about("space", ""))?;
        let bytes = |name: &str| v[name].as_i64().unwrap_or_default() << 20;
        Ok(CardSpace { free: bytes("free"), total: bytes("total") })
    }

    /// All that is in a folder.
    pub fn card_list(&self, folder: &str) -> Result<Vec<CardFile>> {
        /// As the folder has them, and the number to go on with.
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Page {
            rows: Vec<Row>,
            next: usize,
        }
        let (mut out, mut from) = (Vec::new(), 0);
        loop {
            let page: Page = serde_json::from_value(self.card(Request { offset: Some(from), ..about("list", folder) })?)?;
            out.extend(page.rows.into_iter().map(row));
            if page.next <= from {
                return Ok(out);
            }
            from = page.next;
        }
    }

    pub fn card_look(&self, path: &str) -> Result<Option<CardFile>> {
        let v = self.card(about("look", path))?;
        Ok(if v.is_null() { None } else { Some(row(serde_json::from_value(v)?)) })
    }

    /// Puts pieces at the end of a file, which is `from` long now; at 0 it is
    /// made. When one goes wrong, what came before it is there.
    pub fn card_add(&self, path: &str, from: u64, bytes: &[u8]) -> Result<()> {
        self.card_many(pieces("write", path, from, bytes)?).map(drop)
    }

    fn card_many(&self, all: Vec<Request>) -> Result<Vec<Value>> {
        self.call_many(all).into_iter().collect::<Result<_>>().map_err(said)
    }

    /// Makes a file longer, for about a second. What is in the new part is not
    /// said. Gives how long it is now.
    pub fn card_grow(&self, path: &str, from: u64, to: u64) -> Result<u64> {
        let q = Request { offset: at(from)?, size: at(to)?.unwrap_or_default() as i64, ..about("grow", path) };
        Ok(self.card(q)?["size"].as_u64().unwrap_or(from))
    }

    /// Whole sectors of a file. After the end of a file comes what is left of
    /// its last sector.
    pub fn card_get(&self, path: &str, from: u64, size: usize) -> Result<Zeroizing<Vec<u8>>> {
        let mut all = Vec::new();
        for start in (0..size).step_by(PIECE) {
            all.push(Request { offset: at(from + start as u64)?, size: (size - start).min(PIECE) as i64, ..about("get", path) });
        }
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        for v in self.card_many(all)? {
            out.extend_from_slice(&Zeroizing::new(unb64(v.as_str().unwrap_or_default())?));
        }
        if out.len() != size {
            bail!("the espvault sent another part of its SD card");
        }
        Ok(out)
    }

    pub fn card_put(&self, path: &str, from: u64, bytes: &[u8]) -> Result<()> {
        self.card_many(pieces("put", path, from, bytes)?).map(drop)
    }

    /// Finds a vault that is used as a disk; its path ends in a ? and its mark.
    /// With a sector for that mark this computer takes it. Gives its size.
    pub fn card_disk(&self, path: &str, sector: &[u8]) -> Result<u64> {
        let v = self.card(Request { data: b64(sector), ..about("disk", path) })?;
        v["size"].as_u64().ok_or_else(|| CardError::Other.into())
    }

    pub fn card_free(&self, path: &str) -> Result<()> {
        self.card(about("free", path)).map(drop)
    }

    pub fn card_folder(&self, path: &str) -> Result<()> {
        self.card(about("folder", path)).map(drop)
    }

    pub fn card_rename(&self, path: &str, name: &str) -> Result<()> {
        self.card(Request { data: name.into(), ..about("rename", path) }).map(drop)
    }

    /// To another folder, with the name it has.
    pub fn card_move(&self, path: &str, folder: &str) -> Result<()> {
        self.card(Request { data: folder.into(), ..about("move", path) }).map(drop)
    }

    /// A folder goes with all that is in it.
    pub fn card_delete(&self, path: &str) -> Result<()> {
        self.card(about("delete", path)).map(drop)
    }
}

//! The memory card of a board with a screen: the files on it, and one of them as
//! a disk. The board does this only while it is open.

use super::*;
use espcrypt_shared::board::card::{PIECE, Row, about, at, pieces, row, said};
use crate::util::{b64, unb64};
use zeroize::Zeroizing;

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

//! What was written in a vault on this computer and is not in its file yet.

use crate::files::{blob, read_part};
use anyhow::{Result, anyhow};
use js_sys::Uint8Array;
use std::collections::BTreeMap;
use std::rc::Rc;
use web_sys::Blob;

/// Pieces that are larger wait in the storage of the browser, which puts them on
/// the disk when there are many. They are encrypted already.
pub const LARGE: usize = 16 << 10;

#[derive(Clone)]
pub enum Data {
    Here(Rc<[u8]>),
    Stored(Blob),
}

#[derive(Clone)]
pub struct Piece {
    pub len: u64,
    /// Where it begins in data.
    skip: u64,
    data: Data,
}

impl Piece {
    /// Keeps what was written.
    pub async fn of(data: Vec<u8>) -> Result<Piece> {
        let len = data.len() as u64;
        let data = if data.len() > LARGE {
            let b = blob(&js_sys::Array::of1(&Uint8Array::from(&data[..])), "")?;
            // The browser only tells that it had no room for it when it is read.
            read_part(&b, len - 1, len).await.map_err(|_| anyhow!("the browser cannot keep this much at once; save first, and add fewer or smaller files at a time"))?;
            Data::Stored(b)
        } else {
            Data::Here(data.into())
        };
        Ok(Piece { len, skip: 0, data })
    }

    pub async fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let (from, to) = (self.skip + from, self.skip + to);
        match &self.data {
            Data::Here(b) => Ok(b[from as usize..to as usize].to_vec()),
            Data::Stored(b) => read_part(b, from, to).await,
        }
    }
}

/// What was written and is not in the file yet, by where that is in the file.
/// No two of them are about the same place.
#[derive(Clone, Default)]
pub struct Over(pub BTreeMap<u64, Piece>);

impl Over {
    pub fn add(&mut self, at: u64, p: Piece) {
        let end = at + p.len;
        let first = self.0.range(..at).next_back().filter(|(a, o)| *a + o.len > at).map_or(at, |(a, _)| *a);
        let old: Vec<u64> = self.0.range(first..end).map(|(a, _)| *a).collect();
        for a in old {
            let Some(o) = self.0.remove(&a) else { continue };
            if a + o.len > end {
                self.0.insert(end, Piece { len: a + o.len - end, skip: o.skip + (end - a), data: o.data.clone() });
            }
            if a < at {
                self.0.insert(a, Piece { len: at - a, ..o });
            }
        }
        self.0.insert(at, p);
    }

    pub fn put_over(&mut self, newer: Over) {
        newer.0.into_iter().for_each(|(at, p)| self.add(at, p));
    }

    pub fn part(&self, from: u64, to: u64) -> Vec<(u64, Piece)> {
        let first = self.0.range(..from).next_back().map_or(from, |(a, _)| *a);
        self.0.range(first..to).filter(|(a, p)| *a + p.len > from).map(|(a, p)| (*a, p.clone())).collect()
    }

    pub fn bytes(&self) -> u64 {
        self.0.values().map(|p| p.len).sum()
    }
}

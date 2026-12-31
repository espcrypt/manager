//! Another key for the data of a vault. Who has seen the old one can read a copy
//! from before for ever, but nothing of what the vault becomes after this. All of
//! the data is written again, to another file; the old one stays as it is.

use espcrypt_shared::veracrypt::{Bare, Disk, Header, ROOM, Secret, bad_header};
use crate::proc::Ctx;
use crate::util::{fill_random, keep_in_memory};
use anyhow::{Result, anyhow, bail};
use espcrypt_ciphers::{UNIT, Xts};
use std::ops::Range;
use zeroize::Zeroizing;

/// How much is done at a time; a whole number of units.
const PART: usize = 4 << 20;
/// What was never written is zeros in pieces of this size.
const HOLE: usize = 4 << 10;

pub struct Fresh {
    from: Xts,
    to: Xts,
    header: Header,
    size: u64,
}

impl Fresh {
    /// disk only has to give its headers.
    pub fn new(disk: &dyn Disk, size: u64, s: &Secret, hash: &str, encryption: &str) -> Result<Fresh> {
        let old = Header::open(disk, size, s, hash, encryption)
            .map_err(|e| if bad_header(&e) && !s.password.is_empty() { anyhow!("could not unlock: wrong password?") } else { e })?;
        if old.hidden() {
            bail!("a hidden vault cannot get another key, because the one around it would be lost");
        }
        if old.bare == Some(Bare::Any) && !s.password.is_empty() {
            // One with a mistake in it would become the password.
            bail!("this vault opens with any password now; give it a new password first");
        }
        let header = old.fresh();
        let (from, to) = (old.cipher()?, header.cipher()?);
        keep_in_memory(from.keys());
        keep_in_memory(to.keys());
        Ok(Fresh { from, to, header, size })
    }

    /// Which part of a piece of the file is data. The rest is about the headers.
    fn data(&self, at: u64, len: usize) -> Range<usize> {
        let (start, end) = (self.header.start(), self.header.start() + self.header.size());
        let within = |x: u64| x.clamp(at, at + len as u64) - at;
        within(start) as usize..within(end) as usize
    }

    /// Makes of a piece of the old file what it is in the new one. Pieces begin
    /// and end at a unit. What was never written stays that way.
    pub fn turn(&self, at: u64, b: &mut [u8]) {
        assert!(at.is_multiple_of(UNIT as u64) && b.len().is_multiple_of(UNIT), "only whole units");
        let data = self.data(at, b.len());
        fill_random(&mut b[..data.start]);
        fill_random(&mut b[data.end..]);
        let first = at + data.start as u64;
        let b = &mut b[data];
        let empty = |b: &[u8]| b.iter().all(|x| *x == 0);
        let mut from = 0;
        while from < b.len() {
            let next = |from: usize| (from + HOLE).min(b.len());
            let hole = empty(&b[from..next(from)]);
            let mut to = next(from);
            while to < b.len() && empty(&b[to..next(to)]) == hole {
                to = next(to);
            }
            if !hole {
                let unit = (first + from as u64) / UNIT as u64;
                self.from.decrypt(unit, &mut b[from..to]);
                self.to.encrypt(unit, &mut b[from..to]);
            }
            from = to;
        }
    }

    /// Makes s what opens the new file, when everything else is in it.
    pub fn finish(&self, disk: &dyn Disk, s: &Secret) -> Result<()> {
        self.header.write(disk, self.size, s)
    }

    /// Fills to, an empty file of the same size, and reads all of it back. told
    /// hears whether it is checking by now, and how much is done.
    pub fn copy(&self, ctx: &Ctx, from: &dyn Disk, to: &dyn Disk, s: &Secret, mut told: impl FnMut(bool, u64)) -> Result<()> {
        let (mut b, mut back) = (Zeroizing::new(vec![0; PART]), vec![0; PART]);
        for check in [false, true] {
            let mut at = 0;
            while at < self.size {
                ctx.check()?;
                let n = (self.size - at).min(PART as u64) as usize;
                let b = &mut b[..n];
                from.read_at(b, at)?;
                self.turn(at, b);
                if !check {
                    // Otherwise a file that leaves out what is empty takes all of its room.
                    if b.iter().any(|x| *x != 0) {
                        to.write_at(b, at)?;
                    }
                } else {
                    let (back, data) = (&mut back[..n], self.data(at, n));
                    to.read_at(back, at)?;
                    if b[data.clone()] != back[data] {
                        bail!("the copy is not the same");
                    }
                }
                at += n as u64;
                told(check, at);
            }
            to.flush()?;
        }
        self.finish(to, s)
    }
}

const _: () = assert!(ROOM.is_multiple_of(UNIT as u64) && PART.is_multiple_of(HOLE) && HOLE.is_multiple_of(UNIT));

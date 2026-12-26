//! Windows wants to see a disk with partitions, and a vault has none. This adds
//! what belongs before and after it; those parts are only in memory.

use crate::veracrypt::{Disk, crc};
use anyhow::{Result, bail};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const BLOCK: usize = 512;
/// Room at each end.
const END: u64 = 1 << 20;
const ENTRIES: usize = 128 * 128;
/// "Basic data".
const KIND: [u8; 16] = [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7];
const NO_LETTER: u64 = 1 << 63;
const READ_ONLY: u64 = 1 << 60;

pub struct Framed {
    inside: Arc<dyn Disk>,
    len: u64,
    ends: [Mutex<Vec<u8>>; 2],
}

fn number(id: &[u8], part: &[u8]) -> [u8; 16] {
    let mut n: [u8; 16] = Sha256::new().chain_update(part).chain_update(id).finalize()[..16].try_into().expect("16 bytes");
    // What says that it is a random number.
    (n[7], n[8]) = (n[7] & 0x0f | 0x40, n[8] & 0x3f | 0x80);
    n
}

impl Framed {
    /// inside is len bytes. The same id gives the same disk for Windows, so it
    /// does not remember a new one for every time that a vault is opened.
    pub fn new(inside: Arc<dyn Disk>, len: u64, id: &[u8], read_only: bool) -> Framed {
        let last = (len + 2 * END) / BLOCK as u64 - 1;
        let first = END / BLOCK as u64;
        let mut entries = vec![0u8; ENTRIES];
        let mut entry = Vec::with_capacity(128);
        entry.extend(KIND);
        entry.extend(number(id, b"partition"));
        for n in [first, first + len / BLOCK as u64 - 1, NO_LETTER | if read_only { READ_ONLY } else { 0 }] {
            entry.extend(n.to_le_bytes());
        }
        entries[..entry.len()].copy_from_slice(&entry);

        let table = (ENTRIES / BLOCK) as u64;
        let head = |here: u64, other: u64, entries_at: u64| {
            let mut h = b"EFI PART\0\0\x01\0".to_vec();
            h.extend(92u32.to_le_bytes());
            h.extend([0; 8]);
            for n in [here, other, 2 + table, last - 1 - table] {
                h.extend(n.to_le_bytes());
            }
            h.extend(number(id, b"disk"));
            h.extend(entries_at.to_le_bytes());
            for n in [128, 128, crc(&entries)] {
                h.extend(n.to_le_bytes());
            }
            let sum = crc(&h);
            h[16..20].copy_from_slice(&sum.to_le_bytes());
            h.resize(BLOCK, 0);
            h
        };
        // For programs that only know the old way: all is in use.
        let mut old = vec![0u8; BLOCK];
        old[446..462].copy_from_slice(&[0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0, 0, 0, 0, 0]);
        old[458..462].copy_from_slice(&u32::try_from(last).unwrap_or(u32::MAX).to_le_bytes());
        old[510..].copy_from_slice(&[0x55, 0xAA]);

        let mut front = [&old[..], &head(1, last, 2), &entries].concat();
        front.resize(END as usize, 0);
        let mut back = [&entries[..], &head(last, 1, last - table)].concat();
        back.splice(..0, vec![0; END as usize - back.len()]);
        Framed { inside, len, ends: [front.into(), back.into()] }
    }

    pub fn size(&self) -> u64 {
        self.len + 2 * END
    }

    /// Calls f with each part of a piece of n bytes: which part of the piece, on
    /// which third of the disk, and where there.
    fn each(&self, at: u64, n: usize, mut f: impl FnMut(std::ops::Range<usize>, usize, u64) -> Result<()>) -> Result<()> {
        if at.checked_add(n as u64).is_none_or(|end| end > self.size()) {
            bail!("outside the disk");
        }
        let mut done = 0;
        while done < n {
            let here = at + done as u64;
            let (third, from, to) = match here {
                h if h < END => (0, 0, END),
                h if h < END + self.len => (1, END, END + self.len),
                _ => (2, END + self.len, self.size()),
            };
            let many = (n - done).min((to - here) as usize);
            f(done..done + many, third, here - from)?;
            done += many;
        }
        Ok(())
    }
}

impl Disk for Framed {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()> {
        self.each(at, buf.len(), |part, third, at| {
            let buf = &mut buf[part];
            if third == 1 {
                return self.inside.read_at(buf, at);
            }
            buf.copy_from_slice(&self.ends[third / 2].lock()[at as usize..][..buf.len()]);
            Ok(())
        })
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.each(at, buf.len(), |part, third, at| {
            let buf = &buf[part];
            if third == 1 {
                return self.inside.write_at(buf, at);
            }
            self.ends[third / 2].lock()[at as usize..][..buf.len()].copy_from_slice(buf);
            Ok(())
        })
    }

    fn flush(&self) -> Result<()> {
        self.inside.flush()
    }
}

//! ext2, ext3 and ext4, the file systems of Linux.

use super::look::Look;
use super::{At, MOST, Node, Runs, System, u16_at, u32_at};
use anyhow::{Context, Result, bail};

const ROOT: u64 = 2;
const DAMAGED: &str = "the file system of this vault is damaged";
/// Flags of a file: its data is in extents, or in the place of those.
const EXTENTS: u32 = 0x8_0000;
const INLINE: u32 = 0x1000_0000;
const ENCRYPTED: u32 = 0x800;

pub struct Ext {
    block: u64,
    per_group: u32,
    inode: u64,
    /// Where the descriptions of the groups are, and the size of one.
    groups: u64,
    group: usize,
    count: u32,
}

impl Ext {
    pub fn open(_: &Look, b: &[u8]) -> Result<Ext> {
        let needs = u32_at(b, 96);
        // What is asked of who reads it, and not known here.
        let known = 0x2 | 0x4 | 0x40 | 0x80 | 0x200 | 0x400 | 0x1000 | 0x2000 | 0x4000 | 0x8000 | 0x1_0000 | 0x2_0000;
        if needs & !known != 0 {
            bail!("this vault uses a feature of ext4 that this page does not know; open it in the app");
        }
        let block = 1024u64.checked_shl(u32_at(b, 24)).filter(|b| *b <= 65536).context(DAMAGED)?;
        let inode = if u32_at(b, 76) == 0 { 128 } else { u64::from(u16_at(b, 88)) };
        let group = if needs & 0x80 != 0 { usize::from(u16_at(b, 254)).max(32) } else { 32 };
        let e = Ext { block, per_group: u32_at(b, 40), inode, groups: (u64::from(u32_at(b, 20)) + 1) * block, group, count: u32_at(b, 0) };
        if e.per_group == 0 || !(128..=4096).contains(&inode) || needs & 0x10 != 0 {
            bail!(DAMAGED);
        }
        Ok(e)
    }

    fn inode(&self, l: &Look, n: u64) -> Result<Vec<u8>> {
        if n == 0 || n > u64::from(self.count) {
            bail!(DAMAGED);
        }
        let (group, i) = ((n - 1) / u64::from(self.per_group), (n - 1) % u64::from(self.per_group));
        let g = l.read(self.groups + group * self.group as u64, self.group)?;
        let high = if self.group >= 64 { u64::from(u32_at(&g, 40)) << 32 } else { 0 };
        let table = (u64::from(u32_at(&g, 8)) | high).checked_mul(self.block).context(DAMAGED)?;
        l.read(table + i * self.inode, self.inode as usize)
    }

    fn place(&self, block: u64) -> Result<u64> {
        block.checked_mul(self.block).context(DAMAGED)
    }

    /// The pieces that are in this part of the tree, in order.
    fn extents(&self, l: &Look, b: &[u8], depth: u16, out: &mut Tail) -> Result<()> {
        if u16_at(b, 0) != 0xF30A || u16_at(b, 6) != depth {
            bail!(DAMAGED);
        }
        for i in 0..usize::from(u16_at(b, 2)) {
            let e = b.get(12 + i * 12..24 + i * 12).context(DAMAGED)?;
            if depth > 0 {
                let at = self.place(u64::from(u32_at(e, 4)) | u64::from(u16_at(e, 8)) << 32)?;
                self.extents(l, &l.read(at, self.block as usize)?, depth - 1, out)?;
                continue;
            }
            let (first, n) = (u64::from(u32_at(e, 0)), u64::from(u16_at(e, 4)));
            let at = self.place(u64::from(u32_at(e, 8)) | u64::from(u16_at(e, 6)) << 32)?;
            // Room that was kept but never written counts as zeros.
            let (n, at) = if n > 32768 { (n - 32768, None) } else { (n, Some(at)) };
            out.put(first * self.block, at, n * self.block)?;
        }
        Ok(())
    }

    /// The older way: a list of blocks, and lists of lists.
    fn lists(&self, l: &Look, b: &[u8], left: &mut u64, deep: u32, out: &mut Tail) -> Result<()> {
        for c in b.chunks_exact(4) {
            if *left == 0 {
                return Ok(());
            }
            let n = u64::from(u32_at(c, 0));
            let all = (self.block / 4).pow(deep).min(*left);
            if n == 0 {
                out.runs.add(None, all * self.block);
                *left -= all;
            } else if deep == 0 {
                out.runs.add(Some(self.place(n)?), self.block);
                *left -= 1;
            } else {
                self.lists(l, &l.read(self.place(n)?, self.block as usize)?, left, deep - 1, out)?;
            }
        }
        Ok(())
    }

    fn data(&self, l: &Look, i: &[u8]) -> Result<Runs> {
        let size = u64::from(u32_at(i, 4)) | u64::from(u32_at(i, 108)) << 32;
        let (flags, b) = (u32_at(i, 32), &i[40..100]);
        if flags & ENCRYPTED != 0 {
            bail!("Linux encrypted this file with a key of its own");
        }
        if flags & INLINE != 0 {
            if size > 65536 {
                bail!(DAMAGED);
            }
            let mut all = b.to_vec();
            if size > 60 {
                all.extend(self.rest(i)?);
            }
            all.resize(size as usize, 0);
            return Ok(Runs { size, valid: size, parts: vec![], inline: Some(all) });
        }
        let mut out = Tail { runs: Runs { size, valid: size, ..Default::default() }, end: 0 };
        if flags & EXTENTS != 0 {
            let depth = u16_at(b, 6);
            if depth > 5 {
                bail!(DAMAGED);
            }
            self.extents(l, b, depth, &mut out)?;
            out.put(size.next_multiple_of(self.block).max(out.end), None, 0)?;
        } else {
            let mut left = size.div_ceil(self.block);
            self.lists(l, &b[..48], &mut left, 0, &mut out)?;
            for (deep, at) in [(1, 48), (2, 52), (3, 56)] {
                self.lists(l, &b[at..at + 4], &mut left, deep, &mut out)?;
            }
        }
        Ok(out.runs)
    }

    /// What of a very small file did not fit is behind the inode.
    fn rest<'a>(&self, i: &'a [u8]) -> Result<&'a [u8]> {
        let start = 128 + usize::from(u16_at(i, 128));
        if u32_at(i, start) != 0xEA02_0000 {
            bail!(DAMAGED);
        }
        let first = start + 4;
        let mut at = first;
        while let Some(e) = i.get(at..at + 16).filter(|e| e[..4] != [0; 4]) {
            let n = usize::from(e[0]);
            // Its name is system.data, of which only the last part is written.
            if e[1] == 7 && i.get(at + 16..at + 16 + n) == Some(b"data") {
                let from = first + usize::from(u16_at(e, 2));
                return i.get(from..from + u32_at(e, 8) as usize).context(DAMAGED);
            }
            at += (16 + n).next_multiple_of(4);
        }
        bail!(DAMAGED)
    }
}

/// The pieces so far; what is left out between two of them is zeros.
struct Tail {
    runs: Runs,
    end: u64,
}

impl Tail {
    fn put(&mut self, from: u64, at: Option<u64>, len: u64) -> Result<()> {
        if from < self.end {
            bail!(DAMAGED);
        }
        if from > self.end {
            self.runs.add(None, from - self.end);
        }
        if len > 0 {
            self.runs.add(at, len);
        }
        self.end = from + len;
        Ok(())
    }
}

impl System for Ext {
    fn list(&self, l: &Look, folder: &Node) -> Result<Vec<Node>> {
        let n = if let At::Number(n) = folder.at { n } else { ROOT };
        let i = self.inode(l, n)?;
        let runs = self.data(l, &i)?;
        let mut parts = Vec::new();
        match runs.inline {
            // The first number is that of the folder around it.
            Some(b) => parts.push(b.get(4..).unwrap_or_default().to_vec()),
            None => {
                for (at, len) in runs.parts {
                    let Some(at) = at else { continue };
                    for k in 0..len / self.block {
                        parts.push(l.read(at + k * self.block, self.block as usize)?);
                    }
                }
            }
        }
        let mut out = Vec::new();
        for b in parts {
            let mut at = 0;
            while at + 8 <= b.len() {
                let (n, len, name) = (u64::from(u32_at(&b, at)), usize::from(u16_at(&b, at + 4)), usize::from(b[at + 6]));
                if len < 8 || at + 8 + name > b.len() {
                    break;
                }
                let name = String::from_utf8_lossy(&b[at + 8..at + 8 + name]).into_owned();
                // The checksum of a block looks like a file without a number.
                if n != 0 && !["", ".", "..", "lost+found"].contains(&name.as_str()) {
                    let i = self.inode(l, n)?;
                    let kind = u16_at(&i, 0) & 0xF000;
                    if kind == 0x4000 || kind == 0x8000 {
                        let size = u64::from(u32_at(&i, 4)) | if kind == 0x8000 { u64::from(u32_at(&i, 108)) << 32 } else { 0 };
                        out.push(Node { name, dir: kind == 0x4000, size, modified: i64::from(u32_at(&i, 16) as i32), at: At::Number(n) });
                    }
                }
                if out.len() > MOST {
                    return Ok(out);
                }
                at += len;
            }
        }
        Ok(out)
    }

    fn runs(&self, l: &Look, file: &Node) -> Result<Runs> {
        let At::Number(n) = file.at else { bail!("this is a folder") };
        self.data(l, &self.inode(l, n)?)
    }
}

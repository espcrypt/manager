//! NTFS, the file system of Windows. Every file has a record in one table, with
//! attributes in it: names, and where the data is.

use super::look::Look;
use super::{At, MOST, Node, Runs, System, u16_at, u32_at, u64_at, utf16};
use anyhow::{Context, Result, bail};

const LIST: u32 = 0x20;
const DATA: u32 = 0x80;
const INDEX_ROOT: u32 = 0x90;
const INDEX: u32 = 0xA0;
const BITMAP: u32 = 0xB0;
const ROOT: u64 = 5;
/// The records before this one are of the file system itself.
const OWN: u64 = 16;
const DAMAGED: &str = "the file system of this vault is damaged";

pub struct Ntfs {
    sector: usize,
    cluster: u64,
    record: usize,
    /// Where the table of all files is.
    table: Runs,
}

/// One attribute, or a part of one: a long one is spread over records.
struct Attribute {
    kind: u32,
    name: String,
    flags: u16,
    body: Body,
}

enum Body {
    Here(Vec<u8>),
    There { first: u64, size: u64, valid: u64, runs: Vec<(Option<u64>, u64)> },
}

/// Half a kilobyte at a time, the last two bytes are elsewhere: whoever reads
/// them back sees whether all of it was written.
fn mend(b: &mut [u8], sector: usize) -> Result<()> {
    let (at, n) = (usize::from(u16_at(b, 4)), usize::from(u16_at(b, 6)));
    if n == 0 || at + n * 2 > b.len() || (n - 1) * sector > b.len() {
        bail!(DAMAGED);
    }
    let mark = [b[at], b[at + 1]];
    for i in 1..n {
        let end = i * sector - 2;
        if b[end..end + 2] != mark {
            bail!(DAMAGED);
        }
        b.copy_within(at + i * 2..at + i * 2 + 2, end);
    }
    Ok(())
}

/// A row of lengths and distances, each with as many bytes as it needs.
fn runs(b: &[u8], cluster: u64) -> Result<Vec<(Option<u64>, u64)>> {
    let (mut out, mut i, mut at) = (Vec::new(), 0, 0i64);
    while let Some(head) = b.get(i).filter(|h| **h != 0) {
        let (n, o) = (usize::from(head & 15), usize::from(head >> 4));
        let all = b.get(i + 1..i + 1 + n + o).filter(|_| (1..=8).contains(&n) && o <= 8).context(DAMAGED)?;
        let number = |b: &[u8], sign: bool| {
            let fill = if sign && b.last().is_some_and(|l| l & 0x80 != 0) { 0xFF } else { 0 };
            let mut w = [fill; 8];
            w[..b.len()].copy_from_slice(b);
            i64::from_le_bytes(w)
        };
        let len = u64::try_from(number(&all[..n], false)).ok().and_then(|l| l.checked_mul(cluster)).context(DAMAGED)?;
        if o == 0 {
            out.push((None, len));
        } else {
            at = at.checked_add(number(&all[n..], true)).filter(|a| *a >= 0).context(DAMAGED)?;
            out.push((Some((at as u64).checked_mul(cluster).context(DAMAGED)?), len));
        }
        i += 1 + n + o;
    }
    Ok(out)
}

/// Ticks of a tenth of a microsecond since 1601.
fn time(t: u64) -> i64 {
    if t == 0 { 0 } else { (t / 10_000_000) as i64 - 11_644_473_600 }
}

impl Ntfs {
    pub fn open(l: &Look, b: &[u8]) -> Result<Ntfs> {
        let sector = usize::from(u16_at(b, 11));
        let per = if b[13] > 128 { 1u64 << (256 - u32::from(b[13])).min(12) } else { u64::from(b[13]) };
        let cluster = sector as u64 * per;
        let size = b[64] as i8;
        let record = if size > 0 { size as usize * cluster as usize } else { 1 << (-i32::from(size)).clamp(0, 16) };
        if ![512, 1024, 2048, 4096].contains(&sector) || !cluster.is_power_of_two() || !(512..=65536).contains(&record) {
            bail!(DAMAGED);
        }
        let at = u64_at(b, 48).checked_mul(cluster).context(DAMAGED)?;
        // The first record is about the table itself.
        let first = Runs { size: record as u64, valid: record as u64, parts: vec![(Some(at), record as u64)], inline: None };
        let mut out = Ntfs { sector, cluster, record, table: first };
        out.table = out.whole(&out.all(l, 0)?, DATA, "")?.context(DAMAGED)?;
        Ok(out)
    }

    /// Reads a part of something that is in pieces on the disk.
    fn read(&self, l: &Look, r: &Runs, from: u64, len: usize) -> Result<Vec<u8>> {
        if let Some(b) = &r.inline {
            return Ok(b.get(from as usize..from as usize + len).context(DAMAGED)?.to_vec());
        }
        let (mut out, mut start, end) = (Vec::with_capacity(len), 0, from + len as u64);
        for (at, n) in &r.parts {
            let (a, b) = (from.max(start), end.min(start + n));
            if a < b {
                match at {
                    Some(at) => out.extend(l.read(at + a - start, (b - a) as usize)?),
                    None => out.resize(out.len() + (b - a) as usize, 0),
                }
            }
            start += n;
        }
        if out.len() != len {
            bail!(DAMAGED);
        }
        Ok(out)
    }

    fn record(&self, l: &Look, n: u64) -> Result<Vec<u8>> {
        let mut b = self.read(l, &self.table, n * self.record as u64, self.record)?;
        if !b.starts_with(b"FILE") {
            bail!("it is no longer there");
        }
        mend(&mut b, self.sector)?;
        Ok(b)
    }

    fn attributes(&self, b: &[u8]) -> Result<Vec<Attribute>> {
        let (mut out, mut at) = (Vec::new(), usize::from(u16_at(b, 20)));
        loop {
            let (kind, len) = (u32_at(b, at), u32_at(b, at + 4) as usize);
            if kind == u32::MAX || kind == 0 {
                return Ok(out);
            }
            let a = b.get(at..at + len).filter(|_| len >= 24).context(DAMAGED)?;
            let (n, name) = (usize::from(a[9]) * 2, usize::from(u16_at(a, 10)));
            let body = if a[8] == 0 {
                let from = usize::from(u16_at(a, 20));
                Body::Here(a.get(from..from + u32_at(a, 16) as usize).context(DAMAGED)?.to_vec())
            } else {
                let from = a.get(usize::from(u16_at(a, 32))..).context(DAMAGED)?;
                Body::There { first: u64_at(a, 16), size: u64_at(a, 48), valid: u64_at(a, 56), runs: runs(from, self.cluster)? }
            };
            out.push(Attribute { kind, name: utf16(a.get(name..name + n).unwrap_or_default()), flags: u16_at(a, 12), body });
            at += len;
        }
    }

    /// All attributes of a file, also those that did not fit in its record.
    fn all(&self, l: &Look, n: u64) -> Result<Vec<Attribute>> {
        let mut out = self.attributes(&self.record(l, n)?)?;
        let Some(list) = self.whole(&out, LIST, "")? else { return Ok(out) };
        let b = self.read(l, &list, 0, usize::try_from(list.size)?.min(1 << 20))?;
        let (mut others, mut at) = (Vec::new(), 0);
        while at + 26 <= b.len() {
            let len = usize::from(u16_at(&b, at + 4));
            let other = u64_at(&b, at + 16) & 0xFFFF_FFFF_FFFF;
            if len < 26 {
                break;
            }
            if other != n && !others.contains(&other) {
                others.push(other);
            }
            at += len;
        }
        for o in others {
            out.extend(self.attributes(&self.record(l, o)?)?);
        }
        Ok(out)
    }

    /// Puts the parts of an attribute together.
    fn whole(&self, all: &[Attribute], kind: u32, name: &str) -> Result<Option<Runs>> {
        let mut parts: Vec<_> = all.iter().filter(|a| a.kind == kind && a.name == name).collect();
        parts.sort_by_key(|a| if let Body::There { first, .. } = a.body { first } else { 0 });
        let Some(first) = parts.first() else { return Ok(None) };
        if first.flags & 0x4000 != 0 {
            bail!("Windows encrypted this file for one user; only Windows opens it");
        }
        if first.flags & 0xFF != 0 {
            bail!("Windows compressed this file, which this page cannot read; open it in the app");
        }
        let mut out = Runs::default();
        for a in &parts {
            match &a.body {
                Body::Here(b) => return Ok(Some(Runs { size: b.len() as u64, valid: b.len() as u64, parts: vec![], inline: Some(b.clone()) })),
                Body::There { first, size, valid, runs } => {
                    if *first == 0 {
                        (out.size, out.valid) = (*size, *valid);
                    }
                    out.parts.extend(runs);
                }
            }
        }
        Ok(Some(out))
    }
}

/// The names in a part of a folder.
fn names(b: &[u8], out: &mut Vec<Node>) -> Result<()> {
    let (mut at, end) = (u32_at(b, 0) as usize, (u32_at(b, 4) as usize).min(b.len()));
    while at + 16 <= end {
        let (len, flags) = (usize::from(u16_at(b, at + 8)), u32_at(b, at + 12));
        if flags & 2 != 0 {
            return Ok(());
        }
        let e = b.get(at..at + len).filter(|_| len >= 16 + 66).context(DAMAGED)?;
        let (number, f) = (u64_at(e, 0) & 0xFFFF_FFFF_FFFF, &e[16..]);
        // A file with a long name has a short one as well, for old programs.
        let old = f[65] == 2;
        if !old && number >= OWN {
            let name = utf16(f.get(66..66 + usize::from(f[64]) * 2).context(DAMAGED)?);
            out.push(Node { name, dir: u32_at(f, 56) & 0x1000_0000 != 0, size: u64_at(f, 48), modified: time(u64_at(f, 16)), at: At::Number(number) });
        }
        if out.len() > MOST {
            return Ok(());
        }
        at += len;
    }
    Ok(())
}

impl System for Ntfs {
    fn list(&self, l: &Look, folder: &Node) -> Result<Vec<Node>> {
        let n = if let At::Number(n) = folder.at { n } else { ROOT };
        let all = self.all(l, n)?;
        let root = self.whole(&all, INDEX_ROOT, "$I30")?.and_then(|r| r.inline).filter(|r| r.len() >= 32).context("this is no folder")?;
        let mut out = Vec::new();
        names(&root[16..], &mut out)?;
        let Some(index) = self.whole(&all, INDEX, "$I30")? else { return Ok(out) };
        let used = self.whole(&all, BITMAP, "$I30")?.context(DAMAGED)?;
        let used = self.read(l, &used, 0, usize::try_from(used.size)?.min(1 << 20))?;
        let size = u32_at(&root, 8) as usize;
        if !(512..=65536).contains(&size) {
            bail!(DAMAGED);
        }
        for i in 0..(index.size as usize / size).min(used.len() * 8) {
            if used[i / 8] >> (i % 8) & 1 == 0 {
                continue;
            }
            let mut b = self.read(l, &index, (i * size) as u64, size)?;
            if !b.starts_with(b"INDX") {
                bail!(DAMAGED);
            }
            mend(&mut b, self.sector)?;
            names(&b[24..], &mut out)?;
        }
        Ok(out)
    }

    fn runs(&self, l: &Look, file: &Node) -> Result<Runs> {
        let At::Number(n) = file.at else { bail!("this is a folder") };
        self.whole(&self.all(l, n)?, DATA, "")?.context("this is a link or something else without data")
    }
}

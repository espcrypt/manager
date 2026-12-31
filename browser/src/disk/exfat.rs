//! exFAT, which a vault gets when nobody chooses another.

use super::change::{Change, Clock, New, Slots, Span, choose, each, joined, once};
use super::look::{Look, Pen, SECTOR};
use super::{At, MOST, Node, Runs, System, u16_at, u32_at, u64_at, utf16, wall_clock};
use anyhow::{Context, Result, bail};

const END: u32 = 0xFFFF_FFF8;
const ENTRY: usize = 32;

pub struct ExFat {
    fat: u64,
    heap: u64,
    count: u32,
    root: u32,
    /// The size of a cluster.
    cluster: u64,
    fats: u8,
}

impl ExFat {
    pub fn open(l: &Look, b: &[u8]) -> Result<ExFat> {
        let (sector, per) = (b[108], b[109]);
        if !(9..=12).contains(&sector) || sector + per > 25 {
            bail!("the file system of this vault is damaged");
        }
        let at = |sectors: u32| u64::from(sectors) << sector;
        let f = ExFat { fat: at(u32_at(b, 80)), heap: at(u32_at(b, 88)), count: u32_at(b, 92), root: u32_at(b, 96), cluster: 1 << (sector + per), fats: b[110] };
        f.place(f.root)?;
        if f.heap + u64::from(f.count) * f.cluster > l.size() {
            bail!("the file system of this vault is larger than the vault");
        }
        Ok(f)
    }

    fn place(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || cluster - 2 >= self.count {
            bail!("the file system of this vault is damaged");
        }
        Ok(self.heap + u64::from(cluster - 2) * self.cluster)
    }

    /// Where the clusters are, up to size bytes.
    fn clusters(&self, l: &Look, first: u32, row: bool, size: u64) -> Result<Runs> {
        let mut out = Runs { size, valid: size, ..Default::default() };
        let mut n = size.div_ceil(self.cluster);
        if n == 0 {
            return Ok(out);
        }
        if row {
            let at = self.place(first)?;
            if n > u64::from(self.count - (first - 2)) {
                bail!("the file system of this vault is damaged");
            }
            out.add(Some(at), n * self.cluster);
            return Ok(out);
        }
        let mut c = first;
        while n > 0 && c < END {
            out.add(Some(self.place(c)?), self.cluster);
            c = u32_at(&l.read(self.fat + u64::from(c) * 4, 4)?, 0);
            n -= 1;
        }
        Ok(out)
    }

    fn entries(&self, l: &Look, folder: &Node) -> Result<Vec<u8>> {
        let runs = match folder.at {
            // The size of the root is nowhere: it ends where its clusters end.
            At::Cluster { first, row, .. } => self.clusters(l, first, row, folder.size)?,
            _ => self.clusters(l, self.root, false, self.cluster * u64::from(self.count).min((256 << 20) / self.cluster))?,
        };
        let mut out = Vec::new();
        for (at, len) in runs.parts {
            let mut done = 0;
            while done < len {
                let n = (len - done).min(self.cluster);
                let b = l.read(at.unwrap_or_default() + done, n as usize)?;
                let end = b.chunks(ENTRY).position(|e| e[0] == 0);
                out.extend_from_slice(&b[..end.map_or(b.len(), |i| i * ENTRY)]);
                if end.is_some() || out.len() > MOST * ENTRY {
                    return Ok(out);
                }
                done += n;
            }
        }
        Ok(out)
    }
}

impl System for ExFat {
    fn list(&self, l: &Look, folder: &Node) -> Result<Vec<Node>> {
        let b = self.entries(l, folder)?;
        let all: Vec<&[u8]> = b.chunks_exact(ENTRY).collect();
        let (mut out, mut i) = (Vec::new(), 0);
        while i < all.len() {
            let e = all[i];
            let more = usize::from(e[1]);
            if e[0] != 0x85 || i + more >= all.len() || more < 2 || all[i + 1][0] != 0xC0 {
                i += 1;
                continue;
            }
            let s = all[i + 1];
            let mut name: Vec<u8> = all[i + 2..=i + more].iter().filter(|n| n[0] == 0xC1).flat_map(|n| n[2..].to_vec()).collect();
            name.truncate(usize::from(s[3]) * 2);
            let time = u32_at(e, 12);
            let mut modified = wall_clock((time >> 16) as u16, time as u16) + i64::from(e[21] / 100);
            // How far that clock is from the one of the world, in quarters of an hour.
            if e[23] & 0x80 != 0 {
                let zone = i64::from(((e[23] << 1) as i8) >> 1);
                modified -= zone * 15 * 60;
            }
            let dir = u16_at(e, 4) & 0x10 != 0;
            let at = At::Cluster { first: u32_at(s, 20), row: s[1] & 2 != 0, valid: u64_at(s, 8) };
            out.push(Node { name: utf16(&name), dir, size: u64_at(s, 24), modified, at });
            i += more + 1;
        }
        Ok(out)
    }

    fn runs(&self, l: &Look, file: &Node) -> Result<Runs> {
        let At::Cluster { first, row, valid } = file.at else { bail!("this is a folder") };
        Ok(Runs { valid, ..self.clusters(l, first, row, file.size)? })
    }

    fn changes(&self) -> Option<&dyn Change> {
        (self.fats == 1).then_some(self)
    }
}

const FILE: u8 = 0x85;
const STREAM: u8 = 0xC0;
const NAME: u8 = 0xC1;
/// It has clusters, and those follow each other.
const HAS: u8 = 1;
const ROW: u8 = 2;
/// Where the start of the disk says that somebody is changing it, and how much
/// of it is in use.
const FLAGS: u64 = 106;
const IN_USE: u64 = 112;
const DIRTY: u8 = 2;
/// No folder may be larger.
const LARGEST: u64 = 256 << 20;

type Entry = [u8; ENTRY];

/// The entries of one file or folder.
struct Set {
    /// The first of them in its folder.
    at: usize,
    all: Vec<Entry>,
    name: Vec<u16>,
}

fn rotate(sum: u16, b: u8) -> u16 {
    sum.rotate_right(1).wrapping_add(u16::from(b))
}

/// Puts the sum of all entries in the first.
fn seal(all: &mut [Entry]) {
    let sum = all.as_flattened().iter().enumerate().filter(|(i, _)| ![2, 3].contains(i)).fold(0, |s, (_, b)| rotate(s, *b));
    all[0][2..4].copy_from_slice(&sum.to_le_bytes());
}

fn sets(s: &Slots) -> Vec<Set> {
    let (all, mut out, mut i) = (&s.raw[..s.end()], Vec::new(), 0);
    while i < all.len() {
        let more = usize::from(all[i][1]);
        if all[i][0] != FILE || i + more >= all.len() || more < 2 || all[i + 1][0] != STREAM {
            i += 1;
            continue;
        }
        let set = all[i..=i + more].to_vec();
        let letters = set[2..].iter().filter(|e| e[0] == NAME).flat_map(|e| e[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])));
        out.push(Set { at: i, name: letters.take(usize::from(set[1][3])).collect(), all: set });
        i += more + 1;
    }
    out
}

/// A folder with its places, and the clusters that it has.
struct Folder {
    first: u32,
    row: bool,
    clusters: Vec<u32>,
    slots: Slots,
}

impl ExFat {
    fn chain(&self, l: &Look, first: u32, row: bool, size: u64) -> Result<Vec<u32>> {
        let runs = self.clusters(l, first, row, size)?;
        let span = |(at, len): &(Option<u64>, u64)| Span { first: ((at.unwrap_or(self.heap) - self.heap) / self.cluster) as u32 + 2, count: (len / self.cluster) as u32 };
        let all: Vec<Span> = runs.parts.iter().map(span).collect();
        once(&all)?;
        Ok(each(&all).collect())
    }

    fn parts(&self, clusters: &[u32]) -> Result<Vec<(u64, u64)>> {
        joined(clusters.iter().copied()).iter().map(|s| Ok((self.place(s.first)?, u64::from(s.count) * self.cluster))).collect()
    }

    fn folder(&self, l: &Look, n: &Node) -> Result<Folder> {
        let (first, row, clusters) = match n.at {
            At::Cluster { first, row, .. } => (first, row, self.chain(l, first, row, n.size)?),
            _ => (self.root, false, self.chain(l, self.root, false, LARGEST.min(u64::from(self.count) * self.cluster))?),
        };
        Ok(Folder { first, row, slots: Slots::read(l, &self.parts(&clusters)?)?, clusters })
    }

    fn root(&self, l: &Look) -> Result<Slots> {
        let c = self.chain(l, self.root, false, LARGEST.min(u64::from(self.count) * self.cluster))?;
        Slots::read(l, &self.parts(&c)?)
    }

    /// One of the lists that the root knows: which clusters are in use, or which
    /// letter is the capital of which.
    fn kept(&self, l: &Look, kind: u8) -> Result<(Vec<u32>, u64)> {
        let root = self.root(l)?;
        let e = root.raw.iter().find(|e| e[0] == kind).context("the file system of this vault is damaged")?;
        let size = u64_at(e, 24);
        if size > LARGEST {
            bail!("the file system of this vault is damaged");
        }
        Ok((self.chain(l, u32_at(e, 20), false, size)?, size))
    }

    fn whole(&self, l: &Look, (clusters, size): &(Vec<u32>, u64)) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (at, len) in self.parts(clusters)? {
            out.extend(l.read(at, len as usize)?);
        }
        out.truncate(*size as usize);
        if (out.len() as u64) < *size {
            bail!("the file system of this vault is damaged");
        }
        Ok(out)
    }

    /// Which clusters are in use, a bit for each.
    fn bits(&self, l: &Look) -> Result<Vec<u8>> {
        let bits = self.whole(l, &self.kept(l, 0x81)?)?;
        if bits.len() < self.count.div_ceil(8) as usize {
            bail!("the file system of this vault is damaged");
        }
        Ok(bits)
    }

    fn set(&self, l: &Look, spans: &[Span], on: bool) -> Result<()> {
        let (place, _) = self.kept(l, 0x81)?;
        let mut pen = Pen::new(l);
        for c in each(spans) {
            self.place(c)?;
            let bit = u64::from(c - 2);
            let of = place.get((bit / 8 / self.cluster) as usize).context("the file system of this vault is damaged")?;
            let b = pen.on(self.place(*of)? + bit / 8 % self.cluster, 1)?;
            let mask = 1 << (bit % 8);
            b[0] = if on { b[0] | mask } else { b[0] & !mask };
        }
        pen.done()
    }

    /// Says which cluster comes after which.
    fn link(&self, l: &Look, clusters: &[u32]) -> Result<()> {
        let mut pen = Pen::new(l);
        for (i, c) in clusters.iter().enumerate() {
            let next = clusters.get(i + 1).copied().unwrap_or(u32::MAX);
            pen.on(self.fat + u64::from(*c) * 4, 4)?.copy_from_slice(&next.to_le_bytes());
        }
        pen.done()
    }

    /// The capital of every letter, as this disk has it.
    fn capitals(&self, l: &Look) -> Result<Vec<u16>> {
        let b = self.whole(l, &self.kept(l, 0x82)?)?;
        let mut out = Vec::with_capacity(1 << 16);
        let mut words = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
        while let Some(w) = words.next().filter(|_| out.len() < 1 << 16) {
            match w {
                // So many letters that are their own capital.
                0xFFFF if out.len() < 0xFFFF => {
                    let n = usize::from(words.next().unwrap_or_default());
                    (0..n).for_each(|_| out.push(out.len() as u16));
                }
                w => out.push(w),
            }
        }
        while out.len() < 1 << 16 {
            out.push(out.len() as u16);
        }
        Ok(out)
    }

    /// Fails when another one has that name.
    fn taken(&self, up: &[u16], all: &[Set], name: &str, but: Option<usize>) -> Result<()> {
        let up = |n: &mut dyn Iterator<Item = u16>| n.map(|c| up[usize::from(c)]).collect::<Vec<_>>();
        let want = up(&mut name.encode_utf16());
        if all.iter().any(|s| Some(s.at) != but && up(&mut s.name.iter().copied()) == want) {
            bail!("something with this name is there already");
        }
        Ok(())
    }

    /// Gives a set its name.
    fn named(&self, up: &[u16], file: Entry, stream: Entry, rest: &[Entry], name: &str) -> Vec<Entry> {
        let name: Vec<u16> = name.encode_utf16().collect();
        let mut out = vec![file, stream];
        out[1][3] = name.len() as u8;
        let hash = name.iter().flat_map(|c| up[usize::from(*c)].to_le_bytes()).fold(0, rotate);
        out[1][4..6].copy_from_slice(&hash.to_le_bytes());
        for part in name.chunks(15) {
            let mut e = [0; ENTRY];
            e[0] = NAME;
            part.iter().zip(e[2..].chunks_exact_mut(2)).for_each(|(c, b)| b.copy_from_slice(&c.to_le_bytes()));
            out.push(e);
        }
        out.extend_from_slice(rest);
        out[0][1] = (out.len() - 1) as u8;
        seal(&mut out);
        out
    }

    /// Writes a set in a folder, which gets larger when it has no room left.
    /// Whatever it points at has to be written before.
    fn enter(&self, l: &Look, way: &[Node], all: &[Entry]) -> Result<()> {
        let here = way.last().expect("the vault itself");
        let f = self.folder(l, here)?;
        let free = |e: &Entry| e[0] & 0x80 == 0;
        let (from, missing) = match f.slots.room(all.len(), free) {
            Ok(at) => {
                l.after();
                return f.slots.put(l, at, all, 0);
            }
            Err(e) => e,
        };
        if f.clusters.is_empty() {
            bail!("the file system of this vault is damaged");
        }
        let more = (missing as u64 * ENTRY as u64).div_ceil(self.cluster);
        let mut clusters = f.clusters.clone();
        if (clusters.len() as u64 + more) * self.cluster > LARGEST {
            bail!("this folder is full");
        }
        let new: Vec<u32> = each(&self.free(l, more * self.cluster)?).collect();
        self.set(l, &joined(new.iter().copied()), true)?;
        let parts = self.parts(&new)?;
        for (at, len) in &parts {
            l.write(*at, &vec![0; *len as usize])?;
        }
        clusters.extend_from_slice(&new);
        let row = f.row && joined(clusters.iter().copied()).len() == 1;
        let old = f.clusters.len();
        if !row {
            // The last one of before gets its next only when that is ready.
            self.link(l, &new)?;
            if f.row {
                self.link(l, &clusters)?;
            }
        }
        l.after();
        if !row && !f.row {
            self.link(l, &clusters[old - 1..=old])?;
            self.link(l, &new)?;
        }
        if way.len() > 1 {
            self.resize(l, way, f.first, clusters.len() as u64 * self.cluster, row)?;
        }
        let mut slots = f.slots;
        let added = Slots::read(l, &parts)?;
        slots.at.extend(added.at);
        slots.raw.extend(added.raw);
        slots.put(l, from, all, 0)
    }

    /// A folder is as large as its clusters, which its own folder says.
    fn resize(&self, l: &Look, way: &[Node], first: u32, size: u64, row: bool) -> Result<()> {
        let up = self.folder(l, &way[way.len() - 2])?;
        let mut s = sets(&up.slots).into_iter().find(|s| u32_at(&s.all[1], 20) == first).context("the file system of this vault is damaged")?;
        s.all[1][1] = HAS | if row { ROW } else { 0 };
        for at in [8, 24] {
            s.all[1][at..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        seal(&mut s.all);
        if up.slots.at[s.at] / SECTOR == up.slots.at[s.at + 1] / SECTOR {
            return (0..2).try_for_each(|i| l.write(up.slots.at[s.at + i], &s.all[i]));
        }
        // Half of this would be a folder that nobody can open, so it gets
        // another place.
        self.enter(l, &way[..way.len() - 1], &s.all)?;
        l.after();
        self.leave(l, &up.slots, &s)?;
        l.after();
        Ok(())
    }

    /// The entries of what list gave.
    fn entry(&self, all: Vec<Set>, n: &Node) -> Result<Set> {
        let At::Cluster { first, .. } = n.at else { bail!("this is the vault itself") };
        let same = |s: &Set| u32_at(&s.all[1], 20) == first && String::from_utf16_lossy(&s.name) == n.name;
        all.into_iter().find(same).context("it is no longer there")
    }

    fn leave(&self, l: &Look, slots: &Slots, s: &Set) -> Result<()> {
        slots.clear(l, s.at, &s.all, 0, |kind| kind & 0x7F)
    }
}

fn stamp(e: &mut Entry, at: usize, fine: Option<usize>, zone: usize, c: &Clock) {
    let (date, time) = c.wall();
    e[at..at + 2].copy_from_slice(&time.to_le_bytes());
    e[at + 2..at + 4].copy_from_slice(&date.to_le_bytes());
    if let Some(fine) = fine {
        // It counts in steps of two seconds.
        e[fine] = c.seconds.rem_euclid(2) as u8 * 100;
    }
    e[zone] = 0x80 | (c.ahead / 15) as u8 & 0x7F;
}

impl Change for ExFat {
    fn place(&self, cluster: u32) -> Result<u64> {
        ExFat::place(self, cluster)
    }

    fn cluster(&self) -> u64 {
        self.cluster
    }

    fn most(&self) -> u64 {
        u64::MAX
    }

    fn free(&self, l: &Look, size: u64) -> Result<Vec<Span>> {
        let bits = self.bits(l)?;
        let (mut free, mut c) = (Vec::<Span>::new(), 0);
        while c < self.count {
            let b = bits[c as usize / 8];
            if b == 0xFF && c % 8 == 0 {
                c += 8;
                continue;
            }
            if b >> (c % 8) & 1 == 0 {
                match free.last_mut() {
                    Some(s) if s.first + s.count == c + 2 => s.count += 1,
                    _ => free.push(Span { first: c + 2, count: 1 }),
                }
            }
            c += 1;
        }
        choose(&free, size.div_ceil(self.cluster))
    }

    fn vacant(&self, l: &Look, folder: &Node, name: &str) -> Result<()> {
        self.taken(&self.capitals(l)?, &sets(&self.folder(l, folder)?.slots), name, None)
    }

    fn add(&self, l: &Look, way: &[Node], new: &New) -> Result<()> {
        let row = new.spans.len() == 1;
        self.set(l, new.spans, true)?;
        if !row {
            self.link(l, &each(new.spans).collect::<Vec<_>>())?;
        }
        if new.dir {
            for s in new.spans {
                l.write(self.place(s.first)?, &vec![0; s.count as usize * self.cluster as usize])?;
            }
        }
        let (mut file, mut stream) = ([0; ENTRY], [0; ENTRY]);
        (file[0], file[4]) = (FILE, if new.dir { 0x10 } else { 0x20 });
        stamp(&mut file, 8, Some(20), 22, &new.made);
        stamp(&mut file, 12, Some(21), 23, &new.modified);
        stamp(&mut file, 16, None, 24, &new.made);
        (stream[0], stream[1]) = (STREAM, HAS | if row { ROW } else { 0 });
        for at in [8, 24] {
            stream[at..at + 8].copy_from_slice(&new.size.to_le_bytes());
        }
        stream[20..24].copy_from_slice(&new.spans.first().map_or(0, |s| s.first).to_le_bytes());
        self.enter(l, way, &self.named(&self.capitals(l)?, file, stream, &[], new.name))
    }

    fn rename(&self, l: &Look, way: &[Node], from: &Node, there: &[Node], to: &str) -> Result<()> {
        let (up, here) = (self.capitals(l)?, way.last().expect("the vault itself"));
        let all = sets(&self.folder(l, there.last().expect("the vault itself"))?.slots);
        let old = self.entry(sets(&self.folder(l, here)?.slots), from)?;
        self.taken(&up, &all, to, (way == there).then_some(old.at))?;
        let rest: Vec<Entry> = old.all[2..].iter().filter(|e| e[0] != NAME).copied().collect();
        self.enter(l, there, &self.named(&up, old.all[0], old.all[1], &rest, to))?;
        l.after();
        // The folder may be larger now, and the old one is still where it was.
        let slots = self.folder(l, here)?.slots;
        self.leave(l, &slots, &old)
    }

    fn remove(&self, l: &Look, folder: &Node, what: &Node, spans: &[Span]) -> Result<()> {
        let slots = self.folder(l, folder)?.slots;
        let s = self.entry(sets(&slots), what)?;
        self.leave(l, &slots, &s)?;
        l.after();
        self.set(l, spans, false)
    }

    fn spans(&self, l: &Look, of: &Node) -> Result<Vec<Span>> {
        let At::Cluster { first, row, .. } = of.at else { return Ok(Vec::new()) };
        let all = self.chain(l, first, row, of.size)?;
        if (all.len() as u64) < of.size.div_ceil(self.cluster) {
            bail!("the file system of this vault is damaged");
        }
        Ok(joined(all))
    }

    fn begin(&self, l: &Look) -> Result<bool> {
        let b = l.read(FLAGS, 1)?[0];
        if b & 1 != 0 {
            bail!("this page can only read this vault; open it in the app to change something");
        }
        l.write(FLAGS, &[b | DIRTY])?;
        Ok(b & DIRTY != 0)
    }

    fn end(&self, l: &Look) -> Result<()> {
        if l.read(IN_USE, 1)?[0] <= 100 {
            let bits = self.bits(l)?;
            let used: u64 = (0..self.count).filter(|c| bits[*c as usize / 8] >> (c % 8) & 1 != 0).count() as u64;
            l.write(IN_USE, &[(used * 100 / u64::from(self.count)) as u8])?;
        }
        l.write(FLAGS, &[l.read(FLAGS, 1)?[0] & !DIRTY])
    }

    fn own(&self, l: &Look) -> Result<Vec<Span>> {
        let mut all = joined(self.folder(l, &Node { name: String::new(), dir: true, size: 0, modified: 0, at: At::Root })?.clusters);
        for kind in [0x81, 0x82] {
            all.extend(joined(self.kept(l, kind)?.0));
        }
        Ok(all)
    }

    fn mark(&self, l: &Look, used: &[Span]) -> Result<()> {
        self.set(l, used, true)
    }
}

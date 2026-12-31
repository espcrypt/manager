//! FAT12, FAT16 and FAT32.

use super::change::{Change, Clock, New, Slots, Span, choose, each, joined, once};
use super::look::Look;
use super::{At, MOST, Node, Runs, System, u16_at, u32_at, utf16, wall_clock};
use anyhow::{Context, Result, bail};

const ENTRY: usize = 32;

pub struct Fat {
    /// 12, 16 or 28: the bits of a number of a cluster.
    bits: u32,
    fat: u64,
    /// Where the root is, when that has a place of its own, and its size.
    root_at: u64,
    root_size: u64,
    root: u32,
    data: u64,
    count: u32,
    cluster: u64,
    /// The table is there more than once, each time this large.
    fats: u64,
    fat_size: u64,
    /// Where it says how much is free.
    info: Option<u64>,
    /// All tables are the same.
    alike: bool,
}

impl Fat {
    pub fn open(b: &[u8]) -> Option<Fat> {
        let (sector, per) = (u64::from(u16_at(b, 11)), u64::from(b[13]));
        let (kept, fats) = (u64::from(u16_at(b, 14)), u64::from(b[16]));
        let good = b[510..512] == [0x55, 0xAA] && [512, 1024, 2048, 4096].contains(&sector) && per.is_power_of_two() && kept > 0 && (1..=2).contains(&fats);
        if !good {
            return None;
        }
        let pick = |short: u16, long: u32| if short > 0 { u64::from(short) } else { u64::from(long) };
        let (total, size) = (pick(u16_at(b, 19), u32_at(b, 32)), pick(u16_at(b, 22), u32_at(b, 36)));
        let root_size = (u64::from(u16_at(b, 17)) * 32).next_multiple_of(sector);
        let root_at = (kept + fats * size) * sector;
        let data = root_at + root_size;
        let count = u32::try_from((total * sector).checked_sub(data)? / (sector * per)).ok()?;
        let bits = match count {
            0 => return None,
            1..=4084 => 12,
            4085..=65524 => 16,
            _ => 28,
        };
        let info = Some(u64::from(u16_at(b, 48))).filter(|n| bits == 28 && *n > 0 && *n < kept).map(|n| n * sector);
        let alike = bits != 28 || b[40] & 0x80 == 0;
        Some(Fat { bits, fat: kept * sector, root_at, root_size, root: u32_at(b, 44), data, count, cluster: sector * per, fats, fat_size: size * sector, info, alike })
    }

    fn next(&self, l: &Look, c: u32) -> Result<Option<u32>> {
        let c = u64::from(c);
        let (next, end) = match self.bits {
            12 => {
                let n = u16_at(&l.read(self.fat + c * 3 / 2, 2)?, 0);
                (u32::from(if c % 2 == 1 { n >> 4 } else { n & 0xFFF }), 0xFF8)
            }
            16 => (u32::from(u16_at(&l.read(self.fat + c * 2, 2)?, 0)), 0xFFF8),
            _ => (u32_at(&l.read(self.fat + c * 4, 4)?, 0) & 0x0FFF_FFFF, 0x0FFF_FFF8),
        };
        Ok((next < end).then_some(next))
    }

    /// Where the clusters are; without a size up to the last one.
    fn clusters(&self, l: &Look, first: u32, size: Option<u64>) -> Result<Runs> {
        let mut out = Runs { size: size.unwrap_or_default(), valid: u64::MAX, ..Default::default() };
        let mut n = size.map_or(u64::from(self.count), |s| s.div_ceil(self.cluster));
        let mut c = (n > 0).then_some(first);
        while let Some(at) = c.filter(|_| n > 0) {
            if at < 2 || at - 2 >= self.count {
                bail!("the file system of this vault is damaged");
            }
            out.add(Some(self.data + u64::from(at - 2) * self.cluster), self.cluster);
            c = self.next(l, at)?;
            n -= 1;
        }
        Ok(out)
    }

    fn entries(&self, l: &Look, folder: &Node) -> Result<Vec<u8>> {
        let runs = match folder.at {
            At::Cluster { first, .. } if first != 0 => self.clusters(l, first, None)?,
            _ if self.bits == 28 => self.clusters(l, self.root, None)?,
            _ => Runs { parts: vec![(Some(self.root_at), self.root_size)], ..Default::default() },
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

/// The short name, which has eight letters and an ending of three.
fn short(e: &[u8]) -> String {
    let part = |b: &[u8], small: bool| {
        let s: String = b.iter().map(|c| if c.is_ascii() { char::from(*c) } else { '_' }).collect();
        let s = s.trim_end().to_string();
        if small { s.to_lowercase() } else { s }
    };
    let (name, end) = (part(&e[..8], e[12] & 8 != 0), part(&e[8..11], e[12] & 16 != 0));
    if end.is_empty() { name } else { format!("{name}.{end}") }
}

fn sum(e: &[u8]) -> u8 {
    e[..11].iter().fold(0u8, |s, b| s.rotate_right(1).wrapping_add(*b))
}

impl System for Fat {
    fn list(&self, l: &Look, folder: &Node) -> Result<Vec<Node>> {
        let b = self.entries(l, folder)?;
        let node = |s: Set| {
            let e = s.itself();
            let (dir, size) = (e[11] & 16 != 0, u64::from(u32_at(e, 28)));
            let first = if self.bits == 28 { s.first() } else { s.first() & 0xFFFF };
            Node { dir, size, modified: wall_clock(u16_at(e, 24), u16_at(e, 22)), at: At::Cluster { first, row: false, valid: size }, name: s.name }
        };
        Ok(sets(b.as_chunks().0).into_iter().map(node).collect())
    }

    fn runs(&self, l: &Look, file: &Node) -> Result<Runs> {
        let At::Cluster { first, .. } = file.at else { bail!("this is a folder") };
        self.clusters(l, first, Some(file.size))
    }

    fn changes(&self) -> Option<&dyn Change> {
        self.alike.then_some(self)
    }
}

type Entry = [u8; ENTRY];

/// No folder may be larger.
const LARGEST: u64 = 65_536 * ENTRY as u64;

/// The entries of one file or folder: its long name and then itself.
struct Set {
    at: usize,
    all: Vec<Entry>,
    name: String,
}

impl Set {
    fn itself(&self) -> &Entry {
        self.all.last().expect("there is one")
    }

    fn first(&self) -> u32 {
        first(self.itself())
    }
}

fn first(e: &Entry) -> u32 {
    u32::from(u16_at(e, 26)) | u32::from(u16_at(e, 20)) << 16
}

/// A long name is in front of its file, last part first, and has its sum.
fn sets(all: &[Entry]) -> Vec<Set> {
    let (mut out, mut from) = (Vec::new(), None);
    for (i, e) in all.iter().enumerate() {
        match e {
            e if e[0] == 0 => break,
            e if e[0] == 0xE5 => from = None,
            e if e[11] == 0x0F => from = if e[0] & 0x40 != 0 { Some(i) } else { from },
            // The name of the disk itself.
            e if e[11] & 8 != 0 => from = None,
            e => {
                let whole = |a: &usize| (*a..i).all(|n| all[n][13] == sum(e) && usize::from(all[n][0] & 0x3F) == i - n);
                let at = from.take().filter(whole).unwrap_or(i);
                let long: Vec<u8> = all[at..i].iter().rev().flat_map(|e| [&e[1..11], &e[14..26], &e[28..32]].concat()).collect();
                let end = long.chunks_exact(2).position(|c| c == [0, 0]).map_or(long.len(), |i| i * 2);
                let name = if end > 0 { utf16(&long[..end]) } else { short(e) };
                out.push(Set { at, all: all[at..=i].to_vec(), name });
            }
        }
    }
    out
}

fn fold(name: &str) -> String {
    name.chars().flat_map(char::to_uppercase).collect()
}

/// The short name that goes with a long one, which nothing else there has.
fn short_for(name: &str, all: &[Set]) -> [u8; 11] {
    let taken = |n: &[u8; 11]| all.iter().any(|s| s.itself()[..11] == n[..]);
    let good = |c: char| c.is_ascii_alphanumeric() || "$%'-_@~`!(){}^#&".contains(c);
    let clean = |s: &str| -> String {
        s.chars().filter(|c| ![' ', '.'].contains(c)).map(|c| if good(c) { c.to_ascii_uppercase() } else { '_' }).collect()
    };
    let (stem, end) = name.trim_start_matches('.').rsplit_once('.').unwrap_or((name, ""));
    let (stem, end) = (clean(stem), clean(end));
    let put = |stem: &str| {
        let mut out = [b' '; 11];
        stem.bytes().take(8).zip(&mut out[..8]).for_each(|(c, o)| *o = c);
        end.bytes().take(3).zip(&mut out[8..]).for_each(|(c, o)| *o = c);
        out
    };
    let whole = if end.is_empty() { stem.clone() } else { format!("{stem}.{end}") };
    let one = put(&stem);
    if whole == name && stem.len() <= 8 && end.len() <= 3 && !stem.is_empty() && !taken(&one) {
        return one;
    }
    (1u32..).map(|n| {
        let tail = format!("~{n}");
        put(&format!("{}{tail}", &stem[..stem.len().min(8 - tail.len())]))
    }).find(|n| !taken(n)).expect("a folder has fewer names than that")
}

/// The entries for a name, with the one of the file itself at the end.
fn named(name: &str, mut file: Entry, all: &[Set]) -> Vec<Entry> {
    let short_name = short_for(name, all);
    file[..11].copy_from_slice(&short_name);
    file[12] = 0;
    let check = sum(&file);
    if short(&file) == name {
        return vec![file];
    }
    let mut letters: Vec<u16> = name.encode_utf16().collect();
    if letters.len() % 13 != 0 {
        letters.push(0);
        letters.resize(letters.len().next_multiple_of(13), 0xFFFF);
    }
    let parts = letters.len() / 13;
    let mut out: Vec<Entry> = letters.chunks(13).enumerate().rev().map(|(i, part)| {
        let mut e = [0; ENTRY];
        (e[0], e[11], e[13]) = (i as u8 + 1 | if i + 1 == parts { 0x40 } else { 0 }, 0x0F, check);
        let places = (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2));
        part.iter().zip(places).for_each(|(c, at)| e[at..at + 2].copy_from_slice(&c.to_le_bytes()));
        e
    }).collect();
    out.push(file);
    out
}

fn stamp(e: &mut Entry, at: usize, c: &Clock) {
    let (date, time) = c.wall();
    e[at..at + 2].copy_from_slice(&time.to_le_bytes());
    e[at + 2..at + 4].copy_from_slice(&date.to_le_bytes());
}

fn point(e: &mut Entry, first: u32) {
    e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
}

impl Fat {
    /// The clusters of a folder; none when it is the root with a place of its own.
    fn chain(&self, l: &Look, n: &Node) -> Result<Vec<u32>> {
        let (first, size) = match n.at {
            At::Cluster { first, .. } if first != 0 => (first, if n.dir { LARGEST } else { n.size }),
            At::Cluster { .. } if !n.dir => return Ok(Vec::new()),
            _ if self.bits == 28 => (self.root, LARGEST),
            _ => return Ok(Vec::new()),
        };
        let runs = self.clusters(l, first, Some(size))?;
        let span = |(at, len): &(Option<u64>, u64)| Span { first: ((at.unwrap_or(self.data) - self.data) / self.cluster) as u32 + 2, count: (len / self.cluster) as u32 };
        let all: Vec<Span> = runs.parts.iter().map(span).collect();
        once(&all)?;
        Ok(each(&all).collect())
    }

    fn slots(&self, l: &Look, clusters: &[u32]) -> Result<Slots> {
        if clusters.is_empty() {
            return Slots::read(l, &[(self.root_at, self.root_size)]);
        }
        let parts: Vec<_> = joined(clusters.iter().copied()).iter().map(|s| Ok((self.place(s.first)?, u64::from(s.count) * self.cluster))).collect::<Result<_>>()?;
        Slots::read(l, &parts)
    }

    fn table(&self, l: &Look) -> Result<Vec<u32>> {
        let n = self.count as usize + 2;
        let b = l.read(self.fat, (n * if self.bits == 28 { 32 } else { self.bits as usize }).div_ceil(8))?;
        Ok((0..n).map(|c| match self.bits {
            12 => {
                let v = u32::from(b[c * 3 / 2]) | u32::from(b.get(c * 3 / 2 + 1).copied().unwrap_or_default()) << 8;
                if c % 2 == 1 { v >> 4 } else { v & 0xFFF }
            }
            16 => u16_at(&b, c * 2).into(),
            _ => u32_at(&b, c * 4) & 0x0FFF_FFFF,
        }).collect())
    }

    /// Writes numbers in every table, close together.
    fn set(&self, l: &Look, all: &[(u32, u32)]) -> Result<()> {
        for copy in 0..self.fats {
            let base = self.fat + copy * self.fat_size;
            let mut i = 0;
            while i < all.len() {
                // Numbers that follow each other are written as one.
                let mut n = 1;
                while self.bits != 12 && i + n < all.len() && all[i + n].0 == all[i].0 + n as u32 {
                    n += 1;
                }
                let c = u64::from(all[i].0);
                match self.bits {
                    12 => {
                        let at = base + c * 3 / 2;
                        let old = u16_at(&l.read(at, 2)?, 0);
                        let v = all[i].1 as u16 & 0xFFF;
                        let new = if c % 2 == 1 { old & 0xF | v << 4 } else { old & 0xF000 | v };
                        l.write(at, &new.to_le_bytes())?;
                    }
                    16 => l.write(base + c * 2, &all[i..i + n].iter().flat_map(|(_, v)| (*v as u16).to_le_bytes()).collect::<Vec<_>>())?,
                    _ => {
                        // The highest four bits are not ours.
                        let old = l.read(base + c * 4, n * 4)?;
                        let new = all[i..i + n].iter().zip(old.chunks_exact(4)).flat_map(|((_, v), o)| (u32_at(o, 0) & 0xF000_0000 | v & 0x0FFF_FFFF).to_le_bytes());
                        l.write(base + c * 4, &new.collect::<Vec<_>>())?;
                    }
                }
                i += n;
            }
        }
        Ok(())
    }

    fn end_mark(&self) -> u32 {
        if self.bits == 28 { 0x0FFF_FFFF } else { (1 << self.bits) - 1 }
    }

    fn link(&self, l: &Look, clusters: &[u32]) -> Result<()> {
        let next = clusters.iter().skip(1).copied().chain([self.end_mark()]);
        self.set(l, &clusters.iter().copied().zip(next).collect::<Vec<_>>())?;
        self.count_free(l, -(clusters.len() as i64), clusters.last().copied())
    }

    /// Where it is written how much is free, and what is there now.
    fn info(&self, l: &Look) -> Result<Option<(u64, u32)>> {
        let Some(at) = self.info else { return Ok(None) };
        let b = l.read(at, 512)?;
        let right = u32_at(&b, 0) == 0x4161_5252 && u32_at(&b, 484) == 0x6141_7272;
        Ok(right.then(|| (at, u32_at(&b, 488))))
    }

    fn count_free(&self, l: &Look, by: i64, last: Option<u32>) -> Result<()> {
        let Some((at, free)) = self.info(l)? else { return Ok(()) };
        if free <= self.count {
            let free = (i64::from(free) + by).clamp(0, self.count.into()) as u32;
            l.write(at + 488, &free.to_le_bytes())?;
        }
        match last {
            Some(c) => l.write(at + 492, &c.to_le_bytes()),
            None => Ok(()),
        }
    }

    fn enter(&self, l: &Look, way: &[Node], all: &[Entry]) -> Result<()> {
        let clusters = self.chain(l, way.last().expect("the vault itself"))?;
        let mut slots = self.slots(l, &clusters)?;
        let (from, missing) = match slots.room(all.len(), |e| e[0] == 0xE5) {
            Ok(at) => {
                l.after();
                return slots.put(l, at, all, all.len() - 1);
            }
            Err(e) => e,
        };
        let more = (missing as u64 * ENTRY as u64).div_ceil(self.cluster);
        let Some(last) = clusters.last() else { bail!("this folder is full") };
        if (clusters.len() as u64 + more) * self.cluster > LARGEST {
            bail!("this folder is full");
        }
        let new: Vec<u32> = each(&self.free(l, more * self.cluster)?).collect();
        for c in &new {
            l.write(self.place(*c)?, &vec![0; self.cluster as usize])?;
        }
        self.link(l, &new)?;
        l.after();
        self.set(l, &[(*last, new[0])])?;
        let added = self.slots(l, &new)?;
        slots.at.extend(added.at);
        slots.raw.extend(added.raw);
        slots.put(l, from, all, all.len() - 1)
    }

    fn entry(&self, all: Vec<Set>, n: &Node) -> Result<Set> {
        let At::Cluster { first, .. } = n.at else { bail!("this is the vault itself") };
        all.into_iter().find(|s| s.first() == first && s.name == n.name).context("it is no longer there")
    }

    fn here(&self, l: &Look, folder: &Node) -> Result<Slots> {
        self.slots(l, &self.chain(l, folder)?)
    }

    fn taken(&self, all: &[Set], name: &str, but: Option<usize>) -> Result<()> {
        // A short name counts as well: a program may ask for that.
        let want = fold(name);
        if all.iter().any(|s| Some(s.at) != but && (fold(&s.name) == want || fold(&short(s.itself())) == want)) {
            bail!("something with this name is there already");
        }
        Ok(())
    }
}

impl Change for Fat {
    fn place(&self, c: u32) -> Result<u64> {
        if c < 2 || c - 2 >= self.count {
            bail!("the file system of this vault is damaged");
        }
        Ok(self.data + u64::from(c - 2) * self.cluster)
    }

    fn cluster(&self) -> u64 {
        self.cluster
    }

    fn most(&self) -> u64 {
        u32::MAX.into()
    }

    fn free(&self, l: &Look, size: u64) -> Result<Vec<Span>> {
        let table = self.table(l)?;
        choose(&joined((2..self.count + 2).filter(|c| table[*c as usize] == 0)), size.div_ceil(self.cluster))
    }

    fn vacant(&self, l: &Look, folder: &Node, name: &str) -> Result<()> {
        self.taken(&sets(&self.here(l, folder)?.raw), name, None)
    }

    fn add(&self, l: &Look, way: &[Node], new: &New) -> Result<()> {
        let all: Vec<u32> = each(new.spans).collect();
        if !all.is_empty() {
            self.link(l, &all)?;
        }
        let mut e = [0; ENTRY];
        e[11] = if new.dir { 0x10 } else { 0x20 };
        stamp(&mut e, 14, &new.made);
        e[13] = new.made.seconds.rem_euclid(2) as u8 * 100;
        stamp(&mut e, 22, &new.modified);
        let day = new.made.wall().0.to_le_bytes();
        e[18..20].copy_from_slice(&day);
        point(&mut e, all.first().copied().unwrap_or_default());
        let here = way.last().expect("the vault itself");
        if new.dir {
            let mut dots = [e, e];
            for (d, name) in dots.iter_mut().zip([b".          ", b"..         "]) {
                d[..11].copy_from_slice(name);
            }
            // The root has no number here, also when it has one elsewhere.
            point(&mut dots[1], if way.len() > 1 { self.chain(l, here)?[0] } else { 0 });
            for c in &all {
                l.write(self.place(*c)?, &vec![0; self.cluster as usize])?;
            }
            l.write(self.place(all[0])?, dots.as_flattened())?;
        } else {
            e[28..32].copy_from_slice(&(new.size as u32).to_le_bytes());
        }
        let there = sets(&self.here(l, here)?.raw);
        self.enter(l, way, &named(new.name, e, &there))
    }

    fn rename(&self, l: &Look, way: &[Node], from: &Node, there: &[Node], to: &str) -> Result<()> {
        let (here, new) = (way.last().expect("the vault itself"), there.last().expect("the vault itself"));
        let all = sets(&self.here(l, new)?.raw);
        let old = self.entry(sets(&self.here(l, here)?.raw), from)?;
        self.taken(&all, to, (way == there).then_some(old.at))?;
        self.enter(l, there, &named(to, *old.itself(), &all))?;
        if from.dir && way != there {
            l.after();
            self.settle(l, new, from)?;
        }
        l.after();
        self.leave(l, &self.here(l, here)?, &old)
    }

    fn settle(&self, l: &Look, there: &Node, folder: &Node) -> Result<()> {
        // The second entry of a folder is the one that it is in. The root has
        // no number here, also when it has one elsewhere.
        let up = if there.at == At::Root { 0 } else { self.chain(l, there)?[0] };
        let slots = self.here(l, folder)?;
        let (Some(at), Some(mut e)) = (slots.at.get(1), slots.raw.get(1).copied()) else { return Ok(()) };
        if e[..11] == *b"..         " {
            point(&mut e, up);
            l.write(*at, &e)?;
        }
        Ok(())
    }

    fn remove(&self, l: &Look, folder: &Node, what: &Node, spans: &[Span]) -> Result<()> {
        let slots = self.here(l, folder)?;
        let s = self.entry(sets(&slots.raw), what)?;
        self.leave(l, &slots, &s)?;
        l.after();
        let all: Vec<_> = each(spans).map(|c| (c, 0)).collect();
        all.iter().try_for_each(|(c, _)| self.place(*c).map(drop))?;
        self.set(l, &all)?;
        self.count_free(l, all.len() as i64, None)
    }

    fn spans(&self, l: &Look, of: &Node) -> Result<Vec<Span>> {
        Ok(joined(self.chain(l, of)?))
    }

    fn begin(&self, l: &Look) -> Result<bool> {
        let b = l.read(self.state(), 1)?[0];
        l.write(self.state(), &[b | 1])?;
        Ok(b & 1 != 0)
    }

    fn end(&self, l: &Look) -> Result<()> {
        l.write(self.state(), &[l.read(self.state(), 1)?[0] & !1])
    }

    fn own(&self, l: &Look) -> Result<Vec<Span>> {
        Ok(joined(if self.bits == 28 { self.chain(l, &Node { name: String::new(), dir: true, size: 0, modified: 0, at: At::Root })? } else { Vec::new() }))
    }

    /// The table itself says what is in use. The others are made the same as the
    /// first, which is the one that is read, and nobody knows how much is free.
    fn mark(&self, l: &Look, _: &[Span]) -> Result<()> {
        if let Some((at, _)) = self.info(l)? {
            l.write(at + 488, &[0xFF; 4])?;
        }
        let one = l.read(self.fat, self.fat_size as usize)?;
        for copy in 1..self.fats {
            let at = self.fat + copy * self.fat_size;
            let other = l.read(at, one.len())?;
            for (i, (a, b)) in one.chunks(512).zip(other.chunks(512)).enumerate() {
                if a != b {
                    l.write(at + i as u64 * 512, a)?;
                }
            }
        }
        Ok(())
    }
}

impl Fat {
    /// Where the start of the disk says that somebody is changing it.
    fn state(&self) -> u64 {
        if self.bits == 28 { 65 } else { 37 }
    }

    fn leave(&self, l: &Look, slots: &Slots, s: &Set) -> Result<()> {
        slots.clear(l, s.at, &s.all, s.all.len() - 1, |_| 0xE5)
    }
}

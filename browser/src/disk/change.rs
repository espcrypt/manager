//! Changing what is in a vault: new files and folders, other names, and
//! deleting. A file is written where nothing is yet, and only then gets its
//! place, so what was there stays whole wherever it stops.

use super::look::{Look, SECTOR};
use super::{Disk, Node, System};
use crate::files::Source;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;

/// Clusters that follow each other.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Span {
    pub first: u32,
    pub count: u32,
}

/// A moment, with how many minutes the clock on the wall is ahead of the one of
/// the world.
#[derive(Clone, Copy, Debug, Default)]
pub struct Clock {
    pub seconds: i64,
    pub ahead: i32,
}

impl Clock {
    /// The date and time of FAT and exFAT.
    pub fn wall(&self) -> (u16, u16) {
        let s = self.seconds + i64::from(self.ahead) * 60;
        let (days, s) = (s.div_euclid(86_400), s.rem_euclid(86_400));
        // March is the first month here, so that the odd day is the last one.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
        let y = yoe + era * 400 + i64::from(m <= 2);
        if !(1980..=2107).contains(&y) {
            return (1 << 5 | 1, 0);
        }
        (((y - 1980) << 9 | m << 5 | d) as u16, (s / 3600 << 11 | s / 60 % 60 << 5 | s % 60 / 2) as u16)
    }
}

/// Something new in a folder.
pub struct New<'a> {
    pub name: &'a str,
    pub dir: bool,
    pub size: u64,
    pub spans: &'a [Span],
    pub made: Clock,
    pub modified: Clock,
}

/// A file system that can be changed.
pub trait Change: System {
    /// Where a cluster is, and how large one is.
    fn place(&self, cluster: u32) -> Result<u64>;
    fn cluster(&self) -> u64;
    /// The largest file.
    fn most(&self) -> u64;
    /// Free clusters for so many bytes, together when that is possible.
    fn free(&self, l: &Look, size: u64) -> Result<Vec<Span>>;
    /// Fails when a name is taken in that folder.
    fn vacant(&self, l: &Look, folder: &Node, name: &str) -> Result<()>;
    fn add(&self, l: &Look, folder: &[Node], new: &New) -> Result<()>;
    /// Gives something another name, in the folder where it is or in another.
    fn rename(&self, l: &Look, folder: &[Node], from: &Node, there: &[Node], to: &str) -> Result<()>;
    /// Has a folder that came from elsewhere say in which folder it is.
    fn settle(&self, _l: &Look, _there: &Node, _folder: &Node) -> Result<()> {
        Ok(())
    }
    /// Takes it out of its folder, and then gives these clusters back.
    fn remove(&self, l: &Look, folder: &Node, what: &Node, spans: &[Span]) -> Result<()>;
    /// The clusters of a file or folder.
    fn spans(&self, l: &Look, of: &Node) -> Result<Vec<Span>>;
    /// Says on the disk that somebody is changing it; true when that was there
    /// already, so the last one never finished.
    fn begin(&self, l: &Look) -> Result<bool>;
    fn end(&self, l: &Look) -> Result<()>;
    /// The clusters that the file system has for itself.
    fn own(&self, l: &Look) -> Result<Vec<Span>>;
    /// Marks all of these as in use.
    fn mark(&self, l: &Look, used: &[Span]) -> Result<()>;
}

/// Which names every computer can have.
pub fn good_name(name: &str) -> Result<()> {
    if name.is_empty() || name.chars().any(|c| c < ' ' || r#"\/:*?"<>|"#.contains(c)) || name.ends_with(['.', ' ']) {
        bail!(r#"in this vault a name cannot have \ / : * ? " < > or |, and cannot end with a dot or space"#);
    }
    if name.encode_utf16().count() > 255 {
        bail!("this name is too long");
    }
    Ok(())
}

fn split(path: &str) -> Result<(&str, &str)> {
    let p = path.trim_matches('/');
    let (folder, name) = p.rsplit_once('/').unwrap_or(("", p));
    if name.is_empty() {
        bail!("this is the vault itself");
    }
    Ok((folder, name))
}

impl Disk {
    fn changes(&self) -> Result<&dyn Change> {
        self.system.changes().with_context(|| format!("this page can only read vaults with {}; open it in the app to change something", self.kind))
    }

    /// Whether this page can write in its file system.
    pub fn writes(&self) -> bool {
        self.system.changes().is_some()
    }

    /// Before the first change: what was read before may be old. When the last
    /// one who changed it never finished, all is looked at first.
    pub async fn begin(&self) -> Result<()> {
        let _one = self.one.lock().await;
        let c = self.changes()?;
        self.cache.forget();
        self.fine.set(false);
        let left = self.cache.change(|l| c.begin(l)).await?;
        if left {
            let mut used = self.inside(&self.root(), true).await?;
            used.extend(self.cache.run(|l| c.own(l)).await?);
            once(&used)?;
            self.cache.change(|l| c.mark(l, &used)).await?;
        }
        self.fine.set(true);
        Ok(())
    }

    /// After the last one.
    pub async fn end(&self) -> Result<()> {
        let _one = self.one.lock().await;
        let c = self.changes()?;
        self.disk().flush().await?;
        // What did not get to its end is looked at by who begins after this.
        if self.fine.get() {
            self.cache.change(|l| c.end(l)).await?;
            self.disk().flush().await?;
        }
        Ok(())
    }

    fn disk(&self) -> &std::rc::Rc<dyn Source> {
        &self.cache.disk
    }

    /// The folders on the way to one, the first of them the vault itself.
    async fn way(&self, folder: &str) -> Result<Vec<Node>> {
        let mut way = vec![self.root()];
        for part in folder.split('/').filter(|p| !p.is_empty()) {
            let at = way.last().expect("there is one");
            let Some(n) = self.list(at).await?.into_iter().find(|n| n.dir && n.name == part) else { bail!("it is no longer there") };
            way.push(n);
        }
        Ok(way)
    }

    /// Every cluster of what is in a folder, and of the folders in it. Something
    /// that was getting another name or place when it stopped has both; with
    /// mend it keeps one of them.
    async fn inside(&self, folder: &Node, mend: bool) -> Result<Vec<Span>> {
        let c = self.changes()?;
        // The first cluster of everything, and the folder where that is.
        let (mut out, mut open, mut seen) = (Vec::new(), vec![folder.clone()], HashMap::new());
        while let Some(f) = open.pop() {
            let l = self.cache.run(|l| self.system.list(l, &f)).await?;
            for n in l.into_iter().filter(|n| ![".", ".."].contains(&n.name.as_str())) {
                let spans = self.cache.run(|l| c.spans(l, &n)).await?;
                if let Some(s) = spans.first() {
                    match seen.get(&s.first) {
                        // It is the same one only when all of it is.
                        Some((there, all)) if mend && *all == spans => {
                            self.cache.change(|l| c.remove(l, &f, &n, &[])).await?;
                            if n.dir {
                                self.cache.change(|l| c.settle(l, there, &n)).await?;
                            }
                            continue;
                        }
                        // A damaged disk can go in circles.
                        Some(_) => bail!("the file system of this vault is damaged"),
                        None => seen.insert(s.first, (f.clone(), spans.clone())),
                    };
                }
                if n.dir {
                    open.push(n);
                }
                out.extend(spans);
            }
        }
        Ok(out)
    }

    /// Saves a file under a name that is not in use yet.
    pub async fn put(&self, path: &str, from: &dyn Source, now: Clock, told: &dyn Fn(u64)) -> Result<()> {
        let (folder, name) = split(path)?;
        good_name(name)?;
        let (c, size) = (self.changes()?, from.size());
        if size > c.most() {
            bail!("this vault has the file system FAT, in which a file can be 4 GB at most");
        }
        let _one = self.one.lock().await;
        let way = self.way(folder).await?;
        self.cache.run(|l| c.vacant(l, way.last().expect("there is one"), name)).await?;
        let spans = self.cache.run(|l| c.free(l, size)).await?;
        let mut at = 0;
        for s in &spans {
            let (start, len) = (c.place(s.first)?, u64::from(s.count) * c.cluster());
            let mut done = 0;
            while done < len && at < size {
                let want = (len - done).min(size - at).min(from.step().next_multiple_of(SECTOR as usize) as u64);
                let mut b = from.read(at, want as usize).await?;
                if b.len() as u64 != want {
                    bail!("the file is shorter than it says");
                }
                b.resize(b.len().next_multiple_of(SECTOR as usize), 0);
                self.cache.write(start + done, b).await?;
                (at, done) = (at + want, done + want);
                told(at);
            }
        }
        if at < size {
            bail!("there is not enough room in this vault");
        }
        let modified = if from.modified() > 0 { Clock { seconds: from.modified(), ..now } } else { now };
        let new = New { name, dir: false, size, spans: &spans, made: now, modified };
        self.cache.change(|l| c.add(l, &way, &new)).await
    }

    pub async fn mkdir(&self, path: &str, now: Clock) -> Result<()> {
        let (folder, name) = split(path)?;
        good_name(name)?;
        let c = self.changes()?;
        let _one = self.one.lock().await;
        let way = self.way(folder).await?;
        self.cache
            .change(|l| {
                c.vacant(l, way.last().expect("there is one"), name)?;
                let spans = c.free(l, 1)?;
                c.add(l, &way, &New { name, dir: true, size: c.cluster(), spans: &spans, made: now, modified: now })
            })
            .await
    }

    /// Gives something another name, or another place in the vault.
    pub async fn rename(&self, path: &str, to: &str) -> Result<()> {
        let ((folder, name), (there, new)) = (split(path)?, split(to)?);
        if folder == there && name == new {
            return Ok(());
        }
        if format!("{there}/").starts_with(&format!("{}/", path.trim_matches('/'))) {
            bail!("a folder cannot go into itself");
        }
        good_name(new)?;
        let c = self.changes()?;
        let _one = self.one.lock().await;
        let way = self.way(folder).await?;
        let at = way.last().expect("there is one");
        let Some(n) = self.list(at).await?.into_iter().find(|n| n.name == name) else { bail!("it is no longer there") };
        let to = if folder == there { way.clone() } else { self.way(there).await? };
        self.cache.change(|l| c.rename(l, &way, &n, &to, new)).await
    }

    pub async fn remove(&self, path: &str) -> Result<()> {
        let (folder, name) = split(path)?;
        let c = self.changes()?;
        let _one = self.one.lock().await;
        let way = self.way(folder).await?;
        let at = way.last().expect("there is one");
        let Some(n) = self.list(at).await?.into_iter().find(|n| n.name == name) else { bail!("it is no longer there") };
        let mut spans = if n.dir { self.inside(&n, false).await? } else { Vec::new() };
        spans.extend(self.cache.run(|l| c.spans(l, &n)).await?);
        once(&spans)?;
        self.cache.change(|l| c.remove(l, at, &n, &spans)).await
    }
}

/// Two files never share a cluster; when they do, nothing may be given back.
/// And no file comes by the same cluster twice.
pub fn once(all: &[Span]) -> Result<()> {
    let mut l: Vec<_> = all.iter().filter(|s| s.count > 0).collect();
    l.sort_by_key(|s| s.first);
    if l.windows(2).any(|w| u64::from(w[0].first) + u64::from(w[0].count) > u64::from(w[1].first)) {
        bail!("the file system of this vault is damaged");
    }
    Ok(())
}

/// Puts clusters that follow each other together.
pub fn joined(all: impl IntoIterator<Item = u32>) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::new();
    for c in all {
        match out.last_mut() {
            Some(s) if s.first + s.count == c => s.count += 1,
            _ => out.push(Span { first: c, count: 1 }),
        }
    }
    out
}

pub fn each(all: &[Span]) -> impl Iterator<Item = u32> + '_ {
    all.iter().flat_map(|s| s.first..s.first + s.count)
}

/// Chooses out of what is free: one piece when there is one that is large
/// enough, and otherwise the pieces as they come.
pub fn choose(free: &[Span], n: u64) -> Result<Vec<Span>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    if let Some(s) = free.iter().find(|s| u64::from(s.count) >= n) {
        return Ok(vec![Span { first: s.first, count: n as u32 }]);
    }
    let (mut out, mut left) = (Vec::new(), n);
    for s in free {
        let count = left.min(u64::from(s.count));
        out.push(Span { first: s.first, count: count as u32 });
        left -= count;
        if left == 0 {
            return Ok(out);
        }
    }
    bail!("there is not enough room in this vault");
}

/// The places in a folder, each for one entry of 32 bytes.
pub struct Slots {
    pub at: Vec<u64>,
    pub raw: Vec<[u8; 32]>,
}

impl Slots {
    pub fn read(l: &Look, parts: &[(u64, u64)]) -> Result<Slots> {
        let mut s = Slots { at: Vec::new(), raw: Vec::new() };
        for (at, len) in parts {
            let b = l.read(*at, *len as usize)?;
            for (i, e) in b.chunks_exact(32).enumerate() {
                s.at.push(at + i as u64 * 32);
                s.raw.push(e.try_into().expect("32 bytes"));
            }
        }
        Ok(s)
    }

    /// Where the entries end; what is after that means nothing.
    pub fn end(&self) -> usize {
        self.raw.iter().position(|e| e[0] == 0).unwrap_or(self.raw.len())
    }

    /// n places next to each other that are not in use, and how many are missing
    /// when there are not enough.
    pub fn room(&self, n: usize, empty: impl Fn(&[u8; 32]) -> bool) -> Result<usize, (usize, usize)> {
        let (end, mut run) = (self.end(), 0);
        for (i, e) in self.raw.iter().enumerate() {
            run = if i >= end || empty(e) { run + 1 } else { 0 };
            if run == n {
                return Ok(i + 1 - n);
            }
        }
        Err((self.raw.len() - run, n - run))
    }

    /// Puts entries there. When they go over the end, that comes after them. The
    /// sector with the entry that makes them count goes last, when they are in
    /// more than one: half of them is then nothing.
    pub fn put(&self, l: &Look, at: usize, all: &[[u8; 32]], main: usize) -> Result<()> {
        let next = at + all.len();
        if next > self.end()
            && let Some(e) = self.raw.get(next)
            && e[0] != 0
        {
            l.write(self.at[next], &[0; 32])?;
        }
        let sector = |i: usize| self.at[at + i] / SECTOR;
        let (last, first): (Vec<_>, Vec<_>) = all.iter().enumerate().partition(|(i, _)| sector(*i) == sector(main));
        for (i, e) in &first {
            l.write(self.at[at + i], *e)?;
        }
        if !first.is_empty() {
            l.after();
        }
        last.iter().try_for_each(|(i, e)| l.write(self.at[at + i], *e))
    }

    /// Takes entries away, the one that makes them count first.
    pub fn clear(&self, l: &Look, at: usize, all: &[[u8; 32]], main: usize, gone: impl Fn(u8) -> u8) -> Result<()> {
        let sector = |i: usize| self.at[at + i] / SECTOR;
        let (first, last): (Vec<_>, Vec<_>) = (0..all.len()).partition(|i| sector(*i) == sector(main));
        first.iter().try_for_each(|i| l.write(self.at[at + i], &[gone(all[*i][0])]))?;
        l.after();
        last.iter().try_for_each(|i| l.write(self.at[at + i], &[gone(all[*i][0])]))
    }
}

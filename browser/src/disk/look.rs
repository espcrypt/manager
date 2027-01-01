//! Reading a file system is a lot of small steps from one place to the next.
//! Those are written as if all of it is here; when something is not, that is
//! fetched and it is done again from the start.

use crate::files::Source;
use anyhow::{Result, bail};
use futures_util::future::try_join_all;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

const BLOCK: u64 = 64 << 10;
/// How much is fetched at once at most, when the places follow each other.
const AHEAD: u64 = 32;
/// So many blocks are kept.
const KEEP: usize = 1024;

pub struct Cache {
    pub disk: Rc<dyn Source>,
    blocks: RefCell<HashMap<u64, Rc<Vec<u8>>>>,
    /// Where the last fetch ended, and how much that was.
    last: Cell<(u64, u64)>,
    /// How many fetches are on their way, and what was written since the first
    /// of them left: they may bring what was there before it.
    fetches: Cell<usize>,
    written: RefCell<Vec<Written>>,
    /// Goes up when what was read no longer counts.
    turn: Cell<u32>,
}

struct Written {
    at: u64,
    data: Rc<Vec<u8>>,
    done: Cell<bool>,
    turn: u64,
}

/// Counts a fetch for as long as it lasts, also when nobody waits for it.
struct Fetching<'a>(&'a Cache);

impl Drop for Fetching<'_> {
    fn drop(&mut self) {
        self.0.fetches.update(|n| n - 1);
        self.0.tidy();
    }
}

/// Puts what of data is in this piece there.
fn put_over(piece: &mut [u8], from: u64, at: u64, data: &[u8]) {
    let (a, z) = (at.max(from), (at + data.len() as u64).min(from + piece.len() as u64));
    if a < z {
        piece[(a - from) as usize..(z - from) as usize].copy_from_slice(&data[(a - at) as usize..(z - at) as usize]);
    }
}

#[derive(Debug, thiserror::Error)]
#[error("block {0} is not here")]
struct Miss(u64);

/// What is the smallest that is written.
pub const SECTOR: u64 = 512;
type Step = BTreeMap<u64, [u8; SECTOR as usize]>;

/// What reads the disk now. What is written is kept here until all of it is
/// known, and is already there for who reads it.
pub struct Look<'a> {
    cache: &'a Cache,
    steps: RefCell<Vec<Step>>,
}

impl Look<'_> {
    pub fn size(&self) -> u64 {
        self.cache.disk.size()
    }

    pub fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = self.stored(at, len)?;
        let (first, last) = (at / SECTOR, (at + len as u64).div_ceil(SECTOR));
        for (n, b) in self.steps.borrow().iter().flat_map(|s| s.range(first..last)) {
            let from = n * SECTOR;
            let (a, z) = (at.max(from), (at + len as u64).min(from + SECTOR));
            out[(a - at) as usize..(z - at) as usize].copy_from_slice(&b[(a - from) as usize..(z - from) as usize]);
        }
        Ok(out)
    }

    fn stored(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let end = at.checked_add(len as u64).filter(|e| *e <= self.size());
        let Some(end) = end else { bail!("the file system of this vault is damaged") };
        let mut out = Vec::with_capacity(len);
        let blocks = self.cache.blocks.borrow();
        let mut at = at;
        while at < end {
            let Some(b) = blocks.get(&(at / BLOCK)) else { return Err(Miss(at / BLOCK).into()) };
            let from = (at % BLOCK) as usize;
            let n = (b.len() - from).min((end - at) as usize);
            out.extend_from_slice(&b[from..from + n]);
            at += n as u64;
        }
        Ok(out)
    }

    pub fn write(&self, mut at: u64, mut data: &[u8]) -> Result<()> {
        if at.checked_add(data.len() as u64).is_none_or(|e| e > self.size()) {
            bail!("the file system of this vault is damaged");
        }
        while !data.is_empty() {
            let (n, from) = (at / SECTOR, (at % SECTOR) as usize);
            let len = data.len().min(SECTOR as usize - from);
            let mut b = [0; SECTOR as usize];
            if len < b.len() {
                b.copy_from_slice(&self.read(n * SECTOR, SECTOR as usize)?);
            }
            b[from..from + len].copy_from_slice(&data[..len]);
            let mut steps = self.steps.borrow_mut();
            if steps.is_empty() {
                steps.push(Step::new());
            }
            steps.last_mut().expect("there is one").insert(n, b);
            (at, data) = (at + len as u64, &data[len..]);
        }
        Ok(())
    }

    /// What is written from here on only goes to the disk when all before it is
    /// there: wherever it stops, nothing points at what is not there.
    pub fn after(&self) {
        self.steps.borrow_mut().push(Step::new());
    }
}

/// Changes many small things that are close to each other.
pub struct Pen<'a, 'b> {
    look: &'a Look<'b>,
    at: u64,
    sector: Vec<u8>,
    changed: bool,
}

impl<'a, 'b> Pen<'a, 'b> {
    pub fn new(look: &'a Look<'b>) -> Pen<'a, 'b> {
        Pen { look, at: u64::MAX, sector: Vec::new(), changed: false }
    }

    /// What is there; it may not go over the end of a sector.
    pub fn on(&mut self, at: u64, len: usize) -> Result<&mut [u8]> {
        let (sector, from) = (at / SECTOR * SECTOR, (at % SECTOR) as usize);
        if self.at != sector {
            self.done()?;
            (self.at, self.sector) = (sector, self.look.read(sector, SECTOR as usize)?);
        }
        self.changed = true;
        Ok(&mut self.sector[from..from + len])
    }

    pub fn done(&mut self) -> Result<()> {
        if std::mem::take(&mut self.changed) {
            self.look.write(self.at, &self.sector)?;
        }
        Ok(())
    }
}

impl Cache {
    pub fn new(disk: Rc<dyn Source>) -> Cache {
        Cache { disk, blocks: RefCell::default(), last: Cell::default(), fetches: Cell::default(), written: RefCell::default(), turn: Cell::default() }
    }

    pub fn forget(&self) {
        self.blocks.borrow_mut().clear();
    }

    /// What was written since the last change was taken back.
    pub fn undone(&self) {
        self.written.borrow_mut().clear();
        self.turn.update(|t| t.wrapping_add(1));
        self.forget();
    }

    async fn fetch(&self, block: u64) -> Result<()> {
        let (end, n) = self.last.get();
        let n = if block == end { (n * 2).clamp(1, AHEAD) } else { 1 };
        let from = block * BLOCK;
        let size = (n * BLOCK).min(self.disk.size() - from);
        self.fetches.update(|n| n + 1);
        let (going, turn) = (Fetching(self), self.turn.get());
        let mut b = self.disk.read(from, size as usize).await?;
        if b.len() as u64 != size {
            bail!("the vault is shorter than it says");
        }
        if self.turn.get() != turn {
            // Then it may have what was taken back; who needs it asks again.
            return Ok(());
        }
        for w in self.written.borrow().iter() {
            put_over(&mut b, from, w.at, &w.data);
        }
        drop(going);
        self.last.set((block + n, n));
        self.blocks.borrow_mut().extend(b.chunks(BLOCK as usize).enumerate().map(|(i, c)| (block + i as u64, Rc::new(c.to_vec()))));
        Ok(())
    }

    pub async fn run<T>(&self, f: impl Fn(&Look) -> Result<T>) -> Result<T> {
        self.look(f).await.map(|(got, _)| got)
    }

    async fn look<T>(&self, f: impl Fn(&Look) -> Result<T>) -> Result<(T, Vec<Step>)> {
        // Not in between: what needs more than that at once would never end.
        if self.blocks.borrow().len() > KEEP {
            self.forget();
        }
        loop {
            let l = Look { cache: self, steps: RefCell::default() };
            match f(&l) {
                Err(e) => match e.downcast_ref::<Miss>() {
                    Some(Miss(b)) => self.fetch(*b).await?,
                    None => return Err(e),
                },
                Ok(got) => return Ok((got, l.steps.take())),
            }
        }
    }

    /// The same, and then puts on the disk what f wrote, step by step.
    pub async fn change<T>(&self, f: impl Fn(&Look) -> Result<T>) -> Result<T> {
        let (got, steps) = self.look(f).await?;
        let all = async {
            for (i, step) in steps.into_iter().filter(|s| !s.is_empty()).enumerate() {
                if i > 0 {
                    self.disk.flush().await?;
                }
                let mut parts: Vec<(u64, Vec<u8>)> = Vec::new();
                for (n, b) in step {
                    let at = n * SECTOR;
                    match parts.last_mut() {
                        Some((from, p)) if *from + p.len() as u64 == at => p.extend_from_slice(&b),
                        _ => parts.push((at, b.to_vec())),
                    }
                }
                try_join_all(parts.into_iter().map(|(at, b)| self.write(at, b))).await?;
            }
            Ok(())
        };
        let r = all.await;
        if r.is_err() {
            // Nobody knows how much of it is there.
            self.forget();
        }
        r.map(|()| got)
    }

    /// Forgets what was written when nobody can bring what was there before it.
    fn tidy(&self) {
        if self.fetches.get() == 0 {
            self.written.borrow_mut().retain(|w| !w.done.get());
        }
    }

    pub async fn write(&self, at: u64, b: Vec<u8>) -> Result<()> {
        let end = at + b.len() as u64;
        for n in at / BLOCK..end.div_ceil(BLOCK) {
            if let Some(old) = self.blocks.borrow_mut().get_mut(&n) {
                put_over(Rc::make_mut(old).as_mut_slice(), n * BLOCK, at, &b);
            }
        }
        let data = Rc::new(b.clone());
        let turn = {
            let mut l = self.written.borrow_mut();
            let turn = l.last().map_or(0, |w| w.turn + 1);
            l.push(Written { at, data, done: Cell::new(false), turn });
            turn
        };
        let r = self.disk.write(at, b).await;
        self.written.borrow().iter().filter(|w| w.turn == turn).for_each(|w| w.done.set(true));
        self.tidy();
        r
    }
}

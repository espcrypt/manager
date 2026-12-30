//! Keeps what was read last from a live vault and reads ahead of a program that
//! reads on. VeraCrypt asks for one small block at a time, also while it writes
//! (it reads the rest of a page before it changes a part), and each of those
//! would wait for the network.
//!
//! Every write goes through here too, so the cache always has the newest bytes.

use super::fail::Common;
use super::session::Later;
use super::ssh::runtime;
use anyhow::Result;
use parking_lot::{Condvar, Mutex};
use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;
use std::sync::{Arc, Weak};

/// How much goes at once. A server far away wants a lot; the card behind a small
/// board little, as everything else waits for it.
#[derive(Clone, Copy)]
pub struct Shape {
    /// Small, because a program that reads here and there needs nothing else of
    /// it, and what comes along takes the place of what the others ask for.
    pub block: u64,
    /// How many of those stay here, how many are read ahead at most, and how
    /// many next to each other are asked for together.
    pub kept: usize,
    pub ahead: u64,
    pub together: usize,
    /// What is read before anybody asks for it, at each place where a vault or a
    /// file system begins.
    pub ready: u64,
    /// How much is written at once, how much waits for that, and how many are on
    /// their way together.
    pub merge: usize,
    pub memory: usize,
    pub depth: usize,
}

/// Many small writes in different places, as when a drive is closed, take one
/// round trip together. Of big ones no more than the memory is on its way.
pub const SERVER: Shape = Shape { block: 16 << 10, kept: 4096, ahead: 256, together: 16, ready: 64 << 10, merge: 256 << 10, memory: 16 << 20, depth: 64 };
/// What waits here is saved in a few seconds, so whoever copies something sees
/// how fast it really goes.
pub const CARD: Shape = Shape { block: 8 << 10, kept: 8192, ahead: 8, together: 1, ready: 8 << 10, merge: 32 << 10, memory: 512 << 10, depth: 2 };

pub type Fetch = Box<dyn Fn(u64, usize) -> Later<Result<Vec<u8>>> + Send + Sync>;
pub type Waiting = Box<dyn Fn(u64, usize) -> Vec<Patch> + Send + Sync>;

pub struct Patch {
    pub at: u64,
    pub data: Vec<u8>,
}

/// Copies the bytes that both have from one to the other.
fn overlay(from: &[u8], from_at: u64, to: &mut [u8], to_at: u64) {
    let (start, end) = (from_at.max(to_at), (from_at + from.len() as u64).min(to_at + to.len() as u64));
    if start < end {
        to[(start - to_at) as usize..(end - to_at) as usize].copy_from_slice(&from[(start - from_at) as usize..(end - from_at) as usize]);
    }
}

pub struct ReadCache {
    size: u64,
    shape: Shape,
    fetch: Fetch,
    /// The writes that are not on the server yet.
    waiting: Waiting,
    now: Mutex<Now>,
    me: Weak<ReadCache>,
}

#[derive(Default)]
struct Now {
    /// With when each was used last.
    blocks: HashMap<u64, (u64, Arc<Block>)>,
    /// The same the other way around, so the one to forget is in front.
    ages: BTreeMap<u64, u64>,
    clock: u64,
    /// Blocks that are read ahead and on their way.
    ahead: u64,
    streams: [Stream; 32],
}

#[derive(Default)]
struct Block {
    now: Mutex<BlockNow>,
    ready: Condvar,
}

#[derive(Default)]
struct BlockNow {
    data: Vec<u8>,
    done: Option<Result<(), Common>>,
    /// Written while the block was on its way.
    late: Vec<Patch>,
}

/// A place where a program reads on.
#[derive(Clone, Copy, Default)]
struct Stream {
    /// The last block that was read, and that was asked ahead.
    last: u64,
    sent: u64,
    window: u64,
    used: u64,
}

impl Now {
    /// Forgets the block that was not used for the longest time. Those on their
    /// way stay: somebody waits for them.
    fn forget_one(&mut self) {
        let here = |i: &u64| self.blocks.get(i).is_none_or(|(_, b)| b.now.lock().done.is_some());
        if let Some((used, i)) = self.ages.iter().map(|(u, i)| (*u, *i)).find(|(_, i)| here(i)) {
            self.ages.remove(&used);
            self.blocks.remove(&i);
        }
    }
}

impl ReadCache {
    pub fn new(size: u64, shape: Shape, fetch: Fetch, waiting: Waiting) -> Arc<ReadCache> {
        Arc::new_cyclic(|me| ReadCache { size, shape, fetch, waiting, now: Mutex::default(), me: me.clone() })
    }

    pub fn read(&self, out: &mut [u8], at: u64) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let block = self.shape.block;
        let (first, last) = (at / block, (at + out.len() as u64 - 1) / block);
        let blocks = {
            let mut now = self.now.lock();
            let blocks = self.get(&mut now, first..=last, false);
            self.read_ahead(&mut now, first, last);
            blocks
        };
        for (i, b) in (first..).zip(&blocks) {
            let mut now = b.now.lock();
            while now.done.is_none() {
                b.ready.wait(&mut now);
            }
            if let Some(Err(e)) = &now.done {
                return Err(e.clone().into());
            }
            overlay(&now.data, i * block, out, at);
        }
        Ok(())
    }

    /// Reads what somebody is going to ask for soon at each of these places,
    /// without waiting for it.
    pub fn expect(&self, places: &[u64]) {
        let Shape { block, ready, .. } = self.shape;
        let mut now = self.now.lock();
        for at in places.iter().filter(|at| **at < self.size) {
            self.get(&mut now, at / block..=((at + ready).min(self.size) - 1) / block, true);
        }
    }

    /// Gives these blocks, and starts reading those that are not here.
    fn get(&self, now: &mut Now, which: RangeInclusive<u64>, ahead: bool) -> Vec<Arc<Block>> {
        let (mut all, mut missing) = (Vec::new(), Vec::new());
        for i in which {
            now.clock += 1;
            let used = now.clock;
            let b = if let Some((old, b)) = now.blocks.get_mut(&i) {
                now.ages.remove(old);
                *old = used;
                b.clone()
            } else {
                if now.blocks.len() >= self.shape.kept {
                    now.forget_one();
                }
                let b = Arc::<Block>::default();
                now.blocks.insert(i, (used, b.clone()));
                missing.push((i, b.clone()));
                b
            };
            now.ages.insert(used, i);
            all.push(b);
        }
        if ahead {
            now.ahead += missing.len() as u64;
        }
        for run in missing.chunk_by(|a, b| a.0 + 1 == b.0).flat_map(|r| r.chunks(self.shape.together)) {
            if let Some(me) = self.me.upgrade() {
                runtime().spawn(me.load(run.to_vec(), ahead));
            }
        }
        all
    }

    /// Reads blocks that are next to each other.
    async fn load(self: Arc<Self>, run: Vec<(u64, Arc<Block>)>, ahead: bool) {
        let block = self.shape.block;
        let at = run[0].0 * block;
        let len = (run.len() as u64 * block).min(self.size - at) as usize;
        // The blocks are in the list already: a write that is not in here will
        // find them there, and is added below.
        let before = (self.waiting)(at, len);
        let got = (self.fetch)(at, len).await.map_err(Common::new).map(|mut data| {
            for p in &before {
                overlay(&p.data, p.at, &mut data, at);
            }
            data.chunks(block as usize).map(Vec::from).collect::<Vec<_>>()
        });
        let (mut parts, bad) = match got {
            Ok(parts) => (parts.into_iter(), None),
            Err(e) => (Vec::new().into_iter(), Some(e)),
        };
        let mut now = self.now.lock();
        if ahead {
            now.ahead -= run.len() as u64;
        }
        for (i, b) in run {
            let mut x = b.now.lock();
            let late = std::mem::take(&mut x.late);
            if let Some(e) = &bad {
                if let Some((used, _)) = now.blocks.remove(&i) {
                    now.ages.remove(&used);
                }
                x.done = Some(Err(e.clone()));
            } else {
                x.data = parts.next().unwrap_or_default();
                for p in late {
                    overlay(&p.data, p.at, &mut x.data, i * block);
                }
                x.done = Some(Ok(()));
            }
            b.ready.notify_all();
        }
    }

    /// Asks for what comes next when a program reads on. The further it reads,
    /// the more is asked at once.
    fn read_ahead(&self, now: &mut Now, first: u64, last: u64) {
        // Windows asks for a few parts at the same time, and those can come in
        // another order.
        let (clock, near) = (now.clock, (last - first + 1) * 8);
        let on = |s: &Stream| s.used > 0 && first + near > s.last && first <= s.last + near;
        let found = now.streams.iter().position(on);
        let Some(k) = found else {
            if let Some(s) = now.streams.iter_mut().min_by_key(|s| s.used) {
                *s = Stream { last, sent: last, used: clock, window: 0 };
            }
            return;
        };
        let mut s = now.streams[k];
        s.used = clock;
        if last > s.last {
            (s.last, s.sent) = (last, s.sent.max(last));
            s.window = (s.window * 2).clamp(4, self.shape.ahead);
            // Ask again when half is used, so that the next blocks are always
            // near.
            if s.sent - last <= s.window / 2 {
                let end = (last + s.window).min(s.sent + self.shape.ahead.saturating_sub(now.ahead)).min((self.size - 1) / self.shape.block);
                if end > s.sent {
                    self.get(now, s.sent + 1..=end, true);
                    s.sent = end;
                }
            }
        }
        now.streams[k] = s;
    }

    /// Puts a write into the blocks that are here or on their way. Writes
    /// arrive one after the other, in the order in which the server gets them.
    pub fn wrote(&self, data: &[u8], at: u64) {
        if data.is_empty() {
            return;
        }
        let (block, end) = (self.shape.block, at + data.len() as u64);
        let now = self.now.lock();
        for i in at / block..=(end - 1) / block {
            let Some((_, b)) = now.blocks.get(&i) else { continue };
            let mut x = b.now.lock();
            if x.done.is_some() {
                overlay(data, at, &mut x.data, i * block);
            } else {
                let (from, to) = (at.max(i * block), end.min((i + 1) * block));
                x.late.push(Patch { at: from, data: data[(from - at) as usize..(to - at) as usize].to_vec() });
            }
        }
    }
}

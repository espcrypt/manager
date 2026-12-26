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
use std::collections::HashMap;
use std::sync::{Arc, Weak};

pub const BLOCK: u64 = 64 << 10;
/// 64 MB
const KEPT: usize = 1024;
/// 4 MB
const AHEAD: usize = 64;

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
    fetch: Fetch,
    /// The writes that are not on the server yet.
    waiting: Waiting,
    now: Mutex<Now>,
    me: Weak<ReadCache>,
}

#[derive(Default)]
struct Now {
    blocks: HashMap<u64, Arc<Block>>,
    clock: u64,
    /// Reads ahead that are on their way.
    ahead: usize,
    streams: [Stream; 8],
}

struct Block {
    now: Mutex<BlockNow>,
    ready: Condvar,
}

#[derive(Default)]
struct BlockNow {
    data: Vec<u8>,
    used: u64,
    done: Option<Result<(), Common>>,
    /// Written while the block was on its way.
    late: Vec<Patch>,
    ahead: bool,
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

impl ReadCache {
    pub fn new(size: u64, fetch: Fetch, waiting: Waiting) -> Arc<ReadCache> {
        Arc::new_cyclic(|me| ReadCache { size, fetch, waiting, now: Mutex::default(), me: me.clone() })
    }

    pub fn read(&self, out: &mut [u8], at: u64) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let (first, last) = (at / BLOCK, (at + out.len() as u64 - 1) / BLOCK);
        let blocks: Vec<_> = {
            let mut now = self.now.lock();
            now.clock += 1;
            let blocks = (first..=last).map(|i| self.get(&mut now, i, false)).collect();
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
            overlay(&now.data, i * BLOCK, out, at);
        }
        Ok(())
    }

    /// Reads what somebody is going to ask for soon, without waiting for it.
    pub fn expect(&self, places: &[u64]) {
        let mut now = self.now.lock();
        now.clock += 1;
        for at in places.iter().filter(|at| **at < self.size) {
            if !now.blocks.contains_key(&(at / BLOCK)) {
                now.ahead += 1;
                self.get(&mut now, at / BLOCK, true);
            }
        }
    }

    /// Gives a block, and starts reading it when it is not here.
    fn get(&self, now: &mut Now, i: u64, ahead: bool) -> Arc<Block> {
        if let Some(b) = now.blocks.get(&i) {
            b.now.lock().used = now.clock;
            return b.clone();
        }
        if now.blocks.len() >= KEPT {
            let oldest = now.blocks.iter().filter_map(|(i, b)| {
                let b = b.now.lock();
                b.done.is_some().then_some((b.used, *i))
            });
            if let Some((_, i)) = oldest.min() {
                now.blocks.remove(&i);
            }
        }
        let b = Arc::new(Block { now: Mutex::new(BlockNow { used: now.clock, ahead, ..Default::default() }), ready: Condvar::new() });
        now.blocks.insert(i, b.clone());
        if let Some(me) = self.me.upgrade() {
            runtime().spawn(me.load(b.clone(), i));
        }
        b
    }

    async fn load(self: Arc<Self>, b: Arc<Block>, i: u64) {
        let at = i * BLOCK;
        let len = BLOCK.min(self.size - at) as usize;
        // The block is in the list already: a write that is not in here will
        // find it there, and is added below.
        let before = (self.waiting)(at, len);
        let got = (self.fetch)(at, len).await;
        let mut now = self.now.lock();
        let mut x = b.now.lock();
        now.ahead -= usize::from(x.ahead);
        match got {
            Ok(mut data) => {
                for p in before.iter().chain(&x.late) {
                    overlay(&p.data, p.at, &mut data, at);
                }
                (x.data, x.done) = (data, Some(Ok(())));
            }
            Err(e) => {
                now.blocks.remove(&i);
                x.done = Some(Err(Common::new(e)));
            }
        }
        x.late = Vec::new();
        b.ready.notify_all();
    }

    /// Asks for what comes next when a program reads on. The further it reads,
    /// the more is asked at once.
    fn read_ahead(&self, now: &mut Now, first: u64, last: u64) {
        let on = |s: &Stream| s.used > 0 && (s.last..=s.last + 2).contains(&first);
        let found = now.streams.iter().position(on);
        let Some(k) = found else {
            if let Some(s) = now.streams.iter_mut().min_by_key(|s| s.used) {
                *s = Stream { last, sent: last, used: now.clock, window: 0 };
            }
            return;
        };
        let mut s = now.streams[k];
        s.used = now.clock;
        if last > s.last {
            (s.last, s.sent) = (last, s.sent.max(last));
            s.window = (s.window * 2).clamp(4, AHEAD as u64);
            // Ask again when half is used, so that the next blocks are always
            // near.
            if s.sent - last <= s.window / 2 {
                for i in s.sent + 1..=last + s.window {
                    if i * BLOCK >= self.size || now.ahead >= AHEAD {
                        break;
                    }
                    s.sent = i;
                    if !now.blocks.contains_key(&i) {
                        now.ahead += 1;
                        self.get(now, i, true);
                    }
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
        let now = self.now.lock();
        for i in at / BLOCK..=(at + data.len() as u64 - 1) / BLOCK {
            let Some(b) = now.blocks.get(&i) else { continue };
            let mut x = b.now.lock();
            if x.done.is_some() {
                overlay(data, at, &mut x.data, i * BLOCK);
            } else {
                x.late.push(Patch { at, data: data.to_vec() });
            }
        }
    }
}

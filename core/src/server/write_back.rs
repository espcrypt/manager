//! Sends the writes of a live vault to the server many at a time. A write is
//! answered as soon as it is in here, like the write cache of a real disk;
//! flush waits until everything before it is on the server. Without this every
//! block waits for the network, which makes a fast connection slow.
//!
//! A barrier does not wait: it only sees to it that nothing after it reaches
//! the server before everything in front of it has. So whatever happens, the
//! server has the vault as it was at some moment, never a later write without
//! an earlier one that it builds on.
//!
//! In order means that every write is behind a barrier. Then they go one at a
//! time, so what overlaps or touches the last one that still waits goes with it.
//!
//! Nothing is dropped when the server is gone for long: the callers get the
//! error, and the writes stay here and go out when the server is back.

use super::cache::Patch;
use super::fail::{Common, Fail, is};
use super::session::Later;
use super::ssh::runtime;
use anyhow::Result;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// Many small writes in different places, as when a drive is closed, take one
/// round trip together. Of big ones no more than MEMORY is on its way.
const DEPTH: usize = 64;
const MERGE: usize = 256 << 10;
const MEMORY: usize = 16 << 20;
/// No more waits than goes out in this time: macOS gives up on a disk that is
/// silent for long.
const LONGEST: f64 = 3.;
/// How many writes wait at most when they go one at a time.
const IN_ORDER: usize = 32;

/// The data, its place and its epoch.
pub type Send1 = Box<dyn Fn(Arc<Vec<u8>>, u64, u64) -> Later<Result<()>> + Send + Sync>;

pub struct WriteBack {
    send: Send1,
    in_order: bool,
    now: Mutex<Now>,
    change: Condvar,
    me: Weak<WriteBack>,
}

#[derive(Default)]
struct Now {
    /// Everything that is not on the server, oldest first.
    waiting: VecDeque<Waiting>,
    bytes: usize,
    busy: usize,
    seq: u64,
    /// How many barriers there were.
    epoch: u64,
    /// Sending fails at the moment.
    stuck: Option<Common>,
    /// Sending will never work again.
    dead: Option<Common>,
    ending: bool,
    /// How fast it goes: sent bytes since then, and the bytes a second before.
    since: Option<Instant>,
    sent: usize,
    speed: f64,
}

struct Waiting {
    at: u64,
    data: Arc<Vec<u8>>,
    seq: u64,
    /// Writes of a later epoch wait until all of an earlier one are there.
    epoch: u64,
    /// On its way: the data may not change any more.
    sent: bool,
    born: Instant,
}

impl Waiting {
    fn end(&self) -> u64 {
        self.at + self.data.len() as u64
    }

    /// Takes a write in that overlaps or touches this one, and tells how much
    /// that added.
    fn join(&mut self, data: &[u8], at: u64) -> Option<usize> {
        let end = at + data.len() as u64;
        let (from, size) = (self.at.min(at), (self.end().max(end) - self.at.min(at)) as usize);
        if self.sent || at > self.end() || end < self.at || size > MERGE {
            return None;
        }
        let all = Arc::make_mut(&mut self.data);
        let old = all.len();
        all.resize(size, 0);
        all.copy_within(..old, (self.at - from) as usize);
        all[(at - from) as usize..][..data.len()].copy_from_slice(data);
        self.at = from;
        Some(size - old)
    }
}

impl Now {
    /// How much may wait.
    fn room(&self) -> usize {
        if self.speed == 0. { MEMORY / 2 } else { ((self.speed * LONGEST) as usize).clamp(MEMORY / 4, MEMORY) }
    }

    fn measure(&mut self, n: usize) {
        self.sent += n;
        let took = self.since.map(|s| s.elapsed().as_secs_f64()).unwrap_or_default();
        if took > 0.3 {
            let now = self.sent as f64 / took;
            self.speed = if self.speed > 0. { (now + self.speed) / 2. } else { now };
            (self.sent, self.since) = (0, Some(Instant::now()));
        }
    }

    fn failed(&self) -> Result<()> {
        self.dead.as_ref().or(self.stuck.as_ref()).map_or(Ok(()), |e| Err(e.clone().into()))
    }

    /// The oldest write that may go out now, if any.
    fn next(&mut self) -> Option<&mut Waiting> {
        let epoch = self.waiting.front()?.epoch;
        self.waiting.iter_mut().take_while(|p| p.epoch == epoch).find(|p| !p.sent)
    }
}

impl WriteBack {
    pub fn new(send: Send1, in_order: bool) -> Arc<WriteBack> {
        Arc::new_cyclic(|me| WriteBack { send, in_order, now: Mutex::default(), change: Condvar::new(), me: me.clone() })
    }

    pub fn write(&self, data: &[u8], at: u64) -> Result<()> {
        let mut q = self.now.lock();
        let end = at + data.len() as u64;
        loop {
            if let Some(e) = &q.dead {
                return Err(e.clone().into());
            }
            if self.in_order {
                // It never gets further ahead of the server than this.
                if q.waiting.front().is_none_or(|p| p.born.elapsed().as_secs_f64() < LONGEST) {
                    if let Some(more) = q.waiting.back_mut().and_then(|p| p.join(data, at)) {
                        q.bytes += more;
                        return Ok(());
                    }
                    if q.waiting.len() < IN_ORDER {
                        q.epoch += 1;
                        break;
                    }
                }
                if let Some(e) = &q.stuck {
                    return Err(e.clone().into());
                }
                self.change.wait(&mut q);
                continue;
            }
            let epoch = q.epoch;
            // The newest write that shares bytes with this one. A barrier
            // between them keeps the two in order.
            let over = q.waiting.iter_mut().rev().find(|p| at < p.end() && p.at < end).filter(|p| p.epoch == epoch);
            let mut clash = false;
            if let Some(p) = over {
                if !p.sent && at >= p.at && end <= p.end() {
                    let from = (at - p.at) as usize;
                    Arc::make_mut(&mut p.data)[from..from + data.len()].copy_from_slice(data);
                    return Ok(());
                }
                clash = true;
            }
            // The server may do two writes in any order, so writes to the same
            // place go one after the other.
            if !clash && (q.bytes == 0 || q.bytes + data.len() <= q.room()) {
                break;
            }
            if let Some(e) = &q.stuck {
                return Err(e.clone().into());
            }
            self.change.wait(&mut q);
        }
        if q.bytes == 0 {
            (q.since, q.sent) = (Some(Instant::now()), 0);
        }
        q.bytes += data.len();
        let epoch = q.epoch;
        if let Some(p) = q.waiting.back_mut()
            && !p.sent
            && p.epoch == epoch
            && p.end() == at
            && p.data.len() + data.len() <= MERGE
        {
            Arc::make_mut(&mut p.data).extend_from_slice(data);
            return Ok(());
        }
        q.seq += 1;
        let seq = q.seq;
        q.waiting.push_back(Waiting { at, data: Arc::new(data.to_vec()), seq, epoch, sent: false, born: Instant::now() });
        self.start(&mut q);
        Ok(())
    }

    /// Adds a worker when there is something for it to do.
    fn start(&self, q: &mut Now) {
        if q.busy < DEPTH
            && q.next().is_some()
            && let Some(me) = self.me.upgrade()
        {
            q.busy += 1;
            runtime().spawn(me.work());
        }
    }

    /// Keeps the writes after it behind those before it, without waiting.
    pub fn barrier(&self) -> Result<()> {
        let mut q = self.now.lock();
        if q.waiting.back().is_some_and(|p| p.epoch == q.epoch) {
            q.epoch += 1;
        }
        q.failed()
    }

    fn take(&self) -> Option<(u64, Arc<Vec<u8>>, u64, u64)> {
        let mut q = self.now.lock();
        let dead = q.dead.is_some();
        let next = q.next().filter(|_| !dead).map(|p| {
            p.sent = true;
            (p.seq, p.data.clone(), p.at, p.epoch)
        });
        match &next {
            Some(_) => self.start(&mut q),
            None => q.busy -= 1,
        }
        self.change.notify_all();
        next
    }

    async fn work(self: Arc<Self>) {
        while let Some((seq, data, at, epoch)) = self.take() {
            let n = data.len();
            while let Err(e) = (self.send)(data.clone(), at, epoch).await {
                {
                    let mut q = self.now.lock();
                    let last = q.ending || is(&e, Fail::Lost) || is(&e, Fail::Closed);
                    let e = Common::new(e);
                    if last {
                        q.dead.get_or_insert(e.clone());
                    }
                    q.stuck = Some(e);
                    self.change.notify_all();
                }
                for _ in 0..20 {
                    if self.last() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if self.dead() {
                    break;
                }
            }
            let mut q = self.now.lock();
            if q.dead.is_some() {
                continue;
            }
            q.stuck = None;
            q.waiting.retain(|p| p.seq != seq);
            q.bytes -= n;
            q.measure(n);
            self.change.notify_all();
        }
    }

    fn dead(&self) -> bool {
        self.now.lock().dead.is_some()
    }

    fn last(&self) -> bool {
        let q = self.now.lock();
        q.dead.is_some() || q.ending
    }

    /// Copies the parts of this range that are not on the server yet, oldest
    /// first.
    pub fn waiting(&self, at: u64, len: usize) -> Vec<Patch> {
        let end = at + len as u64;
        let part = |p: &Waiting| {
            let (from, to) = (p.at.max(at), p.end().min(end));
            (from < to).then(|| Patch { at: from, data: p.data[(from - p.at) as usize..(to - p.at) as usize].to_vec() })
        };
        self.now.lock().waiting.iter().filter_map(part).collect()
    }

    /// Waits until every write from before this call is on the server.
    pub fn flush(&self) -> Result<()> {
        let mut q = self.now.lock();
        let last = q.seq;
        loop {
            if let Some(e) = &q.dead {
                return Err(e.clone().into());
            }
            if q.waiting.front().is_none_or(|p| p.seq > last) {
                return Ok(());
            }
            if let Some(e) = &q.stuck {
                return Err(e.clone().into());
            }
            self.change.wait(&mut q);
        }
    }

    /// Makes a failing write final instead of trying it again.
    pub fn end(&self) {
        let mut q = self.now.lock();
        (q.ending, q.stuck) = (true, None);
        self.change.notify_all();
    }
}

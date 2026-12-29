//! Keeps what a machine writes on this computer first, and sends it to the
//! server in the background. Setting up a system writes and saves many
//! thousands of small things, one after the other, and that is slow when each
//! of them waits for the server a few times.
//!
//! This is only for a system that is still being set up. Meanwhile the server
//! has a mix of old and new, so nobody may use the machine from there until
//! wait says that everything arrived. When it never does, the setup has to
//! start over.
//!
//! QEMU has encrypted what comes in here, so what waits here is the same as
//! what the server gets. The file has no name: nothing of it stays when this
//! program ends, however that happens.

use super::live::{LiveDisk, Log};
use super::nbd::{Do, REPLY, REQUEST, refused};
use super::old_image::offer;
use super::session::{Bridge, Dial, Later};
use super::ssh::Stream;
use super::traffic::Moved;
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, bail};
use parking_lot::{Condvar, Mutex};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, split};

const BLOCK: usize = 64 << 10;
/// QEMU never reads or writes a part of this.
const UNIT: usize = 512;
/// What was written just now is mostly written again soon, such as the journal
/// and the tables of the disk. Those go once, at the end.
const QUIET: Duration = Duration::from_secs(2);
const SECOND: Duration = Duration::from_secs(1);
/// What the machine reads from the server waits behind what is on its way
/// there. So while it runs, that is no more than the line takes in this time.
const MOMENT: Duration = Duration::from_millis(100);

struct Block {
    /// Its place in the file.
    slot: u32,
    /// Which units of it are here, a bit for each.
    have: u128,
    turn: u64,
    at: Instant,
}

#[derive(Default)]
struct Now {
    /// Everything that the server does not have yet.
    blocks: HashMap<u64, Block>,
    /// The same by when they were last written, the oldest first.
    turns: BTreeMap<u64, u64>,
    turn: u64,
    free: Vec<u32>,
    slots: u32,
    /// Bytes that wait here.
    left: u64,
    /// How many writes wait for room.
    waiting: usize,
    /// Nothing is written any more, so everything can go.
    last: bool,
    /// Nobody wants it any more.
    dropped: bool,
    /// Why sending does not work at the moment.
    trouble: String,
    end: Option<Result<()>>,
}

pub struct Stash {
    disk: Arc<LiveDisk>,
    file: std::fs::File,
    /// How many blocks may wait here.
    most: u32,
    now: Mutex<Now>,
    change: Condvar,
}

/// The bits of these units.
fn bits(from: usize, count: usize) -> u128 {
    (u128::MAX >> (128 - count)) << from
}

/// The first units that are the same as the one at from: how many, and whether
/// they are here.
fn run(have: u128, from: usize, end: usize) -> (usize, bool) {
    let here = have >> from & 1 == 1;
    let rest = (if here { !have } else { have }) >> from;
    ((rest.trailing_zeros() as usize).min(end - from), here)
}

impl Stash {
    /// Connects to a disk of the server. The file comes in dir and does not get
    /// larger than most bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn open(ctx: &Ctx, name: &str, export: &str, size: i64, dial: Dial, log: Log, dir: &Path, most: u64) -> Result<Arc<Stash>> {
        let file = tempfile::tempfile_in(dir)?;
        let disk = LiveDisk::open(ctx, name, export, size, Box::new(move |_| dial()), log)?;
        let most = u32::try_from(most / BLOCK as u64).unwrap_or(u32::MAX).max(1);
        let s = Arc::new(Stash { disk, file, most, now: Mutex::default(), change: Condvar::new() });
        let me = s.clone();
        std::thread::spawn(move || {
            let r = me.send();
            let failed = r.as_ref().err().map(|e| format!("{e:#}"));
            {
                let mut now = me.now.lock();
                now.trouble = failed.clone().unwrap_or_default();
                now.end = Some(r);
            }
            me.change.notify_all();
            if failed.is_some() {
                // The server lets one at a time use the disk.
                let _ = me.disk.close();
            }
        });
        Ok(s)
    }

    pub fn moved(&self) -> &Moved {
        self.disk.moved()
    }

    /// How many bytes the server does not have yet, and what is in the way.
    pub fn left(&self) -> (u64, String) {
        let now = self.now.lock();
        (now.left, now.trouble.clone())
    }

    /// Waits until the server has everything on its disk; None when that takes
    /// longer than this. Nothing may be written any more.
    pub fn wait(&self, long: Duration) -> Option<Result<()>> {
        let mut now = self.now.lock();
        now.last = true;
        if now.end.is_none() {
            self.change.notify_all();
            self.change.wait_for(&mut now, long);
        }
        let end = now.end.take();
        now.dropped |= end.is_some();
        end
    }

    /// Forgets everything that the server does not have yet.
    pub fn drop_it(&self) {
        self.now.lock().dropped = true;
        self.change.notify_all();
    }

    fn write(&self, data: &[u8], at: u64) -> Result<()> {
        let mut done = 0;
        while done < data.len() {
            let place = at + done as u64;
            let from = (place % BLOCK as u64) as usize;
            let n = (BLOCK - from).min(data.len() - done);
            self.put(place / BLOCK as u64, from, &data[done..done + n])?;
            done += n;
        }
        Ok(())
    }

    /// Writes a part of one block.
    fn put(&self, i: u64, from: usize, part: &[u8]) -> Result<()> {
        let mut now = self.now.lock();
        let slot = loop {
            if now.dropped || now.end.is_some() {
                bail!("the disk is closed");
            }
            if let Some(b) = now.blocks.get(&i) {
                break b.slot;
            }
            if let Some(slot) = now.free.pop() {
                break slot;
            }
            if now.slots < self.most {
                now.slots += 1;
                break now.slots - 1;
            }
            now.waiting += 1;
            self.change.notify_all();
            self.change.wait(&mut now);
            now.waiting -= 1;
        };
        let wrote = util::write_all_at(&self.file, part, u64::from(slot) * BLOCK as u64 + from as u64);
        let now = &mut *now;
        if let Err(e) = wrote {
            if !now.blocks.contains_key(&i) {
                now.free.push(slot);
            }
            now.trouble = format!("this computer cannot keep the new system: {e}");
            return Err(e.into());
        }
        now.turn += 1;
        let turn = now.turn;
        let b = now.blocks.entry(i).or_insert(Block { slot, have: 0, turn, at: Instant::now() });
        now.turns.remove(&b.turn);
        now.turns.insert(turn, i);
        let had = b.have.count_ones();
        b.have |= bits(from / UNIT, part.len() / UNIT);
        now.left += u64::from(b.have.count_ones() - had) * UNIT as u64;
        (b.turn, b.at) = (turn, Instant::now());
        Ok(())
    }

    fn read(&self, out: &mut [u8], at: u64) -> Result<()> {
        // First what is here: a block that goes away meanwhile is on the server
        // when that is asked.
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        {
            let now = self.now.lock();
            let mut done = 0;
            while done < out.len() {
                let place = at + done as u64;
                let from = (place % BLOCK as u64) as usize;
                let end = (from + out.len() - done).min(BLOCK);
                let b = now.blocks.get(&(place / BLOCK as u64));
                let (units, here) = run(b.map_or(0, |b| b.have), from / UNIT, end / UNIT);
                let n = units * UNIT;
                match b.filter(|_| here) {
                    Some(b) => util::read_exact_at(&self.file, &mut out[done..done + n], u64::from(b.slot) * BLOCK as u64 + from as u64)?,
                    None => match gaps.last_mut().filter(|g| g.1 == done) {
                        Some(g) => g.1 += n,
                        None => gaps.push((done, done + n)),
                    },
                }
                done += n;
            }
        }
        for (from, to) in gaps {
            self.disk.read_at(&mut out[from..to], at + from as u64)?;
        }
        Ok(())
    }

    /// Takes the block that was written longest ago, when it is time for it.
    /// None when there is nothing left to do.
    fn next(&self, data: &mut [u8]) -> Result<Option<(u64, u64, u128)>> {
        let mut now = self.now.lock();
        loop {
            if now.dropped {
                bail!("it was stopped");
            }
            let first = now.turns.values().next().and_then(|i| Some((*i, now.blocks.get(i)?)));
            match first {
                Some((i, b)) if now.last || now.waiting > 0 || b.at.elapsed() > QUIET => {
                    util::read_exact_at(&self.file, &mut data[..end_of(b.have)], u64::from(b.slot) * BLOCK as u64)?;
                    return Ok(Some((i, b.turn, b.have)));
                }
                None if now.last => return Ok(None),
                _ => {}
            }
            self.change.wait_for(&mut now, SECOND / 5);
        }
    }

    /// Sends everything to the server, until nothing more comes.
    fn send(&self) -> Result<()> {
        let mut data = vec![0; BLOCK];
        let (mut sent, mut most, mut since) = (0, 4 * BLOCK, Instant::now());
        while let Some((i, turn, have)) = self.next(&mut data)? {
            if sent == 0 {
                since = Instant::now();
            }
            sent += have.count_ones() as usize * UNIT;
            let mut from = 0;
            while from < BLOCK / UNIT {
                let (n, here) = run(have, from, BLOCK / UNIT);
                let part = &data[from * UNIT..(from + n) * UNIT];
                // While the server is away or full, this waits for it.
                while here && let Err(e) = self.disk.write_at(part, i * BLOCK as u64 + (from * UNIT) as u64) {
                    self.pause(&e)?;
                }
                from += n;
            }
            if sent >= most && !self.now.lock().last {
                if let Err(e) = self.disk.arrive() {
                    self.pause(&e)?;
                }
                most = if since.elapsed() < MOMENT { most * 2 } else { most / 2 }.clamp(BLOCK, 128 * BLOCK);
                sent = 0;
            }
            let mut now = self.now.lock();
            let now = &mut *now;
            now.trouble.clear();
            // When it was written again meanwhile, it has to go again.
            if let Some(b) = now.blocks.get(&i).filter(|b| b.turn == turn) {
                now.left -= u64::from(b.have.count_ones()) * UNIT as u64;
                now.free.push(b.slot);
                now.blocks.remove(&i);
                now.turns.remove(&turn);
                self.change.notify_all();
            }
        }
        // The server says only once that something could not be saved, so after
        // that nothing helps. It being away does pass.
        while let Err(e) = self.disk.flush().and_then(|()| self.disk.finish()) {
            if refused(&e).is_some() {
                return Err(e);
            }
            self.pause(&e)?;
        }
        self.disk.close()
    }

    fn pause(&self, why: &anyhow::Error) -> Result<()> {
        let mut now = self.now.lock();
        now.trouble = format!("{why:#}");
        if !now.dropped {
            self.change.wait_for(&mut now, SECOND);
        }
        if now.dropped {
            bail!("it was stopped");
        }
        Ok(())
    }

    /// A door for QEMU to this disk.
    pub fn door(self: &Arc<Self>, export: &str) -> Result<Bridge> {
        let (me, export) = (self.clone(), export.to_string());
        let dial = move || -> Later<Result<Stream>> {
            let (here, there) = tokio::io::duplex(1 << 20);
            tokio::spawn(me.clone().serve(there, export.clone()));
            Box::pin(async move { Ok(Box::new(here) as Stream) })
        };
        Bridge::new(Arc::new(dial))
    }

    /// Speaks just enough NBD for QEMU to use the disk.
    async fn serve(self: Arc<Self>, mut c: DuplexStream, export: String) -> Result<()> {
        // It can save.
        if !offer(&mut c, &export, self.disk.size(), 5).await? {
            return Ok(());
        }
        let (mut from, to) = split(c);
        let to = Arc::new(tokio::sync::Mutex::new(to));
        loop {
            let magic = from.read_u32().await?;
            let (_, kind) = (from.read_u16().await?, from.read_u16().await?);
            let (handle, at, len) = (from.read_u64().await?, from.read_u64().await?, from.read_u32().await? as usize);
            if magic != REQUEST || kind == Do::Leave as u16 || len > 64 << 20 {
                return Ok(());
            }
            let mut data = vec![0; if kind == Do::Flush as u16 { 0 } else { len }];
            if kind == Do::Write as u16 {
                from.read_exact(&mut data).await?;
            }
            let (me, to) = (self.clone(), to.clone());
            tokio::spawn(async move {
                // It can wait for the disk here, or for the server.
                let r = tokio::task::spawn_blocking(move || me.answer(kind, at, data)).await;
                let (code, data) = match r {
                    Ok(Ok(data)) => (0u32, data),
                    Ok(Err(e)) if e.is::<Unknown>() => (22, vec![]),
                    _ => (5, vec![]),
                };
                let head = [&REPLY.to_be_bytes()[..], &code.to_be_bytes(), &handle.to_be_bytes()].concat();
                to.lock().await.write_all(&[head, data].concat()).await
            });
        }
    }

    fn answer(&self, kind: u16, at: u64, mut data: Vec<u8>) -> Result<Vec<u8>> {
        let end = at.checked_add(data.len() as u64);
        if !at.is_multiple_of(UNIT as u64) || !data.len().is_multiple_of(UNIT) || end.is_none_or(|end| end > self.disk.size()) {
            return Err(Unknown.into());
        }
        match kind {
            k if k == Do::Read as u16 => self.read(&mut data, at).map(|()| data),
            k if k == Do::Write as u16 => self.write(&data, at).map(|()| vec![]),
            // Nothing here outlives this program anyway.
            k if k == Do::Flush as u16 => Ok(vec![]),
            _ => Err(Unknown.into()),
        }
    }
}

/// Something that this disk does not do.
#[derive(Debug, thiserror::Error)]
#[error("this request is not known")]
struct Unknown;

/// Where the last unit that is here ends.
fn end_of(have: u128) -> usize {
    (128 - have.leading_zeros() as usize) * UNIT
}

//! A disk of a server, block by block. Many requests go over one connection at
//! once; the answers come back in any order.

use super::fail::{Fail, inner};
use super::ssh::{Stream, runtime};
use anyhow::{Result, bail};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::sync::{Notify, oneshot};
use tokio::task::{JoinHandle, JoinSet};

pub const MAGIC: u64 = 0x4e42444d41474943;
pub const OPTION: u64 = 0x49484156454f5054;
pub const OPTION_REPLY: u64 = 0x3e889045565a9;
pub const REQUEST: u32 = 0x25609513;
pub const REPLY: u32 = 0x67446698;

/// Requests up to this size go out together with others that wait.
const SMALL: usize = 16 << 10;
/// While somebody reads, no more of large writes is on its way than this. All
/// that is on its way is in front of what is asked for next.
const POLITE: usize = 512 << 10;
const READS: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Do {
    Read = 0,
    Write = 1,
    Leave = 2,
    Flush = 3,
}

/// An answer of the disk service itself: the connection is fine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the disk of the server is full")]
    Full,
    #[error("the disk of the server cannot be read or written")]
    Broken,
    #[error("the disk service reports error {0}")]
    Other(u32),
}

pub fn refused(e: &anyhow::Error) -> Option<Refused> {
    inner(e).chain().find_map(|c| c.downcast_ref()).copied()
}

struct Call {
    /// How many bytes go there, and come back.
    sent: usize,
    back: usize,
    tell: oneshot::Sender<Result<Vec<u8>>>,
}

#[derive(Default)]
struct Calls {
    last: u64,
    /// By handle.
    open: HashMap<u64, Call>,
    broken: Option<String>,
    /// Bytes of writes that were not answered yet.
    on_way: usize,
    read: Option<Instant>,
}

impl Calls {
    fn broke(&self) -> anyhow::Error {
        match self.broken.as_deref() {
            Some(why) if !why.is_empty() => Fail::Gone.with(format_args!(": {why}")),
            _ => Fail::Gone.into(),
        }
    }

    fn fail(&mut self, why: String) {
        self.broken.get_or_insert(why);
        for (_, call) in std::mem::take(&mut self.open) {
            let _ = call.tell.send(Err(self.broke()));
        }
    }

    /// Whether a large write has to wait for those before it.
    fn hold_back(&self) -> bool {
        self.broken.is_none() && self.on_way > POLITE && self.read.is_some_and(|r| r.elapsed() < READS)
    }
}

pub struct Nbd {
    pub size: u64,
    to: tokio::sync::Mutex<Option<WriteHalf<Stream>>>,
    /// Large writes wait here for each other. What is small, such as asking for
    /// a read, only waits for the one that is going out.
    large: tokio::sync::Mutex<()>,
    /// Small requests that whoever sends next takes along.
    small: Mutex<Vec<u8>>,
    calls: Arc<Mutex<Calls>>,
    answered: Arc<Notify>,
    listen: JoinHandle<()>,
}

impl Drop for Nbd {
    fn drop(&mut self) {
        self.listen.abort();
        // The SSH library needs the runtime when a stream ends, and this can be
        // dropped by any thread.
        let _in = runtime().enter();
        *self.to.get_mut() = None;
    }
}

async fn hear(mut from: BufReader<ReadHalf<Stream>>, calls: Arc<Mutex<Calls>>, answered: Arc<Notify>) {
    let run = async {
        loop {
            if from.read_u32().await? != REPLY {
                bail!("the disk service gave an unknown answer");
            }
            let (code, handle) = (from.read_u32().await?, from.read_u64().await?);
            let call = {
                let mut c = calls.lock();
                let call = c.open.remove(&handle);
                c.on_way = c.on_way.saturating_sub(call.as_ref().map_or(0, |c| c.sent));
                call
            };
            let Some(call) = call else { bail!("the disk service answered something that was not asked") };
            answered.notify_one();
            let answer = match code {
                0 => {
                    let mut b = vec![0; call.back];
                    if let Err(e) = from.read_exact(&mut b).await {
                        let _ = call.tell.send(Err(Fail::Gone.into()));
                        return Err(e.into());
                    }
                    Ok(b)
                }
                28 => Err(Refused::Full.into()),
                5 => Err(Refused::Broken.into()),
                n => Err(Refused::Other(n).into()),
            };
            let _ = call.tell.send(answer);
        }
    };
    let Err::<(), _>(e) = run.await else { return };
    calls.lock().fail(format!("{e:#}"));
    answered.notify_one();
}

impl Nbd {
    pub async fn open(pipe: Stream, export: &str) -> Result<Nbd> {
        let (from, mut to) = split(pipe);
        let mut from = BufReader::with_capacity(256 << 10, from);
        let hello = async { Ok::<_, std::io::Error>((from.read_u64().await?, from.read_u64().await?, from.read_u16().await?)) };
        let (magic, option, flags) = hello.await.map_err(|e| anyhow::Error::from(e).context("the disk service does not answer"))?;
        if magic != MAGIC || option != OPTION || flags & 1 == 0 {
            bail!("the disk service speaks an unknown version");
        }
        let mut ask = u32::from(flags & 3).to_be_bytes().to_vec();
        ask.extend(OPTION.to_be_bytes());
        ask.extend(7u32.to_be_bytes());
        ask.extend((export.len() as u32 + 6).to_be_bytes());
        ask.extend((export.len() as u32).to_be_bytes());
        ask.extend(export.as_bytes());
        ask.extend(0u16.to_be_bytes());
        to.write_all(&ask).await?;
        to.flush().await?;
        let mut size = 0;
        loop {
            let magic = from.read_u64().await?;
            let (_, kind, len) = (from.read_u32().await?, from.read_u32().await?, from.read_u32().await?);
            if magic != OPTION_REPLY || len > 1 << 20 {
                bail!("the disk service gave an unknown answer");
            }
            let mut data = vec![0; len as usize];
            from.read_exact(&mut data).await?;
            match (kind, &data[..]) {
                (1, _) => break,
                (3, [0, 0, rest @ ..]) if rest.len() >= 10 => size = u64::from_be_bytes(rest[..8].try_into()?),
                (k, d) if k >> 31 == 1 => bail!("the disk service refused: {}", String::from_utf8_lossy(d)),
                _ => {}
            }
        }
        let calls = Arc::<Mutex<Calls>>::default();
        let answered = Arc::<Notify>::default();
        let listen = tokio::spawn(hear(from, calls.clone(), answered.clone()));
        let (large, small) = Default::default();
        Ok(Nbd { size, to: tokio::sync::Mutex::new(Some(to)), large, small, calls, answered, listen })
    }

    async fn send(&self, what: Do, handle: u64, at: u64, len: u32, data: &[u8]) -> std::io::Result<()> {
        let mut b = Vec::with_capacity(28 + data.len());
        b.extend(REQUEST.to_be_bytes());
        b.extend(0u16.to_be_bytes());
        b.extend((what as u16).to_be_bytes());
        b.extend(handle.to_be_bytes());
        b.extend(at.to_be_bytes());
        b.extend(len.to_be_bytes());
        b.extend(data);
        let large = b.len() > SMALL;
        let _turn = if large { Some(self.large.lock().await) } else { None };
        if large {
            while self.calls.lock().hold_back() {
                self.answered.notified().await;
            }
        }
        self.calls.lock().on_way += data.len();
        if !large {
            self.small.lock().append(&mut b);
        }
        let mut to = self.to.lock().await;
        if !large {
            b = std::mem::take(&mut *self.small.lock());
        }
        if b.is_empty() {
            // Somebody took it along.
            return Ok(());
        }
        let to = to.as_mut().ok_or(std::io::ErrorKind::NotConnected)?;
        to.write_all(&b).await?;
        to.flush().await
    }

    async fn call(&self, what: Do, at: u64, len: u32, data: &[u8]) -> Result<Vec<u8>> {
        let (tell, answer) = oneshot::channel();
        let handle = {
            let mut c = self.calls.lock();
            if c.broken.is_some() {
                return Err(c.broke());
            }
            c.last += 1;
            if what == Do::Read {
                c.read = Some(Instant::now());
            }
            let back = if what == Do::Read { len as usize } else { 0 };
            let handle = c.last;
            c.open.insert(handle, Call { sent: data.len(), back, tell });
            handle
        };
        if let Err(e) = self.send(what, handle, at, len, data).await {
            self.fail(e.to_string());
        }
        answer.await.unwrap_or_else(|_| Err(Fail::Gone.into()))
    }

    pub async fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        self.call(Do::Read, at, len as u32, &[]).await
    }

    pub async fn write(&self, at: u64, data: &[u8]) -> Result<()> {
        self.call(Do::Write, at, data.len() as u32, data).await.map(drop)
    }

    pub async fn flush(&self) -> Result<()> {
        self.call(Do::Flush, 0, 0, &[]).await.map(drop)
    }

    /// Fails everything that still waits, and everything after it.
    pub fn break_now(&self) {
        self.listen.abort();
        self.fail(String::new());
    }

    fn fail(&self, why: String) {
        self.calls.lock().fail(why);
        self.answered.notify_one();
    }

    pub async fn close(&self) {
        let _ = self.send(Do::Leave, 0, 0, 0, &[]).await;
        if let Some(mut to) = self.to.lock().await.take() {
            let _ = to.shutdown().await;
        }
        self.break_now();
    }

    /// Moves count blocks, depth at a time, to measure the speed.
    pub fn stream(self: &Arc<Self>, write: bool, block: usize, count: u64, depth: usize) -> Result<()> {
        let next = Arc::new(AtomicU64::new(0));
        let data: Arc<Vec<u8>> = Arc::new((0..block).map(|i| (i * 7 + (i >> 8)) as u8).collect());
        runtime().block_on(async {
            let mut tasks = JoinSet::new();
            for _ in 0..depth {
                let (me, next, data) = (self.clone(), next.clone(), data.clone());
                tasks.spawn(async move {
                    loop {
                        let i = next.fetch_add(1, Relaxed);
                        if i >= count {
                            return anyhow::Ok(());
                        }
                        let at = i * block as u64;
                        if write { me.write(at, &data).await? } else { me.read(at, block).await.map(drop)? }
                    }
                });
            }
            while let Some(r) = tasks.join_next().await {
                r??;
            }
            Ok(())
        })
    }
}

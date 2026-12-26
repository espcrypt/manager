//! A disk of a server, block by block. Many requests go over one connection at
//! once; the answers come back in any order.

use super::fail::{Fail, inner};
use super::ssh::{Stream, runtime};
use anyhow::{Result, bail};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf, split};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

pub const MAGIC: u64 = 0x4e42444d41474943;
pub const OPTION: u64 = 0x49484156454f5054;
pub const OPTION_REPLY: u64 = 0x3e889045565a9;
pub const REQUEST: u32 = 0x25609513;
pub const REPLY: u32 = 0x67446698;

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

type Answer = oneshot::Sender<Result<Vec<u8>>>;

#[derive(Default)]
struct Calls {
    last: u64,
    /// By handle: how many bytes the answer has, and who waits for it.
    open: HashMap<u64, (usize, Answer)>,
    broken: Option<String>,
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
        for (_, (_, tell)) in std::mem::take(&mut self.open) {
            let _ = tell.send(Err(self.broke()));
        }
    }
}

pub struct Nbd {
    pub size: u64,
    to: tokio::sync::Mutex<Option<WriteHalf<Stream>>>,
    calls: Arc<Mutex<Calls>>,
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

async fn hear(mut from: BufReader<ReadHalf<Stream>>, calls: Arc<Mutex<Calls>>) {
    let run = async {
        loop {
            if from.read_u32().await? != REPLY {
                bail!("the disk service gave an unknown answer");
            }
            let (code, handle) = (from.read_u32().await?, from.read_u64().await?);
            let call = calls.lock().open.remove(&handle);
            let Some((len, tell)) = call else { bail!("the disk service answered something that was not asked") };
            let answer = match code {
                0 => {
                    let mut b = vec![0; len];
                    if let Err(e) = from.read_exact(&mut b).await {
                        let _ = tell.send(Err(Fail::Gone.into()));
                        return Err(e.into());
                    }
                    Ok(b)
                }
                28 => Err(Refused::Full.into()),
                5 => Err(Refused::Broken.into()),
                n => Err(Refused::Other(n).into()),
            };
            let _ = tell.send(answer);
        }
    };
    let Err::<(), _>(e) = run.await else { return };
    calls.lock().fail(format!("{e:#}"));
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
        let listen = tokio::spawn(hear(from, calls.clone()));
        Ok(Nbd { size, to: tokio::sync::Mutex::new(Some(to)), calls, listen })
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
        let mut to = self.to.lock().await;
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
            let (handle, back) = (c.last, if what == Do::Read { len as usize } else { 0 });
            c.open.insert(handle, (back, tell));
            handle
        };
        if let Err(e) = self.send(what, handle, at, len, data).await {
            self.calls.lock().fail(e.to_string());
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
        self.calls.lock().fail(String::new());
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

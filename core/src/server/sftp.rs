//! Files on a server. Big ones go many blocks at a time: with one at a time,
//! every block would wait for the network.

use super::fail::Fail;
use super::ssh::{Client, runtime};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow, bail};
use russh_sftp::client::error::Error as Wrong;
use russh_sftp::client::rawsession::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode};
use std::collections::VecDeque;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

/// So much is on its way at once.
const FLYING: usize = 8 << 20;
const SMALL: usize = 32 << 10;

pub struct Files {
    raw: RawSftpSession,
    /// The largest block of one request.
    block: usize,
    sync: bool,
    posix: bool,
    dead: AtomicBool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Meta {
    pub size: u64,
    /// The permissions, without the kind of file.
    pub mode: u32,
    pub modified: i64,
    pub dir: bool,
    pub link: bool,
    pub file: bool,
}

impl From<FileAttributes> for Meta {
    fn from(a: FileAttributes) -> Meta {
        let kind = a.permissions.unwrap_or_default() & 0o170000;
        Meta {
            size: a.size.unwrap_or_default(),
            mode: a.permissions.unwrap_or_default() & 0o777,
            modified: a.mtime.unwrap_or_default().into(),
            dir: kind == 0o040000,
            link: kind == 0o120000,
            file: kind == 0o100000,
        }
    }
}

fn say(e: Wrong) -> anyhow::Error {
    match e {
        Wrong::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => Fail::NotThere.into(),
            StatusCode::PermissionDenied => Fail::Denied.into(),
            StatusCode::NoConnection | StatusCode::ConnectionLost => Fail::Gone.into(),
            c if s.error_message.is_empty() || s.error_message == "Failure" => anyhow!("the server could not do this ({c})"),
            _ => anyhow!("{}", s.error_message),
        },
        Wrong::Limited(s) => anyhow!("{s}"),
        _ => Fail::Gone.into(),
    }
}

fn path(p: &str) -> &[u8] {
    p.as_bytes()
}

impl Files {
    pub async fn over(client: &Client) -> Result<Files> {
        let pipe = client.subsystem("sftp").await?;
        // A connection that is gone ends every request; the time is only for a
        // server that forgets one.
        let mut raw = RawSftpSession::new_with_config(pipe, russh_sftp::client::Config { max_packet_len: 1 << 20, request_timeout_secs: 180, ..Default::default() });
        let v = raw.init().await.map_err(say)?;
        let can = |n: &str| v.extensions.contains_key(n);
        let mut block = 32 << 10;
        if can("limits@openssh.com")
            && let Ok(l) = raw.limits().await
        {
            let most = |n: u64| if n == 0 { 32 << 10 } else { n as usize };
            block = most(l.max_read_len).min(most(l.max_write_len)).clamp(4 << 10, 255 << 10);
            raw.set_limits(l.into());
        }
        Ok(Files { sync: can("fsync@openssh.com"), posix: can("posix-rename@openssh.com"), raw, block, dead: AtomicBool::new(false) })
    }

    fn wait<T>(&self, f: impl Future<Output = Result<T, Wrong>>) -> Result<T> {
        runtime().block_on(f).map_err(|e| self.say(e))
    }

    fn say(&self, e: Wrong) -> anyhow::Error {
        let e = say(e);
        if super::fail::is(&e, Fail::Gone) {
            self.dead.store(true, Relaxed);
        }
        e
    }

    /// Whether it turned out that this ended.
    pub fn gone(&self) -> bool {
        self.dead.load(Relaxed)
    }

    pub fn stat(&self, p: &str) -> Result<Meta> {
        Ok(self.wait(self.raw.stat(path(p)))?.attrs.into())
    }

    pub fn lstat(&self, p: &str) -> Result<Meta> {
        Ok(self.wait(self.raw.lstat(path(p)))?.attrs.into())
    }

    pub fn real_path(&self, p: &str) -> Result<String> {
        let n = self.wait(self.raw.realpath(path(p)))?;
        Ok(n.files.first().map(|f| f.filename.to_string_lossy().into_owned()).unwrap_or_default())
    }

    pub fn list(&self, ctx: &Ctx, p: &str) -> Result<Vec<(String, Meta)>> {
        let go = async {
            let h = self.raw.opendir(path(p)).await?.handle;
            let mut out = Vec::new();
            let r = loop {
                match self.raw.readdir(h.clone()).await {
                    Ok(n) => {
                        let names = n.files.into_iter().map(|f| (f.filename.to_string_lossy().into_owned(), f.attrs.into()));
                        // A name with a slash would be a path to another folder, also where it is copied to.
                        out.extend(names.filter(|(n, _)| !["", ".", ".."].contains(&n.as_str()) && !n.contains('/')));
                    }
                    Err(Wrong::Status(s)) if s.status_code == StatusCode::Eof => break Ok(()),
                    Err(e) => break Err(e),
                }
            };
            let _ = self.raw.close(h).await;
            r.map(|()| out)
        };
        super::ssh::wait(ctx, async { go.await.map_err(|e| self.say(e)) })
    }

    pub fn mkdir(&self, p: &str) -> Result<()> {
        self.wait(self.raw.mkdir(path(p), FileAttributes::empty())).map(drop)
    }

    pub fn mkdir_all(&self, p: &str) -> Result<()> {
        if self.stat(p).is_ok_and(|m| m.dir) {
            return Ok(());
        }
        let parent = super::path::dir(p);
        if parent != p {
            self.mkdir_all(parent)?;
        }
        self.mkdir(p).or_else(|e| if self.stat(p).is_ok_and(|m| m.dir) { Ok(()) } else { Err(e) })
    }

    pub fn remove(&self, p: &str) -> Result<()> {
        self.wait(self.raw.remove(path(p))).map(drop)
    }

    pub fn rmdir(&self, p: &str) -> Result<()> {
        self.wait(self.raw.rmdir(path(p))).map(drop)
    }

    /// Fails when there is something with the new name.
    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.wait(self.raw.rename(path(from), path(to))).map(drop)
    }

    /// Replaces what has the new name, at once.
    pub fn replace(&self, from: &str, to: &str) -> Result<()> {
        if self.posix {
            return self.wait(self.raw.posix_rename(path(from), path(to))).map(drop);
        }
        let _ = self.remove(to);
        self.rename(from, to)
    }

    pub fn chmod(&self, p: &str, mode: u32) -> Result<()> {
        self.wait(self.raw.setstat(path(p), FileAttributes { permissions: Some(mode), ..FileAttributes::empty() })).map(drop)
    }

    pub fn resize(&self, p: &str, size: u64) -> Result<()> {
        self.wait(self.raw.setstat(path(p), FileAttributes { size: Some(size), ..FileAttributes::empty() })).map(drop)
    }

    pub fn set_modified(&self, p: &str, at: i64) -> Result<()> {
        let t = u32::try_from(at).ok();
        self.wait(self.raw.setstat(path(p), FileAttributes { atime: t, mtime: t, ..FileAttributes::empty() })).map(drop)
    }

    fn open_as(self: &Arc<Self>, p: &str, how: OpenFlags) -> Result<File> {
        let handle = self.wait(self.raw.open(path(p), how, FileAttributes::empty()))?.handle;
        Ok(File { files: self.clone(), handle: Some(handle) })
    }

    pub fn open(self: &Arc<Self>, p: &str) -> Result<File> {
        self.open_as(p, OpenFlags::READ)
    }

    pub fn open_both(self: &Arc<Self>, p: &str) -> Result<File> {
        self.open_as(p, OpenFlags::READ | OpenFlags::WRITE)
    }

    pub fn create(self: &Arc<Self>, p: &str) -> Result<File> {
        self.open_as(p, OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
    }

    /// The whole of a small file, or its first bytes.
    pub fn read(self: &Arc<Self>, p: &str, most: usize) -> Result<Vec<u8>> {
        let f = self.open(p)?;
        // Most are complete after this one question.
        let start = self.raw.read(f.handle(), 0, SMALL.min(self.block).min(most) as u32);
        if let (Ok(d), Ok(m)) = runtime().block_on(async { tokio::join!(start, self.raw.fstat(f.handle())) })
            && m.attrs.size == Some(d.data.len() as u64)
        {
            return Ok(d.data);
        }
        let mut out = Vec::new();
        f.stream(self.block.min(most)).take(most as u64).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Writes a small file next to its place and then puts it there.
    pub fn write(self: &Arc<Self>, tmp: &str, target: &str, data: &[u8], mode: u32) -> Result<()> {
        let r = (|| {
            let f = self.create(tmp)?;
            f.write_at(data, 0)?;
            f.chmod(mode)?;
            f.sync();
            f.close()?;
            self.replace(tmp, target)
        })();
        if r.is_err() {
            let _ = self.remove(tmp);
        }
        r
    }

    fn depth(&self) -> usize {
        (FLYING / self.block).clamp(8, 64)
    }

    async fn full(&self, h: &SftpHandle, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < len {
            match self.raw.read(h.clone(), at + out.len() as u64, (len - out.len()).min(self.block) as u32).await {
                Ok(d) if d.data.is_empty() => break,
                Ok(d) if out.is_empty() => out = d.data,
                Ok(d) => out.extend_from_slice(&d.data),
                Err(Wrong::Status(s)) if s.status_code == StatusCode::Eof => break,
                Err(e) => return Err(self.say(e)),
            }
        }
        Ok(out)
    }

    async fn put(&self, h: &SftpHandle, at: u64, data: Vec<u8>) -> Result<()> {
        self.raw.write(h.clone(), at, data).await.map(drop).map_err(|e| self.say(e))
    }
}

/// An open file on the server.
pub struct File {
    files: Arc<Files>,
    handle: Option<SftpHandle>,
}

impl File {
    fn handle(&self) -> SftpHandle {
        self.handle.clone().unwrap_or_else(|| b"".into())
    }

    pub fn stat(&self) -> Result<Meta> {
        Ok(self.files.wait(self.files.raw.fstat(self.handle()))?.attrs.into())
    }

    pub fn chmod(&self, mode: u32) -> Result<()> {
        self.files.wait(self.files.raw.fsetstat(self.handle(), FileAttributes { permissions: Some(mode), ..FileAttributes::empty() })).map(drop)
    }

    /// Asks the server to put it on its disk, when it can.
    pub fn sync(&self) {
        if self.files.sync {
            let _ = self.files.wait(self.files.raw.fsync(self.handle()));
        }
    }

    pub fn close(mut self) -> Result<()> {
        match self.handle.take() {
            Some(h) => self.files.wait(self.files.raw.close(h)).map(drop),
            None => Ok(()),
        }
    }

    /// Up to len bytes; fewer only at the end.
    pub fn read_at(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let (f, h) = (self.files.clone(), self.handle());
        runtime().block_on(async move {
            let mut parts = JoinSet::new();
            let n = len.div_ceil(f.block);
            for i in 0..n {
                let (f, h) = (f.clone(), h.clone());
                parts.spawn(async move { (i, f.full(&h, at + (i * f.block) as u64, f.block.min(len - i * f.block)).await) });
            }
            let mut got: Vec<Vec<u8>> = vec![Vec::new(); n];
            while let Some(r) = parts.join_next().await {
                let (i, r) = r?;
                got[i] = r?;
            }
            Ok(if n == 1 { got.remove(0) } else { got.concat() })
        })
    }

    /// Reads four places at once.
    pub fn read_four(&self, [a, b, c, d]: [u64; 4], len: usize) -> Result<[Vec<u8>; 4]> {
        let h = self.handle();
        let get = |at| self.files.full(&h, at, len);
        let (a, b, c, d) = runtime().block_on(async { tokio::try_join!(get(a), get(b), get(c), get(d)) })?;
        Ok([a, b, c, d])
    }

    pub fn write_at(&self, data: &[u8], at: u64) -> Result<()> {
        let (f, h) = (self.files.clone(), self.handle());
        runtime().block_on(async move {
            let mut parts = JoinSet::new();
            for (i, d) in data.chunks(f.block).enumerate() {
                let (f, h, d) = (f.clone(), h.clone(), d.to_vec());
                let at = at + (i * f.block) as u64;
                parts.spawn(async move { f.put(&h, at, d).await });
            }
            while let Some(r) = parts.join_next().await {
                r??;
            }
            Ok(())
        })
    }

    /// Reads the file from its start to its end.
    pub fn stream(self, first: usize) -> Reading {
        let (f, h) = (self.files.clone(), self.handle());
        let depth = f.depth();
        let (tx, rx) = mpsc::channel(2);
        runtime().spawn(async move {
            // A small file takes one question.
            let (mut at, mut deep) = (0, 1);
            let mut block = first.max(1);
            let mut asked = VecDeque::new();
            let mut end = false;
            loop {
                while !end && asked.len() < deep {
                    let (f, h) = (f.clone(), h.clone());
                    asked.push_back((block, tokio::spawn(async move { f.full(&h, at, block).await })));
                    at += block as u64;
                }
                let Some((want, next)) = asked.pop_front() else { return };
                let got = next.await.unwrap_or_else(|e| Err(e.into()));
                let last = got.as_ref().map_or(true, |b| b.len() < want);
                let some = got.as_ref().map_or(true, |b| !b.is_empty());
                if some && tx.send(got).await.is_err() || last {
                    for (_, t) in asked {
                        t.abort();
                    }
                    return;
                }
                end = false;
                block = f.block;
                deep = (deep * 2).min(depth);
            }
        });
        Reading { from: rx, now: Vec::new(), at: 0, _file: self }
    }

    /// Writes everything of from, and tells how much that was.
    pub fn write_all(&self, ctx: &Ctx, from: &mut dyn Read) -> Result<u64> {
        let (rt, f) = (runtime(), &self.files);
        let gate = Arc::new(Semaphore::new(f.depth()));
        let mut tasks: JoinSet<Result<()>> = JoinSet::new();
        let mut at = 0u64;
        loop {
            ctx.check()?;
            let mut b = Vec::with_capacity(f.block);
            Read::take(&mut *from, f.block as u64).read_to_end(&mut b)?;
            while let Some(r) = tasks.try_join_next() {
                r??;
            }
            if b.is_empty() {
                break;
            }
            let place = rt.block_on(gate.clone().acquire_owned())?;
            let (f, h, n) = (f.clone(), self.handle(), b.len() as u64);
            tasks.spawn_on(
                async move {
                    let _place = place;
                    f.put(&h, at, b).await
                },
                rt.handle(),
            );
            at += n;
        }
        rt.block_on(async {
            while let Some(r) = tasks.join_next().await {
                r??;
            }
            Ok(at)
        })
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let f = self.files.clone();
            runtime().spawn(async move { tokio::time::timeout(Duration::from_secs(20), f.raw.close(h)).await });
        }
    }
}

/// A file that is being read from start to end.
pub struct Reading {
    from: mpsc::Receiver<Result<Vec<u8>>>,
    now: Vec<u8>,
    at: usize,
    _file: File,
}

impl Read for Reading {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.now.len() {
            match self.from.blocking_recv() {
                None => return Ok(0),
                Some(Ok(b)) => (self.now, self.at) = (b, 0),
                Some(Err(e)) => return Err(as_io(e)),
            }
        }
        let n = out.len().min(self.now.len() - self.at);
        out[..n].copy_from_slice(&self.now[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Keeps what kind of error it is when it goes through a reader.
pub fn as_io(e: anyhow::Error) -> std::io::Error {
    use std::io::ErrorKind::*;
    let is = |f| super::fail::is(&e, f);
    let kind = match () {
        _ if is(Fail::Gone) || is(Fail::Offline) => ConnectionReset,
        _ if is(Fail::NotThere) => NotFound,
        _ if is(Fail::Denied) => PermissionDenied,
        _ => Other,
    };
    std::io::Error::new(kind, format!("{e:#}"))
}

/// Something that can only be read while ctx goes on.
pub struct Stopping<'a, R>(pub &'a Ctx, pub R);

impl<R: Read> Read for Stopping<'_, R> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.check().map_err(std::io::Error::other)?;
        self.1.read(b)
    }
}

/// Runs f for every item, at most n at a time.
pub fn each<T: Send>(items: Vec<T>, n: usize, f: impl Fn(T) + Sync) {
    let n = n.min(items.len());
    let next = parking_lot::Mutex::new(items.into_iter());
    std::thread::scope(|s| {
        for _ in 0..n {
            s.spawn(|| {
                loop {
                    let Some(x) = next.lock().next() else { return };
                    f(x);
                }
            });
        }
    });
}

/// Like each, for work that can fail; the first error stops the rest.
pub fn try_each<T: Send>(ctx: &Ctx, items: Vec<T>, n: usize, f: impl Fn(T) -> Result<()> + Sync) -> Result<()> {
    let failed = parking_lot::Mutex::new(None);
    each(items, n, |x| {
        if failed.lock().is_none()
            && let Err(e) = ctx.check().and_then(|()| f(x))
        {
            failed.lock().get_or_insert(e);
        }
    });
    failed.into_inner().map_or(Ok(()), Err)
}

pub fn random_name(bytes: usize) -> String {
    let mut b = vec![0; bytes];
    util::fill_random(&mut b);
    hex::encode(b)
}

/// The size a file has after it was written, checked.
pub fn check_size(files: &Files, p: &str, want: u64) -> Result<()> {
    let has = files.stat(p)?.size;
    if has != want {
        bail!("the server stored {has} of {want} bytes");
    }
    Ok(())
}

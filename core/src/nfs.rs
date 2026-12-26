//! A small NFS server (version 3) with one file in it, whose bytes are a disk.
//! macOS can mount that without anything installed. It listens on 127.0.0.1
//! only, and other users of this computer can reach it there too. So the folder
//! has a name that nobody can guess, it can be mounted once, and the numbers
//! that the client gets to read with are random as well.

use crate::util::{end_now, random};
use crate::veracrypt::Disk;
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::JoinHandle;

/// One at a time, every block would wait for the network and hold up the rest.
const WORKERS: usize = 64;
/// The most that is read or written in one go.
const MOST: u32 = 1 << 20;

const NFS: u32 = 100_003;
const MOUNT: u32 = 100_005;

/// What the client calls the folder or the file by.
type Handle = [u8; 32];

/// What the client hears when something is wrong.
#[derive(Clone, Copy)]
#[repr(u32)]
enum Status {
    NoEntry = 2,
    Io = 5,
    Refused = 13,
    NotFolder = 20,
    IsFolder = 21,
    Invalid = 22,
    NoSpace = 28,
    ReadOnly = 30,
    Stale = 70,
    TooSmall = 10005,
    NotDone = 10004,
}

type Answer = std::result::Result<Vec<u8>, (Status, Vec<u8>)>;

/// The error numbers of mounting are the same.
const REFUSED: u32 = Status::Refused as u32;

pub struct Share {
    pub name: String,
    pub size: u64,
    pub disk: Arc<dyn Disk>,
    pub user: u32,
    pub group: u32,
    /// Never changes: a new time on every request makes macOS throw away what
    /// it has cached of the disk. It also tells this server from the next one.
    pub made: u32,
    pub read_only: bool,
}

/// A share with what only its client may know.
struct Shared {
    s: Share,
    path: String,
    root: Handle,
    file: Handle,
    mounted: AtomicBool,
}

impl std::ops::Deref for Shared {
    type Target = Share;

    fn deref(&self) -> &Share {
        &self.s
    }
}

/// A share that is being served, until this is dropped.
pub struct Served {
    pub port: u16,
    /// The folder to mount.
    pub path: String,
    open: Arc<Mutex<Open>>,
    accept: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Open {
    end: bool,
    last: u64,
    conns: HashMap<u64, (TcpStream, Option<JoinHandle<()>>)>,
}

impl Share {
    pub fn serve(self) -> Result<Served> {
        let ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = ln.local_addr()?.port();
        let path = format!("/{}", hex::encode(random::<16>()));
        let share = Shared { s: self, path: path.clone(), root: random(), file: random(), mounted: AtomicBool::new(false) };
        let (share, open) = (Arc::new(share), Arc::<Mutex<Open>>::default());
        let all = open.clone();
        let accept = std::thread::spawn(move || {
            for c in ln.incoming() {
                let mut now = all.lock();
                if now.end {
                    return;
                }
                let Ok((c, twin)) = c.and_then(|c| Ok((c.try_clone()?, c))) else { continue };
                now.last += 1;
                let (n, share, all) = (now.last, share.clone(), all.clone());
                let run = std::thread::spawn(move || {
                    let _ = share.talk(&c);
                    let _ = c.shutdown(Shutdown::Both);
                    all.lock().conns.remove(&n);
                });
                now.conns.insert(n, (twin, Some(run)));
            }
        });
        Ok(Served { port, path, open, accept: Some(accept) })
    }
}

impl Shared {
    /// Reads the requests of one connection, and answers many at a time.
    fn talk(&self, c: &TcpStream) -> Result<()> {
        let _ = c.set_nodelay(true);
        let (give, take) = sync_channel::<Vec<u8>>(WORKERS);
        let (take, to) = (Mutex::new(take), Mutex::new(c));
        std::thread::scope(|s| {
            // Goes away when this ends, which lets the workers go.
            let give = give;
            let mut workers = 0;
            loop {
                let ask = record(c)?;
                if workers < WORKERS {
                    workers += 1;
                    s.spawn(|| self.work(&take, &to));
                }
                give.send(ask)?;
            }
        })
    }

    fn work(&self, take: &Mutex<Receiver<Vec<u8>>>, to: &Mutex<&TcpStream>) {
        loop {
            let Ok(ask) = take.lock().recv() else { return };
            let Ok(answer) = self.answer(&ask) else { continue };
            let mut b = (answer.len() as u32 | 1 << 31).to_be_bytes().to_vec();
            b.extend(answer);
            if to.lock().write_all(&b).is_err() {
                return;
            }
        }
    }

    fn answer(&self, ask: &[u8]) -> Result<Vec<u8>> {
        let mut a = Args(ask);
        let (id, call, rpc) = (a.u32()?, a.u32()?, a.u32()?);
        if call != 0 {
            bail!("not a call");
        }
        let mut out = Vec::new();
        out.u32(id).u32(1);
        if rpc != 2 {
            // Only version 2 of the calls themselves.
            out.u32(1).u32(0).u32(2).u32(2);
            return Ok(out);
        }
        out.u32(0).u32(0).u32(0);
        let (program, version, what) = (a.u32()?, a.u32()?, a.u32()?);
        for _ in 0..2 {
            // Who asks, and a proof of it: only this computer gets here.
            a.u32()?;
            a.bytes()?;
        }
        if program != NFS && program != MOUNT {
            out.u32(1);
        } else if version != 3 {
            out.u32(2).u32(3).u32(3);
        } else if program == MOUNT {
            match what {
                0 | 3 | 4 => out.u32(0),
                // Compared before it is noted that somebody has it.
                1 if a.bytes()? != self.path.as_bytes() || self.mounted.swap(true, SeqCst) => out.u32(0).u32(REFUSED),
                1 => out.u32(0).u32(0).bytes(&self.root).u32(1).u32(0),
                2 | 5 => out.u32(0).u32(0),
                _ => out.u32(3),
            };
        } else if what > 21 {
            out.u32(3);
        } else {
            match self.request(what, a) {
                _ if what == 0 => out.u32(0),
                Err(_) => out.u32(4),
                Ok(Ok(mut b)) => {
                    out.u32(0).u32(0).append(&mut b);
                    &mut out
                }
                Ok(Err((s, mut b))) => {
                    out.u32(0).u32(s as u32).append(&mut b);
                    &mut out
                }
            };
        }
        Ok(out)
    }

    fn attributes(&self, o: &mut Vec<u8>, file: bool) {
        let (kind, mode, links, size, id) = if file { (1, 0o600, 1, self.size, 2) } else { (2, 0o755, 2, 0, 1) };
        o.u32(kind).u32(mode).u32(links).u32(self.user).u32(self.group).u64(size).u64(size).u64(0).u64(0).u64(id);
        for _ in 0..3 {
            o.u32(self.made).u32(0);
        }
    }

    /// The attributes after a request, that may be left out.
    fn after(&self, handle: &[u8]) -> Vec<u8> {
        let mut o = Vec::new();
        if handle != self.root && handle != self.file {
            o.u32(0);
        } else {
            o.u32(1);
            self.attributes(&mut o, handle == self.file);
        }
        o
    }

    /// The same for a change: nothing is told of before.
    fn change(&self, handle: &[u8]) -> Vec<u8> {
        [vec![0; 4], self.after(handle)].concat()
    }

    fn request(&self, what: u32, mut a: Args) -> Result<Answer> {
        if what == 0 {
            return Ok(Ok(vec![]));
        }
        let h = a.bytes()?;
        let file = h == self.file;
        let known = file || h == self.root;
        let after = || self.after(h);
        let mut o = Vec::new();
        Ok(match what {
            // GETATTR
            1 if !known => Err((Status::Stale, vec![])),
            1 => {
                self.attributes(&mut o, file);
                Ok(o)
            }
            // SETATTR: the size and mode of a disk do not change.
            2 if !known => Err((Status::Stale, self.change(h))),
            2 => Ok(self.change(h)),
            _ if !known => Err((Status::Stale, if (7..=15).contains(&what) || what == 21 { self.change(h) } else { after() })),
            // LOOKUP
            3 if file => Err((Status::NotFolder, after())),
            3 => {
                let found = match a.bytes()? {
                    n if n == self.name.as_bytes() => &self.file,
                    b"." | b".." => &self.root,
                    _ => return Ok(Err((Status::NoEntry, after()))),
                };
                o.bytes(found).extend(self.after(found));
                o.extend(after());
                Ok(o)
            }
            // ACCESS
            4 => {
                let ask = a.u32()?;
                o.extend(after());
                o.u32(ask);
                Ok(o)
            }
            // READLINK
            5 => Err((Status::Invalid, after())),
            // READ
            6 if !file => Err((Status::IsFolder, after())),
            6 => {
                let (at, len) = (a.u64()?, a.u32()?.min(MOST));
                let len = self.size.saturating_sub(at).min(len.into()) as usize;
                let mut b = vec![0; len];
                if len > 0 && self.disk.read_at(&mut b, at).is_err() {
                    return Ok(Err((Status::Io, after())));
                }
                o.extend(after());
                o.u32(len as u32).u32((at + len as u64 >= self.size).into()).bytes(&b);
                Ok(o)
            }
            // WRITE
            7 if !file => Err((Status::IsFolder, self.change(h))),
            7 if self.read_only => Err((Status::ReadOnly, self.change(h))),
            7 => {
                let (at, len, how) = (a.u64()?, a.u32()?, a.u32()?);
                let b = a.bytes()?;
                let b = &b[..b.len().min(len as usize)];
                if at.checked_add(b.len() as u64).is_none_or(|end| end > self.size) {
                    return Ok(Err((Status::NoSpace, self.change(h))));
                }
                // Only a write that asks for it is saved now; the rest at COMMIT.
                let done = self.disk.write_at(b, at).and_then(|()| if how == 0 { Ok(()) } else { self.disk.flush() });
                if done.is_err() {
                    return Ok(Err((Status::Io, self.change(h))));
                }
                o.extend(self.change(h));
                o.u32(b.len() as u32).u32(if how == 0 { 0 } else { 2 }).u64(self.made.into());
                Ok(o)
            }
            // Everything that makes, removes or renames.
            8..=13 => Err((Status::ReadOnly, self.change(h))),
            14 => Err((Status::ReadOnly, [self.change(h), self.change(&self.root)].concat())),
            15 => Err((Status::ReadOnly, [after(), self.change(&self.root)].concat())),
            // READDIR and READDIRPLUS
            16 | 17 if file => Err((Status::NotFolder, after())),
            16 | 17 => {
                let (from, _) = (a.u64()?, a.u64()?);
                let most = if what == 17 { a.u32().and(a.u32())? } else { a.u32()? };
                if most < 1024 {
                    return Ok(Err((Status::TooSmall, after())));
                }
                o.extend(after());
                o.u64(self.made.into());
                let all = [(1, ".", &self.root), (1, "..", &self.root), (2, &self.name, &self.file)];
                for (i, (id, name, handle)) in all.iter().enumerate().skip(from as usize) {
                    o.u32(1).u64(*id).bytes(name.as_bytes()).u64(i as u64 + 1);
                    if what == 17 {
                        o.extend(self.after(&handle[..]));
                        o.u32(1).bytes(&handle[..]);
                    }
                }
                o.u32(0).u32(1);
                Ok(o)
            }
            // FSSTAT
            18 => {
                o.extend(after());
                o.u64(self.size).u64(0).u64(0).u64(2).u64(0).u64(0).u32(0);
                Ok(o)
            }
            // FSINFO
            19 => {
                o.extend(after());
                for n in [MOST, MOST, 4096, MOST, MOST, 4096, 8192] {
                    o.u32(n);
                }
                // The same for every file; times can be set.
                o.u64(1 << 62).u32(0).u32(1).u32(0x18);
                Ok(o)
            }
            // PATHCONF
            20 => {
                o.extend(after());
                o.u32(1).u32(255).u32(1).u32(0).u32(0).u32(1);
                Ok(o)
            }
            // COMMIT
            21 => {
                if self.disk.flush().is_err() {
                    return Ok(Err((Status::Io, self.change(h))));
                }
                o.extend(self.change(h));
                o.u64(self.made.into());
                Ok(o)
            }
            _ => Err((Status::NotDone, vec![])),
        })
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.open.lock().end = true;
        // Wakes the thread that waits for the next connection.
        let woken = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).is_ok();
        if let Some(a) = self.accept.take().filter(|_| woken) {
            let _ = a.join();
        }
        let left: Vec<_> = self.open.lock().conns.values_mut().filter_map(|(c, run)| end_now(c).ok().and(run.take())).collect();
        for run in left {
            let _ = run.join();
        }
    }
}

/// Reads one request, which may come in parts.
fn record(mut c: &TcpStream) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    loop {
        let mut head = [0; 4];
        c.read_exact(&mut head)?;
        let head = u32::from_be_bytes(head);
        let (last, len) = (head >> 31 == 1, (head & !(1 << 31)) as usize);
        let at = b.len();
        if at + len > 4 * MOST as usize {
            bail!("a request of {} bytes is too large", at + len);
        }
        b.resize(at + len, 0);
        c.read_exact(&mut b[at..])?;
        if last {
            return Ok(b);
        }
    }
}

struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (b, rest) = self.0.split_at_checked(n).context("the request ends too early")?;
        self.0 = rest;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        let b = self.take(n)?;
        self.take(n.next_multiple_of(4) - n)?;
        Ok(b)
    }
}

trait Put {
    fn u32(&mut self, v: u32) -> &mut Self;
    fn u64(&mut self, v: u64) -> &mut Self;
    fn bytes(&mut self, b: &[u8]) -> &mut Self;
}

impl Put for Vec<u8> {
    fn u32(&mut self, v: u32) -> &mut Self {
        self.extend(v.to_be_bytes());
        self
    }

    fn u64(&mut self, v: u64) -> &mut Self {
        self.extend(v.to_be_bytes());
        self
    }

    fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).extend(b);
        self.resize(self.len() + b.len().next_multiple_of(4) - b.len(), 0);
        self
    }
}

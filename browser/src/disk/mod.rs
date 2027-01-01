//! VeraCrypt vaults in a browser: opened, read and changed here. The server only
//! gets and gives what is encrypted.

mod change;
mod exfat;
mod ext;
mod fat;
mod handle;
pub mod local;
mod look;
pub mod make;
mod ntfs;
mod one;
mod over;
mod pieces;
mod volume;

pub use change::Clock;
pub use local::{Changed, Kept, Local, Step};
pub use volume::Volume;

use crate::files::{Later, Source};
use anyhow::{Result, bail};
use look::{Cache, Look};
use futures_util::lock::Mutex;
use std::cell::Cell;
use std::rc::Rc;

/// A file or folder in a vault.
#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    /// In seconds since 1970; 0 when nobody knows.
    pub modified: i64,
    at: At,
}

/// Where it is, in the words of its own file system.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    Root,
    /// The first cluster, and whether the others follow each other.
    Cluster { first: u32, row: bool, valid: u64 },
    /// The number of its record or inode.
    Number(u64),
}

/// What is in a file: pieces of the disk in the order of the file. Without a
/// place a piece is zeros.
#[derive(Debug, Default, PartialEq)]
struct Runs {
    size: u64,
    /// What is after this was never written and counts as zeros.
    valid: u64,
    parts: Vec<(Option<u64>, u64)>,
    /// A small file can be in the place where others only say where they are.
    inline: Option<Vec<u8>>,
}

impl Runs {
    fn add(&mut self, at: Option<u64>, len: u64) {
        if let (Some((Some(last), n)), Some(at)) = (self.parts.last_mut(), at)
            && *last + *n == at
        {
            *n += len;
            return;
        }
        self.parts.push((at, len));
    }
}

/// A file system.
trait System {
    fn list(&self, l: &Look, folder: &Node) -> Result<Vec<Node>>;
    fn runs(&self, l: &Look, file: &Node) -> Result<Runs>;
    /// How to change it, when that is known here.
    fn changes(&self) -> Option<&dyn change::Change> {
        None
    }
}

/// No folder is deeper, and no more is read of one: a damaged disk can go in
/// circles.
const MOST: usize = 1 << 20;

/// An open vault with its files.
pub struct Disk {
    cache: Rc<Cache>,
    system: Box<dyn System>,
    pub kind: &'static str,
    /// One change at a time.
    one: Mutex<()>,
    /// Whether the one before finished what it was doing.
    fine: Cell<bool>,
}

impl Disk {
    pub async fn open(volume: Rc<dyn Source>) -> Result<Rc<Disk>> {
        let cache = Rc::new(Cache::new(volume));
        let (system, kind) = cache.run(|l| find(l)).await?;
        Ok(Rc::new(Disk { cache, system, kind, one: Mutex::default(), fine: Cell::default() }))
    }

    /// What was read is read again: somebody else may have changed it.
    pub fn forget(&self) {
        self.cache.forget();
    }

    /// What was written last was taken back.
    pub fn undone(&self) {
        self.cache.undone();
    }

    pub fn root(&self) -> Node {
        Node { name: String::new(), dir: true, size: 0, modified: 0, at: At::Root }
    }

    /// What is in a folder, without what the file system keeps for itself.
    pub async fn list(&self, folder: &Node) -> Result<Vec<Node>> {
        let mut l = self.cache.run(|l| self.system.list(l, folder)).await?;
        l.retain(|n| !["", ".", ".."].contains(&n.name.as_str()) && !n.name.contains('/'));
        Ok(l)
    }

    /// The folder or file with that path.
    pub async fn find(&self, path: &str) -> Result<Node> {
        let mut at = self.root();
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let Some(n) = self.list(&at).await?.into_iter().find(|n| n.name == part) else { bail!("it is no longer there") };
            at = n;
        }
        Ok(at)
    }

    pub async fn file(&self, n: &Node) -> Result<InVault> {
        let runs = self.cache.run(|l| self.system.runs(l, n)).await?;
        let have: u64 = runs.parts.iter().map(|p| p.1).sum();
        if runs.inline.is_none() && have < runs.size.min(runs.valid) {
            bail!("the file system of this vault is damaged");
        }
        Ok(InVault { volume: self.cache.disk.clone(), name: n.name.clone(), runs: runs.into() })
    }
}

fn find(l: &Look) -> Result<(Box<dyn System>, &'static str)> {
    let b = l.read(0, 512)?;
    if &b[3..11] == b"EXFAT   " {
        return Ok((Box::new(exfat::ExFat::open(l, &b)?), "exFAT"));
    }
    if &b[3..11] == b"NTFS    " {
        return Ok((Box::new(ntfs::Ntfs::open(l, &b)?), "NTFS"));
    }
    let ext = l.read(1024, 1024)?;
    if ext[56..58] == [0x53, 0xEF] {
        return Ok((Box::new(ext::Ext::open(l, &ext)?), "ext4"));
    }
    if let Some(f) = fat::Fat::open(&b) {
        return Ok((Box::new(f), "FAT"));
    }
    if b.iter().chain(&ext).all(|b| *b == 0) {
        bail!("this vault has no file system yet. Open it once in the app, which makes that");
    }
    let name = match () {
        _ if &b[32..36] == b"NXSB" => "APFS",
        _ if [b"H+", b"HX"].iter().any(|m| ext.starts_with(*m)) => "Mac OS Extended",
        _ if &b[3..7] == b"ReFS" => "ReFS",
        _ => bail!("this page does not know the file system of this vault; open it in the app"),
    };
    bail!("this vault has the file system {name}, which this page cannot read; open it in the app");
}

/// A file in a vault.
pub struct InVault {
    volume: Rc<dyn Source>,
    name: String,
    runs: Rc<Runs>,
}

impl Source for InVault {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn size(&self) -> u64 {
        self.runs.size
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (disk, runs) = (self.volume.clone(), self.runs.clone());
        Box::pin(async move {
            let end = (from + size as u64).min(runs.size);
            if from >= end {
                return Ok(Vec::new());
            }
            if let Some(b) = &runs.inline {
                return Ok(b[from as usize..end as usize].to_vec());
            }
            let mut out = vec![0; (end - from) as usize];
            // All pieces are asked for at once.
            let (mut start, mut asks) = (0, Vec::new());
            for (at, len) in &runs.parts {
                let (a, b) = (from.max(start), end.min(start + len).min(runs.valid));
                if let Some(at) = at
                    && a < b
                {
                    let read = disk.read(at + a - start, (b - a) as usize);
                    asks.push(async move { Ok::<_, anyhow::Error>(((a - from) as usize, (b - a) as usize, read.await?)) });
                }
                start += len;
                if start >= end {
                    break;
                }
            }
            for (at, len, b) in futures_util::future::try_join_all(asks).await? {
                if b.len() != len {
                    bail!("the vault ends before this file does");
                }
                out[at..at + len].copy_from_slice(&b);
            }
            Ok(out)
        })
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

fn utf16(b: &[u8]) -> String {
    let all: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&all)
}

/// The date and time of FAT and exFAT, which are those of a clock on the wall.
fn wall_clock(date: u16, time: u16) -> i64 {
    if date == 0 {
        return 0;
    }
    let (y, m, d) = (1980 + i64::from(date >> 9), i64::from(date >> 5 & 15).clamp(1, 12), i64::from(date & 31).max(1));
    // The number of days since 1970, with March as the first month.
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d - 1 - 719_468;
    days * 86_400 + i64::from(time >> 11) * 3600 + i64::from(time >> 5 & 63) * 60 + i64::from(time & 31) * 2
}

//! Machines made before layout 2 have a qcow2 disk whose data is encrypted, but
//! whose tables are not. A hostile server could change those tables, so that
//! QEMU reads unencrypted data or files of this computer. This reads such a
//! disk safely: it fetches the tables once, refuses everything espcrypt never
//! makes, and gives QEMU only the tables that were checked.

use super::fail::Fail;
use super::lease::{Disk, Lease};
use super::nbd::{Do, MAGIC, Nbd, OPTION, OPTION_REPLY, REPLY, REQUEST};
use super::session::{Bridge, Later};
use super::ssh::{Stream, runtime, wait};
use crate::proc::Ctx;
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const UNIT: u64 = 64 << 10;

struct OldImage {
    disk: Nbd,
    /// The checked pieces, by number of the piece.
    known: HashMap<u64, Vec<u8>>,
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_be_bytes(b.try_into().unwrap_or_default()))
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8).map_or(0, |b| u64::from_be_bytes(b.try_into().unwrap_or_default()))
}

impl Lease {
    /// Offers the old disk d, read only and checked, to QEMU.
    pub fn old_image(self: &Arc<Self>, ctx: &Ctx, d: &Disk) -> Result<Bridge> {
        let pipe = self.conn().socket(ctx, &d.socket)?;
        let export = self.session.clone();
        let image = wait(ctx, async { OldImage::check(Nbd::open(pipe, &export).await?).await })?;
        let image = Arc::new(image);
        let last = image.clone();
        let dial = move || -> Later<Result<Stream>> {
            let (here, there) = tokio::io::duplex(1 << 20);
            let (image, export) = (image.clone(), export.clone());
            tokio::spawn(async move { image.serve(there, &export).await });
            Box::pin(async move { Ok(Box::new(here) as Stream) })
        };
        Ok(Bridge::new(Arc::new(dial))?.after(move || runtime().block_on(last.disk.close())))
    }
}

impl OldImage {
    async fn check(disk: Nbd) -> Result<OldImage> {
        let mut m = OldImage { disk, known: HashMap::new() };
        let size = m.disk.size;
        let bad = || Err(Fail::OldImage.into());
        if size < 4 * UNIT {
            return bad();
        }
        let h = m.learn(0).await?.to_vec();
        let (n4, n8) = (|at| u32_at(&h, at), |at| u64_at(&h, at));
        let good = n4(0) == 0x514649fb && n4(4) == 3 // qcow2, version 3
            && n8(8) == 0 && n4(16) == 0 // no other file below it
            && n4(20) == 16 // pieces of 64 KB
            && n4(32) == 2 // encrypted with LUKS
            && n4(60) == 0 // no snapshots
            && n8(72) & !1 == 0 // no separate data file, no other compression
            && n8(88) == 0 // no bitmaps
            && (104..=4096).contains(&n4(100));
        if !good {
            return bad();
        }
        let mut encrypted = false;
        let mut at = n4(100) as usize;
        loop {
            if at + 8 > h.len() {
                return bad();
            }
            let (kind, len) = (n4(at), n4(at + 4) as usize);
            if kind == 0 {
                break;
            }
            if len > 8192 || at + 8 + len > h.len() {
                return bad();
            }
            match kind {
                0x6803f857 => {} // names of features
                // Where the LUKS header is.
                0x0537be77 if len == 16 && !encrypted => {
                    encrypted = true;
                    let (from, n) = (n8(at + 8), n8(at + 16));
                    if from == 0 || n == 0 || n > 16 << 20 || from % UNIT != 0 || from > size - n.min(size) {
                        return bad();
                    }
                    for p in from / UNIT..=(from + n - 1) / UNIT {
                        m.learn(p).await?;
                    }
                }
                _ => return bad(),
            }
            at += 8 + len.div_ceil(8) * 8;
        }
        const PLACE: u64 = 0x00ff_ffff_ffff_fe00;
        const FLAG: u64 = 1 << 63;
        let entries = UNIT / 8;
        let (virt, tables, first) = (n8(24), u64::from(n4(36)), n8(40));
        let needed = virt.div_ceil(UNIT * entries);
        if !encrypted || virt == 0 || virt > 1 << 46 || tables < needed || tables > 1 << 20 || first == 0 || first % UNIT != 0 || first > size - (tables * 8).min(size)
        {
            return bad();
        }
        let mut seen = HashSet::new();
        let mut take = |at: u64| at != 0 && at % UNIT == 0 && at <= size - UNIT && seen.insert(at);
        for t in 0..tables {
            let e = u64_at(m.learn((first + t * 8) / UNIT).await?, (t * 8 % UNIT) as usize);
            if e == 0 {
                continue;
            }
            if e & !(PLACE | FLAG) != 0 || !take(e & PLACE) {
                return bad();
            }
            let table = m.learn((e & PLACE) / UNIT).await?;
            // Bit 0: reads as zeros. Everything else, such as bit 62 for
            // compressed data that is not encrypted, is refused.
            for d in table.as_chunks::<8>().0.iter().map(|b| u64::from_be_bytes(*b)) {
                if d & !(PLACE | FLAG | 1) != 0 || d & PLACE != 0 && !take(d & PLACE) {
                    return bad();
                }
            }
        }
        Ok(m)
    }

    /// Reads a piece once and remembers it.
    async fn learn(&mut self, piece: u64) -> Result<&[u8]> {
        if !self.known.contains_key(&piece) {
            let at = piece.checked_mul(UNIT).filter(|at| *at < self.disk.size).ok_or(Fail::OldImage)?;
            let mut b = self.disk.read(at, UNIT.min(self.disk.size - at) as usize).await?;
            b.resize(UNIT as usize, 0);
            self.known.insert(piece, b);
        }
        Ok(&self.known[&piece])
    }

    async fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = self.disk.read(at, len).await?;
        for piece in at / UNIT..(at + len as u64).div_ceil(UNIT) {
            let Some(b) = self.known.get(&piece) else { continue };
            let start = piece * UNIT;
            let (from, to) = (start.max(at), (start + UNIT).min(at + len as u64));
            out[(from - at) as usize..(to - at) as usize].copy_from_slice(&b[(from - start) as usize..(to - start) as usize]);
        }
        Ok(out)
    }

    /// Speaks just enough NBD for QEMU to read the disk.
    async fn serve(&self, mut c: DuplexStream, export: &str) -> Result<()> {
        // It is read only.
        if !offer(&mut c, export, self.disk.size, 3).await? {
            return Ok(());
        }
        loop {
            let magic = c.read_u32().await?;
            let (_, kind) = (c.read_u16().await?, c.read_u16().await?);
            let (handle, at, len) = (c.read_u64().await?, c.read_u64().await?, c.read_u32().await?);
            if magic != REQUEST || kind == Do::Leave as u16 {
                return Ok(());
            }
            let head = |code: u32| [&REPLY.to_be_bytes()[..], &code.to_be_bytes(), &handle.to_be_bytes()].concat();
            let fits = at.checked_add(len.into()).is_some_and(|end| end <= self.disk.size);
            if kind != Do::Read as u16 || len > 64 << 20 || !fits {
                if kind == Do::Write as u16 {
                    return Ok(());
                }
                c.write_all(&head(22)).await?;
                continue;
            }
            match self.read(at, len as usize).await {
                Ok(data) => c.write_all(&[head(0), data].concat()).await?,
                Err(_) => return Ok(c.write_all(&head(5)).await?),
            }
        }
    }
}

/// The first words of NBD, up to where QEMU uses the disk. False when it only
/// asked about it. The flags say what the disk can do.
pub(super) async fn offer(c: &mut DuplexStream, export: &str, size: u64, flags: u8) -> Result<bool> {
    c.write_all(&[&MAGIC.to_be_bytes()[..], &OPTION.to_be_bytes(), &[0, 3]].concat()).await?;
    c.read_u32().await?;
    loop {
        let (magic, option, len) = (c.read_u64().await?, c.read_u32().await?, c.read_u32().await?);
        if magic != OPTION || len > 1 << 16 {
            return Ok(false);
        }
        let mut data = vec![0; len as usize];
        c.read_exact(&mut data).await?;
        let answer = |kind: u32, data: &[u8]| {
            [&OPTION_REPLY.to_be_bytes()[..], &option.to_be_bytes(), &kind.to_be_bytes(), &(data.len() as u32).to_be_bytes(), data].concat()
        };
        match option {
            // Leave.
            2 => {
                c.write_all(&answer(1, &[])).await?;
                return Ok(false);
            }
            6 | 7 => {
                let n = u32_at(&data, 0) as usize;
                if data.get(4..4usize.saturating_add(n)) != Some(export.as_bytes()) {
                    c.write_all(&answer(1 << 31 | 6, &[])).await?;
                    continue;
                }
                let info = [&[0, 0][..], &size.to_be_bytes(), &[0, flags]].concat();
                c.write_all(&[answer(3, &info), answer(1, &[])].concat()).await?;
                if option == 7 {
                    return Ok(true);
                }
            }
            _ => c.write_all(&answer(1 << 31 | 1, &[])).await?,
        }
    }
}

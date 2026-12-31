//! What is in a vault, as a disk of its own: everything is decrypted as it is
//! read and encrypted as it is written.

use super::{Disk, Header, ROOM};
use super::CreateOptions;
use crate::proc::Ctx;
use crate::util::{fill_random, keep_in_memory};
use anyhow::{Result, bail};
use espcrypt_ciphers::{UNIT, Xts};
use espcrypt_shared::veracrypt::exfat;
use parking_lot::RwLock;
use std::fs::{File, OpenOptions};
use std::sync::Arc;

pub struct Volume {
    disk: Arc<dyn Disk>,
    cipher: Xts,
    start: u64,
    pub size: u64,
    pub read_only: bool,
    /// The same every time that this vault is open.
    pub id: [u8; 16],
    /// Held alone by a write of half a sector, which reads that sector first.
    half: RwLock<()>,
}

/// One and the same sector gets another number at another place, so the number
/// is that of the vault file.
fn unit(at: u64) -> u64 {
    at / UNIT as u64
}

fn whole(at: u64, len: usize) -> bool {
    (at | len as u64).is_multiple_of(UNIT as u64)
}

impl Volume {
    pub fn new(disk: Arc<dyn Disk>, h: &Header, read_only: bool) -> Result<Volume> {
        let cipher = h.cipher()?;
        keep_in_memory(cipher.keys());
        Ok(Volume { disk, cipher, start: h.start(), size: h.size(), read_only, id: h.id(), half: RwLock::new(()) })
    }

    fn inside(&self, at: u64, len: usize) -> Result<()> {
        match at.checked_add(len as u64) {
            Some(end) if end <= self.size => Ok(()),
            _ => bail!("outside the vault"),
        }
    }

    /// The whole sectors around a piece, decrypted, and where it begins in them.
    fn around(&self, at: u64, len: usize) -> Result<(Vec<u8>, u64, usize)> {
        let skip = at % UNIT as u64;
        let mut b = vec![0; (skip as usize + len).next_multiple_of(UNIT)];
        let from = self.start + at - skip;
        self.disk.read_at(&mut b, from)?;
        self.cipher.decrypt(unit(from), &mut b);
        Ok((b, from, skip as usize))
    }
}

impl Disk for Volume {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()> {
        self.inside(at, buf.len())?;
        if whole(at, buf.len()) {
            self.disk.read_at(buf, self.start + at)?;
            self.cipher.decrypt(unit(self.start + at), buf);
        } else {
            let (b, _, skip) = self.around(at, buf.len())?;
            buf.copy_from_slice(&b[skip..][..buf.len()]);
        }
        Ok(())
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.inside(at, buf.len())?;
        if self.read_only {
            bail!("the vault is open for reading only");
        }
        if whole(at, buf.len()) {
            let _shared = self.half.read();
            let mut b = buf.to_vec();
            self.cipher.encrypt(unit(self.start + at), &mut b);
            return self.disk.write_at(&b, self.start + at);
        }
        let _alone = self.half.write();
        let (mut b, from, skip) = self.around(at, buf.len())?;
        b[skip..][..buf.len()].copy_from_slice(buf);
        self.cipher.encrypt(unit(from), &mut b);
        self.disk.write_at(&b, from)
    }

    fn flush(&self) -> Result<()> {
        if self.read_only { Ok(()) } else { self.disk.flush() }
    }
}

/// Makes a new vault file. told hears how many bytes are written. Its file
/// system is still to be made when that is not exFAT.
pub fn create(ctx: &Ctx, o: &CreateOptions, mut told: impl FnMut(u64)) -> Result<()> {
    let f = OpenOptions::new().read(true).write(true).create_new(true).open(&o.path)?;
    let mut make = || {
        room(&f, o.size, o.fill)?;
        fill_in(ctx, Arc::new(f.try_clone()?), o, &mut told)
    };
    make().inspect_err(|_| drop(std::fs::remove_file(&o.path)))
}

/// Makes a vault of a disk with nothing in it.
pub fn fill_in(ctx: &Ctx, f: Arc<dyn Disk>, o: &CreateOptions, mut told: impl FnMut(u64)) -> Result<()> {
    if o.secret.password.is_empty() && o.secret.keyfiles.is_empty() {
        bail!("use a password and/or keyfile");
    }
    let h = Header::new(o.size, &o.encryption, &o.hash)?;
    // Nobody can see which part is in use, nor whether there is a hidden vault,
    // when everything looks the same.
    let ends = [(0, ROOM), (o.size - ROOM, ROOM)];
    let all = [(0, o.size)];
    let mut noise = vec![0; 4 << 20];
    for (from, len) in if o.fill { &all[..] } else { &ends } {
        let mut done = 0;
        while done < *len {
            ctx.check()?;
            let n = (len - done).min(noise.len() as u64) as usize;
            fill_random(&mut noise[..n]);
            f.write_at(&noise[..n], from + done)?;
            done += n as u64;
            if o.fill {
                told(done);
            }
        }
    }
    if o.filesystem.eq_ignore_ascii_case("exfat") {
        exfat::format(&Volume::new(f.clone(), &h, false)?, h.size(), &o.name)?;
    }
    h.write(&*f, o.size, &o.secret)
}

/// Gives a new file its size. Without all, it may leave out what is empty.
pub fn room(f: &File, size: u64, all: bool) -> Result<()> {
    #[cfg(windows)]
    if !all {
        // Otherwise Windows fills everything before the last header with zeros.
        super::leave_out_empty(f)?;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the file is open. Not every file system can do this.
        unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, size as libc::off_t) };
    }
    let _ = all;
    Ok(f.set_len(size)?)
}

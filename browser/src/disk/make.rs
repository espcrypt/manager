//! Making a new vault. What is not empty in one is made here, encrypted, and
//! goes in the file after that.

use super::Volume;
use super::volume::key_of;
use crate::shared::util::{fill_random, random};
use crate::shared::veracrypt::{Disk, Header, ROOM, SALT, SIZE, Secret, allowed, exfat};
use crate::wait::sleep;
use anyhow::{Result, bail};
pub use espcrypt_ciphers::ENCRYPTIONS;
use espcrypt_ciphers::{UNIT, Xts};
use std::sync::Mutex;

/// The table of the file system of a larger one does not fit in the memory of a
/// page.
const MOST: u64 = 4 << 40;
const LEAST: u64 = 5 << 20;
const NOISE: usize = 1 << 20;

/// How somebody wants it.
pub struct Plan {
    /// Shows with the drive.
    pub name: String,
    pub size: u64,
    pub secret: Secret,
    pub encryption: String,
    pub hash: String,
}

/// Where the file is that becomes a vault.
pub trait Paper {
    fn put(&self, at: u64, b: Vec<u8>) -> impl Future<Output = Result<()>>;
}

/// Keeps what is written on it, encrypted as the vault has it.
struct Sheet {
    cipher: Xts,
    parts: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl Disk for Sheet {
    fn read_at(&self, _: &mut [u8], _: u64) -> Result<()> {
        bail!("nothing is read of a new vault")
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let (at, mut b) = (ROOM + at, buf.to_vec());
        if !(at | b.len() as u64).is_multiple_of(UNIT as u64) {
            bail!("half a sector");
        }
        self.cipher.encrypt(at / UNIT as u64, &mut b);
        self.parts.lock().expect("one thread").push((at, b));
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

impl Plan {
    /// Says what is wrong with it before there is a keyfile, so before anything
    /// is made.
    pub fn sound(&self) -> Result<()> {
        if self.size < LEAST {
            bail!("a vault must be at least 5 MB");
        }
        if self.size > MOST {
            bail!("this page makes vaults of 4 TB at most; make a larger one in the app");
        }
        allowed(&self.secret.password, self.secret.pim, &self.hash)
    }

    pub fn check(&self) -> Result<()> {
        if self.secret.password.is_empty() && self.secret.keyfiles.is_empty() {
            bail!("use a password and/or keyfile");
        }
        self.sound()
    }

    /// Writes the vault. With all of it, what is empty is noise, so that nobody
    /// can see how much is in use. told hears how many bytes are done, of how
    /// many.
    pub async fn write(&self, to: &impl Paper, all: bool, told: &dyn Fn(u64, u64)) -> Result<()> {
        self.check()?;
        let h = Header::new(self.size, &self.encryption, &self.hash)?;
        let ends = [(0, ROOM), (self.size - ROOM, ROOM)];
        let whole = [(0, self.size)];
        let (noisy, mut done) = (if all { &whole[..] } else { &ends }, 0);
        // Told apart from the file system, which comes after it.
        let work = noisy.iter().map(|n| n.1).sum::<u64>();
        for (from, len) in noisy {
            let mut at = 0;
            while at < *len {
                let n = (len - at).min(NOISE as u64);
                let mut b = vec![0; n as usize];
                fill_random(&mut b);
                to.put(from + at, b).await?;
                (at, done) = (at + n, done + n);
                told(done, work);
            }
        }
        // The page can show something in between.
        sleep(8).await;
        let sheet = Sheet { cipher: h.cipher()?, parts: Mutex::default() };
        exfat::format(&sheet, h.size(), &self.name)?;
        let parts = sheet.parts.into_inner().expect("one thread");
        let (work, mut done) = (parts.iter().map(|p| p.1.len() as u64).sum::<u64>(), 0);
        for (at, b) in parts {
            done += b.len() as u64;
            to.put(at, b).await?;
            told(done, work);
        }
        // The one at the end first: without a header it is no vault yet.
        for at in [self.size - ROOM, 0] {
            to.put(at, self.header(&h).await?.to_vec()).await?;
        }
        Ok(())
    }

    async fn header(&self, h: &Header) -> Result<[u8; SIZE]> {
        let salt = random::<SALT>();
        let key = key_of(&self.secret, h.hash, &salt, h.key_len()).await?;
        h.seal(&salt, &key)
    }

    /// Whether it opens, as whoever opens it later does that.
    pub async fn opens(&self, file: std::rc::Rc<dyn crate::files::Source>) -> Result<Volume> {
        Volume::open(file, std::slice::from_ref(&self.secret), &self.hash, &self.encryption, &|_, _| {}).await
    }
}

impl Paper for super::local::Fresh {
    async fn put(&self, at: u64, b: Vec<u8>) -> Result<()> {
        self.write(at, &b).await
    }
}

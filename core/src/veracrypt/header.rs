//! The first and the last 128 KB of a vault hold its header: the real key of
//! the data, encrypted with the password and the keyfile. Changing those means
//! writing only the header again; the data stays as it is.

use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use anyhow::{Context, Result, bail};
use std::fs::File;
use zeroize::{Zeroize, Zeroizing};

const SIZE: usize = 512;
const SALT: usize = 64;
const ROOM: u64 = 128 << 10;

/// The secret is wrong, or the vault uses a cipher or hash that is not done
/// here (only VeraCrypt itself does those).
#[derive(Debug, thiserror::Error, Clone, Copy)]
#[error("the vault does not open with this password and keyfile")]
pub struct BadHeader;

pub fn bad_header(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<BadHeader>())
}

/// A vault file, here or on a server.
pub trait Disk: Send + Sync {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()>;
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()>;
    fn flush(&self) -> Result<()>;
}

impl Disk for File {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()> {
        Ok(crate::util::read_exact_at(self, buf, at)?)
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        Ok(crate::util::write_all_at(self, buf, at)?)
    }

    fn flush(&self) -> Result<()> {
        Ok(self.sync_all()?)
    }
}

/// What opens a vault.
#[derive(Clone, Default)]
pub struct Secret {
    pub password: Zeroizing<String>,
    pub keyfiles: Vec<Zeroizing<Vec<u8>>>,
    pub pim: i64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hash {
    Sha512,
    Sha256,
    Blake2s,
}

impl Hash {
    fn from_name(name: &str) -> Option<Hash> {
        match name {
            "sha512" => Some(Hash::Sha512),
            "sha256" => Some(Hash::Sha256),
            "blake2s" => Some(Hash::Blake2s),
            _ => None,
        }
    }
}

fn crc_step(crc: u32, b: u8) -> u32 {
    (0..8).fold(crc ^ u32::from(b), |c, _| if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 })
}

fn crc(b: &[u8]) -> u32 {
    !b.iter().fold(u32::MAX, |c, x| crc_step(c, *x))
}

impl Secret {
    /// Adds the keyfiles to the password the way VeraCrypt does.
    fn mix(&self) -> Zeroizing<Vec<u8>> {
        let password = self.password.as_bytes();
        if self.keyfiles.is_empty() {
            return Zeroizing::new(password.to_vec());
        }
        let mut pool = Zeroizing::new(vec![0u8; if password.len() > 64 { 128 } else { 64 }]);
        for k in &self.keyfiles {
            let (mut c, mut at) = (u32::MAX, 0);
            for b in k.iter().take(1 << 20) {
                c = crc_step(c, *b);
                for x in c.to_be_bytes() {
                    pool[at] = pool[at].wrapping_add(x);
                    at = (at + 1) % pool.len();
                }
            }
        }
        for (p, b) in pool.iter_mut().zip(password) {
            *p = p.wrapping_add(*b);
        }
        pool
    }

    fn cipher(&self, hash: Hash, salt: &[u8]) -> Xts {
        let rounds = if self.pim > 0 { 15_000 + self.pim as u32 * 1000 } else { 500_000 };
        let secret = self.mix();
        let mut key = Zeroizing::new([0u8; 64]);
        match hash {
            Hash::Sha512 => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(&secret, salt, rounds, &mut *key),
            Hash::Sha256 => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&secret, salt, rounds, &mut *key),
            Hash::Blake2s => pbkdf2::pbkdf2::<hmac::SimpleHmac<blake2::Blake2s256>>(&secret, salt, rounds, &mut *key).expect("any key length"),
        }
        Xts::new(&key)
    }
}

/// AES-256 in XTS mode, one unit of data at a time.
pub struct Xts {
    data: Aes256,
    tweak: Aes256,
}

impl Xts {
    pub fn new(key: &[u8; 64]) -> Xts {
        let part = |k: &[u8]| Aes256::new_from_slice(k).expect("32 bytes");
        Xts { data: part(&key[..32]), tweak: part(&key[32..]) }
    }

    fn each(&self, unit: u64, data: &mut [u8], f: impl Fn(&mut aes::Block)) {
        let mut t = aes::Block::default();
        t[..8].copy_from_slice(&unit.to_le_bytes());
        self.tweak.encrypt_block(&mut t);
        let mut t = u128::from_le_bytes(t.into());
        for part in data.chunks_exact_mut(16) {
            let mask = t.to_le_bytes();
            let mut b = aes::Block::try_from(&*part).expect("16 bytes");
            b.iter_mut().zip(mask).for_each(|(x, m)| *x ^= m);
            f(&mut b);
            part.iter_mut().zip(b.iter().zip(mask)).for_each(|(o, (x, m))| *o = x ^ m);
            t = t << 1 ^ if t >> 127 != 0 { 0x87 } else { 0 };
        }
    }

    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        self.each(unit, data, |b| self.data.encrypt_block(b));
    }

    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        self.each(unit, data, |b| self.data.decrypt_block(b));
    }
}

pub struct Header {
    plain: Vec<u8>,
    hash: Hash,
}

impl Drop for Header {
    fn drop(&mut self) {
        self.plain.zeroize();
    }
}

fn read(disk: &dyn Disk, at: u64, size: u64, s: &Secret, hash: Hash) -> Result<Header> {
    let mut raw = [0u8; SIZE];
    disk.read_at(&mut raw, at)?;
    let mut plain = raw[SALT..].to_vec();
    s.cipher(hash, &raw[..SALT]).decrypt(0, &mut plain);
    let h = Header { plain, hash };
    let b = |at: usize, n: usize| &h.plain[at - SALT..at - SALT + n];
    let u32 = |at| u32::from_be_bytes(b(at, 4).try_into().expect("4 bytes"));
    let u64 = |at| u64::from_be_bytes(b(at, 8).try_into().expect("8 bytes"));
    let right = b(64, 4) == b"VERA" && u32(72) == crc(&h.plain[256 - SALT..]) && u32(252) == crc(&h.plain[..252 - SALT]);
    // Only a plain vault: no hidden one, and exactly as large as this file.
    if !right || u64(92) != 0 || u64(108) != ROOM || u64(100) != size - 2 * ROOM {
        return Err(BadHeader.into());
    }
    Ok(h)
}

impl Header {
    /// Reads the header, or its copy at the end when the first one does not
    /// open. hash is the hash of the vault when that is known.
    pub fn open(disk: &dyn Disk, size: u64, s: &Secret, hash: &str) -> Result<Header> {
        let names = match (hash, Hash::from_name(hash)) {
            ("", _) => vec![Hash::Sha512, Hash::Sha256, Hash::Blake2s],
            (_, Some(h)) => vec![h],
            _ => return Err(BadHeader.into()),
        };
        if size < 4 * ROOM {
            return Err(BadHeader.into());
        }
        for at in [0, size - ROOM] {
            for name in &names {
                match read(disk, at, size, s, *name) {
                    Err(e) if bad_header(&e) => {}
                    other => return other,
                }
            }
        }
        Err(BadHeader.into())
    }

    /// Makes s what opens the vault. The copy at the end goes first and each
    /// one is read back, so there is a good header at every moment.
    pub fn write(&self, disk: &dyn Disk, size: u64, s: &Secret) -> Result<()> {
        for at in [size - ROOM, 0] {
            let mut raw = [0u8; SIZE];
            crate::util::fill_random(&mut raw[..SALT]);
            raw[SALT..].copy_from_slice(&self.plain);
            let c = s.cipher(self.hash, &raw[..SALT]);
            c.encrypt(0, &mut raw[SALT..]);
            disk.write_at(&raw, at)?;
            disk.flush()?;
            let back = read(disk, at, size, s, self.hash).context("the new header could not be read back")?;
            if back.plain != self.plain {
                bail!("the new header is not what was written");
            }
        }
        Ok(())
    }
}

/// Both headers as they are on the disk.
pub fn raw_headers(disk: &dyn Disk, size: u64) -> Result<Vec<u8>> {
    let mut b = vec![0; 2 * ROOM as usize];
    if size < 4 * ROOM {
        bail!("this is not a vault file");
    }
    let (first, last) = b.split_at_mut(ROOM as usize);
    disk.read_at(first, 0)?;
    disk.read_at(last, size - ROOM)?;
    Ok(b)
}

//! The first and the last 128 KB of a vault hold its header: the real key of
//! the data, encrypted with the password and the keyfile. Changing those means
//! writing only the header again; the data stays as it is.

use super::kdf::crc;
use anyhow::{Context, Result, bail};
use espcrypt_ciphers::{ENCRYPTIONS, HASHES, KEY, Xts, key_size};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread::available_parallelism;
use zeroize::{Zeroize, Zeroizing};

pub const SIZE: usize = 512;
pub const SALT: usize = 64;
/// How much a vault keeps free for its headers, at the start and at the end.
pub const ROOM: u64 = 128 << 10;
/// Nothing smaller is a vault.
pub const SMALLEST: u64 = 4 * ROOM;
/// Where the header of a hidden vault is, from the start of each of those.
const HIDDEN: u64 = 64 << 10;
/// Where the keys are in a header.
const KEYS: usize = 256;

/// The secret is wrong, or this is no vault.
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

#[cfg(any(windows, unix))]
impl Disk for std::fs::File {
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
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Secret {
    pub password: Zeroizing<String>,
    pub keyfiles: Vec<Zeroizing<Vec<u8>>>,
    pub pim: i64,
}

pub struct Header {
    /// Everything after the salt.
    plain: Vec<u8>,
    pub hash: &'static str,
    pub encryption: &'static str,
    /// Zero, or HIDDEN for a hidden vault.
    place: u64,
    pub bare: Option<Bare>,
}

/// A header that espcrypt 0.0.166 to 0.0.170 wrote: the key of the data can be
/// read in it without the password or the keyfile, or nearly so. The data is as
/// it has to be. Who has seen such a file can open the vault for ever.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Bare {
    /// This one did open it.
    Proven,
    /// It opens with anything.
    Any,
}

impl Drop for Header {
    fn drop(&mut self) {
        self.plain.zeroize();
    }
}

/// A header as it is in the file, and its place: zero, or HIDDEN.
pub type Raw = (u64, [u8; SIZE]);

/// One way in which a header could open.
#[derive(Clone)]
pub struct Try<'a> {
    raw: &'a [u8; SIZE],
    place: u64,
    pub hash: &'static str,
    /// These take the same length of key.
    ciphers: Vec<&'static str>,
}

impl<'a> Try<'a> {
    /// All of them, the likely ones first. hash and encryption are those of the
    /// vault, when they are known.
    pub fn all(raw: &'a [Raw], hash: &str, encryption: &str) -> Vec<Try<'a>> {
        let want = |known: &str, name: &str| known.is_empty() || known.eq_ignore_ascii_case(name);
        let hashes = HASHES.into_iter().filter(|h| want(hash, h));
        let ciphers = |one: bool| ENCRYPTIONS.into_iter().filter(|e| want(encryption, e) && (key_size(e) == KEY) == one).collect::<Vec<_>>();
        let ciphers = [ciphers(true), ciphers(false)];
        // What is used most comes first, and what needs a lot of memory last.
        let mut tries = Vec::new();
        for (ciphers, hash) in ciphers.iter().filter(|c| !c.is_empty()).flat_map(|c| hashes.clone().map(move |h| (c, h))) {
            tries.extend(raw.iter().map(|(place, raw)| Try { raw, place: *place, hash, ciphers: ciphers.clone() }));
        }
        tries.sort_by_key(|t| t.hash == "argon2");
        tries
    }

    pub fn run(&self, size: u64, s: &Secret, stop: &AtomicBool) -> Result<Header> {
        self.with_key(size, &s.key(self.hash, self.salt(), self.key_len(), stop)?)
    }

    pub fn salt(&self) -> &[u8] {
        &self.raw[..SALT]
    }

    /// How much of the key of the header this needs.
    pub fn key_len(&self) -> usize {
        self.ciphers.iter().map(|c| key_size(c)).max().unwrap_or_default()
    }

    /// Opens it with a key that was made of a secret already.
    pub fn with_key(&self, size: u64, key: &[u8]) -> Result<Header> {
        let sealed = &self.raw[SALT..];
        for encryption in &self.ciphers {
            let mut h = Header { plain: sealed.to_vec(), hash: self.hash, encryption, place: self.place, bare: None };
            let cipher = Xts::new(encryption, key)?;
            cipher.decrypt(0, &mut h.plain);
            if h.right() && h.fits(size) {
                return Ok(h);
            }
            // More keys than these ciphers have are of other ones.
            let ours = |p: &[u8]| right(p) && p[KEYS - SALT + key_size(encryption)..].iter().all(|b| *b == 0);
            if let Some((plain, used)) = cipher.bare(sealed, ours)
                // Otherwise nothing says which ciphers the data has.
                && (self.ciphers.len() == 1 || used == cipher.keys().len())
            {
                h.plain.zeroize();
                h.plain = plain.to_vec();
                h.bare = Some(if used > 0 { Bare::Proven } else { Bare::Any });
                if h.fits(size) {
                    return Ok(h);
                }
            }
        }
        Err(BadHeader.into())
    }
}

/// Where the headers are in a vault of this size, each with SIZE bytes.
pub fn places(size: u64) -> [u64; 4] {
    [0, HIDDEN, size - ROOM, size - ROOM + HIDDEN]
}

/// Whether this is what is in a header.
fn right(p: &[u8]) -> bool {
    let sum = |at: usize| u32::from_be_bytes(p[at - SALT..][..4].try_into().expect("4 bytes"));
    p.starts_with(b"VERA") && sum(72) == crc(&p[KEYS - SALT..]) && sum(252) == crc(&p[..252 - SALT])
}

/// Whether nothing of what is in a header can be seen in it. Nearly all of it
/// is zeros, so encryption that does not work shows at once.
fn sealed(plain: &[u8], raw: &[u8]) -> bool {
    let blocks = |b: &'_ [u8]| b.chunks(16).map(<[u8]>::to_vec).collect::<Vec<_>>();
    let (mut all, count) = (blocks(raw), raw.len() / 16);
    let apart = blocks(plain).iter().zip(&all).all(|(p, r)| p != r);
    all.sort();
    all.dedup();
    apart && all.len() == count
}

impl Header {
    /// Makes the keys of a new vault of size bytes, headers included.
    pub fn new(size: u64, encryption: &str, hash: &str) -> Result<Header> {
        let known = |all: &[&'static str], name: &str| all.iter().copied().find(|n| n.eq_ignore_ascii_case(name));
        let Some(encryption) = known(&ENCRYPTIONS, encryption) else { bail!("unknown encryption {encryption:?}") };
        let Some(hash) = known(&HASHES, hash) else { bail!("unknown hash {hash:?}") };
        if size < SMALLEST || size % SIZE as u64 != 0 {
            bail!("a vault cannot have this size");
        }
        let mut h = Header { plain: vec![0; SIZE - SALT], hash, encryption, place: 0, bare: None };
        h.put(64, b"VERA");
        h.put(68, &5u16.to_be_bytes());
        // The first VeraCrypt that can open it.
        h.put(70, &0x010b_u16.to_be_bytes());
        h.put(100, &(size - 2 * ROOM).to_be_bytes());
        h.put(108, &ROOM.to_be_bytes());
        h.put(116, &(size - 2 * ROOM).to_be_bytes());
        h.put(128, &(SIZE as u32).to_be_bytes());
        h.new_keys();
        Ok(h)
    }

    fn new_keys(&mut self) {
        let len = key_size(self.encryption);
        crate::util::fill_random(&mut self.plain[KEYS - SALT..][..len]);
        let keys = crc(&self.plain[KEYS - SALT..]);
        self.put(72, &keys.to_be_bytes());
        let all = crc(&self.plain[..252 - SALT]);
        self.put(252, &all.to_be_bytes());
    }

    /// The same vault, with new keys for its data.
    pub fn fresh(&self) -> Header {
        let mut h = Header { plain: self.plain.clone(), bare: None, ..*self };
        h.new_keys();
        h
    }

    fn put(&mut self, at: usize, b: &[u8]) {
        self.plain[at - SALT..][..b.len()].copy_from_slice(b);
    }

    fn u64(&self, at: usize) -> u64 {
        u64::from_be_bytes(self.plain[at - SALT..][..8].try_into().expect("8 bytes"))
    }

    fn right(&self) -> bool {
        right(&self.plain)
    }

    /// Whether the data lies between the headers of a file of this size.
    fn fits(&self, size: u64) -> bool {
        let (start, len) = (self.start(), self.size());
        let whole = start.is_multiple_of(SIZE as u64) && len.is_multiple_of(SIZE as u64);
        whole && len > 0 && start >= ROOM && start.checked_add(len).is_some_and(|end| end <= size - ROOM)
    }

    /// Where the data begins in the file.
    pub fn start(&self) -> u64 {
        self.u64(108)
    }

    /// How large the data is.
    pub fn size(&self) -> u64 {
        self.u64(116)
    }

    pub fn hidden(&self) -> bool {
        self.place != 0
    }

    /// A number that belongs to this vault, whatever opens it. It says nothing
    /// about its keys.
    pub fn id(&self) -> [u8; 16] {
        let h = Sha256::new().chain_update("espcrypt disk").chain_update(&self.plain[KEYS - SALT..]);
        h.finalize()[..16].try_into().expect("16 bytes")
    }

    /// The cipher of the data.
    pub fn cipher(&self) -> Result<Xts> {
        Xts::new(self.encryption, &self.plain[KEYS - SALT..])
    }

    /// Reads the header, or its copy at the end when the first one does not
    /// open. hash and encryption are those of the vault, when they are known.
    pub fn open(disk: &dyn Disk, size: u64, s: &Secret, hash: &str, encryption: &str) -> Result<Header> {
        if size < SMALLEST {
            return Err(BadHeader.into());
        }
        let raw = |at: u64| -> Result<Raw> {
            let mut raw = [0; SIZE];
            disk.read_at(&mut raw, at)?;
            Ok((at % ROOM, raw))
        };
        let raw = places(size).map(raw).into_iter().collect::<Result<Vec<_>>>()?;
        let mut tries = Try::all(&raw, hash, encryption);

        // What opens nearly always goes first: alone it takes half the time.
        if tries.len() == raw.len() {
            match tries.remove(0).run(size, s, &AtomicBool::new(false)) {
                Err(e) if bad_header(&e) => {}
                other => return other,
            }
        }
        let (next, stop, found) = (AtomicUsize::new(0), AtomicBool::new(false), OnceLock::new());
        let memory = Mutex::new(());
        let work = || {
            while let Some(t) = tries.get(next.fetch_add(1, SeqCst)) {
                let _one = (t.hash == "argon2").then(|| memory.lock());
                if stop.load(SeqCst) {
                    return;
                }
                match t.run(size, s, &stop) {
                    Err(e) if bad_header(&e) => {}
                    other => {
                        let _ = found.set(other);
                        stop.store(true, SeqCst);
                    }
                }
            }
        };
        std::thread::scope(|s| {
            for _ in 0..available_parallelism().map_or(4, |n| n.get()).clamp(4, 16) {
                s.spawn(work);
            }
        });
        found.into_inner().unwrap_or_else(|| Err(BadHeader.into()))
    }

    /// How much of the key that a secret gives this needs.
    pub fn key_len(&self) -> usize {
        key_size(self.encryption)
    }

    /// The header as it goes in the file, with the key that the secret gives with
    /// this salt.
    pub fn seal(&self, salt: &[u8; SALT], key: &[u8]) -> Result<[u8; SIZE]> {
        let mut raw = [0u8; SIZE];
        raw[..SALT].copy_from_slice(salt);
        raw[SALT..].copy_from_slice(&self.plain);
        Xts::new(self.encryption, key)?.encrypt(0, &mut raw[SALT..]);
        if !sealed(&self.plain, &raw[SALT..]) {
            bail!("the header was not encrypted, so it is not written");
        }
        Ok(raw)
    }

    /// Makes s what opens the vault. The copy at the end goes first and each
    /// one is read back, so there is a good header at every moment.
    pub fn write(&self, disk: &dyn Disk, size: u64, s: &Secret) -> Result<()> {
        for at in [size - ROOM + self.place, self.place] {
            let (salt, go_on) = (crate::util::random::<SALT>(), AtomicBool::new(false));
            let mut raw = self.seal(&salt, &*s.key(self.hash, &salt, self.key_len(), &go_on)?)?;
            disk.write_at(&raw, at)?;
            disk.flush()?;
            disk.read_at(&mut raw, at)?;
            let back = Try { raw: &raw, place: self.place, hash: self.hash, ciphers: vec![self.encryption] };
            let back = back.run(size, s, &go_on).context("the new header could not be read back")?;
            if back.plain != self.plain || back.bare.is_some() {
                bail!("the new header is not what was written");
            }
        }
        Ok(())
    }

    /// Encrypts a header that others can read. Without this the next espcrypt
    /// could open the vault, but VeraCrypt could not.
    pub fn repair(&self, disk: &dyn Disk, size: u64, s: &Secret) -> Result<()> {
        match self.bare {
            None => Ok(()),
            // A password with a mistake in it would become the password.
            Some(Bare::Any) if !s.password.is_empty() => bail!("it opens with any password"),
            Some(_) => self.write(disk, size, s),
        }
    }
}

//! Encrypts loose files and folders with a key on the espvault, without a vault
//! around them. The app and the command line share it.
//!
//! A file is: "espfile1", the id of the key (8 bytes), a salt (32), the length
//! of the sealed description (4), that description, and the contents in pieces
//! of 64 KiB. Every file has its own keys, made from the key on the espvault
//! and the salt. Everything is AES-256-GCM: each piece has its number and
//! whether it is the last one in its nonce, so pieces cannot be changed,
//! swapped or left out.

mod files;
mod live;
mod send;

pub use files::*;
pub use live::*;
pub use send::*;

use crate::util::{from_json, random};
use crate::vault::{FILES_APP, Store};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Payload};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const EXT: &str = ".ef32";
pub const LABEL: &str = "Encrypted files";

const MAGIC: &[u8; 8] = b"espfile1";
const ID: usize = 8;
const SALT: usize = 32;
const HEADER: usize = MAGIC.len() + ID + SALT + 4;
const CHUNK: usize = 64 << 10;
const TAG: usize = 16;
const MAX_ABOUT: usize = 64 << 10;

/// Why a file cannot be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Bad {
    #[error("this is not a file that espcrypt encrypted, or it is damaged")]
    NotOurs,
    #[error("this file is damaged or was changed: nothing was decrypted")]
    Damaged,
    #[error("this file was encrypted with another espvault")]
    Other,
    #[error("this file was shared with another espvault; only that one can open it")]
    Sent,
}

impl From<Bad> for io::Error {
    fn from(b: Bad) -> io::Error {
        io::Error::other(b)
    }
}

fn hkdf(raw: &[u8], salt: &[u8], purpose: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0; 32]);
    let k = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), raw);
    k.expand(purpose.as_bytes(), &mut *out).expect("a short key");
    out
}

/// Opens every file that was encrypted with one espvault.
#[derive(Clone)]
pub struct Key {
    raw: Zeroizing<Vec<u8>>,
    pub id: String,
    /// What goes before a file for somebody else, see send.rs.
    prefix: Vec<u8>,
}

/// What a file says about itself, encrypted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct About {
    pub name: String,
    pub size: u64,
    pub modified: i64,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub folder: bool,
}

/// Reads the keys for files of an espvault: one, or more when two computers
/// made the first one at the same time.
pub fn keys(store: &Store) -> Result<Vec<Key>> {
    let mut out = Vec::new();
    for o in store.list()?.into_iter().filter(|o| o.app == FILES_APP) {
        out.extend(Key::new(store.read(o.id)?).ok());
    }
    Ok(out)
}

/// The key for new files. The first time it is made on the espvault, and from
/// then on it is in its backups.
pub fn key_to_encrypt(store: &Store) -> Result<Key> {
    if let Some(k) = keys(store)?.into_iter().next() {
        return Ok(k);
    }
    // Two sources: a weak one alone would not matter.
    let both = Zeroizing::new([store.new_keyfile_bytes(32)?, random::<32>().to_vec()].concat());
    let mixed = hkdf(&both, &[], "espcrypt file v1|new");
    store.create(LABEL, FILES_APP, true, &*mixed)?;
    // What the espvault really has is what counts.
    let all = keys(store)?;
    if !all.iter().any(|k| **k.raw == mixed[..]) {
        bail!("your espvault did not keep the key for files");
    }
    all.into_iter().next().ok_or_else(|| anyhow!("your espvault did not keep the key for files"))
}

fn nonce(n: u64, last: bool) -> aes_gcm::Nonce<aes_gcm::aead::consts::U12> {
    let mut b = [0; 12];
    b[3..11].copy_from_slice(&n.to_be_bytes());
    b[11] = last.into();
    b.into()
}

impl Key {
    fn new(raw: Vec<u8>) -> Result<Key> {
        let raw = Zeroizing::new(raw);
        if raw.len() != 32 {
            bail!("the key for files on your espvault is damaged");
        }
        let id = hex::encode(&hkdf(&raw, &[], "espcrypt file v1|id")[..ID]);
        Ok(Key { raw, id, prefix: Vec::new() })
    }

    fn cipher(&self, salt: &[u8], purpose: &str) -> Aes256Gcm {
        Aes256Gcm::new(&(*hkdf(&self.raw, salt, &format!("espcrypt file v1|{purpose}"))).into())
    }

    /// Writes the start of a file and gives where its contents go. Without
    /// finish it is not a whole file.
    fn seal<W: Write>(&self, mut to: W, about: &About) -> Result<Sealer<W>> {
        let text = serde_json::to_vec(about)?;
        if text.len() > MAX_ABOUT {
            bail!("the name is too long");
        }
        let salt = random::<SALT>();
        let header = [&MAGIC[..], &hex::decode(&self.id)?, &salt, &((text.len() + TAG) as u32).to_be_bytes()].concat();
        let sealed = self.cipher(&salt, "about").encrypt(&nonce(0, true), Payload { msg: &text, aad: &header });
        to.write_all(&self.prefix)?;
        to.write_all(&header)?;
        to.write_all(&sealed.map_err(|_| anyhow!("the name is too long"))?)?;
        Ok(Sealer { to, aead: self.cipher(&salt, "contents"), header, buf: Vec::with_capacity(CHUNK + TAG), n: 0 })
    }

    /// Opens a file. The reader gives only what was checked, and an error
    /// instead of the end when a part is missing.
    fn open<R: Read>(&self, mut from: R) -> Result<(About, Opener<R>)> {
        let h = Header::read(&mut from)?;
        if h.id() != self.id {
            bail!(Bad::Other);
        }
        let mut sealed = vec![0; h.about];
        from.read_exact(&mut sealed).map_err(|_| Bad::Damaged)?;
        let text = self.cipher(h.salt(), "about").decrypt(&nonce(0, true), Payload { msg: &sealed, aad: &h.raw });
        let about = text.ok().and_then(|t| from_json(&Zeroizing::new(t)).ok()).ok_or(Bad::Damaged)?;
        let aead = self.cipher(h.salt(), "contents");
        let from = BufReader::with_capacity(2 * CHUNK, from);
        Ok((about, Opener { from, aead, header: h.raw, buf: Vec::new(), at: 0, n: 0, last: false }))
    }

    /// Tells what is in a file.
    pub fn read(&self, path: &Path) -> Result<About> {
        Ok(self.open(File::open(path)?)?.0)
    }
}

struct Sealer<W: Write> {
    to: W,
    aead: Aes256Gcm,
    header: Vec<u8>,
    buf: Vec<u8>,
    n: u64,
}

impl<W: Write> Sealer<W> {
    fn piece(&mut self, last: bool) -> io::Result<()> {
        self.aead.encrypt_in_place(&nonce(self.n, last), &self.header, &mut self.buf).map_err(io::Error::other)?;
        self.n += 1;
        self.to.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        self.piece(true)?;
        Ok(self.to)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // Only now it is sure that more follows.
        if self.buf.len() == CHUNK && !b.is_empty() {
            self.piece(false)?;
        }
        let n = b.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Opener<R> {
    from: BufReader<R>,
    aead: Aes256Gcm,
    header: Vec<u8>,
    buf: Vec<u8>,
    at: usize,
    n: u64,
    last: bool,
}

impl<R: Read> Read for Opener<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        use io::BufRead;
        while self.at == self.buf.len() {
            if self.last {
                return Ok(0);
            }
            self.buf.clear();
            self.at = 0;
            let n = (&mut self.from).take((CHUNK + TAG) as u64).read_to_end(&mut self.buf)?;
            self.last = n < CHUNK + TAG || self.from.fill_buf()?.is_empty();
            let good = self.aead.decrypt_in_place(&nonce(self.n, self.last), &self.header, &mut self.buf);
            if good.is_err() {
                self.buf.clear();
                return Err(Bad::Damaged.into());
            }
            self.n += 1;
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// The start of a file.
struct Header {
    /// What goes before a file for somebody else.
    prefix: Vec<u8>,
    raw: Vec<u8>,
    about: usize,
}

impl Header {
    fn read(r: &mut impl Read) -> Result<Header, Bad> {
        let mut get = |n: usize| {
            let mut b = vec![0; n];
            r.read_exact(&mut b).map(|()| b).map_err(|_| Bad::NotOurs)
        };
        let mut raw = get(MAGIC.len())?;
        let mut prefix = Vec::new();
        if raw == send::MAGIC {
            prefix = [raw, get(send::PREFIX - send::MAGIC.len())?].concat();
            raw = get(MAGIC.len())?;
        }
        if raw != MAGIC {
            return Err(Bad::NotOurs);
        }
        raw.extend(get(HEADER - MAGIC.len())?);
        let about = u32::from_be_bytes(raw[HEADER - 4..].try_into().expect("4 bytes")) as usize;
        if !(TAG..=MAX_ABOUT + TAG).contains(&about) {
            return Err(Bad::NotOurs);
        }
        Ok(Header { prefix, raw, about })
    }

    fn of(path: &Path) -> Result<Header> {
        Ok(Header::read(&mut File::open(path)?)?)
    }

    fn id(&self) -> String {
        hex::encode(&self.raw[MAGIC.len()..MAGIC.len() + ID])
    }

    fn salt(&self) -> &[u8] {
        &self.raw[MAGIC.len() + ID..HEADER - 4]
    }
}

/// Tells which key a file needs, without that key.
pub fn key_id(path: &Path) -> Result<String> {
    Ok(Header::of(path)?.id())
}

/// Picks the key that a file needs.
pub fn key_for<'a>(path: &Path, keys: &'a [Key]) -> Result<&'a Key> {
    let id = key_id(path)?;
    keys.iter().find(|k| k.id == id).ok_or_else(|| Bad::Other.into())
}

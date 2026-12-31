//! Encrypts loose files and folders with a key on the espvault, without a vault
//! around them. The app and the command line share it.
//!
//! A file is: "espfile1", the id of the key (8 bytes), a salt (32), the length
//! of the sealed description (4), that description, and the contents in pieces
//! of 64 KiB. Every file has its own keys, made from the key on the espvault
//! and the salt. Everything is AES-256-GCM: each piece has its number and
//! whether it is the last one in its nonce, so pieces cannot be changed,
//! swapped or left out.

mod send;

pub use send::*;

use crate::util::{from_json, random};
use anyhow::{Result, anyhow, bail};
use espcrypt_ciphers::Gcm;
use serde::{Deserialize, Serialize};
use std::io::{self, BufReader, Read, Write};
use zeroize::Zeroizing;

pub const EXT: &str = ".ef32";
pub const LABEL: &str = "Encrypted files";

const MAGIC: &[u8; 8] = b"espfile1";
const ID: usize = 8;
const SALT: usize = 32;
const HEADER: usize = MAGIC.len() + ID + SALT + 4;
pub const CHUNK: usize = 64 << 10;
pub const TAG: usize = 16;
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
    pub raw: Zeroizing<Vec<u8>>,
    pub id: String,
    /// What goes before a file for somebody else, see send.rs.
    pub prefix: Vec<u8>,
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

/// Makes the key for new files out of two sources: a weak one alone would not
/// matter. It is kept on the espvault, and from then on in its backups.
pub fn new_key(of_the_board: &[u8]) -> Zeroizing<[u8; 32]> {
    hkdf(&Zeroizing::new([of_the_board, &random::<32>()].concat()), &[], "espcrypt file v1|new")
}

fn nonce(n: u64, last: bool) -> [u8; 12] {
    let mut b = [0; 12];
    b[3..11].copy_from_slice(&n.to_be_bytes());
    b[11] = last.into();
    b
}

impl Key {
    pub fn new(raw: Vec<u8>) -> Result<Key> {
        let raw = Zeroizing::new(raw);
        if raw.len() != 32 {
            bail!("the key for files on your espvault is damaged");
        }
        let id = hex::encode(&hkdf(&raw, &[], "espcrypt file v1|id")[..ID]);
        Ok(Key { raw, id, prefix: Vec::new() })
    }

    fn cipher(&self, salt: &[u8], purpose: &str) -> Gcm {
        Gcm::new(&hkdf(&self.raw, salt, &format!("espcrypt file v1|{purpose}")))
    }

    /// Writes the start of a file and gives where its contents go. Without
    /// finish it is not a whole file.
    pub fn seal<W: Write>(&self, mut to: W, about: &About) -> Result<Sealer<W>> {
        let mut text = serde_json::to_vec(about)?;
        if text.len() > MAX_ABOUT {
            bail!("the name is too long");
        }
        let salt = random::<SALT>();
        let header = [&MAGIC[..], &hex::decode(&self.id)?, &salt, &((text.len() + TAG) as u32).to_be_bytes()].concat();
        self.cipher(&salt, "about").seal_vec(&nonce(0, true), &header, &mut text);
        to.write_all(&self.prefix)?;
        to.write_all(&header)?;
        to.write_all(&text)?;
        Ok(Sealer { to, aead: self.cipher(&salt, "contents"), header, buf: Vec::with_capacity(CHUNK + TAG), n: 0 })
    }

    /// Opens a file. The reader gives only what was checked, and an error
    /// instead of the end when a part is missing.
    pub fn open<R: Read>(&self, mut from: R) -> Result<(About, Opener<R>)> {
        let (about, aead, header) = self.start(&mut from)?;
        let from = BufReader::with_capacity(2 * CHUNK, from);
        Ok((about, Opener { from, aead, header, buf: Vec::new(), at: 0, n: 0, last: false }))
    }

    fn start(&self, from: &mut impl Read) -> Result<(About, Gcm, Vec<u8>)> {
        let h = Header::read(from)?;
        if h.id() != self.id {
            bail!(Bad::Other);
        }
        let mut text = Zeroizing::new(vec![0; h.about]);
        from.read_exact(&mut text).map_err(|_| Bad::Damaged)?;
        self.cipher(h.salt(), "about").open_vec(&nonce(0, true), &h.raw, &mut text).map_err(|_| Bad::Damaged)?;
        let about = from_json(&text).map_err(|_| Bad::Damaged)?;
        Ok((about, self.cipher(h.salt(), "contents"), h.raw))
    }

    /// Opens a file of which only the first part is there yet (START is always
    /// enough). Also gives where the contents begin.
    pub fn open_parts(&self, start: &[u8]) -> Result<(About, Parts, usize)> {
        let mut from = start;
        let (about, aead, header) = self.start(&mut from)?;
        Ok((about, Parts { aead, header, buf: Vec::new(), n: 0 }, start.len() - from.len()))
    }
}

/// The most that there is before the contents of a file.
pub const START: usize = send::PREFIX + HEADER + MAX_ABOUT + TAG;

/// Opens the contents of a file that comes in parts, for where waiting for more
/// of it is not possible.
pub struct Parts {
    aead: Gcm,
    header: Vec<u8>,
    buf: Vec<u8>,
    n: u64,
}

impl Parts {
    /// Gives what could be checked. last: there is nothing after this.
    pub fn push(&mut self, b: &[u8], last: bool) -> Result<Zeroizing<Vec<u8>>, Bad> {
        self.buf.extend_from_slice(b);
        let mut out = Zeroizing::new(Vec::with_capacity(self.buf.len()));
        let mut at = 0;
        // Only when more follows a piece is not the last one.
        while self.buf.len() - at > CHUNK + TAG {
            let piece = self.buf[at..at + CHUNK + TAG].to_vec();
            self.piece(piece, false, &mut out)?;
            at += CHUNK + TAG;
        }
        self.buf.drain(..at);
        if last {
            let piece = std::mem::take(&mut self.buf);
            self.piece(piece, true, &mut out)?;
        }
        Ok(out)
    }

    fn piece(&mut self, mut piece: Vec<u8>, last: bool, out: &mut Vec<u8>) -> Result<(), Bad> {
        self.aead.open_vec(&nonce(self.n, last), &self.header, &mut piece).map_err(|_| Bad::Damaged)?;
        self.n += 1;
        out.append(&mut piece);
        Ok(())
    }
}

pub struct Sealer<W: Write> {
    pub to: W,
    aead: Gcm,
    header: Vec<u8>,
    buf: Vec<u8>,
    n: u64,
}

impl<W: Write> Sealer<W> {
    fn piece(&mut self, last: bool) -> io::Result<()> {
        self.aead.seal_vec(&nonce(self.n, last), &self.header, &mut self.buf);
        self.n += 1;
        self.to.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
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

pub struct Opener<R> {
    from: BufReader<R>,
    aead: Gcm,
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
            let good = self.aead.open_vec(&nonce(self.n, self.last), &self.header, &mut self.buf);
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
pub struct Header {
    /// What goes before a file for somebody else.
    pub prefix: Vec<u8>,
    raw: Vec<u8>,
    about: usize,
}

impl Header {
    pub fn read(r: &mut impl Read) -> Result<Header, Bad> {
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

    pub fn id(&self) -> String {
        hex::encode(&self.raw[MAGIC.len()..MAGIC.len() + ID])
    }

    pub fn salt(&self) -> &[u8] {
        &self.raw[MAGIC.len() + ID..HEADER - 4]
    }
}

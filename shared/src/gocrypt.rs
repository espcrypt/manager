//! The format of a vault on a server: that of gocryptfs, so gocryptfs itself
//! can open it too.

use crate::util::{b64_url, base64_text, from_json, random, unb64_url};
use aes::Aes256;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_ciphers::LongGcm;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use zeroize::Zeroizing;

pub const CONFIG_NAME: &str = "gocryptfs.conf";
pub const DIR_IV_NAME: &str = "gocryptfs.diriv";
const LONG_PREFIX: &str = "gocryptfs.longname.";
const LONG_SUFFIX: &str = ".name";

pub const HEADER: usize = 18;
pub const BLOCK: usize = 4096;
const OVERHEAD: usize = 32;
pub const CIPHER_BLOCK: usize = BLOCK + OVERHEAD;
pub const IV: usize = 16;
const VERSION: u16 = 2;
const NAME_MAX: usize = 255;
const FLAGS: [&str; 6] = ["HKDF", "GCMIV128", "DirIV", "EMENames", "LongNames", "Raw64"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Bad {
    #[error("the key on your espvault does not open this vault")]
    Password,
    #[error("this file is damaged or was changed by someone without the key")]
    Damaged,
    #[error("this name cannot be used")]
    Name,
    #[error("this name cannot be used: a name cannot contain a slash")]
    Slash,
    #[error("this name cannot be used: it is too long")]
    LongName,
}

impl From<Bad> for io::Error {
    fn from(b: Bad) -> io::Error {
        io::Error::other(b)
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Config {
    creator: String,
    #[serde(with = "base64_text")]
    encrypted_key: Vec<u8>,
    scrypt_object: Scrypt,
    version: u16,
    feature_flags: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Scrypt {
    #[serde(with = "base64_text")]
    salt: Vec<u8>,
    n: u64,
    r: u32,
    p: u32,
    key_len: usize,
}

fn derive(key: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(None, key).expand(info.as_bytes(), &mut *out).expect("a short key");
    out
}

fn content_cipher(key: &[u8]) -> LongGcm {
    LongGcm::new(&derive(key, "AES-GCM file content encryption"))
}

fn aad(block: u64, file: &[u8]) -> Vec<u8> {
    [&block.to_be_bytes()[..], file].concat()
}

impl Scrypt {
    fn key(&self, password: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let mut out = Zeroizing::new([0; 32]);
        let how = scrypt::Params::new(self.n.ilog2() as u8, self.r, self.p).map_err(|e| anyhow!("{e}"))?;
        scrypt::scrypt(password, &self.salt, &how, &mut *out).map_err(|e| anyhow!("{e}"))?;
        Ok(out)
    }
}

/// Makes the settings of a new vault, with a new master key in them.
pub fn create(password: &[u8]) -> Result<Vec<u8>> {
    settings(&Zeroizing::new(random::<32>()), password)
}

/// The settings of the same vault for another password.
pub fn with_password(conf: &[u8], old: &[u8], new: &[u8]) -> Result<Vec<u8>> {
    settings(&*master(conf, old)?, new)
}

fn settings(master: &[u8; 32], password: &[u8]) -> Result<Vec<u8>> {
    let how = Scrypt { salt: random::<32>().to_vec(), n: 1 << 16, r: 8, p: 1, key_len: 32 };
    let nonce = random::<IV>();
    let mut sealed = master.to_vec();
    content_cipher(&*how.key(password)?).seal_vec(&nonce, &aad(0, &[]), &mut sealed);
    let c = Config {
        creator: "espcrypt".into(),
        encrypted_key: [&nonce[..], &sealed].concat(),
        scrypt_object: how,
        version: VERSION,
        feature_flags: FLAGS.map(String::from).to_vec(),
    };
    let mut out = Vec::new();
    let tabs = serde_json::ser::PrettyFormatter::with_indent(b"\t");
    c.serialize(&mut serde_json::Serializer::with_formatter(&mut out, tabs))?;
    out.push(b'\n');
    Ok(out)
}

/// Opens the settings of a vault, for the key of everything in it.
fn master(conf: &[u8], password: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let c: Config = from_json(conf).context("the settings of this vault are damaged")?;
    if c.version != VERSION {
        bail!("this vault uses format version {}, which is not supported", c.version);
    }
    if let Some(f) = FLAGS.iter().find(|f| !c.feature_flags.iter().any(|x| x == *f)) {
        bail!("this vault misses the feature {f} and cannot be opened");
    }
    if let Some(f) = c.feature_flags.iter().find(|f| !FLAGS.contains(&f.as_str())) {
        bail!("this vault uses the feature {f}, which is not supported");
    }
    let s = &c.scrypt_object;
    let good = (1 << 10..=1 << 20).contains(&s.n)
        && s.n.is_power_of_two()
        && (8..=64).contains(&s.r)
        && (1..=8).contains(&s.p)
        && s.key_len == 32
        && s.salt.len() >= 32
        && c.encrypted_key.len() == IV + 32 + 16;
    if !good {
        bail!("the settings of this vault are damaged");
    }
    let (nonce, sealed) = c.encrypted_key.split_first_chunk::<IV>().expect("checked");
    let mut plain = Zeroizing::new(sealed.to_vec());
    content_cipher(&*s.key(password)?).open_vec(nonce, &aad(0, &[]), &mut plain).map_err(|_| Bad::Password)?;
    let mut out = Zeroizing::new([0; 32]);
    out.copy_from_slice(&plain[..32]);
    Ok(out)
}

/// Encrypts and decrypts what is in one vault.
pub struct Crypt {
    content: LongGcm,
    names: Aes256,
}

impl Crypt {
    /// Opens the settings of a vault.
    pub fn open(conf: &[u8], password: &[u8]) -> Result<Crypt> {
        Ok(Crypt::new(&*master(conf, password)?))
    }

    pub fn new(master: &[u8]) -> Crypt {
        let names = Aes256::new(&(*derive(master, "EME filename encryption")).into());
        Crypt { content: content_cipher(master), names }
    }

    pub fn encrypt_name(&self, name: &str, iv: &[u8; IV]) -> Result<String, Bad> {
        valid_name(name)?;
        let pad = 16 - name.len() % 16;
        let mut b = name.as_bytes().to_vec();
        b.resize(name.len() + pad, pad as u8);
        eme(&self.names, iv, &mut b, true);
        Ok(b64_url(&b))
    }

    pub fn decrypt_name(&self, name: &str, iv: &[u8; IV]) -> Result<String, Bad> {
        let mut b = unb64_url(name).map_err(|_| Bad::Damaged)?;
        if b.is_empty() || b.len() % 16 != 0 || b.len() > 2048 {
            return Err(Bad::Damaged);
        }
        eme(&self.names, iv, &mut b, false);
        let pad = usize::from(b[b.len() - 1]);
        if !(1..=16).contains(&pad) || b[b.len() - pad..].iter().any(|v| usize::from(*v) != pad) {
            return Err(Bad::Damaged);
        }
        b.truncate(b.len() - pad);
        String::from_utf8(b).ok().filter(|n| valid_name(n).is_ok()).ok_or(Bad::Damaged)
    }

    /// Reads the plain text of an encrypted file.
    pub fn reader<R: Read>(&self, r: R) -> Reader<'_, R> {
        Reader { c: self, r, file: None, block: 0, buf: Vec::new(), at: 0 }
    }

    /// Reads a plain file encrypted.
    pub fn encrypter<R: Read>(&self, r: R) -> Encrypter<'_, R> {
        Encrypter { c: self, r, file: new_file_id(), block: 0, buf: Vec::new(), at: 0, last: false }
    }
}

pub fn valid_name(name: &str) -> Result<(), Bad> {
    match name {
        "" | "." | ".." => Err(Bad::Name),
        n if n.contains(['/', '\0']) => Err(Bad::Slash),
        n if n.len() > NAME_MAX => Err(Bad::LongName),
        _ => Ok(()),
    }
}

/// EME, which encrypts a name of many blocks as if it were one block, so that
/// two names that are nearly the same look nothing alike.
fn eme(k: &Aes256, tweak: &[u8; 16], data: &mut [u8], encrypt: bool) {
    type Block = [u8; 16];
    let aes = |b: &mut Block| {
        let mut a = Array::from(*b);
        if encrypt { k.encrypt_block(&mut a) } else { k.decrypt_block(&mut a) }
        *b = a.into();
    };
    // Doubles in GF(2^128), smallest byte first.
    let double = |b: &Block| {
        let n = u128::from_le_bytes(*b);
        (n << 1 ^ if n >> 127 == 1 { 135 } else { 0 }).to_le_bytes()
    };
    let xor = |a: &Block, b: &Block| (u128::from_ne_bytes(*a) ^ u128::from_ne_bytes(*b)).to_ne_bytes();
    let mut zero = Array::from([0; 16]);
    k.encrypt_block(&mut zero);
    let l = double(&zero.into());

    let (blocks, _) = data.as_chunks_mut::<16>();
    let mut mask = l;
    for b in blocks.iter_mut() {
        *b = xor(b, &mask);
        aes(b);
        mask = double(&mask);
    }
    let mp = blocks.iter().fold(*tweak, |a, b| xor(&a, b));
    let mut mc = mp;
    aes(&mut mc);
    let mut m = xor(&mp, &mc);
    let mut first = xor(&mc, tweak);
    for b in blocks.iter_mut().skip(1) {
        m = double(&m);
        *b = xor(b, &m);
        first = xor(&first, b);
    }
    blocks[0] = first;
    mask = l;
    for b in blocks.iter_mut() {
        aes(b);
        *b = xor(b, &mask);
        mask = double(&mask);
    }
}

/// How an encrypted name is called on the server: a long one gets a short name,
/// and is in a file next to it.
pub fn stored(cipher_name: &str) -> (String, bool) {
    if cipher_name.len() <= NAME_MAX {
        return (cipher_name.into(), false);
    }
    (LONG_PREFIX.to_string() + &b64_url(Sha256::digest(cipher_name)), true)
}

pub fn name_file(stored: &str) -> String {
    stored.to_string() + LONG_SUFFIX
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Normal,
    Long,
    Internal,
}

pub fn kind_of(stored: &str) -> Kind {
    match stored.strip_prefix(LONG_PREFIX) {
        Some(rest) if !rest.ends_with(LONG_SUFFIX) => Kind::Long,
        None if !stored.starts_with("gocryptfs.") => Kind::Normal,
        _ => Kind::Internal,
    }
}

pub fn cipher_size(plain: u64) -> u64 {
    if plain == 0 { 0 } else { HEADER as u64 + plain + plain.div_ceil(BLOCK as u64) * OVERHEAD as u64 }
}

pub fn plain_size(stored: u64) -> u64 {
    let body = stored.saturating_sub(HEADER as u64);
    body.saturating_sub(body.div_ceil(CIPHER_BLOCK as u64) * OVERHEAD as u64)
}

/// How many blocks are done at once.
const BATCH: usize = 32;

/// Reads until b is full or the end.
fn fill(r: &mut impl Read, b: &mut Vec<u8>, n: usize) -> io::Result<usize> {
    b.clear();
    r.take(n as u64).read_to_end(b)
}

pub struct Reader<'a, R> {
    c: &'a Crypt,
    r: R,
    file: Option<Vec<u8>>,
    block: u64,
    buf: Vec<u8>,
    at: usize,
}

impl<R: Read> Read for Reader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.buf.len() && !out.is_empty() {
            self.at = 0;
            if self.file.is_none() {
                let n = fill(&mut self.r, &mut self.buf, HEADER)?;
                if n == 0 {
                    return Ok(0);
                }
                self.file = Some(file_id(&self.buf)?);
            }
            let mut raw = std::mem::take(&mut self.buf);
            fill(&mut self.r, &mut raw, BATCH * CIPHER_BLOCK)?;
            self.block = self.c.open_blocks(&mut raw, self.block, self.file.as_deref().unwrap_or_default())?;
            self.buf = raw;
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// What a file has at its start: a number of its own, that every block is
/// bound to.
pub fn file_id(header: &[u8]) -> Result<Vec<u8>, Bad> {
    let id = header.get(2..HEADER).filter(|id| header[..2] == VERSION.to_be_bytes() && id.iter().any(|b| *b != 0));
    Ok(id.ok_or(Bad::Damaged)?.to_vec())
}

pub fn new_file_id() -> [u8; 16] {
    random()
}

impl Crypt {
    /// Opens the blocks of raw, of which the first has this number, and leaves
    /// what is in them. It gives the number of the next one.
    pub fn open_blocks(&self, raw: &mut Vec<u8>, mut block: u64, file: &[u8]) -> Result<u64, Bad> {
        let mut size = 0;
        for start in (0..raw.len()).step_by(CIPHER_BLOCK) {
            let end = raw.len().min(start + CIPHER_BLOCK);
            if end - start <= OVERHEAD {
                return Err(Bad::Damaged);
            }
            let n = end - start - OVERHEAD;
            self.open_block(&mut raw[start..end], block, file)?;
            raw.copy_within(start + IV..start + IV + n, size);
            size += n;
            block += 1;
        }
        raw.truncate(size);
        Ok(block)
    }

    /// Seals a part of a file: whole blocks, except at its end. The first part
    /// has the header in front of it. It gives the number of the next block.
    pub fn seal_blocks(&self, plain: &[u8], mut block: u64, file: &[u8; 16], out: &mut Vec<u8>) -> u64 {
        if block == 0 && !plain.is_empty() {
            out.extend(VERSION.to_be_bytes());
            out.extend(file);
        }
        for b in plain.chunks(BLOCK) {
            let nonce = random::<IV>();
            out.extend(nonce);
            let start = out.len();
            out.extend(b);
            let tag = self.content.seal(&nonce, &aad(block, file), &mut out[start..]);
            out.extend(tag);
            block += 1;
        }
        block
    }

    /// Opens one block in its place: the plain text is after the nonce.
    fn open_block(&self, b: &mut [u8], block: u64, file: &[u8]) -> Result<(), Bad> {
        let (nonce, rest) = b.split_first_chunk_mut::<IV>().ok_or(Bad::Damaged)?;
        // A hole in a file is a block of zeros.
        if *nonce == [0; IV] {
            return if rest.iter().all(|b| *b == 0) { Ok(()) } else { Err(Bad::Damaged) };
        }
        let (body, tag) = rest.split_last_chunk_mut::<16>().ok_or(Bad::Damaged)?;
        self.content.open(nonce, &aad(block, file), body, tag).map_err(|_| Bad::Damaged)
    }
}

pub struct Encrypter<'a, R> {
    c: &'a Crypt,
    r: R,
    file: [u8; 16],
    block: u64,
    buf: Vec<u8>,
    at: usize,
    last: bool,
}

impl<R: Read> Read for Encrypter<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.buf.len() && !out.is_empty() && !self.last {
            let mut plain = Vec::new();
            let n = fill(&mut self.r, &mut plain, BATCH * BLOCK)?;
            self.last = n < BATCH * BLOCK;
            (self.at, self.buf) = (0, Vec::with_capacity(HEADER + BATCH * CIPHER_BLOCK));
            self.block = self.c.seal_blocks(&plain, self.block, &self.file, &mut self.buf);
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

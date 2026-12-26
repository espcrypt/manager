//! Signs ESP32 firmware for secure boot v2 (RSA-3072), in the same form as
//! espsecure.py: the image, filled up to a whole sector, and then a sector with
//! the signature.

use crate::keys::{Hash, PublicKey};
use anyhow::{Context, Result, bail};

const SECTOR: usize = 4096;
const BLOCK: usize = 1216;
const KEY: usize = 384;
const TABLE: usize = 0x8000;
pub const MAX_SIZE: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// There was a signature already.
    pub replaced: bool,
    /// A full flash image, of which the app was signed.
    pub whole: bool,
}

/// Where the image to sign is in a file; to is after the padding.
struct Part {
    from: usize,
    to: usize,
    whole: bool,
    signed: bool,
}

fn table(b: &[u8]) -> bool {
    b.len() > TABLE + 32 && b[TABLE..].starts_with(&[0xaa, 0x50])
}

/// Tells firmware from other programs by how it starts.
pub fn is(b: &[u8]) -> bool {
    b.first() == Some(&0xe9) || table(b)
}

/// Whether secure boot v2 takes this key.
pub fn suitable(k: &PublicKey) -> bool {
    matches!(k, PublicKey::Rsa { .. }) && k.bits() == KEY as i64 * 8
}

fn word(b: &[u8], at: usize) -> usize {
    b.get(at..at + 4).map_or(0, |w| u32::from_le_bytes(w.try_into().expect("4 bytes")) as usize)
}

fn find(b: &[u8]) -> Result<Part> {
    let mut p = Part { from: 0, to: 0, whole: table(b), signed: false };
    if p.whole {
        // The first app in the partition table is what the chip starts.
        let rows = b[TABLE..].chunks_exact(32).take_while(|r| r.starts_with(&[0xaa, 0x50]));
        p.from = rows.into_iter().find(|r| r[2] == 0).map_or(0, |r| word(r, 4));
        if p.from == 0 || p.from >= b.len() {
            bail!("there is no app in this flash image");
        }
    }
    let end = p.from + image_size(&b[p.from..])?;
    p.to = p.from + (end - p.from).next_multiple_of(SECTOR);
    let unknown = "there is something unknown after the firmware in this file";
    if b[end.min(b.len())..p.to.min(b.len())].iter().any(|c| *c != 0xff && *c != 0) {
        bail!(unknown);
    }
    let mut rest = b.get(p.to..).unwrap_or(&[]);
    if rest.len() >= SECTOR && rest[0] == 0xe7 {
        p.signed = true;
        rest = &rest[SECTOR..];
    }
    if rest.iter().any(|c| *c != 0xff) {
        bail!(unknown);
    }
    Ok(p)
}

/// Reads the segments of an image to know where it ends.
fn image_size(b: &[u8]) -> Result<usize> {
    let not = "this is not ESP32 firmware (an app or bootloader image, .bin)";
    if b.len() < 32 || b[0] != 0xe9 || !(1..=16).contains(&b[1]) {
        bail!(not);
    }
    let mut at = 24;
    for _ in 0..b[1] {
        if at + 8 > b.len() {
            bail!(not);
        }
        let n = word(b, at + 4);
        if n > b.len() {
            bail!("this firmware file is not whole");
        }
        at += 8 + n;
    }
    // The checksum is the last byte of a line of 16.
    at = at / 16 * 16 + 16;
    if b[23] == 1 {
        at += 32;
        if at <= b.len() && Hash::Sha256.of(&b[..at - 32]) != b[at - 32..at] {
            bail!("this firmware file is damaged");
        }
    }
    if at > b.len() {
        bail!("this firmware file is not whole");
    }
    Ok(at)
}

/// Gives the firmware with a signature of this key, in place of any other. sign
/// makes RSA-PSS over a SHA-256 digest, with a salt of 32 bytes.
pub fn sign(b: &[u8], key: &PublicKey, sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<(Vec<u8>, Outcome)> {
    if !suitable(key) {
        bail!("secure boot needs an RSA key of 3072 bits");
    }
    let p = find(b)?;
    let mut out = b[..p.to.min(b.len())].to_vec();
    out.resize(p.to, 0xff);
    let digest = Hash::Sha256.of(&out[p.from..]);
    let mut signature = sign(&digest)?;
    if signature.len() != KEY {
        bail!("the signature has the wrong size");
    }
    signature.reverse();
    let mut block = [&[0xe7, 2, 0, 0][..], &digest, &key_part(key), &signature].concat();
    block.extend(crc(&block).to_le_bytes());
    block.resize(BLOCK, 0);
    block.resize(SECTOR, 0xff);
    out.extend(block);
    check(&out).context("the signature is not right")?;
    Ok((out, Outcome { replaced: p.signed, whole: p.whole }))
}

fn crc(b: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(b);
    c.sum()
}

/// Gives the key that firmware is signed with (none: it is not signed), or why
/// it is not good.
pub fn check(b: &[u8]) -> Result<Option<PublicKey>> {
    let p = find(b)?;
    if !p.signed {
        return Ok(None);
    }
    let s = &b[p.to..];
    if s[1] != 2 {
        bail!("signed in a way that is not known here");
    }
    if word(s, 1196) as u32 != crc(&s[..1196]) {
        bail!("the signature is damaged");
    }
    let swapped = |b: &[u8]| b.iter().rev().copied().collect::<Vec<u8>>();
    let e = (word(s, 420) as u32).to_be_bytes();
    let key = PublicKey::Rsa { n: swapped(&s[36..420]), e: e[e.iter().take_while(|x| **x == 0).count()..].to_vec() };
    if !suitable(&key) || key_part(&key) != s[36..812] {
        bail!("the signature is damaged");
    }
    let digest = Hash::Sha256.of(&b[p.from..p.to]);
    if digest != s[4..36] || !key.verify_pss(&digest, &swapped(&s[812..1196])) {
        bail!("the firmware was changed after it was signed");
    }
    Ok(Some(key))
}

/// What the chip keeps of a key (SECURE_BOOT_DIGEST).
pub fn key_digest(k: &PublicKey) -> String {
    hex::encode(Hash::Sha256.of(&key_part(k)))
}

/// The public key with the two numbers that spare the chip some work, all with
/// the smallest byte first.
fn key_part(k: &PublicKey) -> Vec<u8> {
    let PublicKey::Rsa { n, e } = k else { return Vec::new() };
    let mut words: Vec<u32> = n.rchunks(4).map(|c| c.iter().fold(0, |a, b| a << 8 | u32::from(*b))).collect();
    words.resize(KEY / 4, 0);
    let bytes = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let e = e.iter().fold(0u32, |a, b| a << 8 | u32::from(*b));
    // -1/n modulo 2^32: each round doubles the good bits.
    let mut inverse = 1u32;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u32.wrapping_sub(words[0].wrapping_mul(inverse)));
    }
    [bytes(&words), e.to_le_bytes().to_vec(), bytes(&r_squared(&words)), inverse.wrapping_neg().to_le_bytes().to_vec()].concat()
}

/// 2^6144 modulo n: 1, doubled 6144 times.
fn r_squared(n: &[u32]) -> Vec<u32> {
    let mut r = vec![0; n.len()];
    r[0] = 1;
    for _ in 0..KEY * 8 * 2 {
        let mut over = 0;
        for w in &mut r {
            (*w, over) = (*w << 1 | over, *w >> 31);
        }
        if over == 1 || r.iter().rev().ge(n.iter().rev()) {
            let mut borrow = false;
            for (a, b) in r.iter_mut().zip(n) {
                let (x, one) = a.overflowing_sub(*b);
                let (x, two) = x.overflowing_sub(borrow.into());
                (*a, borrow) = (x, one || two);
            }
        }
    }
    r
}

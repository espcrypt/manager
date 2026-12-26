//! OpenPGP with RSA and ECDSA keys kept on an espvault: a PGP public key to hand
//! out, clearsigned messages signed on the board and the check of such messages.

use crate::board::{Device, Key as BoardKey};
use crate::keys::{Alg, Hash, PublicKey, Signer, SshReader, ecdsa_numbers};
use crate::time;
use crate::util::{b64, unb64, unix_now};
use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use sha1::Digest;
use std::sync::Arc;

/// The creation time of every PGP key made from a board key: 2025-01-01. A PGP
/// fingerprint covers it, so a fixed one gives the same fingerprint on every
/// computer, every time.
const CREATED: u32 = 1_735_689_600;

const TEXT: u8 = 0x01;
const POSITIVE_CERT: u8 = 0x13;

fn mpi(b: &[u8]) -> Vec<u8> {
    let b = &b[b.iter().take_while(|x| **x == 0).count()..];
    let bits = b.first().map_or(0, |f| b.len() * 8 - f.leading_zeros() as usize);
    [&(bits as u16).to_be_bytes()[..], b].concat()
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let size = match n {
        ..192 => vec![n as u8],
        192..8384 => vec![((n - 192) >> 8) as u8 + 192, (n - 192) as u8],
        _ => [&[255][..], &(n as u32).to_be_bytes()].concat(),
    };
    [&[0xc0 | kind][..], &size, body].concat()
}

/// The public key as PGP writes it.
fn body(k: &PublicKey) -> Vec<u8> {
    let (alg, rest) = match k {
        PublicKey::Rsa { n, e } => (1, [mpi(n), mpi(e)].concat()),
        PublicKey::P256(p) => (19, [&[8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7][..], &mpi(p)].concat()),
        PublicKey::P384(p) => (19, [&[5, 0x2b, 0x81, 4, 0, 0x22][..], &mpi(p)].concat()),
        PublicKey::Ed25519(_) => (0, Vec::new()),
    };
    [&[4][..], &CREATED.to_be_bytes(), &[alg], &rest].concat()
}

/// A key goes into a hash like this.
fn hashed(k: &PublicKey) -> Vec<u8> {
    let b = body(k);
    [&[0x99][..], &(b.len() as u16).to_be_bytes(), &b].concat()
}

fn fingerprint(k: &PublicKey) -> [u8; 20] {
    sha1::Sha1::digest(hashed(k)).into()
}

fn key_id(k: &PublicKey) -> [u8; 8] {
    fingerprint(k)[12..].try_into().expect("8 bytes")
}

fn armor(kind: &str, comment: &str, data: &[u8]) -> String {
    let mut crc = 0xb704ceu32;
    for b in data {
        crc ^= u32::from(*b) << 16;
        for _ in 0..8 {
            crc = crc << 1 ^ if crc & 0x800000 != 0 { 0x1864cfb } else { 0 };
        }
    }
    let mut out = format!("-----BEGIN {kind}-----\n");
    if !comment.is_empty() {
        out += &format!("Comment: {comment}\n");
    }
    for line in b64(data).as_bytes().chunks(64) {
        out += "\n";
        out += std::str::from_utf8(line).unwrap_or("");
    }
    out + &format!("\n={}\n-----END {kind}-----", b64(&crc.to_be_bytes()[1..]))
}

/// A signature packet over data, made on the board.
fn signature(signer: &dyn Signer, kind: u8, at: u32, extra: &[&[u8]], data: &[u8]) -> Result<Vec<u8>> {
    let key = signer.public();
    let mut sub = Vec::new();
    let (time, id) = ([&[2][..], &at.to_be_bytes()].concat(), [&[16][..], &key_id(&key)].concat());
    for s in [&time[..], &id].iter().chain(extra) {
        sub.push(s.len() as u8);
        sub.extend(*s);
    }
    let mut head = vec![4, kind, if key.alg() == Alg::Rsa { 1 } else { 19 }, 8];
    head.extend((sub.len() as u16).to_be_bytes());
    head.extend(sub);
    let end = [&[4, 0xff][..], &(head.len() as u32).to_be_bytes()].concat();
    let digest = Hash::Sha256.of(&[data, &head, &end].concat());
    let sig = signer.sign_digest(Hash::Sha256, &digest)?;
    let numbers = if key.alg() == Alg::Rsa {
        mpi(&sig)
    } else {
        let (r, s) = ecdsa_numbers(&sig)?;
        [mpi(&r), mpi(&s)].concat()
    };
    Ok(packet(2, &[&head[..], &[0, 0], &digest[..2], &numbers].concat()))
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub fingerprint: String,
    pub key_id: String,
    pub armored: String,
}

fn ready(k: &BoardKey) -> Result<()> {
    if k.public.alg() == Alg::Ed25519 {
        bail!("PGP is available for RSA and ECDSA keys, not for Ed25519 keys");
    }
    Ok(())
}

/// Makes the PGP public key of a board key: the key, a user ID (the key's name)
/// and a self-signature made on the board, all with the same date, so it is the
/// same every time.
pub fn public_key(d: &Arc<Device>, k: &BoardKey) -> Result<Key> {
    if !k.private {
        bail!("a PGP key needs the private key on the board, to sign its own name");
    }
    ready(k)?;
    if k.label.contains(['(', ')', '<', '>', '\0']) {
        bail!("the key's name cannot be a PGP user ID");
    }
    let user = format!("{} (made on an espvault)", k.label);
    let data = [&hashed(&k.public)[..], &[0xb4], &(user.len() as u32).to_be_bytes(), user.as_bytes()].concat();
    // It may certify and sign (27), and this is its main name (25).
    let own = signature(&*d.key_signer(k), POSITIVE_CERT, CREATED, &[&[27, 3], &[25, 1]], &data)?;
    let all = [packet(6, &body(&k.public)), packet(13, user.as_bytes()), own].concat();
    let comment = format!("espvault {} key {}", k.public.name(), k.label);
    Ok(Key {
        fingerprint: hex::encode_upper(fingerprint(&k.public)),
        key_id: hex::encode_upper(key_id(&k.public)),
        armored: armor("PGP PUBLIC KEY BLOCK", &comment, &all) + "\n",
    })
}

/// Clearsigns a text with a board key (SHA-256).
pub fn sign(d: &Arc<Device>, k: &BoardKey, text: &str) -> Result<String> {
    if !k.private {
        bail!("only the public part of this key is stored, so it cannot sign");
    }
    if text.trim().is_empty() {
        bail!("write the message first");
    }
    ready(k)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches([' ', '\t', '\r'])).collect();
    let sig = signature(&*d.key_signer(k), TEXT, unix_now() as u32, &[], lines.join("\r\n").as_bytes())?;
    let mut out = String::from("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n");
    for l in lines {
        out += if l.starts_with('-') { "- " } else { "" };
        out += l;
        out += "\n";
    }
    Ok(out + &armor("PGP SIGNATURE", "", &sig))
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Checked {
    pub valid: bool,
    pub key: String,
    pub fingerprint: String,
    pub signed: String,
    pub message: String,
}

struct Signature {
    head: Vec<u8>,
    hash: u8,
    at: Option<u32>,
    issuer: Option<[u8; 8]>,
    numbers: Vec<Vec<u8>>,
}

/// The body of the first packet.
fn first_packet(b: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let big = |n: usize| Some((rest.get(..n)?.iter().fold(0, |a, x| a << 8 | usize::from(*x)), n));
    let (kind, (len, used)) = if tag & 0x40 != 0 {
        let first = usize::from(*rest.first()?);
        let size = match first {
            ..192 => (first, 1),
            192..224 => (((first - 192) << 8) + usize::from(*rest.get(1)?) + 192, 2),
            255 => (u32::from_be_bytes(rest.get(1..5)?.try_into().ok()?) as usize, 5),
            _ => return None,
        };
        (tag & 0x3f, size)
    } else {
        (tag >> 2 & 15, if tag & 3 == 3 { (rest.len(), 0) } else { big(1 << (tag & 3))? })
    };
    Some((kind, rest.get(used..used + len)?))
}

fn read(b: &[u8]) -> Option<Signature> {
    let (2, p) = first_packet(b)? else { return None };
    if p.first() != Some(&4) {
        return None;
    }
    let n = 6 + usize::from(u16::from_be_bytes(p.get(4..6)?.try_into().ok()?));
    let more = usize::from(u16::from_be_bytes(p.get(n..n + 2)?.try_into().ok()?));
    let mut s = Signature { head: p.get(..n)?.to_vec(), hash: p[3], at: None, issuer: None, numbers: Vec::new() };
    for (part, trusted) in [(&p[6..n], true), (p.get(n + 2..n + 2 + more)?, false)] {
        let mut r = part;
        while let Some((&first, rest)) = r.split_first() {
            let (len, used) = match usize::from(first) {
                n @ ..192 => (n, 0),
                n @ 192..255 => (((n - 192) << 8) + usize::from(*rest.first()?) + 192, 1),
                _ => (u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize, 4),
            };
            let one = rest.get(used..used + len)?;
            r = &rest[used + len..];
            match one.split_first() {
                Some((2, t)) if trusted => s.at = t.try_into().ok().map(u32::from_be_bytes),
                Some((16, id)) => s.issuer = id.try_into().ok(),
                Some((33, id)) if s.issuer.is_none() => s.issuer = id.last_chunk().copied(),
                _ => {}
            }
        }
    }
    let mut r = SshReader(p.get(n + 2 + more + 2..)?);
    while let (Ok(a), Ok(b)) = (r.u8(), r.u8()) {
        let len = (usize::from(a) << 8 | usize::from(b)).div_ceil(8);
        let (one, rest) = r.0.split_at_checked(len)?;
        s.numbers.push(one.to_vec());
        r = SshReader(rest);
    }
    Some(s)
}

fn good(k: &PublicKey, s: &Signature, message: &str) -> bool {
    let hash = match s.hash {
        8 => Hash::Sha256,
        9 => Hash::Sha384,
        10 => Hash::Sha512,
        _ => return false,
    };
    // Type 0 is over the bytes and 1 over the text, which is the same here.
    let end = [&[4, 0xff][..], &(s.head.len() as u32).to_be_bytes()].concat();
    let digest = hash.of(&[message.as_bytes(), &s.head, &end].concat());
    let sig = match (k, s.numbers.as_slice()) {
        (PublicKey::Rsa { n, .. }, [m]) => [vec![0; n.len().saturating_sub(m.len())], m.clone()].concat(),
        (PublicKey::P256(_) | PublicKey::P384(_), [r, s]) => crate::asn1::seq(&[&crate::asn1::uint(r), &crate::asn1::uint(s)]),
        _ => return false,
    };
    k.verify_digest(hash, &digest, &sig)
}

/// Checks a clearsigned message against board keys (public parts are enough).
pub fn verify(keys: &[BoardKey], text: &str) -> Result<Checked> {
    let not = || anyhow!("this is not a PGP signed message (-----BEGIN PGP SIGNED MESSAGE-----)");
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r')).skip_while(|l| l.trim() != "-----BEGIN PGP SIGNED MESSAGE-----");
    lines.next().ok_or_else(not)?;
    for l in lines.by_ref() {
        if l.is_empty() {
            break;
        }
        if !l.starts_with("Hash:") {
            return Err(not());
        }
    }
    let mut message = Vec::new();
    let mut ended = false;
    for l in lines.by_ref() {
        if l == "-----BEGIN PGP SIGNATURE-----" {
            ended = true;
            break;
        }
        message.push(l.strip_prefix("- ").unwrap_or(l).trim_end_matches([' ', '\t']));
    }
    let armored = lines.skip_while(|l| !l.is_empty()).take_while(|l| !l.starts_with("-----END") && !l.starts_with('='));
    let data = unb64(&armored.map(str::trim).collect::<String>()).unwrap_or_default();
    if !ended {
        return Err(not());
    }
    let s = read(&data).ok_or_else(|| anyhow!("the signature in the message cannot be read"))?;
    let issuer = s.issuer.ok_or_else(|| anyhow!("the message has no usable signature"))?;
    let k = keys.iter().filter(|k| k.public.alg() != Alg::Ed25519).find(|k| key_id(&k.public) == issuer);
    let Some(k) = k else {
        bail!("signed by PGP key {}, which is not on this espvault", hex::encode_upper(issuer));
    };
    Ok(Checked {
        valid: good(&k.public, &s, &message.join("\r\n")),
        key: k.label.clone(),
        fingerprint: hex::encode_upper(fingerprint(&k.public)),
        signed: s.at.map(|t| time::minute(t.into())).unwrap_or_default(),
        message: message.iter().map(|l| format!("{l}\n")).collect(),
    })
}

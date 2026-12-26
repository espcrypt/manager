//! Signs Windows programs (.exe, .dll, .sys, .efi, ...) with Authenticode, the
//! signature Windows shows under Properties > Digital Signatures and checks in
//! SmartScreen and UAC.
//!
//! It is the hash of the program (without the checksum, the certificate table
//! and its entry) in a PKCS#7 with the certificate chain, optionally with an
//! RFC 3161 timestamp, so that the signature stays valid after the certificate
//! expires.

use crate::asn1::{self, Reader, SEQ, ctx, oid, seq, set, tlv};
use crate::certs::{Certificate, usage};
use crate::keys::{Alg, Hash, Signer};
use crate::util::{random, unix_now};
use crate::http;
use anyhow::{Context, Result, anyhow, bail};
use std::time::Duration;

/// A free RFC 3161 timestamp service.
pub const TIMESTAMP_URL: &str = "http://timestamp.digicert.com";

fn sha256() -> Vec<u8> {
    seq(&[&oid("2.16.840.1.101.3.4.2.1"), &asn1::null()])
}

fn attribute(id: &str, value: Vec<u8>) -> Vec<u8> {
    seq(&[&oid(id), &set(vec![value])])
}

/// Where things are in a program.
struct Layout {
    checksum: usize,
    /// The entry of the certificate table.
    entry: usize,
    /// The certificate table; empty when there is none.
    table: std::ops::Range<usize>,
}

fn u32_at(b: &[u8], at: usize) -> usize {
    b.get(at..at + 4).map_or(0, |w| u32::from_le_bytes(w.try_into().expect("4 bytes")) as usize)
}

fn u16_at(b: &[u8], at: usize) -> usize {
    b.get(at..at + 2).map_or(0, |w| u16::from_le_bytes(w.try_into().expect("2 bytes")).into())
}

fn layout(b: &[u8]) -> Result<Layout> {
    if b.len() < 0x40 || !b.starts_with(b"MZ") {
        bail!("this is not a Windows program (no MZ header)");
    }
    let pe = u32_at(b, 0x3c);
    if pe == 0 || pe + 24 > b.len() || &b[pe..pe + 4] != b"PE\0\0" {
        bail!("this is not a Windows program (no PE header)");
    }
    let (opt, size) = (pe + 24, u16_at(b, pe + 20));
    if opt + size > b.len() || size < 2 {
        bail!("the program header is cut short");
    }
    let (dirs, count) = match u16_at(b, opt) {
        0x10b => (opt + 96, u32_at(b, opt + 92)),
        0x20b => (opt + 112, u32_at(b, opt + 108)),
        _ => bail!("unknown kind of Windows program"),
    };
    if count < 5 || dirs + 40 > opt + size {
        bail!("the program has no room for a signature");
    }
    let entry = dirs + 32;
    let (at, len) = (u32_at(b, entry), u32_at(b, entry + 4));
    if len > 0 && (at < entry + 8 || at + len > b.len()) {
        bail!("the program's certificate table is damaged");
    }
    Ok(Layout { checksum: opt + 64, entry, table: if len > 0 { at..at + len } else { 0..0 } })
}

/// What a signature is over.
fn image_hash(b: &[u8], l: &Layout) -> Vec<u8> {
    let end = if l.table.is_empty() { b.len() } else { l.table.start };
    Hash::Sha256.of(&[&b[..l.checksum], &b[l.checksum + 4..l.entry], &b[l.entry + 8..end]].concat())
}

/// The checksum Windows uses for drivers and system files.
fn checksum(b: &[u8], skip: usize) -> u32 {
    let mut sum = 0u64;
    for (i, w) in b.chunks(2).enumerate() {
        if i * 2 != skip && i * 2 != skip + 2 {
            sum += u64::from(w[0]) | w.get(1).map_or(0, |h| u64::from(*h) << 8);
            sum = (sum & 0xffff) + (sum >> 16);
        }
    }
    ((sum & 0xffff) + (sum >> 16)) as u32 + b.len() as u32
}

#[derive(Default)]
pub struct Options<'a> {
    /// The certificates above the one that signs; not the root is fine.
    pub chain: &'a [Certificate],
    /// An RFC 3161 service; empty signs without a timestamp.
    pub timestamp_url: &'a str,
    /// What Windows shows in the details of the signature.
    pub description: &'a str,
    pub url: &'a str,
}

/// What was signed.
#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub replaced: bool,
    pub timestamped: bool,
    pub hash: String,
}

/// Refuses certificates that Windows does not take for programs.
pub fn check_certificate(c: Option<&Certificate>) -> Result<&Certificate> {
    let c = c.ok_or_else(|| anyhow!("the key has no certificate"))?;
    if c.public.as_ref().is_none_or(|k| k.alg() == Alg::Ed25519) {
        bail!("Windows takes RSA and ECDSA certificates for code signing, not Ed25519");
    }
    if !c.usages.is_empty() && !c.usages.iter().any(|u| u == usage::CODE || u == usage::ANY) {
        bail!("this certificate is not for code signing (make one with “Used for: Code signing”)");
    }
    let now = unix_now();
    if now > c.not_after {
        bail!("the certificate has expired");
    }
    if now < c.not_before {
        bail!("the certificate is not valid yet");
    }
    Ok(c)
}

fn bmp(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// Gives the program signed with a certificate and its key, in place of any
/// other signature.
pub fn sign(file: &[u8], cert: Option<&Certificate>, signer: &dyn Signer, o: &Options) -> Result<(Vec<u8>, Outcome)> {
    let cert = check_certificate(cert)?;
    let key = signer.public();
    if cert.public.as_ref() != Some(&key) {
        bail!("the certificate belongs to another key");
    }
    let mut l = layout(file)?;
    let mut b = file.to_vec();
    let replaced = !l.table.is_empty();
    if replaced {
        if l.table.end + 8 < b.len() {
            bail!("the program has data after its signature; it cannot be re-signed safely");
        }
        b.truncate(l.table.start);
    }
    b[l.entry..l.entry + 8].fill(0);
    b.resize(b.len().next_multiple_of(8), 0);
    l.table = 0..0;
    let digest = image_hash(&b, &l);

    // SpcIndirectDataContent
    let obsolete = tlv(ctx(0, true), tlv(ctx(2, true), tlv(ctx(0, false), bmp("<<<Obsolete>>>"))));
    let data = seq(&[&oid("1.3.6.1.4.1.311.2.1.15"), &seq(&[&[3, 1, 0], &obsolete])]);
    let indirect = seq(&[&data, &seq(&[&sha256(), &asn1::octets(&digest)])]);
    // Its hash covers the contents, not the tag and length.
    let inner = Hash::Sha256.of(Reader(&indirect).take(SEQ)?.body);
    let mut info = Vec::new();
    if !o.description.is_empty() {
        info.extend(tlv(ctx(0, true), tlv(ctx(0, false), bmp(o.description))));
    }
    if !o.url.is_empty() {
        info.extend(tlv(ctx(1, true), tlv(ctx(0, false), o.url)));
    }
    let about = "1.3.6.1.4.1.311.2.1.4";
    let attributes = set(vec![
        attribute("1.2.840.113549.1.9.3", oid(about)),
        attribute("1.2.840.113549.1.9.4", asn1::octets(&inner)),
        attribute("1.3.6.1.4.1.311.2.1.12", tlv(SEQ, info)),
        attribute("1.3.6.1.4.1.311.2.1.11", seq(&[&oid("1.3.6.1.4.1.311.2.1.21")])),
    ]);
    let over = Hash::Sha256.of(&attributes);
    let sig = signer.sign_digest(Hash::Sha256, &over)?;
    if !key.verify_digest(Hash::Sha256, &over, &sig) {
        bail!("the board's signature does not verify");
    }
    let how = if key.alg() == Alg::Rsa {
        seq(&[&oid("1.2.840.113549.1.1.1"), &asn1::null()])
    } else {
        seq(&[&oid("1.2.840.10045.4.3.2")])
    };
    let mut signed = [
        asn1::small(1),
        seq(&[&cert.issuer.raw, &asn1::uint(&cert.serial)]),
        sha256(),
        [&[ctx(0, true)], &attributes[1..]].concat(),
        how,
        asn1::octets(&sig),
    ]
    .concat();
    let timestamped = !o.timestamp_url.is_empty();
    if timestamped {
        let token = timestamp(o.timestamp_url, &sig)
            .map_err(|e| anyhow!("timestamp: {e:#} (sign without a timestamp, or try again)"))?;
        signed.extend(tlv(ctx(1, true), attribute("1.3.6.1.4.1.311.3.3.1", token)));
    }
    let certs: Vec<u8> = std::iter::once(cert).chain(o.chain).flat_map(|c| c.raw.iter().copied()).collect();
    let body = seq(&[
        &asn1::small(1),
        &set(vec![sha256()]),
        &seq(&[&oid(about), &tlv(ctx(0, true), &indirect)]),
        &tlv(ctx(0, true), certs),
        &set(vec![tlv(SEQ, signed)]),
    ]);
    let pkcs7 = seq(&[&oid("1.2.840.113549.1.7.2"), &tlv(ctx(0, true), body)]);

    // The certificate table: its size, revision 2.0 and type PKCS#7.
    let (at, size) = (b.len() as u32, (8 + pkcs7.len()).next_multiple_of(8));
    b.extend((size as u32).to_le_bytes());
    b.extend([0, 2, 2, 0]);
    b.extend(pkcs7);
    b.resize(at as usize + size, 0);
    b[l.entry..l.entry + 4].copy_from_slice(&at.to_le_bytes());
    b[l.entry + 4..l.entry + 8].copy_from_slice(&(size as u32).to_le_bytes());
    let sum = checksum(&b, l.checksum);
    b[l.checksum..l.checksum + 4].copy_from_slice(&sum.to_le_bytes());
    // The hash of what came out is the one that was signed.
    if !layout(&b).is_ok_and(|l| image_hash(&b, &l) == digest) {
        bail!("the signed program did not come out right");
    }
    Ok((b, Outcome { replaced, timestamped, hash: hex::encode_upper(digest) }))
}

/// Whether a program has a signature, and an error when it was changed after it
/// was signed. The certificate chain is not checked: Windows does that.
pub fn signed(file: &[u8]) -> Result<bool> {
    let l = layout(file)?;
    if l.table.is_empty() {
        return Ok(false);
    }
    if memchr::memmem::find(&file[l.table.clone()], &image_hash(file, &l)).is_none() {
        bail!("the program was changed after it was signed (SHA-256 image hash does not match)");
    }
    Ok(true)
}

fn timestamp(url: &str, signature: &[u8]) -> Result<Vec<u8>> {
    let imprint = Hash::Sha256.of(signature);
    let mut nonce = random::<8>();
    nonce[0] &= 0x7f;
    let ask = seq(&[
        &asn1::small(1),
        &seq(&[&sha256(), &asn1::octets(&imprint)]),
        &asn1::uint(&nonce),
        &asn1::boolean(true),
    ]);
    let body = http::post(url, "application/timestamp-query", &ask, Duration::from_secs(20), 1 << 20)?;
    let read = || -> Result<(u8, Vec<u8>)> {
        let mut r = Reader(&body).take(SEQ)?.inside();
        let status = r.take(SEQ)?.inside().take(asn1::INT)?.number().last().copied().unwrap_or(0);
        Ok((status, if r.done() { Vec::new() } else { r.any()?.whole.to_vec() }))
    };
    let (status, token) = read().context("the timestamp service sent something unreadable")?;
    if status > 1 || token.is_empty() {
        bail!("the timestamp service refused (status {status})");
    }
    if memchr::memmem::find(&token, &imprint).is_none() {
        bail!("the timestamp is not for this signature");
    }
    Ok(token)
}

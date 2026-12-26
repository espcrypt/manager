//! Just enough DER to write and read keys, certificates and signatures.

use anyhow::{Result, bail};

pub const INT: u8 = 0x02;
pub const BITS: u8 = 0x03;
pub const OCTETS: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8: u8 = 0x0c;
pub const PRINTABLE: u8 = 0x13;
pub const IA5: u8 = 0x16;
pub const UTC_TIME: u8 = 0x17;
pub const GEN_TIME: u8 = 0x18;
pub const BMP: u8 = 0x1e;
pub const SEQ: u8 = 0x30;
pub const SET: u8 = 0x31;

/// Context-specific tag n; constructed holds other values.
pub const fn ctx(n: u8, constructed: bool) -> u8 {
    0x80 | n | if constructed { 0x20 } else { 0 }
}

pub fn tlv(tag: u8, body: impl AsRef<[u8]>) -> Vec<u8> {
    let b = body.as_ref();
    let mut out = vec![tag];
    if b.len() < 0x80 {
        out.push(b.len() as u8);
    } else {
        let n = b.len().to_be_bytes();
        let skip = n.iter().take_while(|x| **x == 0).count();
        out.push(0x80 | (n.len() - skip) as u8);
        out.extend_from_slice(&n[skip..]);
    }
    out.extend_from_slice(b);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQ, parts.concat())
}

/// A set in DER has its parts in order.
pub fn set(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    tlv(SET, parts.concat())
}

/// A positive whole number from its big-endian bytes.
pub fn uint(b: &[u8]) -> Vec<u8> {
    let skip = b.iter().take_while(|x| **x == 0).count();
    let mut n = b[skip..].to_vec();
    if n.first().is_none_or(|x| x & 0x80 != 0) {
        n.insert(0, 0);
    }
    tlv(INT, n)
}

pub fn small(n: u64) -> Vec<u8> {
    uint(&n.to_be_bytes())
}

pub fn octets(b: &[u8]) -> Vec<u8> {
    tlv(OCTETS, b)
}

pub fn bits(b: &[u8]) -> Vec<u8> {
    tlv(BITS, [&[0], b].concat())
}

pub fn null() -> Vec<u8> {
    vec![NULL, 0]
}

pub fn boolean(on: bool) -> Vec<u8> {
    vec![1, 1, if on { 0xff } else { 0 }]
}

pub fn oid(text: &str) -> Vec<u8> {
    let n: Vec<u64> = text.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    let mut body = Vec::new();
    let mut put = |mut v: u64| {
        let mut b = vec![(v & 0x7f) as u8];
        while v > 0x7f {
            v >>= 7;
            b.push(0x80 | (v & 0x7f) as u8);
        }
        b.reverse();
        body.extend(b);
    };
    put(n[0] * 40 + n[1]);
    n[2..].iter().for_each(|v| put(*v));
    tlv(OID, body)
}

pub fn oid_text(body: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut v = 0u64;
    for b in body {
        v = v << 7 | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            parts.push(v);
            v = 0;
        }
    }
    let Some(first) = parts.first().copied() else { return String::new() };
    let top = (first / 40).min(2);
    let mut out = format!("{top}.{}", first - top * 40);
    for p in &parts[1..] {
        out += &format!(".{p}");
    }
    out
}

/// Reads one value after another.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

#[derive(Clone, Copy, Debug)]
pub struct Item<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// With its tag and length.
    pub whole: &'a [u8],
}

impl<'a> Item<'a> {
    pub fn inside(&self) -> Reader<'a> {
        Reader(self.body)
    }

    /// The bytes of a whole number without the leading zero.
    pub fn number(&self) -> &'a [u8] {
        let skip = self.body.iter().take_while(|x| **x == 0).count();
        &self.body[skip..]
    }

    pub fn oid(&self) -> String {
        if self.tag == OID { oid_text(self.body) } else { String::new() }
    }

    pub fn text(&self) -> String {
        if self.tag == BMP {
            let u: Vec<u16> = self.body.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            return String::from_utf16_lossy(&u);
        }
        String::from_utf8_lossy(self.body).into_owned()
    }

    /// What a bit string holds, when it is whole bytes.
    pub fn bit_bytes(&self) -> &'a [u8] {
        self.body.get(1..).unwrap_or(&[])
    }
}

impl<'a> Reader<'a> {
    pub fn done(&self) -> bool {
        self.0.is_empty()
    }

    pub fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    pub fn any(&mut self) -> Result<Item<'a>> {
        let b = self.0;
        let (Some(&tag), Some(&l)) = (b.first(), b.get(1)) else { bail!("the DER data ends too soon") };
        let (mut len, mut at) = (usize::from(l), 2);
        if l & 0x80 != 0 {
            let n = usize::from(l & 0x7f);
            if n == 0 || n > 4 || b.len() < 2 + n {
                bail!("the DER data has a wrong length");
            }
            len = b[2..2 + n].iter().fold(0, |a, x| a << 8 | usize::from(*x));
            at += n;
        }
        if b.len() - at < len {
            bail!("the DER data ends too soon");
        }
        self.0 = &b[at + len..];
        Ok(Item { tag, body: &b[at..at + len], whole: &b[..at + len] })
    }

    pub fn take(&mut self, tag: u8) -> Result<Item<'a>> {
        match self.peek() {
            Some(t) if t == tag => self.any(),
            Some(t) => bail!("the DER data has tag {t:#x} where {tag:#x} belongs"),
            None => bail!("the DER data ends too soon"),
        }
    }

    pub fn maybe(&mut self, tag: u8) -> Result<Option<Item<'a>>> {
        if self.peek() == Some(tag) { self.any().map(Some) } else { Ok(None) }
    }

    pub fn all(mut self) -> Result<Vec<Item<'a>>> {
        let mut out = Vec::new();
        while !self.done() {
            out.push(self.any()?);
        }
        Ok(out)
    }
}

pub fn pem(kind: &str, der: &[u8]) -> String {
    let text = crate::util::b64(der);
    let mut out = format!("-----BEGIN {kind}-----\n");
    for line in text.as_bytes().chunks(64) {
        out += std::str::from_utf8(line).unwrap_or("");
        out.push('\n');
    }
    out + "-----END " + kind + "-----\n"
}

pub struct Block {
    pub kind: String,
    pub headers: Vec<(String, String)>,
    pub der: Vec<u8>,
}

/// Every PEM block in a text; what is around and between them is skipped.
pub fn pem_blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut now: Option<(String, Vec<(String, String)>, String)> = None;
    for line in text.lines().map(str::trim) {
        if let Some(kind) = line.strip_prefix("-----BEGIN ").and_then(|l| l.strip_suffix("-----")) {
            now = Some((kind.to_string(), Vec::new(), String::new()));
        } else if line.starts_with("-----END ") {
            if let Some((kind, headers, body)) = now.take()
                && let Ok(der) = crate::util::unb64(&body)
            {
                out.push(Block { kind, headers, der });
            }
        } else if let Some((_, headers, body)) = now.as_mut() {
            match line.split_once(':') {
                Some((k, v)) if body.is_empty() => headers.push((k.trim().into(), v.trim().into())),
                _ => body.push_str(line),
            }
        }
    }
    out
}

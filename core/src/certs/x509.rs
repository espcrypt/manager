//! Reads X.509 certificates and requests, and checks what signed them.

use crate::asn1::{self, Item, Reader, SEQ, SET, ctx};
use crate::keys::{Hash, PublicKey};
use anyhow::{Context, Result, bail};
use std::net::IpAddr;

/// Names with a short form, in the order in which they are shown.
const SHORT: [(&str, &str); 9] = [
    ("2.5.4.5", "SERIALNUMBER"),
    ("2.5.4.3", "CN"),
    ("2.5.4.17", "POSTALCODE"),
    ("2.5.4.9", "STREET"),
    ("2.5.4.8", "ST"),
    ("2.5.4.7", "L"),
    ("2.5.4.11", "OU"),
    ("2.5.4.10", "O"),
    ("2.5.4.6", "C"),
];

pub mod usage {
    pub const SERVER: &str = "1.3.6.1.5.5.7.3.1";
    pub const CLIENT: &str = "1.3.6.1.5.5.7.3.2";
    pub const CODE: &str = "1.3.6.1.5.5.7.3.3";
    pub const EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    pub const TIME: &str = "1.3.6.1.5.5.7.3.8";
    pub const ANY: &str = "2.5.29.37.0";
}

/// Bits of the key usage.
pub const SIGN: u16 = 1;
pub const COMMIT: u16 = 1 << 1;
pub const ENCIPHER: u16 = 1 << 2;
pub const CERT_SIGN: u16 = 1 << 5;
pub const CRL_SIGN: u16 = 1 << 6;

/// Who a certificate is about or from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Name {
    pub raw: Vec<u8>,
    pub parts: Vec<(String, String)>,
}

impl Name {
    fn read(i: Item) -> Result<Name> {
        let mut parts = Vec::new();
        for rdn in i.inside().all()? {
            for one in rdn.inside().all()? {
                let mut r = one.inside();
                parts.push((r.take(asn1::OID)?.oid(), r.any()?.text()));
            }
        }
        Ok(Name { raw: i.whole.to_vec(), parts })
    }

    pub fn common(&self) -> &str {
        self.parts.iter().rev().find(|(k, _)| k == "2.5.4.3").map_or("", |(_, v)| v)
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let escape = |v: &str| {
            let mut out = String::new();
            for (i, c) in v.char_indices() {
                let edge = c == ' ' && (i == 0 || i == v.len() - 1) || c == '#' && i == 0;
                if edge || ",+\"\\<>;".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
            out
        };
        let other = self.parts.iter().rev().filter(|(k, _)| !SHORT.iter().any(|(o, _)| o == k));
        let mut out: Vec<String> = other.map(|(k, v)| format!("{k}={}", escape(v))).collect();
        for (oid, name) in SHORT {
            let all: Vec<String> = self.parts.iter().filter(|(k, _)| k == oid).map(|(_, v)| format!("{name}={}", escape(v))).collect();
            if !all.is_empty() {
                out.push(all.join("+"));
            }
        }
        f.write_str(&out.join(","))
    }
}

/// What a certificate or a request is for, besides its name.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Names {
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
    pub emails: Vec<String>,
    pub uris: Vec<String>,
}

impl Names {
    pub fn is_empty(&self) -> bool {
        self.dns.is_empty() && self.ips.is_empty() && self.emails.is_empty() && self.uris.is_empty()
    }

    fn read(der: &[u8]) -> Result<Names> {
        let mut out = Names::default();
        for i in Reader(der).take(SEQ)?.inside().all()? {
            match i.tag & 0x1f {
                1 => out.emails.push(i.text()),
                2 => out.dns.push(i.text()),
                6 => out.uris.push(i.text()),
                7 => match i.body.len() {
                    4 => out.ips.push(IpAddr::from(<[u8; 4]>::try_from(i.body)?)),
                    16 => out.ips.push(IpAddr::from(<[u8; 16]>::try_from(i.body)?)),
                    _ => bail!("wrong IP address"),
                },
                _ => {}
            }
        }
        Ok(out)
    }

    /// As an extension writes them.
    pub fn der(&self) -> Vec<u8> {
        let mut parts = Vec::new();
        self.dns.iter().for_each(|d| parts.extend(asn1::tlv(ctx(2, false), d)));
        self.emails.iter().for_each(|e| parts.extend(asn1::tlv(ctx(1, false), e)));
        for ip in &self.ips {
            let b = match ip {
                IpAddr::V4(v) => v.octets().to_vec(),
                IpAddr::V6(v) => v.octets().to_vec(),
            };
            parts.extend(asn1::tlv(ctx(7, false), b));
        }
        self.uris.iter().for_each(|u| parts.extend(asn1::tlv(ctx(6, false), u)));
        asn1::tlv(SEQ, parts)
    }
}

/// Something with a signature under it: a certificate or a request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Signed {
    body: Vec<u8>,
    alg: String,
    signature: Vec<u8>,
}

impl Signed {
    fn read(der: &[u8]) -> Result<(Signed, Reader<'_>)> {
        let mut all = Reader(der);
        let mut r = all.take(SEQ)?.inside();
        if !all.done() {
            bail!("there is something behind it");
        }
        let body = r.take(SEQ)?;
        let alg = r.take(SEQ)?.inside().take(asn1::OID)?.oid();
        let signature = r.take(asn1::BITS)?.bit_bytes().to_vec();
        Ok((Signed { body: body.whole.to_vec(), alg, signature }, body.inside()))
    }

    pub fn by(&self, key: Option<&PublicKey>) -> bool {
        let Some(key) = key else { return false };
        let hash = match self.alg.as_str() {
            "1.3.101.112" => return key.verify_message(&self.body, &self.signature),
            "1.2.840.113549.1.1.10" => return key.verify_pss(&Hash::Sha256.of(&self.body), &self.signature),
            "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => Hash::Sha256,
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => Hash::Sha384,
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => Hash::Sha512,
            _ => return false,
        };
        key.verify_digest(hash, &hash.of(&self.body), &self.signature)
    }

    /// How it was signed, for people.
    pub fn how(&self) -> &str {
        match self.alg.as_str() {
            "1.3.101.112" => "Ed25519",
            "1.2.840.113549.1.1.5" => "SHA1-RSA",
            "1.2.840.113549.1.1.10" => "SHA256-RSAPSS",
            "1.2.840.113549.1.1.11" => "SHA256-RSA",
            "1.2.840.113549.1.1.12" => "SHA384-RSA",
            "1.2.840.113549.1.1.13" => "SHA512-RSA",
            "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
            "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
            "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
            other => other,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Certificate {
    pub raw: Vec<u8>,
    pub signed: Signed,
    pub serial: Vec<u8>,
    pub issuer: Name,
    pub subject: Name,
    pub not_before: i64,
    pub not_after: i64,
    /// None for a type of key that is not known here.
    pub public: Option<PublicKey>,
    pub spki: Vec<u8>,
    pub ca: bool,
    pub path: Option<u64>,
    pub key_usage: Option<u16>,
    pub usages: Vec<String>,
    pub key_id: Vec<u8>,
    pub names: Names,
    /// It asks for a check that is not made here.
    strange: bool,
}

fn number(i: Item) -> u64 {
    i.number().iter().fold(0, |a, b| a << 8 | u64::from(*b))
}

fn moment(i: Item) -> Result<i64> {
    let text = i.text();
    let d: Vec<i32> = text.trim_end_matches('Z').as_bytes().chunks(2).filter_map(|c| std::str::from_utf8(c).ok()?.parse().ok()).collect();
    let (year, d) = match (i.tag, d.as_slice()) {
        (asn1::UTC_TIME, [y, d @ ..]) => (y + if *y < 50 { 2000 } else { 1900 }, d),
        (asn1::GEN_TIME, [c, y, d @ ..]) => (c * 100 + y, d),
        _ => bail!("wrong time"),
    };
    let [month, day, hour, minute, second] = d[..] else { bail!("wrong time") };
    let date = time::Date::from_calendar_date(year, time::Month::try_from(month as u8)?, day as u8)?;
    Ok(date.with_hms(hour as u8, minute as u8, second as u8)?.assume_utc().unix_timestamp())
}

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Certificate> {
        let (signed, mut r) = Signed::read(der)?;
        r.maybe(ctx(0, true))?;
        let serial = r.take(asn1::INT)?.number().to_vec();
        r.take(SEQ)?;
        let issuer = Name::read(r.take(SEQ)?)?;
        let mut valid = r.take(SEQ)?.inside();
        let (not_before, not_after) = (moment(valid.any()?)?, moment(valid.any()?)?);
        let subject = Name::read(r.take(SEQ)?)?;
        let spki = r.take(SEQ)?.whole;
        let mut c = Certificate {
            raw: der.to_vec(),
            signed,
            serial,
            issuer,
            subject,
            not_before,
            not_after,
            public: PublicKey::from_spki(spki).ok(),
            spki: spki.to_vec(),
            ..Default::default()
        };
        for i in r.all()?.into_iter().filter(|i| i.tag == ctx(3, true)) {
            for e in i.inside().take(SEQ)?.inside().all()? {
                let mut e = e.inside();
                let oid = e.take(asn1::OID)?.oid();
                let critical = e.maybe(1)?.is_some_and(|b| b.body != [0]);
                c.extension(&oid, critical, e.take(asn1::OCTETS)?.body)?;
            }
        }
        Ok(c)
    }

    fn extension(&mut self, oid: &str, critical: bool, der: &[u8]) -> Result<()> {
        let mut r = Reader(der);
        match oid {
            "2.5.29.15" => {
                let bits = r.take(asn1::BITS)?.bit_bytes().iter().enumerate();
                let all = bits.take(2).flat_map(|(n, b)| (0..8).filter(move |i| b & 0x80 >> i != 0).map(move |i| n * 8 + i));
                self.key_usage = Some(all.fold(0, |a, i| a | 1 << i));
            }
            "2.5.29.37" => self.usages = r.take(SEQ)?.inside().all()?.iter().map(Item::oid).collect(),
            "2.5.29.19" => {
                let mut b = r.take(SEQ)?.inside();
                self.ca = b.maybe(1)?.is_some_and(|b| b.body != [0]);
                self.path = b.maybe(asn1::INT)?.map(number);
            }
            "2.5.29.14" => self.key_id = r.take(asn1::OCTETS)?.body.to_vec(),
            "2.5.29.17" => self.names = Names::read(der)?,
            _ => self.strange |= critical,
        }
        Ok(())
    }

    pub fn self_signed(&self) -> bool {
        self.issuer.raw == self.subject.raw && self.signed.by(self.public.as_ref())
    }

    /// Whether this one signed c, and may do that.
    pub fn signed(&self, c: &Certificate) -> bool {
        self.ca
            && self.key_usage.is_none_or(|u| u & CERT_SIGN != 0)
            && self.subject.raw == c.issuer.raw
            && c.signed.by(self.public.as_ref())
    }

    pub fn pem(&self) -> String {
        asn1::pem("CERTIFICATE", &self.raw)
    }
}

/// A certificate request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Csr {
    pub signed: Signed,
    pub subject: Name,
    pub spki: Vec<u8>,
    pub public: Option<PublicKey>,
    pub names: Names,
}

impl Csr {
    pub fn parse(der: &[u8]) -> Result<Csr> {
        let (signed, mut r) = Signed::read(der)?;
        r.take(asn1::INT)?;
        let subject = Name::read(r.take(SEQ)?)?;
        let spki = r.take(SEQ)?.whole;
        let mut out = Csr { signed, subject, spki: spki.to_vec(), public: PublicKey::from_spki(spki).ok(), ..Default::default() };
        for a in r.maybe(ctx(0, true))?.map(|a| a.inside().all()).transpose()?.unwrap_or_default() {
            let mut a = a.inside();
            if a.take(asn1::OID)?.oid() != "1.2.840.113549.1.9.14" {
                continue;
            }
            for e in a.take(SET)?.inside().take(SEQ)?.inside().all()? {
                let mut e = e.inside();
                let oid = e.take(asn1::OID)?.oid();
                e.maybe(1)?;
                if oid == "2.5.29.17" {
                    out.names = Names::read(e.take(asn1::OCTETS)?.body)?;
                }
            }
        }
        Ok(out)
    }
}

/// Every certificate in PEM text, or in DER, alone or in PKCS#7.
pub fn parse_all(data: &[u8]) -> Result<Vec<Certificate>> {
    let mut out = Vec::new();
    if memchr::memmem::find(data, b"-----BEGIN").is_some() {
        for b in asn1::pem_blocks(&String::from_utf8_lossy(data)) {
            if b.kind == "CERTIFICATE" || b.kind == "TRUSTED CERTIFICATE" {
                out.push(Certificate::parse(&b.der).context("a certificate in the file cannot be read")?);
            }
        }
    } else {
        let mut r = Reader(data.trim_ascii());
        while let Ok(i) = r.any() {
            match Certificate::parse(i.whole) {
                Ok(c) => out.push(c),
                Err(_) => break,
            }
        }
    }
    if out.is_empty() {
        bail!("no certificate found; use a .crt, .cer or .pem file");
    }
    Ok(out)
}

/// Looks for a way from a certificate to one of roots, through others.
pub fn chain<'a>(
    leaf: &'a Certificate, others: &[&'a Certificate], roots: &[&'a Certificate], now: i64,
) -> Result<Vec<&'a Certificate>, String> {
    let good = |c: &Certificate| {
        let at = |t| crate::time::rfc3339(t);
        match () {
            () if now < c.not_before => {
                Err(format!("x509: certificate has expired or is not yet valid: current time {} is before {}", at(now), at(c.not_before)))
            }
            () if now > c.not_after => {
                Err(format!("x509: certificate has expired or is not yet valid: current time {} is after {}", at(now), at(c.not_after)))
            }
            () if c.strange => Err("x509: unhandled critical extension".to_string()),
            () => Ok(()),
        }
    };
    good(leaf)?;
    if roots.iter().any(|r| r.raw == leaf.raw) {
        return Ok(vec![leaf]);
    }
    let mut why = "x509: certificate signed by unknown authority".to_string();
    let mut ways = vec![vec![leaf]];
    while let Some(way) = ways.pop() {
        let last = way[way.len() - 1];
        let below = way.len() as u64 - 1;
        for (root, c) in roots.iter().map(|c| (true, *c)).chain(others.iter().map(|c| (false, *c))) {
            if !c.signed(last) || c.path.is_some_and(|p| p < below) || way.iter().any(|w| w.raw == c.raw) {
                continue;
            }
            if let Err(e) = good(c) {
                why = e;
                continue;
            }
            let next: Vec<_> = way.iter().copied().chain([c]).collect();
            if root {
                return Ok(next);
            }
            if next.len() < 10 {
                ways.push(next);
            }
        }
    }
    Err(why)
}

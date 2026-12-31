//! Makes and checks X.509 certificates for keys kept on an espvault:
//! certificate requests, self-signed certificates, a CA on the board that signs
//! requests and other keys, and chain checks. The private key always signs on
//! the board.

pub mod pkcs12;
mod x509;

pub use x509::*;

use crate::asn1::{self, ctx, oid, seq};
use crate::keys::{Alg, Hash, PublicKey, Signer};
use crate::time;
use crate::util::{random, unix_now};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha1::Digest;

/// What goes in a certificate or certificate request.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Request {
    pub common_name: String,
    pub organization: String,
    pub unit: String,
    pub country: String,
    pub province: String,
    pub locality: String,
    /// Separated by commas, spaces or new lines, like the next two.
    pub dns: String,
    pub ips: String,
    pub emails: String,
    /// How long the certificate is valid (1 to 36500).
    pub days: i64,
    /// The certificate may sign other certificates.
    pub ca: bool,
    /// "server", "client", "code", "email" or "" (server and client).
    pub usage: String,
}

fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', ';', ' ', '\n', '\r', '\t']).filter(|p| !p.is_empty())
}

/// Text in the shortest form that a name allows.
fn string(s: &str) -> Vec<u8> {
    let plain = s.chars().all(|c| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c));
    asn1::tlv(if plain { asn1::PRINTABLE } else { asn1::UTF8 }, s)
}

impl Request {
    fn subject(&self) -> Result<Vec<u8>> {
        let country = self.country.trim().to_uppercase();
        if !country.is_empty() && country.len() != 2 {
            bail!("the country is a two-letter code, like NL");
        }
        if self.common_name.trim().is_empty() {
            bail!("fill in a name (common name), like example.com or your own name");
        }
        let parts = [
            ("2.5.4.6", country.as_str()),
            ("2.5.4.10", &self.organization),
            ("2.5.4.11", &self.unit),
            ("2.5.4.7", &self.locality),
            ("2.5.4.8", &self.province),
            ("2.5.4.3", &self.common_name),
        ];
        let one = |(o, v): &(&str, &str)| asn1::set(vec![seq(&[&oid(o), &string(v.trim())])]);
        Ok(asn1::tlv(asn1::SEQ, parts.iter().filter(|(_, v)| !v.trim().is_empty()).map(one).collect::<Vec<_>>().concat()))
    }

    fn names(&self) -> Result<Names> {
        let mut out = Names { dns: split(&self.dns).map(str::to_lowercase).collect(), ..Default::default() };
        for s in split(&self.ips) {
            out.ips.push(s.parse().map_err(|_| anyhow!("{s:?} is not an IP address"))?);
        }
        for e in split(&self.emails) {
            let good = |p: &str| !p.is_empty() && !p.contains(['@', '<', '>', '(', ')', '"', '\\']);
            if !e.rsplit_once('@').is_some_and(|(a, b)| good(a) && good(b)) {
                bail!("{e:?} is not an email address");
            }
            out.emails.push(e.into());
        }
        Ok(out)
    }
}

/// How a key signs: SHA-256 with RSA and P-256, SHA-384 with P-384, Ed25519 as
/// it is.
fn algorithm(key: &PublicKey) -> (Vec<u8>, Hash) {
    match key.alg() {
        Alg::Rsa => (seq(&[&oid("1.2.840.113549.1.1.11"), &asn1::null()]), Hash::Sha256),
        Alg::P256 => (seq(&[&oid("1.2.840.10045.4.3.2")]), Hash::Sha256),
        Alg::P384 => (seq(&[&oid("1.2.840.10045.4.3.3")]), Hash::Sha384),
        Alg::Ed25519 => (seq(&[&oid("1.3.101.112")]), Hash::Sha512),
    }
}

/// A certificate or request without the signature of its key. That key can be
/// one that takes a while to answer.
pub struct Unsigned {
    body: Vec<u8>,
    key: PublicKey,
    /// The certificate of that key, when it signs for another.
    ca: Option<Certificate>,
}

impl Unsigned {
    /// What the key has to sign, see Signer.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn hash(&self) -> Hash {
        algorithm(&self.key).1
    }

    fn der(&self, signature: &[u8]) -> Vec<u8> {
        seq(&[&self.body, &algorithm(&self.key).0, &asn1::bits(signature)])
    }

    pub fn certificate(&self, signature: &[u8]) -> Result<Certificate> {
        let c = Certificate::parse(&self.der(signature)).ok().filter(|c| match &self.ca {
            Some(ca) => ca.signed(c),
            None => c.self_signed(),
        });
        c.ok_or_else(|| anyhow!("the certificate did not come out right"))
    }

    pub fn request(&self, signature: &[u8]) -> Result<Vec<u8>> {
        let der = self.der(signature);
        if !Csr::parse(&der).is_ok_and(|c| c.signed.by(c.public.as_ref())) {
            bail!("the certificate request did not come out right");
        }
        Ok(der)
    }

    fn sign(&self, signer: &dyn Signer) -> Result<Vec<u8>> {
        signer.sign(self.hash(), &self.body)
    }
}

fn extension(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical { asn1::boolean(true) } else { Vec::new() };
    seq(&[&oid(id), &critical, &asn1::octets(value)])
}

fn moment(at: i64) -> Vec<u8> {
    let t = time::utc(at);
    let rest = format!("{:02}{:02}{:02}{:02}{:02}Z", u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second());
    match t.year() {
        y @ 1950..2050 => asn1::tlv(asn1::UTC_TIME, format!("{:02}{rest}", y % 100)),
        y => asn1::tlv(asn1::GEN_TIME, format!("{y:04}{rest}")),
    }
}

/// A bit string with as few bits as it needs.
fn usage_bits(usage: u16) -> Vec<u8> {
    let (mut bytes, mut unused) = (Vec::new(), 0);
    for i in 0..16 - usage.leading_zeros() as usize {
        if i % 8 == 0 {
            bytes.push(0u8);
        }
        bytes[i / 8] |= u8::from(usage & 1 << i != 0) << (7 - i % 8);
        unused = 7 - i % 8;
    }
    asn1::tlv(asn1::BITS, [&[unused as u8], &bytes[..]].concat())
}

/// A certificate that still needs a signature.
struct Draft<'a> {
    subject: Vec<u8>,
    names: Names,
    spki: &'a [u8],
    rsa: bool,
    from: i64,
    to: i64,
    ca: bool,
    usage: &'a str,
}

impl<'a> Draft<'a> {
    fn new(r: &'a Request, subject: Vec<u8>, names: Names, spki: &'a [u8], rsa: bool) -> Result<Draft<'a>> {
        let days = if r.days == 0 { 365 } else { r.days };
        if !(1..=36500).contains(&days) {
            bail!("a certificate is valid for 1 to 36500 days");
        }
        let now = unix_now();
        Ok(Draft { subject, names, spki, rsa, from: now - 300, to: now + days * 86400, ca: r.ca, usage: &r.usage })
    }

    /// For a key to sign, whose own certificate is ca (none: self-signed).
    fn by(mut self, key: &PublicKey, ca: Option<&Certificate>) -> Unsigned {
        let mut key_usage = SIGN | if self.rsa { ENCIPHER } else { 0 };
        let usages: &[&str] = match self.usage {
            _ if self.ca => &[],
            "server" => &[usage::SERVER],
            "client" => &[usage::CLIENT],
            "code" => &[usage::CODE],
            "email" => &[usage::EMAIL],
            _ => &[usage::SERVER, usage::CLIENT],
        };
        if self.ca {
            key_usage = CERT_SIGN | CRL_SIGN | SIGN;
        } else if self.usage == "email" {
            key_usage |= COMMIT;
        }
        let mut ext = extension("2.5.29.15", true, &usage_bits(key_usage));
        if !usages.is_empty() {
            let list: Vec<Vec<u8>> = usages.iter().map(|u| oid(u)).collect();
            ext.extend(extension("2.5.29.37", false, &asn1::tlv(asn1::SEQ, list.concat())));
        }
        let basic = if self.ca { asn1::boolean(true) } else { Vec::new() };
        ext.extend(extension("2.5.29.19", true, &seq(&[&basic])));
        ext.extend(extension("2.5.29.14", false, &asn1::octets(&sha1::Sha1::digest(self.spki))));
        let mut issuer = self.subject.clone();
        if let Some(ca) = ca {
            self.to = self.to.min(ca.not_after);
            issuer = ca.subject.raw.clone();
            if !ca.key_id.is_empty() && issuer != self.subject {
                ext.extend(extension("2.5.29.35", false, &seq(&[&asn1::tlv(ctx(0, false), &ca.key_id)])));
            }
        }
        if !self.names.is_empty() {
            let nobody = self.subject == seq(&[]);
            ext.extend(extension("2.5.29.17", nobody, &self.names.der()));
        }
        let mut serial = random::<16>();
        serial[0] = serial[0] & 0x7f | 1;
        let body = seq(&[
            &asn1::tlv(ctx(0, true), asn1::small(2)),
            &asn1::uint(&serial),
            &algorithm(key).0,
            &issuer,
            &seq(&[&moment(self.from), &moment(self.to)]),
            &self.subject,
            self.spki,
            &asn1::tlv(ctx(3, true), asn1::tlv(asn1::SEQ, &ext)),
        ]);
        Unsigned { body, key: key.clone(), ca: ca.cloned() }
    }
}

/// A certificate request for a key.
pub fn new_request(key: &PublicKey, r: &Request) -> Result<Unsigned> {
    let (subject, names) = (r.subject()?, r.names()?);
    let mut attributes = Vec::new();
    if !names.is_empty() {
        let list = seq(&[&extension("2.5.29.17", false, &names.der())]);
        attributes = seq(&[&oid("1.2.840.113549.1.9.14"), &asn1::set(vec![list])]);
    }
    let body = seq(&[&asn1::small(0), &subject, &key.spki(), &asn1::tlv(ctx(0, true), attributes)]);
    Ok(Unsigned { body, key: key.clone(), ca: None })
}

/// Makes a certificate request signed by the key (DER).
pub fn request(signer: &dyn Signer, r: &Request) -> Result<Vec<u8>> {
    let u = new_request(&signer.public(), r)?;
    u.request(&u.sign(signer)?)
}

/// A certificate for a key, for itself to sign.
pub fn new_self_signed(key: &PublicKey, r: &Request) -> Result<Unsigned> {
    Ok(Draft::new(r, r.subject()?, r.names()?, &key.spki(), key.alg() == Alg::Rsa)?.by(key, None))
}

/// Makes a certificate for the key, signed by itself.
pub fn self_signed(signer: &dyn Signer, r: &Request) -> Result<Certificate> {
    let u = new_self_signed(&signer.public(), r)?;
    u.certificate(&u.sign(signer)?)
}

fn check_ca<'a>(ca: Option<&'a Certificate>, by: &PublicKey) -> Result<&'a Certificate> {
    let ca = ca.ok_or_else(|| anyhow!("the CA key has no certificate yet; make a CA certificate for it first"))?;
    if !ca.ca || ca.key_usage.is_some_and(|u| u & CERT_SIGN == 0) {
        bail!("the certificate of this key is not a CA certificate");
    }
    if ca.public.as_ref() != Some(by) {
        bail!("the CA certificate belongs to another key");
    }
    if unix_now() > ca.not_after {
        bail!("the CA certificate has expired");
    }
    Ok(ca)
}

/// A certificate for a public key, for a CA key to sign.
pub fn new_issue(ca: Option<&Certificate>, by: &PublicKey, key: &PublicKey, r: &Request) -> Result<Unsigned> {
    let ca = check_ca(ca, by)?;
    Ok(Draft::new(r, r.subject()?, r.names()?, &key.spki(), key.alg() == Alg::Rsa)?.by(by, Some(ca)))
}

/// Makes a certificate for a public key, signed by a CA key.
pub fn issue(ca: Option<&Certificate>, signer: &dyn Signer, key: &PublicKey, r: &Request) -> Result<Certificate> {
    let u = new_issue(ca, &signer.public(), key, r)?;
    u.certificate(&u.sign(signer)?)
}

/// Makes a certificate from a certificate request (PEM or DER), signed by a CA
/// key. The name and addresses of the request are used; r gives the days, CA
/// and usage.
pub fn sign_request(ca: Option<&Certificate>, signer: &dyn Signer, data: &[u8], r: &Request) -> Result<(Certificate, Csr)> {
    let (u, csr) = new_from_request(ca, &signer.public(), data, r)?;
    Ok((u.certificate(&u.sign(signer)?)?, csr))
}

/// The same, for a CA key to sign.
pub fn new_from_request(ca: Option<&Certificate>, by: &PublicKey, data: &[u8], r: &Request) -> Result<(Unsigned, Csr)> {
    let ca = check_ca(ca, by)?;
    let mut der = data.to_vec();
    if let Some(b) = asn1::pem_blocks(&String::from_utf8_lossy(data)).into_iter().next() {
        if !b.kind.contains("CERTIFICATE REQUEST") {
            bail!("this file holds no certificate request (CSR)");
        }
        der = b.der;
    }
    let csr = Csr::parse(&der).context("not a certificate request")?;
    let Some(key) = &csr.public else { bail!("the request is for a type of key that cannot be used here") };
    if !csr.signed.by(Some(key)) {
        bail!("the request's own signature is wrong; it was changed or damaged");
    }
    if csr.subject.common().is_empty() && csr.names.is_empty() {
        bail!("the request names nobody");
    }
    let draft = Draft::new(r, csr.subject.raw.clone(), csr.names.clone(), &csr.spki, key.alg() == Alg::Rsa)?;
    Ok((draft.by(by, Some(ca)), csr))
}

/// A certificate as the app shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub days_left: i64,
    pub expired: bool,
    pub self_signed: bool,
    #[serde(rename = "isCA")]
    pub is_ca: bool,
    pub names: Vec<String>,
    pub usage: Vec<&'static str>,
    pub sig_alg: String,
    pub fingerprint: String,
    pub pem: String,
}

pub fn view(c: &Certificate) -> View {
    let now = unix_now();
    let name = |u: &String| match u.as_str() {
        usage::SERVER => Some("TLS server"),
        usage::CLIENT => Some("TLS client"),
        usage::CODE => Some("code signing"),
        usage::EMAIL => Some("email (S/MIME)"),
        usage::TIME => Some("time stamping"),
        usage::ANY => Some("any"),
        _ => None,
    };
    let n = &c.names;
    View {
        common_name: c.subject.common().into(),
        subject: c.subject.to_string(),
        issuer: c.issuer.to_string(),
        serial: hex::encode_upper(&c.serial),
        not_before: time::date(c.not_before),
        not_after: time::date(c.not_after),
        days_left: (c.not_after - now) / 86400,
        expired: now > c.not_after,
        self_signed: c.self_signed(),
        is_ca: c.ca,
        names: n.dns.iter().cloned().chain(n.ips.iter().map(|i| i.to_string())).chain(n.emails.iter().cloned()).collect(),
        usage: c.ca.then_some("CA").into_iter().chain(c.usages.iter().filter_map(name)).collect(),
        sig_alg: c.signed.how().into(),
        fingerprint: hex::encode_upper(sha2::Sha256::digest(&c.raw)),
        pem: c.pem(),
    }
}

/// The outcome of a chain check.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Check {
    pub valid: bool,
    pub subject: String,
    pub chain: Vec<String>,
    pub problem: String,
}

/// Checks a certificate (the first; the rest may be in between) against the CA
/// certificates in pool: the self-signed ones are trusted, the others help to
/// build the chain.
pub fn verify(certs: &[Certificate], pool: &[Certificate]) -> Check {
    let Some((leaf, between)) = certs.split_first() else {
        return Check { problem: "no certificate".into(), ..Default::default() };
    };
    let (roots, more): (Vec<_>, Vec<_>) = pool.iter().filter(|c| c.ca).partition(|c| c.issuer.raw == c.subject.raw);
    let mut out = Check { subject: leaf.subject.to_string(), ..Default::default() };
    if roots.is_empty() {
        out.problem = "there is no CA certificate (self-signed, CA) on this espvault to check against".into();
        return out;
    }
    let others: Vec<&Certificate> = between.iter().chain(more).collect();
    match chain(leaf, &others, &roots, unix_now()) {
        Ok(way) => (out.valid, out.chain) = (true, way.iter().map(|c| c.subject.to_string()).collect()),
        Err(why) => out.problem = why,
    }
    out
}

/// The certificate in all that belongs to this key.
pub fn find_for<'a>(all: &'a [Certificate], key: &PublicKey) -> Option<&'a Certificate> {
    all.iter().find(|c| c.public.as_ref() == Some(key))
}

/// The CA certificates above c, the nearest first.
pub fn above<'a>(c: &'a Certificate, known: &'a [Certificate]) -> Vec<&'a Certificate> {
    let (mut out, mut last) = (Vec::new(), c);
    while out.len() < 8
        && last.issuer.raw != last.subject.raw
        && let Some(next) = known.iter().find(|p| p.ca && p.signed(last))
    {
        out.push(next);
        last = next;
    }
    out
}

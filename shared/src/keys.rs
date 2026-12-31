//! Public and private keys in every form espcrypt meets: DER, PEM, OpenSSH.
//! RSA, Ed25519, ECDSA P-256 and P-384.

use crate::asn1::{self, Reader, bits, ctx, null, octets, oid, seq, small, tlv, uint};
use crate::errors::Known;
use crate::util::{b64, b64_raw, unb64};
use anyhow::{Context, Result, anyhow, bail};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Alg {
    #[default]
    Rsa,
    Ed25519,
    P256,
    P384,
}

pub const ALGS: [Alg; 4] = [Alg::Rsa, Alg::Ed25519, Alg::P256, Alg::P384];
pub const RSA_SIZES: [i64; 3] = [2048, 3072, 4096];

impl Alg {
    /// As the board names it.
    pub fn id(self) -> &'static str {
        match self {
            Alg::Rsa => "rsa",
            Alg::Ed25519 => "ed25519",
            Alg::P256 => "p256",
            Alg::P384 => "p384",
        }
    }

    pub fn from_id(s: &str) -> Option<Alg> {
        ALGS.into_iter().find(|a| a.id() == s)
    }

    /// The type for people: "RSA-2048", "Ed25519", "ECDSA P-256".
    pub fn name(self, bits: i64) -> String {
        match self {
            Alg::Rsa => format!("RSA-{bits}"),
            Alg::Ed25519 => "Ed25519".into(),
            Alg::P256 => "ECDSA P-256".into(),
            Alg::P384 => "ECDSA P-384".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn size(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    pub fn of(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_ED25519: &str = "1.3.101.112";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// Big-endian, without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ed25519([u8; 32]),
    /// The uncompressed point.
    P256(Vec<u8>),
    P384(Vec<u8>),
}

fn other_type() -> anyhow::Error {
    anyhow!("only RSA, Ed25519, ECDSA P-256 and P-384 keys are supported")
}

fn trim(b: &[u8]) -> Vec<u8> {
    b.iter().copied().skip_while(|x| *x == 0).collect()
}

impl PublicKey {
    pub fn alg(&self) -> Alg {
        match self {
            PublicKey::Rsa { .. } => Alg::Rsa,
            PublicKey::Ed25519(_) => Alg::Ed25519,
            PublicKey::P256(_) => Alg::P256,
            PublicKey::P384(_) => Alg::P384,
        }
    }

    pub fn bits(&self) -> i64 {
        match self {
            PublicKey::Rsa { n, .. } => n.len() as i64 * 8 - n.first().map_or(0, |b| i64::from(b.leading_zeros())),
            PublicKey::P384(_) => 384,
            _ => 256,
        }
    }

    pub fn name(&self) -> String {
        self.alg().name(self.bits())
    }

    fn point(self) -> Result<PublicKey> {
        let good = match &self {
            PublicKey::P256(p) => p256::PublicKey::from_sec1_bytes(p).is_ok(),
            PublicKey::P384(p) => p384::PublicKey::from_sec1_bytes(p).is_ok(),
            _ => true,
        };
        if good { Ok(self) } else { bail!("the public key is not a point on its curve") }
    }

    /// The uncompressed P-256 point, as the first SSH keys of a board come.
    pub fn from_p256(raw: &[u8]) -> Result<PublicKey> {
        PublicKey::P256(raw.to_vec()).point()
    }

    pub fn from_spki(der: &[u8]) -> Result<PublicKey> {
        let mut r = Reader(der).take(asn1::SEQ)?.inside();
        let mut alg = r.take(asn1::SEQ)?.inside();
        let key = r.take(asn1::BITS)?.bit_bytes();
        match alg.any()?.oid().as_str() {
            OID_RSA => PublicKey::from_pkcs1(key),
            OID_ED25519 => Ok(PublicKey::Ed25519(key.try_into().map_err(|_| anyhow!("wrong Ed25519 key size"))?)),
            OID_EC => match alg.any()?.oid().as_str() {
                OID_P256 => PublicKey::P256(key.to_vec()).point(),
                OID_P384 => PublicKey::P384(key.to_vec()).point(),
                _ => Err(other_type()),
            },
            _ => Err(other_type()),
        }
    }

    pub fn from_pkcs1(der: &[u8]) -> Result<PublicKey> {
        let mut r = Reader(der).take(asn1::SEQ)?.inside();
        let (n, e) = (r.take(asn1::INT)?, r.take(asn1::INT)?);
        if n.number().len() < 64 || e.number().is_empty() {
            bail!("the RSA key is not valid");
        }
        Ok(PublicKey::Rsa { n: n.number().to_vec(), e: e.number().to_vec() })
    }

    pub fn pkcs1(&self) -> Vec<u8> {
        match self {
            PublicKey::Rsa { n, e } => seq(&[&uint(n), &uint(e)]),
            _ => Vec::new(),
        }
    }

    /// SubjectPublicKeyInfo.
    pub fn spki(&self) -> Vec<u8> {
        match self {
            PublicKey::Rsa { .. } => seq(&[&seq(&[&oid(OID_RSA), &null()]), &bits(&self.pkcs1())]),
            PublicKey::Ed25519(k) => seq(&[&seq(&[&oid(OID_ED25519)]), &bits(k)]),
            PublicKey::P256(p) => seq(&[&seq(&[&oid(OID_EC), &oid(OID_P256)]), &bits(p)]),
            PublicKey::P384(p) => seq(&[&seq(&[&oid(OID_EC), &oid(OID_P384)]), &bits(p)]),
        }
    }

    pub fn pem(&self) -> String {
        asn1::pem("PUBLIC KEY", &self.spki())
    }

    pub fn ssh_type(&self) -> &'static str {
        match self {
            PublicKey::Rsa { .. } => "ssh-rsa",
            PublicKey::Ed25519(_) => "ssh-ed25519",
            PublicKey::P256(_) => "ecdsa-sha2-nistp256",
            PublicKey::P384(_) => "ecdsa-sha2-nistp384",
        }
    }

    /// The key as SSH sends it.
    pub fn ssh_wire(&self) -> Vec<u8> {
        let mut w = SshWriter::default();
        w.text(self.ssh_type());
        match self {
            PublicKey::Rsa { n, e } => w.mpint(e).mpint(n),
            PublicKey::Ed25519(k) => w.bytes(k),
            PublicKey::P256(p) => w.text("nistp256").bytes(p),
            PublicKey::P384(p) => w.text("nistp384").bytes(p),
        };
        w.0
    }

    pub fn from_ssh_wire(wire: &[u8]) -> Result<PublicKey> {
        let mut r = SshReader(wire);
        let key = match r.text()?.as_str() {
            "ssh-rsa" => {
                let (e, n) = (trim(r.bytes()?), trim(r.bytes()?));
                PublicKey::Rsa { n, e }
            }
            "ssh-ed25519" => PublicKey::Ed25519(r.bytes()?.try_into().map_err(|_| anyhow!("wrong Ed25519 key size"))?),
            "ecdsa-sha2-nistp256" => {
                r.bytes()?;
                PublicKey::P256(r.bytes()?.to_vec()).point()?
            }
            "ecdsa-sha2-nistp384" => {
                r.bytes()?;
                PublicKey::P384(r.bytes()?.to_vec()).point()?
            }
            _ => return Err(other_type()),
        };
        if !r.0.is_empty() {
            bail!("the SSH key has something behind it");
        }
        Ok(key)
    }

    /// An authorized_keys line; the comment without spaces.
    pub fn openssh(&self, comment: &str) -> String {
        let line = format!("{} {}", self.ssh_type(), b64(self.ssh_wire()));
        match comment.trim() {
            "" => line,
            c => line + " " + &c.replace(' ', "-"),
        }
    }

    /// The SHA-256 fingerprint as OpenSSH shows it.
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", b64_raw(Sha256::digest(self.ssh_wire())))
    }

    fn rsa(&self) -> Result<rsa::PublicKey> {
        let PublicKey::Rsa { n, e } = self else { bail!("only an RSA key can sign this") };
        let num = rsa::BoxedUint::from_be_slice_vartime;
        Ok(rsa::PublicKey::new(num(n), num(e))?)
    }

    /// Checks PKCS#1 v1.5 (RSA) or DER (ECDSA) over a digest.
    pub fn verify_digest(&self, hash: Hash, digest: &[u8], sig: &[u8]) -> bool {
        match self {
            PublicKey::Rsa { .. } => self.rsa().is_ok_and(|k| {
                match hash {
                    Hash::Sha256 => k.pkcs1v15_verify_prehash::<Sha256>(digest, sig),
                    Hash::Sha384 => k.pkcs1v15_verify_prehash::<Sha384>(digest, sig),
                    Hash::Sha512 => k.pkcs1v15_verify_prehash::<Sha512>(digest, sig),
                }
                .is_ok()
            }),
            PublicKey::P256(p) => p256::ecdsa::VerifyingKey::from_sec1_bytes(p)
                .is_ok_and(|k| p256::ecdsa::Signature::from_der(sig).is_ok_and(|s| k.verify_prehash(digest, &s).is_ok())),
            PublicKey::P384(p) => p384::ecdsa::VerifyingKey::from_sec1_bytes(p)
                .is_ok_and(|k| p384::ecdsa::Signature::from_der(sig).is_ok_and(|s| k.verify_prehash(digest, &s).is_ok())),
            PublicKey::Ed25519(_) => false,
        }
    }

    /// Checks RSA-PSS over SHA-256 with a salt of 32 bytes.
    pub fn verify_pss(&self, digest: &[u8], sig: &[u8]) -> bool {
        self.rsa().is_ok_and(|k| k.pss_verify_prehash::<Sha256>(digest, sig).is_ok())
    }

    /// Checks a signature as SSH writes it.
    pub fn verify_ssh(&self, data: &[u8], signature: &[u8]) -> bool {
        let mut r = SshReader(signature);
        let (Ok(kind), Ok(sig)) = (r.text(), r.bytes()) else { return false };
        match (self.alg(), kind.as_str()) {
            (Alg::Ed25519, "ssh-ed25519") => self.verify_message(data, sig),
            (Alg::Rsa, "rsa-sha2-256") => self.verify_digest(Hash::Sha256, &Hash::Sha256.of(data), sig),
            (Alg::Rsa, "rsa-sha2-512") => self.verify_digest(Hash::Sha512, &Hash::Sha512.of(data), sig),
            (alg @ (Alg::P256 | Alg::P384), k) if k == self.ssh_type() => {
                let hash = if alg == Alg::P256 { Hash::Sha256 } else { Hash::Sha384 };
                ecdsa_der(sig).is_ok_and(|der| self.verify_digest(hash, &hash.of(data), &der))
            }
            _ => false,
        }
    }

    pub fn verify_message(&self, message: &[u8], sig: &[u8]) -> bool {
        let PublicKey::Ed25519(k) = self else { return false };
        use ed25519_dalek::Verifier;
        ed25519_dalek::VerifyingKey::from_bytes(k)
            .is_ok_and(|k| ed25519_dalek::Signature::from_slice(sig).is_ok_and(|s| k.verify(message, &s).is_ok()))
    }
}

/// The bytes of a DER signature for the r and s in an SSH one.
fn ecdsa_der(rs: &[u8]) -> Result<Vec<u8>> {
    let mut r = SshReader(rs);
    Ok(asn1::seq(&[&asn1::uint(r.bytes()?), &asn1::uint(r.bytes()?)]))
}

/// Something that signs with a private key it does not give away.
pub trait Signer: Send + Sync {
    fn public(&self) -> PublicKey;
    /// RSA: PKCS#1 v1.5, ECDSA: DER. Not for Ed25519.
    fn sign_digest(&self, hash: Hash, digest: &[u8]) -> Result<Vec<u8>>;
    /// Only for Ed25519, which signs the message itself.
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>>;

    fn sign(&self, hash: Hash, message: &[u8]) -> Result<Vec<u8>> {
        if self.public().alg() == Alg::Ed25519 {
            return self.sign_message(message);
        }
        self.sign_digest(hash, &hash.of(message))
    }

    /// The signature blob SSH expects. rsa names the RSA way to sign.
    fn sign_ssh(&self, data: &[u8], rsa: &str) -> Result<Vec<u8>> {
        let public = self.public();
        let hash = ssh_hash(&public, rsa)?;
        let sig = match hash {
            None => self.sign_message(data)?,
            Some(h) => self.sign_digest(h, &h.of(data))?,
        };
        ssh_signature(&public, rsa, &sig)
    }
}

/// How a key signs for SSH. None: the data itself, not a hash of it.
pub fn ssh_hash(public: &PublicKey, rsa: &str) -> Result<Option<Hash>> {
    Ok(match public.alg() {
        Alg::Ed25519 => None,
        Alg::Rsa => match rsa {
            "rsa-sha2-256" => Some(Hash::Sha256),
            "rsa-sha2-512" => Some(Hash::Sha512),
            _ => bail!("ssh-rsa with SHA-1 is not safe any more; use rsa-sha2-256 or rsa-sha2-512"),
        },
        Alg::P256 => Some(Hash::Sha256),
        Alg::P384 => Some(Hash::Sha384),
    })
}

/// The blob for SSH of a signature as a board makes it.
pub fn ssh_signature(public: &PublicKey, rsa: &str, sig: &[u8]) -> Result<Vec<u8>> {
    let mut w = SshWriter::default();
    match public.alg() {
        Alg::Ed25519 => w.text("ssh-ed25519").bytes(sig),
        Alg::Rsa => w.text(rsa).bytes(sig),
        _ => {
            let (r, s) = ecdsa_numbers(sig)?;
            let mut rs = SshWriter::default();
            rs.mpint(&r).mpint(&s);
            w.text(public.ssh_type()).bytes(&rs.0)
        }
    };
    Ok(w.0)
}

/// r and s of a DER signature.
pub fn ecdsa_numbers(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut r = Reader(der).take(asn1::SEQ)?.inside();
    Ok((r.take(asn1::INT)?.number().to_vec(), r.take(asn1::INT)?.number().to_vec()))
}

#[derive(Default)]
pub struct SshWriter(pub Vec<u8>);

impl SshWriter {
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
        self
    }

    pub fn text(&mut self, s: &str) -> &mut Self {
        self.bytes(s.as_bytes())
    }

    pub fn u32(&mut self, n: u32) -> &mut Self {
        self.0.extend_from_slice(&n.to_be_bytes());
        self
    }

    pub fn u64(&mut self, n: u64) -> &mut Self {
        self.0.extend_from_slice(&n.to_be_bytes());
        self
    }

    pub fn mpint(&mut self, b: &[u8]) -> &mut Self {
        let mut n = trim(b);
        if n.first().is_some_and(|x| x & 0x80 != 0) {
            n.insert(0, 0);
        }
        self.bytes(&n)
    }
}

pub struct SshReader<'a>(pub &'a [u8]);

impl<'a> SshReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            bail!("the SSH data ends too soon");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into()?))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    pub fn text(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
}

/// The key and the comment of an authorized_keys line, which may start with
/// options. The key is in its wire form: it can be a certificate.
pub fn authorized_key(text: &str) -> Result<(Vec<u8>, String)> {
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut words = line.split_whitespace();
        while let Some(kind) = words.next() {
            if !["ssh-", "ecdsa-", "sk-"].iter().any(|p| kind.starts_with(p)) {
                continue;
            }
            let wire = unb64(words.next().unwrap_or(""))?;
            if SshReader(&wire).text().is_ok_and(|t| t == kind) {
                return Ok((wire, words.collect::<Vec<_>>().join(" ")));
            }
            break;
        }
    }
    bail!("no key found")
}

/// A key read from a file or pasted text, ready to store.
#[derive(Clone, Debug)]
pub struct Parsed {
    /// PKCS#8 of a private key, SubjectPublicKeyInfo of a public one.
    pub der: Vec<u8>,
    pub private: bool,
    pub public: PublicKey,
    pub comment: String,
    /// The certificate found with the key, if any (DER).
    pub cert: Option<Vec<u8>>,
}

impl Drop for Parsed {
    fn drop(&mut self) {
        self.der.zeroize();
    }
}

impl Parsed {
    fn public(public: PublicKey) -> Parsed {
        Parsed { der: public.spki(), private: false, public, comment: String::new(), cert: None }
    }

    fn private(public: PublicKey, der: Vec<u8>) -> Parsed {
        Parsed { der, private: true, public, comment: String::new(), cert: None }
    }
}

fn pkcs8(alg: &[u8], key: &[u8]) -> Vec<u8> {
    seq(&[&small(0), alg, &octets(key)])
}

fn ec_private(public: &PublicKey, secret: &[u8]) -> Vec<u8> {
    let (curve, point) = match public {
        PublicKey::P256(p) => (OID_P256, p),
        PublicKey::P384(p) => (OID_P384, p),
        _ => return Vec::new(),
    };
    let inner = seq(&[&small(1), &octets(secret), &tlv(ctx(1, true), bits(point))]);
    pkcs8(&seq(&[&oid(OID_EC), &oid(curve)]), &inner)
}

fn from_ec(curve: &str, secret: &[u8]) -> Result<Parsed> {
    let size = if curve == OID_P384 { 48 } else { 32 };
    let mut full = vec![0; size];
    let s = trim(secret);
    if s.len() > size {
        bail!("not an EC key");
    }
    full[size - s.len()..].copy_from_slice(&s);
    let public = match curve {
        OID_P256 => PublicKey::P256(p256::SecretKey::from_slice(&full)?.public_key().to_sec1_bytes().to_vec()),
        OID_P384 => PublicKey::P384(p384::SecretKey::from_slice(&full)?.public_key().to_sec1_bytes().to_vec()),
        _ => bail!("this key type is not supported (RSA, Ed25519, ECDSA P-256 and P-384 are)"),
    };
    // The library may give the short form of a point.
    let public = match public {
        PublicKey::P256(p) if p.len() == 33 => PublicKey::P256(uncompressed_p256(&p)?),
        PublicKey::P384(p) if p.len() == 49 => PublicKey::P384(uncompressed_p384(&p)?),
        p => p,
    };
    let der = ec_private(&public, &full);
    full.zeroize();
    Ok(Parsed::private(public, der))
}

fn uncompressed_p256(p: &[u8]) -> Result<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    Ok(p256::PublicKey::from_sec1_bytes(p)?.to_sec1_point(false).as_bytes().to_vec())
}

fn uncompressed_p384(p: &[u8]) -> Result<Vec<u8>> {
    use p384::elliptic_curve::sec1::ToSec1Point;
    Ok(p384::PublicKey::from_sec1_bytes(p)?.to_sec1_point(false).as_bytes().to_vec())
}

fn from_seed(seed: &[u8]) -> Result<Parsed> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| anyhow!("wrong Ed25519 key size"))?;
    let public = PublicKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    Ok(Parsed::private(public, pkcs8(&seq(&[&oid(OID_ED25519)]), &octets(&seed))))
}

fn from_rsa_pkcs1(der: &[u8]) -> Result<Parsed> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let mut r = Reader(der).take(asn1::SEQ)?.inside();
    if r.take(asn1::INT)?.number() != [0u8; 0] {
        bail!("only RSA keys with two primes are supported");
    }
    let public = PublicKey::Rsa { n: r.take(asn1::INT)?.number().to_vec(), e: r.take(asn1::INT)?.number().to_vec() };
    size_check(&public)?;
    rsa::PrivateKey::from_pkcs1_der(der).map_err(|e| anyhow!("the RSA key is not valid: {e}"))?;
    Ok(Parsed::private(public, pkcs8(&seq(&[&oid(OID_RSA), &null()]), der)))
}

fn size_check(p: &PublicKey) -> Result<()> {
    if p.alg() == Alg::Rsa && !(1024..=4096).contains(&p.bits()) {
        bail!("the key has {} bits; RSA keys of 1024 to 4096 bits are supported", p.bits());
    }
    Ok(())
}

fn from_pkcs8(der: &[u8]) -> Result<Parsed> {
    let mut r = Reader(der).take(asn1::SEQ)?.inside();
    r.take(asn1::INT)?;
    let mut alg = r.take(asn1::SEQ)?.inside();
    let key = r.take(asn1::OCTETS)?.body;
    match alg.any()?.oid().as_str() {
        OID_RSA => from_rsa_pkcs1(key),
        OID_ED25519 => from_seed(Reader(key).take(asn1::OCTETS)?.body),
        OID_EC => from_sec1(key, &alg.any()?.oid()),
        _ => bail!("this key type is not supported (RSA, Ed25519, ECDSA P-256 and P-384 are)"),
    }
}

fn from_sec1(der: &[u8], curve: &str) -> Result<Parsed> {
    let mut r = Reader(der).take(asn1::SEQ)?.inside();
    r.take(asn1::INT)?;
    let secret = r.take(asn1::OCTETS)?.body;
    let named = match r.maybe(ctx(0, true))? {
        Some(p) => p.inside().any()?.oid(),
        None => curve.to_string(),
    };
    from_ec(&named, secret)
}

/// Reads a key in any common format: PEM (PKCS#1, PKCS#8, SEC1, encrypted
/// PEM, public keys, certificates), DER, OpenSSH private keys (also with a
/// passphrase) and OpenSSH public key lines.
pub fn parse(data: &[u8], passphrase: &str) -> Result<Parsed> {
    let text = String::from_utf8_lossy(data);
    let text = text.trim();
    if text.is_empty() {
        bail!("the key is empty");
    }
    let out = if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        parse_openssh(text, passphrase)?
    } else if text.contains("-----BEGIN ") {
        parse_pem(text, passphrase)?
    } else if text.starts_with("ssh-") || text.starts_with("ecdsa-") || text.contains(" ssh-") {
        let (wire, comment) = authorized_key(text).context("not an OpenSSH public key")?;
        let mut p = Parsed::public(PublicKey::from_ssh_wire(&wire)?);
        p.comment = comment;
        p
    } else {
        parse_der(data)?
    };
    size_check(&out.public)?;
    Ok(out)
}

fn parse_openssh(text: &str, passphrase: &str) -> Result<Parsed> {
    use ssh_key::private::{EcdsaKeypair, KeypairData};
    let mut key = ssh_key::PrivateKey::from_openssh(text).map_err(|e| anyhow!("not an OpenSSH private key: {e}"))?;
    if key.is_encrypted() {
        if passphrase.is_empty() {
            return Err(Known::PassphraseNeeded.into());
        }
        key = key.decrypt(passphrase).map_err(|_| anyhow!("wrong passphrase for this key"))?;
    }
    let mut out = match key.key_data() {
        KeypairData::Rsa(k) => {
            let (n, e) = (k.public().n().as_bytes(), k.public().e().as_bytes());
            let p = k.private();
            from_rsa_pkcs1(&rsa_pkcs1(n, e, p.d().as_bytes(), p.p().as_bytes(), p.q().as_bytes(), p.iqmp().as_bytes())?)?
        }
        KeypairData::Ed25519(k) => from_seed(&k.private.to_bytes())?,
        KeypairData::Ecdsa(k @ EcdsaKeypair::NistP256 { .. }) => from_ec(OID_P256, k.private_key_bytes())?,
        KeypairData::Ecdsa(k @ EcdsaKeypair::NistP384 { .. }) => from_ec(OID_P384, k.private_key_bytes())?,
        _ => bail!("this key type is not supported (RSA, Ed25519, ECDSA P-256 and P-384 are)"),
    };
    out.comment = key.comment().to_string();
    Ok(out)
}

/// OpenSSH leaves out d mod p-1 and d mod q-1.
fn rsa_pkcs1(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8], iqmp: &[u8]) -> Result<Vec<u8>> {
    use rsa::BoxedUint;
    let rest = |prime: &[u8]| -> Result<Vec<u8>> {
        let bits = (d.len().max(prime.len()) * 8) as u32;
        let (d, one) = (BoxedUint::from_be_slice(d, bits)?, BoxedUint::one_with_precision(bits));
        let m = BoxedUint::from_be_slice(prime, bits)?.wrapping_sub(&one);
        let m = Option::from(m.to_nz()).ok_or_else(|| anyhow!("the RSA key is not valid"))?;
        Ok(d.rem_vartime(&m).to_be_bytes().to_vec())
    };
    Ok(seq(&[&small(0), &uint(n), &uint(e), &uint(d), &uint(p), &uint(q), &uint(&rest(p)?), &uint(&rest(q)?), &uint(iqmp)]))
}

/// The old way to encrypt a PEM file ("Proc-Type: 4,ENCRYPTED"), still common.
fn decrypt_old_pem(info: &str, der: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    use md5::Md5;
    let (name, iv) = info.split_once(',').ok_or_else(|| anyhow!("unknown PEM encryption"))?;
    let iv = hex::decode(iv.trim())?;
    let size = match name.trim() {
        "AES-128-CBC" => 16,
        "AES-192-CBC" | "DES-EDE3-CBC" => 24,
        "AES-256-CBC" => 32,
        other => bail!("a PEM file encrypted with {other} is not supported"),
    };
    if iv.len() < 8 {
        bail!("unknown PEM encryption");
    }
    let mut key: Vec<u8> = Vec::new();
    let mut last: Vec<u8> = Vec::new();
    while key.len() < size {
        last = Md5::new().chain_update(&last).chain_update(passphrase).chain_update(&iv[..8]).finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(size);
    let wrong = |_| anyhow!("wrong passphrase for this key");
    let bad = |_| anyhow!("unknown PEM encryption");
    let out = match name.trim() {
        "AES-128-CBC" => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, &iv).map_err(bad)?.decrypt_padded_vec::<Pkcs7>(der).map_err(wrong),
        "AES-192-CBC" => cbc::Decryptor::<aes::Aes192>::new_from_slices(&key, &iv).map_err(bad)?.decrypt_padded_vec::<Pkcs7>(der).map_err(wrong),
        "AES-256-CBC" => cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv).map_err(bad)?.decrypt_padded_vec::<Pkcs7>(der).map_err(wrong),
        _ => cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, &iv).map_err(bad)?.decrypt_padded_vec::<Pkcs7>(der).map_err(wrong),
    };
    key.zeroize();
    out
}

fn parse_pem(text: &str, passphrase: &str) -> Result<Parsed> {
    let mut found: Option<Parsed> = None;
    let mut cert: Option<Vec<u8>> = None;
    for mut block in asn1::pem_blocks(text) {
        if let Some((_, info)) = block.headers.iter().find(|(k, _)| k == "DEK-Info") {
            if passphrase.is_empty() {
                return Err(Known::PassphraseNeeded.into());
            }
            block.der = decrypt_old_pem(info, &block.der, passphrase)?;
        }
        let der = &block.der;
        let p = match block.kind.as_str() {
            "RSA PRIVATE KEY" => from_rsa_pkcs1(der).context("not a PKCS#1 RSA key")?,
            "EC PRIVATE KEY" => from_sec1(der, "").context("not an EC key")?,
            "PRIVATE KEY" => from_pkcs8(der).context("not a PKCS#8 key")?,
            "ENCRYPTED PRIVATE KEY" => {
                if passphrase.is_empty() {
                    return Err(Known::PassphraseNeeded.into());
                }
                let info = pkcs8::EncryptedPrivateKeyInfoRef::try_from(der.as_slice()).map_err(|e| anyhow!("not a PKCS#8 key: {e}"))?;
                let plain = info.decrypt(passphrase).map_err(|_| anyhow!("wrong passphrase for this key"))?;
                from_pkcs8(plain.as_bytes())?
            }
            "PUBLIC KEY" => Parsed::public(PublicKey::from_spki(der).context("not a public key")?),
            "RSA PUBLIC KEY" => Parsed::public(PublicKey::from_pkcs1(der).context("not a PKCS#1 public key")?),
            "CERTIFICATE" => {
                cert.get_or_insert_with(|| der.clone());
                continue;
            }
            _ => continue, // parameters and the like
        };
        found.get_or_insert(p);
    }
    if found.is_none()
        && let Some(c) = &cert
    {
        found = Some(Parsed::public(certificate_key(c).context("not a certificate")?));
    }
    let Some(mut out) = found else { bail!("no key found in this PEM file") };
    out.cert = cert;
    Ok(out)
}

fn parse_der(der: &[u8]) -> Result<Parsed> {
    if let Ok(k) = from_pkcs8(der).or_else(|_| from_rsa_pkcs1(der)).or_else(|_| from_sec1(der, "")) {
        return Ok(k);
    }
    if let Ok(k) = PublicKey::from_spki(der).or_else(|_| PublicKey::from_pkcs1(der)) {
        return Ok(Parsed::public(k));
    }
    if let Ok(k) = certificate_key(der) {
        let mut p = Parsed::public(k);
        p.cert = Some(der.to_vec());
        return Ok(p);
    }
    bail!("no key found; use a .pem, .der, .key, .crt or OpenSSH key file")
}

/// The public key in an X.509 certificate.
pub fn certificate_key(der: &[u8]) -> Result<PublicKey> {
    let mut tbs = Reader(der).take(asn1::SEQ)?.inside().take(asn1::SEQ)?.inside();
    tbs.maybe(ctx(0, true))?;
    tbs.take(asn1::INT)?; // serial number
    for _ in 0..4 {
        tbs.take(asn1::SEQ)?; // signature, issuer, validity, subject
    }
    PublicKey::from_spki(tbs.take(asn1::SEQ)?.whole)
}

/// The public key of a private key in PKCS#8.
pub fn public_of(pkcs8_der: &[u8]) -> Result<PublicKey> {
    Ok(from_pkcs8(pkcs8_der)?.public.clone())
}

/// A private key in PKCS#8 as a key file of OpenSSH, without a passphrase.
pub fn openssh_private(pkcs8_der: &[u8], comment: &str) -> Result<zeroize::Zeroizing<String>> {
    let parsed = from_pkcs8(pkcs8_der)?;
    let public = &parsed.public;
    let mut r = Reader(&parsed.der).take(asn1::SEQ)?.inside();
    r.take(asn1::INT)?;
    r.take(asn1::SEQ)?;
    let key = r.take(asn1::OCTETS)?.body;
    let check = u32::from_be_bytes(crate::util::random());
    let mut w = SshWriter::default();
    w.u32(check).u32(check).text(public.ssh_type());
    match public {
        PublicKey::Ed25519(p) => {
            let seed = Reader(key).take(asn1::OCTETS)?.body;
            w.bytes(p).bytes(&[seed, p].concat());
        }
        PublicKey::P256(p) | PublicKey::P384(p) => {
            let mut r = Reader(key).take(asn1::SEQ)?.inside();
            r.take(asn1::INT)?;
            w.text(if public.alg() == Alg::P256 { "nistp256" } else { "nistp384" }).bytes(p).mpint(r.take(asn1::OCTETS)?.body);
        }
        PublicKey::Rsa { .. } => {
            // Version, n, e, d, p, q, dp, dq and the inverse of q.
            let all = Reader(key).take(asn1::SEQ)?.inside().all()?;
            let n = |i: usize| all.get(i).map(|x| x.number()).ok_or_else(|| anyhow!("the RSA key is not whole"));
            w.mpint(n(1)?).mpint(n(2)?).mpint(n(3)?).mpint(n(8)?).mpint(n(4)?).mpint(n(5)?);
        }
    }
    w.text(comment);
    for i in 1..=(8 - w.0.len() % 8) % 8 {
        w.0.push(i as u8);
    }
    let private = zeroize::Zeroizing::new(w.0);
    let mut out = SshWriter(b"openssh-key-v1\0".to_vec());
    out.text("none").text("none").text("").u32(1).bytes(&public.ssh_wire()).bytes(&private);
    let whole = zeroize::Zeroizing::new(out.0);
    Ok(zeroize::Zeroizing::new(asn1::pem("OPENSSH PRIVATE KEY", &whole)))
}

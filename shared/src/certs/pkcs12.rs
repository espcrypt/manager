//! A .p12 file with a private key and its certificates, protected with a
//! password the way OpenSSL 3 does it: AES-256-CBC with PBKDF2-HMAC-SHA-256, and
//! a MAC with SHA-256.

use super::x509::Certificate;
use crate::asn1::{ctx, null, octets, oid, seq, set, small, tlv};
use crate::util::random;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ROUNDS: u32 = 2048;
const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED: &str = "1.2.840.113549.1.7.6";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
const HMAC_SHA256: &str = "1.2.840.113549.2.9";
const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const X509: &str = "1.2.840.113549.1.9.22.1";
const LOCAL_KEY: &str = "1.2.840.113549.1.9.21";

fn inside(b: &[u8]) -> Vec<u8> {
    tlv(ctx(0, true), b)
}

/// Encrypts with the password; gives how, and the result.
fn seal(plain: &[u8], password: &str) -> (Vec<u8>, Vec<u8>) {
    let (salt, iv) = (random::<16>(), random::<16>());
    let mut key = Zeroizing::new([0; 32]);
    espcrypt_ciphers::pbkdf2_sha256(password.as_bytes(), &salt, ROUNDS, &mut *key);
    let sealed = cbc::Encryptor::<aes::Aes256>::new((&*key).into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plain);
    let kdf = seq(&[&oid(PBKDF2), &seq(&[&octets(&salt), &small(ROUNDS.into()), &seq(&[&oid(HMAC_SHA256), &null()])])]);
    (seq(&[&oid(PBES2), &seq(&[&kdf, &seq(&[&oid(AES256_CBC), &octets(&iv)])])]), sealed)
}

/// The key of the MAC, RFC 7292 appendix B: one round of it is as long as the
/// hash.
fn mac_key(password: &str, salt: &[u8]) -> Zeroizing<Vec<u8>> {
    let pass: Zeroizing<Vec<u8>> = Zeroizing::new(password.encode_utf16().chain([0]).flat_map(u16::to_be_bytes).collect());
    let fill = |b: &[u8]| b.iter().copied().cycle().take(b.len().div_ceil(64) * 64).collect::<Vec<u8>>();
    let mut a = Zeroizing::new([&[3; 64][..], &fill(salt), &Zeroizing::new(fill(&pass))].concat());
    for _ in 0..ROUNDS {
        *a = Sha256::digest(&*a).to_vec();
    }
    a
}

/// key is the private key in PKCS#8.
pub fn encode(key: &[u8], cert: &Certificate, chain: &[&Certificate], password: &str) -> Vec<u8> {
    let own = set(vec![seq(&[&oid(LOCAL_KEY), &set(vec![octets(&sha1::Sha1::digest(&cert.raw))])])]);
    let bag = |c: &Certificate, about: &[u8]| {
        let value = seq(&[&oid(X509), &inside(&octets(&c.raw))]);
        seq(&[&oid(CERT_BAG), &inside(&value), about])
    };
    let certs: Vec<Vec<u8>> = std::iter::once(bag(cert, &own)).chain(chain.iter().map(|c| bag(c, &[]))).collect();
    let (how, sealed) = seal(&seq(&[&certs.concat()]), password);
    let certs = seq(&[&small(0), &seq(&[&oid(DATA), &how, &tlv(ctx(0, false), &sealed)])]);

    let (how, sealed) = seal(key, password);
    let keys = seq(&[&seq(&[&oid(KEY_BAG), &inside(&seq(&[&how, &octets(&sealed)])), &own])]);

    let data = |b: &[u8]| seq(&[&oid(DATA), &inside(&octets(b))]);
    let safe = seq(&[&seq(&[&oid(ENCRYPTED), &inside(&certs)]), &data(&keys)]);
    let salt = random::<16>();
    let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key(password, &salt)).expect("any length is fine");
    mac.update(&safe);
    let digest = seq(&[&seq(&[&oid(SHA256), &null()]), &octets(&mac.finalize().into_bytes())]);
    seq(&[&small(3), &data(&safe), &seq(&[&digest, &octets(&salt), &small(ROUNDS.into())])])
}

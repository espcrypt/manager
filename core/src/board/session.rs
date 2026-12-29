//! The encrypted session with a board over the air.

use super::LineConn;
use crate::errors::Known;
use crate::util::{b64, random, unb64};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

/// What this computer and a board know of each other.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Pairing {
    #[serde(rename = "kid")]
    pub key_id: String,
    pub key: String,
    #[serde(rename = "id")]
    pub device_id: String,
    pub name: String,
}

/// How many signs the code on the screen of a board has.
const CODE: usize = 20;

/// The code as the board made it. It has no signs that look alike, so those can
/// only be typed for one another.
pub fn pairing_code(typed: &str) -> Result<String> {
    let sign = |c: char| match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    };
    let code: String = typed.chars().filter(|c| !c.is_whitespace() && *c != '-').map(sign).collect();
    if code.len() != CODE || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("the code has {CODE} letters and digits; type it as the screen of the espvault shows it");
    }
    Ok(code)
}

impl Pairing {
    /// The key that a board with this ID made from the code on its screen.
    pub fn from_code(code: &str, device_id: &str, name: &str) -> Pairing {
        let mut made = [0u8; 40];
        let kdf = Hkdf::<Sha256>::new(Some(b"espcrypt pairing code"), code.as_bytes());
        kdf.expand(device_id.to_uppercase().as_bytes(), &mut made).expect("a short key");
        Pairing { key_id: hex::encode(&made[..8]), key: b64(&made[8..]), device_id: device_id.into(), name: name.into() }
    }
}

pub struct Session {
    conn: Box<dyn LineConn>,
    send: Aes256Gcm,
    recv: Aes256Gcm,
    sent: u64,
    received: u64,
}

fn mac(key: &[u8], label: &str, th: &[u8]) -> Hmac<Sha256> {
    let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    h.update(label.as_bytes());
    h.update(th);
    h
}

fn transcript(parts: [&[u8]; 6]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"VS1");
    for p in parts {
        h.update((p.len() as u16).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Hs {
    hs: String,
    #[serde(skip_serializing_if = "crate::util::zero")]
    v: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    kid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    epk: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    n: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    mac: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

fn read(c: &mut dyn LineConn, timeout: Duration) -> Result<Hs> {
    let line = c.read_line(timeout)?;
    serde_json::from_slice(&line).map_err(|e| anyhow!("unexpected handshake reply: {e}"))
}

fn field<const N: usize>(s: &str) -> Result<[u8; N]> {
    unb64(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| anyhow!("malformed handshake field"))
}

fn nonce(dir: &[u8; 3], seq: u64) -> [u8; 12] {
    let mut n = [0; 12];
    n[..3].copy_from_slice(dir);
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

#[derive(Deserialize)]
struct Frame {
    e: String,
}

impl Session {
    pub fn handshake(mut c: Box<dyn LineConn>, p: &Pairing, timeout: Duration) -> Result<Session> {
        let kid = hex::decode(&p.key_id).ok().filter(|k| k.len() == 8).ok_or_else(|| anyhow!("invalid pairing key id"))?;
        let key: [u8; 32] = field(&p.key).map_err(|_| anyhow!("invalid pairing key"))?;
        let secret = StaticSecret::from(random::<32>());
        let (epk_c, n_c) = (PublicKey::from(&secret).to_bytes(), random::<16>());
        let hello = Hs { hs: "hello".into(), v: 1, kid: p.key_id.clone(), epk: b64(epk_c), n: b64(n_c), ..Default::default() };
        c.write_line(&serde_json::to_vec(&hello)?)?;
        let m = read(c.as_mut(), timeout)?;
        if m.hs == "err" {
            if m.error == "unknown client" {
                return Err(Known::UnknownClient.into());
            }
            bail!("board refused the connection: {}", m.error);
        }
        let bad = |_| anyhow!(Known::BadHandshake);
        if m.hs != "ok" {
            return Err(Known::BadHandshake.into());
        }
        let (epk_d, n_d) = (field::<32>(&m.epk).map_err(bad)?, field::<16>(&m.n).map_err(bad)?);
        let mac_d = field::<32>(&m.mac).map_err(bad)?;
        let shared = secret.diffie_hellman(&PublicKey::from(epk_d));
        if !shared.was_contributory() {
            return Err(Known::BadHandshake.into());
        }
        let th = transcript([&kid, &epk_c, &n_c, &epk_d, &n_d, m.id.as_bytes()]);
        let mut keys = [0u8; 96];
        Hkdf::<Sha256>::new(Some(&key), shared.as_bytes())
            .expand(&[b"VS1 keys".as_slice(), &th].concat(), &mut keys)
            .map_err(|_| anyhow!(Known::BadHandshake))?;
        if mac(&keys[64..], "D", &th).verify_slice(&mac_d).is_err() || (!p.device_id.is_empty() && m.id != p.device_id) {
            return Err(Known::BadHandshake.into());
        }
        let fin = Hs { hs: "fin".into(), mac: b64(mac(&keys[64..], "C", &th).finalize().into_bytes()), ..Default::default() };
        c.write_line(&serde_json::to_vec(&fin)?)?;
        if read(c.as_mut(), timeout)?.hs != "ready" {
            return Err(Known::BadHandshake.into());
        }
        let gcm = |k: &[u8]| Aes256Gcm::new_from_slice(k).expect("32 bytes");
        Ok(Session { conn: c, send: gcm(&keys[..32]), recv: gcm(&keys[32..64]), sent: 0, received: 0 })
    }

    /// Something that ends the connection from another thread.
    pub fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        self.conn.closer()
    }
}

impl LineConn for Session {
    fn write_line(&mut self, plain: &[u8]) -> Result<()> {
        let n = Nonce::from(nonce(b"C2D", self.sent));
        let ct = self.send.encrypt(&n, plain).map_err(|_| anyhow!("the message is too large"))?;
        self.sent += 1;
        self.conn.write_line(format!("{{\"e\":\"{}\"}}", b64(ct)).as_bytes())
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let line = self.conn.read_line(timeout)?;
        let Ok(f) = serde_json::from_slice::<Frame>(&line) else {
            if let Ok(m) = serde_json::from_slice::<Hs>(&line)
                && m.hs == "err"
            {
                bail!("board closed the session: {}", m.error);
            }
            bail!("unexpected unencrypted message from the board");
        };
        let ct = unb64(&f.e).map_err(|_| anyhow!("malformed encrypted message"))?;
        let n = Nonce::from(nonce(b"D2C", self.received));
        let pt = self.recv.decrypt(&n, ct.as_slice()).map_err(|_| anyhow!("message from the board failed authentication"))?;
        self.received += 1;
        Ok(pt.trim_ascii().to_vec())
    }

    fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        self.conn.closer()
    }
}

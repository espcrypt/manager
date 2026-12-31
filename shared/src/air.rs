//! The encrypted session with a board over the air: what to say and how to read
//! it. The connection itself is of who uses this.

use crate::errors::Known;
use crate::util::{b64, random, unb64};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

fn read(line: &[u8]) -> Result<Hs> {
    serde_json::from_slice(line).map_err(|e| anyhow!("unexpected handshake reply: {e}"))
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

/// The first half of a handshake: this side has said hello.
pub struct Hello {
    secret: StaticSecret,
    kid: Vec<u8>,
    key: [u8; 32],
    epk: [u8; 32],
    n: [u8; 16],
    device_id: String,
}

impl Hello {
    /// Gives the line to send too.
    pub fn new(p: &Pairing) -> Result<(Hello, Vec<u8>)> {
        let kid = hex::decode(&p.key_id).ok().filter(|k| k.len() == 8).ok_or_else(|| anyhow!("invalid pairing key id"))?;
        let key: [u8; 32] = field(&p.key).map_err(|_| anyhow!("invalid pairing key"))?;
        let secret = StaticSecret::from(random::<32>());
        let (epk, n) = (PublicKey::from(&secret).to_bytes(), random::<16>());
        let line = Hs { hs: "hello".into(), v: 1, kid: p.key_id.clone(), epk: b64(epk), n: b64(n), ..Default::default() };
        let line = serde_json::to_vec(&line)?;
        Ok((Hello { secret, kid, key, epk, n, device_id: p.device_id.clone() }, line))
    }

    /// Reads what the board said. The line that comes with it is the last one of
    /// the handshake; the answer to that goes to ready.
    pub fn answer(self, line: &[u8]) -> Result<(Cipher, Vec<u8>)> {
        let m = read(line)?;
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
        let shared = self.secret.diffie_hellman(&PublicKey::from(epk_d));
        if !shared.was_contributory() {
            return Err(Known::BadHandshake.into());
        }
        let th = transcript([&self.kid, &self.epk, &self.n, &epk_d, &n_d, m.id.as_bytes()]);
        let mut keys = [0u8; 96];
        Hkdf::<Sha256>::new(Some(&self.key), shared.as_bytes())
            .expand(&[b"VS1 keys".as_slice(), &th].concat(), &mut keys)
            .map_err(|_| anyhow!(Known::BadHandshake))?;
        if mac(&keys[64..], "D", &th).verify_slice(&mac_d).is_err() || (!self.device_id.is_empty() && m.id != self.device_id) {
            return Err(Known::BadHandshake.into());
        }
        let fin = Hs { hs: "fin".into(), mac: b64(mac(&keys[64..], "C", &th).finalize().into_bytes()), ..Default::default() };
        let gcm = |k: &[u8]| Aes256Gcm::new_from_slice(k).expect("32 bytes");
        let cipher = Cipher { send: gcm(&keys[..32]), recv: gcm(&keys[32..64]), sent: 0, received: 0 };
        Ok((cipher, serde_json::to_vec(&fin)?))
    }
}

/// Makes and reads the lines of a session.
pub struct Cipher {
    send: Aes256Gcm,
    recv: Aes256Gcm,
    sent: u64,
    received: u64,
}

impl Cipher {
    /// Whether the board is ready for the first line.
    pub fn ready(&self, line: &[u8]) -> Result<()> {
        if read(line)?.hs != "ready" {
            return Err(Known::BadHandshake.into());
        }
        Ok(())
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let n = Nonce::from(nonce(b"C2D", self.sent));
        let ct = self.send.encrypt(&n, plain).map_err(|_| anyhow!("the message is too large"))?;
        self.sent += 1;
        Ok(format!("{{\"e\":\"{}\"}}", b64(ct)).into_bytes())
    }

    pub fn open(&mut self, line: &[u8]) -> Result<Vec<u8>> {
        let Ok(f) = serde_json::from_slice::<Frame>(line) else {
            if let Ok(m) = serde_json::from_slice::<Hs>(line)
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
}

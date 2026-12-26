//! What is sealed with the secret of a server: AES-256-GCM, with what it is for
//! as extra data.

use crate::util::random;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use zeroize::Zeroizing;

pub fn seal(key: &[u8], purpose: &str, plain: &[u8]) -> Vec<u8> {
    let nonce = random::<12>();
    let g = Aes256Gcm::new_from_slice(key).expect("32 bytes");
    let mut out = nonce.to_vec();
    out.extend(g.encrypt(&Nonce::from(nonce), Payload { msg: plain, aad: purpose.as_bytes() }).expect("short enough"));
    out
}

pub fn open(key: &[u8], purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let Some((nonce, rest)) = sealed.split_first_chunk::<12>() else { bail!("damaged data") };
    let g = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("damaged data"))?;
    let plain = g.decrypt(&Nonce::from(*nonce), Payload { msg: rest, aad: purpose.as_bytes() });
    plain.map(Zeroizing::new).map_err(|_| anyhow!("cipher: message authentication failed"))
}

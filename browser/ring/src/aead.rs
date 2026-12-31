pub mod chacha20_poly1305_openssh;

use crate::error::Unspecified;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};

pub const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub struct Algorithm {
    key: usize,
}

pub static AES_128_GCM: Algorithm = Algorithm { key: 16 };
pub static AES_256_GCM: Algorithm = Algorithm { key: 32 };

impl Algorithm {
    pub fn key_len(&self) -> usize {
        self.key
    }

    pub fn tag_len(&self) -> usize {
        TAG_LEN
    }

    pub fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
}

enum Aes {
    Short(Box<Aes128Gcm>),
    Long(Box<Aes256Gcm>),
}

pub struct UnboundKey {
    aes: Aes,
    algorithm: &'static Algorithm,
}

impl UnboundKey {
    pub fn new(algorithm: &'static Algorithm, key: &[u8]) -> Result<UnboundKey, Unspecified> {
        if key.len() != algorithm.key {
            return Err(Unspecified);
        }
        let aes = if key.len() == 16 {
            Aes::Short(Box::new(Aes128Gcm::new_from_slice(key).map_err(|_| Unspecified)?))
        } else {
            Aes::Long(Box::new(Aes256Gcm::new_from_slice(key).map_err(|_| Unspecified)?))
        };
        Ok(UnboundKey { aes, algorithm })
    }

    fn seal(&self, n: Nonce, aad: &[u8], b: &mut [u8]) -> Result<[u8; TAG_LEN], Unspecified> {
        let b = InOutBuf::from(b);
        let tag = match &self.aes {
            Aes::Short(k) => k.encrypt_inout_detached(&n.0.into(), aad, b),
            Aes::Long(k) => k.encrypt_inout_detached(&n.0.into(), aad, b),
        };
        Ok(tag.map_err(|_| Unspecified)?.into())
    }

    fn open(&self, n: Nonce, aad: &[u8], b: &mut [u8], tag: [u8; TAG_LEN]) -> Result<(), Unspecified> {
        let b = InOutBuf::from(b);
        let r = match &self.aes {
            Aes::Short(k) => k.decrypt_inout_detached(&n.0.into(), aad, b, &tag.into()),
            Aes::Long(k) => k.decrypt_inout_detached(&n.0.into(), aad, b, &tag.into()),
        };
        r.map_err(|_| Unspecified)
    }
}

pub struct Nonce([u8; NONCE_LEN]);

impl Nonce {
    pub fn assume_unique_for_key(n: [u8; NONCE_LEN]) -> Nonce {
        Nonce(n)
    }
}

pub trait NonceSequence {
    fn advance(&mut self) -> Result<Nonce, Unspecified>;
}

pub struct Aad<A>(A);

impl<A: AsRef<[u8]>> Aad<A> {
    pub fn from(a: A) -> Aad<A> {
        Aad(a)
    }
}

pub struct Tag([u8; TAG_LEN]);

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub trait BoundKey<N: NonceSequence> {
    fn new(key: UnboundKey, nonces: N) -> Self;
    fn algorithm(&self) -> &'static Algorithm;
}

pub struct OpeningKey<N: NonceSequence> {
    key: UnboundKey,
    nonces: N,
}

pub struct SealingKey<N: NonceSequence> {
    key: UnboundKey,
    nonces: N,
}

impl<N: NonceSequence> BoundKey<N> for OpeningKey<N> {
    fn new(key: UnboundKey, nonces: N) -> Self {
        OpeningKey { key, nonces }
    }

    fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }
}

impl<N: NonceSequence> BoundKey<N> for SealingKey<N> {
    fn new(key: UnboundKey, nonces: N) -> Self {
        SealingKey { key, nonces }
    }

    fn algorithm(&self) -> &'static Algorithm {
        self.key.algorithm
    }
}

impl<N: NonceSequence> OpeningKey<N> {
    pub fn open_in_place<'a, A: AsRef<[u8]>>(&mut self, aad: Aad<A>, b: &'a mut [u8]) -> Result<&'a mut [u8], Unspecified> {
        let n = self.nonces.advance()?;
        let at = b.len().checked_sub(TAG_LEN).ok_or(Unspecified)?;
        let (text, tag) = b.split_at_mut(at);
        self.key.open(n, aad.0.as_ref(), text, (&*tag).try_into().map_err(|_| Unspecified)?)?;
        Ok(text)
    }
}

impl<N: NonceSequence> SealingKey<N> {
    pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(&mut self, aad: Aad<A>, b: &mut [u8]) -> Result<Tag, Unspecified> {
        let n = self.nonces.advance()?;
        self.key.seal(n, aad.0.as_ref(), b).map(Tag)
    }
}

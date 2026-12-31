//! chacha20-poly1305@openssh.com: the length of a packet has a key of its own,
//! so that it can be read before the rest is there.

use crate::error::Unspecified;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use poly1305::Poly1305;
use poly1305::universal_hash::KeyInit;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 64;
pub const PACKET_LENGTH_LEN: usize = 4;
pub const TAG_LEN: usize = 16;

struct Key {
    text: Zeroizing<[u8; 32]>,
    length: Zeroizing<[u8; 32]>,
}

fn stream(key: &[u8; 32], packet: u32) -> ChaCha20 {
    let mut n = [0; 12];
    n[8..].copy_from_slice(&packet.to_be_bytes());
    ChaCha20::new(&(*key).into(), &n.into())
}

impl Key {
    fn new(k: &[u8; KEY_LEN]) -> Key {
        let (mut text, mut length) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
        text.copy_from_slice(&k[..32]);
        length.copy_from_slice(&k[32..]);
        Key { text, length }
    }

    /// The cipher at the start of the contents, and what makes the tag.
    fn start(&self, packet: u32) -> (ChaCha20, Poly1305) {
        let mut c = stream(&self.text, packet);
        let mut k = Zeroizing::new([0; 32]);
        c.apply_keystream(&mut *k);
        c.seek(64u32);
        (c, Poly1305::new(&(*k).into()))
    }
}

pub struct OpeningKey(Key);

impl OpeningKey {
    pub fn new(k: &[u8; KEY_LEN]) -> OpeningKey {
        OpeningKey(Key::new(k))
    }

    pub fn decrypt_packet_length(&self, packet: u32, mut length: [u8; PACKET_LENGTH_LEN]) -> [u8; PACKET_LENGTH_LEN] {
        stream(&self.0.length, packet).apply_keystream(&mut length);
        length
    }

    pub fn open_in_place<'a>(&self, packet: u32, b: &'a mut [u8], tag: &[u8; TAG_LEN]) -> Result<&'a [u8], Unspecified> {
        let (mut c, mac) = self.0.start(packet);
        if !bool::from(mac.compute_unpadded(b).as_slice().ct_eq(tag)) || b.len() < PACKET_LENGTH_LEN {
            return Err(Unspecified);
        }
        let text = &mut b[PACKET_LENGTH_LEN..];
        c.apply_keystream(text);
        Ok(text)
    }
}

pub struct SealingKey(Key);

impl SealingKey {
    pub fn new(k: &[u8; KEY_LEN]) -> SealingKey {
        SealingKey(Key::new(k))
    }

    pub fn seal_in_place(&self, packet: u32, b: &mut [u8], tag: &mut [u8; TAG_LEN]) {
        let (length, text) = b.split_at_mut(PACKET_LENGTH_LEN);
        stream(&self.0.length, packet).apply_keystream(length);
        let (mut c, mac) = self.0.start(packet);
        c.apply_keystream(text);
        tag.copy_from_slice(mac.compute_unpadded(b).as_slice());
    }
}

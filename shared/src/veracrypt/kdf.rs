//! From password, keyfiles and PIM to the key of the header.

use super::Secret;
use anyhow::Result;
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

fn crc_step(crc: u32, b: u8) -> u32 {
    (0..8).fold(crc ^ u32::from(b), |c, _| if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 })
}

pub fn crc(b: &[u8]) -> u32 {
    !b.iter().fold(u32::MAX, |c, x| crc_step(c, *x))
}

impl Secret {
    /// Adds the keyfiles to the password the way VeraCrypt does.
    pub fn mix(&self) -> Zeroizing<Vec<u8>> {
        let password = self.password.as_bytes();
        if self.keyfiles.is_empty() {
            return Zeroizing::new(password.to_vec());
        }
        let mut pool = Zeroizing::new(vec![0u8; if password.len() > 64 { 128 } else { 64 }]);
        for k in &self.keyfiles {
            let (mut c, mut at) = (u32::MAX, 0);
            for b in k.iter().take(1 << 20) {
                c = crc_step(c, *b);
                for x in c.to_be_bytes() {
                    pool[at] = pool[at].wrapping_add(x);
                    at = (at + 1) % pool.len();
                }
            }
        }
        for (p, b) in pool.iter_mut().zip(password) {
            *p = p.wrapping_add(*b);
        }
        pool
    }

    /// The first len bytes of the header key. It stops, with a wrong key, when
    /// nobody needs that any more.
    pub fn key(&self, hash: &str, salt: &[u8], len: usize, stop: &AtomicBool) -> Result<Zeroizing<Vec<u8>>> {
        espcrypt_ciphers::header_key(hash, &self.mix(), salt, self.number(), len, stop)
    }

    fn number(&self) -> u32 {
        u32::try_from(self.pim).unwrap_or(0).min(100_000)
    }

    pub fn rounds(&self) -> u32 {
        espcrypt_ciphers::rounds(self.number())
    }
}

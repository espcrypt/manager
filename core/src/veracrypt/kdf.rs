//! From password, keyfiles and PIM to the key of the header.

use super::Secret;
use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, KeyInit, Mac, SimpleHmac};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use zeroize::Zeroizing;

/// The hashes VeraCrypt can use, in the order it tries them.
pub const HASHES: [&str; 6] = ["sha512", "sha256", "whirlpool", "blake2s", "streebog", "argon2"];

/// The most a header can need: three ciphers.
pub const MOST: usize = 3 * super::cipher::KEY;

fn crc_step(crc: u32, b: u8) -> u32 {
    (0..8).fold(crc ^ u32::from(b), |c, _| if c & 1 != 0 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 })
}

pub fn crc(b: &[u8]) -> u32 {
    !b.iter().fold(u32::MAX, |c, x| crc_step(c, *x))
}

impl Secret {
    /// Adds the keyfiles to the password the way VeraCrypt does.
    fn mix(&self) -> Zeroizing<Vec<u8>> {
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
        let (secret, pim) = (self.mix(), u32::try_from(self.pim).unwrap_or(0).min(100_000));
        let rounds = if pim > 0 { 15_000 + pim * 1000 } else { 500_000 };
        let mut key = Zeroizing::new(vec![0; len]);
        match hash {
            "sha512" => pbkdf2::<Hmac<sha2::Sha512>>(&secret, salt, rounds, &mut key, stop),
            "sha256" => pbkdf2::<Hmac<sha2::Sha256>>(&secret, salt, rounds, &mut key, stop),
            "whirlpool" => pbkdf2::<Hmac<whirlpool::Whirlpool>>(&secret, salt, rounds, &mut key, stop),
            "blake2s" => pbkdf2::<SimpleHmac<blake2::Blake2s256>>(&secret, salt, rounds, &mut key, stop),
            "streebog" => pbkdf2::<Hmac<streebog::Streebog512>>(&secret, salt, rounds, &mut key, stop),
            "argon2" => {
                // Its result depends on how much is asked for.
                let mut all = Zeroizing::new([0; MOST]);
                argon2(&secret, salt, pim, &mut *all)?;
                key.copy_from_slice(&all[..len]);
            }
            _ => bail!("unknown hash {hash:?}"),
        }
        Ok(key)
    }
}

/// The parts of a longer key do not need each other, so they are made at the
/// same time.
fn pbkdf2<M: Mac + KeyInit + Clone + Sync>(secret: &[u8], salt: &[u8], rounds: u32, key: &mut [u8], stop: &AtomicBool) {
    let mac = <M as KeyInit>::new_from_slice(secret).expect("any length");
    let alone = key.len() <= M::output_size();
    std::thread::scope(|s| {
        for (i, part) in key.chunks_mut(M::output_size()).enumerate() {
            let mac = &mac;
            let mut work = move || {
                let mut u = mac.clone().chain_update(salt).chain_update((i as u32 + 1).to_be_bytes()).finalize().into_bytes();
                let mut sum = u.clone();
                for i in 1..rounds {
                    if i % 1024 == 0 && stop.load(Relaxed) {
                        return;
                    }
                    u = mac.clone().chain_update(&u).finalize().into_bytes();
                    sum.iter_mut().zip(&u).for_each(|(a, b)| *a ^= b);
                }
                part.copy_from_slice(&sum[..part.len()]);
            };
            if alone { work() } else { drop(s.spawn(work)) }
        }
    });
}

/// The PIM says how much memory and time it takes.
fn argon2(secret: &[u8], salt: &[u8], pim: u32, key: &mut [u8]) -> Result<()> {
    let pim = if pim == 0 { 12 } else { pim };
    let (memory, times) = ((64 + (pim - 1) * 32).min(1024) << 10, if pim <= 31 { 3 + (pim - 1) / 3 } else { 13 + pim - 31 });
    let params = argon2::Params::new(memory, times, 1, Some(key.len()));
    let run = |p| argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p).hash_password_into(secret, salt, key);
    params.and_then(run).map_err(|e| anyhow!("argon2: {e}"))
}

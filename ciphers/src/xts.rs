//! The ciphers of VeraCrypt, alone and one after the other, in XTS mode.

use crate::twofish::Twofish;
use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use anyhow::{Result, bail};
use std::array::from_fn;
use std::sync::LazyLock;
use std::thread::available_parallelism;

/// Also when the disk itself has larger sectors.
pub const UNIT: usize = 512;
/// Bytes of key for one cipher: half for the data, half for the place.
pub const KEY: usize = 64;

/// How VeraCrypt calls them. The last name of a row is the first to encrypt.
pub const ENCRYPTIONS: [&str; 15] = [
    "AES",
    "Serpent",
    "Twofish",
    "Camellia",
    "Kuznyechik",
    "AES(Twofish)",
    "AES(Twofish(Serpent))",
    "Camellia(Kuznyechik)",
    "Camellia(Serpent)",
    "Kuznyechik(AES)",
    "Kuznyechik(Serpent(Camellia))",
    "Kuznyechik(Twofish)",
    "Serpent(AES)",
    "Serpent(Twofish(AES))",
    "Twofish(Serpent)",
];

type B = Block<aes::Aes256>;
/// Units that go through a cipher together, which is much faster than one by one.
const TOGETHER: usize = 8;
const BLOCKS: usize = UNIT / 16;

#[allow(clippy::large_enum_variant)]
enum One {
    Aes(aes::Aes256),
    Serpent(serpent::Serpent),
    Twofish(Twofish),
    Camellia(camellia::Camellia256),
    Kuznyechik(kuznyechik::Kuznyechik),
}

macro_rules! each {
    ($one:expr, $blocks:ident, $many:ident, $single:ident) => {
        match $one {
            One::Aes(k) => k.$many($blocks),
            One::Serpent(k) => k.$many($blocks),
            One::Twofish(k) => $blocks.iter_mut().for_each(|b| k.$single(&mut b.0)),
            One::Camellia(k) => k.$many($blocks),
            One::Kuznyechik(k) => k.$many($blocks),
        }
    };
}

impl One {
    fn new(name: &str, key: &[u8]) -> Result<One> {
        Ok(match name {
            "AES" => One::Aes(KeyInit::new_from_slice(key)?),
            "Serpent" => One::Serpent(KeyInit::new_from_slice(key)?),
            "Twofish" => One::Twofish(Twofish::new(key.try_into()?)),
            "Camellia" => One::Camellia(KeyInit::new_from_slice(key)?),
            "Kuznyechik" => One::Kuznyechik(KeyInit::new_from_slice(key)?),
            _ => bail!("unknown encryption {name:?}"),
        })
    }

    fn encrypt(&self, b: &mut [B]) {
        each!(self, b, encrypt_blocks, encrypt);
    }

    fn decrypt(&self, b: &mut [B]) {
        each!(self, b, decrypt_blocks, decrypt);
    }
}

/// The ciphers of a name, the first to encrypt first.
fn parts(name: &str) -> Vec<&str> {
    name.trim_end_matches(')').split('(').rev().collect()
}

/// How many bytes of key this encryption takes.
pub fn key_size(name: &str) -> usize {
    parts(name).len() * KEY
}

pub struct Xts(Vec<(One, One)>);

/// How much one processor does before another one helps, for the ciphers that
/// have no hardware of their own. Starting it takes longer than less than this.
const SHARE: usize = 32 << 10;

/// Divides data over the processors when that is faster.
fn divide(slow: bool, unit: u64, data: &mut [u8], work: impl Fn(u64, &mut [u8]) + Sync) {
    static CORES: LazyLock<usize> = LazyLock::new(|| available_parallelism().map_or(1, |n| n.get().min(8)));
    let n = (data.len() / SHARE).min(*CORES);
    if !slow || n < 2 {
        return work(unit, data);
    }
    let each = data.len().div_ceil(n).next_multiple_of(UNIT);
    std::thread::scope(|s| {
        let mut parts = data.chunks_mut(each).enumerate().map(|(i, part)| (unit + (i * each / UNIT) as u64, part));
        let first = parts.next();
        for (unit, part) in parts {
            let work = &work;
            s.spawn(move || work(unit, part));
        }
        first.into_iter().for_each(|(unit, part)| work(unit, part));
    });
}

impl Xts {
    /// The keys for the data of all ciphers come first, then those for the place.
    pub fn new(name: &str, key: &[u8]) -> Result<Xts> {
        let names = parts(name);
        let half = names.len() * KEY / 2;
        if key.len() < 2 * half {
            bail!("the key is too short");
        }
        let one = |(i, name): (usize, &&str)| {
            let at = |from: usize| One::new(name, &key[from + i * KEY / 2..][..KEY / 2]);
            Ok((at(0)?, at(half)?))
        };
        names.iter().enumerate().map(one).collect::<Result<_>>().map(Xts)
    }

    /// The memory with the keys in it.
    pub fn keys(&self) -> &[impl Sized] {
        &self.0
    }

    fn slow(&self) -> bool {
        !matches!(self.0[..], [(One::Aes(_), _)])
    }

    /// data is whole units, the first one is number unit.
    #[inline(never)]
    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        divide(self.slow(), unit, data, |unit, data| {
            for (k, tweak) in &self.0 {
                apply(tweak, unit, data, |b| k.encrypt(b));
            }
        });
    }

    #[inline(never)]
    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        divide(self.slow(), unit, data, |unit, data| {
            for (k, tweak) in self.0.iter().rev() {
                apply(tweak, unit, data, |b| k.decrypt(b));
            }
        });
    }
}

#[inline(always)]
fn apply(tweak: &One, unit: u64, data: &mut [u8], cipher: impl Fn(&mut [B])) {
    let mut masks = [[0u8; 16]; TOGETHER * BLOCKS];
    for (i, part) in data.chunks_mut(TOGETHER * UNIT).enumerate() {
        let mut first: [B; TOGETHER] = from_fn(|n| B::from(u128::from(unit + (i * TOGETHER + n) as u64).to_le_bytes()));
        tweak.encrypt(&mut first);
        for (masks, first) in masks.chunks_mut(BLOCKS).zip(first) {
            let mut t = u128::from_le_bytes(first.into());
            for m in masks {
                *m = t.to_le_bytes();
                t = t << 1 ^ (t >> 127) * 0x87;
            }
        }
        let mix = |part: &mut [u8]| part.iter_mut().zip(masks.as_flattened()).for_each(|(b, m)| *b ^= m);
        mix(part);
        cipher(B::cast_slice_from_core_mut(part.as_chunks_mut().0));
        mix(part);
    }
}

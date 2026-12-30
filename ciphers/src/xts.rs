//! The ciphers of VeraCrypt, alone and one after the other, in XTS mode.

use crate::twofish::Twofish;
use aes::cipher::{
    Array, Block, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt, BlockCipherEncBackend, BlockCipherEncClosure,
    BlockCipherEncrypt, BlockSizeUser, KeyInit, ParBlocks, consts::U16,
};
use anyhow::{Result, bail};
use std::array::from_fn;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::thread::available_parallelism;
use zeroize::Zeroizing;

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
/// Units that go through a cipher together, which is much faster than one by
/// one. AES does 30 or 64 blocks at once, and this is a multiple of the first.
const TOGETHER: usize = 15;
const BLOCKS: usize = UNIT / 16;

#[allow(clippy::large_enum_variant)]
enum One {
    Aes(aes::Aes256),
    Serpent(serpent::Serpent),
    Twofish(Twofish),
    Camellia(camellia::Camellia256),
    Kuznyechik(kuznyechik::Kuznyechik),
}

/// Blocks, each with what is mixed in before and after the cipher. All of that
/// is done together, while the blocks are in the processor anyway.
struct Masked<'a>(&'a mut [B], &'a [B]);

impl BlockSizeUser for Masked<'_> {
    type BlockSize = U16;
}

#[inline(always)]
fn mix(blocks: &mut [B], masks: &[B]) {
    for (b, m) in blocks.iter_mut().zip(masks) {
        *b = (u128::from_ne_bytes(b.0) ^ u128::from_ne_bytes(m.0)).to_ne_bytes().into();
    }
}

macro_rules! masked {
    ($closure:ident, $backend:ident, $many:ident) => {
        impl $closure for Masked<'_> {
            #[inline(always)]
            fn call<K: $backend<BlockSize = U16>>(self, k: &K) {
                // Blocks without a mask would be left as they are.
                assert_eq!(self.0.len(), self.1.len());
                let (groups, rest) = ParBlocks::<K>::slice_as_chunks_mut(self.0);
                let (masks, last) = ParBlocks::<K>::slice_as_chunks(self.1);
                for (b, m) in groups.iter_mut().zip(masks) {
                    mix(b, m);
                    k.$many((&mut *b).into());
                    mix(b, m);
                }
                if !rest.is_empty() {
                    // One by one would take longer than a whole group.
                    let mut b: ParBlocks<K> = Array::default();
                    b[..rest.len()].copy_from_slice(rest);
                    mix(&mut b, last);
                    k.$many((&mut b).into());
                    mix(&mut b, last);
                    rest.copy_from_slice(&b[..rest.len()]);
                }
            }
        }
    };
}

masked!(BlockCipherEncClosure, BlockCipherEncBackend, encrypt_par_blocks);
masked!(BlockCipherDecClosure, BlockCipherDecBackend, decrypt_par_blocks);

macro_rules! each {
    ($one:expr, $blocks:ident, $masks:ident, $many:ident, $single:ident) => {
        match $one {
            One::Aes(k) => k.$many(Masked($blocks, $masks)),
            One::Serpent(k) => k.$many(Masked($blocks, $masks)),
            One::Twofish(k) => {
                mix($blocks, $masks);
                $blocks.iter_mut().for_each(|b| k.$single(&mut b.0));
                mix($blocks, $masks);
            }
            One::Camellia(k) => k.$many(Masked($blocks, $masks)),
            One::Kuznyechik(k) => k.$many(Masked($blocks, $masks)),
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

    fn encrypt(&self, b: &mut [B], masks: &[B]) {
        each!(self, b, masks, encrypt_with_backend, encrypt);
    }

    fn decrypt(&self, b: &mut [B], masks: &[B]) {
        each!(self, b, masks, decrypt_with_backend, decrypt);
    }

    /// How many of the 28 blocks of a header the espcrypt of [Xts::bare] did
    /// not encrypt, on the different processors.
    fn skipped(&self) -> &'static [usize] {
        match self {
            One::Aes(_) => &[24, 0, 28, 16],
            One::Twofish(_) => &[0],
            One::Serpent(_) | One::Camellia(_) => &[28],
            One::Kuznyechik(_) => &[28, 24, 27],
        }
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
    /// Many pieces can come at the same time, and there are no more processors
    /// for all of them together.
    static HELPING: AtomicUsize = AtomicUsize::new(0);
    let n = (data.len() / SHARE).min(CORES.saturating_sub(HELPING.load(Relaxed)));
    if !slow || n < 2 {
        return work(unit, data);
    }
    HELPING.fetch_add(n - 1, Relaxed);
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
    HELPING.fetch_sub(n - 1, Relaxed);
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

    /// data is units, the first one is number unit. The last one can be shorter.
    #[inline(never)]
    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        divide(self.slow(), unit, data, |unit, data| {
            for (k, tweak) in &self.0 {
                apply(tweak, unit, data, |b, masks| k.encrypt(b, masks));
            }
        });
    }

    #[inline(never)]
    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        divide(self.slow(), unit, data, |unit, data| {
            for (k, tweak) in self.0.iter().rev() {
                apply(tweak, unit, data, |b, masks| k.decrypt(b, masks));
            }
        });
    }

    /// Reads a header that espcrypt 0.0.166 to 0.0.170 wrote. That is less than
    /// one unit, and of those it left the first blocks as they were and did not
    /// mix the place into the others. It also gives how many of the ciphers did
    /// something: without any it opens with every key, and when one did not,
    /// another name would fit as well.
    pub fn bare(&self, data: &[u8], right: impl Fn(&[u8]) -> bool) -> Option<(Zeroizing<Vec<u8>>, usize)> {
        let mut all = vec![(Zeroizing::new(data.to_vec()), 0)];
        for (k, _) in self.0.iter().rev() {
            let mut next = Vec::new();
            for (d, used) in &all {
                for skip in k.skipped() {
                    let mut d = d.clone();
                    let b = blocks(d.get_mut(skip * 16..)?);
                    k.decrypt(b, &vec![B::default(); b.len()]);
                    let used = used + usize::from(!b.is_empty());
                    next.push((d, used));
                }
            }
            all = next;
        }
        all.into_iter().find(|(d, _)| right(d))
    }
}

fn blocks(data: &mut [u8]) -> &mut [B] {
    let (blocks, rest) = data.as_chunks_mut();
    assert!(rest.is_empty(), "only whole blocks");
    B::cast_slice_from_core_mut(blocks)
}

#[inline(always)]
fn apply(tweak: &One, unit: u64, data: &mut [u8], cipher: impl Fn(&mut [B], &[B])) {
    let nothing = [B::default(); TOGETHER];
    let mut masks = [B::default(); TOGETHER * BLOCKS];
    for (i, part) in data.chunks_mut(TOGETHER * UNIT).enumerate() {
        let mut first: [B; TOGETHER] = from_fn(|n| B::from(u128::from(unit + (i * TOGETHER + n) as u64).to_le_bytes()));
        let units = part.len().div_ceil(UNIT);
        tweak.encrypt(&mut first[..units], &nothing[..units]);
        for (masks, first) in masks.chunks_mut(BLOCKS).zip(&first[..units]) {
            let mut t = u128::from_le_bytes(first.0);
            for m in masks {
                *m = t.to_le_bytes().into();
                t = t << 1 ^ (t >> 127) * 0x87;
            }
        }
        let blocks = blocks(part);
        let masks = &masks[..blocks.len()];
        cipher(blocks, masks);
    }
}

//! Twofish with a key of 256 bits. The tables that belong to the key are made
//! once, which is a hundred times as fast as working them out for every block.

use std::array::from_fn;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Twofish {
    round: [u32; 40],
    table: Box<[[u32; 256]; 4]>,
}

/// Which of the two permutations each byte of a word goes through.
const ORDER: [[usize; 5]; 4] = [[1, 1, 0, 0, 1], [0, 1, 1, 0, 0], [0, 0, 0, 1, 1], [1, 0, 1, 1, 0]];
/// The small tables of those permutations, one digit per entry.
const SMALL: [[u64; 4]; 2] = [
    [0x817D_6F32_0B59_ECA4, 0xECB8_1235_F4A6_709D, 0xBA5E_6D90_C8F3_2471, 0xD7F4_126E_9B30_85CA],
    [0x28BD_F76E_3194_0AC5, 0x1E2B_4C37_6DA5_F908, 0x4C75_169A_0ED8_2B3F, 0xB951_C3DE_647F_208A],
];
const CODE: [[u8; 8]; 4] = [
    [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
    [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
    [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
    [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
];

/// a times b in a field of 256 numbers.
fn times(mut a: u8, mut b: u8, field: u8) -> u8 {
    let mut out = 0;
    while a > 0 {
        out ^= if a & 1 != 0 { b } else { 0 };
        b = b << 1 ^ if b & 0x80 != 0 { field } else { 0 };
        a >>= 1;
    }
    out
}

fn permute(which: usize, x: u8) -> u8 {
    let small = |i: usize, n: u8| (SMALL[which][i] >> (60 - 4 * n)) as u8 & 15;
    let mix = |a: u8, b: u8| (a ^ b, (a ^ (b << 3 | b >> 1) ^ a << 3) & 15);
    let (a, b) = mix(x >> 4, x & 15);
    let (a, b) = mix(small(0, a), small(1, b));
    small(3, b) << 4 | small(2, a)
}

fn spread(x: u8, column: usize) -> u32 {
    let (a, b) = (times(x, 0x5b, 0x69), times(x, 0xef, 0x69));
    u32::from_le_bytes([[x, a, b, b], [b, b, a, x], [a, b, x, b], [a, x, b, a]][column])
}

/// One byte of a word through all permutations, with four bytes of key.
fn byte(x: u8, column: usize, key: impl Fn(usize) -> u8) -> u32 {
    let order = ORDER[column];
    spread((0..4).fold(permute(order[0], x), |b, i| permute(order[i + 1], b ^ key(i))), column)
}

impl Twofish {
    pub fn new(key: &[u8; 32]) -> Twofish {
        let word = |x: u32, odd: usize| (0..4).fold(0, |w, c| w ^ byte(x as u8, c, |i| key[4 * (2 * (3 - i) + odd) + c]));
        let mut round = [0; 40];
        for (i, pair) in round.chunks_mut(2).enumerate() {
            let (a, b) = (word(2 * i as u32, 0), word(2 * i as u32 + 1, 1).rotate_left(8));
            pair[0] = a.wrapping_add(b);
            pair[1] = pair[0].wrapping_add(b).rotate_left(9);
        }
        let mut s: [[u8; 4]; 4] = from_fn(|i| from_fn(|r| (0..8).fold(0, |x, c| x ^ times(key[8 * i + c], CODE[r][c], 0x4d))));
        let table = Box::new(from_fn(|c| from_fn(|x| byte(x as u8, c, |i| s[i][c]))));
        s.zeroize();
        Twofish { round, table }
    }

    fn g(&self, x: u32) -> u32 {
        let (t, b) = (&self.table, x.to_le_bytes());
        t[0][b[0] as usize] ^ t[1][b[1] as usize] ^ t[2][b[2] as usize] ^ t[3][b[3] as usize]
    }

    fn pair(&self, a: u32, b: u32, k: &[u32]) -> (u32, u32) {
        let t = self.g(b.rotate_left(8));
        let s = self.g(a).wrapping_add(t);
        (s.wrapping_add(k[0]), s.wrapping_add(t).wrapping_add(k[1]))
    }

    pub fn encrypt(&self, block: &mut [u8; 16]) {
        let k = &self.round;
        let [mut a, mut b, mut c, mut d] = words(block, &k[..4]);
        for k in k[8..].chunks_exact(4) {
            let (x, y) = self.pair(a, b, k);
            (c, d) = ((c ^ x).rotate_right(1), d.rotate_left(1) ^ y);
            let (x, y) = self.pair(c, d, &k[2..]);
            (a, b) = ((a ^ x).rotate_right(1), b.rotate_left(1) ^ y);
        }
        store(block, [c, d, a, b], &k[4..8]);
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        let k = &self.round;
        let [mut c, mut d, mut a, mut b] = words(block, &k[4..8]);
        for k in k[8..].chunks_exact(4).rev() {
            let (x, y) = self.pair(c, d, &k[2..]);
            (a, b) = (a.rotate_left(1) ^ x, (b ^ y).rotate_right(1));
            let (x, y) = self.pair(a, b, k);
            (c, d) = (c.rotate_left(1) ^ x, (d ^ y).rotate_right(1));
        }
        store(block, [a, b, c, d], &k[..4]);
    }
}

fn words(b: &[u8; 16], k: &[u32]) -> [u32; 4] {
    from_fn(|i| u32::from_le_bytes(from_fn(|j| b[4 * i + j])) ^ k[i])
}

fn store(b: &mut [u8; 16], w: [u32; 4], k: &[u32]) {
    b.as_chunks_mut::<4>().0.iter_mut().zip(w).zip(k).for_each(|((b, w), k)| *b = (w ^ k).to_le_bytes());
}

//! Makes the exFAT file system, which every computer reads and writes.

use super::header::Disk;
use crate::util::random;
use anyhow::{Result, bail};

const SECTOR: u64 = 512;
/// The first cluster has this number.
const FIRST: u32 = 2;
const END: u32 = u32::MAX;

struct Plan {
    sectors: u64,
    /// Sectors in a cluster.
    per: u64,
    fat: u64,
    fat_len: u64,
    heap: u64,
    count: u32,
}

impl Plan {
    fn new(size: u64) -> Result<Plan> {
        let cluster: u64 = match size >> 20 {
            0..=256 => 4 << 10,
            257..=32_768 => 32 << 10,
            32_769..=16_777_216 => 128 << 10,
            mb => (mb * (1 << 20) / (1 << 27)).next_power_of_two().clamp(128 << 10, 32 << 20),
        };
        let (sectors, per) = (size / SECTOR, cluster / SECTOR);
        // Whole megabytes where there is room for that.
        let align = if size < 256 << 20 { 128 } else { 2048 };
        let most = sectors / per + u64::from(FIRST);
        let fat_len = (most * 4).div_ceil(SECTOR);
        let heap = (align + fat_len).next_multiple_of(align.max(per));
        if heap + 16 * per > sectors {
            bail!("too small for exFAT");
        }
        let count = u32::try_from((sectors - heap) / per)?;
        Ok(Plan { sectors, per, fat: align, fat_len, heap, count })
    }

    fn cluster(&self) -> usize {
        (self.per * SECTOR) as usize
    }

    fn at(&self, cluster: u32) -> u64 {
        (self.heap + u64::from(cluster - FIRST) * self.per) * SECTOR
    }
}

/// Which capital belongs to which letter, short: a row of letters that are
/// their own capital is 0xFFFF and how many.
fn capitals() -> Vec<u8> {
    let up = |c: u16| {
        let mut all = char::from_u32(c.into())?.to_uppercase();
        let one = u16::try_from(u32::from(all.next()?)).ok()?;
        // A letter outside ASCII never becomes one inside.
        (all.next().is_none() && (c < 128 || one >= 128)).then_some(one)
    };
    let (mut out, mut same) = (Vec::new(), 0u16);
    let mut put = |x: u16| out.extend(x.to_le_bytes());
    for c in 0..=u16::MAX {
        match up(c).filter(|u| *u != c) {
            None if same < u16::MAX => same += 1,
            other => {
                if same > 0 {
                    put(u16::MAX);
                    put(same);
                }
                same = u16::from(other.is_none());
                other.map(&mut put);
            }
        }
    }
    if same > 0 {
        put(u16::MAX);
        put(same);
    }
    out
}

fn sum(b: impl Iterator<Item = u8>) -> u32 {
    b.fold(0, |s, b| s.rotate_right(1).wrapping_add(b.into()))
}

fn boot(p: &Plan, root: u32) -> Vec<u8> {
    let mut b = vec![0u8; 12 * SECTOR as usize];
    let mut put = |at: usize, x: &[u8]| b[at..at + x.len()].copy_from_slice(x);
    put(0, &[0xEB, 0x76, 0x90]);
    put(3, b"EXFAT   ");
    put(72, &p.sectors.to_le_bytes());
    put(80, &(p.fat as u32).to_le_bytes());
    put(84, &(p.fat_len as u32).to_le_bytes());
    put(88, &(p.heap as u32).to_le_bytes());
    put(92, &p.count.to_le_bytes());
    put(96, &root.to_le_bytes());
    put(100, &random::<4>());
    put(104, &[0, 1]);
    put(108, &[SECTOR.ilog2() as u8, p.per.ilog2() as u8, 1, 0x80]);
    put(120, &[0xF4; 390]);
    for s in 0..9 {
        put(s * SECTOR as usize + 510, &[0x55, 0xAA]);
    }
    let last = 11 * SECTOR as usize;
    let check = sum(b[..last].iter().enumerate().filter(|(i, _)| ![106, 107, 112].contains(i)).map(|(_, b)| *b));
    b[last..].chunks_mut(4).for_each(|c| c.copy_from_slice(&check.to_le_bytes()));
    b
}

/// name is shown with the drive; only the start of it fits.
pub fn format(disk: &dyn Disk, size: u64, name: &str) -> Result<()> {
    let p = Plan::new(size)?;
    let letters = capitals();
    // In the order in which they lie on the disk.
    let bitmap = (p.count as usize).div_ceil(8);
    let need = |bytes: usize| bytes.div_ceil(p.cluster()) as u32;
    let table = FIRST + need(bitmap);
    let root = table + need(letters.len());
    let used = root + 1 - FIRST;

    let zeros = vec![0u8; 1 << 20];
    let clear = |from: u64, to: u64| -> Result<()> {
        let mut at = from;
        while at < to {
            let n = (to - at).min(zeros.len() as u64);
            disk.write_at(&zeros[..n as usize], at)?;
            at += n;
        }
        Ok(())
    };
    clear(0, p.at(root) + p.cluster() as u64)?;

    let mut fat = vec![0xFFFF_FFF8, END];
    for (from, to) in [(FIRST, table), (table, root), (root, root + 1)] {
        fat.extend((from + 1..to).chain([END]));
    }
    let whole = |mut b: Vec<u8>| {
        b.resize(b.len().next_multiple_of(SECTOR as usize), 0);
        b
    };
    disk.write_at(&whole(fat.iter().flat_map(|x| x.to_le_bytes()).collect()), p.fat * SECTOR)?;

    let mut bits = vec![0xFF; used as usize / 8];
    bits.push((1 << (used % 8)) - 1);
    disk.write_at(&whole(bits), p.at(FIRST))?;
    disk.write_at(&whole(letters.clone()), p.at(table))?;

    let mut entries = [[0u8; 32]; 3];
    let mut entry = |i: usize, kind: u8, cluster: u32, len: usize| {
        entries[i][0] = kind;
        entries[i][20..24].copy_from_slice(&cluster.to_le_bytes());
        entries[i][24..].copy_from_slice(&(len as u64).to_le_bytes());
    };
    entry(1, 0x81, FIRST, bitmap);
    entry(2, 0x82, table, letters.len());
    let mut name: Vec<u16> = name.trim().encode_utf16().filter(|c| *c >= 32).take(11).collect();
    if name.last().is_some_and(|c| (0xD800..0xDC00).contains(c)) {
        name.pop();
    }
    (entries[0][0], entries[0][1]) = (if name.is_empty() { 0x03 } else { 0x83 }, name.len() as u8);
    entries[0][2..].iter_mut().zip(name.iter().flat_map(|c| c.to_le_bytes())).for_each(|(e, b)| *e = b);
    entries[2][4..8].copy_from_slice(&sum(letters.iter().copied()).to_le_bytes());
    disk.write_at(&whole(entries.concat()), p.at(root))?;

    let boot = boot(&p, root);
    disk.write_at(&boot, 12 * SECTOR)?;
    disk.write_at(&boot, 0)?;
    disk.flush()
}

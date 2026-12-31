//! Just enough ZIP to read exports and downloads.

use anyhow::{Result, anyhow, bail};
use std::io::Read;

pub struct Entry<'a> {
    pub name: String,
    /// The rights of a file from a Unix system, or 0.
    pub mode: u32,
    pub size: u64,
    method: u16,
    data: &'a [u8],
}

fn u16(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?).into())
}

fn u32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// What is in an archive, without folders.
pub fn entries(b: &[u8]) -> Result<Vec<Entry<'_>>> {
    read(b).ok_or_else(|| anyhow!("this archive cannot be opened"))
}

fn read(b: &[u8]) -> Option<Vec<Entry<'_>>> {
    let end = memchr::memmem::rfind(b, b"PK\x05\x06")?;
    let (count, mut at) = (u16(b, end + 10)?, u32(b, end + 16)?);
    let mut out = Vec::new();
    for _ in 0..count {
        if b.get(at..at + 4)? != b"PK\x01\x02" {
            return None;
        }
        let (packed, size) = (u32(b, at + 20)?, u32(b, at + 24)?);
        let (name, extra, comment) = (u16(b, at + 28)?, u16(b, at + 30)?, u16(b, at + 32)?);
        let start = u32(b, at + 42)?;
        let data = start + 30 + u16(b, start + 26)? + u16(b, start + 28)?;
        let e = Entry {
            name: String::from_utf8_lossy(b.get(at + 46..at + 46 + name)?).into_owned(),
            mode: u32(b, at + 38)? as u32 >> 16,
            size: size as u64,
            method: u16(b, at + 10)? as u16,
            data: b.get(data..data + packed)?,
        };
        if !e.name.ends_with('/') {
            out.push(e);
        }
        at += 46 + name + extra + comment;
    }
    Some(out)
}

impl Entry<'_> {
    pub fn read(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self.method {
            0 => out.extend_from_slice(self.data),
            8 => drop(flate2::read::DeflateDecoder::new(self.data).take(self.size + 1).read_to_end(&mut out)?),
            _ => bail!("this archive cannot be opened"),
        }
        if out.len() as u64 != self.size {
            bail!("this archive is damaged");
        }
        Ok(out)
    }
}

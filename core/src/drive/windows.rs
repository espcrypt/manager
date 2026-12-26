//! The disk is offered on this computer itself (see iscsi), only to who knows
//! a secret that is new every time. The service then connects it.

use super::gpt::Framed;
use super::service::{self, Reply, Request};
use super::{Ask, Log};
use crate::iscsi::{Served, Target, VENDOR};
use crate::proc::Ctx;
use crate::util::{random, wide};
use crate::veracrypt::Volume;
use anyhow::{Result, bail};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY};

pub use super::service::{is_helper, remove as remove_helper, run as run_helper};

pub struct Held {
    pipe: service::Pipe,
    /// Goes away after the disk.
    _target: Served,
}

pub fn open(ctx: &Ctx, v: Volume, ask: &Ask, log: Log) -> Result<(String, Held)> {
    let mut pipe = service::connect(ctx)?;
    let (id, len, read_only) = (hex::encode(v.id), v.size, v.read_only);
    let disk = Framed::new(Arc::new(v), len, id.as_bytes(), read_only);
    let (iqn, secret) = (format!("iqn.2026-12.nl.espcrypt:{id}-{}", hex::encode(random::<4>())), hex::encode(random::<8>()));
    let serial = format!("ESPV{}", id[..16].to_uppercase());
    let target = Target { iqn: iqn.clone(), secret: secret.clone(), serial, size: disk.size(), read_only, disk: Arc::new(disk), log };
    let target = target.serve()?;
    let ask = Request::Open { port: target.port, iqn, secret, letters: ask.target.clone(), format: ask.format.clone(), label: ask.name.clone() };
    match pipe.ask(&ask)? {
        Reply::Open { letter } => Ok((letter, Held { pipe, _target: target })),
        Reply::Failed { text } => bail!("Windows could not open the vault as a drive: {text}"),
        _ => bail!("the drive service of espcrypt gave a strange answer"),
    }
}

impl Held {
    pub fn close(&mut self, _: &str, force: bool) -> Result<bool> {
        match self.pipe.ask(&Request::Close { force }) {
            Ok(Reply::Closed) => Ok(true),
            Ok(Reply::Busy) => Ok(false),
            Ok(Reply::Failed { text }) => bail!("{text}"),
            Ok(_) => bail!("the drive service of espcrypt gave a strange answer"),
            // The service is gone, and with it the drive.
            Err(e) => if force { Ok(true) } else { Err(e) },
        }
    }
}

/// Whether what is behind this name is a disk of espcrypt.
pub(super) fn ours(name: &str) -> bool {
    let name = wide(name);
    let ask = STORAGE_PROPERTY_QUERY::default();
    let mut b = [0u64; 128];
    let mut n = 0;
    // SAFETY: the sizes are those of what the pointers point to.
    let ok = unsafe {
        let h = CreateFileW(name.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut());
        if h == INVALID_HANDLE_VALUE {
            return false;
        }
        let (from, to) = ((&raw const ask).cast(), b.as_mut_ptr().cast());
        let ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, from, size_of_val(&ask) as u32, to, size_of_val(&b) as u32, &mut n, null_mut());
        CloseHandle(h);
        ok != 0
    };
    if !ok || (n as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }
    // SAFETY: Windows filled it with one of these, and it is aligned for it.
    let at = unsafe { &*b.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>() }.VendorIdOffset as usize;
    let bytes: Vec<u8> = b.iter().flat_map(|x| x.to_ne_bytes()).take(n as usize).collect();
    at != 0 && bytes.get(at..).is_some_and(|v| v.starts_with(VENDOR.as_bytes()))
}

/// Whether this letter is an open vault of espcrypt.
pub fn there(letter: &str) -> bool {
    ours(&format!(r"\\.\{}:", letter.trim_end_matches(':')))
}

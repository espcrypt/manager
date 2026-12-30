//! Shows an open vault as a drive of this computer. The system itself does all
//! the work with files: it gets a disk whose contents are decrypted as they are
//! read. Windows reads that disk through iSCSI, macOS through a local NFS
//! share and Linux through FUSE; all of that is part of those systems.
//!
//! Windows and Linux only let an administrator add a disk. A small helper with
//! those rights does that part, and never sees a password or a key.

#[cfg(target_os = "macos")]
pub mod fuse_t;
#[cfg(windows)]
mod gpt;
mod held;
#[cfg(windows)]
mod service;
#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
mod system;

pub use held::{Held, NotSaved, Open, all, find};
#[cfg(windows)]
pub use system::get_ready;
pub use system::{is_helper, remove_helper, run_helper, there};

use crate::proc::Ctx;
use crate::veracrypt::{Disk, Volume};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub type Log = Arc<dyn Fn(String) + Send + Sync>;

/// Only Windows has a part that takes time to start.
#[cfg(unix)]
pub fn get_ready() {}

/// How the drive is to be.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Ask {
    pub name: String,
    /// The folder where it comes, or the letters it can have, the best one
    /// first.
    pub target: String,
    /// The file system that it gets first; empty when it has one.
    pub format: String,
}

/// An open vault that this process holds. It is closed by force when this is
/// dropped.
pub struct Drive {
    /// The letter, or the folder.
    pub target: String,
    held: Option<system::Held>,
}

impl Drive {
    pub fn open(ctx: &Ctx, v: Volume, ask: &Ask, log: Log) -> Result<Drive> {
        let mut ask = ask.clone();
        if ask.format == "none" || file_system(&v)?.is_some() {
            // Never over something that is there already.
            ask.format.clear();
        }
        #[cfg(unix)]
        crate::util::private_folder(ask.target.as_ref())?;
        let (target, held) = system::open(ctx, v, &ask, log)?;
        Ok(Drive { target, held: Some(held) })
    }

    /// False when a program still uses it; nothing changed then.
    pub fn close(&mut self, force: bool) -> Result<bool> {
        let Some(held) = &mut self.held else { return Ok(true) };
        let closed = held.close(&self.target, force)?;
        if closed {
            self.held = None;
        }
        Ok(closed)
    }
}

impl Drop for Drive {
    fn drop(&mut self) {
        let _ = self.close(true);
    }
}

/// The file system on a disk, for as far as this knows them.
pub fn file_system(disk: &dyn Disk) -> Result<Option<&'static str>> {
    let mut b = vec![0; 0x1_0048];
    disk.read_at(&mut b, 0)?;
    let known: [(usize, &[u8], &str); 11] = [
        (3, b"EXFAT   ", "exfat"),
        (3, b"NTFS    ", "ntfs"),
        (3, b"ReFS", "refs"),
        (82, b"FAT32", "vfat"),
        (54, b"FAT", "vfat"),
        (0x438, &[0x53, 0xEF], "ext4"),
        (0x1_0040, b"_BHRfS_M", "btrfs"),
        (0, b"XFSB", "xfs"),
        (32, b"NXSB", "apfs"),
        (0x400, b"H+", "hfs"),
        (0x400, b"HX", "hfs"),
    ];
    Ok(known.iter().find(|(at, mark, _)| b[*at..].starts_with(mark)).map(|(_, _, name)| *name))
}

/// Calls f until it says true, this many times more after the first one.
#[cfg(unix)]
fn retry(more: usize, mut f: impl FnMut() -> Result<bool>) -> Result<bool> {
    for _ in 0..more {
        if f()? {
            return Ok(true);
        }
        crate::util::sleep_ms(300);
    }
    f()
}

/// Whether something is mounted on this folder. When the system does not answer
/// it says yes: the drive is there, but slow.
#[cfg(unix)]
pub fn is_mount_point(dir: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if dir.is_empty() {
        return false;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = std::path::PathBuf::from(dir);
    std::thread::spawn(move || {
        let dev = |p: &std::path::Path| std::fs::metadata(p).ok().map(|m| m.dev());
        let (a, b) = (dev(&dir), dir.parent().and_then(dev));
        tx.send(a.is_some() && b.is_some() && a != b)
    });
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(true)
}

/// Takes away what an espcrypt that was stopped by force left behind.
pub fn clean_up() {
    #[cfg(unix)]
    for dir in crate::util::files_like(&std::env::temp_dir(), PREFIX, "") {
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let pid = name[PREFIX.len()..].split('-').next().and_then(|p| p.parse().ok()).unwrap_or(0);
        if !crate::util::process_alive(pid) {
            system::drop_folder(&dir);
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The name of the folder tells the process that made it.
#[cfg(unix)]
const PREFIX: &str = "espcrypt-disk-";

#[cfg(unix)]
fn folder() -> Result<std::path::PathBuf> {
    Ok(crate::util::temp_folder(&format!("{PREFIX}{}-", std::process::id()))?.keep())
}

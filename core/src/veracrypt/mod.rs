//! VeraCrypt vaults, without VeraCrypt: reading and writing them, and making
//! new ones. They stay ordinary VeraCrypt files, which that program opens too.

mod exfat;
mod fresh;
mod header;
mod kdf;
mod rules;
mod volume;

pub use espcrypt_ciphers::{ENCRYPTIONS, HASHES};
pub use fresh::Fresh;
pub use rules::{Doubt, allowed, doubt, usual_pim};
pub use header::{BadHeader, Disk, Header, ROOM, Secret, bad_header};
#[cfg(windows)]
pub use kdf::crc;
pub use volume::{Volume, create, fill_in, room};

use std::path::PathBuf;

/// The file systems a new vault can have on this computer. The first one opens
/// everywhere.
#[cfg(windows)]
pub const FILESYSTEMS: &[&str] = &["exFAT", "NTFS", "FAT", "ReFS", "none"];
#[cfg(target_os = "macos")]
pub const FILESYSTEMS: &[&str] = &["exFAT", "APFS", "MacOsExt", "FAT", "none"];
#[cfg(target_os = "linux")]
pub const FILESYSTEMS: &[&str] = &["exFAT", "Ext4", "FAT", "NTFS", "none"];

#[derive(Clone, Default)]
pub struct CreateOptions {
    pub path: PathBuf,
    /// Shown with the drive, when the file system is made here.
    pub name: String,
    /// Of the whole file.
    pub size: u64,
    pub secret: Secret,
    pub encryption: String,
    pub hash: String,
    pub filesystem: String,
    /// Writes noise over everything. Otherwise what is empty may take no room,
    /// and it shows how much is in use.
    pub fill: bool,
}

/// Lets a file leave out what was never written.
#[cfg(windows)]
fn leave_out_empty(f: &std::fs::File) -> anyhow::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    let mut n = 0;
    // SAFETY: the file is open, and nothing is passed along.
    if unsafe { DeviceIoControl(f.as_raw_handle(), FSCTL_SET_SPARSE, null(), 0, null_mut(), 0, &mut n, null_mut()) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

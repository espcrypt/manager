//! What the system says about drives.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub use sys::*;

fn known(kind: &str) -> Result<String> {
    Ok(match kind {
        "NTFS" | "ReFS" | "exFAT" => kind,
        "exfat" => "exFAT",
        "apfs" => "APFS",
        "hfs" => "MacOsExt",
        "ext4" => "Ext4",
        "msdos" | "FAT" | "FAT32" => "FAT",
        "" => bail!("a vault with this file system cannot be made larger"),
        k => bail!("a vault with the file system {k:?} cannot be made larger"),
    }
    .into())
}

/// "E:" alone is the folder a program was last in on that drive.
pub fn drive_root(mount: &str) -> PathBuf {
    if mount.ends_with(':') { format!("{mount}\\").into() } else { mount.into() }
}

#[cfg(windows)]
mod sys {
    use super::*;
    use crate::util::wide;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Registry::*;

    /// How many bytes this user can still write in dir.
    pub fn free_space(dir: &Path) -> Option<i64> {
        let mut free = 0;
        let ok = unsafe { GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut free, null_mut(), null_mut()) };
        (ok != 0).then_some(free as i64)
    }

    /// How much of a file that is being made has been written. VeraCrypt gives
    /// the file its full size at once and Windows then fills it with zeros, so
    /// the size says nothing; this asks up to where there is data.
    pub fn written(path: &Path) -> Option<i64> {
        const QUERY_FILE_REGIONS: u32 = 0x9_0284;
        const VALID_CACHED: u32 = 1;
        #[repr(C)]
        #[derive(Default)]
        struct Region {
            offset: i64,
            length: i64,
            usage: u32,
            reserved: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct Answer {
            flags: u32,
            total: u32,
            count: u32,
            reserved: u32,
            first: Region,
        }
        let ask = Region { length: 1 << 62, usage: VALID_CACHED, ..Default::default() };
        let (mut out, mut n) = (Answer::default(), 0);
        unsafe {
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            let h = CreateFileW(wide(path).as_ptr(), FILE_READ_ATTRIBUTES, share, null(), OPEN_EXISTING, 0, null_mut());
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let (a, b) = (size_of::<Region>() as u32, size_of::<Answer>() as u32);
            let ok = DeviceIoControl(h, QUERY_FILE_REGIONS, (&raw const ask).cast(), a, (&raw mut out).cast(), b, &mut n, null_mut());
            // Not every file system can tell.
            let fine = ok != 0 || GetLastError() == ERROR_MORE_DATA;
            CloseHandle(h);
            if !fine {
                return None;
            }
        }
        let there = out.count > 0 && out.first.offset == 0 && out.first.usage & VALID_CACHED != 0;
        Some(if there { out.first.length } else { 0 })
    }

    fn volume(root: &[u16]) -> Option<(String, u32)> {
        let (mut name, mut flags) = ([0u16; 64], 0);
        let ok = unsafe {
            GetVolumeInformationW(root.as_ptr(), null_mut(), 0, null_mut(), null_mut(), &mut flags, name.as_mut_ptr(), name.len() as u32)
        };
        let name = String::from_utf16_lossy(name.split(|c| *c == 0).next().unwrap_or(&[]));
        (ok != 0).then_some((name, flags))
    }

    /// Whether files in dir can leave out what is empty.
    pub fn can_sparse(dir: &Path) -> bool {
        const SUPPORTS_SPARSE: u32 = 0x40;
        let mut root = [0u16; 260];
        let ok = unsafe { GetVolumePathNameW(wide(dir).as_ptr(), root.as_mut_ptr(), root.len() as u32) };
        ok != 0 && volume(&root).is_some_and(|(_, f)| f & SUPPORTS_SPARSE != 0)
    }

    /// The file system of a drive the way VeraCrypt calls it.
    pub fn filesystem_of(mount: &str) -> Result<String> {
        let v = volume(&wide(drive_root(mount)));
        known(&v.ok_or_else(std::io::Error::last_os_error)?.0)
    }

    /// The letters Windows has assigned (disks, USB sticks, network drives, also
    /// when offline) and those of network drives that are not connected yet.
    fn used_letters() -> u32 {
        let mut used = unsafe { GetLogicalDrives() };
        let mut key = null_mut();
        unsafe {
            if RegOpenKeyExW(HKEY_CURRENT_USER, wide("Network").as_ptr(), 0, KEY_READ, &mut key) == 0 {
                for i in 0.. {
                    let (mut name, mut n) = ([0u16; 256], 256);
                    if RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut n, null(), null_mut(), null_mut(), null_mut()) != 0 {
                        break;
                    }
                    let c = (name[0] as u8).to_ascii_uppercase();
                    if n == 1 && c.is_ascii_uppercase() {
                        used |= 1 << (c - b'A');
                    }
                }
                RegCloseKey(key);
            }
        }
        used
    }

    /// The free letters, the last one first. Looking at the path alone is not
    /// enough: a network drive that is offline does not answer but still owns its
    /// letter, and VeraCrypt then says that the password is wrong.
    pub fn free_drive_letters() -> Vec<String> {
        let used = used_letters();
        let free = |c: &char| used >> (*c as u32 - 'A' as u32) & 1 == 0 && !Path::new(&format!("{c}:\\")).exists();
        ('D'..='Z').rev().filter(free).map(String::from).collect()
    }
}

#[cfg(unix)]
mod sys {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    fn stat(dir: &Path) -> Option<libc::statfs> {
        let p = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut st = unsafe { std::mem::zeroed() };
        (unsafe { libc::statfs(p.as_ptr(), &mut st) } == 0).then_some(st)
    }

    /// How many bytes this user can still write in dir.
    pub fn free_space(dir: &Path) -> Option<i64> {
        stat(dir).map(|s| s.f_bavail as i64 * s.f_bsize as i64)
    }

    pub fn written(path: &Path) -> Option<i64> {
        std::fs::metadata(path).ok().map(|m| m.len() as i64)
    }

    pub fn can_sparse(_: &Path) -> bool {
        false
    }

    /// The file system of a drive the way VeraCrypt calls it.
    pub fn filesystem_of(mount: &str) -> Result<String> {
        let s = stat(Path::new(mount)).ok_or_else(std::io::Error::last_os_error)?;
        #[cfg(target_os = "macos")]
        let kind = s.f_fstypename.iter().take_while(|c| **c != 0).map(|c| *c as u8 as char).collect::<String>();
        #[cfg(not(target_os = "macos"))]
        let kind = match s.f_type as u32 {
            0xEF53 => "ext4",
            0x2011_BAB0 => "exFAT",
            0x4D44 => "msdos",
            0x7366_746E | 0x5346_544E | 0x6573_5546 => "NTFS", // ntfs3, ntfs, ntfs-3g
            _ => "",
        };
        known(&kind)
    }

    pub fn free_drive_letters() -> Vec<String> {
        Vec::new()
    }
}

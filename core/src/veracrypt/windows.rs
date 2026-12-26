use super::MountedVolume;
use crate::util::wide;
use std::collections::BTreeMap;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, QueryDosDeviceW};
use windows_sys::Win32::System::IO::DeviceIoControl;

fn device_of(letter: &str) -> String {
    let mut buf = [0u16; 1024];
    let name = wide(format!("{}:", letter.trim_end_matches(':')));
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return String::new();
    }
    String::from_utf16_lossy(buf.split(|c| *c == 0).next().unwrap_or(&[]))
}

pub fn has_drive(letter: &str) -> bool {
    device_of(letter).to_lowercase().contains("veracrypt")
}

/// Characters for each letter in the answer of the driver.
const MOUNTED_PATH: usize = 260;

/// Asks the VeraCrypt driver which file is open at which letter. None when it
/// does not say.
fn drives() -> Option<BTreeMap<String, String>> {
    const GET_MOUNTED_VOLUMES: u32 = 0x22_2018;
    let mut buf = vec![0u8; 1 << 16];
    let mut n = 0;
    let ok = unsafe {
        let h = CreateFileW(wide(r"\\.\VeraCrypt").as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut());
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let size = buf.len() as u32;
        let ok = DeviceIoControl(h, GET_MOUNTED_VOLUMES, buf.as_ptr().cast(), size, buf.as_mut_ptr().cast(), size, &mut n, null_mut());
        CloseHandle(h);
        ok != 0
    };
    if !ok || (n as usize) < 4 + 26 * MOUNTED_PATH * 2 {
        return None;
    }
    let mask = u32::from_le_bytes(buf[..4].try_into().ok()?);
    let mut out = BTreeMap::new();
    for (i, part) in buf[4..].chunks(MOUNTED_PATH * 2).take(26).enumerate() {
        if mask >> i & 1 == 0 {
            continue;
        }
        let u: Vec<u16> = part.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
        let path = String::from_utf16_lossy(&u);
        let path = path.strip_prefix(r"\??\").unwrap_or(&path);
        let path = path.strip_prefix(r"UNC\").map_or_else(|| path.to_string(), |rest| format!(r"\\{rest}"));
        out.insert(char::from(b'A' + i as u8).to_string(), path);
    }
    Some(out)
}

fn same_file(a: &str, b: &str) -> bool {
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>().to_lowercase();
    let n = a.chars().count();
    if a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase() || n >= MOUNTED_PATH - 8 && cut(b, n) == a.to_lowercase() {
        return true;
    }
    // The disk of a server vault has more than one name.
    if a.starts_with(r"\Device\") && b.starts_with(r"\Device\") {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

pub fn drive_of(path: &str, letter: &str) -> Option<String> {
    let letter = letter.trim_end_matches(':').to_uppercase();
    let Some(files) = drives() else {
        return (!letter.is_empty() && has_drive(&letter)).then_some(letter);
    };
    if files.get(&letter).is_some_and(|f| same_file(f, path)) {
        return Some(letter);
    }
    files.into_iter().find(|(l, f)| f.to_lowercase() == path.to_lowercase() && has_drive(l)).map(|(l, _)| l)
}

pub fn mounted() -> Vec<MountedVolume> {
    let letter = |c: char| {
        let device = device_of(&c.to_string());
        let there = device.to_lowercase().contains("veracrypt") && std::path::Path::new(&format!(r"{c}:\")).exists();
        there.then(|| MountedVolume { slot: c.into(), target: format!("{c}:"), device, ..Default::default() })
    };
    ('A'..='Z').filter_map(letter).collect()
}

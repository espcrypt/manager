use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn b64(b: impl AsRef<[u8]>) -> String {
    STANDARD.encode(b)
}

pub fn b64_raw(b: impl AsRef<[u8]>) -> String {
    STANDARD_NO_PAD.encode(b)
}

pub fn b64_url(b: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Go also skips line ends in base64; so do the files made by it.
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    let s: String = s.chars().filter(|c| *c != '\n' && *c != '\r').collect();
    STANDARD.decode(s).map_err(|_| anyhow!("illegal base64 data"))
}

pub fn unb64_url(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| anyhow!("illegal base64 data"))
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    fill_random(&mut b);
    b
}

pub fn fill_random(b: &mut [u8]) {
    getrandom::fill(b).expect("the system gives no random numbers");
}

pub fn unix_now() -> i64 {
    unix(SystemTime::now())
}

pub fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn from_unix(s: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(s.max(0) as u64)
}

pub fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Without a trailing or leading null: Go leaves a field alone when the JSON
/// says null, serde calls that a mistake.
pub fn drop_nulls(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            m.retain(|_, v| !v.is_null());
            m.values_mut().for_each(drop_nulls);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(drop_nulls),
        _ => {}
    }
}

pub fn from_json<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    let mut v: serde_json::Value = serde_json::from_slice(b)?;
    drop_nulls(&mut v);
    Ok(serde_json::from_value(v)?)
}

pub fn zero(v: &i64) -> bool {
    *v == 0
}

pub fn no(v: &bool) -> bool {
    !v
}

/// A link to a folder: a symbolic link, or a junction on Windows.
pub fn is_link(p: &std::path::Path) -> bool {
    let Ok(m) = std::fs::symlink_metadata(p) else { return false };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    m.file_type().is_symlink()
}

pub fn link_folder(to: &std::path::Path, at: &std::path::Path) {
    #[cfg(windows)]
    {
        // A junction needs no rights, a symbolic link does.
        use std::os::windows::process::CommandExt;
        let line = format!("/d /c mklink /J \"{}\" \"{}\"", at.display(), to.display());
        if hidden("cmd.exe").raw_arg(line).status().is_ok_and(|s| s.success()) {
            hide_file(at);
        }
    }
    #[cfg(not(windows))]
    let _ = std::os::unix::fs::symlink(to, at);
}

#[cfg(windows)]
pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Files that start with a dot are hidden elsewhere by themselves.
pub fn hide_file(path: &std::path::Path) {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(wide(path).as_ptr(), 2);
    }
    #[cfg(not(windows))]
    let _ = path;
}

/// A program that shows no console window on Windows.
pub fn hidden(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c
}

/// How many seconds the local time is ahead of UTC at a moment.
pub fn local_offset(at: i64) -> Option<i32> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
        use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime};
        let ticks = (at + 11_644_473_600) as u64 * 10_000_000;
        let ft = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
        let (mut utc, mut here) = (unsafe { std::mem::zeroed::<SYSTEMTIME>() }, unsafe { std::mem::zeroed::<SYSTEMTIME>() });
        let mut out = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let ok = unsafe {
            FileTimeToSystemTime(&ft, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut here) != 0
                && SystemTimeToFileTime(&here, &mut out) != 0
        };
        let local = u64::from(out.dwHighDateTime) << 32 | u64::from(out.dwLowDateTime);
        ok.then(|| ((local as i64 - ticks as i64) / 10_000_000) as i32)
    }
    #[cfg(unix)]
    {
        let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
        let t = at as libc::time_t;
        (!unsafe { libc::localtime_r(&t, &mut tm) }.is_null()).then_some(tm.tm_gmtoff as i32)
    }
}

/// Writes a file at once: a power cut leaves the old one or the new one.
pub fn write_file(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", hex::encode(random::<4>())));
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let done = (|| {
        let mut f = open.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(done?)
}

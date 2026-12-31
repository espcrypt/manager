use anyhow::{Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use std::time::{SystemTime, UNIX_EPOCH};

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

#[cfg(not(target_arch = "wasm32"))]
pub fn unix_now() -> i64 {
    unix(SystemTime::now())
}

#[cfg(target_arch = "wasm32")]
pub fn unix_now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

pub fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// How many seconds the local time is ahead of UTC at a moment.
pub fn local_offset(at: i64) -> Option<i32> {
    #[cfg(target_arch = "wasm32")]
    {
        let there = js_sys::Date::new(&js_sys::wasm_bindgen::JsValue::from_f64(at as f64 * 1000.0));
        Some(there.get_timezone_offset() as i32 * -60)
    }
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
        let t = at.try_into().ok()?;
        (!unsafe { libc::localtime_r(&t, &mut tm) }.is_null()).then_some(tm.tm_gmtoff as i32)
    }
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

/// The last part of a path.
pub fn base(p: &str) -> &str {
    let p = p.trim_end_matches(std::path::is_separator);
    p.rsplit(std::path::is_separator).next().unwrap_or(p)
}

/// The end of a file name from its last dot on, or nothing.
pub fn ext(p: &str) -> &str {
    let b = base(p);
    b.rfind('.').map_or("", |i| &b[i..])
}

/// A file name without its ext.
pub fn stem(p: &str) -> &str {
    let b = base(p);
    &b[..b.len() - ext(b).len()]
}

/// Writes a number of bytes in the unit that fits it best.
pub fn size_text(n: i64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    for unit in ["KB", "MB", "GB", "TB", "PB", "EB"] {
        v /= 1024.0;
        if v < 1023.995 || unit == "EB" {
            return format!("{v:.2} {unit}");
        }
    }
    unreachable!()
}

/// At most n bytes of a text, without cutting a character in two.
pub fn cut(s: &str, n: usize) -> &str {
    &s[..s.floor_char_boundary(n)]
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Reads Base32 without padding, in capitals.
pub fn unb32(s: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let (mut n, mut bits) = (0u32, 0);
    for c in s.bytes() {
        n = n << 5 | BASE32.iter().position(|b| *b == c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
            n &= (1 << bits) - 1;
        }
    }
    // Only as many letters as a whole number of bytes needs.
    (bits < 5 && n == 0).then_some(out)
}

pub fn b32(b: &[u8]) -> String {
    let (mut out, mut n, mut bits) = (String::new(), 0u32, 0);
    for x in b {
        n = n << 8 | u32::from(*x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[(n >> bits) as usize & 31].into());
        }
    }
    if bits > 0 {
        out.push(BASE32[(n << (5 - bits)) as usize & 31].into());
    }
    out
}

/// A name that can be a file on this computer.
pub fn safe_file_name(name: &str) -> String {
    safe_name_on(name, cfg!(windows))
}

pub fn safe_name_on(name: &str, windows: bool) -> String {
    let bad = |c: char| c < ' ' || c == '/' || windows && "\\<>:\"|?*".contains(c);
    let mut out: String = name.chars().map(|c| if bad(c) { '_' } else { c }).collect();
    if windows {
        out.truncate(out.trim_end_matches(['.', ' ']).len());
        let first = out.split('.').next().unwrap_or("").trim().to_uppercase();
        let numbered = first.len() == 4 && (first.starts_with("COM") || first.starts_with("LPT")) && first.as_bytes()[3].is_ascii_digit();
        if numbered || ["CON", "PRN", "AUX", "NUL"].contains(&first.as_str()) {
            out.insert(0, '_');
        }
    }
    if matches!(out.as_str(), "" | "." | "..") { "_".into() } else { out }
}

#[cfg(any(windows, unix))]
pub fn read_exact_at(f: &std::fs::File, mut b: &mut [u8], mut at: u64) -> std::io::Result<()> {
    while !b.is_empty() {
        let n = read_at(f, b, at)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        b = &mut b[n..];
        at += n as u64;
    }
    Ok(())
}

#[cfg(any(windows, unix))]
pub fn read_at(f: &std::fs::File, b: &mut [u8], at: u64) -> std::io::Result<usize> {
    #[cfg(windows)]
    return std::os::windows::fs::FileExt::seek_read(f, b, at);
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_at(f, b, at)
}

#[cfg(any(windows, unix))]
pub fn write_all_at(f: &std::fs::File, mut b: &[u8], mut at: u64) -> std::io::Result<()> {
    while !b.is_empty() {
        #[cfg(windows)]
        let n = std::os::windows::fs::FileExt::seek_write(f, b, at)?;
        #[cfg(unix)]
        let n = std::os::unix::fs::FileExt::write_at(f, b, at)?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        b = &b[n..];
        at += n as u64;
    }
    Ok(())
}

/// Bytes in JSON as Base64, as Go writes them.
pub mod base64_text {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::b64(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        super::unb64(&String::deserialize(d)?).map_err(D::Error::custom)
    }
}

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

/// How this computer is called in its network; empty when it does not say.
pub fn computer_name() -> String {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW};
        let mut b = [0u16; 256];
        let mut n = b.len() as u32;
        let ok = unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, b.as_mut_ptr(), &mut n) } != 0;
        if ok { String::from_utf16_lossy(&b[..n as usize]) } else { String::new() }
    }
    #[cfg(unix)]
    {
        let mut b = [0u8; 256];
        let ok = unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len() - 1) } == 0;
        if ok { String::from_utf8_lossy(b.split(|c| *c == 0).next().unwrap_or_default()).into() } else { String::new() }
    }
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

/// Where a program is of which only the name is given. Without this Windows
/// first looks next to espcrypt, where a download can have put another one.
#[cfg(windows)]
fn own_tool(name: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    let file = std::path::Path::new(name);
    if file.components().count() != 1 {
        return None;
    }
    let file = if file.extension().is_some() { file.to_path_buf() } else { file.with_extension("exe") };
    let root = std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), std::path::PathBuf::from);
    let of_windows = [r"System32", r"System32\WindowsPowerShell\v1.0", ""].map(|d| root.join(d).join(&file));
    of_windows.into_iter().find(|p| p.is_file()).or_else(|| crate::proc::find(&name.to_string_lossy()))
}

/// Keeps keys out of the page file and out of what is saved when a program
/// crashes, as far as the system allows that.
pub fn keep_in_memory<T>(x: &[T]) {
    let (at, len) = (x.as_ptr().cast::<u8>(), size_of_val(x));
    if len == 0 {
        return;
    }
    // SAFETY: the memory is that of x; nothing in it changes.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Memory::VirtualLock(at.cast(), len);
        // Reports about a crash go without the memory that a program asked for.
        use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
        WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
    }
    #[cfg(unix)]
    unsafe {
        libc::mlock(at.cast(), len);
        #[cfg(target_os = "linux")]
        {
            // It takes whole pages.
            let page = libc::sysconf(libc::_SC_PAGESIZE).max(1) as usize;
            let first = at as usize / page * page;
            libc::madvise(first as *mut _, at as usize + len - first, libc::MADV_DONTDUMP);
        }
    }
}

/// A program that shows no console window on Windows.
pub fn hidden(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    #[cfg(windows)]
    let program = own_tool(program.as_ref()).unwrap_or_else(|| program.as_ref().into());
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
        let t = at.try_into().ok()?;
        (!unsafe { libc::localtime_r(&t, &mut tm) }.is_null()).then_some(tm.tm_gmtoff as i32)
    }
}

/// Makes a folder that only this user can read.
pub fn private_folder(p: &std::path::Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.recursive(true).create(p)
}

/// A temporary folder that only this user can read.
pub fn temp_folder(prefix: &str) -> std::io::Result<tempfile::TempDir> {
    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    b.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    b.prefix(prefix).tempdir()
}

/// Writes a file at once: a power cut leaves the old one or the new one. The
/// folder is made when it is not there.
pub fn write_file(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", hex::encode(random::<4>())));
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let done = (|| {
        let mut f = open.open(&tmp).or_else(|e| match path.parent() {
            Some(folder) if e.kind() == std::io::ErrorKind::NotFound => {
                private_folder(folder)?;
                open.open(&tmp)
            }
            _ => Err(e),
        })?;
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

/// A path without links in it, as people write it.
pub fn real_path(p: &std::path::Path) -> std::path::PathBuf {
    let Ok(r) = std::fs::canonicalize(p) else { return p.to_path_buf() };
    #[cfg(windows)]
    {
        let s = r.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}").into();
        }
        if let Some(plain) = s.strip_prefix(r"\\?\") {
            return plain.into();
        }
    }
    r
}

/// Ends a connection, also for a thread that is waiting for its data: on
/// Windows shutdown alone does not wake that one.
pub fn end_now(c: &std::net::TcpStream) -> std::io::Result<()> {
    let r = c.shutdown(std::net::Shutdown::Both);
    #[cfg(windows)]
    // SAFETY: the socket is open as long as c is.
    unsafe {
        use std::os::windows::io::AsRawSocket;
        windows_sys::Win32::System::IO::CancelIoEx(c.as_raw_socket() as _, std::ptr::null());
    }
    r
}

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

pub fn read_at(f: &std::fs::File, b: &mut [u8], at: u64) -> std::io::Result<usize> {
    #[cfg(windows)]
    return std::os::windows::fs::FileExt::seek_read(f, b, at);
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_at(f, b, at)
}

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

/// Writes a path in one way, so that the same path is the same text.
pub fn clean_path(p: &str) -> String {
    let sep = std::path::MAIN_SEPARATOR;
    let p = if cfg!(windows) { p.replace('/', "\\") } else { p.to_string() };
    let mut at = 0;
    if cfg!(windows) {
        if p.as_bytes().get(1) == Some(&b':') {
            at = 2;
        } else if p.starts_with(r"\\") {
            // \\server\share
            at = p.char_indices().skip(2).filter(|(_, c)| *c == '\\').nth(1).map_or(p.len(), |(i, _)| i);
        }
    }
    let (volume, rest) = p.split_at(at);
    let rooted = rest.starts_with(sep);
    let mut parts: Vec<&str> = Vec::new();
    for c in rest.split(sep) {
        match c {
            "" | "." => {}
            ".." if parts.last().is_some_and(|l| *l != "..") => drop(parts.pop()),
            ".." if rooted => {}
            c => parts.push(c),
        }
    }
    let root = if rooted { sep.to_string() } else { String::new() };
    match parts.join(&sep.to_string()) {
        s if s.is_empty() && !rooted && at < 3 => format!("{volume}."),
        s => format!("{volume}{root}{s}"),
    }
}

pub fn same_path(a: &str, b: &str) -> bool {
    clean_path(a) == clean_path(b)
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

/// The SHA-256 of a file, in hex.
pub fn sha256_file(path: &std::path::Path) -> Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let (mut f, mut h, mut buf) = (std::fs::File::open(path)?, sha2::Sha256::new(), vec![0; 1 << 20]);
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(hex::encode(h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// The files in a folder whose name starts and ends like this, by name.
pub fn files_like(dir: &std::path::Path, start: &str, end: &str) -> Vec<std::path::PathBuf> {
    let fits = |n: &str| n.len() >= start.len() + end.len() && n.starts_with(start) && n.ends_with(end);
    let list = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut out: Vec<_> = list.filter(|e| fits(&e.file_name().to_string_lossy())).map(|e| e.path()).collect();
    out.sort();
    out
}

/// An older file goes last.
pub fn newest_first(files: &mut Vec<std::path::PathBuf>) {
    files.sort_by_key(|f| std::cmp::Reverse(std::fs::metadata(f).and_then(|m| m.modified()).ok()));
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

/// Sets when a file or folder was changed, when that works.
pub fn set_modified(path: &std::path::Path, at: i64) {
    let mut open = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // To change its times only, and also of a folder.
        open.access_mode(0x100).custom_flags(0x0200_0000);
    }
    #[cfg(unix)]
    open.read(true);
    let times = std::fs::FileTimes::new().set_modified(from_unix(at)).set_accessed(SystemTime::now());
    let _ = open.open(path).and_then(|f| f.set_times(times));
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

/// Whether a program with this id runs.
pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        CloseHandle(h);
        ok && code == STILL_ACTIVE as u32
    }
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as i32, 0) == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

//! VeraCrypt itself: finding, installing and running it.

mod header;
mod install;
#[cfg(target_os = "macos")]
mod leftovers;
#[cfg(windows)]
mod windows;

pub use header::*;
pub use install::install;

use crate::linuxsys;
use crate::proc::{self, Ctx};
use crate::util::real_path;
use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default)]
pub struct Info {
    pub installed: bool,
    pub path: String,
    pub format_path: String,
    pub version: String,
    /// What a Mac opens vaults through: "fuse-t" or "macfuse".
    pub fuse: String,
    pub broken: bool,
    pub broken_reason: String,
    /// This version leaves closed vaults within reach, see leftovers.
    pub outdated: bool,
    pub can_create_pim: bool,
    pub hashes: &'static [&'static str],
    pub filesystems: &'static [&'static str],
}

pub const ENCRYPTIONS: [&str; 15] = [
    "AES",
    "Serpent",
    "Twofish",
    "Camellia",
    "Kuznyechik",
    "AES(Twofish)",
    "AES(Twofish(Serpent))",
    "Camellia(Kuznyechik)",
    "Camellia(Serpent)",
    "Kuznyechik(AES)",
    "Kuznyechik(Serpent(Camellia))",
    "Kuznyechik(Twofish)",
    "Serpent(AES)",
    "Serpent(Twofish(AES))",
    "Twofish(Serpent)",
];

struct Detected {
    key: Option<String>,
    info: Info,
    crashed: bool,
}

static DETECTED: Mutex<Option<Detected>> = Mutex::new(None);

pub fn forget_detected() {
    *DETECTED.lock() = None;
}

pub fn detect() -> Info {
    let mut info = locate();
    let key = info.installed.then(|| fs::metadata(&info.path).ok()).flatten().map(|m| format!("{}|{}|{:?}", info.path, m.len(), m.modified().ok()));
    let mut d = DETECTED.lock();
    if let Some(d) = d.as_ref()
        && d.key == key
    {
        return d.info.clone();
    }
    let mut crashed = false;
    if info.installed && cfg!(not(windows)) {
        crashed = look_at(&mut info);
    }
    *d = Some(Detected { key, info: info.clone(), crashed });
    info
}

/// Asks the version. True when VeraCrypt cannot start here.
fn look_at(info: &mut Info) -> bool {
    let broken = |info: &mut Info, why: &str| {
        (info.installed, info.broken, info.broken_reason) = (false, true, why.into());
        true
    };
    let removed = "VeraCrypt can't start because macFUSE was removed";
    if cfg!(target_os = "macos") {
        let b = fs::read(&info.path).unwrap_or_default();
        let has = |s: &str| memchr::memmem::find(&b, s.as_bytes()).is_some();
        info.fuse = if has("fuse-t") { "fuse-t" } else if has("libfuse") { "macfuse" } else { "" }.into();
        if info.fuse == "macfuse" && !Path::new("/usr/local/lib/libfuse.2.dylib").exists() {
            return broken(info, removed);
        }
    }
    let Ok(o) = proc::run(&Ctx::new(), command(&info.path).args(["--text", "--version"]), None) else { return false };
    if o.ok() {
        info.version = o.out.lines().filter_map(|l| l.trim().strip_prefix("VeraCrypt ")).next_back().unwrap_or("").into();
    } else if cfg!(target_os = "macos") && o.crashed() {
        return broken(info, if o.err.contains("libfuse") { removed } else { "VeraCrypt is installed but cannot start" });
    }
    #[cfg(target_os = "macos")]
    if info.fuse == "fuse-t" {
        // Before FUSE-T 1.2.7 a share takes one connection, and macOS makes more.
        info.outdated = older(&info.version, "1.26.30") || older(&leftovers::fuse_t_version(), "1.2.7");
    }
    false
}

const HASHES: &[&str] = &["sha512", "sha256", "whirlpool", "blake2s", "streebog", "argon2"];

fn locate() -> Info {
    let mut info = Info { hashes: HASHES, can_create_pim: !cfg!(windows), ..Default::default() };
    if cfg!(windows) {
        info.filesystems = &["NTFS", "exFAT", "FAT", "ReFS", "none"];
        let mut bases: Vec<PathBuf> = ["ProgramFiles", "ProgramW6432"].iter().filter_map(std::env::var_os).map(Into::into).collect();
        bases.push(r"C:\Program Files".into());
        if let Some(dir) = bases.iter().map(|b| b.join("VeraCrypt")).find(|d| d.join("VeraCrypt.exe").exists()) {
            info.installed = true;
            info.path = dir.join("VeraCrypt.exe").to_string_lossy().into();
            info.format_path = dir.join("VeraCrypt Format.exe").to_string_lossy().into();
        }
        return info;
    }
    let places: Vec<PathBuf> = if cfg!(target_os = "macos") {
        info.filesystems = &["exFAT", "APFS", "MacOsExt", "FAT", "none"];
        let app = "Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt";
        vec![dirs::home_dir().unwrap_or_default().join(app), Path::new("/").join(app)]
    } else {
        info.filesystems = &["exFAT", "Ext4", "FAT", "NTFS", "none"];
        ["/usr/bin/veracrypt", "/usr/local/bin/veracrypt", "/opt/veracrypt/bin/veracrypt"].map(Into::into).into()
    };
    let found: Vec<&PathBuf> = places.iter().filter(|p| p.exists()).collect();
    let fuse_t = |p: &PathBuf| found.len() > 1 && fs::read(p).is_ok_and(|b| memchr::memmem::find(&b, b"fuse-t").is_some());
    if let Some(p) = found.iter().find(|p| fuse_t(p)).or(found.first()) {
        info.installed = true;
        info.path = p.to_string_lossy().into();
        info.format_path = info.path.clone();
    }
    info
}

/// Keyfiles for as long as VeraCrypt reads them. Overwritten and gone after.
#[derive(Default)]
pub struct TempKeyfiles {
    dir: Option<tempfile::TempDir>,
    pub paths: Vec<PathBuf>,
}

impl TempKeyfiles {
    pub fn new(contents: &[Zeroizing<Vec<u8>>]) -> Result<TempKeyfiles> {
        if contents.is_empty() {
            return Ok(TempKeyfiles::default());
        }
        let dir = tempfile::Builder::new().prefix("phm-kf-").tempdir()?;
        let mut out = TempKeyfiles { paths: Vec::new(), dir: Some(dir) };
        for (i, c) in contents.iter().enumerate() {
            let p = out.dir.as_ref().expect("just made").path().join(format!("keyfile{}.bin", i + 1));
            out.paths.push(p.clone());
            fs::write(p, &**c)?;
        }
        Ok(out)
    }
}

impl Drop for TempKeyfiles {
    fn drop(&mut self) {
        for p in &self.paths {
            if let Ok(m) = fs::metadata(p) {
                let mut junk = vec![0; m.len() as usize];
                crate::util::fill_random(&mut junk);
                let _ = fs::write(p, junk);
            }
        }
    }
}

fn joined(paths: &[PathBuf]) -> String {
    paths.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>().join(",")
}

#[derive(Clone, Default)]
pub struct CreateOptions {
    pub path: String,
    pub size: String,
    pub password: Zeroizing<String>,
    pub pim: i64,
    pub encryption: String,
    pub hash: String,
    pub filesystem: String,
    pub quick: bool,
    /// What is empty takes no room (Windows).
    pub dynamic: bool,
    pub keyfiles: Vec<PathBuf>,
}

#[derive(Clone, Default)]
pub struct MountOptions {
    pub path: String,
    pub target: String,
    pub password: Zeroizing<String>,
    pub pim: i64,
    pub hash: String,
    pub read_only: bool,
    pub keyfiles: Vec<PathBuf>,
}

pub struct ChangeOptions<'a> {
    pub path: &'a str,
    pub old_password: &'a str,
    pub new_password: &'a str,
    pub pim: i64,
    pub old_keyfiles: &'a [PathBuf],
    pub new_keyfiles: &'a [PathBuf],
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MountedVolume {
    pub slot: String,
    pub path: String,
    pub device: String,
    pub target: String,
    pub size: String,
    pub encryption: String,
    pub read_only: bool,
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut c = crate::util::hidden(program);
    #[cfg(unix)]
    {
        // A session of its own. On macOS the process that serves a FUSE-T mount
        // is a child VeraCrypt leaves running; in the terminal's session it
        // would end with the terminal.
        use std::os::unix::process::CommandExt;
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        if cfg!(target_os = "macos") {
            c.env("OBJC_DISABLE_INITIALIZE_FORK_SAFETY", "YES");
        }
    }
    c
}

fn noise(line: &str) -> bool {
    line.contains("forking a threaded process is unsafe")
        || line.contains("OBJC_DISABLE_INITIALIZE_FORK_SAFETY")
        || line.contains("may have been in progress in another thread when fork()")
        || line.trim().is_empty()
}

fn run(ctx: &Ctx, program: &str, stdin: Option<&[u8]>, args: &[String]) -> Result<String> {
    let vc = program.contains("VeraCrypt");
    if vc && DETECTED.lock().as_ref().is_some_and(|d| d.crashed) {
        bail!("VeraCrypt cannot start on this computer; repair it on the Vaults page");
    }
    let mut o = proc::run(ctx, command(program).args(args), stdin)?;
    if o.ok() {
        return Ok(o.out.trim().to_string());
    }
    if vc && o.crashed() && cfg!(not(windows)) && let Some(d) = DETECTED.lock().as_mut() {
        d.crashed = true;
        (d.info.installed, d.info.broken) = (false, true);
        d.info.broken_reason = "VeraCrypt crashed while starting".into();
    }
    o.err = o.err.lines().filter(|l| !noise(l)).collect::<Vec<_>>().join("\n");
    o.text()
}

/// Runs VeraCrypt; on Linux with the rights it needs.
fn vc(ctx: &Ctx, info: &Info, stdin: Option<&[u8]>, args: &[String]) -> Result<String> {
    if !cfg!(target_os = "linux") || linuxsys::is_root() {
        return run(ctx, &info.path, stdin, args);
    }
    let all = [&["-n".to_string(), info.path.clone()], args].concat();
    run(ctx, "sudo", stdin, &all).map_err(|e| {
        if linuxsys::asks_password(&format!("{e:#}")) { linuxsys::NeedsPassword.into() } else { e }
    })
}

/// Whether this computer can make this file system.
pub fn can_format(fs: &str) -> Result<()> {
    let (tool, package) = match fs.to_lowercase().as_str() {
        "exfat" => ("mkfs.exfat", "exfatprogs"),
        "ext4" => ("mkfs.ext4", "e2fsprogs"),
        "fat" => ("mkfs.vfat", "dosfstools"),
        "ntfs" => ("mkfs.ntfs", "ntfs-3g"),
        _ => return Ok(()),
    };
    if cfg!(target_os = "linux") && proc::find(tool).is_none() {
        bail!("{fs} vaults need {tool}: run Installers → VeraCrypt (or espcrypt install veracrypt) to add {package}");
    }
    Ok(())
}

fn encryption_arg(e: &str) -> String {
    if cfg!(windows) { e.into() } else { e.replace('(', "-").replace(')', "") }
}

fn hash_arg(h: &str) -> String {
    let h = h.to_lowercase();
    if cfg!(windows) {
        return h;
    }
    match h.as_str() {
        "sha512" => "SHA-512".into(),
        "sha256" => "SHA-256".into(),
        "whirlpool" => "Whirlpool".into(),
        "blake2s" => "BLAKE2s-256".into(),
        "streebog" => "Streebog".into(),
        "argon2" => "Argon2".into(),
        _ => h,
    }
}

fn random_source() -> Result<tempfile::NamedTempFile> {
    let f = tempfile::Builder::new().prefix("phm-rnd-").tempfile()?;
    fs::write(f.path(), crate::util::random::<512>())?;
    Ok(f)
}

/// The password on stdin, so that no other program sees it.
fn password_args(password: &str, args: &mut Vec<String>) -> Option<Zeroizing<Vec<u8>>> {
    if password.is_empty() {
        args.push("--password=".into());
        return None;
    }
    args.push("--stdin".into());
    Some(Zeroizing::new(format!("{password}\n").into_bytes()))
}

macro_rules! strings {
    ($($x:expr),* $(,)?) => { vec![$($x.to_string()),*] };
}

fn need(info: &Info) -> Result<()> {
    if info.installed { Ok(()) } else { bail!("VeraCrypt is not installed") }
}

pub fn create(ctx: &Ctx, info: &Info, o: &CreateOptions) -> Result<()> {
    need(info)?;
    if o.path.is_empty() || o.size.is_empty() {
        bail!("choose a file and a size");
    }
    if o.password.is_empty() && o.keyfiles.is_empty() {
        bail!("use a password and/or keyfile");
    }
    if Path::new(&o.path).exists() {
        bail!("file already exists; choose another name");
    }
    if cfg!(windows) {
        let mut args = strings!["/create", o.path, "/size", o.size, "/password", *o.password, "/encryption", o.encryption, "/hash",
            hash_arg(&o.hash), "/filesystem", o.filesystem, "/silent", "/force"];
        for k in &o.keyfiles {
            args.extend(strings!["/keyfile", k.display()]);
        }
        args.extend(o.quick.then(|| "/quick".into()));
        args.extend(o.dynamic.then(|| "/dynamic".into()));
        return run(ctx, &info.format_path, None, &args).map(drop);
    }
    can_format(&o.filesystem)?;
    let rnd = random_source()?;
    let mut args = strings!["--text", "--non-interactive", "--create", o.path, format!("--size={}", o.size), "--volume-type=normal",
        format!("--encryption={}", encryption_arg(&o.encryption)), format!("--hash={}", hash_arg(&o.hash)),
        format!("--filesystem={}", o.filesystem), format!("--pim={}", o.pim), format!("--random-source={}", rnd.path().display()),
        format!("--keyfiles={}", joined(&o.keyfiles))];
    args.extend(o.quick.then(|| "--quick".into()));
    let stdin = password_args(&o.password, &mut args);
    let out = vc(ctx, info, stdin.as_ref().map(|b| b.as_slice()), &args)?;
    match out.find("\nError:") {
        Some(at) => bail!("{}", &out[at + 1..]),
        None => Ok(()),
    }
}

pub fn mount(ctx: &Ctx, info: &Info, o: &MountOptions) -> Result<()> {
    need(info)?;
    if o.path.is_empty() {
        bail!("choose a volume");
    }
    if cfg!(windows) {
        let mut args = strings!["/v", o.path, "/q", "/s"];
        match o.target.trim().trim_end_matches(':') {
            "" => args.push("/a".into()),
            letter => args.extend(strings!["/l", letter]),
        }
        if o.password.is_empty() {
            args.extend(strings!["/tryemptypass", "y"]);
        } else {
            args.extend(strings!["/p", *o.password]);
        }
        if o.pim > 0 {
            args.extend(strings!["/pim", o.pim]);
        }
        if !o.hash.is_empty() {
            args.extend(strings!["/hash", hash_arg(&o.hash)]);
        }
        for k in &o.keyfiles {
            args.extend(strings!["/k", k.display()]);
        }
        if o.read_only {
            args.extend(strings!["/m", "ro"]);
        }
        return run(ctx, &info.path, None, &args)
            .map(drop)
            .map_err(|e| e.context("mount failed (wrong password/keyfile/PIM?)"));
    }
    let mut target = o.target.trim().to_string();
    if !target.is_empty() {
        let _ = fs::create_dir_all(&target);
        target = real_path(Path::new(&target)).to_string_lossy().into();
    }
    let mut args = strings!["--text", "--non-interactive", "--mount", real_path(Path::new(&o.path)).display()];
    if !target.is_empty() {
        args.push(target.clone());
    }
    args.extend(strings![format!("--pim={}", o.pim), format!("--keyfiles={}", joined(&o.keyfiles))]);
    if !o.hash.is_empty() {
        args.push(format!("--hash={}", hash_arg(&o.hash)));
    }
    args.push(format!("--mount-options={}timestamp", if o.read_only { "ro," } else { "" }));
    args.push("--protect-hidden=no".into());
    let stdin = password_args(&o.password, &mut args);
    cleanup_leftovers(ctx);
    until_mounted(ctx, info, &target, stdin, args)?;
    #[cfg(target_os = "linux")]
    if !linuxsys::is_root() && !target.is_empty() {
        use std::os::unix::fs::MetadataExt;
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        if fs::metadata(&target).is_ok_and(|m| m.uid() != uid) {
            let _ = linuxsys::admin(ctx, &[], "chown", &[&format!("{uid}:{gid}"), &target]);
        }
    }
    Ok(())
}

/// Mounts, but does not wait for it longer than a moment once the volume is
/// there: VeraCrypt can stay busy long after it opened a vault.
fn until_mounted(ctx: &Ctx, info: &Info, target: &str, stdin: Option<Zeroizing<Vec<u8>>>, args: Vec<String>) -> Result<()> {
    if target.is_empty() || is_mount_point(target) {
        return vc(ctx, info, stdin.as_ref().map(|b| b.as_slice()), &args).map(drop);
    }
    // Once the volume is open, the end of ctx must not stop VeraCrypt anymore.
    let own = Ctx::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let (own2, info) = (own.clone(), info.clone());
    std::thread::spawn(move || tx.send(vc(&own2, &info, stdin.as_ref().map(|b| b.as_slice()), &args)));
    let mut seen = 0;
    loop {
        if let Ok(r) = rx.recv_timeout(std::time::Duration::from_millis(250)) {
            return r.map(drop);
        }
        seen = if is_mount_point(target) { seen + 1 } else { 0 };
        if seen >= 6 {
            return Ok(());
        }
        if ctx.done() {
            own.cancel();
        }
    }
}

pub fn dismount(ctx: &Ctx, info: &Info, target: &str, force: bool) -> Result<()> {
    need(info)?;
    if cfg!(windows) {
        let mut args = strings!["/q", "/s", "/d"];
        match target.trim().trim_end_matches(':') {
            "" => {}
            t => args.push(t.into()),
        }
        args.extend(force.then(|| "/f".into()));
        return run(ctx, &info.path, None, &args).map(drop);
    }
    let mut args = strings!["--text", "--non-interactive", "-d"];
    if !target.is_empty() {
        args.push(real_path(Path::new(target)).to_string_lossy().into());
    }
    args.extend(force.then(|| "--force".into()));
    let close = || vc(ctx, info, None, &args).map(drop);
    #[cfg(target_os = "macos")]
    return leftovers::close_one(ctx, target, close);
    #[cfg(not(target_os = "macos"))]
    close()
}

pub fn list(ctx: &Ctx, info: &Info) -> Result<Vec<MountedVolume>> {
    if !info.installed {
        return Ok(Vec::new());
    }
    #[cfg(windows)]
    {
        let _ = ctx;
        Ok(windows::mounted())
    }
    #[cfg(not(windows))]
    {
        if cfg!(target_os = "linux") && !linuxsys::has_admin() {
            return Ok(proc_mounts());
        }
        let out = match vc(ctx, info, None, &strings!["--text", "--non-interactive", "--list", "--verbose"]) {
            Err(e) if format!("{e:#}").to_lowercase().contains("no volumes mounted") => return Ok(Vec::new()),
            other => other?,
        };
        let mut vols: Vec<MountedVolume> = Vec::new();
        for (k, v) in out.lines().filter_map(|l| l.split_once(": ")) {
            let v = v.trim().to_string();
            if k.trim() == "Slot" {
                vols.push(MountedVolume { slot: v, ..Default::default() });
                continue;
            }
            let Some(now) = vols.last_mut() else { continue };
            match k.trim() {
                "Volume" => now.path = v,
                "Virtual Device" => now.device = v,
                "Mount Directory" => now.target = v,
                "Size" => now.size = v,
                "Encryption Algorithm" => now.encryption = v,
                "Read-Only" => now.read_only = v == "Yes",
                _ => {}
            }
        }
        Ok(vols)
    }
}

#[cfg(not(windows))]
fn proc_mounts() -> Vec<MountedVolume> {
    let text = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let line = |l: &str| {
        let mut f = l.split_whitespace();
        let (device, target) = (f.next()?, f.next()?);
        let slot = device.strip_prefix("/dev/mapper/veracrypt")?;
        Some(MountedVolume { slot: slot.into(), device: device.into(), target: target.replace("\\040", " "), ..Default::default() })
    };
    text.lines().filter_map(line).collect()
}

/// Changes what opens a vault, with VeraCrypt itself. Not on Windows.
pub fn change(ctx: &Ctx, info: &Info, o: &ChangeOptions) -> Result<()> {
    if cfg!(windows) {
        bail!("changing the password via the CLI is not supported on Windows; use VeraCrypt > Volumes > Change Volume Password");
    }
    let rnd = random_source()?;
    let args = strings!["--text", "--non-interactive", "--change", o.path, format!("--password={}", o.old_password), format!("--pim={}", o.pim),
        format!("--keyfiles={}", joined(o.old_keyfiles)), format!("--new-password={}", o.new_password), format!("--new-pim={}", o.pim),
        format!("--new-keyfiles={}", joined(o.new_keyfiles)), format!("--random-source={}", rnd.path().display())];
    vc(ctx, info, None, &args).map(drop)
}

/// Whether something is mounted on this folder.
pub fn is_mount_point(dir: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir = Path::new(dir);
        let dev = |p: &Path| fs::metadata(p).ok().map(|m| m.dev());
        let (a, b) = (dev(dir), dir.parent().and_then(dev));
        a.is_some() && b.is_some() && a != b
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

/// Listed by VeraCrypt, but no longer there.
pub fn is_ghost(v: &MountedVolume) -> bool {
    let t = v.target.trim();
    cfg!(not(windows)) && (t.is_empty() || t == "-" || !is_mount_point(t))
}

fn same_volume(a: &str, b: &str) -> bool {
    a == b || real_path(Path::new(a)) == real_path(Path::new(b))
}

pub fn reap_ghosts(ctx: &Ctx, info: &Info, path: &str) -> usize {
    if cfg!(windows) {
        return 0;
    }
    let mounted = list(ctx, info).unwrap_or_default();
    let mine = mounted.iter().filter(|m| !m.path.is_empty() && same_volume(&m.path, path) && is_ghost(m));
    mine.filter(|m| dismount(ctx, info, &m.path, true).is_ok()).count()
}

pub fn mounted_at(ctx: &Ctx, info: &Info, path: &str) -> Option<String> {
    if cfg!(windows) {
        return None;
    }
    let mounted = list(ctx, info).ok()?;
    mounted.into_iter().find(|m| !m.path.is_empty() && same_volume(&m.path, path) && !is_ghost(m)).map(|m| m.target)
}

/// The letter where this volume file is open. letter is where it was last:
/// when the driver does not say what is there, that counts.
pub fn drive_of(path: &str, letter: &str) -> Option<String> {
    #[cfg(windows)]
    return windows::drive_of(path, letter);
    #[cfg(not(windows))]
    {
        let _ = (path, letter);
        None
    }
}

/// Whether this drive letter is a VeraCrypt volume.
pub fn has_drive(letter: &str) -> bool {
    #[cfg(windows)]
    return windows::has_drive(letter);
    #[cfg(not(windows))]
    {
        let _ = letter;
        false
    }
}

/// Stops what VeraCrypt leaves behind of closed vaults, on a Mac.
pub fn cleanup_leftovers(ctx: &Ctx) -> usize {
    #[cfg(target_os = "macos")]
    return leftovers::cleanup(ctx);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = ctx;
        0
    }
}

/// Takes away mounts of a macFUSE that is no longer there.
pub fn cleanup_stale_mounts() -> usize {
    if !cfg!(target_os = "macos") || Path::new("/usr/local/lib/libfuse.2.dylib").exists() {
        return 0;
    }
    let ctx = Ctx::new();
    let ok = |c: &mut Command| proc::run(&ctx, c, None).is_ok_and(|o| o.ok());
    let Ok(o) = proc::run(&ctx, &mut command("mount"), None) else { return 0 };
    let points = o.out.lines().filter(|l| l.starts_with("VeraCrypt@macfuse")).filter_map(|l| Some(l.split_once(" on ")?.1.split(" (").next()?));
    points.filter(|p| ok(command("diskutil").args(["unmount", "force", p])) || ok(command("umount").args(["-f", p]))).count()
}

/// Compares versions such as 1.26.29. An unknown one is not older.
pub fn older(version: &str, than: &str) -> bool {
    let n = |v: &str| v.trim().split('.').map(|p| p.parse::<u32>().ok()).collect::<Option<Vec<_>>>();
    match (n(version), n(than)) {
        (Some(a), Some(b)) => a < b,
        _ => false,
    }
}

fn not_found(what: &str) -> anyhow::Error {
    anyhow!("installation finished but {what}")
}

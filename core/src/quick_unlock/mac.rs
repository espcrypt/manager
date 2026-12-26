use super::Cancelled;
use crate::proc::{Ctx, run_secret};
use anyhow::{Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

pub const NAME: &str = "Touch ID";

/// The helper sits inside the app. The command line has the same name and no
/// helper of its own, so it uses the one of the installed app.
fn helper() -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let exe = std::env::current_exe()?;
    let mut paths = vec![exe.with_file_name("espcrypt")];
    let home = dirs::home_dir().unwrap_or_default();
    for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
        for app in ["espcrypt.app", "ESP Crypt.app"] {
            paths.push(dir.join(app).join("Contents/MacOS/espcrypt"));
        }
    }
    let own = std::fs::metadata(&exe).map(|m| (m.dev(), m.ino())).ok();
    let good = |p: &PathBuf| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0 && Some((m.dev(), m.ino())) != own)
    };
    paths.into_iter().find(good).ok_or_else(|| anyhow!("the Touch ID helper is missing"))
}

fn ask(timeout: u64, stdin: &[u8], args: &[&std::ffi::OsStr]) -> Result<Vec<u8>> {
    let ctx = Ctx::new().within(Duration::from_secs(timeout));
    let out = match run_secret(&ctx, Command::new(helper()?).args(args), stdin) {
        Err(_) if ctx.done() => bail!(Cancelled),
        r => r?,
    };
    if out.ok() {
        return Ok(out.out.into_bytes());
    }
    let why = out.err.trim().to_string();
    match why.to_lowercase() {
        w if w.contains("cancel") => bail!(Cancelled),
        w if w.is_empty() => bail!("the Touch ID helper stopped"),
        _ => bail!(why),
    }
}

pub fn available() -> bool {
    static KNOWN: OnceLock<bool> = OnceLock::new();
    *KNOWN.get_or_init(|| ask(10, b"", &["available".as_ref()]).is_ok())
}

pub fn seal(path: &Path, secret: &[u8]) -> Result<()> {
    ask(15, secret, &["seal".as_ref(), path.as_ref()]).map(drop)
}

pub fn open(path: &Path, reason: &str) -> Result<Vec<u8>> {
    ask(120, b"", &["open".as_ref(), path.as_ref(), reason.as_ref()])
}

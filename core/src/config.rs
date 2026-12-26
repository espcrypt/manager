//! The folder with the settings and everything else the app keeps.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Tells that the folder was moved to its present name, so that a folder an
/// old version makes afterwards is not taken for the real one.
const MOVED: &str = ".moved";

pub fn dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| settle(&base()))
}

/// The same folder, made when it is not there. Only this user can read it.
pub fn make() -> std::io::Result<&'static Path> {
    let dir = dir();
    crate::util::private_folder(dir)?;
    #[cfg(unix)]
    {
        // Version 0.0.136 made it for everybody.
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(dir)?.permissions().mode() & 0o077 != 0 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(dir)
}

/// Where this system keeps the settings of programs.
fn base() -> PathBuf {
    #[cfg(windows)]
    if let Some(d) = std::env::var_os("APPDATA").filter(|d| !d.is_empty()) {
        return d.into();
    }
    dirs::config_dir().unwrap_or_default()
}

fn real(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && !crate::util::is_link(p))
}

/// Moves the folder of before the app was called espcrypt to its name of now.
/// The old name stays as a link: browsers load the extension from there, and
/// an espcrypt command that is not updated yet keeps using the same data.
fn settle(base: &Path) -> PathBuf {
    let dir = base.join("espcrypt");
    if dir.join(MOVED).exists() {
        return dir;
    }
    for old in ["ESP Crypt", "ESP Vault Manager"].map(|n| base.join(n)) {
        if !real(&old) {
            continue;
        }
        let mut aside = None;
        if real(&dir) {
            // Left by a very early version; the old folder is the one in use.
            let to = base.join(format!("espcrypt-before-{}", crate::time::stamp_now()));
            if fs::rename(&dir, &to).is_err() {
                return old;
            }
            aside = Some(to);
        }
        if fs::rename(&old, &dir).is_err() {
            if let Some(a) = aside {
                let _ = fs::rename(a, &dir);
            }
            // In use now: the next start moves it. Or another was first.
            return if real(&old) { old } else { dir };
        }
        let _ = fs::write(dir.join(MOVED), "");
        crate::util::link_folder(&dir, &old);
        return dir;
    }
    dir
}

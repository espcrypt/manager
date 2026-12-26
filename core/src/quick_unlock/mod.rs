//! Keeps the passphrase of an espvault behind the sign-in of the computer (Touch
//! ID, Windows Hello), so it is typed only once.

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "macos", path = "mac.rs")]
#[cfg_attr(not(any(windows, target_os = "macos")), path = "none.rs")]
mod sys;

pub use sys::{NAME, available};

use anyhow::{Result, bail};
use sha2::Digest;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

fn folder() -> PathBuf {
    crate::config::dir().join("quickunlock")
}

fn file(board: &str) -> Result<PathBuf> {
    let board = board.trim().to_uppercase();
    if board.is_empty() {
        bail!("unknown espvault");
    }
    Ok(folder().join(hex::encode(&sha2::Sha256::digest(board)[..12]) + ".json"))
}

pub fn saved(board: &str) -> bool {
    file(board).is_ok_and(|f| f.exists())
}

pub fn save(board: &str, secret: &str) -> Result<()> {
    let path = file(board)?;
    crate::util::private_folder(&folder())?;
    sys::seal(&path, secret.as_bytes())
}

/// Asks the user to confirm with the sign-in of the computer and gives the
/// passphrase.
pub fn open(board: &str, reason: &str) -> Result<Zeroizing<String>> {
    let path = file(board)?;
    if !path.exists() {
        bail!("no passphrase is saved for this espvault");
    }
    let secret = Zeroizing::new(sys::open(&path, reason)?);
    Ok(Zeroizing::new(String::from_utf8_lossy(&secret).into_owned()))
}

pub fn forget(board: &str) {
    if let Ok(f) = file(board) {
        let _ = std::fs::remove_file(f);
    }
}

pub fn forget_all() -> Result<()> {
    match std::fs::remove_dir_all(folder()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// How many passphrases are kept on this computer.
pub fn count() -> usize {
    crate::util::files_like(&folder(), "", ".json").len()
}

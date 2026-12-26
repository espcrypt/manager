//! Backups that are made by themselves: every day, and before a mirror sync
//! replaces all data on one board with that of the other.

use super::*;
use crate::util::{files_like, newest_first, write_file};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How old the last backup gets before the next one.
pub const DAILY_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How many backups of a board stay, unless the user says so.
pub const DAILY_KEEP: usize = 14;
/// How many copies of before a sync stay, for each board.
const KEEP_BEFORE_SYNC: usize = 30;

/// Where daily backups go, unless the user says so.
pub fn daily_folder() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join("Documents").join("espcrypt backups")
}

fn ending(serial: &str) -> String {
    let id = serial.get(serial.len().saturating_sub(6)..).unwrap_or(serial);
    format!("-{}.espcrypt", id.to_lowercase())
}

/// Saves a board (serial is its chip and ID) into folder and removes the oldest
/// ones of that board, down to keep. Gives the file and what it leaves out.
pub fn daily(d: &Device, serial: &str, folder: &Path, keep: usize) -> Result<(PathBuf, String)> {
    let m = make(d)?;
    let end = ending(serial);
    let path = folder.join(m.name.trim_end_matches(".espcrypt").to_string() + &end);
    write_file(&path, &m.data)?;
    let mut files = files_like(folder, "espcrypt-backup-", &end);
    newest_first(&mut files);
    for old in files.iter().skip(keep.max(1)) {
        let _ = fs::remove_file(old);
    }
    Ok((path, m.note))
}

/// The last backup of a board in folder, and when it was made.
pub fn newest(folder: &Path, serial: &str) -> Option<(PathBuf, i64)> {
    let mut files = files_like(folder, "espcrypt-backup-", &ending(serial));
    newest_first(&mut files);
    let f = files.into_iter().next()?;
    let at = fs::metadata(&f).ok()?.modified().ok()?;
    Some((f, crate::util::unix(at)))
}

/// Where the copies of before a sync go, next to the settings.
pub fn safety_dir() -> PathBuf {
    crate::config::dir().join("mirror-backups")
}

/// Writes the data on d (sealed with its passphrase, as it is on the board) to a
/// backup file in dir. None when the board holds nothing yet.
pub fn save_before_sync(d: &Device, dir: &Path) -> Result<Option<PathBuf>> {
    let st = d.status()?;
    if !st.storage_ready {
        return Ok(None);
    }
    if st.leaves_unlocked() && !st.unlocked && st.initialized {
        bail!("unlock it first: its data can only be saved while it is unlocked");
    }
    let (container, rev) = d.export_container()?;
    if container.is_empty() {
        return Ok(None);
    }
    let (f, _) = read(d, &st, container, rev)?;
    let start = format!("before-sync-{}-", st.device_id.to_uppercase());
    let now = time::stamp_dashed(unix_now());
    let path = dir.join(format!("{start}{now}.espcrypt"));
    write_file(&path, &serde_json::to_vec_pretty(&f)?)?;
    // The names sort by date.
    let old = files_like(dir, &start, ".espcrypt");
    for p in old.iter().rev().skip(KEEP_BEFORE_SYNC) {
        let _ = fs::remove_file(p);
    }
    Ok(Some(path))
}

/// The keyfiles, keys and other data that dst holds and src not, when both
/// boards can say. A sync from src would delete them: a keyfile made on dst may
/// be the only copy, and a vault without its keyfile cannot be opened.
pub fn only_on(dst: &Device, src: &Device) -> Vec<String> {
    let (Ok(d), Ok(s)) = (dst.list_data_objects(), src.list_data_objects()) else { return Vec::new() };
    let alone = d.iter().filter(|o| !s.iter().any(|x| x.id == o.id && x.label == o.label));
    let mut out: Vec<String> = alone.map(|o| format!("{:?} (#{})", o.label, o.id)).collect();
    out.sort();
    out
}

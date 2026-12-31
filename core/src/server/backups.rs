//! Backups of espvaults, in a folder next to the vaults. The espvault sealed
//! such a file with its passphrase, so the server cannot open it. They stay
//! when everything else of a server is deleted.

use super::files::{Expect, Remote};
use super::record::DEFAULT_FOLDER;
use super::{Fail, Servers, is, path};
use crate::proc::Ctx;
use anyhow::{Result, bail};
use regex_lite::Regex;
use std::cmp::Reverse;
use std::sync::LazyLock;

const DIR: &str = "backups";
const MOST: usize = 16 << 20;

static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^espcrypt-backup-[a-z0-9]+-(\d{4}-\d{2}-\d{2})(-[0-9a-z]{1,12})?\.espcrypt$").expect("a good pattern"));

#[derive(Clone, Debug, PartialEq)]
pub struct BackupFile {
    pub path: String,
    pub name: String,
    pub size: i64,
    pub modified: i64,
}

/// The date in a name, and which espvault it is of.
fn parts(name: &str) -> Option<(&str, &str)> {
    let c = NAME.captures(name)?;
    Some((c.get(1)?.as_str(), c.get(2).map_or("", |m| m.as_str())))
}

impl Servers {
    /// Puts a backup file on a server, reads it back, and removes the oldest
    /// ones of the same espvault down to keep.
    pub fn save_backup(&self, ctx: &Ctx, id: &str, name: &str, data: &[u8], modified: i64, keep: usize) -> Result<()> {
        let Some((_, own)) = parts(name).filter(|p| !p.1.is_empty()) else { bail!("this is not the name of a daily backup") };
        let (r, conn) = self.open(id)?;
        let files = conn.files(ctx)?;
        let dir = r.path(&[DIR]);
        if files.stat(&dir).is_err() {
            files.mkdir_all(&dir).map_err(|e| e.context(format!("the folder {dir} could not be made")))?;
            let _ = files.chmod(&dir, 0o700);
        }
        let target = path::join(&[&dir, name]);
        let place = Remote { conn, folder: r.folder.clone() };
        place.put(ctx, &format!("{target}.part"), &target, &mut &data[..], Some(modified), Some(0o600), &Expect::Any)?;
        if files.read(&target, MOST)? != data {
            bail!("the server did not store the backup correctly");
        }
        let Ok(list) = files.list(ctx, &dir) else { return Ok(()) };
        let mut same: Vec<String> = list.into_iter().filter(|(n, m)| m.file && parts(n).is_some_and(|p| p.1 == own)).map(|(n, _)| n).collect();
        // The date is in the name, so the clock of the server does not matter.
        same.sort_by_key(|n| Reverse(parts(n).map(|p| p.0.to_string())));
        for old in same.iter().skip(keep.max(1)) {
            let _ = files.remove(&path::join(&[&dir, old]));
        }
        Ok(())
    }

    /// The backups on a server, the newest first: the ones in its own folder,
    /// and those of another espvault in a folder beside it, for when that
    /// espvault is gone.
    pub fn backups(&self, ctx: &Ctx, id: &str) -> Result<Vec<BackupFile>> {
        let (r, conn) = self.open(id)?;
        let files = conn.files(ctx)?;
        let mut dirs = vec![r.path(&[DIR])];
        let around = path::dir(&r.folder);
        for (n, m) in files.list(ctx, around).unwrap_or_default() {
            let d = path::join(&[around, &n, DIR]);
            if (m.dir || m.link) && n.starts_with(DEFAULT_FOLDER) && !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        let mut out = Vec::new();
        for (i, dir) in dirs.iter().enumerate() {
            let list = match files.list(ctx, dir) {
                Err(e) if i > 0 && !is(&e, Fail::Gone) || is(&e, Fail::NotThere) => continue,
                l => l?,
            };
            for (name, m) in list {
                if m.file && parts(&name).is_some() {
                    out.push(BackupFile { path: path::join(&[dir, &name]), name, size: m.size as i64, modified: m.modified });
                }
            }
        }
        out.sort_by_cached_key(|f| Reverse((parts(&f.name).map(|p| p.0.to_string()), f.name.clone())));
        Ok(out)
    }

    /// Gets one of them.
    pub fn read_backup(&self, ctx: &Ctx, id: &str, name: &str) -> Result<Vec<u8>> {
        let name = path::remote(name);
        if parts(path::base(&name)).is_none() || path::base(path::dir(&name)) != DIR {
            bail!("this is not a backup");
        }
        let data = self.open(id)?.1.files(ctx)?.read(&name, MOST + 1)?;
        if data.len() > MOST {
            bail!("this file is too large for a backup");
        }
        Ok(data)
    }
}

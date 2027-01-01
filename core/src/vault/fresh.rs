//! Giving a vault another key for its data, for when somebody may have seen the
//! old one (see veracrypt::Bare). The keyfile and the password stay the same.

use super::holder::{disk_of, take};
use super::manager::{log, not_on_card};
use super::*;
use crate::util::{real_path, size_text};
use crate::veracrypt::{Fresh, Secret, room};
use anyhow::bail;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

impl Manager {
    /// What opens a vault now, without a keyfile that is still to come.
    pub fn secret(&self, v: &Vault, password: &str) -> Result<Secret> {
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        if v.next_keyfile_id != 0 {
            bail!("an earlier new keyfile is not finished yet; unlock the vault once to finish it");
        }
        Ok(Secret { password: password.to_string().into(), keyfiles: vec![self.read_keyfile(v)?], pim: v.pim })
    }

    /// Writes a vault file again with another key. Only when all of that was
    /// read back it takes the place of the old one.
    pub fn renew(&self, ctx: &Ctx, id: &str, password: &str) -> Result<()> {
        let v = self.get(id)?;
        if !v.server.is_empty() {
            bail!("this vault is on a server");
        }
        not_on_card(&v)?;
        if !v.exists {
            bail!("vault file not found: {}", v.path);
        }
        self.key_device(&v)?;
        let s = self.secret(&v, password)?;
        let path = real_path(Path::new(&v.path));
        if let Some(free) = free_space(path.parent().unwrap_or(Path::new("."))).filter(|f| *f < v.size + (64 << 20)) {
            bail!(
                "not enough free space: the vault is written again next to the old one, which needs {} there for a moment, and only {} is free",
                size_text(v.size),
                size_text(free)
            );
        }
        self.lock(ctx, id, false)?;
        let done = self.renew_file(ctx, &v, &path, &s);
        if done.is_ok() {
            self.update(id, |x| x.exposed = false)?;
            log!(self, "info", "[Vault] {:?} has a new key", v.name);
        }
        if v.mounted {
            let again = self.unlock(&Ctx::new(), id, password).map(drop);
            return done.and(again.map_err(|e| e.context("the vault is safe now, but did not open again")));
        }
        done
    }

    fn renew_file(&self, ctx: &Ctx, v: &Vault, path: &Path, s: &Secret) -> Result<()> {
        if parts::form_of(&v.path) != parts::Form::File {
            let old = parts::Parts::open(&v.path, false)?;
            let size = old.size();
            self.progress(&format!("Checking {}…", v.name));
            let fresh = Fresh::new(&old, size, s, &v.hash, &v.encryption)?;
            old.become_of(|to| fresh.copy(ctx, &old, to, s, self.tell_renew(&v.name, size)))?;
            return old.close();
        }
        // Nothing else has this name, so one that is there was cut off.
        let mut next = path.as_os_str().to_owned();
        next.push(".espcrypt-new");
        let next = Path::new(&next);
        match fs::remove_file(next) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let file = Arc::new(take(&path.to_string_lossy(), true)?);
        let about = file.metadata()?;
        let (old, size) = (disk_of(file), about.len());
        self.progress(&format!("Checking {}…", v.name));
        let fresh = Fresh::new(&*old, size, s, &v.hash, &v.encryption)?;
        let work = || -> Result<()> {
            let to = OpenOptions::new().read(true).write(true).create_new(true).open(next)?;
            room(&to, size, !leaves_out(&about))?;
            fresh.copy(ctx, &*old, &to, s, self.tell_renew(&v.name, size))?;
            #[cfg(unix)]
            fs::set_permissions(next, about.permissions())?;
            Ok(to.sync_all()?)
        };
        let made = work();
        drop(old);
        made.and_then(|()| Ok(fs::rename(next, path)?)).inspect_err(|_| drop(fs::remove_file(next)))
    }
}

impl Manager {
    fn tell_renew(&self, name: &str, size: u64) -> impl FnMut(bool, u64) {
        self.tell(size, format!("Giving {name} a new key…"), format!("Checking the new {name}…"))
    }

    /// Says now and then how far work on all of a vault is, and what it does:
    /// writing it, or checking that.
    pub(super) fn tell(&self, size: u64, writing: String, checking: String) -> impl FnMut(bool, u64) {
        let mut told = Instant::now();
        move |check, done| {
            if told.elapsed() > Duration::from_millis(300) {
                told = Instant::now();
                self.hooks.step((done >> 10) as i64, (size >> 10) as i64, if check { &checking } else { &writing });
            }
        }
    }
}

/// Whether a file takes less room than its size.
#[cfg(windows)]
fn leaves_out(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SPARSE_FILE;
    m.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE != 0
}

#[cfg(not(windows))]
fn leaves_out(_: &fs::Metadata) -> bool {
    false
}

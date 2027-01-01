//! Making a vault of the second version of an old one, and one file of a vault.
//! Nothing in it changes: the pieces one after another are the file. Only when
//! all of it was read back the old one goes.

use super::manager::{log, not_on_card};
use super::parts::{self, Kept, Parts};
use super::*;
use crate::util::{base, ext, real_path, size_text};
use anyhow::{Context, bail};
use std::path::Path;

impl Manager {
    /// Makes a folder with pieces of a vault of an older version. An open one is
    /// closed meanwhile, and opened again afterwards.
    pub fn transfer(&self, ctx: &Ctx, id: &str, password: &str) -> Result<()> {
        self.change_form(ctx, id, password, true)
    }

    /// The other way around: one file, that VeraCrypt opens too.
    pub fn to_file(&self, ctx: &Ctx, id: &str, password: &str) -> Result<()> {
        self.change_form(ctx, id, password, false)
    }

    /// Has an old vault stay what it is.
    pub fn stays(&self, id: &str) -> Result<()> {
        self.update(id, |v| v.stays = true)
    }

    fn change_form(&self, ctx: &Ctx, id: &str, password: &str, folder: bool) -> Result<()> {
        let v = self.get(id)?;
        if !v.server.is_empty() {
            bail!("this vault is on a server");
        }
        not_on_card(&v)?;
        if !v.exists {
            bail!("vault file not found: {}", v.path);
        }
        if v.path.to_lowercase().ends_with(MACHINE_EXT) {
            bail!("the drive of a machine stays one file");
        }
        if v.form == if folder { Form::Folder } else { Form::File } {
            bail!("{}", if folder { "this vault is of the new version already" } else { "this vault is one file already" });
        }
        if v.mounted && v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        let path = real_path(Path::new(&v.path));
        let dir = path.parent().unwrap_or(Path::new("."));
        let needs = parts::room_of(&v.path) as i64;
        if let Some(free) = free_space(dir).filter(|f| *f < needs + (64 << 20)) {
            bail!(
                "not enough free space: the vault is written again next to the old one, which needs {} there for a moment, and only {} is free",
                size_text(needs),
                size_text(free)
            );
        }
        self.lock(ctx, id, false)?;
        let done = self.write_again(ctx, &v, &path, folder);
        if v.mounted {
            let again = self.unlock(&Ctx::new(), id, password).map(drop);
            return done.and(again.map_err(|e| e.context("that is done, but the vault did not open again")));
        }
        done
    }

    fn write_again(&self, ctx: &Ctx, v: &View, path: &Path, folder: bool) -> Result<()> {
        let old = Kept::open(&path.to_string_lossy(), true)?;
        let dir = path.parent().unwrap_or(Path::new("."));
        // One of version 0.0.181 has a folder of its own, that goes with it.
        let own = v.form == Form::Text && parts::is_own(dir, path);
        let dir = dir.parent().filter(|_| own).unwrap_or(dir);
        // It keeps its name, as that is how its keyfile is found.
        let (name, end) = (base(&v.path), ext(&v.path));
        let cut = if v.form == Form::File || end.eq_ignore_ascii_case(EXT) { end.len() } else { 0 };
        let wish = dir.join(format!("{}{EXT}", &name[..name.len() - cut]));
        let to_text = parts::free_name(&wish.to_string_lossy());
        let to = Path::new(&to_text);
        let what = if folder { format!("Transferring {} to the new version…", v.name) } else { format!("Making {} one file…", v.name) };
        self.progress(&what);
        let tell = self.tell(old.size, what, format!("Checking the copy of {}…", v.name));
        let copied = if folder {
            Parts::create(&to_text, old.size).and_then(|new| {
                parts::copy(ctx, &*old.disk, &new, old.size, tell)?;
                new.close()
            })
        } else {
            parts::join(to, old.size).and_then(|new| {
                parts::copy(ctx, &*old.disk, &new, old.size, tell)?;
                Ok(new.sync_all()?)
            })
        };
        drop(old);
        let noted = copied.and_then(|()| self.update(&v.id, |x| (x.path, x.stays) = (to_text.clone(), !folder)));
        if let Err(e) = noted {
            let _ = parts::remove(to);
            return Err(e);
        }
        parts::remove(path).context("that is done, but the old file could not be deleted")?;
        let at = self.take_name(&v.id, to, &wish);
        log!(self, "info", "[Vault] {:?} is {} now, at {}", v.name, if folder { "of the new version" } else { "one file" }, at.display());
        Ok(())
    }

    /// Gives a vault the name of the old one, now that this is gone. When that
    /// does not work it keeps the one it has, and is as good.
    fn take_name<'a>(&self, id: &str, now: &'a Path, wish: &'a Path) -> &'a Path {
        if now == wish || std::fs::symlink_metadata(wish).is_ok() || parts::rename(now, wish).is_err() {
            return now;
        }
        if self.update(id, |x| x.path = wish.to_string_lossy().into()).is_ok() {
            return wish;
        }
        if parts::rename(wish, now).is_ok() { now } else { wish }
    }
}

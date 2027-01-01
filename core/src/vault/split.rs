//! Cutting a vault in parts, and making it one file again. Nothing in it
//! changes: the pieces one after another are the file. Only when all of it was
//! read back the old one goes.

use super::manager::{log, not_on_card};
use super::parts::{self, Kept, Parts};
use super::*;
use crate::util::{base, real_path, size_text};
use anyhow::bail;
use std::path::Path;

impl Manager {
    /// Makes one in parts of a vault that is one file, or the other way around.
    /// An open vault is closed meanwhile, and opened again afterwards.
    pub fn change_parts(&self, ctx: &Ctx, id: &str, password: &str, cut: bool) -> Result<()> {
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
        if v.parts == cut {
            bail!("{}", if cut { "this vault is in parts already" } else { "this vault is one file already" });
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
        let done = self.write_again(ctx, &v, &path, cut);
        if v.mounted {
            let again = self.unlock(&Ctx::new(), id, password).map(drop);
            return done.and(again.map_err(|e| e.context("that is done, but the vault did not open again")));
        }
        done
    }

    fn write_again(&self, ctx: &Ctx, v: &View, path: &Path, cut: bool) -> Result<()> {
        let old = Kept::open(&path.to_string_lossy(), true)?;
        let name = base(&v.path);
        let to = if cut {
            // The file keeps its name, as that is how its keyfile is found.
            let dir = path.parent().unwrap_or(Path::new("."));
            let folder = parts::free_name(&dir.join(crate::util::stem(name)).to_string_lossy());
            Path::new(&folder).join(name)
        } else {
            // Next to the folder that it has of its own.
            let own = path.parent().unwrap_or(Path::new("."));
            let dir = own.parent().filter(|_| parts::is_own(own, path)).unwrap_or(own);
            Path::new(&parts::free_name(&dir.join(name).to_string_lossy())).to_path_buf()
        };
        let to_text = to.to_string_lossy().into_owned();
        let what = if cut { format!("Cutting {} in parts…", v.name) } else { format!("Making {} one file…", v.name) };
        self.progress(&what);
        let tell = self.tell(old.size, what, format!("Checking the copy of {}…", v.name));
        let copied = if cut {
            Parts::create(&to_text, old.size).and_then(|new| {
                parts::copy(ctx, &*old.disk, &new, old.size, tell)?;
                new.close()
            })
        } else {
            parts::join(&to, old.size).and_then(|new| {
                parts::copy(ctx, &*old.disk, &new, old.size, tell)?;
                Ok(new.sync_all()?)
            })
        };
        drop(old);
        let noted = copied.and_then(|()| self.update(&v.id, |x| x.path.clone_from(&to_text)));
        if let Err(e) = noted {
            let _ = parts::remove(&to);
            return Err(e);
        }
        log!(self, "info", "[Vault] {:?} is {} now, at {to_text}", v.name, if cut { "in parts" } else { "one file" });
        parts::remove(path).map_err(|e| anyhow::Error::from(e).context("that is done, but the old file could not be deleted"))
    }
}

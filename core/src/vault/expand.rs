//! Making a vault larger. Not every file system can grow in place, so a larger
//! vault with the same keyfile and password is made next to it, the files are
//! copied to it and read back. Only then it takes the place of the old one;
//! whatever goes wrong before that leaves the old vault as it was.

use super::drive::*;
use super::manager::{Watch, log};
use super::*;
use crate::errors::text;
use crate::util::{ext, real_path, size_text};
use crate::veracrypt::{self, Header, Secret, bad_header};
use anyhow::{Context, anyhow, bail};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

impl Manager {
    pub fn expand(&self, ctx: &Ctx, id: &str, password: &str, size_mb: i64) -> Result<()> {
        let v = self.get(id)?;
        let info = veracrypt::detect();
        if !v.server.is_empty() {
            bail!("a vault on a server cannot be made larger");
        }
        if !v.exists {
            bail!("vault file not found: {}", v.path);
        }
        if !info.installed {
            bail!("VeraCrypt is not installed yet");
        }
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        if size_mb << 20 <= v.size {
            bail!("choose a size larger than the vault is now");
        }
        if v.next_keyfile_id != 0 {
            bail!("an earlier new keyfile is not finished yet; unlock the vault once to finish it");
        }
        if v.pim > 0 && !info.can_create_pim {
            bail!("this vault uses a PIM, and VeraCrypt cannot make a vault with one here");
        }
        self.key_device(&v)?;
        let path = real_path(Path::new(&v.path));
        let dir = path.parent().unwrap_or(Path::new("."));
        if let Some(free) = free_space(dir).filter(|f| *f < (size_mb + 64) << 20) {
            bail!(
                "not enough free space: the larger vault is made next to the old one, which needs {} there for a moment, and only {} is free",
                size_text(size_mb << 20),
                size_text(free)
            );
        }
        self.lock(ctx, id, false)?;
        let mut out = self.grow(ctx, &v, password, size_mb, &path);
        let after = Ctx::new();
        if let Err(e) = self.lock_own(&after, id) {
            out = out.and(Err(e));
        }
        if v.mounted
            && let Err(e) = self.unlock(&after, id, password)
        {
            out = out.and(Err(e.context("the vault is larger now, but did not open again")));
        }
        out
    }

    fn grow(&self, ctx: &Ctx, v: &View, password: &str, size_mb: i64, path: &Path) -> Result<()> {
        let cipher = self.cipher_of(v, password)?;
        let old = self.open(ctx, &v.id, password, true)?;
        let kind = filesystem_of(&old.mount_point)?;
        let path = path.to_string_lossy();
        let start = format!("{} (larger copy)", &path[..path.len() - ext(&path).len()]);
        let name = |n: usize| if n == 1 { format!("{start}{}", ext(&path)) } else { format!("{start} {n}{}", ext(&path)) };
        let larger = (1..).map(name).find(|p| fs::symlink_metadata(p).is_err()).expect("a free name");
        let copied = self.copy_to(ctx, v, &old, CreateRequest {
            name: format!("{} (larger copy)", v.name),
            path: larger.clone(),
            size_mb,
            password: password.to_string().into(),
            pim: v.pim,
            encryption: cipher.clone(),
            hash: v.hash.clone(),
            filesystem: kind,
            keyfile_of: v.id.clone(),
            ..Default::default()
        });
        let next = copied.and_then(|next| {
            self.lock_own(ctx, &next.id)?;
            self.lock_own(ctx, &v.id)?;
            fs::rename(&larger, &*path)?;
            Ok(next)
        });
        let next = match next {
            Ok(n) => n,
            Err(e) => {
                if let Some(c) = self.find_by_path(&larger) {
                    if self.lock_own(&Ctx::new(), &c.id).is_err() {
                        return Err(e); // it stays in the list, where it can be deleted
                    }
                    let _ = self.forget(&c.id);
                }
                let _ = fs::remove_file(&larger);
                return Err(e);
            }
        };
        let noted = self.update(&v.id, |x| (x.hash, x.encryption) = (next.hash.clone(), cipher.clone()));
        let gone = self.forget(&next.id);
        log!(self, "info", "[Vault] {:?} is {size_mb} MB now, it was {} MB", v.name, v.size >> 20);
        noted.and(gone)
    }

    /// Makes the larger vault, copies everything to it and compares it.
    fn copy_to(&self, ctx: &Ctx, v: &View, old: &View, r: CreateRequest) -> Result<View> {
        let password = r.password.clone();
        let next = self.create(ctx, r)?;
        let total = tree_size(&old.mount_point)?;
        let text = format!("Copying the files of {}…", v.name);
        self.progress(&text);
        let copied = {
            let _watch = self.watch_copy(&next.mount_point, total, text);
            copy_tree(ctx, &old.mount_point, &next.mount_point)
        };
        copied.context("the files could not be copied, so the vault stays as it was")?;
        // Closed and opened again, so that what is compared comes from the file.
        self.lock_own(ctx, &next.id)?;
        let next = self.open(ctx, &next.id, &password, true)?;
        self.same_tree(ctx, &old.mount_point, &next.mount_point, total, &format!("Checking the copy of {}…", v.name))
            .context("the copy is not the same, so the vault stays as it was")?;
        Ok(next)
    }

    /// Closes a vault that was opened here for reading or for the copy. A virus
    /// scanner that still looks at it does not matter then.
    fn lock_own(&self, ctx: &Ctx, id: &str) -> Result<()> {
        match self.lock(ctx, id, false) {
            Err(e) if in_use(&e) => self.lock(ctx, id, true),
            other => other,
        }
    }

    /// What a locked vault is encrypted with. Of a vault that was made elsewhere
    /// only AES can be recognised.
    fn cipher_of(&self, v: &Vault, password: &str) -> Result<String> {
        if !v.encryption.is_empty() {
            return Ok(v.encryption.clone());
        }
        let s = Secret { password: password.to_string().into(), keyfiles: vec![self.read_keyfile(v)?], pim: v.pim };
        let home = self.home_of(v)?;
        match Header::open(&*home.disk, home.size, &s, &v.hash) {
            Ok(_) => Ok("AES".into()),
            Err(e) if !bad_header(&e) => Err(e),
            Err(_) if v.has_password => {
                bail!("could not unlock: wrong password? Otherwise this vault uses another encryption than AES and cannot be made larger")
            }
            Err(_) => bail!("this vault uses another encryption than AES and cannot be made larger"),
        }
    }

    fn watch_copy(&self, root: &str, total: i64, text: String) -> Option<Watch> {
        let (hooks, root) = (self.hooks.clone(), drive_root(root));
        let start = free_space(&root).filter(|_| total > 0)?;
        Some(Watch::new(move || {
            if let Some(free) = free_space(&root) {
                hooks.step((start - free).clamp(0, total) >> 10, (total >> 10) + 1, &text);
            }
            true
        }))
    }

    /// Everything of a is in b with the same contents.
    fn same_tree(&self, ctx: &Ctx, a: &str, b: &str, total: i64, text: &str) -> Result<()> {
        self.progress(text);
        let b = drive_root(b);
        let (mut one, mut two) = (vec![0; 1 << 20], vec![0; 1 << 20]);
        let (mut done, mut told) = (0, Instant::now());
        walk(&drive_root(a), Path::new(""), &mut |rel, pa, meta| {
            ctx.check()?;
            let (pb, name) = (b.join(rel), rel.display());
            let other = fs::symlink_metadata(&pb)?;
            if kind(meta) != kind(&other) {
                bail!("{name} became something else");
            }
            if meta.is_dir() {
                return Ok(());
            }
            if meta.is_symlink() {
                if fs::read_link(pa)? != fs::read_link(&pb)? {
                    bail!("{name} points to something else");
                }
                return Ok(());
            }
            let (mut fa, mut fb) = (File::open(pa)?, File::open(&pb)?);
            loop {
                ctx.check()?;
                let (na, nb) = (fill(&mut fa, &mut one)?, fill(&mut fb, &mut two)?);
                if one[..na] != two[..nb] {
                    bail!("{name} differs");
                }
                done += na as i64;
                if told.elapsed() > Duration::from_millis(500) {
                    told = Instant::now();
                    self.hooks.step(done.min(total) >> 10, (total >> 10) + 1, text);
                }
                if na < one.len() {
                    return Ok(());
                }
            }
        })
    }
}

fn fill(f: &mut File, b: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < b.len() {
        match f.read(&mut b[n..])? {
            0 => break,
            m => n += m,
        }
    }
    Ok(n)
}

fn kind(m: &fs::Metadata) -> (bool, bool, bool) {
    (m.is_dir(), m.is_file(), m.is_symlink())
}

/// What the system itself keeps in the top folder of a drive.
fn skipped(name: &str) -> bool {
    const OWN: [&str; 9] = [
        "system volume information",
        "$recycle.bin",
        "recycler",
        "lost+found",
        ".trashes",
        ".fseventsd",
        ".spotlight-v100",
        ".temporaryitems",
        ".documentrevisions-v100",
    ];
    OWN.contains(&name.to_lowercase().as_str()) || name.starts_with(".Trash-")
}

type Each<'a> = &'a mut dyn FnMut(&Path, &Path, &fs::Metadata) -> Result<()>;

/// Calls f for everything in a drive, with its path inside that drive.
fn walk(root: &Path, rel: &Path, f: Each) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(root.join(rel))?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if rel.as_os_str().is_empty() && skipped(&e.file_name().to_string_lossy()) {
            continue;
        }
        let (rel, path) = (rel.join(e.file_name()), e.path());
        let meta = fs::symlink_metadata(&path)?;
        f(&rel, &path, &meta)?;
        if meta.is_dir() {
            walk(root, &rel, f)?;
        }
    }
    Ok(())
}

fn tree_size(root: &str) -> Result<i64> {
    let mut n = 0;
    walk(&drive_root(root), Path::new(""), &mut |_, _, m| {
        n += if m.is_file() { m.len() as i64 } else { 0 };
        Ok(())
    })?;
    Ok(n)
}

/// Copies what is in one drive to another, with times and rights.
pub fn copy_tree(ctx: &Ctx, from: &str, to: &str) -> Result<()> {
    let (from, to) = (drive_root(from), drive_root(to));
    if cfg!(windows) {
        let mut c = util::hidden("robocopy");
        c.args([&from, &to]).args("/E /COPY:DAT /DCOPY:DAT /SL /SJ /R:2 /W:1 /NFL /NDL /NJH /NJS /NP /XD".split(' '));
        c.args(["System Volume Information", "$RECYCLE.BIN", "RECYCLER"].map(|n| from.join(n)));
        let o = crate::proc::run(ctx, &mut c, None)?;
        // Below 8 says what was copied, not that something failed.
        return match o.status.code() {
            Some(0..8) => Ok(()),
            _ => Err(anyhow!("{}: {}", o.status, o.both())),
        };
    }
    for e in fs::read_dir(&from)? {
        let e = e?;
        if !skipped(&e.file_name().to_string_lossy()) {
            let o = crate::proc::run(ctx, util::hidden("cp").arg("-a").arg(e.path()).arg(to.join("")), None)?;
            o.text().map_err(|e| anyhow!("cp: {}", text(&e)))?;
        }
    }
    Ok(())
}

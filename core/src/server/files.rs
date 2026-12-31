//! Places with files: a server, a folder on it that is encrypted name by name,
//! or this computer.

use super::conn::Conn;
use super::fail::{Fail, exit_code, is};
use super::sftp::{Files, Meta, Stopping, check_size, each, random_name};
use super::{Servers, path};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, bail};
use parking_lot::Mutex;
use serde::Serialize;
use std::io::Read;
use std::sync::Arc;

pub const TEMP: &str = ".~espcrypt-";
const PROTECTED: [&str; 4] = [".espcrypt", "machines", "containers", "vaults"];

/// What should be there before something is written.
#[derive(Clone, Debug, PartialEq)]
pub enum Expect {
    Nothing,
    Any,
    /// Exactly this version, as version() told it.
    Version(String),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Entry {
    pub name: String,
    pub size: i64,
    pub modified: i64,
    pub dir: bool,
    pub link: bool,
    pub protected: bool,
}

impl Entry {
    pub(super) fn of(name: &str, m: &Meta) -> Entry {
        Entry { name: name.into(), size: m.size as i64, modified: m.modified, dir: m.dir, link: m.link, protected: false }
    }
}

pub type Body = Box<dyn Read + Send>;

pub trait Fs: Send + Sync {
    fn join(&self, dir: &str, name: &str) -> String {
        path::join(&[&path::remote(dir), name])
    }
    fn split(&self, name: &str) -> (String, String) {
        let name = path::remote(name);
        (path::dir(&name).into(), path::base(&name).into())
    }
    fn safe_name(&self, name: &str) -> String {
        name.into()
    }
    fn list(&self, ctx: &Ctx, dir: &str) -> Result<Vec<Entry>>;
    fn stat(&self, ctx: &Ctx, name: &str) -> Result<Entry>;
    fn open(&self, ctx: &Ctx, name: &str) -> Result<(Body, Entry)>;
    /// Something that is another text after every change; "none" without a file.
    fn version(&self, ctx: &Ctx, name: &str) -> Result<String>;
    fn write(&self, ctx: &Ctx, name: &str, body: &mut dyn Read, modified: Option<i64>, expect: &Expect) -> Result<()>;
    fn mkdir(&self, ctx: &Ctx, name: &str) -> Result<()>;
    fn rename(&self, ctx: &Ctx, from: &str, to: &str, replace: bool) -> Result<()>;
    fn copy(&self, ctx: &Ctx, from: &str, to: &str) -> Result<()>;
    fn remove(&self, ctx: &Ctx, name: &str, dir: bool) -> Result<()>;
    /// Says no before anything is sent, where finding out takes long.
    fn has_room(&self, _bytes: i64) -> Result<()> {
        Ok(())
    }
}

pub fn sorted(mut list: Vec<Entry>) -> Vec<Entry> {
    list.sort_by_cached_key(|e| (!e.dir, e.name.to_lowercase(), e.name.clone()));
    list
}

/// What files on a server need, encrypted or not.
#[derive(Clone)]
pub struct Remote {
    pub conn: Arc<Conn>,
    pub folder: String,
}

impl Remote {
    pub fn tmp(&self) -> String {
        path::join(&[&self.folder, ".espcrypt", "tmp", &random_name(12)])
    }

    pub fn read(&self, ctx: &Ctx, stored: &str) -> Result<(Body, Meta)> {
        let f = self.conn.files(ctx)?.open(stored)?;
        let m = f.stat()?;
        if m.dir {
            bail!("this is a folder");
        }
        Ok((Box::new(f.stream(m.size.clamp(1, 128 << 10) as usize + 1)), m))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put(&self, ctx: &Ctx, tmp: &str, stored: &str, body: &mut dyn Read, modified: Option<i64>, mode: Option<u32>, expect: &Expect) -> Result<()> {
        let files = self.conn.files(ctx)?;
        let r = (|| {
            let f = files.create(tmp)?;
            let want = f.write_all(ctx, &mut Stopping(ctx, body))?;
            if let Some(m) = mode {
                let _ = f.chmod(m);
            }
            f.sync();
            f.close()?;
            check_size(&files, tmp, want)?;
            if let Some(t) = modified {
                let _ = files.set_modified(tmp, t);
            }
            self.commit(ctx, &files, tmp, stored, expect)
        })();
        if r.is_err() {
            let _ = files.remove(tmp);
        }
        r
    }

    fn commit(&self, ctx: &Ctx, files: &Files, tmp: &str, stored: &str, expect: &Expect) -> Result<()> {
        match expect {
            Expect::Nothing => {
                if files.lstat(stored).is_ok() {
                    return Err(Fail::Exists.into());
                }
                files.rename(tmp, stored).map_err(|e| if files.lstat(stored).is_ok() { Fail::Exists.into() } else { e })
            }
            Expect::Any if files.stat(stored).is_ok_and(|m| m.dir) => Err(Fail::Exists.into()),
            Expect::Any => files.replace(tmp, stored),
            Expect::Version(v) => match self.conn.helper(ctx, &["commit", tmp, stored, v]).1 {
                Err(e) if exit_code(&e) == 3 => Err(Fail::Changed.into()),
                r => r,
            },
        }
    }

    pub fn version(&self, ctx: &Ctx, stored: &str) -> Result<String> {
        Ok(self.conn.help(ctx, &["ver", stored])?.trim().into())
    }

    pub fn remove_all(&self, ctx: &Ctx, stored: &str) -> Result<()> {
        self.conn.help(ctx, &["rm", stored]).map(drop)
    }

    pub fn rename(&self, files: &Files, from: &str, to: &str, replace: bool) -> Result<()> {
        if from == to {
            return Ok(());
        }
        match files.lstat(to) {
            Ok(m) if !replace || m.dir => Err(Fail::Exists.into()),
            Ok(_) => files.replace(from, to),
            Err(_) => files.rename(from, to),
        }
    }
}

/// The files of a server as they are.
pub struct Plain(pub Remote);

impl Plain {
    pub fn home(&self, ctx: &Ctx) -> Result<String> {
        self.0.conn.files(ctx)?.real_path(".")
    }

    fn protected(&self, name: &str) -> bool {
        let folder = &self.0.folder;
        name == "/" || name == folder || path::under(folder, name) || {
            PROTECTED.iter().map(|d| path::join(&[folder, d])).any(|d| name == d || path::under(name, &d))
        }
    }

    fn guard(&self, names: &[&str]) -> Result<()> {
        for n in names {
            if self.protected(n) {
                return Err(Fail::Protected.into());
            }
            if path::base(n).len() > 255 {
                bail!("this name is too long");
            }
        }
        Ok(())
    }

    fn beside(&self, name: &str) -> String {
        path::join(&[path::dir(name), &format!("{TEMP}{}", random_name(6))])
    }
}

impl Fs for Plain {
    fn list(&self, ctx: &Ctx, dir: &str) -> Result<Vec<Entry>> {
        let files = self.0.conn.files(ctx)?;
        let dir = path::remote(dir);
        let mut out: Vec<Entry> = Vec::new();
        for (name, m) in files.list(ctx, &dir)?.iter().filter(|(n, _)| !n.starts_with(TEMP)) {
            out.push(Entry { protected: self.protected(&path::join(&[&dir, name])), ..Entry::of(name, m) });
        }
        // What a link points to.
        each(out.iter_mut().filter(|e| e.link).collect(), 16, |e| {
            if let Ok(m) = files.stat(&path::join(&[&dir, &e.name])) {
                (e.dir, e.size) = (m.dir, m.size as i64);
            }
        });
        Ok(sorted(out))
    }

    fn stat(&self, ctx: &Ctx, name: &str) -> Result<Entry> {
        let files = self.0.conn.files(ctx)?;
        let name = path::remote(name);
        let mut e = Entry::of(path::base(&name), &files.lstat(&name)?);
        if e.link && let Ok(m) = files.stat(&name) {
            (e.dir, e.size) = (m.dir, m.size as i64);
        }
        Ok(e)
    }

    fn open(&self, ctx: &Ctx, name: &str) -> Result<(Body, Entry)> {
        let name = path::remote(name);
        let (r, m) = self.0.read(ctx, &name)?;
        Ok((r, Entry::of(path::base(&name), &m)))
    }

    fn version(&self, ctx: &Ctx, name: &str) -> Result<String> {
        self.0.version(ctx, &path::remote(name))
    }

    fn write(&self, ctx: &Ctx, name: &str, body: &mut dyn Read, modified: Option<i64>, expect: &Expect) -> Result<()> {
        let mut name = path::remote(name);
        self.guard(&[&name])?;
        let files = self.0.conn.files(ctx)?;
        let mut mode = None;
        if *expect != Expect::Nothing {
            if let Ok(to) = files.real_path(&name)
                && !to.is_empty()
            {
                name = to;
            }
            mode = files.stat(&name).ok().map(|m| m.mode);
            self.guard(&[&name])?;
        }
        self.0.put(ctx, &self.beside(&name), &name, body, modified, mode, expect)
    }

    fn mkdir(&self, ctx: &Ctx, name: &str) -> Result<()> {
        let name = path::remote(name);
        self.guard(&[&name])?;
        let files = self.0.conn.files(ctx)?;
        files.mkdir(&name).map_err(|e| if files.lstat(&name).is_ok() { Fail::Exists.into() } else { e })
    }

    fn rename(&self, ctx: &Ctx, from: &str, to: &str, replace: bool) -> Result<()> {
        let (from, to) = (path::remote(from), path::remote(to));
        self.guard(&[&from, &to])?;
        if path::under(&to, &from) {
            bail!("a folder cannot be moved into itself");
        }
        let files = self.0.conn.files(ctx)?;
        match self.0.rename(&files, &from, &to, replace) {
            Err(e) if ![Fail::Exists, Fail::Denied, Fail::NotThere, Fail::Gone].iter().any(|f| is(&e, *f)) => {}
            r => return r,
        }
        // Another disk of the server.
        self.copy(ctx, &from, &to)?;
        self.0.remove_all(ctx, &from)
    }

    fn copy(&self, ctx: &Ctx, from: &str, to: &str) -> Result<()> {
        let (from, to) = (path::remote(from), path::remote(to));
        self.guard(&[&to])?;
        if from == to || path::under(&to, &from) {
            bail!("a folder cannot be copied into itself");
        }
        let tmp = self.beside(&to);
        self.0.conn.help(ctx, &["copy", &from, &tmp])?;
        let r = self.0.conn.files(ctx).and_then(|f| self.0.rename(&f, &tmp, &to, false));
        if r.is_err() {
            let _ = self.0.remove_all(&Ctx::new(), &tmp);
        }
        r
    }

    fn remove(&self, ctx: &Ctx, name: &str, _dir: bool) -> Result<()> {
        let name = path::remote(name);
        self.guard(&[&name])?;
        let files = self.0.conn.files(ctx)?;
        if files.lstat(&name)?.dir { self.0.remove_all(ctx, &name) } else { files.remove(&name) }
    }
}

impl Servers {
    pub fn files(&self, id: &str) -> Result<Plain> {
        let (r, conn) = self.open(id)?;
        Ok(Plain(Remote { conn, folder: r.folder.clone() }))
    }
}

/// The files of this computer.
pub struct Local;

fn local_entry(name: &str, m: &std::fs::Metadata) -> Entry {
    let modified = m.modified().map(util::unix).unwrap_or_default();
    Entry { name: name.into(), size: m.len() as i64, modified, dir: m.is_dir(), link: false, protected: false }
}

impl Fs for Local {
    fn join(&self, dir: &str, name: &str) -> String {
        util::clean_path(&std::path::Path::new(dir).join(name).to_string_lossy())
    }

    fn split(&self, name: &str) -> (String, String) {
        let name = util::clean_path(name);
        let p = std::path::Path::new(&name);
        let dir = p.parent().map_or_else(|| name.clone(), |d| d.to_string_lossy().into());
        let base = p.file_name().map_or_else(|| name.clone(), |b| b.to_string_lossy().into());
        (dir, base)
    }

    fn safe_name(&self, name: &str) -> String {
        util::safe_name_on(name, cfg!(windows))
    }

    fn list(&self, _: &Ctx, dir: &str) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        for d in std::fs::read_dir(dir)?.flatten() {
            let Ok(m) = std::fs::metadata(d.path()) else { continue };
            if m.is_dir() || m.is_file() {
                out.push(Entry { link: util::is_link(&d.path()), ..local_entry(&d.file_name().to_string_lossy(), &m) });
            }
        }
        Ok(sorted(out))
    }

    fn stat(&self, _: &Ctx, name: &str) -> Result<Entry> {
        Ok(local_entry(&self.split(name).1, &std::fs::metadata(name)?))
    }

    fn open(&self, _: &Ctx, name: &str) -> Result<(Body, Entry)> {
        let f = std::fs::File::open(name)?;
        let m = f.metadata()?;
        if !m.is_file() {
            bail!("this is not a file");
        }
        Ok((Box::new(f), local_entry(&self.split(name).1, &m)))
    }

    fn version(&self, _: &Ctx, _: &str) -> Result<String> {
        bail!("not available for files on this computer")
    }

    fn write(&self, ctx: &Ctx, name: &str, body: &mut dyn Read, modified: Option<i64>, expect: &Expect) -> Result<()> {
        let free = || if *expect == Expect::Nothing && std::fs::symlink_metadata(name).is_ok() { Err(anyhow::Error::from(Fail::Exists)) } else { Ok(()) };
        free()?;
        let tmp = self.join(&self.split(name).0, &format!("{TEMP}{}", random_name(5)));
        let r = (|| {
            let mut f = std::fs::File::create_new(&tmp)?;
            let mut b = vec![0; 1 << 20];
            loop {
                ctx.check()?;
                let n = body.read(&mut b)?;
                if n == 0 {
                    break;
                }
                std::io::Write::write_all(&mut f, &b[..n])?;
            }
            drop(f);
            if let Some(t) = modified {
                util::set_modified(tmp.as_ref(), t);
            }
            free()?;
            Ok(std::fs::rename(&tmp, name)?)
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    fn mkdir(&self, _: &Ctx, name: &str) -> Result<()> {
        Ok(std::fs::create_dir(name)?)
    }

    fn rename(&self, _: &Ctx, _: &str, _: &str, _: bool) -> Result<()> {
        bail!("files on this computer are not moved here")
    }

    fn copy(&self, _: &Ctx, _: &str, _: &str) -> Result<()> {
        bail!("files on this computer are not copied here")
    }

    fn remove(&self, _: &Ctx, _: &str, _: bool) -> Result<()> {
        bail!("files on this computer are not deleted here")
    }
}

/// Keeps something that was worked out for later.
pub(super) type Known<K, V> = Mutex<std::collections::HashMap<K, V>>;

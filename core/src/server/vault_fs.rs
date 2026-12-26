//! The files of a server vault: a gocryptfs folder, of which the server sees
//! neither the names nor what is in them.

use super::fail::{Fail, is};
use super::files::{Body, Entry, Expect, Fs, Known, Remote, TEMP, sorted};
use super::sftp::{Files, Stopping, each};
use super::path;
use crate::gocrypt::{self, CONFIG_NAME, Crypt, DIR_IV_NAME, IV, Kind};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::sync::Arc;

type Iv = [u8; IV];

pub struct VaultFs {
    pub at: Remote,
    pub root: String,
    pub crypt: Arc<Crypt>,
    ivs: Known<String, Iv>,
    long: Known<String, String>,
}

/// Where a file is on the server.
struct Spot {
    dir: String,
    stored: String,
    cipher: String,
    long: bool,
}

impl Spot {
    fn path(&self) -> String {
        path::join(&[&self.dir, &self.stored])
    }

    fn name_file(&self) -> String {
        path::join(&[&self.dir, &gocrypt::name_file(&self.stored)])
    }
}

impl VaultFs {
    pub fn new(at: Remote, root: String, crypt: Arc<Crypt>) -> VaultFs {
        VaultFs { at, root, crypt, ivs: Mutex::default(), long: Mutex::default() }
    }

    fn iv(&self, files: &Arc<Files>, stored: &str, fresh: bool) -> Result<Iv> {
        if !fresh && let Some(iv) = self.ivs.lock().get(stored) {
            return Ok(*iv);
        }
        let got = files.read(&path::join(&[stored, DIR_IV_NAME]), 64).inspect_err(|_| {
            self.ivs.lock().remove(stored);
        })?;
        let iv: Iv = got.try_into().ok().filter(|iv| *iv != [0; IV]).ok_or_else(|| anyhow!("{}", gocrypt::Bad::Damaged))?;
        self.ivs.lock().insert(stored.into(), iv);
        Ok(iv)
    }

    fn forget(&self, stored: &str) {
        self.ivs.lock().retain(|k, _| k != stored && !path::under(k, stored));
    }

    /// Where the folder name is on the server.
    fn dir(&self, files: &Arc<Files>, name: &str) -> Result<String> {
        let name = path::remote(name);
        let walk = |fresh| {
            let mut at = self.root.clone();
            for part in name.split('/').filter(|p| !p.is_empty()) {
                let iv = self.iv(files, &at, fresh)?;
                at = path::join(&[&at, &gocrypt::stored(&self.crypt.encrypt_name(part, &iv)?).0]);
            }
            anyhow::Ok(at)
        };
        let at = walk(false)?;
        if self.iv(files, &at, true).is_ok() {
            return Ok(at);
        }
        // Another computer may have made a folder with the same name again.
        let at = walk(true)?;
        self.iv(files, &at, true)?;
        Ok(at)
    }

    fn spot(&self, files: &Arc<Files>, name: &str) -> Result<Spot> {
        let (parent, base) = self.split(name);
        if base == "/" {
            bail!("this is the vault itself");
        }
        let dir = self.dir(files, &parent)?;
        let cipher = self.crypt.encrypt_name(&base, &self.iv(files, &dir, false)?)?;
        let (stored, long) = gocrypt::stored(&cipher);
        Ok(Spot { dir, stored, cipher, long })
    }

    /// A long name is in a file of its own.
    fn put_name(&self, files: &Arc<Files>, s: &Spot) -> Result<()> {
        if !s.long || files.lstat(&s.name_file()).is_ok() {
            return Ok(());
        }
        files.write(&self.at.tmp(), &s.name_file(), s.cipher.as_bytes(), 0o400)
    }

    fn drop_name(&self, files: &Files, s: &Spot) {
        if s.long && files.lstat(&s.path()).is_err_and(|e| is(&e, Fail::NotThere)) {
            let _ = files.remove(&s.name_file());
        }
    }

    fn long_name(&self, files: &Arc<Files>, dir: &str, stored: &str) -> Result<String> {
        if let Some(n) = self.long.lock().get(stored) {
            return Ok(n.clone());
        }
        let name = String::from_utf8(files.read(&path::join(&[dir, &gocrypt::name_file(stored)]), 4096)?)?;
        if gocrypt::stored(&name).0 != stored {
            bail!("{}", gocrypt::Bad::Damaged);
        }
        self.long.lock().insert(stored.into(), name.clone());
        Ok(name)
    }
}

pub fn make_cipher_dir(files: &Arc<Files>, dir: &str) -> Result<()> {
    files.mkdir(dir)?;
    let _ = files.chmod(dir, 0o700);
    files.write(&path::join(&[dir, &format!("{TEMP}iv")]), &path::join(&[dir, DIR_IV_NAME]), &util::random::<IV>(), 0o400)
}

/// Reads what crypt makes of from, with the key of the vault kept along.
fn decrypted(crypt: Arc<Crypt>, from: Body) -> Body {
    let (tx, rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<u8>>>(4);
    std::thread::spawn(move || {
        let mut r = crypt.reader(from);
        loop {
            let mut b = vec![0; 256 << 10];
            let n = match r.read(&mut b) {
                Ok(0) => return,
                Ok(n) => n,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            };
            b.truncate(n);
            if tx.send(Ok(b)).is_err() {
                return;
            }
        }
    });
    struct Parts(std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>, std::io::Cursor<Vec<u8>>);
    impl Read for Parts {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            loop {
                let n = self.1.read(out)?;
                if n > 0 || out.is_empty() {
                    return Ok(n);
                }
                match self.0.recv() {
                    Ok(b) => self.1 = std::io::Cursor::new(b?),
                    Err(_) => return Ok(0),
                }
            }
        }
    }
    Box::new(Parts(rx, Default::default()))
}

impl Fs for VaultFs {
    fn list(&self, ctx: &Ctx, dir: &str) -> Result<Vec<Entry>> {
        let files = self.at.conn.files(ctx)?;
        let at = self.dir(&files, dir)?;
        let iv = self.iv(&files, &at, false)?;
        let out = Mutex::new(Vec::new());
        each(files.list(ctx, &at)?, 16, |(stored, m)| {
            let cipher = match gocrypt::kind_of(&stored) {
                _ if m.link => return,
                Kind::Internal => return,
                Kind::Long => self.long_name(&files, &at, &stored),
                _ => Ok(stored.clone()),
            };
            let Some(name) = cipher.ok().and_then(|c| self.crypt.decrypt_name(&c, &iv).ok()) else { return };
            let mut e = Entry::of(&name, &m);
            if !e.dir {
                e.size = gocrypt::plain_size(m.size) as i64;
            }
            out.lock().push(e);
        });
        Ok(sorted(out.into_inner()))
    }

    fn stat(&self, ctx: &Ctx, name: &str) -> Result<Entry> {
        let name = path::remote(name);
        if name == "/" {
            return Ok(Entry { name, dir: true, ..Default::default() });
        }
        let files = self.at.conn.files(ctx)?;
        let m = files.lstat(&self.spot(&files, &name)?.path())?;
        let mut e = Entry::of(path::base(&name), &m);
        if !e.dir {
            e.size = gocrypt::plain_size(m.size) as i64;
        }
        Ok(e)
    }

    fn open(&self, ctx: &Ctx, name: &str) -> Result<(Body, Entry)> {
        let files = self.at.conn.files(ctx)?;
        let (r, m) = self.at.read(ctx, &self.spot(&files, name)?.path())?;
        let e = Entry { size: gocrypt::plain_size(m.size) as i64, ..Entry::of(path::base(&path::remote(name)), &m) };
        Ok((decrypted(self.crypt.clone(), r), e))
    }

    fn version(&self, ctx: &Ctx, name: &str) -> Result<String> {
        let files = self.at.conn.files(ctx)?;
        match self.spot(&files, name) {
            Err(e) if is(&e, Fail::NotThere) => Ok("none".into()),
            s => self.at.version(ctx, &s?.path()),
        }
    }

    fn write(&self, ctx: &Ctx, name: &str, body: &mut dyn Read, modified: Option<i64>, expect: &Expect) -> Result<()> {
        let files = self.at.conn.files(ctx)?;
        let s = self.spot(&files, name)?;
        self.put_name(&files, &s)?;
        let mut sealed = self.crypt.encrypter(Stopping(ctx, body));
        self.at.put(ctx, &self.at.tmp(), &s.path(), &mut sealed, modified, Some(0o600), expect)
    }

    fn mkdir(&self, ctx: &Ctx, name: &str) -> Result<()> {
        let files = self.at.conn.files(ctx)?;
        let s = self.spot(&files, name)?;
        self.put_name(&files, &s)?;
        let tmp = self.at.tmp();
        make_cipher_dir(&files, &tmp)?;
        self.at.rename(&files, &tmp, &s.path(), false).inspect_err(|_| {
            let _ = files.remove(&path::join(&[&tmp, DIR_IV_NAME]));
            let _ = files.rmdir(&tmp);
        })
    }

    fn rename(&self, ctx: &Ctx, from: &str, to: &str, replace: bool) -> Result<()> {
        let (from, to) = (path::remote(from), path::remote(to));
        if from == to {
            return Ok(());
        }
        if path::under(&to, &from) {
            bail!("a folder cannot be moved into itself");
        }
        let files = self.at.conn.files(ctx)?;
        let (a, b) = (self.spot(&files, &from)?, self.spot(&files, &to)?);
        self.put_name(&files, &b)?;
        self.at.rename(&files, &a.path(), &b.path(), replace).inspect_err(|_| self.drop_name(&files, &b))?;
        self.drop_name(&files, &a);
        self.forget(&a.path());
        Ok(())
    }

    fn copy(&self, ctx: &Ctx, from: &str, to: &str) -> Result<()> {
        let (from, to) = (path::remote(from), path::remote(to));
        if from == to || path::under(&to, &from) {
            bail!("a folder cannot be copied into itself");
        }
        let files = self.at.conn.files(ctx)?;
        let (a, b) = (self.spot(&files, &from)?, self.spot(&files, &to)?);
        let tmp = self.at.tmp();
        self.at.conn.help(ctx, &["copy", &a.path(), &tmp])?;
        self.put_name(&files, &b).and_then(|()| self.at.rename(&files, &tmp, &b.path(), false)).inspect_err(|_| {
            let _ = self.at.remove_all(&Ctx::new(), &tmp);
        })
    }

    fn remove(&self, ctx: &Ctx, name: &str, _dir: bool) -> Result<()> {
        let files = self.at.conn.files(ctx)?;
        let s = self.spot(&files, name)?;
        if files.lstat(&s.path())?.dir {
            let gone = self.at.tmp();
            files.rename(&s.path(), &gone)?;
            self.forget(&s.path());
            self.drop_name(&files, &s);
            return self.at.remove_all(ctx, &gone);
        }
        files.remove(&s.path())?;
        self.drop_name(&files, &s);
        Ok(())
    }
}

/// Makes the folder of a new vault, with its settings.
pub fn make_root(files: &Arc<Files>, dir: &str, conf: &[u8]) -> Result<()> {
    make_cipher_dir(files, dir)?;
    files.write(&path::join(&[dir, &format!("{TEMP}conf")]), &path::join(&[dir, CONFIG_NAME]), conf, 0o400)
}

/// Copies and counts.
pub fn copy_to(ctx: &Ctx, from: &mut dyn Read, to: &mut dyn Write, mut each: impl FnMut(&[u8])) -> Result<u64> {
    let mut b = vec![0; 1 << 20];
    let mut all = 0;
    loop {
        ctx.check()?;
        let n = from.read(&mut b)?;
        if n == 0 {
            return Ok(all);
        }
        to.write_all(&b[..n])?;
        each(&b[..n]);
        all += n as u64;
    }
}

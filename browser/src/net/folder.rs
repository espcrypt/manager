//! A vault on a server that is a folder with encrypted files, of which the
//! server sees neither the names nor what is in them. The same format as in the
//! app, which is that of gocryptfs.

use super::sftp::{Files, Meta, OpenFile, not_there};
use crate::files::{Later, Source};
use crate::shared::gocrypt::{self, BLOCK, Bad, CIPHER_BLOCK, CONFIG_NAME, Crypt, DIR_IV_NAME, HEADER, IV, Kind};
use crate::shared::server::path;
use crate::shared::util::random;
use anyhow::{Result, bail};
use futures_util::future::join_all;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

type Iv = [u8; IV];

pub struct Folder {
    files: Rc<Files>,
    root: String,
    /// Where things are made that then get their place at once.
    tmp: String,
    crypt: Rc<Crypt>,
    ivs: RefCell<HashMap<String, Iv>>,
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

impl Folder {
    pub async fn open(files: Rc<Files>, root: String, tmp: String, password: &str) -> Result<Folder> {
        let conf = files.read(&path::join(&[&root, CONFIG_NAME]), 1 << 16).await?;
        let crypt = Rc::new(Crypt::open(&conf, password.as_bytes())?);
        Ok(Folder { files, root, tmp, crypt, ivs: RefCell::default() })
    }

    async fn iv(&self, stored: &str) -> Result<Iv> {
        if let Some(iv) = self.ivs.borrow().get(stored) {
            return Ok(*iv);
        }
        let got = self.files.read(&path::join(&[stored, DIR_IV_NAME]), 64).await?;
        let Some(iv) = got.try_into().ok().filter(|iv| *iv != [0; IV]) else { bail!(Bad::Damaged) };
        self.ivs.borrow_mut().insert(stored.into(), iv);
        Ok(iv)
    }

    /// Where the folder name is on the server, and the number of its names.
    async fn dir(&self, name: &str) -> Result<(String, Iv)> {
        let walk = || async {
            let mut at = self.root.clone();
            let mut iv = self.iv(&at).await?;
            for part in name.split('/').filter(|p| !p.is_empty()) {
                at = path::join(&[&at, &gocrypt::stored(&self.crypt.encrypt_name(part, &iv)?).0]);
                iv = self.iv(&at).await?;
            }
            anyhow::Ok((at, iv))
        };
        match walk().await {
            // Another computer may have made a folder with the same name again.
            Err(e) if not_there(&e) => {
                self.ivs.borrow_mut().clear();
                walk().await
            }
            r => r,
        }
    }

    async fn spot(&self, name: &str) -> Result<Spot> {
        let name = path::remote(name);
        if name == "/" {
            bail!("this is the vault itself");
        }
        let (dir, iv) = self.dir(path::dir(&name)).await?;
        let cipher = self.crypt.encrypt_name(path::base(&name), &iv)?;
        let (stored, long) = gocrypt::stored(&cipher);
        Ok(Spot { dir, stored, cipher, long })
    }

    pub async fn list(&self, dir: &str) -> Result<Vec<(String, Meta)>> {
        self.ivs.borrow_mut().clear();
        let (at, iv) = self.dir(dir).await?;
        let (at, all) = (&at, self.files.list(&at).await?);
        let read = |(stored, mut m): (String, Meta)| async move {
            let cipher = match gocrypt::kind_of(&stored) {
                _ if m.link => return None,
                Kind::Internal => return None,
                Kind::Normal => stored,
                Kind::Long => {
                    let name = self.files.read(&path::join(&[at, &gocrypt::name_file(&stored)]), 4096).await.ok()?;
                    String::from_utf8(name).ok().filter(|n| gocrypt::stored(n).0 == stored)?
                }
            };
            if !m.dir {
                m.size = gocrypt::plain_size(m.size);
            }
            Some((self.crypt.decrypt_name(&cipher, &iv).ok()?, m))
        };
        Ok(join_all(all.into_iter().map(read)).await.into_iter().flatten().collect())
    }

    pub async fn file(&self, name: &str) -> Result<InFolder> {
        let file = self.files.open(&self.spot(name).await?.path()).await?;
        let size = gocrypt::plain_size(file.stat().await?.size);
        let id = if size == 0 { Vec::new() } else { gocrypt::file_id(&file.read_at(0, HEADER).await?)? };
        Ok(InFolder { file: Rc::new(file), crypt: self.crypt.clone(), name: path::base(&path::remote(name)).into(), id: id.into(), size })
    }

    /// A long name is in a file of its own.
    async fn put_name(&self, s: &Spot) -> Result<()> {
        if !s.long || self.files.lstat(&s.name_file()).await.is_ok() {
            return Ok(());
        }
        self.files.write(&self.temporary(), &s.name_file(), s.cipher.as_bytes(), 0o400).await
    }

    async fn drop_name(&self, s: &Spot) {
        if s.long && self.files.lstat(&s.path()).await.is_err_and(|e| not_there(&e)) {
            let _ = self.files.remove(&s.name_file()).await;
        }
    }

    fn temporary(&self) -> String {
        path::join(&[&self.tmp, &hex::encode(random::<12>())])
    }

    /// Saves a file under a name that is not in use yet.
    pub async fn put(&self, name: &str, from: &dyn Source, told: &dyn Fn(u64)) -> Result<()> {
        let s = self.spot(name).await?;
        if self.files.lstat(&s.path()).await.is_ok() {
            bail!("something with this name is there already");
        }
        let tmp = self.temporary();
        let (id, step) = (gocrypt::new_file_id(), 128 * BLOCK);
        let go = async {
            let f = self.files.create(&tmp).await?;
            let (mut at, mut to, mut block) = (0, 0, 0);
            while at < from.size() {
                let plain = from.read(at, step).await?;
                if plain.len() < step && at + (plain.len() as u64) < from.size() {
                    bail!("the file is shorter than it says");
                }
                let mut out = Vec::with_capacity(HEADER + plain.len().div_ceil(BLOCK) * CIPHER_BLOCK);
                block = self.crypt.seal_blocks(&plain, block, &id, &mut out);
                f.write_at(to, &out).await?;
                (at, to) = (at + plain.len() as u64, to + out.len() as u64);
                told(at);
            }
            f.close().await?;
            if self.files.lstat(&tmp).await?.size != to {
                bail!("the server did not store all of it");
            }
            self.put_name(&s).await?;
            self.files.rename(&tmp, &s.path()).await
        };
        let r = go.await;
        if r.is_err() {
            let _ = self.files.remove(&tmp).await;
            self.drop_name(&s).await;
        }
        r
    }

    pub async fn mkdir(&self, name: &str) -> Result<()> {
        let s = self.spot(name).await?;
        let tmp = self.temporary();
        self.files.mkdir(&tmp).await?;
        let iv = path::join(&[&tmp, DIR_IV_NAME]);
        let go = async {
            self.files.write(&format!("{iv}.new"), &iv, &random::<IV>(), 0o400).await?;
            self.put_name(&s).await?;
            self.files.rename(&tmp, &s.path()).await
        };
        let r = go.await;
        if r.is_err() {
            let _ = self.files.remove(&iv).await;
            let _ = self.files.rmdir(&tmp).await;
            self.drop_name(&s).await;
        }
        r
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (a, b) = (self.spot(from).await?, self.spot(to).await?);
        self.put_name(&b).await?;
        let r = self.files.rename(&a.path(), &b.path()).await;
        self.drop_name(if r.is_ok() { &a } else { &b }).await;
        self.ivs.borrow_mut().clear();
        r
    }

    pub async fn remove(&self, name: &str) -> Result<()> {
        let s = self.spot(name).await?;
        if self.files.lstat(&s.path()).await?.dir {
            // It is gone at once for who looks at it meanwhile.
            let gone = self.temporary();
            self.files.rename(&s.path(), &gone).await?;
            self.drop_name(&s).await;
            self.ivs.borrow_mut().clear();
            return self.files.remove_all(&gone).await;
        }
        self.files.remove(&s.path()).await?;
        self.drop_name(&s).await;
        Ok(())
    }
}

/// A file in such a folder.
pub struct InFolder {
    file: Rc<OpenFile>,
    crypt: Rc<Crypt>,
    name: String,
    id: Rc<[u8]>,
    size: u64,
}

impl Source for InFolder {
    fn name(&self) -> String {
        self.name.clone()
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (file, crypt, id) = (self.file.clone(), self.crypt.clone(), self.id.clone());
        let end = (from + size as u64).min(self.size);
        Box::pin(async move {
            if from >= end {
                return Ok(Vec::new());
            }
            let (first, last) = (from / BLOCK as u64, (end - 1) / BLOCK as u64);
            let mut b = file.read_at(HEADER as u64 + first * CIPHER_BLOCK as u64, (last - first + 1) as usize * CIPHER_BLOCK).await?;
            crypt.open_blocks(&mut b, first, &id)?;
            let skip = (from - first * BLOCK as u64) as usize;
            let want = (end - from) as usize;
            if b.len() < skip + want {
                bail!(Bad::Damaged);
            }
            b.drain(..skip);
            b.truncate(want);
            Ok(b)
        })
    }
}

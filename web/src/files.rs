//! What goes between the computer with the browser and the app: a copy of a file
//! that was chosen there, and a new one until it is downloaded. They can be
//! keys, so they go as soon as nothing needs them.

use anyhow::{Context, Result};
use espcrypt_core::{config, util};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PREFIX: &str = "web-files-";

pub struct Files {
    dir: PathBuf,
    /// What can be downloaded, by its token.
    ready: Mutex<HashMap<String, PathBuf>>,
    offer: Box<dyn Fn(&str, &str) + Send + Sync>,
}

pub fn token() -> String {
    use base64::Engine;
    base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(util::random::<32>())
}

fn private_dir(at: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(at);
    #[cfg(not(unix))]
    std::fs::create_dir(at)
}

impl Files {
    /// offer tells the browser that there is something to download.
    pub fn new(offer: impl Fn(&str, &str) + Send + Sync + 'static) -> Result<Files> {
        std::fs::create_dir_all(config::dir())?;
        // Left behind when the computer went down.
        for e in std::fs::read_dir(config::dir())?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX)) {
            let _ = std::fs::remove_dir_all(e.path());
        }
        let dir = config::dir().join(format!("{PREFIX}{}", u64::from_le_bytes(util::random())));
        private_dir(&dir)?;
        Ok(Files { dir, ready: Mutex::default(), offer: Box::new(offer) })
    }

    pub fn close(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    pub fn own(&self, p: &Path) -> bool {
        p.starts_with(&self.dir) && p != self.dir && !p.components().any(|c| c == std::path::Component::ParentDir)
    }

    /// Also takes the folder that was made for the file.
    fn remove(&self, p: &Path) {
        if let Some(d) = p.parent().filter(|d| self.own(d)) {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    fn place(&self, name: &str) -> Result<PathBuf> {
        let name = name.rsplit(['/', '\\']).next().unwrap_or_default();
        let name = util::safe_name_on(name, true);
        let name = if name.trim_matches(['.', '_', ' ']).is_empty() { "file" } else { &name };
        let dir = self.dir.join(u64::from_le_bytes(util::random()).to_string());
        private_dir(&dir)?;
        Ok(dir.join(name))
    }

    pub fn upload(&self, name: &str, from: &mut impl Read) -> Result<PathBuf> {
        let p = self.place(name)?;
        let mut write = || -> std::io::Result<()> {
            let mut o = std::fs::File::options();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            std::io::copy(from, &mut o.open(&p)?)?;
            Ok(())
        };
        if let Err(e) = write() {
            self.remove(&p);
            return Err(e).context("the file did not arrive");
        }
        Ok(p)
    }

    /// The place for a new file, which the browser downloads once the work that
    /// asked for it has ended.
    pub fn save(self: &Arc<Self>, name: &str) -> Result<PathBuf> {
        let p = self.place(name)?;
        self.after(p.clone(), true);
        Ok(p)
    }

    /// A dialog was answered with this. A copy goes after the work that asked
    /// for it, or stays until the end when it is needed later.
    pub fn chosen(self: &Arc<Self>, p: &Path, later: bool) {
        if self.own(p) && !later {
            self.after(p.to_path_buf(), false);
        }
    }

    /// Work has a thread of its own, so it has ended when that does.
    fn after(self: &Arc<Self>, p: PathBuf, new: bool) {
        struct Work(Vec<(Arc<Files>, PathBuf, bool)>);
        impl Drop for Work {
            fn drop(&mut self) {
                for (f, p, new) in self.0.drain(..) {
                    f.ended(p, new);
                }
            }
        }
        thread_local!(static WORK: RefCell<Work> = const { RefCell::new(Work(Vec::new())) });
        WORK.with_borrow_mut(|w| w.0.push((self.clone(), p, new)));
    }

    fn ended(&self, p: PathBuf, new: bool) {
        if !new || !p.is_file() {
            return self.remove(&p);
        }
        let (id, name) = (token(), p.file_name().unwrap_or_default().to_string_lossy().into_owned());
        self.ready.lock().insert(id.clone(), p);
        (self.offer)(&id, &name);
    }

    /// Where a download is. It can be had once.
    pub fn take(&self, id: &str) -> Option<PathBuf> {
        self.ready.lock().remove(id)
    }

    pub fn taken(&self, p: &Path) {
        self.remove(p);
    }

    /// Leaves the place of a copy out of what the pages show.
    pub fn tidy(&self, text: &str) -> String {
        let at = format!("{}{}", self.dir.display(), std::path::MAIN_SEPARATOR);
        let mut parts = text.split(&at);
        let mut out = parts.next().unwrap_or_default().to_string();
        for p in parts {
            // Each file has its own numbered folder.
            out += p.trim_start_matches(|c: char| c.is_ascii_digit()).trim_start_matches(['/', '\\']);
        }
        out
    }
}

//! Files of a server that are open in a program here. There is a working copy
//! on this computer, and every change of it goes to the server.

use super::containers::conflict_name;
use super::fail::{Fail, is, offline, plain};
use super::files::{Expect, Fs, Local};
use super::folders::server_of;
use super::record::{Record, new_id};
use super::sftp::each;
use super::transfer::unique;
use super::vault_fs::copy_to;
use super::{Servers, crypt, path};
use crate::gocrypt::Crypt;
use crate::proc::Ctx;
use crate::util;
use anyhow::{Context, Result, anyhow};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const POLL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkState {
    #[default]
    Open,
    Saving,
    Saved,
    Conflict,
    Waiting,
    Failed,
    Closed,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct OpenFile {
    pub id: String,
    pub place: String,
    pub path: String,
    pub name: String,
    pub local: String,
    pub state: WorkState,
    pub message: String,
    pub saved: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Tracked {
    path: String,
    version: String,
    hash: String,
    #[serde(skip)]
    size: Option<u64>,
    #[serde(skip)]
    changed: Option<SystemTime>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Manifest {
    place: String,
    path: String,
    name: String,
    files: BTreeMap<String, Tracked>,
}

pub(super) struct Work {
    m: Arc<Servers>,
    id: String,
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    watch: Mutex<Option<(Ctx, std::thread::JoinHandle<()>)>>,
    /// One save at a time.
    saving: Mutex<()>,
    state: Mutex<OpenFile>,
    man: Mutex<Manifest>,
}

fn hash_file(p: &Path) -> std::io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut f = std::fs::File::open(p)?;
    let n = copy_to(&Ctx::new(), &mut f, &mut std::io::sink(), |b| h.update(b)).map_err(std::io::Error::other)?;
    Ok((hex::encode(h.finalize()), n))
}

/// Tells the working copies of this espcrypt from those of another one.
fn run_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(new_id)
}

/// Files that programs put next to the one they have open.
fn ignored(name: &str) -> bool {
    let l = name.to_lowercase();
    l.starts_with(['.', '~']) || ["~", ".tmp", ".lock", ".lck", ".swp"].iter().any(|e| l.ends_with(e))
}

fn names_in(dir: &Path) -> Result<Vec<String>> {
    Ok(std::fs::read_dir(dir)?.flatten().map(|d| d.file_name().to_string_lossy().into_owned()).collect())
}

impl Work {
    fn new(m: Arc<Servers>, r: &Record, id: &str, dir: PathBuf) -> Work {
        Work {
            m,
            id: id.into(),
            dir,
            key: r.derive("work", id),
            watch: Mutex::default(),
            saving: Mutex::default(),
            state: Mutex::default(),
            man: Mutex::default(),
        }
    }

    fn look(&self) -> OpenFile {
        self.state.lock().clone()
    }

    fn files(&self) -> PathBuf {
        self.dir.join("files")
    }

    fn label(&self) -> String {
        format!("work|{}", self.id)
    }

    fn tell(&self, state: WorkState, message: &str) {
        let mut s = self.state.lock();
        let mut changed = s.state != state || s.message != message;
        (s.state, s.message) = (state, message.into());
        if matches!(state, WorkState::Saved | WorkState::Conflict) {
            s.saved = util::unix_now();
            changed = true;
        }
        let now = s.clone();
        drop(s);
        if changed {
            self.m.hooks.work(&now);
        }
    }

    fn save_manifest(&self) -> Result<()> {
        let data = serde_json::to_vec(&*self.man.lock())?;
        util::write_file(&self.dir.join("manifest"), &crypt::seal(&*self.key, &self.label(), &data))
    }

    fn mark(&self) {
        let _ = std::fs::write(self.dir.join("busy"), run_token());
    }

    /// Whether another espcrypt has this open.
    fn used(&self) -> bool {
        let p = self.dir.join("busy");
        let other = std::fs::read_to_string(&p).is_ok_and(|t| t != run_token());
        let age = std::fs::metadata(&p).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        other && age.is_some_and(|a| a < Duration::from_secs(30))
    }

    fn start(self: &Arc<Self>) {
        self.m.now.lock().work.insert(self.id.clone(), self.clone());
        self.mark();
        let ctx = Ctx::new();
        let (me, stop) = (self.clone(), ctx.clone());
        let task = std::thread::spawn(move || {
            let mut since = Duration::ZERO;
            let mut pause = POLL;
            while stop.sleep(pause) {
                since += pause;
                if since > Duration::from_secs(10) {
                    me.mark();
                    since = Duration::ZERO;
                }
                pause = if me.save(&stop, false).is_err() { POLL * 5 } else { POLL };
            }
        });
        *self.watch.lock() = Some((ctx, task));
    }

    fn stop(&self) {
        if let Some((ctx, task)) = self.watch.lock().take() {
            ctx.cancel();
            let _ = task.join();
        }
    }

    fn save(&self, ctx: &Ctx, last: bool) -> Result<()> {
        let _one = self.saving.lock();
        let mut out = Ok(());
        for name in names_in(&self.files())? {
            let Ok(info) = std::fs::metadata(self.files().join(&name)) else { continue };
            let Ok(changed) = info.modified() else { continue };
            let t = self.man.lock().files.get(&name).cloned();
            let same = t.as_ref().is_some_and(|t| t.size == Some(info.len()) && t.changed == Some(changed));
            let fresh = !last && changed.elapsed().is_ok_and(|e| e < POLL);
            if !info.is_file() || t.is_none() && ignored(&name) || same || fresh {
                continue;
            }
            let r = self.save_one(ctx, &name, t, info.len(), changed);
            if out.is_ok() {
                out = r;
            }
        }
        out
    }

    fn save_one(&self, ctx: &Ctx, name: &str, t: Option<Tracked>, len: u64, changed: SystemTime) -> Result<()> {
        let local = self.files().join(name);
        // A program may have it closed for others just now.
        let Ok((hash, size)) = hash_file(&local) else { return Ok(()) };
        if let Some(t) = &t {
            if t.hash == hash {
                let now = Tracked { size: Some(len), changed: Some(changed), ..t.clone() };
                self.man.lock().files.insert(name.into(), now);
                return Ok(());
            }
            // It may be written anew at this moment.
            if size == 0 && t.size != Some(0) && t.size.is_some() && changed.elapsed().is_ok_and(|e| e < Duration::from_secs(5)) {
                return Ok(());
            }
        }
        self.tell(WorkState::Saving, "");
        let (place, main) = {
            let m = self.man.lock();
            (m.place.clone(), m.path.clone())
        };
        let r = self.m.place(&place).and_then(|fs| self.put(ctx, &*fs, &main, name, &t, &hash, changed).map(|x| (fs, x)));
        let (fs, (target, conflict)) = r.inspect_err(|e| {
            if offline(e) {
                self.tell(WorkState::Waiting, "The server does not answer. Your changes are kept here and saved as soon as it does.");
            } else {
                self.tell(WorkState::Failed, &plain(e));
                self.m.log("error", format!("[Server] Saving {name} failed: {e:#}"));
            }
        })?;
        let version = fs.version(ctx, &target).inspect_err(|e| self.tell(WorkState::Waiting, &plain(e)))?;
        {
            let mut m = self.man.lock();
            m.files.insert(name.into(), Tracked { path: target.clone(), version, hash, size: Some(len), changed: Some(changed) });
            if m.name == name {
                self.state.lock().path = target.clone();
            }
        }
        let _ = self.save_manifest();
        match (conflict, t) {
            (Some(c), Some(t)) => {
                self.m.log("warn", format!("[Server] {} was changed on another computer too; your version is saved as {c}", fs.split(&t.path).1));
                self.tell(WorkState::Conflict, &format!("This file was changed on another computer too. Your version is saved as {c}"));
            }
            _ => self.tell(WorkState::Saved, ""),
        }
        Ok(())
    }

    /// Writes a changed file to the server. Gives where it is now, and its new
    /// name when somebody else changed it there.
    #[allow(clippy::too_many_arguments)]
    fn put(&self, ctx: &Ctx, fs: &dyn Fs, main: &str, name: &str, t: &Option<Tracked>, hash: &str, changed: SystemTime) -> Result<(String, Option<String>)> {
        let write = |to: &str, expect: &Expect| {
            let mut f = std::fs::File::open(self.files().join(name))?;
            fs.write(ctx, to, &mut f, Some(util::unix(changed)), expect)
        };
        let dir = fs.split(main).0;
        let (target, base, expect) = match t {
            Some(t) => (t.path.clone(), fs.split(&t.path).1, Expect::Version(t.version.clone())),
            None => (fs.join(&dir, name), name.to_string(), Expect::Nothing),
        };
        let taken = |e: &anyhow::Error| is(e, Fail::Changed) || is(e, Fail::Exists);
        match write(&target, &expect) {
            Err(e) if is(&e, Fail::Changed) && same_there(ctx, fs, &target, hash) => return Ok((target, None)),
            Err(e) if taken(&e) => {}
            r => return r.map(|()| (target, None)),
        }
        for n in 0..20 {
            let other = if t.is_some() { conflict_name(&base, n) } else { unique(ctx, fs, &dir, name)? };
            let to = fs.join(&dir, &other);
            match write(&to, &Expect::Nothing) {
                Err(e) if taken(&e) => {}
                r => return r.map(|()| (to, Some(other))),
            }
        }
        Err(Fail::Exists.into())
    }

    /// Keeps what is not on the server yet encrypted, and removes the rest.
    fn shelve(&self) -> Result<()> {
        let crypt = Crypt::new(&*self.key);
        let shelf = self.dir.join("shelf");
        std::fs::create_dir_all(&shelf)?;
        for (i, name) in names_in(&self.files())?.iter().enumerate() {
            let local = self.files().join(name);
            let Ok((hash, _)) = hash_file(&local) else { continue };
            let known = self.man.lock().files.get(name).map(|t| t.hash.clone());
            if known.is_none() && ignored(name) || known.is_some_and(|h| h == hash) {
                continue;
            }
            let mut sealed = crypt.encrypter(std::fs::File::open(&local)?);
            Local.write(&Ctx::new(), &shelf.join(format!("{i}.enc")).to_string_lossy(), &mut sealed, None, &Expect::Any)?;
            std::fs::write(shelf.join(format!("{i}.name")), crypt::seal(&*self.key, &self.label(), name.as_bytes()))?;
        }
        Ok(std::fs::remove_dir_all(self.files())?)
    }

    fn unshelve(&self) -> Result<()> {
        let shelf = self.dir.join("shelf");
        let list = util::files_like(&shelf, "", ".enc");
        if list.is_empty() {
            return Ok(());
        }
        let crypt = Crypt::new(&*self.key);
        std::fs::create_dir_all(self.files())?;
        for enc in list {
            let name = crypt::open(&*self.key, &self.label(), &std::fs::read(enc.with_extension("name"))?)?;
            let name = String::from_utf8_lossy(&name).into_owned();
            let mut r = crypt.reader(std::fs::File::open(&enc)?);
            Local.write(&Ctx::new(), &self.files().join(util::base(&name)).to_string_lossy(), &mut r, None, &Expect::Any)?;
        }
        Ok(std::fs::remove_dir_all(shelf)?)
    }
}

fn same_there(ctx: &Ctx, fs: &dyn Fs, target: &str, hash: &str) -> bool {
    let mut h = Sha256::new();
    let read = fs.open(ctx, target).and_then(|(mut r, _)| copy_to(ctx, &mut *r, &mut std::io::sink(), |b| h.update(b)));
    read.is_ok() && hex::encode(h.finalize()) == hash
}

impl Servers {
    pub fn open_files(&self) -> Vec<OpenFile> {
        let mut out: Vec<OpenFile> = self.now.lock().work.values().map(|w| w.look()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Makes a working copy of a file and keeps an eye on it.
    pub fn open_for_edit(&self, ctx: &Ctx, place: &str, name: &str, progress: &dyn Fn(i64, i64)) -> Result<OpenFile> {
        let name = path::remote(name);
        if let Some(f) = self.open_files().into_iter().find(|f| f.place == place && f.path == name) {
            return Ok(f);
        }
        let fs = self.place(place)?;
        let r = self.record(server_of(place))?;
        let id = format!("{}-{}", r.id, new_id());
        let me = self.me.upgrade().ok_or(Fail::Closed)?;
        let w = Arc::new(Work::new(me, &r, &id, self.work_dir.join(&id)));
        std::fs::create_dir_all(w.files())?;
        let get = || {
            let version = fs.version(ctx, &name)?;
            let (mut body, e) = fs.open(ctx, &name)?;
            let local = util::safe_name_on(&e.name, cfg!(windows));
            let target = w.files().join(&local);
            let mut f = std::fs::File::create_new(&target)?;
            let (mut h, mut got) = (Sha256::new(), 0);
            let n = copy_to(ctx, &mut *body, &mut f, |b| {
                h.update(b);
                got += b.len() as i64;
                progress(got, e.size);
            })?;
            drop(f);
            util::set_modified(&target, e.modified);
            let changed = std::fs::metadata(&target)?.modified()?;
            let t = Tracked { path: name.clone(), version, hash: hex::encode(h.finalize()), size: Some(n), changed: Some(changed) };
            *w.man.lock() = Manifest { place: place.into(), path: name.clone(), name: local.clone(), files: [(local, t)].into() };
            let state = OpenFile { id: id.clone(), place: place.into(), path: name.clone(), name: e.name, local: target.to_string_lossy().into(), ..Default::default() };
            *w.state.lock() = state;
            w.save_manifest()
        };
        get().inspect_err(|_: &anyhow::Error| drop(std::fs::remove_dir_all(&w.dir)))?;
        w.start();
        Ok(w.look())
    }

    fn find_work(&self, id: &str) -> Option<Arc<Work>> {
        self.now.lock().work.get(id).cloned()
    }

    pub fn save_open_file(&self, ctx: &Ctx, id: &str) -> Result<()> {
        self.find_work(id).map_or(Ok(()), |w| w.save(ctx, true))
    }

    pub fn close_file(&self, ctx: &Ctx, id: &str, discard: bool) -> Result<()> {
        let Some(w) = self.find_work(id) else { return Ok(()) };
        let name = w.look().name;
        if !discard {
            w.save(ctx, true).map_err(|e| anyhow!("the last changes of {name} are not on the server yet: {}", plain(&e)))?;
        }
        w.stop();
        if std::fs::remove_dir_all(&w.dir).is_err() && w.dir.exists() {
            w.start();
            return Err(anyhow!("the working copy of {name} is still open in another program; close it there first"));
        }
        self.now.lock().work.remove(id);
        self.hooks.work(&OpenFile { state: WorkState::Closed, ..w.look() });
        Ok(())
    }

    pub(super) fn close_work(&self, ctx: &Ctx, place: &str) -> Result<()> {
        self.open_files().iter().filter(|f| f.place == place).try_for_each(|f| self.close_file(ctx, &f.id, false))
    }

    pub(super) fn shelve_work(&self, servers: &HashSet<String>) {
        let of = |w: &Work| servers.contains(server_of(&w.man.lock().place));
        let list: Vec<_> = self.now.lock().work.extract_if(|_, w| of(w)).map(|(_, w)| w).collect();
        each(list, 8, |w| {
            w.stop();
            let name = w.look().name;
            if w.save(&Ctx::new().within(Duration::from_secs(20)), true).is_ok() {
                let _ = std::fs::remove_dir_all(&w.dir);
                return;
            }
            match w.shelve() {
                Ok(()) => self.log("warn", format!("[Server] The last changes of {name} are kept encrypted on this computer until the server answers")),
                Err(e) => self.log("error", format!("[Server] The unsaved changes of {name} stay on this computer in {}: {e:#}", w.files().display())),
            }
        });
    }

    /// Saves what an earlier espcrypt could not put on this server. Gives how
    /// many files that were.
    pub fn recover(&self, ctx: &Ctx, server: &str) -> Result<usize> {
        let r = self.records.get(server)?;
        let mut saved = 0;
        let mut failed = None;
        for dir in util::files_like(&self.work_dir, &format!("{}-", r.id), "") {
            let id = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if self.find_work(&id).is_some() {
                continue;
            }
            match self.recover_one(ctx, &r, &id, dir) {
                Ok(n) => saved += n,
                Err(e) => drop(failed.get_or_insert(e)),
            }
        }
        failed.map_or(Ok(saved), Err)
    }

    fn recover_one(&self, ctx: &Ctx, r: &Record, id: &str, dir: PathBuf) -> Result<usize> {
        let w = Work::new(self.me.upgrade().ok_or(Fail::Closed)?, r, id, dir);
        if w.used() {
            return Ok(0);
        }
        let sealed = match std::fs::read(w.dir.join("manifest")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::remove_dir_all(&w.dir)?;
                return Ok(0);
            }
            r => r?,
        };
        let man: Manifest = util::from_json(&crypt::open(&*w.key, &w.label(), &sealed)?)?;
        *w.state.lock() = OpenFile { id: id.into(), place: man.place.clone(), path: man.path.clone(), name: man.name.clone(), ..Default::default() };
        let place = man.place.clone();
        let before: BTreeMap<String, String> = man.files.iter().map(|(n, t)| (n.clone(), t.hash.clone())).collect();
        *w.man.lock() = man;
        let mut opened = false;
        if let ["vault", server, vault] = place.split(':').collect::<Vec<_>>()[..] {
            opened = !self.now.lock().vaults.contains_key(&place);
            self.open_vault(ctx, server, vault)?;
        }
        let done = w.unshelve().and_then(|()| w.save(ctx, true).map_err(|e| match w.shelve() {
            Err(s) => anyhow!("{e:#}\n{s:#}"),
            Ok(()) => e,
        }));
        if opened {
            self.now.lock().vaults.remove(&place);
        }
        done?;
        std::fs::remove_dir_all(&w.dir).context("the working copy could not be deleted")?;
        let count = w.man.lock().files.iter().filter(|(n, t)| before.get(*n) != Some(&t.hash)).count();
        Ok(count)
    }
}

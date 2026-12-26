//! A program can only work with a readable file. So an encrypted file that is
//! opened gets a readable copy in a folder of espcrypt. Every change goes back
//! encrypted at once, and the copy is gone when the espvault locks.

use super::files::{Hash, conflict, copy, name, place_file};
use super::*;
use crate::proc::Ctx;
use crate::util::{unix_now, write_file};
use anyhow::Context;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

const POLL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Open,
    Saving,
    Saved,
    /// It should close, but a program still has it.
    InUse,
    Failed,
    Closed,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct OpenFile {
    pub id: String,
    /// The encrypted file.
    pub path: PathBuf,
    pub name: String,
    pub local: PathBuf,
    pub state: State,
    pub message: String,
    pub saved: i64,
}

/// What the desk tells the rest of the app.
pub trait Watcher: Send + Sync {
    fn changed(&self, _f: &OpenFile) {}
    fn log(&self, level: &str, text: String);
    /// Whether a program with this process number runs.
    fn running(&self, pid: u32) -> bool;
}

/// The encrypted files that are open.
pub struct Desk {
    dir: PathBuf,
    watcher: Arc<dyn Watcher>,
    list: Mutex<HashMap<String, Arc<Sheet>>>,
}

struct Sheet {
    dir: PathBuf,
    watcher: Arc<dyn Watcher>,
    /// Off for what a crash left: nobody looks at it.
    shown: bool,
    key: Key,
    /// The name it was encrypted with.
    own: String,
    state: Mutex<OpenFile>,
    /// One save at a time.
    work: Mutex<Work>,
    watch: Mutex<Option<(Ctx, JoinHandle<()>)>>,
    /// It closes as soon as a program lets go.
    later: AtomicBool,
}

struct Work {
    note: Note,
    seen: HashMap<String, (u64, SystemTime)>,
    /// Of the encrypted file as it was last read or written.
    salt: Vec<u8>,
}

/// What is left of a copy after a crash.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Note {
    path: PathBuf,
    name: String,
    key: String,
    pid: u32,
    /// What is saved, by hash.
    files: BTreeMap<String, String>,
}

fn hash_of(p: &Path) -> io::Result<String> {
    let mut h = Hash(Sha256::new());
    copy(&mut File::open(p)?, &mut h)?;
    Ok(hex::encode(h.0.finalize()))
}

fn salt_of(p: &Path) -> Vec<u8> {
    Header::of(p).map(|h| h.salt().to_vec()).unwrap_or_default()
}

/// Files that are only of the program that has the copy open.
fn helper(name: &str) -> bool {
    let n = name.to_lowercase();
    n.starts_with(['.', '~']) || ["~", ".tmp", ".lock", ".lck", ".swp"].iter().any(|e| n.ends_with(e))
}

impl Sheet {
    fn files(&self) -> PathBuf {
        self.dir.join("files")
    }

    fn save_note(&self, n: &Note) -> Result<()> {
        write_file(&self.dir.join("note.json"), &serde_json::to_vec(n)?)
    }

    fn tell(&self, state: State, message: String) {
        let mut s = self.state.lock();
        let changed = s.state != state || s.message != message || state == State::Saved;
        (s.state, s.message) = (state, message);
        if state == State::Saved {
            s.saved = unix_now();
        }
        let now = s.clone();
        drop(s);
        if changed && self.shown {
            self.watcher.changed(&now);
        }
    }

    fn watch(self: &Arc<Self>) {
        let (ctx, s) = (Ctx::new(), self.clone());
        let c = ctx.clone();
        let run = move || {
            let mut wait = POLL;
            while c.sleep(wait) {
                wait = if s.save(&c, false).is_err() { 5 * POLL } else { POLL };
            }
        };
        *self.watch.lock() = Some((ctx, std::thread::spawn(run)));
    }

    fn stop_watching(&self) {
        if let Some((ctx, thread)) = self.watch.lock().take() {
            ctx.cancel();
            let _ = thread.join();
        }
    }

    /// Encrypts what changed. A file that a program saved next to the copy under
    /// another name becomes an encrypted file of its own.
    fn save(&self, ctx: &Ctx, last: bool) -> Result<()> {
        let mut work = self.work.lock();
        let mut first = Ok(());
        for e in fs::read_dir(self.files())? {
            let name = e?.file_name().to_string_lossy().into_owned();
            let Ok(m) = fs::metadata(self.files().join(&name)) else { continue };
            if !m.is_file() || name != work.note.name && helper(&name) {
                continue;
            }
            let now = (m.len(), m.modified()?);
            let writing = !last && now.1.elapsed().is_ok_and(|t| t < POLL);
            if work.seen.get(&name) == Some(&now) || writing {
                continue;
            }
            match self.save_one(ctx, &mut work, &name, m.len(), last) {
                Ok(()) => drop(work.seen.insert(name, now)),
                Err(e) => first = first.and(Err(e)),
            }
        }
        first
    }

    fn save_one(&self, ctx: &Ctx, work: &mut Work, name: &str, size: u64, last: bool) -> Result<()> {
        let local = self.files().join(name);
        // An error here: a program has it to itself for a moment.
        let hash = hash_of(&local)?;
        let was = work.note.files.get(name);
        if was == Some(&hash) {
            return Ok(());
        }
        if size == 0 && !last && was.is_some() {
            // Programs empty a file before they write it.
            bail!("empty for now");
        }
        self.tell(State::Saving, String::new());
        let main = name == work.note.name;
        let mut place = || -> Result<(PathBuf, bool)> {
            let mut target = work.note.path.clone();
            let mut about = About { name: self.own.clone(), modified: unix_now(), ..Default::default() };
            if !main {
                target.set_file_name(format!("{name}{EXT}"));
                about.name = name.into();
            }
            let dir = target.parent().unwrap_or(&target).to_path_buf();
            fs::create_dir_all(&dir)?;
            let (tmp, _) = self.key.seal_to(ctx, &local, &dir, about, None)?;
            let now = salt_of(&target);
            let other = main && !now.is_empty() && now != work.salt;
            let salt = salt_of(tmp.path());
            if main && !other {
                tmp.persist(&target).map_err(|e| e.error)?;
            } else {
                target = place_file(tmp, &if other { conflict(&target) } else { target })?;
            }
            if main {
                (work.salt, work.note.path) = (salt, target.clone());
                self.state.lock().path = target.clone();
            }
            Ok((target, other))
        };
        let (target, other) = place().inspect_err(|e| {
            self.tell(State::Failed, format!("The last changes are not saved yet: {e:#}"));
            self.watcher.log("error", format!("[Files] Saving {name} failed: {e:#}"));
        })?;
        work.note.files.insert(name.into(), hash);
        let _ = self.save_note(&work.note);
        let called = super::files::name(&target);
        let message = match () {
            () if other => {
                let text = format!("[Files] {name} was changed somewhere else too; your version is {}", target.display());
                self.watcher.log("warn", text);
                format!("This file was changed somewhere else too. Your version is saved as {called}")
            }
            () if !main => format!("{name} is saved, encrypted, as {called}"),
            () => String::new(),
        };
        self.tell(State::Saved, message);
        Ok(())
    }

    /// Removes the copy. The note goes last, so that a copy that stays is found
    /// again.
    fn clean(&self) -> Result<()> {
        fs::remove_dir_all(self.files())?;
        Ok(fs::remove_dir_all(&self.dir)?)
    }

    fn finish(&self) -> Result<()> {
        let name = self.state.lock().name.clone();
        let ctx = Ctx::new().within(Duration::from_secs(300));
        self.save(&ctx, true).with_context(|| format!("the last changes of {name} could not be saved"))?;
        self.clean().map_err(|_| {
            self.tell(State::InUse, "A program still has it open. Close it there; then the readable copy goes away.".into());
            anyhow!("{name} is still open in a program; close it there first")
        })
    }

    /// Keeps the changes when their own place is gone or full: encrypted, in the
    /// folder of espcrypt.
    fn shelve(self: &Arc<Self>, safe: &Path) -> Result<()> {
        self.stop_watching();
        let keep = || -> Result<()> {
            fs::create_dir_all(safe)?;
            {
                let mut w = self.work.lock();
                w.note.path = safe.join(name(&w.note.path));
                w.salt.clear();
            }
            self.save(&Ctx::new(), true)?;
            let s = self.state.lock().clone();
            let text = format!("Its own place cannot be written now, so your version is kept, encrypted, as {}", s.path.display());
            self.tell(State::Saved, text);
            self.watcher.log("warn", format!("[Files] The last changes of {} are kept, encrypted, in {}", s.name, safe.display()));
            Ok(())
        };
        let out = keep();
        self.watch();
        out
    }

    fn unsaved(&self) -> bool {
        let w = self.work.lock();
        // Without a name it never opened.
        !w.note.name.is_empty()
            && fs::read_dir(self.files()).into_iter().flatten().flatten().any(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let ours = e.file_type().is_ok_and(|t| t.is_file()) && (name == w.note.name || !helper(&name));
                ours && hash_of(&e.path()).is_ok_and(|h| w.note.files.get(&name) != Some(&h))
            })
    }
}

impl Desk {
    pub fn new(dir: PathBuf, watcher: Arc<dyn Watcher>) -> Arc<Desk> {
        Arc::new(Desk { dir, watcher, list: Mutex::default() })
    }

    pub fn list(&self) -> Vec<OpenFile> {
        let mut out: Vec<OpenFile> = self.list.lock().values().map(|s| s.state.lock().clone()).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Makes the readable copy of an encrypted file. A file that is open already
    /// is just given again.
    pub fn open(&self, ctx: &Ctx, k: &Key, path: &Path, progress: Option<Progress>) -> Result<OpenFile> {
        let path = std::path::absolute(path)?;
        let same = |o: &OpenFile| o.path.to_string_lossy().to_lowercase() == path.to_string_lossy().to_lowercase();
        if let Some(o) = self.list().into_iter().find(same) {
            return Ok(o);
        }
        let about = k.read(&path)?;
        if about.folder {
            bail!("this is a folder; decrypt it to use what is in it");
        }
        let id = hex::encode(random::<8>());
        let dir = self.dir.join(&id);
        make_private(&dir.join("files"))?;
        let note = Note { path: path.clone(), key: k.id.clone(), pid: std::process::id(), ..Default::default() };
        let mut s = Sheet {
            dir,
            watcher: self.watcher.clone(),
            shown: true,
            key: k.clone(),
            own: about.name,
            state: Mutex::new(OpenFile { id: id.clone(), path: path.clone(), ..Default::default() }),
            work: Mutex::new(Work { note, seen: HashMap::new(), salt: salt_of(&path) }),
            watch: Mutex::default(),
            later: AtomicBool::new(false),
        };
        let start = || -> Result<()> {
            let w = s.work.get_mut();
            let write = |n: &Note| write_file(&s.dir.join("note.json"), &serde_json::to_vec(n)?);
            // First, so that a crash in the middle is cleaned up too.
            write(&w.note)?;
            let local = decrypt(ctx, k, &path, &s.dir.join("files"), progress)?;
            w.note.name = name(&local);
            w.note.files.insert(w.note.name.clone(), hash_of(&local)?);
            write(&w.note)?;
            let m = fs::metadata(&local)?;
            w.seen.insert(w.note.name.clone(), (m.len(), m.modified()?));
            let state = s.state.get_mut();
            (state.name, state.local) = (w.note.name.clone(), local);
            Ok(())
        };
        if let Err(e) = start() {
            let _ = fs::remove_dir_all(&s.dir);
            return Err(e);
        }
        let s = Arc::new(s);
        self.list.lock().insert(id, s.clone());
        s.watch();
        let now = s.state.lock().clone();
        self.watcher.changed(&now);
        Ok(now)
    }

    /// Saves the last changes and removes the readable copy.
    pub fn close(&self, id: &str) -> Result<()> {
        let Some(s) = self.list.lock().get(id).cloned() else { return Ok(()) };
        s.stop_watching();
        if let Err(e) = s.finish() {
            s.watch();
            return Err(e);
        }
        self.list.lock().remove(id);
        s.tell(State::Closed, String::new());
        Ok(())
    }

    /// Closes everything of these keys, or of all keys without any: the espvault
    /// locks. What a program still holds closes as soon as it lets go, and what
    /// cannot be saved in its place is kept encrypted here. Gives the names of
    /// what is still open, and whether that is new.
    pub fn close_keys(self: &Arc<Self>, ids: &[String]) -> (Vec<String>, bool) {
        let of: Vec<Arc<Sheet>> = {
            let list = self.list.lock();
            list.values().filter(|s| ids.is_empty() || ids.contains(&s.key.id)).cloned().collect()
        };
        let (mut left, mut fresh) = (Vec::new(), false);
        for s in of {
            let id = s.state.lock().id.clone();
            if self.close(&id).is_ok() {
                continue;
            }
            let failed = s.state.lock().state == State::Failed;
            if failed && s.shelve(&self.dir.with_file_name("files-kept")).is_ok() {
                let _ = self.close(&id);
                continue;
            }
            left.push(s.state.lock().name.clone());
            if !s.later.swap(true, Ordering::SeqCst) {
                fresh = true;
                let desk = self.clone();
                std::thread::spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(2));
                        if desk.close(&id).is_ok() {
                            return;
                        }
                    }
                });
            }
        }
        (left, fresh)
    }

    /// For the end of the program: waits a little for programs that still have
    /// something open. The rest is removed at the next start.
    pub fn close_all(self: &Arc<Self>) {
        for _ in 0..3 {
            if self.close_keys(&[]).0.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Removes the copies that a crash left. One with changes that were not saved
    /// stays for recover; gives how many of those there are.
    pub fn sweep(&self) -> usize {
        let mut left = 0;
        for s in self.old() {
            if s.unsaved() {
                left += 1;
            } else if let Err(e) = s.clean() {
                let text = format!("[Files] A readable copy in {} could not be removed yet: {e:#}", s.dir.display());
                self.watcher.log("warn", text);
            }
        }
        left
    }

    /// Saves what sweep left, now that the espvault is unlocked.
    pub fn recover(&self, keys: &[Key]) {
        for mut s in self.old() {
            let note = s.work.lock().note.clone();
            let Some(k) = keys.iter().find(|k| k.id == note.key) else { continue };
            s.key = k.clone();
            if let Ok(a) = k.read(&note.path) {
                s.own = a.name;
            }
            s.work.get_mut().salt = salt_of(&note.path);
            if s.save(&Ctx::new(), true).is_ok() {
                self.watcher.log("info", format!("[Files] The last changes of {} from last time are saved", note.name));
                let _ = s.clean();
            }
        }
    }

    fn old(&self) -> Vec<Sheet> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let (id, dir) = (e.file_name().to_string_lossy().into_owned(), e.path());
            let note = fs::read(dir.join("note.json")).ok().and_then(|b| from_json::<Note>(&b).ok());
            let Some(note) = note else {
                let age = e.metadata().ok().and_then(|m| m.modified().ok()?.elapsed().ok());
                if age.is_some_and(|a| a > Duration::from_secs(60)) {
                    let _ = fs::remove_dir_all(&dir);
                }
                continue;
            };
            let other = note.pid != std::process::id() && self.watcher.running(note.pid);
            if other || self.list.lock().contains_key(&id) {
                continue;
            }
            out.push(Sheet {
                dir,
                watcher: self.watcher.clone(),
                shown: false,
                key: Key { raw: Zeroizing::default(), id: note.key.clone(), prefix: Vec::new() },
                own: note.name.clone(),
                state: Mutex::new(OpenFile { id, path: note.path.clone(), name: note.name.clone(), ..Default::default() }),
                work: Mutex::new(Work { note, seen: HashMap::new(), salt: Vec::new() }),
                watch: Mutex::default(),
                later: AtomicBool::new(false),
            });
        }
        out
    }
}

/// Makes a folder that only this user can read.
fn make_private(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.recursive(true).create(dir)
}

//! A vault on this computer: the folder of the second version (see
//! shared::veracrypt::parts), or one file. The app holds the index of a folder as
//! it holds a vault file, and writes in the pieces themselves. So a crash in the
//! middle leaves the same as with a file: what was flushed is there.

use super::holder::{disk_of, take};
use crate::proc::Ctx;
use crate::util::{ext, real_path, stem};
use crate::veracrypt::{CreateOptions, Disk, fill_in, room};
use anyhow::{Context, Result, bail};
use espcrypt_shared::veracrypt::parts::{COPY, FOLDER, INDEX, LARGEST, List, is_list, is_name, is_text, name, new_id};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime};

/// How many pieces stay open. A Mac lets a program have 256 files.
const MOST: usize = if cfg!(windows) { 2048 } else if cfg!(target_os = "linux") { 512 } else { 128 };
/// So much is copied at a time.
const STEP: usize = 4 << 20;

const JUNK: [&str; 3] = [".DS_Store", "Thumbs.db", "desktop.ini"];

struct Piece {
    disk: Arc<dyn Disk>,
    /// Something in it is maybe not on the disk yet.
    dirty: AtomicBool,
}

#[derive(Default)]
struct Open {
    /// With when each was used last.
    all: HashMap<usize, (Arc<Piece>, u64)>,
    now: u64,
}

pub struct Parts {
    folder: PathBuf,
    /// The index and its copy, which nobody else can write in now. None for
    /// pieces that no list names yet, and for who only looks.
    lists: Option<(Arc<File>, Arc<File>)>,
    write: bool,
    /// For the names of the pieces that come now.
    id: u32,
    list: RwLock<List>,
    /// The list names pieces that its file does not have yet.
    fresh: AtomicBool,
    closed: AtomicBool,
    /// One new piece at a time, and one who writes the list.
    making: Mutex<()>,
    saving: Mutex<()>,
    open: Mutex<Open>,
    /// How many of them.
    most: usize,
}

fn folder_of(path: &Path) -> PathBuf {
    path.parent().unwrap_or(Path::new("")).join(FOLDER)
}

fn start_of(f: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut b = Vec::new();
    f.take(64).read_to_end(&mut b)?;
    Ok(b)
}

/// How a small file begins.
fn begin(p: &Path) -> Vec<u8> {
    let small = fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() < LARGEST);
    File::open(p).ok().filter(|_| small).and_then(|mut f| start_of(&mut f).ok()).unwrap_or_default()
}

/// Whether there is another list next to this one. Somebody copied it then, and
/// the pieces are also of that one.
fn has_twin(path: &Path) -> bool {
    let all = fs::read_dir(path.parent().unwrap_or(Path::new(""))).into_iter().flatten().flatten();
    all.filter(|e| Some(e.file_name().as_os_str()) != path.file_name()).any(|e| is_list(&begin(&e.path())))
}

/// What a vault of this computer is made of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Form {
    #[default]
    File,
    /// In pieces, as version 0.0.181 made it: the path is that of its index.
    Text,
    /// The second version: the path is that of its folder.
    Folder,
}

/// The index of a vault that is not one file.
fn index_of(path: &Path) -> PathBuf {
    let path = real_path(path);
    if path.is_dir() { path.join(INDEX) } else { path }
}

/// The vault that somebody means with a path: who opens the index means the
/// folder that it is in.
pub fn whole(path: &str) -> String {
    let p = Path::new(path);
    let index = p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(INDEX)) && form_of(path) != Form::File && !is_text(&begin(p));
    p.parent().filter(|d| index && !d.as_os_str().is_empty()).map_or(path.into(), |d| d.to_string_lossy().into())
}

/// The index can be empty when the power went while it was written; then its
/// copy tells.
pub fn form_of(path: &str) -> Form {
    let p = Path::new(path);
    if p.is_dir() {
        return Form::Folder;
    }
    if fs::metadata(p).map_or(true, |m| !m.is_file() || m.len() >= LARGEST) {
        return Form::File;
    }
    let b = begin(p);
    let p = &real_path(p);
    if is_list(&b) || b.iter().all(|x| *x == 0) && is_list(&begin(&folder_of(p).join(COPY))) && !has_twin(p) { Form::Text } else { Form::File }
}

/// Whether there is a vault in this folder.
pub fn is_folder(path: &str) -> bool {
    let index = index_of(Path::new(path));
    form_of(path) == Form::Folder && (index.is_file() || folder_of(&index).join(COPY).is_file())
}

/// How large a vault is, and what it is made of. None when it is not there.
pub fn look(path: &str) -> Option<(u64, Form)> {
    type Known = HashMap<String, (SystemTime, u64, u64)>;
    static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);
    if Path::new(path).is_dir() && !is_folder(path) {
        return None;
    }
    let index = index_of(Path::new(path));
    let Ok(m) = fs::metadata(&index) else { return Path::new(path).is_dir().then_some((0, Form::Folder)) };
    if m.len() >= LARGEST || !m.is_file() {
        return Some((m.len(), Form::File));
    }
    let form = form_of(path);
    if form == Form::File {
        return Some((m.len(), form));
    }
    let at = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    if let Some((_, _, size)) = KNOWN.lock().get(path).filter(|k| (k.0, k.1) == (at, m.len())) {
        return Some((*size, form));
    }
    let read = |p: &Path| List::read(&fs::read(p).ok()?).ok();
    let Some(l) = read(&index).or_else(|| read(&folder_of(&index).join(COPY))) else { return Some((0, form)) };
    KNOWN.lock().insert(path.into(), (at, m.len(), l.size));
    Some((l.size, form))
}

/// How much room a vault takes, when that is less than its size.
pub fn room_of(path: &str) -> u64 {
    if form_of(path) != Form::File {
        let all = fs::read_dir(folder_of(&index_of(Path::new(path)))).into_iter().flatten().flatten();
        return all.filter(|e| is_name(&e.file_name().to_string_lossy())).filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum();
    }
    fs::metadata(path).map_or(0, |m| m.len())
}

/// Opens a file of a vault in parts. A virus scanner or a program that makes
/// backups can have it for a moment.
fn open_file(o: &mut OpenOptions, path: &Path) -> Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE};
        o.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).custom_flags(FILE_FLAG_OVERLAPPED);
    }
    for left in (0..50).rev() {
        match o.open(path) {
            Err(e) if cfg!(windows) && left > 0 && e.raw_os_error() == Some(32) => std::thread::sleep(Duration::from_millis(100)),
            f => return f.with_context(|| format!("{} does not open", path.display())),
        }
    }
    unreachable!("the last time gives what it got")
}

fn all_of(f: &Arc<File>) -> Result<Vec<u8>> {
    let mut b = vec![0; f.metadata()?.len().min(LARGEST) as usize];
    disk_of(f.clone()).read_at(&mut b, 0)?;
    Ok(b)
}

fn write_list(f: &Arc<File>, b: &[u8], sync: bool) -> Result<()> {
    let d = disk_of(f.clone());
    d.write_at(b, 0)?;
    f.set_len(b.len() as u64)?;
    if sync { d.flush() } else { Ok(()) }
}

/// Has the names of new files in a folder on the disk.
fn sync_folder(_path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(_path)?.sync_all()?;
    Ok(())
}

impl Parts {
    fn with(folder: PathBuf, lists: Option<(Arc<File>, Arc<File>)>, write: bool, list: List) -> Parts {
        Parts {
            folder,
            lists,
            write,
            id: new_id(),
            list: RwLock::new(list),
            fresh: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            making: Mutex::default(),
            saving: Mutex::default(),
            open: Mutex::default(),
            most: MOST,
        }
    }

    /// What is in the folder with the pieces, with how large it is.
    fn there(folder: &Path) -> Result<HashMap<String, fs::Metadata>> {
        let all = fs::read_dir(folder).with_context(|| format!("the folder {FOLDER:?} of this vault is missing; keep all that is in its folder together"))?;
        Ok(all.flatten().filter_map(|e| Some((e.file_name().into_string().ok()?, e.metadata().ok()?))).collect())
    }

    fn read_list(head: &[u8], copy: Option<Vec<u8>>, folder: &Path) -> Result<(List, HashMap<String, fs::Metadata>)> {
        let there = Parts::there(folder)?;
        let list = List::pick(List::read(head), copy.map(|b| List::read(&b)), |n, len| there.get(n).is_some_and(|m| m.len() == len))?;
        Ok((list, there))
    }

    /// Opens it for as long as this exists. Nobody else can open it meanwhile.
    pub fn open(path: &str, read_only: bool) -> Result<Parts> {
        let path = index_of(Path::new(path));
        let folder = folder_of(&path);
        if !read_only && !path.exists() && is_list(&begin(&folder.join(COPY))) {
            fs::copy(folder.join(COPY), &path)?;
        }
        let head = Arc::new(take(&path.to_string_lossy(), read_only)?);
        let copy = Parts::take_copy(&folder, read_only)?;
        let (list, there) = Parts::read_list(&all_of(&head)?, copy.as_ref().map(all_of).transpose()?, &folder)?;
        let p = Parts::with(folder, copy.map(|c| (head, c)), !read_only, list);
        if !read_only {
            p.list.write().open = true;
            p.save(true)?;
            p.tidy(there);
        }
        Ok(p)
    }

    /// Holds the copy too: it is of all lists that somebody made of this one.
    fn take_copy(folder: &Path, read_only: bool) -> Result<Option<Arc<File>>> {
        let path = folder.join(COPY);
        if !path.exists() {
            if read_only || !folder.is_dir() {
                return Ok(None);
            }
            File::create_new(&path)?;
        }
        take(&path.to_string_lossy(), read_only).map(|f| Some(Arc::new(f)))
    }

    /// Only to look in it for a moment.
    pub fn peek(path: &str) -> Result<Parts> {
        let path = index_of(Path::new(path));
        let folder = folder_of(&path);
        let (list, _) = Parts::read_list(&fs::read(&path).unwrap_or_default(), fs::read(folder.join(COPY)).ok(), &folder)?;
        Ok(Parts::with(folder, None, false, list))
    }

    /// Makes one with nothing in it. path is the folder that it becomes.
    pub fn create(path: &str, size: u64) -> Result<Parts> {
        let path = Path::new(path);
        let list = List::new(size)?;
        if let Some(d) = path.parent() {
            fs::create_dir_all(d)?;
        }
        fs::create_dir(path)?;
        let path = &path.join(INDEX);
        let folder = folder_of(path);
        let make = || {
            fs::create_dir(&folder)?;
            drop(OpenOptions::new().write(true).create_new(true).open(path)?);
            let copy = Parts::take_copy(&folder, false)?.context("the folder is gone")?;
            let p = Parts::with(folder, Some((Arc::new(take(&path.to_string_lossy(), false)?), copy)), true, list);
            p.list.write().open = true;
            p.save(true)?;
            Ok(p)
        };
        make().inspect_err(|_| drop(clear(path)))
    }

    pub fn size(&self) -> u64 {
        self.list.read().size
    }

    /// Deletes what was left by something that was cut off. A page in a browser
    /// can still be at work with the newest.
    fn tidy(&self, there: HashMap<String, fs::Metadata>) {
        let used: HashSet<String> = self.list.read().names().collect();
        let ours = |n: &str| is_name(n.strip_suffix(".crswap").unwrap_or(n)) && !used.contains(n);
        let old = |m: &fs::Metadata| m.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|e| e > Duration::from_secs(86_400));
        for (n, _) in there.iter().filter(|(n, m)| ours(n) && old(m)) {
            let _ = fs::remove_file(self.folder.join(n));
        }
    }

    /// Writes the list: the copy first. With sync all that it names is on the
    /// disk by now, and then it is too.
    fn save(&self, sync: bool) -> Result<()> {
        let b = {
            let mut l = self.list.write();
            l.turn += 1;
            l.to_bytes()
        };
        self.save_as(&b, sync)
    }

    fn save_as(&self, b: &[u8], sync: bool) -> Result<()> {
        let Some((head, copy)) = &self.lists else { return Ok(()) };
        write_list(copy, b, sync)?;
        if sync {
            sync_folder(&self.folder)?;
            write_list(head, b, true)?;
        }
        Ok(())
    }

    fn keep(&self, i: usize, file: File) -> Result<Arc<Piece>> {
        let p = Arc::new(Piece { disk: disk_of(Arc::new(file)), dirty: AtomicBool::new(false) });
        let mut o = self.open.lock();
        o.now += 1;
        let now = o.now;
        // Somebody else can have opened it meanwhile.
        let p = o.all.entry(i).and_modify(|(_, used)| *used = now).or_insert((p, now)).0.clone();
        while o.all.len() > self.most {
            // What is being used now stays.
            let idle = o.all.iter().filter(|(_, (p, _))| Arc::strong_count(p) == 1).min_by_key(|(_, (_, used))| *used);
            let Some(i) = idle.map(|(i, _)| *i) else { break };
            let (old, used) = o.all.remove(&i).expect("it was just there");
            if old.dirty.load(SeqCst)
                && let Err(e) = old.disk.flush()
            {
                o.all.insert(i, (old, used));
                return Err(e);
            }
        }
        Ok(p)
    }

    /// A piece that is there.
    fn piece(&self, i: usize) -> Result<Option<Arc<Piece>>> {
        {
            let mut o = self.open.lock();
            o.now += 1;
            let now = o.now;
            if let Some((p, used)) = o.all.get_mut(&i) {
                *used = now;
                return Ok(Some(p.clone()));
            }
        }
        let (name, len) = {
            let l = self.list.read();
            (l.name(i), l.len_of(i))
        };
        let Some(name) = name else { return Ok(None) };
        let f = open_file(OpenOptions::new().read(true).write(self.write), &self.folder.join(name))?;
        if f.metadata()?.len() != len {
            bail!("a part of this vault is not complete. Copy the whole folder again");
        }
        self.keep(i, f).map(Some)
    }

    fn make(&self, i: usize) -> Result<Arc<Piece>> {
        let one = self.making.lock();
        if let Some(p) = self.piece(i)? {
            return Ok(p);
        }
        let (path, len) = (self.folder.join(name(i, self.id)), self.list.read().len_of(i));
        // Nobody else makes this name. One that is there did not work out.
        let f = open_file(OpenOptions::new().read(true).write(true).create(true).truncate(true), &path)?;
        room(&f, len, false)?;
        let p = self.keep(i, f)?;
        // Also when nothing is written in it: it is new.
        p.dirty.store(true, SeqCst);
        self.list.write().set(i, self.id);
        self.fresh.store(true, SeqCst);
        drop(one);
        // So that it is known when this program stops before the next flush.
        let _saving = self.saving.lock();
        self.save(false)?;
        Ok(p)
    }

    fn inside(&self, at: u64, len: usize) -> Result<Vec<(usize, u64, usize)>> {
        let l = self.list.read();
        match at.checked_add(len as u64) {
            Some(end) if end <= l.size => Ok(l.places(at, len as u64).map(|(i, skip, n)| (i, skip, n as usize)).collect()),
            _ => bail!("outside the vault"),
        }
    }

    /// Takes the pieces of this list instead of its own, which are deleted.
    fn swap(&self, new: &List) -> Result<()> {
        let old = self.list.read().clone();
        self.open.lock().all.clear();
        let text = old.text;
        let count = |mut l: List, turn: u64| {
            (l.turn, l.open, l.text) = (turn, true, text);
            *self.list.write() = l;
        };
        count(new.clone(), old.turn);
        let _saving = self.saving.lock();
        if let Err(e) = self.save(true) {
            // Half of it can be there. So first it is the old one again, and only
            // then the new pieces are of no use.
            let turn = self.list.read().turn;
            count(old, turn);
            if self.save(true).is_ok() {
                self.delete(new.names());
            }
            return Err(e);
        }
        self.delete(old.names());
        Ok(())
    }

    fn delete(&self, names: impl Iterator<Item = String>) {
        for n in names {
            let _ = fs::remove_file(self.folder.join(n));
        }
    }

    /// Has new pieces count instead of its own, that fill writes: all of them,
    /// or none.
    pub fn become_of(&self, fill: impl FnOnce(&Parts) -> Result<()>) -> Result<()> {
        let new = Parts::with(self.folder.clone(), None, true, self.list.read().empty());
        let filled = fill(&new).and_then(|()| new.flush()).and_then(|()| sync_folder(&self.folder));
        new.open.lock().all.clear();
        let list = new.list.read().clone();
        if let Err(e) = filled {
            self.delete(list.names());
            return Err(e);
        }
        self.swap(&list)
    }

    /// Everything is on the disk, and others can open it after this.
    pub fn close(&self) -> Result<()> {
        if !self.write || self.lists.is_none() || self.closed.swap(true, SeqCst) {
            return Ok(());
        }
        self.flush()?;
        self.list.write().open = false;
        let _saving = self.saving.lock();
        self.save(true)
    }
}

impl Drop for Parts {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Disk for Parts {
    fn read_at(&self, mut buf: &mut [u8], at: u64) -> Result<()> {
        for (i, skip, n) in self.inside(at, buf.len())? {
            let (now, rest) = buf.split_at_mut(n);
            match self.piece(i)? {
                Some(p) => p.disk.read_at(now, skip)?,
                None => now.fill(0),
            }
            buf = rest;
        }
        Ok(())
    }

    fn write_at(&self, mut buf: &[u8], at: u64) -> Result<()> {
        if !self.write {
            bail!("the vault is open for reading only");
        }
        for (i, skip, n) in self.inside(at, buf.len())? {
            let (now, rest) = buf.split_at(n);
            buf = rest;
            let p = match self.piece(i)? {
                Some(p) => p,
                None if now.iter().all(|x| *x == 0) => continue,
                None => self.make(i)?,
            };
            let done = p.disk.write_at(now, skip);
            p.dirty.store(true, SeqCst);
            done?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        if !self.write {
            return Ok(());
        }
        let _saving = self.saving.lock();
        // The pieces that it names now are all on the disk after this. One that
        // comes meanwhile is for the next time.
        let (list, fresh, all) = {
            let _one = self.making.lock();
            let all: Vec<Arc<Piece>> = self.open.lock().all.values().map(|(p, _)| p.clone()).collect();
            let fresh = self.fresh.swap(false, SeqCst);
            let mut l = self.list.write();
            l.turn += u64::from(fresh);
            (if fresh { l.to_bytes() } else { Vec::new() }, fresh, all)
        };
        let go = || {
            for p in &all {
                if p.dirty.swap(false, SeqCst)
                    && let Err(e) = p.disk.flush()
                {
                    p.dirty.store(true, SeqCst);
                    return Err(e);
                }
            }
            if fresh {
                sync_folder(&self.folder)?;
                self.save_as(&list, true)?;
            }
            Ok(())
        };
        go().inspect_err(|_| {
            if fresh {
                self.fresh.store(true, SeqCst);
            }
        })
    }
}

/// A vault of this computer that is held, whatever it is made of.
pub struct Kept {
    pub disk: Arc<dyn Disk>,
    pub size: u64,
    file: Option<Arc<File>>,
    parts: Option<Arc<Parts>>,
}

impl Kept {
    pub fn open(path: &str, read_only: bool) -> Result<Kept> {
        if form_of(path) != Form::File {
            let p = Arc::new(Parts::open(path, read_only)?);
            return Ok(Kept { disk: p.clone(), size: p.size(), file: None, parts: Some(p) });
        }
        let f = Arc::new(take(path, read_only)?);
        Ok(Kept { disk: disk_of(f.clone()), size: f.metadata()?.len(), file: Some(f), parts: None })
    }

    pub fn done(&self) -> Result<()> {
        if let Some(f) = &self.file
            && !f.metadata().is_ok_and(|m| m.permissions().readonly())
        {
            let _ = f.sync_all();
        }
        self.parts.as_ref().map_or(Ok(()), |p| p.close())
    }
}

/// A vault to read from for a moment, without holding it.
pub fn peek(path: &str) -> Result<(u64, Box<dyn Disk>)> {
    if form_of(path) != Form::File {
        let p = Parts::peek(path)?;
        return Ok((p.size(), Box::new(p)));
    }
    let f = File::open(path)?;
    Ok((f.metadata()?.len(), Box::new(f)))
}

/// Makes a new vault of the second version. told hears how many bytes are written.
pub fn create(ctx: &Ctx, o: &CreateOptions, told: impl FnMut(u64)) -> Result<()> {
    let p = Arc::new(Parts::create(&o.path.to_string_lossy(), o.size)?);
    let made = fill_in(ctx, p.clone(), o, told).and_then(|()| p.close());
    drop(p);
    made.inspect_err(|_| drop(remove(&o.path)))
}

/// Deletes a vault: its file, or the index with all that belongs to it. What else
/// somebody put in those folders stays.
pub fn remove(path: &Path) -> std::io::Result<()> {
    if form_of(&path.to_string_lossy()) != Form::File {
        let path = &index_of(path);
        if has_twin(path) {
            return fs::remove_file(path);
        }
        // Not while something has it open.
        for f in [path, &folder_of(path).join(COPY)] {
            if f.exists() {
                drop(take(&f.to_string_lossy(), false).map_err(|e| std::io::Error::other(format!("{e:#}")))?);
            }
        }
        return clear(path);
    }
    fs::remove_file(path)
}

/// Whether a folder was made for this vault of version 0.0.181: it has its name,
/// maybe with a number.
pub fn is_own(folder: &Path, path: &Path) -> bool {
    let name = folder.file_name().unwrap_or_default().to_string_lossy();
    name.strip_prefix(stem(&path.to_string_lossy())).is_some_and(|n| n.trim_start().bytes().all(|b| b.is_ascii_digit()))
}

/// Deletes what belongs to this index, and the index.
fn clear(path: &Path) -> std::io::Result<()> {
    let folder = folder_of(path);
    for e in fs::read_dir(&folder).into_iter().flatten().flatten() {
        let n = e.file_name();
        let n = n.to_string_lossy();
        if n == COPY || is_name(n.strip_suffix(".crswap").unwrap_or(&n)) {
            fs::remove_file(e.path())?;
        }
    }
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // These two only go when nothing is left in them.
    drop_folder(&folder);
    let ours = |d: &&Path| path.file_name().is_some_and(|n| n == INDEX) || is_own(d, path);
    path.parent().filter(ours).into_iter().for_each(drop_folder);
    Ok(())
}

/// Deletes a folder with nothing in it but what a computer puts in every one.
fn drop_folder(path: &Path) {
    let names = || fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.file_name());
    if names().all(|n| JUNK.iter().any(|j| n == *j)) {
        names().for_each(|n| drop(fs::remove_file(path.join(n))));
        let _ = fs::remove_dir(path);
    }
}

/// Puts what is in one vault in pieces in the place of what is in another.
pub fn replace(path: &str, next: &str) -> Result<()> {
    let (old, new) = (Parts::open(path, false)?, Parts::open(next, false)?);
    new.close()?;
    let list = new.list.read().clone();
    let (from, to) = (new.folder.clone(), old.folder.clone());
    drop(new);
    let moved = || {
        for n in list.names() {
            if fs::symlink_metadata(to.join(&n)).is_ok() {
                bail!("{n} already exists");
            }
            fs::rename(from.join(&n), to.join(&n))?;
        }
        sync_folder(&to)
    };
    if let Err(e) = moved() {
        // Only those that came from there.
        list.names().filter(|n| !from.join(n).exists()).for_each(|n| drop(fs::remove_file(to.join(n))));
        return Err(e);
    }
    old.swap(&list)?;
    old.close()?;
    let _ = remove(Path::new(next));
    Ok(())
}

/// Copies all of a vault to another with nothing in it, and reads it back. told
/// hears whether it is checking by now, and how much is done.
pub fn copy(ctx: &Ctx, from: &dyn Disk, to: &dyn Disk, size: u64, mut told: impl FnMut(bool, u64)) -> Result<()> {
    let (mut b, mut back) = (vec![0; STEP], vec![0; STEP]);
    for check in [false, true] {
        let mut at = 0;
        while at < size {
            ctx.check()?;
            let n = (size - at).min(STEP as u64) as usize;
            let b = &mut b[..n];
            from.read_at(b, at)?;
            if check {
                to.read_at(&mut back[..n], at)?;
                if *b != back[..n] {
                    bail!("the copy is not the same");
                }
            } else if b.iter().any(|x| *x != 0) {
                to.write_at(b, at)?;
            }
            at += n as u64;
            told(check, at);
        }
        to.flush()?;
    }
    Ok(())
}

/// Makes a vault of the second version of a file that nobody needs any more. That
/// gets shorter as the pieces are written, so all of it fits where there is room
/// for one. told hears how much is done.
pub fn cut(ctx: &Ctx, from: &Path, to: &str, mut told: impl FnMut(u64)) -> Result<()> {
    let f = OpenOptions::new().read(true).write(true).open(from)?;
    let size = f.metadata()?.len();
    let new = Parts::create(to, size)?;
    let mut work = || -> Result<()> {
        let part = new.list.read().part;
        let (mut b, mut back) = (vec![0; part as usize], vec![0; part as usize]);
        for i in (0..size.div_ceil(part)).rev() {
            ctx.check()?;
            let at = i * part;
            let n = part.min(size - at) as usize;
            f.read_at(&mut b[..n], at)?;
            new.write_at(&b[..n], at)?;
            new.flush()?;
            new.read_at(&mut back[..n], at)?;
            if b[..n] != back[..n] {
                bail!("the copy is not the same");
            }
            f.set_len(at)?;
            told(size - at);
        }
        new.close()
    };
    let done = work();
    drop(new);
    done.inspect_err(|_| drop(remove(Path::new(to))))?;
    drop(f);
    Ok(fs::remove_file(from)?)
}

/// Gives a vault another name. On Windows something can still look at what was
/// just written, and then a folder keeps its name for a moment.
pub fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    for _ in 0..20 {
        match fs::rename(from, to) {
            Err(e) if cfg!(windows) && e.kind() == ErrorKind::PermissionDenied => std::thread::sleep(Duration::from_millis(250)),
            done => return done,
        }
    }
    fs::rename(from, to)
}

/// A name that is free, with a number when path is not.
pub fn free_name(path: &str) -> String {
    let start = &path[..path.len() - ext(path).len()];
    let name = |n: usize| if n == 1 { path.to_string() } else { format!("{start} {n}{}", ext(path)) };
    (1..).map(name).find(|p| fs::symlink_metadata(p).is_err()).expect("a free name")
}

/// Writes one file with all of a vault in it. Gives it back, still open.
pub fn join(path: &Path, size: u64) -> Result<File> {
    let f = OpenOptions::new().read(true).write(true).create_new(true).open(path)?;
    room(&f, size, false).inspect_err(|_| drop(fs::remove_file(path)))?;
    Ok(f)
}

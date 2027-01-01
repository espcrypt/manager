//! A vault of the second version on this computer: a folder (see
//! shared::veracrypt::parts). Only the pieces with something new in them are
//! written again, under another name. The index that comes after that is what
//! makes them count.

use super::handle::{Handle, folder_picker, is, no_room};
use super::local::{Changed, Step};
use super::one::same;
use super::over::{Over, Piece};
use crate::files::{Source, read, read_part};
use crate::port::object;
use crate::shared::veracrypt::parts::{self, COPY, EXT, FOLDER, INDEX, LARGEST, List, is_list, is_text, name, new_id};
use crate::wait::said;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::lock::Mutex;
use futures_util::stream::{self, StreamExt};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use wasm_bindgen::prelude::*;
use web_sys::File;

/// What the pieces that are written at the same time may take of the memory.
const TOGETHER: u64 = 64 << 20;

pub struct Pieces {
    /// Where the folder of the vault is, when it was made here.
    around: Option<Handle>,
    folder: Handle,
    head: Handle,
    pieces: Handle,
    name: String,
    list: RefCell<List>,
    /// The index as a file, as it was read or written last.
    now: RefCell<File>,
    files: RefCell<HashMap<String, File>>,
    /// Pieces that do not count, of something that was cut off.
    left: RefCell<Vec<String>>,
}

/// What there is of a piece of the vault at one moment, by place.
pub type Snap = Vec<(usize, Option<String>, Option<File>, u64, u64)>;

/// Has somebody choose a folder. None when they did not. near is a file that is
/// in it.
pub async fn choose(near: Option<&Handle>, writes: bool) -> Result<Option<Handle>> {
    let start = near.map_or("documents".into(), JsValue::from);
    let mut how = vec![("mode", if writes { "readwrite" } else { "read" }.into()), ("startIn", start)];
    if near.is_none() {
        how.push(("id", "vault".into()));
    }
    match folder_picker(&object(&how)).await {
        Ok(h) => Ok(Some(h.unchecked_into())),
        Err(e) if is(&e, "AbortError") => Ok(None),
        Err(e) => bail!("the folder could not be opened: {}", said(&e)),
    }
}

fn wrong(e: JsValue) -> anyhow::Error {
    anyhow!("the folder could not be opened: {}", said(&e))
}

fn new() -> JsValue {
    object(&[("create", true.into())])
}

async fn read_list(f: &File) -> Result<List> {
    List::read(&read(f, LARGEST).await?)
}

impl Pieces {
    /// Opens the vault that is this folder, or the only one that is in it.
    pub async fn open(folder: Handle) -> Result<Pieces> {
        let (mut all, mut inside) = (Pieces::find(&folder).await?, Vec::new());
        if all.is_empty() {
            for n in folder.names().await?.into_iter().filter(|n| parts::stem(n) != n) {
                let Ok(f) = folder.folder(&n, &JsValue::UNDEFINED).await else { continue };
                let f: Handle = f.unchecked_into();
                inside.extend(Pieces::find(&f).await?.into_iter().map(|found| (f.clone(), found)));
            }
        }
        if all.len() + inside.len() > 1 {
            bail!("there is more than one vault in this folder; choose the folder of the vault itself");
        }
        let (folder, found) = match (all.pop(), inside.pop()) {
            (Some(found), _) => (folder, found),
            (None, Some((f, found))) => (f, found),
            _ => bail!("there is no vault in this folder; choose the folder with the name of the vault, which ends with .hc32"),
        };
        let (name, head, now) = found;
        let pieces: Handle = match folder.folder(FOLDER, &JsValue::UNDEFINED).await {
            Ok(h) => h.unchecked_into(),
            Err(_) => bail!("the folder “parts” of this vault is missing; keep all that is in its folder together"),
        };
        let copy = async { read_list(&pieces.entry(COPY, &JsValue::UNDEFINED).await.map_err(wrong)?.unchecked_into::<Handle>().now().await?).await };
        let there = pieces.names().await?;
        let list = List::pick(read_list(&now).await, Some(copy.await), |n, _| there.contains(n))?;
        let in_use: HashSet<String> = list.names().collect();
        let left = there.into_iter().filter(|n| parts::is_name(n) && !in_use.contains(n)).collect();
        Ok(Pieces { around: None, folder, head, pieces, name, list: list.into(), now: now.into(), files: RefCell::default(), left: RefCell::new(left) })
    }

    /// The indexes in a folder, each with the name of its vault. In the folder of
    /// a vault there is one. Version 0.0.181 gave it the name of the vault.
    async fn find(folder: &Handle) -> Result<Vec<(String, Handle, File)>> {
        let mut all = Vec::new();
        for n in folder.names().await?.into_iter().filter(|n| parts::stem(n) != n) {
            let Ok(h) = folder.entry(&n, &JsValue::UNDEFINED).await else { continue };
            let h: Handle = h.unchecked_into();
            let f = h.now().await?;
            let b = read_part(&f, 0, 64.min(Source::size(&f))).await?;
            if is_list(&b) {
                let name = if n.eq_ignore_ascii_case(INDEX) && !is_text(&b) { format!("{}{EXT}", parts::stem(&folder.name())) } else { n };
                all.push((name, h, f));
            }
        }
        Ok(all)
    }

    /// Whether there is something with this name in a folder.
    async fn taken(around: &Handle, name: &str) -> Result<bool> {
        match around.folder(name, &JsValue::UNDEFINED).await {
            Err(e) if is(&e, "NotFoundError") => Ok(false),
            Err(e) if !is(&e, "TypeMismatchError") => Err(wrong(e)),
            _ => Ok(true),
        }
    }

    /// Makes one with nothing in it, as a folder in this one. With number it gets
    /// one in its name when there is something with that.
    pub async fn create(around: Handle, stem: &str, size: u64, number: bool) -> Result<Pieces> {
        let (mut name, mut n) = (format!("{stem}{EXT}"), 1);
        while Pieces::taken(&around, &name).await? {
            if !number {
                bail!("there is already something with the name {name} in this folder; choose another folder or name");
            }
            n += 1;
            name = format!("{stem} {n}{EXT}");
        }
        let list = List::new(size)?;
        let folder: Handle = around.folder(&name, &new()).await.map_err(wrong)?.unchecked_into();
        let make = async {
            let pieces: Handle = folder.folder(FOLDER, &new()).await.map_err(wrong)?.unchecked_into();
            let head: Handle = folder.entry(INDEX, &new()).await.map_err(wrong)?.unchecked_into();
            put(&pieces, COPY, &list.to_bytes()).await?;
            head.fill(&list.to_bytes()).await?;
            let now = head.now().await?;
            Ok((pieces, head, now))
        };
        match make.await {
            Ok((pieces, head, now)) => Ok(Pieces { around: Some(around), folder, head, pieces, name, list: list.into(), now: now.into(), files: RefCell::default(), left: RefCell::default() }),
            Err(e) => {
                let _ = around.drop_entry(&name, &object(&[("recursive", true.into())])).await;
                Err(e)
            }
        }
    }

    /// Nothing is left of one that was made here.
    pub async fn remove(&self) {
        if let Some(a) = &self.around {
            let _ = a.drop_entry(&self.folder.name(), &object(&[("recursive", true.into())])).await;
        }
    }

    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub fn modified(&self) -> i64 {
        (self.now.borrow().last_modified() / 1000.0) as i64
    }

    pub fn size(&self) -> u64 {
        self.list.borrow().size
    }

    pub fn head(&self) -> &Handle {
        &self.head
    }

    pub async fn may_write(&self) -> bool {
        self.folder.may_write().await
    }

    /// Whether version 0.0.181 made it.
    pub fn text(&self) -> bool {
        self.list.borrow().text
    }

    /// Whether the app has it open, as far as the index says.
    pub fn held(&self) -> bool {
        self.list.borrow().open
    }

    fn free(&self, l: &List) -> Result<()> {
        if l.open {
            bail!("this vault is open in the espcrypt app, or was not closed there. Lock it in the app first; when it is not open there, open it once and lock it");
        }
        Ok(())
    }

    /// Reads the list again, and takes it over when quiet says that nothing here
    /// belongs to the one before it.
    pub async fn again(&self, quiet: &dyn Fn() -> bool) -> Result<bool> {
        let now = self.head.now().await?;
        let list = if same(&now, &self.now.borrow()) { None } else { Some(read_list(&now).await?) };
        self.free(list.as_ref().unwrap_or(&self.list.borrow()))?;
        if list.as_ref().is_some_and(|l| l.size != self.size()) {
            bail!("another program made this vault larger or smaller; close it here and open it again");
        }
        let Some(list) = list.filter(|_| quiet()) else { return Ok(false) };
        self.list.replace(list);
        self.now.replace(now);
        self.files.borrow_mut().clear();
        Ok(true)
    }

    pub async fn unchanged(&self) -> Result<()> {
        let now = self.head.now().await?;
        if same(&now, &self.now.borrow()) {
            return Ok(());
        }
        // Who copies or syncs the folder gives it another time.
        if read_list(&now).await.is_ok_and(|l| l == *self.list.borrow()) {
            self.now.replace(now);
            return Ok(());
        }
        Err(Changed.into())
    }

    pub fn snap(&self, from: u64, to: u64) -> Snap {
        let (l, files) = (self.list.borrow(), self.files.borrow());
        l.places(from, to - from)
            .map(|(i, skip, n)| {
                let name = l.name(i);
                let file = name.as_ref().and_then(|n| files.get(n).cloned());
                (i, name, file, skip, n)
            })
            .collect()
    }

    pub async fn read(&self, snap: Snap) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(snap.iter().map(|s| s.4 as usize).sum());
        for (i, name, file, skip, n) in snap {
            match name {
                None => out.resize(out.len() + n as usize, 0),
                Some(name) => {
                    let f = match file {
                        Some(f) => f,
                        None => self.file(i, name).await?,
                    };
                    out.extend(read_part(&f, skip, skip + n).await?);
                }
            }
        }
        Ok(out)
    }

    async fn file(&self, i: usize, name: String) -> Result<File> {
        let h: Handle = self.pieces.entry(&name, &JsValue::UNDEFINED).await.map_err(|e| anyhow!("the file could not be read: {}", said(&e)))?.unchecked_into();
        let f = h.now().await?;
        if Source::size(&f) != self.list.borrow().len_of(i) {
            bail!("a part of this vault is not complete. Copy the whole folder again");
        }
        self.files.borrow_mut().insert(name, f.clone());
        Ok(f)
    }

    fn together(&self) -> usize {
        (TOGETHER / self.list.borrow().part).clamp(1, 4) as usize
    }

    /// Writes the pieces again that this is in, and then the list. swap is held
    /// while that one takes its place, and done is called at that moment.
    pub async fn store(&self, all: Over, told: &dyn Fn(Step), swap: &Mutex<()>, done: &dyn Fn()) -> Result<()> {
        told(Step::Pieces(0.0));
        // From here on no other page writes in it.
        let out = self.head.write_new(false).await?;
        let (id, old) = (new_id(), self.list.borrow().clone());
        let mut work: BTreeMap<usize, Vec<(u64, u64, u64, Piece)>> = BTreeMap::new();
        for (at, p) in all.0 {
            let mut from = 0;
            for (i, skip, n) in old.places(at, p.len) {
                work.entry(i).or_default().push((skip, from, n, p.clone()));
                from += n;
            }
        }
        let touched: Vec<usize> = work.keys().copied().collect();
        let count = Cell::new(0);
        let mut next = old.clone();
        next.turn += 1;
        touched.iter().for_each(|i| next.set(*i, id));
        let fill = async {
            self.unchanged().await?;
            self.free(&old)?;
            let (old, count, all) = (&old, &count, touched.len());
            let pieces = work.into_iter().map(|(i, new)| async move {
                let len = old.len_of(i);
                let whole = new.iter().map(|n| n.2).sum::<u64>() == len;
                let mut b = match old.name(i).filter(|_| !whole) {
                    Some(n) => {
                        let f = self.file(i, n).await?;
                        read_part(&f, 0, len).await?
                    }
                    None => vec![0; len as usize],
                };
                for (skip, from, n, p) in new {
                    let part = p.read(from, from + n).await.context("what you changed is no longer all there")?;
                    b[skip as usize..][..n as usize].copy_from_slice(&part);
                }
                put(&self.pieces, &name(i, id), &b).await?;
                count.set(count.get() + 1);
                told(Step::Pieces(count.get() as f64 / all as f64));
                anyhow::Ok(())
            });
            some_at_once(self.together(), pieces).await?;
            put(&self.pieces, COPY, &next.to_bytes()).await?;
            out.put(0, &next.to_bytes()).await?;
            self.unchanged().await
        };
        let filled = fill.await;
        let _swap = swap.lock().await;
        let stored = match filled {
            Ok(()) => out.close().await.map(drop).map_err(|e| no_room(&e)),
            Err(e) => {
                let _ = out.abort().await;
                Err(e)
            }
        };
        if let Err(e) = stored {
            // Only what the list itself says counts.
            let main = async { read_list(&self.head.now().await?).await };
            let main = main.await.ok();
            if main.as_ref() != Some(&next) {
                if main.as_ref() == Some(&old) && self.unname(&old, &next).await {
                    self.tidy(touched.iter().map(|i| name(*i, id))).await;
                }
                // That is why, then.
                self.unchanged().await?;
                // Only what changed needs room here.
                return Err(if e.to_string().starts_with("there is not enough free space") { anyhow!("there is not enough free space on this computer") } else { e });
            }
        }
        let now = self.head.now().await?;
        self.now.replace(now);
        self.list.replace(next);
        done();
        drop(_swap);
        self.tidy(touched.iter().filter_map(|i| old.name(*i))).await;
        self.tidy_left().await;
        Ok(())
    }

    /// Has the copy of the list be the old one again. Until then the app can
    /// begin with the new one, and it holds the copy from there on: then this
    /// gives false, and the new pieces are not ours to delete.
    async fn unname(&self, old: &List, new: &List) -> bool {
        let now = async { read_list(&self.pieces.entry(COPY, &JsValue::UNDEFINED).await.map_err(wrong)?.unchecked_into::<Handle>().now().await?).await };
        match now.await {
            Ok(l) if l == *old => true,
            Ok(l) if l != *new => false,
            _ => put(&self.pieces, COPY, &old.to_bytes()).await.is_ok(),
        }
    }

    /// Deletes what something left that was cut off. Another program can still
    /// be at work with the newest.
    async fn tidy_left(&self) {
        const DAY: f64 = 86_400_000.0;
        let in_use: HashSet<String> = self.list.borrow().names().collect();
        for n in self.left.take().into_iter().filter(|n| !in_use.contains(n)) {
            let Ok(h) = self.pieces.entry(&n, &JsValue::UNDEFINED).await else { continue };
            if h.unchecked_into::<Handle>().now().await.is_ok_and(|f| f.last_modified() < crate::wait::now() - DAY) {
                self.tidy(std::iter::once(n)).await;
            }
        }
    }

    /// Deletes pieces that no longer count.
    async fn tidy(&self, names: impl Iterator<Item = String>) {
        for n in names {
            self.files.borrow_mut().remove(&n);
            let _ = self.pieces.drop_entry(&n, &JsValue::UNDEFINED).await;
        }
    }

    /// Fills a new one with all of another vault: from gives a piece of it. Each
    /// is read back. Empty ones are left out.
    pub async fn take(&self, from: &dyn Source, stop: &dyn Fn() -> bool, told: &dyn Fn(f64)) -> Result<()> {
        let (id, mut next, count) = (new_id(), self.list.borrow().clone(), Cell::new(0));
        let all = next.count();
        let (next_ref, count) = (&next, &count);
        let pieces = (0..all).map(|i| async move {
            if stop() {
                bail!("stopped");
            }
            let at = i as u64 * next_ref.part;
            let b = from.read(at, next_ref.len_of(i) as usize).await?;
            let full = b.iter().any(|b| *b != 0);
            if full {
                let n = name(i, id);
                put(&self.pieces, &n, &b).await?;
                let f = self.pieces.entry(&n, &JsValue::UNDEFINED).await.map_err(wrong)?.unchecked_into::<Handle>().now().await?;
                if read_part(&f, 0, Source::size(&f)).await? != b {
                    bail!("the browser did not store all of it");
                }
            }
            count.set(count.get() + 1);
            told(count.get() as f64 / all as f64);
            Ok(full.then_some(i))
        });
        let there = some_at_once(self.together(), pieces).await?;
        if stop() {
            bail!("stopped");
        }
        there.into_iter().flatten().for_each(|i| next.set(i, id));
        next.turn += 1;
        put(&self.pieces, COPY, &next.to_bytes()).await?;
        self.head.fill(&next.to_bytes()).await?;
        let now = self.head.now().await?;
        self.now.replace(now);
        self.list.replace(next);
        Ok(())
    }
}

/// Does all of these, n at the same time. When one fails no others begin, and it
/// gives why when the rest is done: what is still being written cannot be
/// deleted.
async fn some_at_once<T>(n: usize, all: impl Iterator<Item = impl Future<Output = Result<T>>>) -> Result<Vec<T>> {
    let failed = Cell::new(false);
    let all = all.take_while(|_| !failed.get()).map(|f| async {
        let r = f.await;
        failed.set(failed.get() || r.is_err());
        r
    });
    stream::iter(all).buffer_unordered(n).collect::<Vec<_>>().await.into_iter().collect()
}

async fn put(folder: &Handle, name: &str, b: &[u8]) -> Result<()> {
    debug_assert!(name == COPY || parts::is_name(name));
    let h: Handle = folder.entry(name, &new()).await.map_err(|e| no_room(&e))?.unchecked_into();
    h.fill(b).await
}

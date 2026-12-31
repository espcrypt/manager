//! A vault file on this computer that can be changed. A browser never lets a
//! page write in a file itself: the page gets a copy, and that takes the place
//! of the file when all of it is there. So a change is there as a whole or not at
//! all, and each time costs as much as copying the vault.

use super::Disk;
use super::look::SECTOR;
use crate::files::{Later, Source, read_part};
use crate::port::object;
use crate::wait::said;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::lock::Mutex;
use js_sys::Uint8Array;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use web_sys::File;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = showOpenFilePicker, catch)]
    async fn open_picker(options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = showSaveFilePicker, catch)]
    async fn save_picker(options: &JsValue) -> Result<JsValue, JsValue>;

    #[derive(Clone)]
    pub type Handle;
    #[wasm_bindgen(method, catch, js_name = getFile)]
    async fn file(this: &Handle) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = createWritable)]
    async fn writable(this: &Handle, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = requestPermission)]
    async fn ask(this: &Handle, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn remove(this: &Handle) -> Result<JsValue, JsValue>;

    #[derive(Clone)]
    type Writer;
    #[wasm_bindgen(method, catch)]
    async fn write(this: &Writer, what: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn truncate(this: &Writer, size: f64) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn close(this: &Writer) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn abort(this: &Writer) -> Result<JsValue, JsValue>;
}

fn is(e: &JsValue, name: &str) -> bool {
    js_sys::Reflect::get(e, &"name".into()).ok().and_then(|n| n.as_string()).as_deref() == Some(name)
}

/// Whether this browser lets a page write in files at all.
pub fn writes_here() -> bool {
    js_sys::Reflect::has(&js_sys::global(), &"showOpenFilePicker".into()).unwrap_or_default()
}

impl Handle {
    async fn now(&self) -> Result<File> {
        self.file().await.map(JsCast::unchecked_into).map_err(|e| anyhow!("the file could not be read: {}", said(&e)))
    }

    /// Deletes what the browser made when somebody chose a place. A file that
    /// was there before keeps what is in it.
    async fn drop_empty(&self) {
        if self.now().await.is_ok_and(|f| Source::size(&f) == 0) {
            let _ = self.remove().await;
        }
    }
}

impl Writer {
    async fn put(&self, at: u64, b: &[u8]) -> Result<()> {
        let what = object(&[("type", "write".into()), ("position", (at as f64).into()), ("data", Uint8Array::from(b).into())]);
        self.write(&what).await.map(drop).map_err(|e| no_room(&e))
    }
}

fn no_room(e: &JsValue) -> anyhow::Error {
    if is(e, "QuotaExceededError") {
        return anyhow!("there is not enough free space on this computer; saving takes as much as the vault is large");
    }
    anyhow!("the file could not be saved: {}", said(e))
}

/// What a piece that goes to the disk may be to stay in memory as well. Those of
/// the file system are all smaller.
const SMALL: usize = 256 << 10;
/// So much of them at most.
const MOST: usize = (128 << 20) / SECTOR as usize;

/// What is in the copy and not in the file yet.
#[derive(Default)]
struct Over {
    kept: BTreeMap<u64, Rc<[u8]>>,
    /// Large pieces, which only the copy has: from and to.
    gone: Vec<(u64, u64)>,
}

impl Over {
    fn add(&mut self, at: u64, b: &[u8]) {
        let (first, last) = (at / SECTOR, (at + b.len() as u64) / SECTOR);
        if b.len() <= SMALL {
            self.kept.extend((first..last).zip(b.chunks_exact(SECTOR as usize).map(Rc::from)));
            return;
        }
        let old: Vec<u64> = self.kept.range(first..last).map(|(n, _)| *n).collect();
        old.iter().for_each(|n| drop(self.kept.remove(n)));
        match self.gone.last_mut() {
            Some((_, to)) if *to == at => *to += b.len() as u64,
            _ => self.gone.push((at, at + b.len() as u64)),
        }
    }

    fn part(&self, from: u64, to: u64) -> Vec<(u64, Rc<[u8]>)> {
        self.kept.range(from / SECTOR..to.div_ceil(SECTOR)).map(|(n, b)| (n * SECTOR, b.clone())).collect()
    }

    fn hides(&self, from: u64, to: u64) -> bool {
        self.gone.iter().any(|(a, z)| from < *z && *a < to)
    }
}

fn lay(over: &[(u64, Rc<[u8]>)], from: u64, b: &mut [u8]) {
    for (at, s) in over {
        let (a, z) = ((*at).max(from), (at + SECTOR).min(from + b.len() as u64));
        if a < z {
            b[(a - from) as usize..(z - from) as usize].copy_from_slice(&s[(a - at) as usize..(z - at) as usize]);
        }
    }
}

/// A file on this computer.
#[derive(Clone)]
pub struct Local(Rc<Inner>);

struct Inner {
    handle: Handle,
    size: u64,
    /// As it was when it was opened, or when it was written last.
    now: RefCell<File>,
    /// Goes up with another now.
    turn: Cell<u32>,
    out: Mutex<Option<Writer>>,
    over: RefCell<Over>,
}

impl Local {
    /// Has somebody choose a file. None when they did not.
    pub async fn choose() -> Result<Option<Local>> {
        match open_picker(&object(&[("id", "vault".into())])).await {
            Ok(l) => Ok(Some(Local::of(js_sys::Array::from(&l).get(0).unchecked_into()).await?)),
            Err(e) if is(&e, "AbortError") => Ok(None),
            Err(e) => bail!("the file could not be opened: {}", said(&e)),
        }
    }

    pub async fn of(handle: Handle) -> Result<Local> {
        let now = handle.now().await?;
        Ok(Local(Rc::new(Inner { size: now.size() as u64, handle, now: now.into(), turn: Cell::default(), out: Mutex::default(), over: RefCell::default() })))
    }

    /// Has the browser ask whether this page may change the file. It only does
    /// so right after a click.
    pub async fn may_write(&self) -> bool {
        let how = object(&[("mode", "readwrite".into())]);
        self.0.handle.ask(&how).await.is_ok_and(|r| r.as_string().as_deref() == Some("granted"))
    }
}

fn same(a: &File, b: &File) -> bool {
    a.last_modified() == b.last_modified() && a.size() == b.size()
}

impl Inner {
    fn now_is(&self, f: File) {
        self.now.replace(f);
        self.turn.update(|t| t.wrapping_add(1));
        self.over.take();
    }

    /// Makes the copy in which changes go.
    async fn copy(&self) -> Result<Writer> {
        let before = self.handle.now().await?;
        if before.size() as u64 != self.size {
            bail!("another program made this vault larger or smaller; close it here and open it again");
        }
        let how = object(&[("keepExistingData", true.into()), ("mode", "exclusive".into())]);
        let w: Writer = match self.handle.writable(&how).await {
            Ok(w) => w.unchecked_into(),
            Err(e) if is(&e, "NoModificationAllowedError") => bail!("another tab or program has this vault open; close it there first"),
            Err(e) if is(&e, "NotAllowedError") => bail!("this page may no longer change this file; open it again"),
            Err(e) => return Err(no_room(&e)),
        };
        let after = self.handle.now().await;
        match after {
            Ok(f) if same(&f, &before) => self.now_is(f),
            r => {
                let _ = w.abort().await;
                r?;
                bail!("another program is changing this vault; close it there first");
            }
        }
        Ok(w)
    }

    /// Puts the copy in the place of the file.
    async fn put_back(&self, w: Writer) -> Result<()> {
        let fine = async {
            if !same(&self.handle.now().await?, &self.now.borrow().clone()) {
                bail!("another program changed this vault meanwhile, so nothing of this was saved. Close it there first");
            }
            Ok(())
        };
        if let Err(e) = fine.await {
            let _ = w.abort().await;
            self.over.take();
            return Err(e);
        }
        let r = w.close().await;
        // Also when that failed: then it is what it was.
        let now = self.handle.now().await;
        self.over.take();
        r.map_err(|e| no_room(&e))?;
        self.now_is(now?);
        Ok(())
    }

    /// What is written so far goes in the file, and more in a new copy.
    async fn go_on(&self, out: &mut Option<Writer>) -> Result<()> {
        if let Some(w) = out.take() {
            self.put_back(w).await?;
            *out = Some(self.copy().await?);
        }
        Ok(())
    }

    async fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        for last in [false, true] {
            if self.over.borrow().hides(from, to) {
                self.go_on(&mut *self.out.lock().await).await?;
            }
            let (f, turn, over) = (self.now.borrow().clone(), self.turn.get(), self.over.borrow().part(from, to));
            match read_part(&f, from, to).await {
                Ok(mut b) => {
                    lay(&over, from, &mut b);
                    // Newer than what was there when this began.
                    if self.turn.get() == turn {
                        lay(&self.over.borrow().part(from, to), from, &mut b);
                    }
                    return Ok(b);
                }
                Err(e) if last => return Err(e),
                Err(_) if self.turn.get() != turn => {}
                // Another program wrote in it since.
                Err(e) => {
                    let out = self.out.lock().await;
                    let now = self.handle.now().await?;
                    if out.is_some() || now.size() as u64 != self.size {
                        return Err(e);
                    }
                    self.now_is(now);
                }
            }
        }
        bail!("the file could not be read")
    }
}

impl Source for Local {
    fn name(&self) -> String {
        self.0.now.borrow().name()
    }

    fn size(&self) -> u64 {
        self.0.size
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (me, end) = (self.0.clone(), (from + size as u64).min(self.0.size));
        Box::pin(async move { me.read(from.min(end), end).await })
    }

    fn modified(&self) -> i64 {
        (self.0.now.borrow().last_modified() / 1000.0) as i64
    }

    fn write(&self, at: u64, data: Vec<u8>) -> Later<()> {
        let me = self.0.clone();
        Box::pin(async move {
            let mut out = me.out.lock().await;
            out.as_ref().context("this is only read here")?.put(at, &data).await?;
            me.over.borrow_mut().add(at, &data);
            let full = me.over.borrow().kept.len() > MOST;
            if full { me.go_on(&mut out).await } else { Ok(()) }
        })
    }
}

/// An open vault on this computer that is changed here.
pub struct Kept {
    pub disk: Rc<Disk>,
    file: Local,
    one: Mutex<Batch>,
    on: Cell<bool>,
}

/// What goes in the file at once.
#[derive(Default)]
struct Batch {
    /// How many changes are in it, and whether one stopped halfway.
    done: usize,
    open: bool,
}

impl Kept {
    pub fn new(disk: Rc<Disk>, file: Local) -> Rc<Kept> {
        Rc::new(Kept { disk, file, one: Mutex::default(), on: Cell::default() })
    }

    /// Whether something is changed that is not in the file yet.
    pub fn working(&self) -> bool {
        self.on.get()
    }

    /// Changes something. It is in the file after save.
    pub async fn change(&self, what: impl Future<Output = Result<()>>) -> Result<()> {
        let mut b = self.one.lock().await;
        if !b.open {
            self.on.set(true);
            if let Err(e) = self.begin().await {
                self.on.set(false);
                return Err(e);
            }
            *b = Batch { open: true, done: 0 };
        }
        let r = what.await;
        b.done += usize::from(r.is_ok());
        r
    }

    async fn begin(&self) -> Result<()> {
        let mut out = self.file.0.out.lock().await;
        *out = Some(self.file.0.copy().await?);
        drop(out);
        let r = self.disk.begin().await;
        if r.is_err() {
            self.undo().await;
        }
        r
    }

    async fn undo(&self) {
        if let Some(w) = self.file.0.out.lock().await.take() {
            let _ = w.abort().await;
        }
        self.file.0.over.take();
        self.disk.forget();
    }

    /// Puts all that was changed in the file.
    pub async fn save(&self) -> Result<()> {
        let mut b = self.one.lock().await;
        if !std::mem::take(&mut b.open) {
            return Ok(());
        }
        let go = async {
            if b.done == 0 {
                self.undo().await;
                return Ok(());
            }
            self.disk.end().await?;
            let w = self.file.0.out.lock().await.take().context("this is only read here")?;
            self.file.0.put_back(w).await
        };
        let r = go.await;
        if r.is_err() {
            self.undo().await;
        }
        self.on.set(false);
        r
    }
}

/// A new file that becomes a vault.
pub struct Fresh {
    handle: Handle,
    out: Writer,
    size: u64,
}

impl Fresh {
    /// Has somebody choose where it comes. None when they did not.
    pub async fn choose(name: &str) -> Result<Option<Handle>> {
        match save_picker(&object(&[("suggestedName", name.into()), ("id", "vault".into())])).await {
            Ok(h) => Ok(Some(h.unchecked_into())),
            Err(e) if is(&e, "AbortError") => Ok(None),
            Err(e) => bail!("the file could not be made: {}", said(&e)),
        }
    }

    pub async fn name(handle: &Handle) -> Result<String> {
        Ok(handle.now().await?.name())
    }

    pub async fn new(handle: Handle, size: u64) -> Result<Fresh> {
        let how = object(&[("keepExistingData", false.into()), ("mode", "exclusive".into())]);
        let out: Writer = handle.writable(&how).await.map_err(|e| no_room(&e))?.unchecked_into();
        if let Err(e) = out.truncate(size as f64).await {
            let _ = out.abort().await;
            handle.drop_empty().await;
            return Err(no_room(&e));
        }
        Ok(Fresh { handle, out, size })
    }

    pub async fn write(&self, at: u64, b: &[u8]) -> Result<()> {
        self.out.put(at, b).await
    }

    pub async fn finish(self) -> Result<Local> {
        self.out.close().await.map_err(|e| no_room(&e))?;
        let l = Local::of(self.handle).await?;
        if l.0.size != self.size {
            bail!("the browser did not store all of it");
        }
        Ok(l)
    }

    /// Nothing is left of it.
    pub async fn stop(self) {
        let _ = self.out.abort().await;
        self.handle.drop_empty().await;
    }
}

impl Local {
    /// Deletes the file.
    pub async fn remove(&self) {
        let _ = self.0.handle.remove().await;
    }
}

//! A vault file on this computer that can be changed. A browser never lets a
//! page write in a file itself: the page gets a copy, and that takes the place
//! of the file when all of it is there. Before that the browser reads the whole
//! copy, in small pieces, to see whether it does any harm. With a vault of 50 GB
//! that takes minutes, also when only a folder was made. So changes wait here,
//! and go in the file together.

use super::Disk;
use crate::files::{Later, Source, blob, read_part};
use crate::port::object;
use crate::wait::said;
use anyhow::{Context, Result, anyhow, bail};
use futures_util::lock::Mutex;
use js_sys::Uint8Array;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use web_sys::{Blob, File};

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
    #[wasm_bindgen(method, catch, js_name = isSameEntry)]
    async fn same(this: &Handle, other: &Handle) -> Result<JsValue, JsValue>;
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
        self.put_js(at, Uint8Array::from(b).into()).await
    }

    async fn put_js(&self, at: u64, b: JsValue) -> Result<()> {
        let what = object(&[("type", "write".into()), ("position", (at as f64).into()), ("data", b)]);
        self.write(&what).await.map(drop).map_err(|e| no_room(&e))
    }
}

fn no_room(e: &JsValue) -> anyhow::Error {
    if is(e, "QuotaExceededError") {
        return anyhow!("there is not enough free space on this computer; saving takes as much as the vault is large");
    }
    anyhow!("the file could not be saved: {}", said(e))
}

/// Another program wrote in the file, so what was changed here does not fit on
/// it any more.
#[derive(Debug, thiserror::Error)]
#[error("another program changed this vault meanwhile, so what you did last was not saved. Close it there first, and open it here again")]
pub struct Changed;

/// Pieces that are larger wait in the storage of the browser, which puts them on
/// the disk when there are many. They are encrypted already.
const LARGE: usize = 16 << 10;
/// So much goes in the file at once.
const PART: u64 = 1 << 20;
/// And so much of what stays the same, which the browser moves by itself.
const COPY: u64 = 32 << 20;

/// On a Mac the browser makes a copy of a file in no time. Elsewhere it takes
/// twice as long over it as this page does.
fn copies_well() -> bool {
    web_sys::window().and_then(|w| w.navigator().user_agent().ok()).is_some_and(|a| a.contains("Mac OS X"))
}

#[derive(Clone)]
enum Data {
    Here(Rc<[u8]>),
    Stored(Blob),
}

#[derive(Clone)]
struct Piece {
    len: u64,
    /// Where it begins in data.
    skip: u64,
    data: Data,
}

impl Piece {
    async fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let (from, to) = (self.skip + from, self.skip + to);
        match &self.data {
            Data::Here(b) => Ok(b[from as usize..to as usize].to_vec()),
            Data::Stored(b) => read_part(b, from, to).await,
        }
    }
}

/// What was written and is not in the file yet, by where that is in the file.
/// No two of them are about the same place.
#[derive(Clone, Default)]
struct Over(BTreeMap<u64, Piece>);

impl Over {
    fn add(&mut self, at: u64, p: Piece) {
        let end = at + p.len;
        let first = self.0.range(..at).next_back().filter(|(a, o)| *a + o.len > at).map_or(at, |(a, _)| *a);
        let old: Vec<u64> = self.0.range(first..end).map(|(a, _)| *a).collect();
        for a in old {
            let Some(o) = self.0.remove(&a) else { continue };
            if a + o.len > end {
                self.0.insert(end, Piece { len: a + o.len - end, skip: o.skip + (end - a), data: o.data.clone() });
            }
            if a < at {
                self.0.insert(a, Piece { len: at - a, ..o });
            }
        }
        self.0.insert(at, p);
    }

    fn put_over(&mut self, newer: Over) {
        newer.0.into_iter().for_each(|(at, p)| self.add(at, p));
    }

    fn part(&self, from: u64, to: u64) -> Vec<(u64, Piece)> {
        let first = self.0.range(..from).next_back().map_or(from, |(a, _)| *a);
        self.0.range(first..to).filter(|(a, p)| *a + p.len > from).map(|(a, p)| (*a, p.clone())).collect()
    }

    fn bytes(&self) -> u64 {
        self.0.values().map(|p| p.len).sum()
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
    /// What goes in the file at this moment, what comes after that, and what
    /// belongs to a change that is not finished.
    going: RefCell<Over>,
    over: RefCell<Over>,
    fresh: RefCell<Over>,
    /// Held while the copy takes the place of the file.
    swap: Mutex<()>,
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
        let (going, over, fresh) = Default::default();
        Ok(Local(Rc::new(Inner { size: now.size() as u64, handle, now: now.into(), turn: Cell::default(), going, over, fresh, swap: Mutex::default() })))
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

/// What saving does now. The first two with how much of it is done, of 1. Nobody
/// knows that of the last one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    Copy(f64),
    Write(f64),
    /// The browser reads all of the file once more, to see that it does no harm.
    Check,
}

impl Inner {
    fn now_is(&self, f: File) {
        self.now.replace(f);
        self.turn.update(|t| t.wrapping_add(1));
    }

    fn waits(&self) -> bool {
        [&self.going, &self.over, &self.fresh].iter().any(|o| !o.borrow().0.is_empty())
    }

    /// Takes the file as it is now. Only when nothing here belongs to what it
    /// was before.
    async fn look_again(&self) -> Result<()> {
        let now = self.handle.now().await?;
        if now.size() as u64 != self.size {
            bail!("another program made this vault larger or smaller; close it here and open it again");
        }
        if !self.waits() {
            self.now_is(now);
        }
        Ok(())
    }

    async fn unchanged(&self) -> Result<()> {
        let now = self.handle.now().await?;
        if same(&now, &self.now.borrow()) { Ok(()) } else { Err(Changed.into()) }
    }

    /// Puts what is in going in a copy of the file, and that in its place.
    async fn store(&self, told: &dyn Fn(Step)) -> Result<()> {
        told(Step::Copy(0.0));
        self.unchanged().await?;
        let (keep, old) = (copies_well(), self.now.borrow().clone());
        let how = object(&[("keepExistingData", keep.into()), ("mode", "exclusive".into())]);
        let w: Writer = match self.handle.writable(&how).await {
            Ok(w) => w.unchecked_into(),
            Err(e) if is(&e, "NoModificationAllowedError") => bail!("another tab or program has this vault open; close it there first"),
            Err(e) if is(&e, "NotAllowedError") => bail!("the browser no longer lets this page change the file"),
            Err(e) => return Err(no_room(&e)),
        };
        let all = self.going.borrow().clone();
        let fill = async {
            let mut at = 0;
            while !keep && at < self.size {
                let to = (at + COPY).min(self.size);
                let part = old.slice_with_f64_and_f64(at as f64, to as f64).map_err(|e| anyhow!(said(&e)))?;
                w.put_js(at, part.into()).await?;
                told(Step::Copy(to as f64 / self.size as f64));
                at = to;
            }
            // Also when it was changed while it was copied.
            self.unchanged().await?;
            let (size, mut done, mut all) = (all.bytes().max(1), 0, all.0.into_iter().peekable());
            while let Some((at, p)) = all.next() {
                let mut from = 0;
                while from < p.len {
                    let to = (from + PART).min(p.len);
                    let mut b = p.read(from, to).await.context("what you changed is no longer all there")?;
                    // Small ones that follow each other go together.
                    while to == p.len
                        && (b.len() as u64) < PART
                        && let Some((_, next)) = all.next_if(|(a, n)| *a == at + from + b.len() as u64 && n.len <= LARGE as u64)
                    {
                        b.extend(next.read(0, next.len).await.context("what you changed is no longer all there")?);
                    }
                    w.put(at + from, &b).await?;
                    done += b.len() as u64;
                    told(Step::Write(done as f64 / size as f64));
                    from = to;
                }
            }
            self.unchanged().await
        };
        if let Err(e) = fill.await {
            let _ = w.abort().await;
            // That is why it could not be read, then.
            self.unchanged().await?;
            return Err(e);
        }
        told(Step::Check);
        let _swap = self.swap.lock().await;
        w.close().await.map_err(|e| no_room(&e))?;
        let now = self.handle.now().await?;
        self.now_is(now);
        self.going.take();
        Ok(())
    }

    async fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        for last in [false, true] {
            let (f, turn) = (self.now.borrow().clone(), self.turn.get());
            let over: Vec<_> = [&self.going, &self.over, &self.fresh].iter().flat_map(|o| o.borrow().part(from, to)).collect();
            match read_part(&f, from, to).await {
                Ok(mut b) => {
                    for (at, p) in over {
                        let (a, z) = (at.max(from), (at + p.len).min(to));
                        b[(a - from) as usize..(z - from) as usize].copy_from_slice(&p.read(a - at, z - at).await?);
                    }
                    return Ok(b);
                }
                Err(e) if last => return Err(e),
                // It was replaced while this was read, by this page or by
                // another program.
                Err(e) => {
                    drop(self.swap.lock().await);
                    if self.turn.get() == turn {
                        if self.waits() {
                            self.unchanged().await?;
                            return Err(e);
                        }
                        self.look_again().await?;
                    }
                }
            }
        }
        bail!("the file could not be read")
    }

    async fn write(&self, at: u64, data: Vec<u8>) -> Result<()> {
        let len = data.len() as u64;
        let data = if data.len() > LARGE {
            let b = blob(&js_sys::Array::of1(&Uint8Array::from(&data[..])), "")?;
            // The browser only tells that it had no room for it when it is read.
            read_part(&b, len - 1, len).await.map_err(|_| anyhow!("the browser cannot keep this much at once; save first, and add fewer or smaller files at a time"))?;
            Data::Stored(b)
        } else {
            Data::Here(data.into())
        };
        if len > 0 {
            self.fresh.borrow_mut().add(at, Piece { len, skip: 0, data });
        }
        Ok(())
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
        Box::pin(async move { me.write(at, data).await })
    }
}

/// An open vault on this computer that is changed here. A change is there at
/// once for who looks at it in this page, and comes in the file with save: that
/// costs as much for one change as for a thousand.
pub struct Kept {
    pub disk: Rc<Disk>,
    file: Local,
    /// Whether something was changed since the last save began. One change at a
    /// time.
    open: Mutex<bool>,
    /// One save at a time.
    one: Mutex<()>,
}

impl Kept {
    pub fn new(disk: Rc<Disk>, file: Local) -> Rc<Kept> {
        Rc::new(Kept { disk, file, open: Mutex::default(), one: Mutex::default() })
    }

    /// Whether something is changed that is not in the file yet.
    pub fn working(&self) -> bool {
        self.file.0.waits()
    }

    pub fn size(&self) -> u64 {
        self.file.0.size
    }

    /// Whether it is the same file.
    pub async fn is(&self, other: &Local) -> bool {
        self.file.0.handle.same(&other.0.handle).await.is_ok_and(|r| r.is_truthy())
    }

    /// Asks again whether this page may write in the file, right after a click.
    pub async fn may_write(&self) -> bool {
        self.file.may_write().await
    }

    /// Changes something: all of it, or nothing. Also while it is being saved.
    pub async fn change(&self, what: impl Future<Output = Result<()>>) -> Result<()> {
        let mut open = self.open.lock().await;
        let go = async {
            if !*open {
                self.file.0.look_again().await?;
                self.disk.begin().await?;
            }
            what.await
        };
        let r = go.await;
        *open |= self.keep(r.is_ok());
        r
    }

    /// What was written belongs to the rest from now on, or is forgotten.
    fn keep(&self, good: bool) -> bool {
        let fresh = self.file.0.fresh.take();
        if good {
            self.file.0.over.borrow_mut().put_over(fresh);
        } else {
            self.disk.undone();
        }
        good
    }

    /// Puts all that was changed in the file. When that fails it is all still
    /// here, except when another program changed the file.
    pub async fn save(&self, told: &dyn Fn(Step)) -> Result<()> {
        let _one = self.one.lock().await;
        let r = self.try_save(told).await;
        if r.as_ref().is_err_and(|e| e.is::<Changed>()) {
            self.forget().await;
        }
        r
    }

    async fn try_save(&self, told: &dyn Fn(Step)) -> Result<()> {
        let f = &self.file.0;
        let mut open = self.open.lock().await;
        if *open {
            // First, as the old one can no longer be read.
            f.unchanged().await?;
            let r = self.disk.end().await;
            self.keep(r.is_ok());
            r?;
            *open = false;
        }
        if f.over.borrow().0.is_empty() {
            return Ok(());
        }
        f.going.replace(f.over.take());
        drop(open);
        let r = f.store(told).await;
        if r.is_err() {
            let mut all = f.going.take();
            all.put_over(f.over.take());
            f.over.replace(all);
        }
        r
    }

    /// Throws away what is not in the file.
    pub async fn forget(&self) {
        let mut open = self.open.lock().await;
        self.file.0.over.take();
        *open = false;
        let _ = self.file.0.look_again().await;
        self.disk.undone();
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

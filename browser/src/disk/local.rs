//! A vault on this computer that can be changed: a folder, or one file. A
//! browser only lets a page write whole files, and takes long over a large one.
//! So changes wait here, and are saved together.

use super::Disk;
pub use super::handle::{Handle, folders_here, writes_here};
use super::handle::{is, no_room, open_picker, save_picker, Writer};
use super::one::{One, same};
use super::over::{Over, Piece};
use super::pieces::{self, Pieces, Snap};
use crate::files::{Later, Source, read_part};
use crate::port::object;
use crate::shared::veracrypt::parts::is_list;
use crate::wait::said;
use anyhow::{Result, anyhow, bail};
use futures_util::lock::Mutex;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use web_sys::File;

/// Another program wrote in the file, so what was changed here does not fit on
/// it any more.
#[derive(Debug, thiserror::Error)]
#[error("another program changed this vault meanwhile, so what you did last was not saved. Close it there first, and open it here again")]
pub struct Changed;

/// What saving does now. The first three with how much of it is done, of 1.
/// Nobody knows that of the last one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    Copy(f64),
    Write(f64),
    /// Only what changed of a vault in parts.
    Pieces(f64),
    /// The browser reads all of the file once more, to see that it does no harm.
    Check,
}

/// So much waits at most before a vault in parts is saved in between.
const MUCH: u64 = 256 << 20;

/// How a vault is kept here.
#[derive(Clone)]
enum Home {
    One(Rc<One>),
    Parts(Rc<Pieces>),
}

/// What a home has at one moment, to read it from there.
enum Seen {
    One(File),
    Parts(Rc<Pieces>, Snap),
}

/// A vault on this computer.
#[derive(Clone)]
pub struct Local(Rc<Inner>);

struct Inner {
    home: RefCell<Home>,
    size: u64,
    /// Goes up when what is at home is something else.
    turn: Cell<u32>,
    /// What is saved at this moment, what comes after that, and what belongs to a
    /// change that is not finished.
    going: RefCell<Over>,
    over: RefCell<Over>,
    fresh: RefCell<Over>,
    /// Held while the new one takes the place of the old.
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
        let size = Source::size(&now);
        Ok(Local::at(Home::One(Rc::new(One { handle, now: now.into() })), size))
    }

    /// Has somebody choose the folder of a vault. near is its index, when they
    /// chose that already.
    pub async fn choose_folder(near: Option<&Local>) -> Result<Option<Local>> {
        let near = near.and_then(|l| match l.0.home() {
            Home::One(o) => Some(o.handle.clone()),
            Home::Parts(_) => None,
        });
        let Some(f) = pieces::choose(near.as_ref(), false).await? else { return Ok(None) };
        Ok(Some(Local::in_parts(Pieces::open(f).await?)))
    }

    fn in_parts(p: Pieces) -> Local {
        let size = p.size();
        Local::at(Home::Parts(Rc::new(p)), size)
    }

    fn at(home: Home, size: u64) -> Local {
        let (going, over, fresh) = Default::default();
        Local(Rc::new(Inner { home: home.into(), size, turn: Cell::default(), going, over, fresh, swap: Mutex::default() }))
    }

    /// Has the browser ask whether this page may change it. It only does so right
    /// after a click.
    pub async fn may_write(&self) -> bool {
        match self.0.home() {
            Home::One(o) => o.handle.may_write().await,
            Home::Parts(p) => p.may_write().await,
        }
    }

    pub fn parts(&self) -> bool {
        matches!(self.0.home(), Home::Parts(_))
    }

    /// Whether it is not of the second version yet.
    pub fn is_old(&self) -> bool {
        match self.0.home() {
            Home::One(_) => true,
            Home::Parts(p) => p.text(),
        }
    }

    /// Whether the app has it open.
    pub fn held(&self) -> bool {
        matches!(self.0.home(), Home::Parts(p) if p.held())
    }

    /// Whether it is the same vault.
    pub async fn is(&self, other: &Local) -> bool {
        let head = |l: &Local| match l.0.home() {
            Home::One(o) => o.handle.clone(),
            Home::Parts(p) => p.head().clone(),
        };
        head(self).same(&head(other)).await.is_ok_and(|r| r.is_truthy())
    }

    /// Deletes it, when it was made here.
    pub async fn remove(&self) {
        match self.0.home() {
            Home::One(o) => drop(o.handle.remove().await),
            Home::Parts(p) => p.remove().await,
        }
    }
}

/// Whether this is not a vault itself, but the index of one.
pub async fn list_of_parts(f: &dyn Source) -> bool {
    f.size() < 16 << 20 && f.read(0, 64).await.is_ok_and(|b| is_list(&b))
}

impl Inner {
    fn home(&self) -> Home {
        self.home.borrow().clone()
    }

    fn another(&self) {
        self.turn.update(|t| t.wrapping_add(1));
    }

    fn waits(&self) -> bool {
        [&self.going, &self.over, &self.fresh].iter().any(|o| !o.borrow().0.is_empty())
    }

    /// Takes the vault as it is now. Only when nothing here belongs to what it
    /// was before.
    async fn look_again(&self) -> Result<()> {
        match self.home() {
            Home::One(o) => {
                let now = o.handle.now().await?;
                if Source::size(&now) != self.size {
                    bail!("another program made this vault larger or smaller; close it here and open it again");
                }
                if !self.waits() && !same(&now, &o.now.borrow()) {
                    o.now.replace(now);
                    self.another();
                }
            }
            Home::Parts(p) => {
                if p.again(&|| !self.waits()).await? {
                    self.another();
                }
            }
        }
        Ok(())
    }

    async fn unchanged(&self) -> Result<()> {
        match self.home() {
            Home::One(o) => o.unchanged().await,
            Home::Parts(p) => p.unchanged().await,
        }
    }

    /// Saves what is in going.
    async fn store(&self, told: &dyn Fn(Step)) -> Result<()> {
        let all = self.going.borrow().clone();
        let done = || {
            self.another();
            self.going.take();
        };
        match self.home() {
            Home::One(o) => o.store(all, told, &self.swap, &done).await,
            Home::Parts(p) => p.store(all, told, &self.swap, &done).await,
        }
    }

    async fn read(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        for last in [false, true] {
            let turn = self.turn.get();
            // All of this at one moment.
            let seen = match self.home() {
                Home::One(o) => Seen::One(o.now.borrow().clone()),
                Home::Parts(p) => {
                    let snap = p.snap(from, to);
                    Seen::Parts(p, snap)
                }
            };
            let over: Vec<_> = [&self.going, &self.over, &self.fresh].iter().flat_map(|o| o.borrow().part(from, to)).collect();
            let got = match seen {
                Seen::One(f) => read_part(&f, from, to).await,
                Seen::Parts(p, snap) => p.read(snap).await,
            };
            match got {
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
        if !data.is_empty() {
            let p = Piece::of(data).await?;
            self.fresh.borrow_mut().add(at, p);
        }
        Ok(())
    }

    /// For a vault that is being made: nobody looks at it yet.
    async fn store_fresh(&self) -> Result<()> {
        self.going.replace(self.fresh.take());
        self.store(&|_| {}).await
    }
}

impl Source for Local {
    fn name(&self) -> String {
        match self.0.home() {
            Home::One(o) => o.now.borrow().name(),
            Home::Parts(p) => p.name(),
        }
    }

    fn size(&self) -> u64 {
        self.0.size
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (me, end) = (self.0.clone(), (from + size as u64).min(self.0.size));
        Box::pin(async move { me.read(from.min(end), end).await })
    }

    fn modified(&self) -> i64 {
        match self.0.home() {
            Home::One(o) => Source::modified(&*o.now.borrow()),
            Home::Parts(p) => p.modified(),
        }
    }

    fn write(&self, at: u64, data: Vec<u8>) -> Later<()> {
        let me = self.0.clone();
        Box::pin(async move { me.write(at, data).await })
    }
}

/// An open vault on this computer that is changed here. A change is there at
/// once for who looks at it in this page, and is saved after that.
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

    /// Whether something is changed that is not saved yet.
    pub fn working(&self) -> bool {
        self.file.0.waits()
    }

    pub fn size(&self) -> u64 {
        self.file.0.size
    }

    /// Whether saving costs as much as what changed, and not as much as the
    /// vault is large.
    pub fn parts(&self) -> bool {
        self.file.parts()
    }

    /// Whether it is not of the second version yet.
    pub fn is_old(&self) -> bool {
        self.file.is_old()
    }

    pub async fn is(&self, other: &Local) -> bool {
        self.file.is(other).await
    }

    /// Asks again whether this page may write in it, right after a click.
    pub async fn may_write(&self) -> bool {
        self.file.may_write().await
    }

    /// Changes something: all of it, or nothing. Also while it is being saved.
    pub async fn change(&self, what: impl Future<Output = Result<()>>) -> Result<()> {
        let r = {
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
        };
        // Many files would otherwise all have to fit in what the browser keeps.
        // When this fails all of it still waits, and who saves it later says why.
        if r.is_ok() && self.parts() && self.file.0.over.borrow().bytes() > MUCH {
            match self.save(&|_| {}).await {
                Err(e) if e.is::<Changed>() => return Err(e),
                _ => {}
            }
        }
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

    /// Saves all that was changed. When that fails it is all still here, except
    /// when another program changed the vault.
    pub async fn save(&self, told: &dyn Fn(Step)) -> Result<()> {
        let _one = self.one.lock().await;
        let r = self.try_save(told).await;
        if r.as_ref().is_err_and(|e| e.is::<Changed>()) {
            self.forget().await;
        }
        r
    }

    /// Ends what was changed until now, so that it is whole.
    async fn end(&self, open: &mut bool) -> Result<()> {
        if *open {
            // First, as the old one can no longer be read.
            self.file.0.unchanged().await?;
            let r = self.disk.end().await;
            self.keep(r.is_ok());
            r?;
            *open = false;
        }
        Ok(())
    }

    async fn try_save(&self, told: &dyn Fn(Step)) -> Result<()> {
        let f = &self.file.0;
        let mut open = self.open.lock().await;
        self.end(&mut open).await?;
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

    /// Throws away what is not saved.
    pub async fn forget(&self) {
        let mut open = self.open.lock().await;
        self.file.0.over.take();
        *open = false;
        let _ = self.file.0.look_again().await;
        self.disk.undone();
    }

    /// Has somebody choose where the vault of the second version comes. None when
    /// they did not.
    pub async fn choose_place(&self) -> Result<Option<Handle>> {
        let near = match self.file.0.home() {
            Home::One(o) => Some(o.handle.clone()),
            Home::Parts(_) => None,
        };
        pieces::choose(near.as_ref(), true).await
    }

    /// Copies the vault to one of the second version in this folder, with all
    /// that is not saved yet, and goes on with that. The old one stays as it was,
    /// and comes back when it is a file. Nothing else can be changed meanwhile.
    pub async fn transfer(&self, place: Handle, stop: &dyn Fn() -> bool, told: &dyn Fn(f64)) -> Result<Option<Old>> {
        let _one = self.one.lock().await;
        let mut open = self.open.lock().await;
        self.end(&mut open).await?;
        let (f, name) = (&self.file.0, self.file.name());
        let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
        let new = Pieces::create(place, stem, f.size, true).await?;
        let copy = async {
            new.take(&self.file, stop, told).await?;
            f.unchanged().await
        };
        if let Err(e) = copy.await {
            new.remove().await;
            return Err(e);
        }
        let old = match f.home.replace(Home::Parts(Rc::new(new))) {
            Home::One(o) => Some(Old(o)),
            Home::Parts(_) => None,
        };
        f.over.take();
        f.another();
        Ok(old)
    }

    /// The name of its folder or file.
    pub fn name(&self) -> String {
        self.file.name()
    }
}

/// The file of a vault that is of the second version now.
#[derive(Clone)]
pub struct Old(Rc<One>);

impl Old {
    pub fn name(&self) -> String {
        self.0.now.borrow().name()
    }

    /// Deletes it, when it is still what was copied.
    pub async fn delete(&self) -> Result<()> {
        self.0.unchanged().await?;
        self.0.handle.remove().await.map(drop).map_err(|e| anyhow!("the old file could not be deleted: {}", said(&e)))
    }
}

/// Where somebody wants a new vault.
pub enum Spot {
    File(Handle),
    Folder(Handle),
}

/// A new vault, as long as it is being made.
pub enum Fresh {
    One { handle: Handle, out: Writer, size: u64 },
    Parts(Local),
}

impl Spot {
    /// Has somebody choose where it comes. None when they did not.
    pub async fn choose(name: &str, one_file: bool) -> Result<Option<Spot>> {
        if !one_file {
            return Ok(pieces::choose(None, true).await?.map(Spot::Folder));
        }
        match save_picker(&object(&[("suggestedName", format!("{name}.hc32").into()), ("id", "vault".into())])).await {
            Ok(h) => Ok(Some(Spot::File(h.unchecked_into()))),
            Err(e) if is(&e, "AbortError") => Ok(None),
            Err(e) => bail!("the file could not be made: {}", said(&e)),
        }
    }

    /// The name of its file without what it ends with. Somebody can choose
    /// another one than name for a file.
    pub async fn stem(&self, name: &str) -> Result<String> {
        let Spot::File(h) = self else { return Ok(name.into()) };
        let file = h.now().await?.name();
        Ok(file.rsplit_once('.').map_or(file.clone(), |(s, _)| s.into()))
    }
}

impl Fresh {
    pub async fn new(spot: Spot, stem: &str, size: u64) -> Result<Fresh> {
        let handle = match spot {
            Spot::Folder(f) => return Ok(Fresh::Parts(Local::in_parts(Pieces::create(f, stem, size, false).await?))),
            Spot::File(h) => h,
        };
        let out = handle.write_new(false).await?;
        if let Err(e) = out.truncate(size as f64).await {
            let _ = out.abort().await;
            handle.drop_empty().await;
            return Err(no_room(&e));
        }
        Ok(Fresh::One { handle, out, size })
    }

    pub async fn write(&self, at: u64, b: Vec<u8>) -> Result<()> {
        match self {
            Fresh::One { out, .. } => out.put(at, &b).await,
            Fresh::Parts(l) => {
                l.0.write(at, b).await?;
                if l.0.fresh.borrow().bytes() > MUCH / 2 { l.0.store_fresh().await } else { Ok(()) }
            }
        }
    }

    pub async fn finish(self) -> Result<Local> {
        match self {
            Fresh::One { handle, out, size } => {
                out.close().await.map_err(|e| no_room(&e))?;
                let l = Local::of(handle).await?;
                if l.0.size != size {
                    bail!("the browser did not store all of it");
                }
                Ok(l)
            }
            Fresh::Parts(l) => {
                if let Err(e) = l.0.store_fresh().await {
                    l.remove().await;
                    return Err(e);
                }
                Ok(l)
            }
        }
    }

    /// Nothing is left of it.
    pub async fn stop(self) {
        match self {
            Fresh::One { handle, out, .. } => {
                let _ = out.abort().await;
                handle.drop_empty().await;
            }
            Fresh::Parts(l) => l.remove().await,
        }
    }
}

//! A VeraCrypt vault on a server that is open here. It can be read at any time.
//! To change something this takes the lock that the app uses too, for as long as
//! that takes: only one computer at a time writes in a vault.

use super::server::Server;
use super::sftp::{Files, Meta, OpenFile};
use crate::disk::Disk;
use crate::files::{Later, Source};
use crate::shared::server::{CONTAINERS, Record, new_id, path};
use crate::wait::{now, secs, sleep, within};
use anyhow::{Context, Result, bail};
use std::cell::Cell;
use std::rc::Rc;
use tokio::sync::Mutex;
use wasm_bindgen_futures::spawn_local;

/// How others see who has it open.
pub(super) const HERE: &str = "espcrypt.org";
/// How often it says that it is still there.
const BEAT: u32 = 20_000;
/// When that is longer ago, as in a tab that the browser put to sleep, it asks
/// again before it writes: somebody may have taken the lock. That is not
/// offered to anybody within twice this time.
const SURE: f64 = 45_000.0;
pub(super) const QUIET: i64 = 90;
/// The lock is given back when nothing was changed for so long.
const IDLE: u32 = 8_000;

/// Another computer has it open.
#[derive(Debug, thiserror::Error)]
#[error("this is still open on {pc}; close it there first")]
pub struct Busy {
    pub pc: String,
    /// When it was last heard from, in seconds since 1970.
    pub heard: i64,
    /// Not for so long that it can be taken over.
    pub silent: bool,
}

impl Busy {
    /// Who has it, from the line of the program on the server that says so.
    pub(super) fn read(r: &Record, id: &str, out: &str) -> Busy {
        let line = out.lines().find_map(|l| l.strip_prefix("lock ")).unwrap_or_default();
        let f: Vec<&str> = line.split_whitespace().collect();
        let pc = f.get(1).map(|l| r.open_label(id, l)).filter(|pc| !pc.is_empty()).unwrap_or_else(|| "another computer".into());
        let quiet = f.get(3).and_then(|q| q.parse::<i64>().ok()).unwrap_or_default();
        Busy { pc, heard: (now() / 1000.0) as i64 - quiet, silent: quiet > QUIET }
    }
}

pub fn busy(e: &anyhow::Error) -> Option<&Busy> {
    e.downcast_ref()
}

struct Hold {
    server: Rc<Server>,
    id: String,
    session: String,
    on: Cell<bool>,
    /// When the server last said that the lock is ours.
    heard: Cell<f64>,
}

impl Hold {
    async fn ask(&self, what: &str, more: &[&str]) -> Result<(u32, String)> {
        let args = [&[what, CONTAINERS, &self.id, &self.session], more].concat();
        within(secs(60), self.server.helper(&args)).await.context("the server does not answer")?
    }

    async fn take(&self, by_force: bool) -> Result<()> {
        let r = &self.server.record;
        let label = r.seal_label(&self.id, HERE);
        let mut how = if by_force { "take" } else { "new" };
        loop {
            let asked = now();
            let (code, out) = self.ask("acquire", &[&label, "-", how]).await?;
            match code {
                0 => {
                    self.heard.set(asked);
                    self.on.set(true);
                    return Ok(());
                }
                3 => {
                    let b = Busy::read(r, &self.id, &out);
                    // A tab like this one, that was closed in the middle of it.
                    if b.pc == HERE && b.silent && how == "new" {
                        how = "take";
                        continue;
                    }
                    return Err(b.into());
                }
                5 => bail!("this is no longer on the server"),
                _ => bail!("{}", wrong(&out)),
            }
        }
    }

    async fn beat(&self) -> Result<()> {
        let asked = now();
        let (code, out) = self.ask("beat", &[]).await?;
        match code {
            0 => self.heard.set(asked),
            4 => {
                self.on.set(false);
                return self.lost();
            }
            _ => bail!("{}", wrong(&out)),
        }
        Ok(())
    }

    fn lost(&self) -> Result<()> {
        bail!("another computer took this vault over")
    }

    /// Only goes on when nobody else can be writing.
    async fn sure(&self) -> Result<()> {
        if !self.on.get() {
            return self.lost();
        }
        if now() - self.heard.get() > SURE { self.beat().await } else { Ok(()) }
    }

    async fn release(&self) -> Result<()> {
        self.on.set(false);
        match self.ask("release", &[]).await? {
            (0, _) => Ok(()),
            (_, out) => bail!("{}", wrong(&out)),
        }
    }
}

pub(super) fn wrong(out: &str) -> String {
    out.lines().find_map(|l| l.strip_prefix("error ")).unwrap_or("the server did not say why").trim().into()
}

/// A file on a server, as it is there. After a lost connection it opens it
/// again to read on; what was being written then failed.
#[derive(Clone)]
pub struct OnServer(Rc<Inner>);

type Opened = Option<(Rc<Files>, Rc<OpenFile>)>;

struct Inner {
    server: Rc<Server>,
    path: String,
    about: Meta,
    reads: Mutex<Opened>,
    writes: Mutex<Opened>,
    hold: Option<Rc<Hold>>,
}

impl OnServer {
    pub async fn open(server: &Rc<Server>, p: &str) -> Result<OnServer> {
        OnServer::held(server, p, None).await
    }

    async fn held(server: &Rc<Server>, p: &str, hold: Option<Rc<Hold>>) -> Result<OnServer> {
        let files = server.files().await?;
        let file = Rc::new(files.open(p).await?);
        let about = file.stat().await?;
        if about.dir {
            bail!("this is a folder");
        }
        Ok(OnServer(Rc::new(Inner { server: server.clone(), path: p.into(), about, reads: Mutex::new(Some((files, file))), writes: Mutex::default(), hold })))
    }

    /// Lets go of what it writes with.
    async fn done(&self) -> Result<()> {
        match self.0.writes.lock().await.take() {
            Some((_, f)) => Rc::into_inner(f).context("something is still being written")?.close().await,
            None => Ok(()),
        }
    }
}

impl Inner {
    async fn file(&self, to_write: bool) -> Result<(Rc<Files>, Rc<OpenFile>)> {
        let mut at = if to_write { &self.writes } else { &self.reads }.lock().await;
        if let Some((files, f)) = at.as_ref().filter(|(files, _)| !files.gone()) {
            return Ok((files.clone(), f.clone()));
        }
        // What was written over a connection that is gone may be there or not.
        if at.take().is_some() && to_write {
            bail!("the connection to the server is gone");
        }
        let files = self.server.files().await?;
        let f = Rc::new(if to_write { files.open_to_write(&self.path).await? } else { files.open(&self.path).await? });
        *at = Some((files.clone(), f.clone()));
        Ok((files, f))
    }

    fn hold(&self) -> Result<&Hold> {
        self.hold.as_deref().context("this is only read here")
    }
}

impl Source for OnServer {
    fn name(&self) -> String {
        path::base(&self.0.path).into()
    }

    fn size(&self) -> u64 {
        self.0.about.size
    }

    fn modified(&self) -> i64 {
        self.0.about.modified
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (me, size) = (self.0.clone(), size.min(self.size().saturating_sub(from) as usize));
        Box::pin(async move {
            let (files, f) = me.file(false).await?;
            match f.read_at(from, size).await {
                Err(_) if files.gone() => me.file(false).await?.1.read_at(from, size).await,
                r => r,
            }
        })
    }

    fn write(&self, at: u64, data: Vec<u8>) -> Later<()> {
        let me = self.0.clone();
        Box::pin(async move {
            me.hold()?.sure().await?;
            me.file(true).await?.1.write_at(at, &data).await
        })
    }

    fn flush(&self) -> Later<()> {
        let me = self.0.clone();
        Box::pin(async move {
            me.hold()?.sure().await?;
            me.file(true).await?.1.sync().await
        })
    }
}

pub struct Live {
    pub disk: Rc<Disk>,
    raw: OnServer,
    hold: Rc<Hold>,
    /// Whether the disk is being changed; one at a time does that.
    busy: Mutex<bool>,
    /// Goes up with every change.
    turn: Cell<u32>,
}

impl Live {
    /// The disk of a vault, for who opens it.
    pub(super) async fn raw(server: &Rc<Server>, id: &str, p: &str) -> Result<OnServer> {
        let hold = Hold { server: server.clone(), id: id.into(), session: new_id() + &new_id(), on: Cell::new(false), heard: Cell::new(0.0) };
        OnServer::held(server, p, Some(Rc::new(hold))).await
    }

    pub(super) fn over(raw: OnServer, disk: Rc<Disk>) -> Result<Rc<Live>> {
        let hold = raw.0.hold.clone().context("this is only read here")?;
        Ok(Rc::new(Live { disk, raw, hold, busy: Mutex::default(), turn: Cell::new(0) }))
    }

    /// Whether something was changed that is not finished: closing the page now
    /// would leave the vault locked.
    pub fn working(&self) -> bool {
        self.hold.on.get()
    }

    /// Changes something in it. With take the lock of a computer that is not
    /// heard from is taken over.
    pub async fn change(self: &Rc<Self>, take: bool, what: impl Future<Output = Result<()>>) -> Result<()> {
        let mut on = self.busy.lock().await;
        self.turn.set(self.turn.get().wrapping_add(1));
        if !*on || !self.hold.on.get() {
            // Whatever is left of the time before.
            let _ = self.raw.done().await;
            self.hold.take(take).await?;
            *on = true;
            self.keep();
            if let Err(e) = self.disk.begin().await {
                self.let_go(&mut on).await;
                return Err(e);
            }
        }
        let r = what.await;
        if r.is_err() {
            // The next one begins with looking at what is there.
            self.let_go(&mut on).await;
        } else {
            self.later();
        }
        r
    }

    /// Says that it is still there, for as long as it has the lock.
    fn keep(self: &Rc<Self>) {
        let hold = Rc::downgrade(&self.hold);
        spawn_local(async move {
            loop {
                sleep(BEAT).await;
                let Some(h) = hold.upgrade().filter(|h| h.on.get()) else { return };
                let _ = h.beat().await;
            }
        });
    }

    fn later(self: &Rc<Self>) {
        let (me, turn) = (self.clone(), self.turn.get());
        spawn_local(async move {
            sleep(IDLE).await;
            let mut on = me.busy.lock().await;
            if *on && me.turn.get() == turn {
                me.let_go(&mut on).await;
            }
        });
    }

    async fn let_go(&self, on: &mut bool) {
        *on = false;
        if self.hold.on.get() {
            let _ = self.disk.end().await;
        }
        let _ = self.raw.done().await;
        if self.hold.on.get() && self.hold.release().await.is_err() {
            // The connection may be back in a moment. When it is not, others
            // see that nobody was heard from for long.
            let (hold, turn) = (self.hold.clone(), self.hold.heard.get());
            spawn_local(async move {
                for wait in [2_000, 10_000, 30_000] {
                    sleep(wait).await;
                    if hold.on.get() || hold.heard.get() != turn || hold.release().await.is_ok() {
                        return;
                    }
                }
            });
        }
    }

    /// Gives the lock back at once, when what is going on is done.
    pub async fn close(&self) {
        let mut on = self.busy.lock().await;
        if *on {
            self.let_go(&mut on).await;
        }
    }
}

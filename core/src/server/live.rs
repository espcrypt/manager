//! A VeraCrypt vault that stays on the server: every read and write goes to it
//! block by block through qemu-nbd over SSH, so nothing is downloaded or
//! uploaded as a whole. The data is encrypted by VeraCrypt on this computer;
//! the server only sees encrypted blocks.

use super::cache::{CARD, ReadCache, SERVER, Shape};
use super::card_disk::CardFile;
use super::containers::ContainerConfig;
use super::fail::{Common, Fail, is};
use super::keeper::Early;
use super::lease::{CONTAINERS, Lease, new_session};
use super::nbd::{Nbd, refused};
use super::record::Record;
use super::session::Later;
use super::ssh::{Stream, runtime, wait};
use super::traffic::{Counted, Moved};
use super::write_back::WriteBack;
use super::Servers;
use crate::proc::Ctx;
use crate::util;
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// The server saves this long after a write, or when so much is waiting for its
/// disk. Windows asks for a save a few times for every small file; a wait for
/// the disk of the server each time made those take for ever.
const SAVE_SOON: Duration = Duration::from_secs(1);
/// Half of what is kept, so that writing goes on while the server saves the
/// other half. A hard disk is slow at many small saves.
const SAVE_AHEAD: u64 = KEEP_MOST as u64 / 2;
/// No more than this is kept to send again; then the writes wait.
const KEEP_MOST: usize = 64 << 20;
/// The headers of a vault are this far apart.
const STEP: u64 = 64 << 10;
/// A laptop that slept or changed networks needs a while to get back.
const RETRY: Duration = Duration::from_secs(300);
/// Closing waits less long: the user is waiting for it.
const RETRY_CLOSING: Duration = Duration::from_secs(30);

/// Makes a connection to the disk service; true when there was one before.
pub type Redial = Box<dyn Fn(bool) -> Later<Result<Stream>> + Send + Sync>;
pub type Log = Arc<dyn Fn(&str, String) + Send + Sync>;

type Reach = Box<dyn Fn(bool) -> Later<Result<Far>> + Send + Sync>;

/// What has the disk: the disk service of a server, or an espvault with the file
/// on its SD card.
enum Far {
    Server(Nbd),
    Card(Arc<CardFile>),
}

impl Far {
    fn size(&self) -> u64 {
        match self {
            Far::Server(c) => c.size,
            Far::Card(c) => c.size,
        }
    }

    async fn read(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        match self {
            Far::Server(c) => c.read(at, len).await,
            Far::Card(c) => c.read(at, len).await,
        }
    }

    async fn write(&self, at: u64, data: &Arc<Vec<u8>>) -> Result<()> {
        match self {
            Far::Server(c) => c.write(at, data).await,
            Far::Card(c) => c.write(at, data.clone()).await,
        }
    }

    /// What the espvault answered is on its card already.
    async fn flush(&self) -> Result<()> {
        match self {
            Far::Server(c) => c.flush().await,
            Far::Card(_) => Ok(()),
        }
    }

    fn break_now(&self) {
        if let Far::Server(c) = self {
            c.break_now();
        }
    }

    async fn close(&self) {
        match self {
            Far::Server(c) => c.close().await,
            Far::Card(c) => c.free().await,
        }
    }
}

enum Ask {
    Read(u64, usize),
    Write(u64, Arc<Vec<u8>>),
    Save,
}

struct Kept {
    /// They count up.
    nr: u64,
    data: Arc<Vec<u8>>,
    at: u64,
    /// Writes of a later epoch build on this one.
    epoch: u64,
    /// The server answered.
    done: AtomicBool,
}

#[derive(Default)]
struct Loose {
    /// What the server may not have on its disk yet, oldest first. When it was
    /// gone, it gets these again: its power may have failed.
    list: Vec<Arc<Kept>>,
    last: u64,
    bytes: usize,
    /// What a save said, for the next flush.
    lost: Option<Common>,
}

impl Loose {
    /// Forgets the writes with these numbers, which count up.
    fn forget(&mut self, which: &[u64]) {
        self.list.retain(|k| which.binary_search(&k.nr).is_err());
        self.bytes = self.list.iter().map(|k| k.data.len()).sum();
    }
}

/// The connection to the disk, which comes back by itself.
struct Wire {
    name: String,
    reach: Reach,
    log: Log,
    moved: Arc<Moved>,
    link: tokio::sync::Mutex<Option<Arc<Far>>>,
    /// How many requests are on their way at most.
    depth: usize,
    /// Failed since the last request that worked.
    tries: AtomicU64,
    closed: AtomicBool,
    loose: Mutex<Loose>,
    /// Bytes the server has, but maybe not on its disk yet.
    unsaved: AtomicU64,
    /// A save is going to run soon.
    due: AtomicBool,
    /// Held while a save runs.
    saving: Arc<tokio::sync::Mutex<()>>,
    saves: AtomicU64,
    save_ms: AtomicU64,
    /// When closing began, in Unix seconds; 0 before that.
    closing: AtomicI64,
    /// How long closing keeps trying to reach the server, in milliseconds.
    patience: AtomicU64,
}

impl Wire {
    fn give_up(&self, start: Instant) -> bool {
        let since = self.closing.load(SeqCst);
        if since > 0 && (util::unix_now() - since) * 1000 > self.patience.load(SeqCst) as i64 {
            return true;
        }
        // Time spent asleep counts too, so also ask for a few real tries.
        self.tries.load(SeqCst) >= 8 && start.elapsed() > RETRY
    }

    async fn connect(&self, again: bool) -> Result<Arc<Far>> {
        let c = Arc::new((self.reach)(again).await?);
        if again {
            self.send_again(&c).await?;
            (self.log)("info", format!("[Server] {} is connected again", self.name));
        }
        Ok(c)
    }

    /// Sends every write that the server may not have saved, in order. Those
    /// that do not need each other go together: one by one, many small ones
    /// would take longer than the server gets for this.
    async fn send_again(&self, c: &Arc<Far>) -> Result<()> {
        let kept = self.loose.lock().list.clone();
        let (mut busy, mut together) = (JoinSet::<Result<()>>::new(), Vec::<Arc<Kept>>::new());
        for k in kept {
            let end = |k: &Kept| k.at + k.data.len() as u64;
            if together.iter().any(|o| o.epoch != k.epoch || (o.at < end(&k) && k.at < end(o))) {
                while let Some(r) = busy.join_next().await {
                    r??;
                }
                together.clear();
            }
            if busy.len() >= self.depth
                && let Some(r) = busy.join_next().await
            {
                r??;
            }
            let (c, one) = (c.clone(), k.clone());
            busy.spawn(async move { c.write(one.at, &one.data).await });
            together.push(k);
        }
        while let Some(r) = busy.join_next().await {
            r??;
        }
        Ok(())
    }

    /// Gives the connection to the disk, making it again when it is gone. One
    /// caller does that; the others wait for it.
    async fn client(&self, start: Instant) -> Result<Arc<Far>> {
        let mut link = self.link.lock().await;
        let mut pause = Duration::from_millis(250);
        loop {
            if self.closed.load(SeqCst) {
                return Err(Fail::Closed.into());
            }
            if let Some(c) = &*link {
                return Ok(c.clone());
            }
            let made = tokio::time::timeout(Duration::from_secs(20), self.connect(true)).await;
            match made.unwrap_or_else(|_| Err(Fail::Offline.into())) {
                Ok(c) => {
                    *link = Some(c.clone());
                    return Ok(c);
                }
                Err(e) => {
                    self.tries.fetch_add(1, SeqCst);
                    if is(&e, Fail::Lost) || self.give_up(start) {
                        return Err(e);
                    }
                }
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_secs(4));
        }
    }

    /// Runs one block request, reconnecting while the server is briefly gone.
    /// Block reads and writes are safe to repeat.
    async fn ask(&self, what: Ask) -> Result<Vec<u8>> {
        let start = Instant::now();
        loop {
            let c = self.client(start).await?;
            let r = match &what {
                Ask::Read(at, len) => c.read(*at, *len).await,
                Ask::Write(at, data) => c.write(*at, data).await.map(|()| vec![]),
                Ask::Save => c.flush().await.map(|()| vec![]),
            };
            let e = match r {
                Err(e) if refused(&e).is_none() => e,
                r => {
                    self.tries.store(0, SeqCst);
                    return r;
                }
            };
            let mut link = self.link.lock().await;
            let first = link.as_ref().is_some_and(|l| Arc::ptr_eq(l, &c));
            if first {
                c.break_now();
                *link = None;
                self.tries.fetch_add(1, SeqCst);
            }
            drop(link);
            if first {
                (self.log)("warn", format!("[Server] The connection to {} broke: {e:#}", self.name));
            }
            if self.give_up(start) {
                return Err(e);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn full(&self) -> bool {
        self.loose.lock().bytes >= KEEP_MOST
    }

    async fn send(self: Arc<Self>, data: Arc<Vec<u8>>, at: u64, epoch: u64) -> Result<()> {
        if self.full() {
            let _one = self.saving.lock().await;
            // The save that this waited for was enough for all who waited.
            if self.full() {
                let _ = self.save_now().await;
            }
        }
        let k = {
            let mut l = self.loose.lock();
            l.last += 1;
            let k = Arc::new(Kept { nr: l.last, data: data.clone(), at, epoch, done: AtomicBool::new(false) });
            l.bytes += data.len();
            l.list.push(k.clone());
            k
        };
        if let Err(e) = self.ask(Ask::Write(at, data.clone())).await {
            self.loose.lock().forget(&[k.nr]);
            return Err(e);
        }
        k.done.store(true, SeqCst);
        let n = data.len() as u64;
        if self.unsaved.fetch_add(n, SeqCst) + n >= SAVE_AHEAD
            && let Ok(one) = self.saving.clone().try_lock_owned()
        {
            let me = self.clone();
            runtime().spawn(async move {
                let _one = one;
                me.save_now().await
            });
        }
        if !self.due.swap(true, SeqCst) {
            runtime().spawn(async move {
                tokio::time::sleep(SAVE_SOON).await;
                self.due.store(false, SeqCst);
                self.save().await
            });
        }
        Ok(())
    }

    /// Makes the server put on its disk what it has got.
    async fn save(&self) -> Result<()> {
        let _one = self.saving.lock().await;
        self.save_now().await
    }

    async fn save_now(&self) -> Result<()> {
        let there: Vec<_> = self.loose.lock().list.iter().filter(|k| k.done.load(SeqCst)).map(|k| k.nr).collect();
        if there.is_empty() {
            return Ok(());
        }
        self.unsaved.store(0, SeqCst);
        let start = Instant::now();
        let r = self.ask(Ask::Save).await;
        self.saves.fetch_add(1, SeqCst);
        self.save_ms.fetch_add(start.elapsed().as_millis() as u64, SeqCst);
        let Err(e) = r else {
            self.loose.lock().forget(&there);
            return Ok(());
        };
        let bad = refused(&e).is_some();
        let e = Common::new(e);
        if bad {
            // The server tells only once that saving failed.
            let mut l = self.loose.lock();
            l.forget(&there);
            l.lost = Some(e.clone());
        }
        Err(e.into())
    }
}

pub struct LiveDisk {
    size: u64,
    wire: Arc<Wire>,
    writes: Arc<WriteBack>,
    reads: Arc<ReadCache>,
    /// Writes reach the list for the server and the cache in one order.
    order: Mutex<()>,
}

impl LiveDisk {
    /// Connects to the disk service of a vault. In order means that the server
    /// gets every write after the one before it, which is slow for many.
    pub fn open(ctx: &Ctx, name: &str, export: &str, size: i64, in_order: bool, dial: Redial, log: Log) -> Result<Arc<LiveDisk>> {
        let (moved, export): (Arc<Moved>, Arc<str>) = (Arc::default(), export.into());
        let count = moved.clone();
        let reach = move |again| -> Later<Result<Far>> {
            let (pipe, count, export) = (dial(again), count.clone(), export.clone());
            Box::pin(async move { Ok(Far::Server(Nbd::open(Box::new(Counted(pipe.await?, count)), &export).await?)) })
        };
        Self::start(ctx, name, size, in_order, SERVER, Box::new(reach), moved, log)
    }

    /// A vault on the SD card of an espvault, that this computer took.
    pub(super) fn on_card(ctx: &Ctx, name: &str, file: Arc<CardFile>, log: Log) -> Result<Arc<LiveDisk>> {
        let size = file.size as i64;
        let reach = move |again| -> Later<Result<Far>> {
            let file = file.clone();
            Box::pin(async move {
                if again {
                    file.still_mine().await?;
                }
                Ok(Far::Card(file))
            })
        };
        Self::start(ctx, name, size, false, CARD, Box::new(reach), Arc::default(), log)
    }

    #[allow(clippy::too_many_arguments)]
    fn start(ctx: &Ctx, name: &str, size: i64, in_order: bool, shape: Shape, reach: Reach, moved: Arc<Moved>, log: Log) -> Result<Arc<LiveDisk>> {
        let wire = Arc::new(Wire {
            name: name.into(),
            reach,
            log,
            moved,
            link: tokio::sync::Mutex::default(),
            depth: shape.depth,
            tries: AtomicU64::default(),
            closed: AtomicBool::default(),
            loose: Mutex::default(),
            unsaved: AtomicU64::default(),
            due: AtomicBool::default(),
            saving: Arc::default(),
            saves: AtomicU64::default(),
            save_ms: AtomicU64::default(),
            closing: AtomicI64::default(),
            patience: AtomicU64::new(RETRY_CLOSING.as_millis() as u64),
        });
        let c = wait(ctx, wire.connect(false))?;
        // The size is in the sealed settings; the server does not get to say it.
        let size = u64::try_from(size).ok().filter(|s| *s > 0 && c.size() >= *s);
        let size = size.ok_or_else(|| anyhow!("the vault file on the server is not complete"))?;
        *wire.link.blocking_lock() = Some(c);
        let w = wire.clone();
        let send = move |data, at, epoch| -> Later<Result<()>> { Box::pin(w.clone().send(data, at, epoch)) };
        let writes = WriteBack::new(Box::new(send), shape, in_order);
        let (w, q) = (wire.clone(), writes.clone());
        let fetch = move |at, len| -> Later<Result<Vec<u8>>> {
            let w = w.clone();
            Box::pin(async move { w.ask(Ask::Read(at, len)).await })
        };
        let reads = ReadCache::new(size, shape, Box::new(fetch), Box::new(move |at, len| q.waiting(at, len)));
        Ok(Arc::new(LiveDisk { size, wire, writes, reads, order: Mutex::new(()) }))
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Reads what every vault needs first while its key is still being made:
    /// the headers, and where a file system begins and ends.
    pub fn get_ready(&self) {
        let end = |n: u64| self.size.saturating_sub(n * STEP);
        let start = |i: u64| i * STEP;
        self.reads.expect(&[0, end(2), start(1), end(1), start(2), start(3), start(4), start(5), start(6), start(7), end(3)]);
    }

    pub fn moved(&self) -> &Moved {
        &self.wire.moved
    }

    /// How long closing may take when the server does not answer.
    pub fn be_patient(&self, d: Duration) {
        self.wire.patience.store(d.as_millis() as u64, SeqCst);
    }

    fn check(&self, at: u64, len: usize) -> Result<()> {
        if at.checked_add(len as u64).is_none_or(|end| end > self.size) {
            bail!("outside the vault");
        }
        Ok(())
    }

    pub fn read_at(&self, out: &mut [u8], at: u64) -> Result<()> {
        self.check(at, out.len())?;
        self.reads.read(out, at)
    }

    /// Returns before the server has the data; closing waits for it.
    pub fn write_at(&self, data: &[u8], at: u64) -> Result<()> {
        self.check(at, data.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let _order = self.order.lock();
        self.writes.write(data, at)?;
        self.reads.wrote(data, at);
        Ok(())
    }

    /// Keeps what is written after it behind what was written before it, and
    /// tells when saving went wrong. It does not wait: the server saves within
    /// about a second. Closing does wait.
    pub fn flush(&self) -> Result<()> {
        if let Some(e) = self.wire.loose.lock().lost.take() {
            return Err(e.into());
        }
        self.writes.barrier()
    }

    /// Waits until the server has every write, but maybe not on its disk yet.
    pub(super) fn arrive(&self) -> Result<()> {
        self.writes.flush()
    }

    /// Waits until everything is on the disk of the server.
    pub(super) fn finish(&self) -> Result<()> {
        let r = self.writes.flush().and_then(|()| runtime().block_on(self.wire.save()));
        // What the server could not save comes first: it tells that only once.
        let lost = self.wire.loose.lock().lost.take();
        lost.map_or(r, |e| Err(e.into()))
    }

    /// Saves every write on the server and disconnects.
    pub fn close(&self) -> Result<()> {
        let w = &self.wire;
        w.closing.store(util::unix_now(), SeqCst);
        self.writes.end();
        let r = self.finish();
        w.closed.store(true, SeqCst);
        runtime().block_on(async {
            if let Some(c) = w.link.lock().await.take() {
                c.close().await;
            }
        });
        let n = w.saves.load(SeqCst);
        if n > 0 {
            (w.log)("info", format!("[Server] {}: saved {n} times, {} ms each", w.name, w.save_ms.load(SeqCst) / n));
        }
        r
    }
}

/// A server vault that this computer holds, so nobody else opens it.
pub struct Grip {
    pub m: Arc<Servers>,
    pub r: Record,
    pub lease: Arc<Lease>,
    pub server: String,
    pub id: String,
    pub config: ContainerConfig,
    /// The server has the key of a keeper.
    pub kept: bool,
}

impl Servers {
    /// Takes a vault on the server. A keeper has a key of its own, with which
    /// it reaches this vault and nothing else. The settings are read when they
    /// are not known.
    pub(super) fn grab(&self, ctx: &Ctx, server: &str, id: &str, take: bool, config: Option<ContainerConfig>, early: Option<&Early>) -> Result<Arc<Grip>> {
        let (r, conn) = self.open(server)?;
        self.end_old_copy(ctx, &r, &conn, id)?;
        let config = config.map_or_else(|| self.container_settings(ctx, &r, &conn, id), Ok)?;
        let get = |session: &str| self.acquire_here(ctx, &r, &conn, CONTAINERS, id, session, "", take);
        let mut kept = false;
        let lease = match early {
            None => get(&new_session()),
            Some(k) => match self.acquire_here_for(ctx, &r, &conn, CONTAINERS, id, k.session(), &k.public, take, early) {
                // Its sign-in file cannot be written: this vault goes without a
                // keeper.
                Err(e) if format!("{e:#}").contains("session key") => get(k.session()),
                l => {
                    kept = true;
                    l
                }
            },
        };
        let m = self.me.upgrade().ok_or(Fail::Closed)?;
        Ok(Arc::new(Grip { m, r, lease: Arc::new(lease?), server: server.into(), id: id.into(), config, kept }))
    }
}

impl Grip {
    /// Gives the vault free on the server.
    pub fn free(&self, ctx: &Ctx) -> Result<()> {
        self.m.stop_lease(&self.r.id, &self.id);
        let r = self.lease.release(ctx);
        self.m.hooks.changed();
        r
    }

    /// Connects to the vault from this process.
    pub fn open(self: &Arc<Self>, ctx: &Ctx) -> Result<Arc<LiveDisk>> {
        let me = self.clone();
        let dial = move |_| -> Later<Result<Stream>> {
            let me = me.clone();
            Box::pin(async move {
                let ask = move || {
                    let ctx = Ctx::new().within(Duration::from_secs(20));
                    let (_, conn) = me.m.open(&me.server)?;
                    *me.lease.conn.lock() = conn.clone();
                    let disk = me.lease.serve(&ctx)?.into_iter().find(|d| d.name == "disk");
                    Ok::<_, anyhow::Error>((conn.client(&ctx)?, disk.context("the server did not open the vault")?))
                };
                let (client, disk) = tokio::task::spawn_blocking(ask).await??;
                client.socket(&disk.socket).await.map_err(|e| Fail::NoForward.with(format_args!(" ({e:#})")))
            })
        };
        let m = self.m.clone();
        let log = Arc::new(move |level: &str, text| m.log(level, text));
        let d = LiveDisk::open(ctx, &self.config.name, &self.lease.session, self.config.size, false, Box::new(dial), log)?;
        self.m.keep_lease(&self.r, &self.lease);
        self.m.hooks.changed();
        Ok(d)
    }
}

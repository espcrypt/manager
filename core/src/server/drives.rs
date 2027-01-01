//! Vaults of a server, opened on this computer: a drive whose blocks are read
//! and written on the server as they are used.

use super::between::How;
use super::containers::{ContainerConfig, ContainerView};
use super::fail::Fail;
use super::keeper::{Early, Headers, Stand, Watcher};
use super::lease::CONTAINERS;
use super::live::{Grip, LiveDisk};
use super::traffic::{Traffic, now_ms};
use super::{Servers, vault_meta};
use crate::drive::{self, Held};
use crate::proc::Ctx;
use crate::util;
use crate::vault::{self, CreateRequest, EXT, Home, Manager, PASSWORD_REQUIRED, Ready, Vault, is_live, live_path, still_mounted};
use crate::veracrypt::{Disk, Fresh};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::{Condvar, Mutex};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

const BUSY_WAIT: Duration = Duration::from_secs(20);
const CLOSE_WAIT: Duration = Duration::from_secs(45);
const READ_WAIT: Duration = Duration::from_secs(45);

/// What holds a live vault: this process, or a keeper.
enum Holder {
    /// Without a drive only its header is changed.
    Here { disk: Arc<LiveDisk>, held: Option<Arc<Held>> },
    Keeper(Arc<Watcher>),
}

/// A server vault that is open live on this computer.
pub(super) struct LiveVault {
    name: Mutex<String>,
    grip: Arc<Grip>,
    holder: Holder,
    /// Set once it is in the list; from then on a drive that is gone (ejected
    /// in Finder or Explorer) means the vault was closed.
    ready: AtomicBool,
    gone: AtomicUsize,
}

impl LiveVault {
    fn new(grip: Arc<Grip>, holder: Holder) -> Arc<LiveVault> {
        let name = Mutex::new(grip.config.name.clone());
        Arc::new(LiveVault { name, grip, holder, ready: AtomicBool::new(false), gone: AtomicUsize::new(0) })
    }

    /// Gives everything free. Tells what went wrong with saving.
    fn close(&self) -> Result<()> {
        let g = &self.grip;
        match &self.holder {
            Holder::Here { disk, held } => {
                let drive = held.as_ref().map_or(Ok(true), |h| h.close(true)).map(drop);
                disk.close().and(g.free(&Ctx::new())).and(drive)
            }
            Holder::Keeper(w) => {
                let closed = w.close();
                if closed.is_ok() {
                    g.m.unhold(&g.lease.session, true);
                    g.m.hooks.changed();
                } else {
                    // Perhaps this connection still works; if not, the lease is
                    // known as one that this computer left behind.
                    let _ = g.free(&Ctx::new());
                }
                closed
            }
        }
    }

    fn stand(&self) -> Stand {
        match &self.holder {
            Holder::Keeper(w) => w.stand(),
            Holder::Here { disk, .. } => {
                let ((read, written), c) = (disk.moved().both(), self.grip.lease.conn());
                Stand { read, written, ms: c.ms(), up: c.connected(), at: now_ms() }
            }
        }
    }
}

/// The live vaults of this process, by server and id.
#[derive(Default)]
pub(super) struct Live {
    now: Mutex<Now>,
    change: Condvar,
}

type Key = (String, String);

#[derive(Default)]
struct Now {
    open: HashMap<Key, Arc<LiveVault>>,
    /// Being worked on, so that two actions on one vault never cross.
    busy: HashSet<Key>,
    /// Closed here, but not yet free on the server.
    closing: HashSet<Key>,
}

fn key(server: &str, id: &str) -> Key {
    (server.into(), id.into())
}

/// Lets go of a vault when it is dropped.
struct Turn<'a>(&'a Live, Key);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.now.lock().busy.remove(&self.1);
        self.0.change.notify_all();
    }
}

impl Live {
    /// The session of a vault that is open.
    pub fn session(&self, server: &str, id: &str) -> Option<String> {
        self.get(&key(server, id)).map(|v| v.grip.lease.session.clone())
    }

    fn get(&self, k: &Key) -> Option<Arc<LiveVault>> {
        self.now.lock().open.get(k).cloned()
    }

    fn put(&self, k: Key, v: &Arc<LiveVault>) {
        self.now.lock().open.insert(k, v.clone());
    }

    fn all(&self) -> Vec<(Key, Arc<LiveVault>)> {
        self.now.lock().open.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    /// Waits until free says yes; late is said when that takes too long.
    fn wait(&self, ctx: &Ctx, most: Option<Duration>, late: Fail, mut free: impl FnMut(&mut Now) -> bool) -> Result<()> {
        let start = Instant::now();
        let mut now = self.now.lock();
        while !free(&mut now) {
            ctx.check()?;
            if most.is_some_and(|m| start.elapsed() > m) {
                return Err(late.into());
            }
            self.change.wait_for(&mut now, Duration::from_millis(100));
        }
        Ok(())
    }

    /// Waits until nothing else works on this vault.
    fn turn(&self, ctx: &Ctx, server: &str, id: &str, most: Option<Duration>) -> Result<Turn<'_>> {
        let k = key(server, id);
        self.wait(ctx, most, Fail::BusyVault, |n| n.busy.insert(k.clone()))?;
        Ok(Turn(self, k))
    }

    /// Waits until a vault that is being closed is given free.
    fn settled(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let k = key(server, id);
        self.wait(ctx, Some(CLOSE_WAIT), Fail::ClosingVault, |n| !n.closing.contains(&k))
    }
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveView {
    #[serde(flatten)]
    pub item: ContainerView,
    /// It belongs to the chosen espvault.
    pub own: bool,
    pub has_password: bool,
    /// See Vault::exposed.
    pub exposed: bool,
    pub keyfile_fid: String,
    pub mounted: bool,
    pub mount_point: String,
    pub vault_id: String,
}

pub struct Drives {
    pub servers: Arc<Servers>,
    pub vaults: Arc<Manager>,
    /// Opens live vaults in a process of their own (see keeper), for programs
    /// whose main function knows run_keeper.
    pub apart: bool,
}

impl Disk for LiveDisk {
    fn read_at(&self, b: &mut [u8], at: u64) -> Result<()> {
        LiveDisk::read_at(self, b, at)
    }

    fn write_at(&self, b: &[u8], at: u64) -> Result<()> {
        LiveDisk::write_at(self, b, at)
    }

    fn flush(&self) -> Result<()> {
        LiveDisk::flush(self)
    }
}

/// Only the headers of a vault, to see what opens it.
struct Heads(Vec<(u64, Vec<u8>)>);

impl Heads {
    fn of(all: Vec<(u64, Vec<u8>)>) -> Result<(u64, Box<dyn Disk>)> {
        // The copies are as far from the end as the first ones from the begin.
        let end = all.iter().map(|h| h.0).max().unwrap_or_default();
        let size = end + all.iter().map(|h| h.0).filter(|at| *at > 0).min().unwrap_or_default();
        Ok((size, Box::new(Heads(all))))
    }
}

impl Disk for Heads {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()> {
        let head = self.0.iter().find(|h| h.0 == at).and_then(|h| h.1.get(..buf.len()));
        buf.copy_from_slice(head.context("only the headers were read")?);
        Ok(())
    }

    fn write_at(&self, _: &[u8], _: u64) -> Result<()> {
        bail!("only the headers were read")
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

impl Drives {
    fn live(&self) -> &Live {
        &self.servers.live
    }

    fn log(&self, level: &str, text: String) {
        self.servers.log(level, format!("[Server] {text}"));
    }

    fn notice(&self, title: String, body: &str) {
        self.servers.hooks.notice(&title, body);
    }

    fn step(&self, text: &str) {
        self.servers.hooks.progress(text, 0, 0);
    }

    fn soon(&self, ctx: &Ctx, server: &str, id: &str) -> Result<Turn<'_>> {
        self.live().turn(ctx, server, id, Some(BUSY_WAIT))
    }

    /// The entries of this server vault in the list of this computer.
    fn entries(&self, server: &str, id: &str) -> Vec<Vault> {
        self.vaults.registry().into_iter().filter(|v| v.server == server && v.server_item == id).collect()
    }

    /// Those of them that are open. It does not ask the espvault anything.
    fn here(&self, server: &str, id: &str) -> Vec<Vault> {
        self.entries(server, id).into_iter().filter(still_mounted).collect()
    }

    fn forget(&self, server: &str, id: &str) {
        for v in self.entries(server, id) {
            let _ = self.vaults.forget(&v.id);
        }
    }

    pub fn list(&self, ctx: &Ctx, server: &str) -> Result<Vec<DriveView>> {
        let list = self.servers.containers(ctx, server)?;
        let local = if list.is_empty() { vec![] } else { self.vaults.list() };
        let own = self.vaults.of_chosen();
        let view = |item: ContainerView| {
            let meta = vault_meta(&item.meta).unwrap_or_default();
            let mut mine = local.iter().filter(|l| l.server == item.server && l.server_item == item.id);
            let l = mine.clone().find(|l| l.mounted).or_else(|| mine.next_back());
            DriveView {
                own: own(&meta),
                has_password: meta.has_password,
                exposed: meta.exposed,
                keyfile_fid: meta.keyfile_fid,
                mounted: l.is_some_and(|l| l.mounted),
                mount_point: l.map(|l| l.mount_point.clone()).unwrap_or_default(),
                vault_id: l.map(|l| l.id.clone()).unwrap_or_default(),
                item,
            }
        };
        Ok(list.into_iter().map(view).collect())
    }

    /// Reads what a vault needs to open.
    fn meta(&self, ctx: &Ctx, server: &str, id: &str) -> Result<Vault> {
        Ok(self.look(ctx, server, id)?.0)
    }

    fn look(&self, ctx: &Ctx, server: &str, id: &str) -> Result<(Vault, ContainerConfig)> {
        let short = ctx.within(READ_WAIT);
        let (m, c, s, i) = (self.servers.clone(), short.clone(), server.to_string(), id.to_string());
        let (tell, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(m.container_config(&c, &s, &i)));
        let c = loop {
            match answer.recv_timeout(Duration::from_millis(100)) {
                Err(_) if short.done() => {
                    ctx.check()?;
                    return Err(Fail::SlowServer.into());
                }
                Err(_) => {}
                Ok(c) => break c?,
            }
        };
        let v = vault_meta(&c.meta).ok_or_else(|| anyhow!("the settings of this vault are damaged"))?;
        Ok((Vault { name: c.name.clone(), server: server.into(), server_item: id.into(), ..v }, c))
    }

    // Opening.

    pub fn open(&self, ctx: &Ctx, server: &str, id: &str, take: bool, password: &str) -> Result<vault::View> {
        let _turn = self.soon(ctx, server, id)?;
        self.live().settled(ctx, server, id)?;
        if let Some(have) = self.here(server, id).first() {
            return self.vaults.get(&have.id);
        }
        self.step("Asking the server for the vault…");
        self.open_now(ctx, server, id, take, password)
    }

    fn open_now(&self, ctx: &Ctx, server: &str, id: &str, take: bool, password: &str) -> Result<vault::View> {
        self.servers.end_old(ctx, server, id)?;
        // What needs no lease goes on while this asks for the rest: a keeper
        // starts and goes to the server, and the headers for the key come here.
        let early = self.apart.then(|| {
            let (m, s, i, short) = (self.servers.clone(), server.to_string(), id.to_string(), ctx.within(READ_WAIT));
            (self.servers.early(server, id), std::thread::spawn(move || m.headers(&short, &s, &i)))
        });
        let (mut v, mut config) = self.look(ctx, server, id)?;
        self.vaults.ready(&v)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        let noted = v.clone();
        v = self.vaults.settle(&v, password, || Heads::of(self.servers.headers(ctx, server, id)?))?;
        if v.next_keyfile_id != 0 {
            // A new keyfile that was cut off: finish it first.
            self.rekey(ctx, &v, server, id, password, 0, take)?;
            (v, config) = self.look(ctx, server, id)?;
        }
        let first = !v.format.is_empty();
        let (open, ready) = self.start(ctx, &v, config, server, id, take, password, early)?;
        // Entries of an earlier time that this vault was open are of no use now.
        self.forget(server, id);
        let listed = self.vaults.adopt(Vault { path: live_path(server, id), ..v.clone() }).and_then(|e| self.vaults.opened(&e.id, &ready));
        let view = listed.inspect_err(|_| {
            self.close_live(server, id, false);
            self.forget(server, id);
        })?;
        open.ready.store(true, SeqCst);
        if first || ready.bare {
            let v = Vault { format: String::new(), exposed: noted.exposed || ready.bare, ..noted };
            if let Err(e) = self.servers.save_meta(ctx, server, id, serde_json::to_value(v.portable())?) {
                // It has one now, and that is seen the next time as well.
                self.log("warn", format!("Noting how {} was opened: {e:#}", v.name));
            }
        }
        Ok(view)
    }

    /// Opens a server vault as a drive, without the list.
    #[allow(clippy::too_many_arguments)]
    fn start(&self, ctx: &Ctx, v: &Vault, config: ContainerConfig, server: &str, id: &str, take: bool, password: &str, early: Option<(Result<Early>, Headers)>) -> Result<(Arc<LiveVault>, Ready)> {
        let k = key(server, id);
        let keys = self.vaults.key(v, password, false)?;
        self.step(&format!("Connecting {} live on the server…", v.name));
        let alone = |e: anyhow::Error| {
            let text = "opens without a process of its own, so do not stop espcrypt by force while it is open";
            self.log("warn", format!("{} {text}: {e:#}", v.name));
        };
        let early = early.and_then(|(early, headers)| {
            let early = early.map_err(alone).ok()?;
            early.open(&self.servers, &config, &keys);
            // A drive without a file system opens without reading anything, so
            // that one waits for the vault itself.
            if v.format != "none" {
                early.headers(headers);
            }
            Some(early)
        });
        let g = self.servers.grab(ctx, server, id, take, Some(config), early.as_ref())?;
        if let Some(early) = early.filter(|_| g.kept) {
            match g.keep(ctx, early) {
                Ok((w, ready)) => {
                    let open = LiveVault::new(g, Holder::Keeper(w.clone()));
                    self.live().put(k.clone(), &open);
                    self.servers.hooks.changed();
                    self.watch_keeper(k, &open, w);
                    return Ok((open, ready));
                }
                Err((false, e)) => {
                    let _ = g.free(&Ctx::new());
                    return Err(self.vaults.explain(v, e));
                }
                Err((true, e)) => alone(e),
            }
        }
        let disk = g.open(ctx).inspect_err(|_| drop(g.free(&Ctx::new())))?;
        let m = self.servers.clone();
        let log = Arc::new(move |text| m.log("warn", format!("[Server] {text}")));
        match keys.open(ctx, disk.clone(), disk.size(), &live_path(server, id), log) {
            Ok((held, ready)) => {
                let open = LiveVault::new(g, Holder::Here { disk, held: Some(held) });
                self.live().put(k, &open);
                Ok((open, ready))
            }
            Err(e) => {
                let _ = disk.close();
                let _ = g.free(&Ctx::new());
                Err(self.vaults.explain(v, e))
            }
        }
    }

    /// Takes a vault away whose keeper was ended by something else.
    fn watch_keeper(&self, k: Key, open: &Arc<LiveVault>, w: Arc<Watcher>) {
        let d = Drives { servers: self.servers.clone(), vaults: self.vaults.clone(), apart: self.apart };
        let open = open.clone();
        std::thread::spawn(move || {
            w.wait_gone();
            if w.ended.load(SeqCst) {
                return;
            }
            let ctx = Ctx::new();
            let (server, id) = (&k.0, &k.1);
            let Ok(_turn) = d.live().turn(&ctx, server, id, None) else { return };
            let mut now = d.live().now.lock();
            if !now.open.get(&k).is_some_and(|o| Arc::ptr_eq(o, &open)) {
                return;
            }
            now.open.remove(&k);
            drop(now);
            w.drop_it();
            let name = open.name.lock().clone();
            d.log("error", format!("The process that holds {name} was stopped, so its drive is taken away"));
            drive::clean_up();
            let _ = open.grip.free(&ctx);
            d.forget(server, id);
            d.notice(format!("{name} was closed"), "Something stopped the part of espcrypt that holds it. Open it again to go on.");
            d.servers.hooks.changed();
        });
    }

    // Closing.

    /// Locks a server vault that is open on this computer.
    pub fn close(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<()> {
        let _turn = self.soon(ctx, server, id)?;
        self.close_now(ctx, server, id, force)?;
        for v in self.entries(server, id).iter().filter(|v| is_live(&v.path)) {
            let _ = self.vaults.forget(&v.id);
        }
        Ok(())
    }

    /// Locks this vault when it is open here and gives it free on the server.
    fn close_now(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<()> {
        for v in self.here(server, id) {
            self.vaults.lock(ctx, &v.id, force)?;
        }
        self.live().settled(ctx, server, id)?;
        self.close_live(server, id, false);
        Ok(())
    }

    /// Disconnects a live vault; false when it was not open live. tell says it
    /// to the user as well.
    fn close_live(&self, server: &str, id: &str, tell: bool) -> bool {
        let k = key(server, id);
        let mut now = self.live().now.lock();
        let Some(open) = now.open.remove(&k) else { return false };
        now.closing.insert(k.clone());
        drop(now);
        let closed = open.close();
        let name = open.name.lock().clone();
        match closed {
            Err(e) => {
                self.log("warn", format!("Closing {name} on the server: {e:#}"));
                self.notice(format!("{name} may not be fully saved"), &format!("The server did not confirm the last changes: {e:#}"));
            }
            Ok(()) => {
                self.log("info", format!("{name} is locked; everything is saved on the server"));
                if tell {
                    self.notice(format!("{name} is locked"), "Everything is saved on the server.");
                }
            }
        }
        self.live().now.lock().closing.remove(&k);
        self.live().change.notify_all();
        true
    }

    /// Whether a server vault is open on this computer.
    pub fn any_live(&self) -> bool {
        !self.live().now.lock().open.is_empty()
    }

    /// Closes every live vault, for when espcrypt quits. An empty server means
    /// all servers.
    pub fn close_all(&self, ctx: &Ctx, server: &str) {
        for ((s, id), _) in self.live().all().iter().filter(|(k, _)| server.is_empty() || k.0 == server) {
            if let Err(e) = self.close_now(ctx, s, id, true) {
                self.log("warn", format!("A server vault did not lock: {e:#}"));
                self.close_live(s, id, false);
            }
            self.forget(s, id);
        }
    }

    /// Gives a vault free on the server when its drive was ejected outside
    /// espcrypt. Returns when ctx ends.
    pub fn watch(&self, ctx: &Ctx) {
        while ctx.sleep(Duration::from_secs(3)) {
            let all = self.live().all();
            if all.is_empty() {
                continue;
            }
            for ((server, id), open) in all.iter().filter(|(_, o)| o.ready.load(SeqCst)) {
                if self.entries(server, id).iter().any(still_mounted) {
                    open.gone.store(0, SeqCst);
                } else if open.gone.fetch_add(1, SeqCst) >= 1 {
                    self.ejected(ctx, server, id, open);
                }
            }
        }
    }

    fn ejected(&self, ctx: &Ctx, server: &str, id: &str, open: &Arc<LiveVault>) {
        let Ok(_turn) = self.live().turn(ctx, server, id, None) else { return };
        // It may have been closed, or opened again, while this waited.
        let same = self.live().get(&key(server, id)).is_some_and(|o| Arc::ptr_eq(&o, open));
        if !same || self.entries(server, id).iter().any(still_mounted) {
            return;
        }
        let name = open.name.lock().clone();
        self.log("info", format!("The drive of {name} was ejected; giving it free on the server"));
        self.close_live(server, id, true);
        self.forget(server, id);
        self.servers.hooks.changed();
    }

    /// Runs after a vault of the list was locked.
    pub fn after_lock(&self, ctx: &Ctx, v: &Vault) {
        if v.server.is_empty() {
            return;
        }
        if self.close_live(&v.server, &v.server_item, false) || is_live(&v.path) {
            return self.forget(&v.server, &v.server_item);
        }
        let _ = self.check_in(ctx, &v.server, &v.server_item, &v.name, &v.path);
    }

    /// Removes what a crashed espcrypt left behind on this computer: drives of
    /// server vaults whose disk is gone, and their entries in the list.
    pub fn clean_stale(&self, ctx: &Ctx) {
        // Vaults that were open when espcrypt was stopped by force are being
        // closed by their keepers right now.
        let m = &self.servers;
        for f in util::files_like(&m.held_file(""), "", "") {
            m.wait_closed(ctx, &f.file_name().unwrap_or_default().to_string_lossy(), Duration::from_secs(180));
        }
        m.last_time();
        drive::clean_up();
        for v in self.vaults.registry() {
            // Another espcrypt (the command line) can have it open now.
            let here = || self.live().get(&key(&v.server, &v.server_item)).is_some();
            if !v.server.is_empty() && is_live(&v.path) && !here() && !still_mounted(&v) {
                let _ = self.vaults.forget(&v.id);
            }
        }
    }

    // Working copies of older versions.

    fn check_in(&self, ctx: &Ctx, server: &str, id: &str, name: &str, file: &str) -> Result<()> {
        let text = format!("Sending the changes of {name} to the server…");
        let hooks = &self.servers.hooks;
        let copied = match self.servers.check_in(ctx, server, id, &|done, total| hooks.progress(&text, done, total)) {
            Ok(c) => c,
            Err(e) => {
                self.log("warn", format!("The changes of {name} stay on this computer until the server answers: {e:#}"));
                let body = "Your changes are kept, still encrypted, on this computer. espcrypt sends them as soon as the server answers.";
                self.notice(format!("{name} is not on the server yet"), body);
                hooks.waits(server);
                return Err(e);
            }
        };
        if let Some(v) = self.vaults.find_by_path(file) {
            let _ = self.vaults.forget(&v.id);
        }
        if let Some(copy) = copied {
            self.notice(format!("{name} was changed on two computers"), &format!("Your version is on the server as “{copy}”."));
        }
        Ok(())
    }

    /// Sends the working copies back that are still here.
    pub fn recover(&self, ctx: &Ctx, server: &str) -> Result<()> {
        let mut out = Ok(());
        for p in self.servers.pending_containers(server) {
            let known = self.vaults.find_by_path(&p.file).and_then(|v| self.vaults.get(&v.id).ok());
            if known.is_some_and(|v| v.mounted) {
                if let Err(e) = self.servers.check_out(ctx, server, &p.id, false, &|_, _| {}) {
                    self.log("warn", format!("{} is open here, but its lock on the server is gone: {e:#}", p.name));
                }
                continue;
            }
            if let Err(e) = self.check_in(ctx, server, &p.id, &p.name, &p.file) {
                out = Err(e);
            }
        }
        out
    }

    // Moving.

    fn put(&self, ctx: &Ctx, v: &Vault, server: &str) -> Result<String> {
        vault::not_on_card(v)?;
        let c = ContainerConfig { name: v.name.clone(), meta: serde_json::to_value(v.portable())?, ..Default::default() };
        let text = format!("Copying {} to the server…", v.name);
        self.servers.add_container(ctx, server, &v.path, c, &|done, total| self.servers.hooks.progress(&text, done, total))
    }

    pub fn move_to_server(&self, ctx: &Ctx, id: &str, server: &str, keep_old: bool) -> Result<String> {
        let v = self.vaults.get(id)?;
        if !v.server.is_empty() {
            bail!("this vault is on a server already");
        }
        if v.mounted {
            self.vaults.lock(ctx, id, false)?;
        }
        let item = self.put(ctx, &v, server)?;
        if !keep_old {
            vault::remove_files(Path::new(&v.path)).context("the vault is on the server now, but its old file could not be deleted")?;
            self.vaults.forget(id)?;
        }
        Ok(item)
    }

    pub fn create(&self, ctx: &Ctx, server: &str, r: CreateRequest) -> Result<String> {
        self.servers.open(server)?;
        crate::util::private_folder(self.servers.work_dir())?;
        let dir = tempfile::Builder::new().prefix("new-").tempdir_in(self.servers.work_dir())?;
        let path = dir.path().join(vault::safe_name(&r.name) + EXT).to_string_lossy().into_owned();
        let v = self.vaults.create(ctx, CreateRequest { path, passing: true, ..r })?;
        let item = self.put(ctx, &v, server).inspect_err(|_| {
            let left = self.vaults.destroy(&Ctx::new(), &v.id).unwrap_or_else(|e| Some(format!("{e:#}")));
            if let Some(left) = left {
                self.log("warn", format!("The unfinished vault could not be removed completely: {left}"));
            }
        })?;
        self.vaults.forget(&v.id)?;
        Ok(item)
    }

    pub fn move_to_computer(&self, ctx: &Ctx, server: &str, id: &str, file: &str, keep_old: bool) -> Result<vault::View> {
        let v = self.meta(ctx, server, id)?;
        let file = PathBuf::from(if file.is_empty() { vault::default_path(&v.name) } else { file.into() });
        if file.exists() {
            bail!("{} already exists", file.file_name().unwrap_or_default().to_string_lossy());
        }
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let _turn = self.soon(ctx, server, id)?;
        self.close_now(ctx, server, id, false)?;
        let text = format!("Copying {} to this computer…", v.name);
        let (work, _) = self.servers.check_out(ctx, server, id, false, &|done, total| self.servers.hooks.progress(&text, done, total))?;
        // It is still on the server, so the file can go as its folder is made.
        let passing = file.with_added_extension("espcrypt-new");
        move_file(&work, &passing).and(self.servers.free_container(&Ctx::new(), server, id))?;
        let text = format!("Writing {} on this computer…", v.name);
        let size = std::fs::metadata(&passing)?.len() as i64;
        let made = if vault::is_vault_name(&file) {
            vault::cut(ctx, &passing, &file.to_string_lossy(), |done| self.servers.hooks.progress(&text, done as i64, size))
        } else {
            Ok(std::fs::rename(&passing, &file)?)
        };
        made.inspect_err(|_| drop(std::fs::remove_file(&passing)))?;
        let v = Vault { path: file.to_string_lossy().into(), server: String::new(), server_item: String::new(), ..v };
        let v = self.vaults.adopt(v)?;
        if !keep_old {
            let gone = self.servers.drop_container(ctx, server, id, false);
            gone.context("the vault is on this computer now, but the server still has the old one")?;
        }
        self.vaults.get(&v.id)
    }

    /// Copies or moves a vault to another server, which locks it first when it
    /// is open here. Gives its id and its name there.
    pub fn to_other(&self, ctx: &Ctx, server: &str, id: &str, to: &str, how: How) -> Result<(String, String)> {
        let _turn = self.soon(ctx, server, id)?;
        self.close_now(ctx, server, id, false)?;
        let made = self.servers.copy_across(ctx, CONTAINERS, server, id, to, how, &|_, _, _, _| Ok(()))?;
        if how == How::Move {
            self.forget(server, id);
        }
        Ok(made)
    }

    /// Removes a vault from the server, also when it is open here. force goes on
    /// when a program still uses it, or when another computer has it open.
    /// Gives what was left behind.
    pub fn delete(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<Option<String>> {
        let _turn = self.soon(ctx, server, id)?;
        let v = self.meta(ctx, server, id);
        self.close_now(ctx, server, id, force)?;
        self.servers.drop_container(ctx, server, id, force)?;
        self.forget(server, id);
        Ok(match v {
            Ok(v) => self.vaults.drop_keyfile(&v),
            Err(_) => Some("its keyfile stays on your espvault".into()),
        })
    }

    /// Changes the name of a server vault, also while it is open here.
    pub fn rename(&self, ctx: &Ctx, server: &str, id: &str, name: &str) -> Result<()> {
        let _turn = self.soon(ctx, server, id)?;
        self.live().settled(ctx, server, id)?;
        self.servers.rename_container(ctx, server, id, name)?;
        let name = name.trim();
        if let Some(open) = self.live().get(&key(server, id)) {
            *open.name.lock() = name.into();
        }
        for v in self.entries(server, id) {
            let _ = self.vaults.rename(&v.id, name);
        }
        Ok(())
    }

    // Passwords and keyfiles.

    /// Changes the password of a server vault. An open vault is locked first
    /// and opened again afterwards.
    pub fn change_password(&self, ctx: &Ctx, server: &str, id: &str, old: &str, new: &str) -> Result<()> {
        let _turn = self.soon(ctx, server, id)?;
        let (v, was_open) = self.lock_for(ctx, server, id)?;
        let r = self.vaults.change_header(&v, &self.home(ctx, server, id, false)?, old, new);
        let password = if r.is_ok() { new } else { old };
        let r = r.and_then(|()| {
            let v = Vault { has_password: !new.is_empty(), ..v };
            self.servers.save_meta(ctx, server, id, serde_json::to_value(v.portable())?)
        });
        self.close_live(server, id, false);
        if was_open {
            let again = self.open_now(ctx, server, id, false, password);
            return r.and(again.map(drop));
        }
        r
    }

    /// Locks a server vault to change its header; also tells whether to open it
    /// again afterwards.
    fn lock_for(&self, ctx: &Ctx, server: &str, id: &str) -> Result<(Vault, bool)> {
        let was_open = !self.here(server, id).is_empty();
        self.close_now(ctx, server, id, false)?;
        Ok((self.meta(ctx, server, id)?, was_open))
    }

    /// Takes a locked server vault, without connecting it as a drive. Give it
    /// free with close_live.
    fn home(&self, ctx: &Ctx, server: &str, id: &str, take: bool) -> Result<Home<'_>> {
        let g = self.servers.grab(ctx, server, id, take, None, None)?;
        let disk = g.open(ctx).inspect_err(|_| drop(g.free(&Ctx::new())))?;
        let (size, there) = (disk.size(), disk.clone());
        self.live().put(key(server, id), &LiveVault::new(g, Holder::Here { disk, held: None }));
        let (ctx, server, id) = (ctx.clone(), server.to_string(), id.to_string());
        let save = move |v: &Vault| self.servers.save_meta(&ctx, &server, &id, serde_json::to_value(v.portable())?);
        Ok(Home { disk: there, size, save: Box::new(save) })
    }

    /// Gives a server vault a new keyfile. Only the header on the server is
    /// written again. Gives what was left behind.
    pub fn new_keyfile(&self, ctx: &Ctx, server: &str, id: &str, password: &str, size: usize) -> Result<Option<String>> {
        let _turn = self.soon(ctx, server, id)?;
        let v = self.meta(ctx, server, id)?;
        self.vaults.ready(&v)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        let (v, was_open) = self.lock_for(ctx, server, id)?;
        let left = self.rekey(ctx, &v, server, id, password, size, false);
        if was_open {
            let again = self.open_now(ctx, server, id, false, password);
            if left.is_ok() {
                again.context("the vault has its new keyfile, but did not open again")?;
            }
        }
        left
    }

    /// Gives a server vault another key for its data. All of it is written again.
    pub fn renew(&self, ctx: &Ctx, server: &str, id: &str, password: &str) -> Result<()> {
        let _turn = self.soon(ctx, server, id)?;
        let v = self.meta(ctx, server, id)?;
        self.vaults.ready(&v)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        let (v, was_open) = self.lock_for(ctx, server, id)?;
        let work = || {
            let here = self.vaults.settle(&v, password, || Heads::of(self.servers.headers(ctx, server, id)?))?;
            let s = self.vaults.secret(&here, password)?;
            self.servers.renew_container(ctx, server, id, &s, &|disk, size| Fresh::new(disk, size, &s, &v.hash, &v.encryption))?;
            self.log("info", format!("{} has a new key", v.name));
            let v = Vault { exposed: false, ..v.clone() };
            self.servers.save_meta(ctx, server, id, serde_json::to_value(v.portable())?).context("the vault is safe now, but that could not be noted")
        };
        let done = work();
        if was_open {
            let again = self.open_now(&Ctx::new(), server, id, false, password);
            return done.and(again.map(drop).map_err(|e| e.context("the vault is safe now, but did not open again")));
        }
        done
    }

    #[allow(clippy::too_many_arguments)]
    fn rekey(&self, ctx: &Ctx, v: &Vault, server: &str, id: &str, password: &str, size: usize, take: bool) -> Result<Option<String>> {
        let home = self.home(ctx, server, id, take)?;
        let r = self.vaults.rekey(v, &home, password, size);
        drop(home);
        self.close_live(server, id, false);
        r.map(|(_, left)| left)
    }

    /// Why the keyfile of v must stay: another vault on a server uses it, or a
    /// server does not say.
    pub fn uses_keyfile(&self, v: &Vault) -> Option<String> {
        let Ok(list) = self.servers.list() else {
            return Some("because your servers could not be checked for a copy of this vault".into());
        };
        for s in list {
            let Ok(all) = self.servers.containers(&Ctx::new().within(Duration::from_secs(15)), &s.id) else {
                return Some(format!("because {} does not answer and may have a copy of this vault", s.name));
            };
            let other = |c: &&ContainerView| (c.server != v.server || c.id != v.server_item) && vault_meta(&c.meta).is_some_and(|o| o.same_keyfile(v));
            if let Some(c) = all.iter().find(other) {
                return Some(format!("because {:?} on {} uses it too", c.name, s.name));
            }
        }
        None
    }

    /// What every live vault moved so far.
    pub fn traffic(&self) -> Vec<Traffic> {
        let one = |((server, id), v): (Key, Arc<LiveVault>)| {
            let s = v.stand();
            Traffic { kind: "vault".into(), server, id, read: s.read, written: s.written, ms: s.ms, up: s.up, at: s.at }
        };
        self.live().all().into_iter().map(one).collect()
    }
}

fn move_file(from: &Path, to: &Path) -> Result<()> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // To another disk: under a name of its own until it is complete.
    let part = to.with_extension("part");
    let copy = || {
        std::io::copy(&mut std::fs::File::open(from)?, &mut std::fs::File::create_new(&part)?)?;
        std::fs::File::options().write(true).open(&part)?.sync_all()?;
        std::fs::rename(&part, to)
    };
    copy().inspect_err(|_| drop(std::fs::remove_file(&part)))?;
    Ok(())
}

//! Vaults of a server, opened on this computer: VeraCrypt mounts a disk whose
//! blocks are read and written on the server as they are used.

use super::attach::{self, Attached, PREFIX, attach};
use super::containers::{ContainerConfig, ContainerView};
use super::fail::Fail;
use super::keeper::{Stand, Watcher};
use super::lease::process_alive;
use super::live::{Grip, LiveDisk};
use super::traffic::{Traffic, now_ms};
use super::{Servers, vault_meta};
use crate::proc::Ctx;
use crate::util;
use crate::vault::{self, CreateRequest, EXT, Home, Manager, PASSWORD_REQUIRED, Vault, still_mounted};
use crate::veracrypt::{Disk, bad_header};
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
    Here { disk: Arc<LiveDisk>, detach: Mutex<Option<Attached>> },
    Keeper(Arc<Watcher>),
}

/// A server vault that is open live on this computer.
pub(super) struct LiveVault {
    name: Mutex<String>,
    device: String,
    grip: Arc<Grip>,
    holder: Holder,
    /// Set once it is mounted; from then on a mount that is gone (ejected in
    /// Finder or Explorer) means the vault was closed.
    ready: AtomicBool,
    gone: AtomicUsize,
}

impl LiveVault {
    fn new(grip: Arc<Grip>, device: String, holder: Holder) -> Arc<LiveVault> {
        let name = Mutex::new(grip.config.name.clone());
        Arc::new(LiveVault { name, device, grip, holder, ready: AtomicBool::new(false), gone: AtomicUsize::new(0) })
    }

    fn mounted(&self, drive: &str) {
        match &self.holder {
            Holder::Here { .. } => attach::mounted(&self.device, drive),
            Holder::Keeper(w) => w.mounted(drive),
        }
        self.ready.store(true, SeqCst);
    }

    /// Gives everything free. Tells what went wrong with the disk, and with
    /// saving.
    fn close(&self) -> (Result<()>, Result<()>) {
        let g = &self.grip;
        match &self.holder {
            Holder::Here { disk, detach } => {
                let detached = detach.lock().take().map_or(Ok(()), |a| (a.detach)());
                let closed = disk.close();
                (detached, closed.and(g.free(&Ctx::new())))
            }
            Holder::Keeper(w) => {
                let (detached, closed) = w.close();
                if closed.is_ok() {
                    g.m.unhold(&g.lease.session, true);
                    g.m.hooks.changed();
                } else {
                    // Perhaps this connection still works; if not, the lease is
                    // known as one that this computer left behind.
                    let _ = g.free(&Ctx::new());
                }
                (detached, closed)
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
    pub has_password: bool,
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

/// Whether this is the path of a live vault, which is only of use while the
/// process that offers it runs.
fn is_live_path(p: &str) -> bool {
    p.starts_with(r"\Device\") || p.contains(PREFIX)
}

/// The process that made this folder, 0 for an older espcrypt.
fn live_pid(p: &str) -> u32 {
    let rest = p.split_once(PREFIX).and_then(|(_, r)| r.split_once('-'));
    rest.and_then(|(pid, _)| pid.parse().ok()).unwrap_or_default()
}

fn wrong_password(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("wrong password?")
}

impl Disk for Arc<LiveDisk> {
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

    fn here(&self, server: &str, id: &str) -> Vec<vault::View> {
        self.vaults.list().into_iter().filter(|v| v.server == server && v.server_item == id).collect()
    }

    fn forget(&self, server: &str, id: &str) {
        for v in self.entries(server, id) {
            let _ = self.vaults.forget(&v.id);
        }
    }

    pub fn list(&self, ctx: &Ctx, server: &str) -> Result<Vec<DriveView>> {
        let list = self.servers.containers(ctx, server)?;
        let local = if list.is_empty() { vec![] } else { self.vaults.list() };
        let view = |item: ContainerView| {
            let meta = vault_meta(&item.meta).unwrap_or_default();
            let mut mine = local.iter().filter(|l| l.server == item.server && l.server_item == item.id);
            let l = mine.clone().find(|l| l.mounted).or_else(|| mine.next_back());
            DriveView {
                has_password: meta.has_password,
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
        Ok(Vault { name: c.name, server: server.into(), server_item: id.into(), ..v })
    }

    // Opening.

    pub fn open(&self, ctx: &Ctx, server: &str, id: &str, take: bool, password: &str) -> Result<vault::View> {
        let _turn = self.soon(ctx, server, id)?;
        self.live().settled(ctx, server, id)?;
        if let Some(have) = self.here(server, id).into_iter().find(|v| v.mounted) {
            return Ok(have);
        }
        self.step("Asking the server for the vault…");
        self.open_now(ctx, server, id, take, password)
    }

    fn open_now(&self, ctx: &Ctx, server: &str, id: &str, take: bool, password: &str) -> Result<vault::View> {
        let mut v = self.meta(ctx, server, id)?;
        self.vaults.ready(&v)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        if v.next_keyfile_id != 0 {
            // A new keyfile that was cut off: finish it first.
            self.rekey(ctx, &v, server, id, password, 0, take)?;
            v = self.meta(ctx, server, id)?;
        }
        let open = self.attach(ctx, &v, server, id, take)?;
        // Entries of an earlier time that this vault was open are of no use now.
        self.forget(server, id);
        let mount = || {
            let v = self.vaults.adopt(Vault { path: open.device.clone(), ..v.clone() })?;
            match self.vaults.unlock(ctx, &v.id, password) {
                Err(e) if !ctx.done() && !(v.has_password && wrong_password(&e)) => {
                    // A disk that the system has only just added is not always
                    // ready yet.
                    ctx.sleep(Duration::from_secs(2));
                    self.vaults.unlock(ctx, &v.id, password)
                }
                r => r,
            }
        };
        let view = mount().inspect_err(|_| {
            self.close_live(server, id, false);
            self.forget(server, id);
        })?;
        open.mounted(if cfg!(windows) { &view.letter } else { &view.mount_point });
        Ok(view)
    }

    /// Connects a server vault as a disk without mounting it.
    fn attach(&self, ctx: &Ctx, v: &Vault, server: &str, id: &str, take: bool) -> Result<Arc<LiveVault>> {
        let k = key(server, id);
        if let Some(open) = self.live().get(&k) {
            return Ok(open);
        }
        self.step(&format!("Connecting {} live on the server…", v.name));
        let g = self.servers.grab(ctx, server, id, take, self.apart)?;
        let failed = |e: anyhow::Error| {
            let _ = g.free(&Ctx::new());
            self.log("warn", format!("Opening {} live failed: {e:#}", v.name));
            e.context(format!("could not open {} live", v.name))
        };
        if g.seed.is_some() {
            match g.keep(ctx) {
                Ok((w, device)) => {
                    let open = LiveVault::new(g, device, Holder::Keeper(w.clone()));
                    self.live().put(k.clone(), &open);
                    self.servers.hooks.changed();
                    self.watch_keeper(k, &open, w);
                    return Ok(open);
                }
                Err((false, e)) => return Err(failed(e)),
                Err((true, e)) => {
                    let text = "opens without a process of its own, so do not stop espcrypt by force while it is open";
                    self.log("warn", format!("{} {text}: {e:#}", v.name));
                }
            }
        }
        let disk = g.open(ctx).inspect_err(|_| drop(g.free(&Ctx::new())))?;
        let m = self.servers.clone();
        let mut a = attach(ctx, id, &v.name, &disk, move |text| m.log("warn", format!("[Server] {text}"))).map_err(|e| {
            let _ = disk.close();
            failed(e)
        })?;
        let device = std::mem::take(&mut a.device);
        let open = LiveVault::new(g, device, Holder::Here { disk, detach: Mutex::new(Some(a)) });
        self.live().put(k, &open);
        Ok(open)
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
            for v in d.entries(server, id) {
                let _ = d.vaults.release_drive(&ctx, &v);
            }
            let _ = d.vaults.release(&ctx, &open.device);
            if let Some(dir) = Path::new(&open.device).parent().filter(|_| open.device.contains(PREFIX)) {
                attach::drop_folder(dir);
                let _ = std::fs::remove_dir_all(dir);
            }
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
        for v in self.entries(server, id).iter().filter(|v| is_live_path(&v.path)) {
            let _ = self.vaults.forget(&v.id);
        }
        Ok(())
    }

    /// Locks this vault when it is open here and gives it free on the server.
    fn close_now(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<()> {
        for v in self.here(server, id).iter().filter(|v| v.mounted) {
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
        let (detached, closed) = open.close();
        let name = open.name.lock().clone();
        if let Err(e) = detached {
            self.log("warn", format!("The disk of {name} did not disconnect cleanly: {e:#}"));
        }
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
        if let Err(e) = self.vaults.release(ctx, &open.device) {
            self.log("warn", format!("VeraCrypt still held {name}: {e:#}"));
        }
        self.close_live(server, id, true);
        self.forget(server, id);
        self.servers.hooks.changed();
    }

    /// Runs after a vault of the list was locked.
    pub fn after_lock(&self, ctx: &Ctx, v: &Vault) {
        if v.server.is_empty() {
            return;
        }
        if self.close_live(&v.server, &v.server_item, false) || is_live_path(&v.path) {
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
        let alive = |p: &str| process_alive(live_pid(p));
        for dir in util::files_like(&std::env::temp_dir(), PREFIX, "").iter().filter(|d| !alive(&d.to_string_lossy())) {
            attach::drop_folder(dir);
            if let Err(e) = self.vaults.release(ctx, &dir.join(attach::FILE).to_string_lossy()) {
                self.log("warn", format!("A drive of last time could not be removed: {e:#}"));
            }
            let _ = std::fs::remove_dir_all(dir);
        }
        // Another espcrypt (the command line) that has something open now.
        let others = m.others_hold();
        for v in self.vaults.registry() {
            let folder = v.path.contains(PREFIX);
            if v.server.is_empty() || !is_live_path(&v.path) || others && !folder || folder && alive(&v.path) {
                continue;
            }
            if self.live().get(&key(&v.server, &v.server_item)).is_some() {
                continue;
            }
            if !self.any_live() && still_mounted(&v) {
                let _ = self.vaults.release_drive(ctx, &v);
            }
            let _ = self.vaults.forget(&v.id);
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
            std::fs::remove_file(&v.path).context("the vault is on the server now, but its old file could not be deleted")?;
            self.vaults.forget(id)?;
        }
        Ok(item)
    }

    pub fn create(&self, ctx: &Ctx, server: &str, r: CreateRequest) -> Result<String> {
        self.servers.open(server)?;
        std::fs::create_dir_all(self.servers.work_dir())?;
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
        move_file(&work, &file).and(self.servers.free_container(&Ctx::new(), server, id))?;
        let v = Vault { path: file.to_string_lossy().into(), server: String::new(), server_item: String::new(), ..v };
        let v = self.vaults.adopt(v)?;
        if !keep_old {
            let gone = self.servers.drop_container(ctx, server, id, false);
            gone.context("the vault is on this computer now, but the server still has the old one")?;
        }
        self.vaults.get(&v.id)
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
        let mut r = self.vaults.change_header(&v, &self.home(ctx, server, id, false)?, old, new);
        if r.as_ref().is_err_and(bad_header) {
            r = if cfg!(windows) {
                Err(anyhow!("wrong current password? Otherwise this vault uses another encryption than AES, and then it only works on a Mac or Linux computer"))
            } else {
                // Another cipher than AES: VeraCrypt itself has to do it.
                self.close_live(server, id, false);
                let open = self.attach(ctx, &v, server, id, false);
                open.and_then(|o| self.vaults.change_on(ctx, &Vault { path: o.device.clone(), ..v.clone() }, old, new))
            };
        }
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
        let was_open = self.here(server, id).iter().any(|v| v.mounted);
        self.close_now(ctx, server, id, false)?;
        Ok((self.meta(ctx, server, id)?, was_open))
    }

    /// Takes a locked server vault, without connecting it as a drive. Give it
    /// free with close_live.
    fn home(&self, ctx: &Ctx, server: &str, id: &str, take: bool) -> Result<Home<'_>> {
        let g = self.servers.grab(ctx, server, id, take, false)?;
        let disk = g.open(ctx).inspect_err(|_| drop(g.free(&Ctx::new())))?;
        let (size, there) = (disk.size(), Box::new(disk.clone()));
        self.live().put(key(server, id), &LiveVault::new(g, String::new(), Holder::Here { disk, detach: Mutex::new(None) }));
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

    #[allow(clippy::too_many_arguments)]
    fn rekey(&self, ctx: &Ctx, v: &Vault, server: &str, id: &str, password: &str, size: usize, take: bool) -> Result<Option<String>> {
        let home = self.home(ctx, server, id, take)?;
        let r = self.vaults.rekey(v, &home, password, size);
        drop(home);
        self.close_live(server, id, false);
        match r {
            Err(e) if bad_header(&e) && v.has_password => bail!("could not unlock: wrong password?"),
            Err(e) if bad_header(&e) => {
                bail!("this vault uses another encryption than AES. Bring it to a Mac or Linux computer to give it a new keyfile")
            }
            r => r.map(|(_, left)| left),
        }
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

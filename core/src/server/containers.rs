//! VeraCrypt vaults on a server. They are opened live (see drives); a working
//! copy on this computer is only made to bring one here, and older versions of
//! espcrypt may have left one that still has to go back.

use super::fail::{Fail, is};
use super::lease::{CONTAINERS, Lease, Owner, new_session, pc_name};
use super::record::{Record, new_id};
use super::sftp::{Files, each, random_name, try_each};
use super::transfer::{extension, shorten};
use super::{Conn, Servers, clean_name, crypt, free_space};
use crate::proc::Ctx;
use crate::veracrypt::ROOM;
use crate::{time, util};
use anyhow::{Context, Result, anyhow, bail};
pub use espcrypt_shared::server::ContainerConfig;
use espcrypt_shared::server::DISK;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering::SeqCst};

const CHUNK: i64 = 1 << 20;
const HASH: usize = 32;
/// The size of one header of a vault. There are four: two at the start, and
/// two at the end.
const HEADER: usize = 512;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerView {
    pub id: String,
    pub server: String,
    pub server_name: String,
    pub name: String,
    pub size: i64,
    pub used: i64,
    pub created: i64,
    pub owner: Option<Owner>,
    pub error: String,
    #[serde(skip)]
    pub meta: serde_json::Value,
}

/// A working copy of a vault on this computer.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Checkout {
    pub session: String,
    config: ContainerConfig,
    #[serde(with = "util::base64_text")]
    hashes: Vec<u8>,
    file: String,
    ready: bool,
}

/// A working copy that is still here.
pub struct Pending {
    pub id: String,
    pub name: String,
    pub file: String,
}

pub type Progress<'a> = &'a (dyn Fn(i64, i64) + Sync);

/// For a copy with several blocks at once: one report at a time, and never back.
pub(super) struct InOrder<'a> {
    done: AtomicI64,
    total: i64,
    most: Mutex<i64>,
    tell: Progress<'a>,
}

impl<'a> InOrder<'a> {
    pub fn new(total: i64, tell: Progress<'a>) -> InOrder<'a> {
        InOrder { done: AtomicI64::new(0), total, most: Mutex::new(0), tell }
    }

    pub fn add(&self, n: i64) {
        let done = self.done.fetch_add(n, SeqCst) + n;
        let mut most = self.most.lock();
        if done > *most {
            *most = done;
            (self.tell)(done, self.total);
        }
    }
}

fn chunks(size: i64) -> i64 {
    size.div_euclid(CHUNK) + i64::from(size % CHUNK != 0)
}

fn chunk_len(size: i64, i: i64) -> usize {
    CHUNK.min(size - i * CHUNK) as usize
}

/// Gives one block of a vault.
type Blocks<'a> = &'a (dyn Fn(i64) -> Result<Vec<u8>> + Sync);

fn read_chunk(f: &File, size: i64, i: i64) -> Result<Vec<u8>> {
    let mut b = vec![0; chunk_len(size, i)];
    // What is missing at the end counts as zeros.
    util::read_at(f, &mut b, (i * CHUNK) as u64)?;
    Ok(b)
}

fn hash_chunks(ctx: &Ctx, f: &File, size: i64) -> Result<Vec<u8>> {
    let out = Mutex::new(vec![0; chunks(size) as usize * HASH]);
    try_each(ctx, (0..chunks(size)).collect(), 6, |i| {
        let sum = Sha256::digest(read_chunk(f, size, i)?);
        out.lock()[i as usize * HASH..][..HASH].copy_from_slice(&sum);
        Ok(())
    })?;
    Ok(out.into_inner())
}

/// The hashes of a file of zeros.
fn empty_hashes(size: i64) -> Vec<u8> {
    let n = chunks(size);
    let of = |len| Sha256::digest(vec![0; len]).to_vec();
    let (full, last) = (of(CHUNK as usize), of(chunk_len(size, (n - 1).max(0))));
    (0..n).flat_map(|i| if i == n - 1 { last.clone() } else { full.clone() }).collect()
}

fn hash_of(all: &[u8], i: i64) -> &[u8] {
    &all[i as usize * HASH..][..HASH]
}

/// Sends every block that is not in target yet. Without after, the hashes of
/// them, it finds out while it reads.
#[allow(clippy::too_many_arguments)]
fn send_chunks(ctx: &Ctx, files: &Arc<Files>, target: &str, blocks: Blocks, size: i64, before: &[u8], after: Option<&[u8]>, tell: Progress) -> Result<()> {
    let to = files.open_both(target)?;
    let changed: Vec<i64> = (0..chunks(size)).filter(|i| after.is_none_or(|a| hash_of(a, *i) != hash_of(before, *i))).collect();
    let report = InOrder::new(changed.len() as i64 * CHUNK, tell);
    try_each(ctx, changed, 8, |i| {
        let b = blocks(i)?;
        if after.is_some() || Sha256::digest(&b)[..] != *hash_of(before, i) {
            to.write_at(&b, (i * CHUNK) as u64)?;
        }
        report.add(CHUNK);
        Ok(())
    })?;
    to.sync();
    to.close()
}

/// Copies a file of the server to this computer, and gives its size and the
/// hash of every block.
fn fetch(ctx: &Ctx, conn: &Arc<Conn>, from: &str, to: &std::path::Path, tell: Progress) -> Result<(i64, Vec<u8>)> {
    let src = conn.files(ctx)?.open(from)?;
    let size = src.stat()?.size as i64;
    let dst = File::create(to)?;
    let report = InOrder::new(size, tell);
    let hashes = Mutex::new(vec![0; chunks(size) as usize * HASH]);
    try_each(ctx, (0..chunks(size)).collect(), 8, |i| {
        let (at, len) = (i * CHUNK, chunk_len(size, i));
        let b = src.read_at(at as u64, len)?;
        if b.len() < len {
            bail!("the file on the server ended after {} of {size} bytes", at + b.len() as i64);
        }
        hashes.lock()[i as usize * HASH..][..HASH].copy_from_slice(&Sha256::digest(&b));
        util::write_all_at(&dst, &b, at as u64)?;
        report.add(len as i64);
        Ok(())
    })?;
    Ok((size, hashes.into_inner()))
}

/// The name of a copy that somebody else changed too.
pub(super) fn conflict_name(base: &str, n: usize) -> String {
    let ext = extension(base);
    let more = if n > 0 { format!(" {}", n + 1) } else { String::new() };
    let tail = format!(" (conflict from {} {}{more}){ext}", util::safe_name_on(&pc_name(), true), time::second_dotted(util::unix_now()));
    shorten(&base[..base.len() - ext.len()], &tail)
}

impl Servers {
    fn checkout_dir(&self, r: &Record, id: &str) -> PathBuf {
        self.work_dir.join("containers").join(format!("{}-{id}", r.id))
    }

    /// The working copy of this vault; None when there is none.
    pub(super) fn load_checkout(&self, r: &Record, id: &str) -> Result<Option<Checkout>> {
        let data = match std::fs::read(self.checkout_dir(r, id).join("state")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            d => d?,
        };
        util::from_json(&crypt::open(&*r.derive("checkout", id), id, &data)?).map(Some)
    }

    fn save_checkout(&self, r: &Record, id: &str, c: &Checkout) -> Result<()> {
        util::write_file(&self.checkout_dir(r, id).join("state"), &crypt::seal(&*r.derive("checkout", id), id, &serde_json::to_vec(c)?))
    }

    fn drop_checkout(&self, r: &Record, id: &str) -> Result<()> {
        match std::fs::remove_dir_all(self.checkout_dir(r, id)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => Ok(r?),
        }
    }

    pub fn containers(&self, ctx: &Ctx, server: &str) -> Result<Vec<ContainerView>> {
        let (r, conn) = self.open(server)?;
        let items = self.items(ctx, &r, &conn, CONTAINERS)?;
        let out = Mutex::new(Vec::new());
        each(items, 8, |mut it| {
            if it.version == "none" {
                return;
            }
            let base = ContainerView { id: it.id.clone(), server: r.id.clone(), server_name: r.name.clone(), used: it.used, ..Default::default() };
            let mut v = match self.read_config::<ContainerConfig>(ctx, &r, &conn, CONTAINERS, &it.id) {
                Err(e) => ContainerView { name: format!("Vault {}", it.id), error: format!("{e:#}"), ..base },
                Ok(c) => ContainerView { name: c.name, size: c.size, created: c.created, meta: c.meta, ..base },
            };
            if let Some(o) = &mut it.owner {
                o.mine = matches!(self.load_checkout(&r, &it.id), Ok(Some(c)) if c.session == o.session);
                self.settle(o);
            }
            v.owner = it.owner;
            out.lock().push(v);
        });
        let mut out = out.into_inner();
        out.sort_by_cached_key(|v| (v.name.to_lowercase(), v.id.clone()));
        Ok(out)
    }

    /// Reads the settings of a vault from the server.
    pub(super) fn container_settings(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, id: &str) -> Result<ContainerConfig> {
        let c = self.read_config(ctx, r, conn, CONTAINERS, id);
        c.map_err(|e| if is(&e, Fail::NotThere) { anyhow!("this vault is no longer on the server") } else { e })
    }

    pub fn container_config(&self, ctx: &Ctx, server: &str, id: &str) -> Result<ContainerConfig> {
        let (r, conn) = self.open(server)?;
        self.container_settings(ctx, &r, &conn, id)
    }

    /// The headers of a vault as they are on the server right now, with their
    /// places. It may still be open elsewhere, so they can change.
    pub(super) fn headers(&self, ctx: &Ctx, server: &str, id: &str) -> Result<Vec<(u64, Vec<u8>)>> {
        let (r, conn) = self.open(server)?;
        let f = conn.files(ctx)?.open(&r.path(&[CONTAINERS, id, DISK]))?;
        let end = f.stat()?.size.checked_sub(ROOM).context("the file is too small")?;
        let places = [0, ROOM / 2, end, end + ROOM / 2];
        Ok(places.into_iter().zip(f.read_four(places, HEADER)?).collect())
    }

    /// Copies a vault file to the server. Gives its id there.
    pub fn add_container(&self, ctx: &Ctx, server: &str, file: &str, c: ContainerConfig, tell: Progress) -> Result<String> {
        let name = clean_name(&c.name)?;
        let (r, conn) = self.open(server)?;
        let (size, disk) = crate::vault::peek(file)?;
        let size = size as i64;
        let blocks = |i| {
            let mut b = vec![0; chunk_len(size, i)];
            disk.read_at(&mut b, (i * CHUNK) as u64)?;
            Ok(b)
        };
        let c = ContainerConfig { name, size, created: if c.created == 0 { util::unix_now() } else { c.created }, ..c };
        let (free, _) = free_space(&conn.help(ctx, &["check"])?);
        if free < size {
            bail!("the server has {} free, and this vault needs {}", human(free), human(size));
        }
        let files = conn.files(ctx)?;
        let id = new_id();
        self.make_image(ctx, &conn, CONTAINERS, &id, "disk", size)?;
        send_chunks(ctx, &files, &r.path(&[CONTAINERS, &id, DISK]), &blocks, size, &empty_hashes(size), None, tell)
            .and_then(|()| self.write_config(ctx, &r, &conn, CONTAINERS, &id, "0", &c))
            .inspect_err(|_| drop(conn.help(&Ctx::new(), &["drop", CONTAINERS, &id, "0"])))?;
        self.log("info", format!("[Server] The vault {} is now on {}", c.name, r.name));
        self.hooks.changed();
        Ok(id)
    }

    fn lease_of(&self, r: &Record, conn: &Arc<Conn>, id: &str, session: &str) -> Lease {
        Lease::of(self, r, conn, CONTAINERS, id, session)
    }

    /// Makes a working copy of a vault on this computer.
    pub fn check_out(&self, ctx: &Ctx, server: &str, id: &str, take: bool, tell: Progress) -> Result<(PathBuf, ContainerConfig)> {
        let (r, conn) = self.open(server)?;
        let dir = self.checkout_dir(&r, id);
        if let Ok(Some(have)) = self.load_checkout(&r, id)
            && have.ready
            && dir.join(&have.file).exists()
        {
            let lease = self.lease_of(&r, &conn, id, &have.session);
            match lease.beat(ctx) {
                Ok(()) => {
                    self.keep_lease(&r, &Arc::new(lease));
                    return Ok((dir.join(&have.file), have.config));
                }
                Err(e) if !is(&e, Fail::Lost) => return Err(e),
                Err(_) => drop(self.check_in(ctx, server, id, tell)?),
            }
        }
        let c = self.container_settings(ctx, &r, &conn, id)?;
        util::private_folder(&self.work_dir)?;
        if let Some(free) = crate::vault::free_space(&self.work_dir)
            && free < c.size + (64 << 20)
        {
            bail!("this computer has {} free, and a working copy of this vault needs {}", human(free), human(c.size));
        }
        let session = new_session();
        let lease = Arc::new(self.acquire_here(ctx, &r, &conn, CONTAINERS, id, &session, "", take)?);
        let file = format!("{}.hc32", util::safe_name_on(&c.name, true));
        let mut state = Checkout { session, config: c.clone(), file, ..Default::default() };
        let target = dir.join(&state.file);
        let mut get = || {
            self.drop_checkout(&r, id)?;
            self.save_checkout(&r, id, &state)?;
            self.keep_lease(&r, &lease);
            let (size, hashes) = fetch(ctx, &conn, &r.path(&[CONTAINERS, id, DISK]), &target, tell)?;
            state.hashes = if size == c.size { hashes } else { hash_chunks(ctx, &File::open(&target)?, c.size)? };
            state.ready = true;
            self.save_checkout(&r, id, &state)
        };
        if let Err(e) = get() {
            self.stop_lease(&r.id, id);
            let _ = lease.release(&Ctx::new());
            let _ = self.drop_checkout(&r, id);
            return Err(e);
        }
        self.hooks.changed();
        Ok((target, c))
    }

    pub(super) fn keep_lease(&self, r: &Record, l: &Arc<Lease>) {
        let ctx = Ctx::new();
        if let Some(old) = self.now.lock().leases.insert(format!("{}/{}", r.id, l.id), ctx.clone()) {
            old.cancel();
        }
        let (l, m, server) = (l.clone(), self.me.clone(), r.id.clone());
        std::thread::spawn(move || {
            l.keep(&ctx, || {
                if let Some(m) = m.upgrade() {
                    m.log("warn", "[Server] A vault that was open here was taken over by another computer".into());
                    m.hooks.taken(&server, &l.id);
                }
            });
        });
    }

    pub(super) fn stop_lease(&self, server: &str, id: &str) {
        if let Some(stop) = self.now.lock().leases.remove(&format!("{server}/{id}")) {
            stop.cancel();
        }
    }

    /// Sends a working copy back. When another computer took the vault in the
    /// meantime, it becomes a vault of its own, whose name this gives.
    pub fn check_in(&self, ctx: &Ctx, server: &str, id: &str, tell: Progress) -> Result<Option<String>> {
        let (r, conn) = self.open(server)?;
        let Some(state) = self.load_checkout(&r, id)? else { return Ok(None) };
        let lease = self.lease_of(&r, &conn, id, &state.session);
        let finish = || {
            self.stop_lease(&r.id, id);
            lease.release(ctx)?;
            self.hooks.changed();
            self.drop_checkout(&r, id).map(|()| None)
        };
        let file = self.checkout_dir(&r, id).join(&state.file);
        if !state.ready || !file.exists() {
            return finish();
        }
        let f = File::open(&file)?;
        let after = hash_chunks(ctx, &f, state.config.size)?;
        let same = after == state.hashes;
        let sent = lease.beat(ctx).and_then(|()| if same { Ok(()) } else { self.send_back(ctx, &r, &conn, &lease, &f, &state, &after, tell) });
        drop(f);
        match sent {
            Err(e) if is(&e, Fail::Lost) => {}
            r => return r.and_then(|()| finish()),
        }
        self.stop_lease(&r.id, id);
        if same {
            return self.drop_checkout(&r, id).map(|()| None);
        }
        let name = conflict_name(&state.config.name, 0);
        let copy = ContainerConfig { name: name.clone(), ..state.config.clone() };
        self.add_container(ctx, server, &file.to_string_lossy(), copy, tell)?;
        self.log("warn", format!("[Server] {} was taken over by another computer; your version is saved as {name}", state.config.name));
        self.drop_checkout(&r, id).map(|()| Some(name))
    }

    #[allow(clippy::too_many_arguments)]
    fn send_back(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, l: &Lease, f: &File, state: &Checkout, after: &[u8], tell: Progress) -> Result<()> {
        let files = conn.files(ctx)?;
        let tmp = r.path(&[".espcrypt", "tmp", &random_name(12)]);
        conn.help(ctx, &["copy", &r.path(&[CONTAINERS, &l.id, DISK]), &tmp])?;
        send_chunks(ctx, &files, &tmp, &|i| read_chunk(f, state.config.size, i), state.config.size, &state.hashes, Some(after), tell)
            .and_then(|()| l.swap(ctx, &tmp, "disk"))
            .inspect_err(|_| drop(conn.help(&Ctx::new(), &["rm", &tmp])))
    }

    /// Sends the changes of an old working copy first, when there is one.
    pub(super) fn end_old(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let (r, conn) = self.open(server)?;
        self.end_old_copy(ctx, &r, &conn, id)
    }

    /// Ends a working copy from the old way of opening: sends it back, or drops
    /// it if it never finished downloading.
    pub(super) fn end_old_copy(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, id: &str) -> Result<()> {
        match self.load_checkout(r, id) {
            Ok(Some(c)) if c.ready => {
                let r = self.check_in(ctx, &r.id, id, &|_, _| {});
                r.map(drop).map_err(|e| e.context("the changes made in the old working copy could not be sent first"))
            }
            Ok(Some(c)) => {
                let _ = self.lease_of(r, conn, id, &c.session).release(ctx);
                self.stop_lease(&r.id, id);
                self.drop_checkout(r, id)
            }
            _ => Ok(()),
        }
    }

    pub fn rename_container(&self, ctx: &Ctx, server: &str, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        self.change_container(ctx, server, id, |c| c.name = name)?;
        self.hooks.changed();
        Ok(())
    }

    /// Replaces what the vault itself needs to open (which keyfile, and whether
    /// it has a password).
    pub fn save_meta(&self, ctx: &Ctx, server: &str, id: &str, meta: serde_json::Value) -> Result<()> {
        self.change_container(ctx, server, id, |c| c.meta = meta)
    }

    /// Changes the settings of a vault that is free, or that is in use by this
    /// computer.
    fn change_container(&self, ctx: &Ctx, server: &str, id: &str, f: impl FnOnce(&mut ContainerConfig)) -> Result<()> {
        let (r, conn) = self.open(server)?;
        let mut c = self.container_settings(ctx, &r, &conn, id)?;
        f(&mut c);
        let session = self.live.session(&r.id, id).or_else(|| self.load_checkout(&r, id).ok().flatten().map(|c| c.session));
        self.write_item(ctx, &r, &conn, CONTAINERS, id, session.as_deref().unwrap_or("0"), &c)
    }

    /// Saves settings with the given session. A lease this computer left behind
    /// does not stand in the way.
    #[allow(clippy::too_many_arguments)]
    pub fn write_item(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, c: &impl Serialize) -> Result<()> {
        match self.write_config(ctx, r, conn, kind, id, session, c) {
            Err(e) if is(&e, Fail::Lost) => {}
            r => return r,
        }
        let l = self.acquire_here(ctx, r, conn, kind, id, &new_session(), "", false)?;
        let done = self.write_config(ctx, r, conn, kind, id, &l.session, c);
        done.and(l.release(&Ctx::new()))
    }

    /// Deletes a vault from the server; force also when another computer has it
    /// open.
    pub fn drop_container(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<()> {
        let (r, conn) = self.open(server)?;
        if let Ok(Some(c)) = self.load_checkout(&r, id) {
            self.stop_lease(&r.id, id);
            self.lease_of(&r, &conn, id, &c.session).release(ctx)?;
            let _ = self.drop_checkout(&r, id);
        }
        self.drop_item(ctx, &r, &conn, CONTAINERS, id, force)?;
        self.hooks.changed();
        Ok(())
    }

    /// Gives a vault free without sending its working copy back.
    pub fn free_container(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let (r, conn) = self.open(server)?;
        let Some(c) = self.load_checkout(&r, id)? else { return Ok(()) };
        self.stop_lease(&r.id, id);
        match self.lease_of(&r, &conn, id, &c.session).release(ctx) {
            Err(e) if !is(&e, Fail::Lost) => return Err(e),
            _ => {}
        }
        self.hooks.changed();
        self.drop_checkout(&r, id)
    }

    /// The working copies of a server that are still here.
    pub fn pending_containers(&self, server: &str) -> Vec<Pending> {
        let Ok(r) = self.record(server) else { return vec![] };
        let start = format!("{}-", r.id);
        let read = |d: PathBuf| {
            let id = d.file_name()?.to_string_lossy().strip_prefix(&start)?.to_string();
            let c = self.load_checkout(&r, &id).ok()??;
            Some(Pending { id, name: c.config.name, file: d.join(c.file).to_string_lossy().into() })
        };
        util::files_like(&self.work_dir.join("containers"), &start, "").into_iter().filter_map(read).collect()
    }
}

pub fn human(n: i64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{} MB", n >> 20),
        n => format!("{} KB", n >> 10),
    }
}

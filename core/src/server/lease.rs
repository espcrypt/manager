//! A vault or machine on a server is open on one computer at a time. That one
//! has its lease, and keeps saying that it is still there.

use super::conn::Conn;
use super::fail::{Fail, exit_code, is};
use super::keeper::Early;
use super::record::{Record, valid_id};
use super::sftp::random_name;
use super::{Servers, crypt};
use crate::proc::Ctx;
use crate::util::b64_raw;
use anyhow::{Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MACHINES: &str = "machines";
pub const CONTAINERS: &str = "containers";
pub const BEAT_EVERY: Duration = Duration::from_secs(20);
const STALE: i64 = 90;

/// Who has something of a server open.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Owner {
    pub session: String,
    pub pc: String,
    pub since: i64,
    pub quiet: i64,
    pub mine: bool,
    /// This computer left the lease behind (a crash, an update, a lost
    /// connection): nothing uses it, so it is safe to take back.
    pub here: bool,
}

impl Owner {
    pub fn silent(&self) -> bool {
        self.quiet > STALE
    }
}

#[derive(Debug, thiserror::Error)]
#[error("SERVER_IN_USE: this is still open on {}; close it there first", if .0.pc.is_empty() { "another computer" } else { &.0.pc })]
pub struct Busy(pub Owner);

pub fn busy(e: &anyhow::Error) -> Option<&Owner> {
    e.chain().find_map(|c| c.downcast_ref::<Busy>()).map(|b| &b.0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Disk {
    pub name: String,
    pub socket: String,
}

#[derive(Clone)]
pub struct Item {
    pub id: String,
    pub version: String,
    pub used: i64,
    pub owner: Option<Owner>,
    /// Its disks, with their size and when they were last written.
    pub images: Vec<(String, i64, i64)>,
    /// It is kept the same as something on another server (see between).
    pub mirror: bool,
}

pub fn pc_name() -> String {
    match crate::util::computer_name().trim().split('.').next().unwrap_or_default() {
        "" => "this computer".into(),
        n => n.into(),
    }
}

impl Record {
    fn seal_label(&self, id: &str, pc: &str) -> String {
        b64_raw_url(&crypt::seal(&*self.derive("label", id), &format!("label|{id}"), pc.as_bytes()))
    }

    fn open_label(&self, id: &str, label: &str) -> String {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(label).unwrap_or_default();
        crypt::open(&*self.derive("label", id), &format!("label|{id}"), &raw).map(|p| String::from_utf8_lossy(&p).into()).unwrap_or_default()
    }

    fn owner(&self, id: &str, line: &str) -> Option<Owner> {
        let f: Vec<&str> = line.split_whitespace().collect();
        let ["lock", session, label, since, quiet, ..] = f[..] else { return None };
        let number = |s: &str| s.parse::<i64>().unwrap_or_default();
        Some(Owner { session: session.into(), pc: self.open_label(id, label), since: number(since), quiet: number(quiet).max(0), mine: false, here: false })
    }

    pub fn busy(&self, id: &str, out: &str) -> Busy {
        Busy(out.lines().find_map(|l| self.owner(id, l)).unwrap_or_default())
    }

    /// Makes an error of the helper into one that says who is in the way.
    pub fn helper_error(&self, id: &str, (out, r): (String, Result<()>)) -> Result<String> {
        match r {
            Err(e) if exit_code(&e) == 3 => Err(self.busy(id, &out).into()),
            r => lease_error(Some(self), id, (out, r)),
        }
    }

    fn items(&self, out: &str) -> Vec<Item> {
        let mut items: Vec<Item> = Vec::new();
        for l in out.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if let ["item", id, version, used] = f[..]
                && valid_id(id)
            {
                items.push(Item { id: id.into(), version: version.into(), used: used.parse().unwrap_or_default(), owner: None, images: vec![], mirror: false });
                continue;
            }
            let Some(last) = items.last_mut() else { continue };
            match f[..] {
                ["image", name, size, at] => last.images.push((name.into(), size.parse().unwrap_or_default(), at.parse().unwrap_or_default())),
                ["mirror"] => last.mirror = true,
                _ => last.owner = self.owner(&last.id, l).or(last.owner.take()),
            }
        }
        items
    }
}

fn b64_raw_url(b: &[u8]) -> String {
    b64_raw(b).replace('+', "-").replace('/', "_")
}

pub fn lease_error(r: Option<&Record>, id: &str, (out, res): (String, Result<()>)) -> Result<String> {
    let Err(e) = res else { return Ok(out) };
    Err(match exit_code(&e) {
        4 => match r.map(|r| r.busy(id, &out).0.pc).filter(|pc| !pc.is_empty()) {
            Some(pc) => Fail::Lost.with(format_args!(" ({pc})")),
            None => Fail::Lost.into(),
        },
        6 => Fail::Restarted.into(),
        _ => e,
    })
}

pub fn new_session() -> String {
    random_name(16)
}

pub fn parse_disks(out: &str) -> Vec<Disk> {
    let disk = |l: &str| match l.split_whitespace().collect::<Vec<_>>()[..] {
        ["disk", name, socket] => Some(Disk { name: name.into(), socket: socket.into() }),
        _ => None,
    };
    out.lines().filter_map(disk).collect()
}

pub struct Lease {
    pub kind: String,
    pub id: String,
    pub session: String,
    pub record: Record,
    pub conn: parking_lot::Mutex<Arc<Conn>>,
    m: Weak<Servers>,
}

impl Lease {
    pub fn of(m: &Servers, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str) -> Lease {
        Lease { kind: kind.into(), id: id.into(), session: session.into(), record: r.clone(), conn: parking_lot::Mutex::new(conn.clone()), m: m.me.clone() }
    }

    pub fn conn(&self) -> Arc<Conn> {
        self.conn.lock().clone()
    }

    fn ask(&self, ctx: &Ctx, what: &str, more: &[&str]) -> Result<String> {
        let args = [&[what, self.kind.as_str(), self.id.as_str(), self.session.as_str()], more].concat();
        lease_error(Some(&self.record), &self.id, self.conn().helper(ctx, &args))
    }

    pub fn serve(&self, ctx: &Ctx) -> Result<Vec<Disk>> {
        Ok(parse_disks(&self.ask(ctx, "serve", &[])?))
    }

    pub fn beat(&self, ctx: &Ctx) -> Result<()> {
        self.ask(ctx, "beat", &[]).map(drop)
    }

    pub fn release(&self, ctx: &Ctx) -> Result<()> {
        let (_, r) = self.conn().helper(ctx, &["release", &self.kind, &self.id, &self.session]);
        self.unhold(r.is_ok());
        r
    }

    fn unhold(&self, released: bool) {
        if let Some(m) = self.m.upgrade() {
            m.unhold(&self.session, released);
        }
    }

    /// Gives the lease to another process, the one that runs a machine.
    pub fn hand_over(&self, pid: u32) {
        self.unhold(pid == 0);
        self.lend(pid);
    }

    /// Says that a keeper has the vault of this lease; it stays ours.
    pub fn lend(&self, pid: u32) {
        if let Some(f) = self.m.upgrade().filter(|_| pid > 0).map(|m| m.held_file(&self.session)) {
            let _ = std::fs::write(f, pid.to_string());
        }
    }

    /// Puts another file in the place of a disk.
    pub fn swap(&self, ctx: &Ctx, tmp: &str, disk: &str) -> Result<()> {
        self.ask(ctx, "swap", &[tmp, disk]).map(drop)
    }

    pub fn drop_item(&self, ctx: &Ctx) -> Result<()> {
        let (_, r) = self.conn().helper(ctx, &["drop", &self.kind, &self.id, &self.session]);
        if r.is_ok() {
            self.unhold(true);
        }
        r
    }

    /// Deletes the "old" or the "new" disks of a machine that has both.
    pub fn prune(&self, ctx: &Ctx, which: &str) -> Result<()> {
        self.ask(ctx, "prune", &[which]).map(drop).map_err(|e| anyhow!("the {which} disk could not be deleted: {e:#}"))
    }

    /// Says every now and then that it is still there, until ctx ends or
    /// somebody else took it.
    pub fn keep(&self, ctx: &Ctx, lost: impl FnOnce()) {
        while ctx.sleep(BEAT_EVERY) {
            if self.beat(ctx).is_err_and(|e| is(&e, Fail::Lost)) {
                return lost();
            }
        }
    }
}

impl Servers {
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, public: &str, take: bool) -> Result<Lease> {
        self.acquire_for(ctx, r, conn, kind, id, session, public, take, None)
    }

    /// The same for a keeper that waits for it already: that hears at once
    /// that the lease is there, and then where the disk is.
    #[allow(clippy::too_many_arguments)]
    fn acquire_for(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, public: &str, take: bool, early: Option<&Early>) -> Result<Lease> {
        let public = if public.is_empty() { "-".into() } else { public.replace(' ', "_") };
        let args = ["acquire", kind, id, session, &r.seal_label(id, &pc_name()), &public, if take { "take" } else { "new" }];
        let (out, res) = match early {
            None => conn.helper(ctx, &args),
            Some(early) => {
                let mut ours = false;
                let mut taken = || {
                    if !std::mem::replace(&mut ours, true) {
                        self.hold(session);
                        early.taken();
                    }
                };
                let (out, res) = conn.helper_twice(ctx, &args, &["serve", kind, id, session], &mut |said| {
                    // A server can say something of its own before it.
                    if said.ends_with('\n') && said.lines().any(|l| l == "ok") {
                        taken();
                    }
                });
                if res.is_ok() {
                    taken();
                }
                if ours {
                    // Whatever went wrong after that, the lease is there. The
                    // keeper asks for the disk itself when it is not in here.
                    early.served(res.map(|()| parse_disks(&out)).unwrap_or_default());
                    return Ok(Lease::of(self, r, conn, kind, id, session));
                }
                (out, res)
            }
        };
        if let Err(e) = res {
            return Err(match exit_code(&e) {
                3 => r.busy(id, &out).into(),
                5 => anyhow!("this is no longer on the server"),
                _ => {
                    // The answer never came, and the server may have given it:
                    // known as ours, it can be taken again at once.
                    if ctx.done() || is(&e, Fail::Gone) {
                        self.remember(session);
                    }
                    e
                }
            });
        }
        self.hold(session);
        Ok(Lease::of(self, r, conn, kind, id, session))
    }

    pub fn items(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str) -> Result<Vec<Item>> {
        Ok(r.items(&conn.help(ctx, &["list", kind])?))
    }

    pub fn read_config<T: serde::de::DeserializeOwned>(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str) -> Result<T> {
        let data = conn.files(ctx)?.read(&r.path(&[kind, id, "config.enc"]), 4 << 20)?;
        let plain = crypt::open(&*r.derive("config", id), &format!("{kind}|{id}"), &data)
            .map_err(|_| anyhow!("these settings do not open with the key on your espvault"))?;
        crate::util::from_json(&plain)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_config(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, from: &impl Serialize) -> Result<()> {
        let sealed = seal_config(&*r.derive("config", id), kind, id, from)?;
        lease_error(Some(r), id, conn.helper_with(ctx, &["config", kind, id, session], Some(&sealed))).map(drop)
    }

    pub fn make_image(&self, ctx: &Ctx, conn: &Arc<Conn>, kind: &str, id: &str, name: &str, size: i64) -> Result<()> {
        conn.help(ctx, &["image", kind, id, name, &size.to_string()]).map(drop)
    }
}

pub fn seal_config(key: &[u8], kind: &str, id: &str, from: &impl Serialize) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(serde_json::to_vec(from)?);
    Ok(crypt::seal(key, &format!("{kind}|{id}"), &plain))
}

// Which process of this computer holds which lease. A lease that was taken here
// and whose process is gone (a crash, an update, a lost connection) is stale:
// nothing uses it, so espcrypt may take it again without asking.

/// A keeper tries for twelve hours at most to close a vault. The number of its
/// process can be that of another program after that.
const CLOSING_MOST: Duration = Duration::from_secs(13 * 3600);

static HELD: parking_lot::Mutex<Option<HashSet<String>>> = parking_lot::Mutex::new(None);

fn holding(session: &str) -> bool {
    HELD.lock().as_ref().is_some_and(|h| h.contains(session))
}

/// The process in such a file, and whether it is a keeper that is closing the
/// vault because espcrypt itself is gone.
fn held_by(text: &str) -> (u32, bool) {
    let mut f = text.split_whitespace();
    (f.next().and_then(|p| p.parse().ok()).unwrap_or_default(), f.next().is_some())
}

/// Compares computer names loosely: case, spaces and a domain do not matter.
fn same_pc(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim().split('.').next().unwrap_or_default().to_lowercase();
    !norm(a).is_empty() && norm(a) == norm(b)
}

impl Servers {
    pub fn held_file(&self, session: &str) -> PathBuf {
        self.work_dir.join("sessions").join(session)
    }

    pub(super) fn hold(&self, session: &str) {
        HELD.lock().get_or_insert_default().insert(session.into());
        self.remember(session);
    }

    fn remember(&self, session: &str) {
        let _ = crate::util::private_folder(&self.work_dir.join("sessions"));
        let _ = std::fs::write(self.held_file(session), std::process::id().to_string());
    }

    /// Forgets a lease. When the server could not be told, the file stays, so
    /// that this computer still knows the lease as its own later.
    pub(super) fn unhold(&self, session: &str, released: bool) {
        HELD.lock().get_or_insert_default().remove(session);
        if released {
            let _ = std::fs::remove_file(self.held_file(session));
        }
    }

    /// Whether a lease was left behind by this computer.
    fn stale(&self, o: &Owner) -> bool {
        if holding(&o.session) {
            return false;
        }
        if let Ok(b) = std::fs::read_to_string(self.held_file(&o.session)) {
            let (pid, _) = held_by(&b);
            return pid == std::process::id() || !crate::util::process_alive(pid);
        }
        // No trace of it here: an older espcrypt, or another computer with the
        // same name. Only the first is silent for long.
        o.silent() && same_pc(&o.pc, &pc_name())
    }

    /// Fills in whose lease this is.
    pub fn settle(&self, o: &mut Owner) {
        o.mine |= holding(&o.session);
        o.here = !o.mine && (self.stale(o) || self.closing(&o.session));
    }

    /// Whether a keeper of an espcrypt that is gone is still closing this.
    fn closing(&self, session: &str) -> bool {
        if session.is_empty() {
            return false;
        }
        let f = self.held_file(session);
        let (pid, closing) = std::fs::read_to_string(&f).map(|b| held_by(&b)).unwrap_or_default();
        let old = || f.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e > CLOSING_MOST));
        closing && !old() && crate::util::process_alive(pid)
    }

    /// Waits until a keeper has closed this; false when it takes too long.
    pub fn wait_closed(&self, ctx: &Ctx, session: &str, long: Duration) -> bool {
        let end = Instant::now() + long;
        while self.closing(session) {
            if Instant::now() > end || !ctx.sleep(Duration::from_millis(200)) {
                return false;
            }
        }
        true
    }

    /// Takes a lease, and takes over a stale one of this computer without
    /// asking.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_here(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, public: &str, take: bool) -> Result<Lease> {
        self.acquire_here_for(ctx, r, conn, kind, id, session, public, take, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn acquire_here_for(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, session: &str, public: &str, take: bool, early: Option<&Early>) -> Result<Lease> {
        let get = |take| self.acquire_for(ctx, r, conn, kind, id, session, public, take, early);
        let mut l = get(take);
        if let Some(o) = l.as_ref().err().and_then(busy).filter(|o| self.closing(&o.session)) {
            self.log("info", "[Server] Waiting until this vault is closed after espcrypt was stopped".into());
            if !self.wait_closed(ctx, &o.session, Duration::from_secs(120)) {
                bail!("espcrypt was stopped while this was open, and it is still saving the last changes on the server. Try again in a moment");
            }
            l = get(take);
        }
        if !take && let Some(o) = l.as_ref().err().and_then(busy).filter(|o| !o.session.is_empty() && self.stale(o)).cloned() {
            self.log("info", "[Server] Taking back something this computer left open".into());
            l = get(true);
            if l.is_ok() {
                self.unhold(&o.session, true);
            }
        }
        l
    }

    /// Deletes a vault or machine from the server. A lease of this computer
    /// that nothing uses does not stand in the way; one of another computer
    /// does, unless force is set.
    pub fn drop_item(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str, force: bool) -> Result<()> {
        let (out, res) = conn.helper(ctx, &["drop", kind, id, "0"]);
        match res {
            Err(e) if exit_code(&e) == 3 => {}
            r => return r,
        }
        let l = match self.acquire_here(ctx, r, conn, kind, id, &new_session(), "", force) {
            Err(e) if busy(&e).is_some() => return Err(r.busy(id, &out).into()),
            l => l?,
        };
        l.drop_item(ctx).inspect_err(|_| drop(l.release(&Ctx::new())))
    }

    /// Whether another process of this computer holds a lease.
    pub fn others_hold(&self) -> bool {
        crate::util::files_like(&self.work_dir.join("sessions"), "", "").iter().any(|f| {
            let name = f.file_name().unwrap_or_default().to_string_lossy();
            let pid = std::fs::read_to_string(f).map(|b| held_by(&b).0).unwrap_or_default();
            !holding(&name) && pid != std::process::id() && crate::util::process_alive(pid)
        })
    }
}

/// What a keeper leaves for the next espcrypt.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LastWords {
    pub name: String,
    pub error: String,
}

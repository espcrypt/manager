//! The same vault or machine on two servers: copied there, moved, or kept the
//! same from then on.
//!
//! What is in it goes from one server to the other through this computer, as
//! encrypted as it is. Each server works out the checksums of its own blocks, so
//! only what differs goes over the network. A copy that is kept the same has a
//! note next to it (see Mirror), so every computer with this espvault knows.

use super::containers::{InOrder, human};
use super::fail::{Fail, is, offline};
use super::folders::VAULTS;
use super::lease::{CONTAINERS, Item, Lease, MACHINES, Owner, new_session};
use super::record::{Record, new_id};
use super::sftp::{Files, each, random_name, try_each};
use super::{Conn, Servers, crypt, free_space, path, vault_meta};
use crate::gocrypt::{self, CONFIG_NAME};
use crate::proc::Ctx;
use crate::util;
use crate::veracrypt::{Disk, Fresh, Secret};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

/// Large enough that a server does not start a program for every bit of it.
const BLOCK: i64 = 4 << 20;
/// How many blocks one question to a server is about.
const RUN: i64 = 128;
const NOTE: &str = "mirror.enc";
/// The settings and the folder of a shared vault.
const CONFIG: &str = "config.enc";
const DATA: &str = "data";
/// The word that the screens look for when both sides were changed.
const CONFLICT: &str = "MIRROR_CONFLICT: both were changed since they were the same; choose which one to keep";

type Sum = [u8; 32];
/// Hears how far it is: what happens, how much is done, and of how much.
pub type Tell<'a> = &'a (dyn Fn(&str, i64, i64) + Sync);

/// What to do with something of a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    Copy,
    Move,
    /// A copy that is kept the same. By itself, or when somebody asks for it.
    Mirror { auto: bool },
}

/// Which way a change has to go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Way {
    #[default]
    Same,
    /// From the original to the copy.
    There,
    Back,
    /// Both were changed.
    Both,
}

/// How something was at one moment.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Mark {
    /// The size of its disks and when they were written, or what its files are.
    disk: String,
    /// The settings that belong to them, such as which keyfile opens it.
    meta: String,
}

/// The note with a copy that is kept the same as something on another server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Mirror {
    /// Where the original is: its server and its id there.
    pub server: String,
    pub item: String,
    pub auto: bool,
    /// When one was last made the same as the other.
    pub last: i64,
    /// What both were then.
    base: Mark,
    /// What one of them is becoming; still there when that was cut off.
    next: Option<(Way, Mark)>,
    began: i64,
}

impl Mirror {
    fn way(&self, a: &Mark, b: &Mark) -> Way {
        if a == b {
            return Way::Same;
        }
        // Nobody changed x when all of it is known: from the last time, from
        // copying that was cut off, or the other one has it already.
        let still = |x: &Mark, y: &Mark, to: Way| {
            let next = self.next.as_ref().filter(|n| n.0 == to).map(|n| &n.1);
            let known = |of: fn(&Mark) -> &String| [Some(y), Some(&self.base), next].into_iter().flatten().any(|m| of(m) == of(x));
            known(|m| &m.disk) && known(|m| &m.meta)
        };
        match (still(a, b, Way::Back), still(b, a, Way::There)) {
            (false, true) => Way::There,
            (true, false) => Way::Back,
            _ => Way::Both,
        }
    }
}

/// How a mirror stands.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Stand {
    #[default]
    Same,
    /// One of the two was changed.
    Changed,
    /// Open here, or on the computer with this name.
    Open(String),
    /// It is being copied now. Only the app knows that, see App::twins.
    Syncing,
    Conflict,
    /// The original is no longer there.
    Gone,
    /// A server does not answer, or something else went wrong.
    Failed(String),
}

/// Something that is kept the same on two servers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Twin {
    pub kind: &'static str,
    /// Where the copy is.
    pub server: String,
    pub server_name: String,
    pub id: String,
    pub name: String,
    pub from_name: String,
    pub from_server: String,
    pub note: Mirror,
    pub stand: Stand,
    /// Which one has the newest: There is the original, Back the copy.
    pub newer: Way,
}

/// A file or folder of a shared vault.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Leaf {
    dir: bool,
    size: u64,
    at: i64,
}

impl Leaf {
    fn same(&self, o: &Leaf) -> bool {
        self.dir == o.dir && (self.dir || self.size == o.size && self.at == o.at)
    }
}

type Tree = BTreeMap<String, Leaf>;

/// One of the two, as it is now.
struct Side {
    r: Record,
    conn: Arc<Conn>,
    item: Item,
    config: Value,
    mark: Mark,
    tree: Tree,
}

impl Side {
    fn path(&self, kind: &str, file: &str) -> String {
        self.r.path(&[kind, &self.item.id, file])
    }

    fn image(&self, disk: &str) -> Result<(i64, i64)> {
        let i = self.item.images.iter().find(|i| i.0 == disk).with_context(|| format!("the disk of this is not complete on {}", self.r.name))?;
        Ok((i.1, i.2))
    }
}

/// Something on a server that nobody else opens while this is there.
struct Claim {
    lease: Arc<Lease>,
    ctx: Ctx,
    stop: Ctx,
    lost: Arc<AtomicBool>,
    dropped: AtomicBool,
}

impl Claim {
    /// Says it when the work ended because another computer took it.
    fn check<T>(&self, r: Result<T>) -> Result<T> {
        r.map_err(|e| if self.lost.load(SeqCst) { Fail::Lost.into() } else { e })
    }

    fn drop_item(&self, ctx: &Ctx) -> Result<()> {
        self.lease.drop_item(ctx)?;
        self.dropped.store(true, SeqCst);
        Ok(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.stop.cancel();
        if !self.dropped.load(SeqCst) {
            let _ = self.lease.release(&Ctx::new().within(Duration::from_secs(60)));
        }
    }
}

fn disks_of(kind: &str) -> &'static [&'static str] {
    match kind {
        CONTAINERS => &["disk"],
        MACHINES => &["disk2", "vars2"],
        _ => &[],
    }
}

fn file_of(disk: &str) -> String {
    format!("{disk}.img")
}

fn blocks(size: i64) -> i64 {
    size.max(0).div_euclid(BLOCK) + i64::from(size % BLOCK != 0)
}

fn block_len(size: i64, i: i64) -> i64 {
    BLOCK.min(size - i * BLOCK)
}

/// The same blocks as rows of neighbours, for one question each.
fn runs(list: &[i64]) -> Vec<(i64, i64)> {
    let mut out: Vec<(i64, i64)> = Vec::new();
    for i in list {
        match out.last_mut() {
            Some((at, n)) if *at + *n == *i && *n < RUN => *n += 1,
            _ => out.push((*i, 1)),
        }
    }
    out
}

fn read_sums(out: &str, n: i64) -> Option<Vec<Sum>> {
    let one = |l: &str| hex::decode(l.split_whitespace().next()?).ok()?.try_into().ok();
    out.lines().map(one).collect::<Option<Vec<Sum>>>().filter(|l| l.len() as i64 == n)
}

fn sum(b: &[u8]) -> Sum {
    Sha256::digest(b).into()
}

/// The checksums of these blocks of a file. The server works them out; one that
/// cannot do that lets them be read here.
fn sums(ctx: &Ctx, conn: &Arc<Conn>, file: &str, size: i64, list: &[i64], step: &InOrder) -> Result<HashMap<i64, Sum>> {
    let all = Mutex::new(HashMap::new());
    try_each(ctx, runs(list), 3, |(first, n)| {
        let said = conn.help(ctx, &["sums", file, &first.to_string(), &n.to_string(), &BLOCK.to_string()]);
        let got = match said.ok().and_then(|o| read_sums(&o, n)) {
            Some(s) => s,
            None => {
                let f = conn.files(ctx)?.open(file)?;
                let one = |i| {
                    ctx.check()?;
                    f.read_at((i * BLOCK) as u64, block_len(size, i) as usize).map(|b| sum(&b))
                };
                (first..first + n).map(one).collect::<Result<_>>()?
            }
        };
        all.lock().extend((first..).zip(got));
        step.add((first..first + n).map(|i| block_len(size, i)).sum());
        Ok(())
    })?;
    Ok(all.into_inner())
}

/// Where the part of a disk of a machine starts that is not about its key. That
/// key is another one on every server.
fn after_key(files: &Arc<Files>, file: &str) -> Result<i64> {
    let b = files.open(file)?.read_at(0, 512)?;
    let start = b.get(104..108).map(|n| i64::from(u32::from_be_bytes([n[0], n[1], n[2], n[3]])) * 512);
    match start {
        Some(n) if b.starts_with(b"LUKS\xba\xbe\0\x01") && n > 0 && n < BLOCK => Ok(n),
        _ => bail!("the disk of this machine is not one that can be compared"),
    }
}

/// One disk on its way to another server.
struct Copying<'a> {
    from: (&'a Arc<Conn>, String),
    to: (&'a Arc<Conn>, String),
    /// Its size and when it was written.
    image: (i64, i64),
    /// What is before this in the first block stays as it is.
    head: i64,
    name: &'a str,
}

impl Copying<'_> {
    /// Sends these blocks, and looks whether they arrived.
    fn send(&self, ctx: &Ctx, target: &str, want: &HashMap<i64, Sum>, list: &[i64], tell: Tell) -> Result<()> {
        let size = self.image.0;
        let (src, dst) = (self.from.0.files(ctx)?.open(&self.from.1)?, self.to.0.files(ctx)?.open_both(target)?);
        let total = list.iter().map(|i| block_len(size, *i)).sum();
        let text = format!("Copying {} to the other server…", self.name);
        let tell_copy = |done, total| tell(&text, done, total);
        let step = InOrder::new(total, &tell_copy);
        try_each(ctx, list.to_vec(), 8, |i| {
            let (at, len) = (i * BLOCK, block_len(size, i));
            let b = src.read_at(at as u64, len as usize)?;
            if want.get(&i) != Some(&sum(&b)) {
                bail!("the original was changed while it was copied; try again");
            }
            let skip = if i == 0 { self.head } else { 0 };
            dst.write_at(&b[skip as usize..], (at + skip) as u64)?;
            step.add(len);
            Ok(())
        })?;
        dst.sync();

        let text = format!("Checking the copy of {}…", self.name);
        let tell_check = |done, total| tell(&text, done, total);
        let step = InOrder::new(total, &tell_check);
        let whole: Vec<i64> = list.iter().copied().filter(|i| *i > 0 || self.head == 0).collect();
        let got = sums(ctx, self.to.0, target, size, &whole, &step)?;
        let mut right = whole.iter().all(|i| got.get(i) == want.get(i));
        if self.head > 0 && list.contains(&0) {
            let len = (block_len(size, 0) - self.head) as usize;
            right &= src.read_at(self.head as u64, len)? == dst.read_at(self.head as u64, len)?;
        }
        if !right {
            bail!("the copy is not the same as the original");
        }
        dst.close()
    }

    /// Fills an empty disk.
    fn fill(&self, ctx: &Ctx, tell: Tell) -> Result<()> {
        let size = self.image.0;
        let text = format!("Reading {} on its server…", self.name);
        let tell_read = |done, total| tell(&text, done, total);
        let all: Vec<i64> = (0..blocks(size)).collect();
        let want = sums(ctx, self.from.0, &self.from.1, size, &all, &InOrder::new(size, &tell_read))?;
        let zeros = |i: i64| sum(&vec![0; block_len(size, i) as usize]);
        let (full, last) = (sum(&vec![0; BLOCK as usize]), all.last().map(|i| zeros(*i)));
        let empty = |i: &i64| want.get(i) == Some(&full) || Some(i) == all.last() && want.get(i) == last.as_ref();
        let list: Vec<i64> = all.iter().copied().filter(|i| !empty(i)).collect();
        self.send(ctx, &self.to.1, &want, &list, tell)
    }

    /// Changes a copy of the disk that is there, which takes its place when it
    /// is right. Until then the old one is whole.
    fn renew(&self, ctx: &Ctx, tmp: &str, lease: &Lease, disk: &str, tell: Tell) -> Result<()> {
        let files = self.to.0.files(ctx)?;
        let (size, was) = (self.image.0, files.stat(&self.to.1)?.size as i64);
        let text = format!("Comparing {} on both servers…", self.name);
        let tell_read = |done, total| tell(&text, done, total);
        let step = InOrder::new(size + was, &tell_read);
        let (all, old): (Vec<i64>, Vec<i64>) = ((0..blocks(size)).collect(), (0..blocks(was)).collect());
        let (want, have) = std::thread::scope(|s| {
            let have = s.spawn(|| sums(ctx, self.to.0, &self.to.1, was, &old, &step));
            let want = sums(ctx, self.from.0, &self.from.1, size, &all, &step);
            (want, have.join().unwrap_or_else(|_| Err(Fail::Closed.into())))
        });
        let (want, have) = (want?, have?);
        let list: Vec<i64> = all.into_iter().filter(|i| *i == 0 && self.head > 0 || want.get(i) != have.get(i)).collect();
        if list.is_empty() && size == was {
            return files.set_modified(&self.to.1, self.image.1);
        }
        tell(&format!("Preparing {} on the other server…", self.name), 0, 0);
        let work = || {
            self.to.0.help(ctx, &["copy", &self.to.1, tmp])?;
            if size != was {
                files.resize(tmp, size as u64)?;
            }
            self.send(ctx, tmp, &want, &list, tell)?;
            files.set_modified(tmp, self.image.1)?;
            lease.swap(ctx, tmp, disk)
        };
        work().inspect_err(|_| drop(self.to.0.help(&Ctx::new(), &["rm", tmp])))
    }
}

/// What is in a shared vault, still encrypted, without its settings.
fn read_tree(ctx: &Ctx, conn: &Arc<Conn>, root: &str) -> Result<Tree> {
    let out = conn.help(ctx, &["tree", root])?;
    let mut tree = Tree::new();
    let mut whole = false;
    for l in out.lines() {
        whole = l == "end";
        let [kind, size, at, name] = l.splitn(4, '|').collect::<Vec<_>>()[..] else { continue };
        let name = name.strip_prefix("./").unwrap_or(name);
        if name == CONFIG_NAME {
            continue;
        }
        let dir = kind == "directory";
        if !dir && !kind.starts_with("regular") {
            bail!("this vault holds a link or something else that is not a file, which cannot be copied to another server");
        }
        let number = |s: &str| s.parse::<i64>().ok().context("the server gave an answer that espcrypt does not understand");
        tree.insert(name.into(), Leaf { dir, size: number(size)? as u64, at: number(at)? });
    }
    if !whole {
        bail!("the list of files on the server is not complete");
    }
    Ok(tree)
}

fn tree_mark(t: &Tree) -> String {
    let mut all = Sha256::new();
    for (name, l) in t {
        all.update(if l.dir { format!("{name}/\n") } else { format!("{name}|{}|{}\n", l.size, l.at) });
    }
    hex::encode(all.finalize())
}

/// Copies one file of a shared vault. It may be gone by now.
fn send_file(ctx: &Ctx, from: (&Arc<Files>, String), to: (&Arc<Files>, String), tmp: &str, l: &Leaf) -> Result<()> {
    let src = match from.0.open(&from.1) {
        Err(e) if is(&e, Fail::NotThere) => return Ok(()),
        f => f?,
    };
    let work = || {
        let dst = to.0.create(tmp)?;
        dst.write_all(ctx, &mut src.stream(l.size.clamp(1, 128 << 10) as usize + 1))?;
        dst.close()?;
        to.0.set_modified(tmp, l.at)?;
        to.0.replace(tmp, &to.1)
    };
    work().inspect_err(|_| drop(to.0.remove(tmp)))
}

/// Makes a folder of encrypted files the same as another one, and gives what is
/// in it then.
fn same_tree(ctx: &Ctx, from: (&Arc<Conn>, &str), to: (&Record, &Arc<Conn>, &str), name: &str, tell: Tell) -> Result<Tree> {
    let (src, dst) = (from.0.files(ctx)?, to.1.files(ctx)?);
    let at = |root: &str, p: &str| path::join(&[root, p]);
    for _ in 0..4 {
        let (want, have) = (read_tree(ctx, from.0, from.1)?, read_tree(ctx, to.1, to.2)?);
        if tree_mark(&want) == tree_mark(&have) {
            return Ok(want);
        }
        let gone = |p: &str, l: &Leaf| if l.dir { dst.rmdir(&at(to.2, p)) } else { dst.remove(&at(to.2, p)) };
        // First what is in the way: a file where a folder has to come, or the
        // other way around. What is no longer needed goes last.
        let other = |p: &str| want.get(p).map(|w| have[p].dir != w.dir);
        let under = |p: &str| p.match_indices('/').any(|(i, _)| other_dir(&want, &have, &p[..i]));
        for (p, l) in have.iter().rev().filter(|(p, _)| other(p) == Some(true) || under(p)) {
            gone(p, l)?;
        }
        for (p, _) in want.iter().filter(|(p, l)| l.dir && !have.get(*p).is_some_and(|h| h.dir)) {
            dst.mkdir(&at(to.2, p))?;
        }
        let list: Vec<(&String, &Leaf)> = want.iter().filter(|(p, l)| !l.dir && !have.get(*p).is_some_and(|h| h.same(l))).collect();
        let total = list.iter().map(|(_, l)| l.size as i64).sum();
        let text = format!("Copying {name} to the other server…");
        let tell_copy = |done, total| tell(&text, done, total);
        let step = InOrder::new(total, &tell_copy);
        try_each(ctx, list, 8, |(p, l)| {
            let tmp = to.0.path(&[".espcrypt", "tmp", &random_name(12)]);
            send_file(ctx, (&src, at(from.1, p)), (&dst, at(to.2, p)), &tmp, l)?;
            step.add(l.size as i64);
            Ok(())
        })?;
        for (p, l) in have.iter().rev().filter(|(p, _)| !want.contains_key(*p) && !under(p)) {
            // Somebody may just have put something in this folder.
            let _ = gone(p, l);
        }
    }
    bail!("the files in {name} keep changing; try again when nobody uses it")
}

/// Whether this is a folder here that is a file there.
fn other_dir(want: &Tree, have: &Tree, p: &str) -> bool {
    have.get(p).is_some_and(|h| h.dir) && want.get(p).is_some_and(|w| !w.dir)
}

fn name_of(kind: &str, c: &Value) -> String {
    let v = if kind == MACHINES { &c["machine"]["name"] } else { &c["name"] };
    v.as_str().unwrap_or_default().into()
}

fn set_name(kind: &str, c: &mut Value, name: &str) {
    *(if kind == MACHINES { &mut c["machine"]["name"] } else { &mut c["name"] }) = name.into();
}

/// The settings that have to be the same on both sides, as one word.
fn meta_of(kind: &str, c: &Value) -> String {
    let text = match kind {
        CONTAINERS => vault_meta(&c["meta"]).and_then(|v| serde_json::to_string(&v.portable()).ok()).unwrap_or_default(),
        MACHINES => {
            let mut m = c["machine"].clone();
            if let Some(m) = m.as_object_mut() {
                m.retain(|k, _| k != "id" && k != "name");
            }
            format!("{} {m}", c["version"])
        }
        _ => return String::new(),
    };
    hex::encode(&sum(text.as_bytes())[..12])
}

/// Gives to the settings of from, but its own name.
fn take_meta(kind: &str, from: &Value, to: &Value) -> Value {
    let mut out = to.clone();
    if kind == CONTAINERS {
        (out["meta"], out["size"]) = (from["meta"].clone(), from["size"].clone());
    } else if kind == MACHINES {
        out = from.clone();
        out["machine"]["id"] = to["machine"]["id"].clone();
        out["machine"]["name"] = to["machine"]["name"].clone();
        out["rev"] = (from["rev"].as_i64().unwrap_or_default().max(to["rev"].as_i64().unwrap_or_default()) + 1).into();
    }
    out
}

/// A file on a server as the disk of a vault.
struct Sent(super::sftp::File);

impl Disk for Sent {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<()> {
        let b = self.0.read_at(at, buf.len())?;
        if b.len() != buf.len() {
            bail!("the file on the server ended too soon");
        }
        buf.copy_from_slice(&b);
        Ok(())
    }

    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        self.0.write_at(buf, at)
    }

    fn flush(&self) -> Result<()> {
        self.0.sync();
        Ok(())
    }
}

fn no_longer() -> anyhow::Error {
    anyhow!("this is no longer on the server")
}

impl Servers {
    fn side(&self, ctx: &Ctx, kind: &str, server: &str, id: &str) -> Result<Side> {
        let (r, conn) = self.open(server)?;
        let item = self.items(ctx, &r, &conn, kind)?.into_iter().find(|i| i.id == id && i.version != "none").ok_or_else(no_longer)?;
        self.side_of(ctx, kind, r, conn, item)
    }

    fn side_of(&self, ctx: &Ctx, kind: &str, r: Record, conn: Arc<Conn>, item: Item) -> Result<Side> {
        let config: Value = self.read_config(ctx, &r, &conn, kind, &item.id)?;
        let mut tree = Tree::new();
        let disk = if kind == VAULTS {
            tree = read_tree(ctx, &conn, &r.path(&[kind, &item.id, DATA]))?;
            tree_mark(&tree)
        } else {
            let of = |d: &&str| item.images.iter().find(|i| i.0 == **d).map(|i| format!("{}:{}", i.1, i.2)).unwrap_or_default();
            disks_of(kind).iter().map(of).collect::<Vec<_>>().join(" ")
        };
        let mark = Mark { disk, meta: meta_of(kind, &config) };
        Ok(Side { r, conn, item, config, mark, tree })
    }

    fn claim(&self, ctx: &Ctx, kind: &str, server: &str, id: &str) -> Result<Claim> {
        let (r, conn) = self.open(server)?;
        if kind == CONTAINERS {
            self.end_old_copy(ctx, &r, &conn, id)?;
        }
        let lease = Arc::new(self.acquire_here(ctx, &r, &conn, kind, id, &new_session(), "", false)?);
        let c = Claim { lease, ctx: ctx.child(), stop: Ctx::new(), lost: Default::default(), dropped: Default::default() };
        let (lease, work, stop, lost) = (c.lease.clone(), c.ctx.clone(), c.stop.clone(), c.lost.clone());
        std::thread::spawn(move || {
            lease.keep(&stop, || {
                lost.store(true, SeqCst);
                work.cancel();
            });
        });
        Ok(c)
    }

    // The note with a copy.

    fn read_note(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, kind: &str, id: &str) -> Result<Option<Mirror>> {
        let data = match conn.files(ctx)?.read(&r.path(&[kind, id, NOTE]), 1 << 16) {
            Err(e) if is(&e, Fail::NotThere) => return Ok(None),
            d => d?,
        };
        let plain = crypt::open(&*r.derive("mirror", id), &format!("{kind}|{id}"), &data)?;
        util::from_json(&plain).map(Some)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_note(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, folder: &str, kind: &str, id: &str, n: &Mirror) -> Result<()> {
        let sealed = crypt::seal(&*r.derive("mirror", id), &format!("{kind}|{id}"), &serde_json::to_vec(n)?);
        conn.files(ctx)?.write(&r.path(&[".espcrypt", "tmp", &random_name(12)]), &path::join(&[folder, NOTE]), &sealed, 0o600)
    }

    /// Changes the note of a copy, when it still has one.
    fn edit_note(&self, ctx: &Ctx, kind: &str, server: &str, id: &str, f: impl FnOnce(&mut Mirror)) -> Result<()> {
        let (r, conn) = self.open(server)?;
        let Some(mut n) = self.read_note(ctx, &r, &conn, kind, id)? else { return Ok(()) };
        f(&mut n);
        self.write_note(ctx, &r, &conn, &r.path(&[kind, id]), kind, id, &n)
    }

    /// Whether a copy is made the same by itself from now on.
    pub fn set_twin_auto(&self, ctx: &Ctx, kind: &str, server: &str, id: &str, auto: bool) -> Result<()> {
        self.edit_note(ctx, kind, server, id, |n| n.auto = auto)
    }

    /// Both stay as they are, and are no longer kept the same.
    pub fn part_twin(&self, ctx: &Ctx, kind: &str, server: &str, id: &str) -> Result<()> {
        let (r, conn) = self.open(server)?;
        match conn.files(ctx)?.remove(&r.path(&[kind, id, NOTE])) {
            Err(e) if !is(&e, Fail::NotThere) => Err(e),
            _ => Ok(()),
        }
    }

    /// Tells the copies of something where it is now.
    fn follow(&self, ctx: &Ctx, kind: &str, old: (&str, &str), new: (&str, &str)) {
        for s in self.list().unwrap_or_default() {
            let tell = || -> Result<()> {
                let (r, conn) = self.open(&s.id)?;
                for i in self.items(ctx, &r, &conn, kind)?.iter().filter(|i| i.mirror) {
                    if self.read_note(ctx, &r, &conn, kind, &i.id)?.is_some_and(|n| (n.server.as_str(), n.item.as_str()) == old) {
                        self.edit_note(ctx, kind, &s.id, &i.id, |n| (n.server, n.item) = (new.0.into(), new.1.into()))?;
                    }
                }
                Ok(())
            };
            if let Err(e) = tell() {
                self.log("warn", format!("[Server] A copy on {} may not know where its original went: {e:#}", s.name));
            }
        }
    }

    // Copying and moving.

    /// A name that nothing else of this kind has on that server.
    fn new_name(&self, ctx: &Ctx, kind: &str, r: &Record, conn: &Arc<Conn>, there: Vec<Item>, name: &str) -> String {
        let names = Mutex::new(HashSet::new());
        each(there.into_iter().filter(|i| i.version != "none").collect(), 8, |i| {
            if let Ok(c) = self.read_config::<Value>(ctx, r, conn, kind, &i.id) {
                names.lock().insert(name_of(kind, &c).to_lowercase());
            }
        });
        let names = names.into_inner();
        let more = (2..).map(|n| format!("{name} {n}"));
        std::iter::once(name.to_string()).chain(more).find(|n| !names.contains(&n.to_lowercase())).unwrap_or_default()
    }

    /// Copies something to another server, and gives its id and its name there.
    /// finish gets the disks before anybody sees them.
    pub fn copy_across(&self, ctx: &Ctx, kind: &str, server: &str, id: &str, to: &str, how: How, finish: &dyn Fn(&Ctx, &Record, &Arc<Conn>, &str) -> Result<()>) -> Result<(String, String)> {
        let ((r, conn), (r2, conn2)) = (self.open(server)?, self.open(to)?);
        if r.id == r2.id {
            bail!("choose another server than the one it is on");
        }
        let claim = self.claim(ctx, kind, &r.id, id)?;
        let made = self.copy_claimed(&claim.ctx, kind, &r.id, id, (&r2, &conn2), how, finish);
        let (new, name) = claim.check(made)?;
        if how == How::Move {
            if kind == VAULTS {
                // Other computers can use it all the while.
                let (old, tell) = (r.path(&[kind, id, DATA]), |text: &str, done, total| self.hooks.progress(text, done, total));
                claim.check(same_tree(&claim.ctx, (&conn, &old), (&r2, &conn2, &r2.path(&[kind, &new, DATA])), &name, &tell))?;
            }
            self.follow(ctx, kind, (&r.id, id), (&r2.id, &new));
            claim.drop_item(ctx).map_err(|e| e.context(format!("it is on {} now, but {} still has the old one", r2.name, r.name)))?;
        }
        let what = if how == How::Move { "moved" } else { "copied" };
        self.log("info", format!("[Server] {name} was {what} from {} to {}", r.name, r2.name));
        self.hooks.changed();
        Ok((new, name))
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_claimed(
        &self,
        ctx: &Ctx,
        kind: &str,
        server: &str,
        id: &str,
        (r2, conn2): (&Record, &Arc<Conn>),
        how: How,
        finish: &dyn Fn(&Ctx, &Record, &Arc<Conn>, &str) -> Result<()>,
    ) -> Result<(String, String)> {
        let from = self.side(ctx, kind, server, id)?;
        let there = self.items(ctx, r2, conn2, kind)?;
        // A machine that moves stays the same one for the computers that know it.
        let new = if kind == MACHINES && how == How::Move { id.to_string() } else { new_id() };
        if there.iter().any(|i| i.id == new) {
            bail!("{} has this already", r2.name);
        }
        let mut need = from.tree.values().filter(|l| !l.dir).map(|l| l.size as i64).sum::<i64>();
        for d in disks_of(kind) {
            need += from.image(d)?.0;
        }
        if kind == MACHINES {
            // Its disk only takes what is in use.
            need = from.item.used + from.item.used / 20 + (256 << 20);
        }
        let (free, _) = free_space(&conn2.help(ctx, &["check"])?);
        if free < need {
            bail!("{} has {} free, and this needs {}", r2.name, human(free), human(need));
        }
        let name = self.new_name(ctx, kind, r2, conn2, there, &name_of(kind, &from.config));
        let mut config = from.config.clone();
        set_name(kind, &mut config, &name);
        if kind == MACHINES {
            config["machine"]["id"] = new.as_str().into();
        }
        let note = match how {
            How::Copy => None,
            How::Move => self.read_note(ctx, &from.r, &from.conn, kind, id)?,
            How::Mirror { auto } => Some(Mirror { server: from.r.id.clone(), item: id.into(), auto, last: util::unix_now(), base: from.mark.clone(), ..Default::default() }),
        };
        if kind == VAULTS {
            self.new_folder(ctx, &from, (r2, conn2), &new, &config, note)?;
        } else {
            self.new_disks(ctx, kind, &from, (r2, conn2), &new, &config, note, finish)?;
        }
        Ok((new, name))
    }

    #[allow(clippy::too_many_arguments)]
    fn new_disks(
        &self,
        ctx: &Ctx,
        kind: &str,
        from: &Side,
        (r2, conn2): (&Record, &Arc<Conn>),
        new: &str,
        config: &Value,
        note: Option<Mirror>,
        finish: &dyn Fn(&Ctx, &Record, &Arc<Conn>, &str) -> Result<()>,
    ) -> Result<()> {
        let name = name_of(kind, &from.config);
        let tell = |text: &str, done, total| self.hooks.progress(text, done, total);
        let work = || -> Result<()> {
            for d in disks_of(kind) {
                let image = from.image(d)?;
                self.make_image(ctx, conn2, kind, new, d, image.0)?;
                let to = r2.path(&[kind, new, &file_of(d)]);
                Copying { from: (&from.conn, from.path(kind, &file_of(d))), to: (conn2, to), image, head: 0, name: &name }.fill(ctx, &tell)?;
            }
            finish(ctx, r2, conn2, new)?;
            let files = conn2.files(ctx)?;
            for d in disks_of(kind) {
                files.set_modified(&r2.path(&[kind, new, &file_of(d)]), from.image(d)?.1)?;
            }
            if let Some(n) = &note {
                self.write_note(ctx, r2, conn2, &r2.path(&[kind, new]), kind, new, n)?;
            }
            self.write_config(ctx, r2, conn2, kind, new, "0", config)
        };
        work().inspect_err(|_| drop(conn2.help(&Ctx::new(), &["drop", kind, new, "0"])))
    }

    fn new_folder(&self, ctx: &Ctx, from: &Side, (r2, conn2): (&Record, &Arc<Conn>), new: &str, config: &Value, note: Option<Mirror>) -> Result<()> {
        let (name, files) = (name_of(VAULTS, &from.config), conn2.files(ctx)?);
        let tell = |text: &str, done, total| self.hooks.progress(text, done, total);
        let tmp = r2.path(&[".espcrypt", "tmp", &random_name(12)]);
        let at = |n: &str| path::join(&[&tmp, n]);
        let (src, dst) = (from.path(VAULTS, DATA), at(DATA));
        let work = || -> Result<()> {
            let conf = from.conn.files(ctx)?.read(&path::join(&[&src, CONFIG_NAME]), 1 << 16)?;
            let conf = gocrypt::with_password(&conf, from.r.vault_password(&from.item.id).as_bytes(), r2.vault_password(new).as_bytes())?;
            files.mkdir(&tmp)?;
            let _ = files.chmod(&tmp, 0o700);
            files.mkdir(&dst)?;
            files.write(&at("conf.new"), &path::join(&[&dst, CONFIG_NAME]), &conf, 0o600)?;
            let tree = same_tree(ctx, (&from.conn, &src), (r2, conn2, &dst), &name, &tell)?;
            if let Some(mut n) = note {
                if n.base.disk == from.mark.disk {
                    n.base.disk = tree_mark(&tree);
                }
                self.write_note(ctx, r2, conn2, &tmp, VAULTS, new, &n)?;
            }
            let sealed = super::lease::seal_config(&*r2.derive("config", new), VAULTS, new, config)?;
            files.write(&at("config.new"), &at(CONFIG), &sealed, 0o600)?;
            files.rename(&tmp, &r2.path(&[VAULTS, new]))
        };
        work().inspect_err(|_| drop(conn2.help(&Ctx::new(), &["rm", &tmp])))
    }

    /// Copies or moves a shared vault to another server.
    pub fn vault_across(&self, ctx: &Ctx, server: &str, id: &str, to: &str, how: How) -> Result<(String, String)> {
        if how == How::Move {
            self.close_vault(ctx, server, id)?;
        }
        self.copy_across(ctx, VAULTS, server, id, to, how, &|_, _, _, _| Ok(()))
    }

    // Another key.

    /// Writes a vault again with another key, next to the old one, which it
    /// replaces when all of it is right. It comes here and goes back encrypted.
    /// fresh gets the headers of the vault, and its size.
    pub fn renew_container(&self, ctx: &Ctx, server: &str, id: &str, s: &Secret, fresh: &dyn Fn(&dyn Disk, u64) -> Result<Fresh>) -> Result<()> {
        let (r, conn) = self.open(server)?;
        let claim = self.claim(ctx, CONTAINERS, &r.id, id)?;
        let done = self.renew_claimed(&claim.ctx, (&r, &conn), id, &claim.lease, s, fresh);
        claim.check(done)?;
        self.hooks.changed();
        Ok(())
    }

    fn renew_claimed(&self, ctx: &Ctx, (r, conn): (&Record, &Arc<Conn>), id: &str, lease: &Lease, s: &Secret, fresh: &dyn Fn(&dyn Disk, u64) -> Result<Fresh>) -> Result<()> {
        let files = conn.files(ctx)?;
        let (disk, tmp) = (r.path(&[CONTAINERS, id, &file_of("disk")]), r.path(&[".espcrypt", "tmp", &random_name(12)]));
        let old = Sent(files.open(&disk)?);
        let about = old.0.stat()?;
        let size = about.size as i64;
        let (free, _) = free_space(&conn.help(ctx, &["check"])?);
        if free < size {
            bail!("{} has {} free, and this needs {}", r.name, human(free), human(size));
        }
        let name = self.container_settings(ctx, r, conn, id)?.name;
        let fresh = fresh(&old, about.size)?;
        let work = || -> Result<()> {
            let new = Sent(files.create(&tmp)?);
            new.0.chmod(about.mode)?;
            files.resize(&tmp, about.size)?;
            let text = format!("Giving {name} a new key…");
            let tell = |done, total| self.hooks.progress(&text, done, total);
            let (step, want) = (InOrder::new(size, &tell), Mutex::new(HashMap::new()));
            try_each(ctx, (0..blocks(size)).collect(), 6, |i| {
                let (at, len) = ((i * BLOCK) as u64, block_len(size, i));
                let mut b = old.0.read_at(at, len as usize)?;
                if b.len() < len as usize {
                    bail!("the file on the server is shorter than it has to be");
                }
                fresh.turn(at, &mut b);
                // What is empty stays empty: the new file is zeros already.
                if b.iter().any(|x| *x != 0) {
                    new.0.write_at(&b, at)?;
                }
                want.lock().insert(i, sum(&b));
                step.add(len);
                Ok(())
            })?;
            new.flush()?;
            let text = format!("Checking the new {name}…");
            let tell = |done, total| self.hooks.progress(&text, done, total);
            let got = sums(ctx, conn, &tmp, size, &(0..blocks(size)).collect::<Vec<_>>(), &InOrder::new(size, &tell))?;
            if got != want.into_inner() {
                bail!("what the server has is not what was sent");
            }
            fresh.finish(&new, s)?;
            new.0.close()?;
            lease.swap(ctx, &tmp, "disk")
        };
        work().inspect_err(|_| drop(conn.help(&Ctx::new(), &["rm", &tmp])))
    }

    // Keeping two the same.

    /// Makes a copy and its original the same; false when they were already.
    /// keep says which one wins when both were changed.
    pub fn sync_twin(&self, ctx: &Ctx, kind: &str, server: &str, id: &str, keep: Option<Way>, tell: Tell) -> Result<bool> {
        let (r, conn) = self.open(server)?;
        let note = self.read_note(ctx, &r, &conn, kind, id)?.context("this is not kept the same as something on another server")?;
        let one = self.claim(ctx, kind, &note.server, &note.item).map_err(|e| if is(&e, Fail::NoServer) { e.context("the server of the original is not on your espvault") } else { e })?;
        let two = self.claim(&one.ctx, kind, &r.id, id)?;
        let done = self.sync_claimed(&two.ctx, kind, id, &note, keep, (&one.lease, &two.lease), tell);
        one.check(two.check(done))
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_claimed(&self, ctx: &Ctx, kind: &str, id: &str, note: &Mirror, keep: Option<Way>, (one, two): (&Lease, &Lease), tell: Tell) -> Result<bool> {
        let server = two.record.id.as_str();
        let (a, b) = (self.side(ctx, kind, &note.server, &note.item)?, self.side(ctx, kind, server, id)?);
        let way = match way_of(kind, note, &a, &b) {
            Way::Same => Way::Same,
            w => keep.unwrap_or(w),
        };
        let (from, to, lease) = match way {
            Way::There => (&a, &b, two),
            Way::Back => (&b, &a, one),
            Way::Both => bail!(CONFLICT),
            Way::Same => {
                if note.next.is_some() || note.base != a.mark {
                    self.edit_note(ctx, kind, server, id, |n| (n.base, n.next) = (a.mark.clone(), None))?;
                }
                return Ok(false);
            }
        };
        self.edit_note(ctx, kind, server, id, |n| (n.next, n.began) = (Some((way, from.mark.clone())), util::unix_now()))?;
        let name = name_of(kind, &a.config);
        let mut mark = from.mark.clone();
        if kind == VAULTS {
            let tree = same_tree(ctx, (&from.conn, &from.path(kind, DATA)), (&to.r, &to.conn, &to.path(kind, DATA)), &name, tell)?;
            mark.disk = tree_mark(&tree);
        }
        for d in disks_of(kind) {
            let image = from.image(d)?;
            if to.image(d)? == image {
                continue;
            }
            let (src, dst) = (from.path(kind, &file_of(d)), to.path(kind, &file_of(d)));
            let mut head = 0;
            if kind == MACHINES {
                head = after_key(&from.conn.files(ctx)?, &src)?;
                if after_key(&to.conn.files(ctx)?, &dst)? != head {
                    bail!("the disks of this machine are not alike; stop the mirror and make it again");
                }
            }
            let tmp = to.r.path(&[".espcrypt", "tmp", &random_name(12)]);
            let c = Copying { from: (&from.conn, src), to: (&to.conn, dst), image, head, name: &name };
            c.renew(ctx, &tmp, lease, d, tell).map_err(|e| match self.short_of(&to.r, &to.conn, to.item.used) {
                Some(why) => e.context(why),
                None => e,
            })?;
        }
        if from.mark.meta != to.mark.meta {
            self.write_config(ctx, &to.r, &to.conn, kind, &to.item.id, &lease.session, &take_meta(kind, &from.config, &to.config))?;
        }
        self.edit_note(ctx, kind, server, id, |n| (n.base, n.next, n.last) = (mark, None, util::unix_now()))?;
        self.log("info", format!("[Server] {name} was copied from {} to {}, which are the same again", from.r.name, to.r.name));
        self.hooks.changed();
        Ok(true)
    }

    /// Why there was no room for a second copy next to the first.
    fn short_of(&self, r: &Record, conn: &Arc<Conn>, need: i64) -> Option<String> {
        let (free, _) = free_space(&conn.help(&Ctx::new().within(Duration::from_secs(20)), &["check"]).ok()?);
        (free < need).then(|| format!("{} needs {} free for a moment to do this safely, and has {}", r.name, human(need), human(free)))
    }

    /// Everything that is kept the same on two servers, and how it stands. The
    /// second is which servers do not answer.
    pub fn twins(&self, ctx: &Ctx) -> Result<(Vec<Twin>, Vec<String>)> {
        type Seen = Result<(Record, Arc<Conn>, HashMap<&'static str, Vec<Item>>), String>;
        let list = self.list()?;
        let seen: Mutex<HashMap<String, Seen>> = Mutex::default();
        each(list.clone(), 4, |s| {
            let look = || -> Result<_> {
                let ctx = ctx.within(Duration::from_secs(40));
                let (r, conn) = self.open(&s.id)?;
                let kinds = Mutex::new(HashMap::new());
                try_each(&ctx, vec![CONTAINERS, MACHINES, VAULTS], 3, |kind| {
                    let mut items = self.items(&ctx, &r, &conn, kind)?;
                    items.retain(|i| i.version != "none");
                    items.iter_mut().filter_map(|i| i.owner.as_mut()).for_each(|o| self.settle(o));
                    kinds.lock().insert(kind, items);
                    Ok(())
                })?;
                Ok((r, conn, kinds.into_inner()))
            };
            let got = look().map_err(|e| if offline(&e) { format!("{} does not answer", s.name) } else { format!("{}: {e:#}", s.name) });
            seen.lock().insert(s.id.clone(), got);
        });
        let seen = seen.into_inner();
        let mut copies = Vec::new();
        for (r, conn, kinds) in seen.values().flatten() {
            for (kind, items) in kinds {
                copies.extend(items.iter().filter(|i| i.mirror).map(|i| (r, conn, *kind, i)));
            }
        }
        let out = Mutex::new(Vec::new());
        each(copies, 6, |(r, conn, kind, item)| {
            let Ok(Some(note)) = self.read_note(ctx, r, conn, kind, &item.id) else { return };
            let mut t = Twin { kind, server: r.id.clone(), server_name: r.name.clone(), id: item.id.clone(), note, ..Default::default() };
            t.from_server = list.iter().find(|s| s.id == t.note.server).map(|s| s.name.clone()).unwrap_or_default();
            let look = |t: &mut Twin| -> Result<Stand> {
                let b = self.side_of(ctx, kind, r.clone(), conn.clone(), item.clone())?;
                t.name = name_of(kind, &b.config);
                let (r0, conn0, kinds) = match seen.get(&t.note.server) {
                    None => return Ok(Stand::Gone),
                    Some(Err(e)) => return Ok(Stand::Failed(e.clone())),
                    Some(Ok(s)) => s,
                };
                let Some(first) = kinds[kind].iter().find(|i| i.id == t.note.item) else { return Ok(Stand::Gone) };
                let open = [first, item].into_iter().filter_map(|i| i.owner.as_ref()).find(|o| !o.here);
                let a = self.side_of(ctx, kind, r0.clone(), conn0.clone(), first.clone())?;
                t.from_name = name_of(kind, &a.config);
                t.newer = way_of(kind, &t.note, &a, &b);
                if let Some(o @ Owner { pc, mine, .. }) = open {
                    if t.newer == Way::Same {
                        // What is written in it now is not seen yet.
                        t.newer = if first.owner.as_ref().is_some_and(|f| std::ptr::eq(f, o)) { Way::There } else { Way::Back };
                    }
                    return Ok(Stand::Open(if *mine { String::new() } else { pc.clone() }));
                }
                Ok(match t.newer {
                    Way::Same => Stand::Same,
                    Way::Both => Stand::Conflict,
                    _ => Stand::Changed,
                })
            };
            t.stand = look(&mut t).unwrap_or_else(|e| Stand::Failed(format!("{e:#}")));
            out.lock().push(t);
        });
        let mut out = out.into_inner();
        out.sort_by_cached_key(|t| (t.name.to_lowercase(), t.server.clone(), t.id.clone()));
        let away = seen.iter().filter(|s| s.1.is_err()).map(|s| s.0.clone()).collect();
        Ok((out, away))
    }
}

fn way_of(kind: &str, n: &Mirror, a: &Side, b: &Side) -> Way {
    let way = n.way(&a.mark, &b.mark);
    let Some((next, _)) = n.next.as_ref().filter(|_| kind == VAULTS && way == Way::Both) else { return way };
    // The files of a shared vault go one by one, so copying that was cut off
    // leaves a mix. Nobody else changed it when nothing in it is newer. The
    // clock of the server may be a little off.
    let (from, to) = if *next == Way::There { (&a.tree, &b.tree) } else { (&b.tree, &a.tree) };
    let newer = to.iter().any(|(p, l)| !l.dir && l.at + 120 >= n.began && !from.get(p).is_some_and(|f| f.same(l)));
    if newer { way } else { *next }
}

//! Copying, moving and deleting files on servers and in vaults, while the
//! screen shows how far it is.

use super::card_files::card_of;
use super::fail::{Fail, is, offline, plain};
use super::files::{Entry, Expect, Fs, TEMP};
use super::folders::{LOCAL, server_of};
use super::record::new_id;
use super::sftp::{Stopping, each};
use super::{Servers, path};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

const AT_ONCE: usize = 4;
const PATIENCE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    #[default]
    Copy,
    Move,
    Delete,
}

/// What to do when there is something with the same name already.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    Keep,
    Replace,
    Skip,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Running,
    Done,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Default)]
pub struct TransferRequest {
    pub kind: What,
    pub from: String,
    pub paths: Vec<String>,
    pub to: String,
    pub dir: String,
    pub policy: Policy,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub id: String,
    pub kind: What,
    pub from: String,
    pub to: String,
    pub dir: String,
    pub title: String,
    pub state: State,
    pub current: String,
    pub note: String,
    pub done: i64,
    pub total: i64,
    pub files_done: usize,
    pub files: usize,
    pub skipped: usize,
    pub speed: f64,
    pub errors: Vec<String>,
    pub names: Vec<String>,
    pub started: i64,
    pub ended: i64,
}

pub(super) struct Job {
    m: Arc<Servers>,
    req: TransferRequest,
    ctx: Ctx,
    ended: AtomicBool,
    now: Mutex<(Transfer, Option<Instant>)>,
    begun: Instant,
}

fn clean_dir(place: &str, dir: &str) -> String {
    if place == LOCAL { util::clean_path(dir) } else { path::remote(dir) }
}

/// Does f again for as long as the server cannot be reached.
pub(super) fn again<T>(ctx: &Ctx, waiting: impl Fn(bool), f: impl Fn() -> Result<T>) -> Result<T> {
    let till = Instant::now() + PATIENCE;
    let mut pause = Duration::from_millis(500);
    loop {
        let r = f();
        let on = !ctx.done() && Instant::now() < till && r.as_ref().is_err_and(offline);
        waiting(on);
        if !on {
            return r;
        }
        if !ctx.sleep(pause) {
            ctx.check()?;
        }
        pause = (pause * 2).min(Duration::from_secs(5));
    }
}

pub(super) fn unique(ctx: &Ctx, fs: &dyn Fs, dir: &str, name: &str) -> Result<String> {
    let have: HashSet<String> = fs.list(ctx, dir)?.iter().map(|e| e.name.to_lowercase()).collect();
    Ok(free_name(&have, name))
}

fn free_name(have: &HashSet<String>, name: &str) -> String {
    let free = |n: &str| !have.contains(&n.to_lowercase());
    if free(name) {
        return name.into();
    }
    let ext = extension(name);
    let stem = &name[..name.len() - ext.len()];
    (2..).map(|n| shorten(stem, &format!(" ({n}){ext}"))).find(|n| free(n)).expect("numbers go on")
}

pub(super) fn extension(name: &str) -> &str {
    let ext = util::ext(name);
    if ext == name || ext.len() > 12 {
        return "";
    }
    match name[..name.len() - ext.len()].strip_suffix(".tar") {
        Some(stem) => &name[stem.len()..],
        None => ext,
    }
}

pub(super) fn shorten(stem: &str, tail: &str) -> String {
    format!("{}{tail}", util::cut(stem, 255 - tail.len()))
}

struct Counter<'a> {
    r: super::files::Body,
    job: &'a Job,
    n: i64,
    /// Of all that went through.
    sum: Option<Sha256>,
}

impl Read for Counter<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.r.read(b)?;
        self.n += n as i64;
        if let Some(sum) = &mut self.sum {
            sum.update(&b[..n]);
        }
        self.job.change(false, |s| s.done += n as i64);
        Ok(n)
    }
}

struct Node {
    from: String,
    to: String,
    base: String,
    dir: bool,
    size: i64,
}

impl Servers {
    /// The names that are there already in the folder this goes to.
    pub fn conflicts(&self, ctx: &Ctx, req: &TransferRequest) -> Result<Vec<String>> {
        if req.kind == What::Delete {
            return Ok(vec![]);
        }
        let (src, dst) = (self.place(&req.from)?, self.place(&req.to)?);
        let have: HashSet<String> = dst.list(ctx, &req.dir)?.into_iter().map(|e| e.name).collect();
        let mut out = Vec::new();
        for p in &req.paths {
            let (dir, base) = src.split(p);
            let name = dst.safe_name(&base);
            if !(req.from == req.to && dir == clean_dir(&req.to, &req.dir)) && have.contains(&name) {
                out.push(name);
            }
        }
        Ok(out)
    }

    pub fn start_transfer(&self, mut req: TransferRequest) -> Result<Transfer> {
        if req.paths.is_empty() {
            bail!("nothing is selected");
        }
        if req.kind == What::Delete {
            (req.to, req.dir) = (req.from.clone(), String::new());
        }
        if req.from == LOCAL && (req.kind != What::Copy || req.to == LOCAL) {
            bail!("files on this computer stay where they are");
        }
        let src = self.place(&req.from)?;
        self.place(&req.to)?;
        let title = match &req.paths[..] {
            [one] => src.split(one).1,
            all => format!("{} items", all.len()),
        };
        let state = Transfer {
            id: new_id(),
            kind: req.kind,
            from: req.from.clone(),
            to: req.to.clone(),
            dir: req.dir.clone(),
            title,
            started: util::unix_now(),
            ..Default::default()
        };
        let m = self.me.upgrade().ok_or(Fail::Closed)?;
        let job = Arc::new(Job { m, req, ctx: Ctx::new(), ended: AtomicBool::new(false), now: Mutex::new((state, None)), begun: Instant::now() });
        self.now.lock().transfers.push(job.clone());
        let first = job.look();
        std::thread::spawn(move || job.go());
        Ok(first)
    }

    fn find_transfer(&self, id: &str) -> Option<Arc<Job>> {
        self.now.lock().transfers.iter().find(|t| t.now.lock().0.id == id).cloned()
    }

    pub fn transfers(&self) -> Vec<Transfer> {
        self.now.lock().transfers.iter().map(|t| t.look()).collect()
    }

    pub fn cancel_transfer(&self, id: &str) {
        if let Some(t) = self.find_transfer(id) {
            t.ctx.cancel();
        }
    }

    pub fn clear_transfers(&self) {
        self.now.lock().transfers.retain(|t| !t.ended.load(SeqCst));
    }

    /// Waits until it is ready; when ctx ends first, it is cancelled.
    pub fn wait_transfer(&self, ctx: &Ctx, id: &str) -> Result<Transfer> {
        let t = self.find_transfer(id).ok_or_else(|| anyhow!("there is no such transfer"))?;
        while !t.ended.load(SeqCst) {
            if ctx.done() {
                t.ctx.cancel();
            }
            util::sleep_ms(30);
        }
        ctx.check()?;
        Ok(t.look())
    }

    /// Tells at what goes to or from this place that it waits for it.
    pub(super) fn waits_for(&self, place: &str, on: bool) {
        let all = self.now.lock().transfers.clone();
        for t in all.iter().filter(|t| !t.ended.load(SeqCst) && (t.req.from == place || t.req.to == place)) {
            t.waits(on);
        }
    }

    pub(super) fn busy_with(&self, place: &str) -> bool {
        self.transfers().iter().any(|t| t.state == State::Running && (t.from == place || t.to == place))
    }

    pub(super) fn stop_transfers(&self, servers: &HashSet<String>) {
        let of = |t: &Job| [&t.req.from, &t.req.to].iter().any(|p| servers.contains(server_of(p)));
        let list: Vec<_> = self.now.lock().transfers.extract_if(.., |t| of(t)).collect();
        list.iter().for_each(|t| t.ctx.cancel());
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end && list.iter().any(|t| !t.ended.load(SeqCst)) {
            util::sleep_ms(20);
        }
    }
}

impl Job {
    fn look(&self) -> Transfer {
        self.now.lock().0.clone()
    }

    fn change(&self, tell: bool, f: impl FnOnce(&mut Transfer)) {
        let mut now = self.now.lock();
        let (s, told) = &mut *now;
        f(s);
        let passed = self.begun.elapsed().as_secs_f64();
        if passed > 0.5 {
            s.speed = s.done as f64 / passed;
        }
        if tell || told.is_none_or(|t| t.elapsed() > Duration::from_millis(200)) {
            *told = Some(Instant::now());
            let s = s.clone();
            drop(now);
            self.m.hooks.transfer(&s);
        }
    }

    fn go(&self) {
        let r = self.run();
        self.change(true, |s| {
            s.ended = util::unix_now();
            s.current.clear();
            s.note.clear();
            s.state = match r {
                _ if self.ctx.cancelled() => State::Cancelled,
                Err(e) => {
                    s.errors.insert(0, format!("{e:#}"));
                    State::Failed
                }
                Ok(()) if !s.errors.is_empty() => State::Failed,
                Ok(()) => State::Done,
            };
        });
        let s = self.look();
        if s.state == State::Failed {
            let kind = format!("{:?}", s.kind).to_lowercase();
            self.m.log("error", format!("[Server] {kind} of {} failed: {}", s.title, s.errors.join("; ")));
        }
        self.ended.store(true, SeqCst);
    }

    fn again<T>(&self, f: impl Fn() -> Result<T>) -> Result<T> {
        again(&self.ctx, |on| self.waits(on), f)
    }

    fn on_card(&self) -> bool {
        [&self.req.from, &self.req.to].iter().any(|p| card_of(p).is_some())
    }

    fn waits(&self, on: bool) {
        let text = match on {
            false => "",
            true if self.on_card() => "Waiting for the espvault",
            true => "Waiting for the server",
        };
        self.change(on, |s| s.note = text.into());
    }

    fn fail(&self, name: &str, e: &anyhow::Error) {
        if !self.ctx.cancelled() {
            self.change(false, |s| {
                if s.errors.len() < 50 {
                    s.errors.push(format!("{name}: {}", plain(e)));
                }
            });
        }
    }

    fn named(&self, name: String) {
        self.change(false, |s| s.names.push(name));
    }

    fn from(&self) -> Result<Arc<dyn Fs>> {
        self.m.place(&self.req.from)
    }

    fn to(&self) -> Result<Arc<dyn Fs>> {
        self.m.place(&self.req.to)
    }

    fn run(&self) -> Result<()> {
        let src = self.from()?;
        if self.req.kind != What::Delete && self.req.from != self.req.to {
            return self.across();
        }
        self.change(true, |s| s.files = self.req.paths.len());
        for p in &self.req.paths {
            let base = src.split(p).1;
            self.change(true, |s| s.current = base.clone());
            let r = if self.req.kind == What::Delete {
                self.again(|| match self.from()?.remove(&self.ctx, p, false) {
                    Err(e) if is(&e, Fail::NotThere) => Ok(()),
                    r => r,
                })
            } else {
                self.inside(&*src, p, &src.join(&self.req.dir, &base))
            };
            self.ctx.check()?;
            match r {
                Ok(()) => self.change(false, |s| s.files_done += 1),
                Err(e) => self.fail(&base, &e),
            }
        }
        Ok(())
    }

    /// Copies or moves within one place.
    fn inside(&self, fs: &dyn Fs, from: &str, to: &str) -> Result<()> {
        let (ctx, moving) = (&self.ctx, self.req.kind == What::Move);
        if from == to && moving {
            return Ok(());
        }
        let (dir, mut base) = fs.split(to);
        let mut to = to.to_string();
        let policy = if from == to { Policy::Keep } else { self.req.policy };
        let have = match fs.stat(ctx, &to) {
            Err(e) if is(&e, Fail::NotThere) => None,
            e => Some(e?),
        };
        if let Some(have) = have {
            let is_dir = fs.stat(ctx, from)?.dir;
            match policy {
                Policy::Skip | Policy::Replace if have.dir && is_dir => {
                    for e in fs.list(ctx, from)? {
                        self.inside(fs, &fs.join(from, &e.name), &fs.join(&to, &e.name))?;
                    }
                    if moving && fs.list(ctx, from).is_ok_and(|l| l.is_empty()) {
                        return fs.remove(ctx, from, true);
                    }
                    return Ok(());
                }
                Policy::Skip => {
                    self.change(false, |s| s.skipped += 1);
                    return Ok(());
                }
                Policy::Replace if !have.dir && !is_dir => {
                    if moving {
                        self.named(base);
                        return fs.rename(ctx, from, &to, true);
                    }
                    let spare = fs.join(&dir, &unique(ctx, fs, &dir, &base)?);
                    fs.copy(ctx, from, &spare)?;
                    fs.rename(ctx, &spare, &to, true).inspect_err(|_| drop(fs.remove(&Ctx::new(), &spare, false)))?;
                    self.named(base);
                    return Ok(());
                }
                _ => {}
            }
            base = unique(ctx, fs, &dir, &base)?;
            to = fs.join(&dir, &base);
        }
        for _ in 0..20 {
            let r = if moving { fs.rename(ctx, from, &to, false) } else { fs.copy(ctx, from, &to) };
            match r {
                Err(e) if is(&e, Fail::Exists) => {}
                r => return r.inspect(|()| self.named(base)),
            }
            base = unique(ctx, fs, &dir, &base)?;
            to = fs.join(&dir, &base);
        }
        Err(Fail::Exists.into())
    }

    fn scan(&self, src: &dyn Fs, dst: &dyn Fs, from: String, to: String, e: &Entry, out: &mut Vec<Node>) -> Result<()> {
        self.ctx.check()?;
        // A link inside what is copied may point back to a folder above it.
        if e.name.starts_with(TEMP) || e.dir && e.link && !out.is_empty() {
            return Ok(());
        }
        out.push(Node { from: from.clone(), to: to.clone(), base: e.name.clone(), dir: e.dir, size: e.size });
        if !e.dir {
            self.change(false, |s| (s.files, s.total) = (s.files + 1, s.total + e.size));
            return Ok(());
        }
        let list = match self.again(|| src.list(&self.ctx, &from)) {
            Ok(l) => l,
            Err(x) => {
                self.fail(&e.name, &x);
                return Ok(());
            }
        };
        let mut taken = HashSet::new();
        for c in list {
            let mut name = dst.safe_name(&c.name);
            if name != c.name {
                name = free_name(&taken, &name);
            }
            taken.insert(name.to_lowercase());
            self.scan(src, dst, src.join(&from, &c.name), dst.join(&to, &name), &c, out)?;
        }
        Ok(())
    }

    fn across(&self) -> Result<()> {
        let (ctx, src, dst) = (&self.ctx, self.from()?, self.to()?);
        let mut all = Vec::new();
        for p in &self.req.paths {
            let (dir, base) = src.split(p);
            if base == dir || base == "/" || base == "." {
                self.fail(p, &anyhow!("a whole disk cannot be copied"));
                continue;
            }
            let e = match self.again(|| src.stat(ctx, p)) {
                Ok(e) => Entry { name: base.clone(), ..e },
                Err(e) => {
                    self.fail(&base, &e);
                    continue;
                }
            };
            let mut name = dst.safe_name(&base);
            if self.req.policy == Policy::Keep {
                name = self.again(|| unique(ctx, &*dst, &self.req.dir, &name))?;
            }
            self.named(name.clone());
            self.scan(&*src, &*dst, p.clone(), dst.join(&self.req.dir, &name), &e, &mut all)?;
        }
        // What is there already may be skipped, so then only the largest counts.
        let sizes = all.iter().filter(|n| !n.dir).map(|n| n.size);
        let need = if self.req.policy == Policy::Keep { sizes.sum() } else { sizes.max().unwrap_or(0) };
        self.again(|| dst.has_room(need))?;
        let mut bad = HashSet::new();
        let mut files = Vec::new();
        for n in &all {
            if bad.contains(&dst.split(&n.to).0) {
                if n.dir {
                    bad.insert(n.to.clone());
                }
                continue;
            }
            if !n.dir {
                files.push(n);
                continue;
            }
            let made = self.again(|| match dst.mkdir(ctx, &n.to) {
                Err(e) if is(&e, Fail::Exists) => if dst.stat(ctx, &n.to)?.dir { Ok(()) } else { Err(e) },
                r => r,
            });
            ctx.check()?;
            if let Err(e) = made {
                bad.insert(n.to.clone());
                self.fail(&n.base, &e);
            }
        }
        // A board does one thing at a time.
        each(files, if self.on_card() { 1 } else { AT_ONCE }, |n| {
            if !ctx.done()
                && let Err(e) = self.file(n)
            {
                self.fail(&n.base, &e);
            }
        });
        ctx.check()?;
        if self.req.kind == What::Move {
            for n in all.iter().rev().filter(|n| n.dir) {
                if self.again(|| src.list(ctx, &n.from)).is_ok_and(|l| l.is_empty()) {
                    let _ = src.remove(ctx, &n.from, true);
                }
            }
        }
        Ok(())
    }

    fn file(&self, n: &Node) -> Result<()> {
        self.change(false, |s| s.current = n.base.clone());
        let place = Mutex::new(n.to.clone());
        self.again(|| {
            let mut to = place.lock();
            for _ in 0..20 {
                match self.file_once(n, &mut to) {
                    Err(e) if is(&e, Fail::Exists) => {}
                    r => return r,
                }
            }
            Err(Fail::Exists.into())
        })
    }

    /// The SHA-256 of a file that was just written.
    fn sum_of(&self, fs: &dyn Fs, name: &str) -> Result<Vec<u8>> {
        if self.req.to == LOCAL {
            // First on the disk, as the original may go after this.
            std::fs::OpenOptions::new().write(true).open(name)?.sync_all()?;
        }
        let (mut file, _) = fs.open(&self.ctx, name)?;
        let (mut file, mut sum, mut part) = (Stopping(&self.ctx, &mut file), Sha256::new(), vec![0; 256 << 10]);
        loop {
            match file.read(&mut part)? {
                0 => return Ok(sum.finalize().to_vec()),
                n => sum.update(&part[..n]),
            }
        }
    }

    fn file_once(&self, n: &Node, to: &mut String) -> Result<()> {
        let (ctx, src, dst) = (&self.ctx, self.from()?, self.to()?);
        let mut expect = Expect::Nothing;
        match dst.stat(ctx, to) {
            Err(e) if is(&e, Fail::NotThere) => {}
            Err(e) => return Err(e),
            Ok(_) if self.req.policy == Policy::Skip => {
                self.change(false, |s| (s.skipped, s.total) = (s.skipped + 1, s.total - n.size));
                return Ok(());
            }
            Ok(have) if self.req.policy == Policy::Replace && !have.dir => expect = Expect::Any,
            Ok(_) => {
                let (dir, base) = dst.split(to);
                *to = dst.join(&dir, &unique(ctx, &*dst, &dir, &base)?);
            }
        }
        let moving = self.req.kind == What::Move;
        let version = if moving { src.version(ctx, &n.from)? } else { String::new() };
        let (r, e) = src.open(ctx, &n.from)?;
        // Reading a file of this computer or a server again takes no time next to
        // the card; reading the card again does, so only when the original goes.
        let compare = card_of(&self.req.from).is_some() || moving && self.on_card();
        let mut c = Counter { r, job: self, n: 0, sum: compare.then(Sha256::new) };
        let r = dst.write(ctx, to, &mut c, Some(e.modified), &expect);
        let (count, sum) = (c.n, c.sum.take());
        drop(c);
        if let Err(e) = r {
            self.change(false, |s| s.done -= count);
            return Err(e);
        }
        if let Some(sum) = sum {
            self.change(true, |s| s.note = "Comparing the copy with the original".into());
            let same = self.again(|| self.sum_of(&*dst, to));
            self.change(true, |s| s.note.clear());
            if same? != sum.finalize()[..] {
                let _ = if self.req.to == LOCAL { Ok(std::fs::remove_file(&*to)?) } else { dst.remove(ctx, to, false) };
                bail!("the copy was not the same as the original, so it was removed; the original is still there");
            }
        }
        self.change(false, |s| (s.files_done, s.total) = (s.files_done + 1, s.total + count - n.size));
        if moving {
            if self.again(|| src.version(ctx, &n.from))? != version {
                return Err(Fail::Changed.with(", so it was copied but not removed"));
            }
            return src.remove(ctx, &n.from, false);
        }
        Ok(())
    }
}

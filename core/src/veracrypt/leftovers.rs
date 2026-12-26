//! On macOS VeraCrypt opens a vault through a share on this computer, which a
//! FUSE-T server called go-nfsv4 gives. VeraCrypt 1.26.29 does not stop that
//! server when the vault is closed (CVE-2026-108982). Then the closed vault can
//! still be read through it, and because every server answers to the name
//! "fuse-t", macOS may ask an old one for the next vault. So espcrypt stops the
//! ones that no open vault uses.

use super::command;
use crate::proc::{self, Ctx};
use crate::util::{real_path, sleep_ms};
use anyhow::{Result, bail};
use parking_lot::Mutex;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// The age from which a server without a share is a leftover, and not one that
/// a vault is being opened with: VeraCrypt waits 5 seconds for a share.
const SETTLED: u64 = 12;

#[derive(Clone, Debug, PartialEq)]
struct Process {
    pid: i32,
    parent: i32,
    group: i32,
    user: u32,
    age: u64,
    command: String,
}

impl Process {
    fn same(&self, o: &Process) -> bool {
        self.pid == o.pid && self.command == o.command
    }

    /// The name of the share that it serves.
    fn share(&self) -> Option<String> {
        let c = SHARE_SERVER.captures(&self.command)?;
        Some(SHARE_NAME.find(&c[1])?.as_str().to_string())
    }
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a good pattern")
}

// Up to 1.26.29 the shares are called mnt1, mnt2 and so on, later mnt-a8Xk2...
static SHARE_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"\.veracrypt_aux_mnt(?:\d+|-\w+)"));
static SHARE_SERVER: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|/)go-nfsv4\S*\s.*(/\S*/\.veracrypt_aux_mnt\S+)\s*$"));
static SHARE_MOUNT: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^\S*fuse-t\S* on (/\S*/\.veracrypt_aux_mnt\S+) \((?:smbfs|nfs)\b"));
static TEXT_MOUNT: LazyLock<Regex> = LazyLock::new(|| re(r"/VeraCrypt\.app/Contents/MacOS/VeraCrypt --text .*--mount "));

/// Reads [[days-]hours:]minutes:seconds.
fn age(s: &str) -> Option<u64> {
    let (days, rest) = s.split_once('-').unwrap_or(("0", s));
    let parts = rest.split(':').map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    Some(days.parse::<u64>().ok()? * 86400 + parts.iter().fold(0, |t, p| t * 60 + p))
}

/// What runs and what is open at one moment.
#[derive(Default)]
struct Scene {
    processes: Vec<Process>,
    mounts: String,
    images: String,
    /// The shares in them, mounted or with an open disk.
    used: HashSet<String>,
}

fn ask(ctx: &Ctx, name: &str, args: &[&str]) -> Result<String> {
    let o = proc::run(&ctx.within(Duration::from_secs(8)), command(name).args(args), None)?;
    if o.ok() { Ok(o.out) } else { bail!("{}", o.both()) }
}

fn running(ctx: &Ctx) -> Result<Vec<Process>> {
    let out = ask(ctx, "/bin/ps", &["-axww", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "uid=", "-o", "etime=", "-o", "command="])?;
    let line = |l: &str| {
        let mut rest = l;
        let mut word = || {
            let (w, r) = rest.trim_start().split_once(' ')?;
            rest = r;
            Some(w)
        };
        let (pid, parent, group, user) = (word()?.parse().ok()?, word()?.parse().ok()?, word()?.parse().ok()?, word()?.parse().ok()?);
        let age = age(word()?)?;
        let command = rest.trim().to_string();
        (pid > 1 && !command.is_empty()).then_some(Process { pid, parent, group, user, age, command })
    };
    Ok(out.lines().filter_map(line).collect())
}

/// Fails when one of them is unknown.
fn look(ctx: &Ctx) -> Result<Scene> {
    std::thread::scope(|s| {
        let p = s.spawn(|| running(ctx));
        let m = s.spawn(|| ask(ctx, "/sbin/mount", &[]));
        let i = s.spawn(|| ask(ctx, "/usr/bin/hdiutil", &["info"]));
        let (processes, mounts, images) = (p.join().expect("no panic")?, m.join().expect("no panic")?, i.join().expect("no panic")?);
        let used = SHARE_NAME.find_iter(&mounts).chain(SHARE_NAME.find_iter(&images)).map(|m| m.as_str().to_string()).collect();
        Ok(Scene { processes, mounts, images, used })
    })
}

fn still(list: &[Process], now: &[Process]) -> Vec<Process> {
    list.iter().filter(|p| now.iter().any(|n| n.same(p))).cloned().collect()
}

impl Scene {
    fn mounted(&self, dir: &str) -> bool {
        !dir.is_empty() && self.mounts.contains(&format!(" on {dir} ("))
    }

    /// The mounted shares without a server: macOS keeps trying to connect to
    /// it, and nothing in them can be read or saved any more.
    fn orphans(&self) -> Vec<String> {
        let mut served = HashSet::new();
        for p in &self.processes {
            match p.share() {
                Some(name) => drop(served.insert(name)),
                // It may be the server of any share.
                None if p.command.contains("go-nfsv4") => return Vec::new(),
                None => {}
            }
        }
        let dirs = SHARE_MOUNT.captures_iter(&self.mounts).map(|c| c[1].to_string());
        dirs.filter(|d| !SHARE_NAME.find(d).is_some_and(|n| served.contains(n.as_str()))).collect()
    }

    /// The disk that macOS made of the image in a share.
    fn disk(&self, dir: &str) -> Option<&str> {
        let (_, rest) = self.images.split_once(&format!(" {dir}/"))?;
        rest.lines().take_while(|l| !l.starts_with("=====")).find(|l| l.starts_with("/dev/disk"))?.split_whitespace().next()
    }

    /// VeraCrypt has nothing open at all.
    fn idle(&self) -> bool {
        !self.mounts.contains("veracrypt_aux") && !self.images.contains("veracrypt_aux")
    }

    /// The processes of the shares that were open and are not any more: those
    /// of the vault that was just closed.
    fn closing(&self, now: &Scene) -> Vec<Process> {
        let gone = |p: &&Process| {
            p.share().is_some_and(|n| self.used.contains(&n) && !now.used.contains(&n)) || now.idle() && TEXT_MOUNT.is_match(&p.command)
        };
        self.processes.iter().filter(gone).cloned().collect()
    }

    /// The servers that nothing uses, and the parts of VeraCrypt that belong to
    /// them. closed are known to be done, whatever their age.
    fn leftovers(&self, closed: &[Process]) -> (Vec<Process>, Vec<Process>) {
        let me = unsafe { libc::getuid() };
        let done = |p: &Process| p.user == me && (p.age >= SETTLED || closed.iter().any(|c| c.same(p)));
        let servers: Vec<Process> =
            self.processes.iter().filter(|p| p.share().is_some_and(|n| !self.used.contains(&n)) && done(p)).cloned().collect();
        let helper = |p: &&Process| {
            p.parent == 1 && TEXT_MOUNT.is_match(&p.command) && (servers.iter().any(|s| s.group == p.group) || self.idle()) && done(p)
        };
        let helpers = if servers.is_empty() { Vec::new() } else { self.processes.iter().filter(helper).cloned().collect() };
        (servers, helpers)
    }
}

/// Waits until the processes are gone, and gives the ones that are not.
fn ended(ctx: &Ctx, mut list: Vec<Process>, wait: Duration) -> Vec<Process> {
    let end = Instant::now() + wait;
    while !list.is_empty() {
        // Without a list nobody can tell who they are now.
        let Ok(now) = running(ctx) else { return Vec::new() };
        list = still(&list, &now);
        if Instant::now() > end {
            break;
        }
        sleep_ms(150);
    }
    list
}

fn signal(list: &[Process], sig: i32) {
    for p in list {
        unsafe { libc::kill(p.pid, sig) };
    }
}

/// Whether a server still has a share open somewhere.
fn connected(ctx: &Ctx, p: &Process) -> bool {
    let pid = p.pid.to_string();
    let args = ["-nP", "-a", "-p", &pid, "-iTCP", "-sTCP:ESTABLISHED", "-t"];
    // lsof also fails when it finds nothing. Without an answer, leave it alone.
    match proc::run(&ctx.within(Duration::from_secs(8)), command("/usr/sbin/lsof").args(args), None) {
        Ok(o) => !o.out.trim().is_empty() || !o.ok() && o.status.code() != Some(1),
        Err(_) => true,
    }
}

/// Whether a share still gives anything.
fn answers(dir: &str) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = dir.to_string();
    std::thread::spawn(move || {
        let r = std::fs::read_dir(dir);
        tx.send(r.is_ok() || r.is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied))
    });
    rx.recv_timeout(Duration::from_secs(10)).unwrap_or(false)
}

/// Takes away the shares whose server is gone and stops the servers of vaults
/// that are closed. Gives how many there were.
pub fn cleanup(ctx: &Ctx) -> usize {
    let mut n = 0;
    if let Ok(s) = look(ctx) {
        for dir in s.orphans().iter().filter(|d| !answers(d)) {
            if let Some(disk) = s.disk(dir) {
                let _ = ask(ctx, "/usr/bin/hdiutil", &["detach", disk, "-force"]);
            }
            n += usize::from(ask(ctx, "/sbin/umount", &["-f", dir]).is_ok());
        }
    }
    n + end_leftovers(ctx, None)
}

/// before is how it was when a vault was still open.
fn end_leftovers(ctx: &Ctx, before: Option<&Scene>) -> usize {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock();
    let Ok(now) = look(ctx) else { return 0 };
    let closed = before.map(|b| b.closing(&now)).unwrap_or_default();
    let (mut servers, helpers) = now.leftovers(&closed);
    if servers.is_empty() {
        return 0;
    }
    // VeraCrypt 1.26.30 and later stop them, which can take a moment.
    let left = ended(ctx, [servers.clone(), helpers.clone()].concat(), Duration::from_secs(1));
    servers = still(&servers, &left);
    if !now.idle() {
        // Another vault is open. macOS may have gone to this server for it.
        servers.retain(|p| !connected(ctx, p));
    }
    // Asked nicely, a server also takes back its name on the network.
    signal(&servers, libc::SIGTERM);
    signal(&ended(ctx, servers.clone(), Duration::from_secs(2)), libc::SIGKILL);
    signal(&ended(ctx, helpers, Duration::from_secs(1)), libc::SIGKILL);
    servers.len()
}

/// Closes a vault and stops what it leaves behind.
pub fn close_one(ctx: &Ctx, target: &str, close: impl Fn() -> Result<()>) -> Result<()> {
    let before = look(ctx);
    let mut out = close();
    let Ok(before) = before else { return out };
    let ctx = Ctx::new();
    let dir = real_path(Path::new(target)).to_string_lossy().into_owned();
    if out.is_err() && before.mounted(&dir) && look(&ctx).is_ok_and(|now| !now.mounted(&dir)) {
        out = Ok(()); // it is closed; only its server did not stop in time
    }
    if out.is_ok() {
        end_leftovers(&ctx, Some(&before));
    }
    out
}

/// Whether VeraCrypt has something open.
pub fn any_open(ctx: &Ctx) -> bool {
    look(ctx).is_ok_and(|s| !s.idle())
}

/// The version of FUSE-T, or empty when it is not known.
pub fn fuse_t_version() -> String {
    let link = std::fs::read_link("/Library/Application Support/fuse-t/bin/go-nfsv4").unwrap_or_default();
    let name = link.file_name().unwrap_or_default().to_string_lossy().into_owned();
    name.split_once("go-nfsv4-").map(|(_, v)| v.to_string()).unwrap_or_default()
}

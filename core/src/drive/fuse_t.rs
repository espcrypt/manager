//! Before 0.0.136 espcrypt opened vaults on a Mac with VeraCrypt, which does
//! that through a share on this computer: a FUSE-T server called go-nfsv4 gives
//! it, under the name "fuse-t" or as 127.0.0.1. VeraCrypt 1.26.29 does not stop
//! that server when the vault is closed (CVE-2026-108982): the closed vault can
//! then still be read through it. And when a server is gone but its share is
//! not, macOS keeps saying that there is a problem with that server. It also
//! says so when a server that still runs takes nobody else.

use crate::proc::{Ctx, run};
use anyhow::{Result, bail};
use regex_lite::Regex;
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

/// A server without a share is a leftover from this age, in seconds. Before
/// that a vault may be opening: VeraCrypt waits 5 seconds for a share.
const SETTLED: u64 = 12;

#[derive(Clone, PartialEq)]
struct Process {
    pid: i32,
    parent: i32,
    group: i32,
    user: u32,
    age: u64,
    command: String,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("a good pattern")
}

// Up to 1.26.29 the shares are called mnt1, mnt2 and so on, later mnt-a8Xk2...
static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"\.veracrypt_aux_mnt(?:\d+|-\w+)"));
static SERVER: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|/)go-nfsv4\S*\s.*(/\S*/\.veracrypt_aux_mnt\S+)\s*$"));
static MOUNT: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^.* on (/\S*/\.veracrypt_aux_mnt\S+) \((?:smbfs|nfs)\b"));
static OPENER: LazyLock<Regex> = LazyLock::new(|| re(r"/VeraCrypt\.app/Contents/MacOS/VeraCrypt --text .*--mount "));

fn name(s: &str) -> Option<&str> {
    NAME.find(s).map(|m| m.as_str())
}

impl Process {
    /// The name of the share that it serves.
    fn share(&self) -> Option<&str> {
        SERVER.captures(&self.command).and_then(|c| name(c.get(1)?.as_str()))
    }
}

/// Reads [[days-]hours:]minutes:seconds.
fn age(s: &str) -> Option<u64> {
    let (days, rest) = s.split_once('-').unwrap_or(("0", s));
    let time = rest.split(':').try_fold(0, |t, p| Some(t * 60 + p.parse::<u64>().ok()?))?;
    Some(days.parse::<u64>().ok()? * 86400 + time)
}

/// Reads what ps says about one process.
fn process(line: &str) -> Option<Process> {
    let mut rest = line;
    let mut word = || {
        let (word, after) = rest.trim_start().split_once(' ')?;
        rest = after;
        Some(word)
    };
    let (pid, parent, group) = (word()?.parse().ok()?, word()?.parse().ok()?, word()?.parse().ok()?);
    let (user, age) = (word()?.parse().ok()?, age(word()?)?);
    Some(Process { pid, parent, group, user, age, command: rest.trim().into() }).filter(|p| pid > 1 && !p.command.is_empty())
}

fn ask(ctx: &Ctx, program: &str, args: &[&str]) -> Result<String> {
    let o = run(&ctx.within(Duration::from_secs(8)), Command::new(program).args(args), None)?;
    if o.ok() { Ok(o.out) } else { bail!("{}", o.both()) }
}

fn running(ctx: &Ctx) -> Result<Vec<Process>> {
    let args = ["-axww", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "uid=", "-o", "etime=", "-o", "command="];
    Ok(ask(ctx, "/bin/ps", &args)?.lines().filter_map(process).collect())
}

/// What runs and what is open at one moment.
struct Scene {
    processes: Vec<Process>,
    mounts: String,
    images: String,
}

impl Scene {
    /// Fails when one of them is not known. None when there is nothing of
    /// FUSE-T here.
    fn look(ctx: &Ctx) -> Result<Option<Scene>> {
        let (processes, mounts) = (running(ctx)?, ask(ctx, "/sbin/mount", &[])?);
        if !mounts.contains("veracrypt_aux") && !processes.iter().any(|p| p.share().is_some()) {
            return Ok(None);
        }
        Ok(Some(Scene { processes, mounts, images: ask(ctx, "/usr/bin/hdiutil", &["info"])? }))
    }

    /// Whether a share is mounted, or a disk in it is open.
    fn used(&self, share: &str) -> bool {
        NAME.find_iter(&self.mounts).chain(NAME.find_iter(&self.images)).any(|m| m.as_str() == share)
    }

    /// VeraCrypt has nothing open at all.
    fn idle(&self) -> bool {
        !self.mounts.contains("veracrypt_aux") && !self.images.contains("veracrypt_aux")
    }

    /// The mounted shares without a server: nothing in them can be read or
    /// saved any more.
    fn orphans(&self) -> Vec<&str> {
        if self.processes.iter().any(|p| p.command.contains("go-nfsv4") && p.share().is_none()) {
            // That may be the server of any share.
            return Vec::new();
        }
        let served = |dir: &str| self.processes.iter().any(|p| p.share() == name(dir));
        self.shares().filter(|d| !served(d)).collect()
    }

    /// The folders where a share is mounted.
    fn shares(&self) -> impl Iterator<Item = &str> {
        MOUNT.captures_iter(&self.mounts).filter_map(|c| Some(c.get(1)?.as_str()))
    }

    /// The mounted shares that still have a server, but no open disk: their
    /// vault is closed.
    fn empty(&self, me: u32) -> Vec<&str> {
        let open = |share: &str| NAME.find_iter(&self.images).any(|m| m.as_str() == share);
        let settled = |share: &str| {
            let mut servers = self.processes.iter().filter(|p| p.share() == Some(share)).peekable();
            servers.peek().is_some() && servers.all(|p| p.user == me && p.age >= SETTLED)
        };
        self.shares().filter(|d| name(d).is_some_and(|s| !open(s) && settled(s))).collect()
    }

    /// The disk that macOS made of the file in a share.
    fn disk(&self, dir: &str) -> Option<&str> {
        let (_, rest) = self.images.split_once(&format!(" {dir}/"))?;
        rest.lines().take_while(|l| !l.starts_with("=====")).find(|l| l.starts_with("/dev/disk"))?.split_whitespace().next()
    }

    /// The servers that nothing uses, and the parts of VeraCrypt that belong to
    /// them.
    fn leftovers(&self, me: u32) -> (Vec<Process>, Vec<Process>) {
        let old = |p: &&Process| p.user == me && p.age >= SETTLED;
        let servers: Vec<_> = self.processes.iter().filter(old).filter(|p| p.share().is_some_and(|s| !self.used(s))).cloned().collect();
        let theirs = |p: &&Process| servers.iter().any(|s| s.group == p.group) || self.idle() && !servers.is_empty();
        let opener = |p: &&Process| p.parent == 1 && OPENER.is_match(&p.command);
        let openers = self.processes.iter().filter(old).filter(opener).filter(theirs).cloned().collect();
        (servers, openers)
    }
}

/// Waits until the processes are gone, and gives the ones that are not.
fn ended(ctx: &Ctx, mut list: Vec<Process>, wait: u32) -> Vec<Process> {
    for _ in 0..wait * 5 {
        // Without a list nobody can tell who they are now.
        let Ok(now) = running(ctx) else { return Vec::new() };
        list.retain(|p| now.iter().any(|n| n.pid == p.pid && n.command == p.command));
        if list.is_empty() || !ctx.sleep(Duration::from_millis(200)) {
            break;
        }
    }
    list
}

fn signal(list: &[Process], sig: i32) {
    for p in list {
        // SAFETY: this only sends a signal.
        unsafe { libc::kill(p.pid, sig) };
    }
}

/// Whether a server still has a share open somewhere.
fn connected(ctx: &Ctx, p: &Process) -> bool {
    let pid = p.pid.to_string();
    let args = ["-nP", "-a", "-p", &pid, "-iTCP", "-sTCP:ESTABLISHED", "-t"];
    // lsof also fails when it finds nothing. Without an answer, leave it alone.
    match run(&ctx.within(Duration::from_secs(8)), Command::new("/usr/sbin/lsof").args(args), None) {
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

/// Takes away the shares whose server is gone, and stops the servers of vaults
/// that are closed. Gives how many there were, or None when there is nothing of
/// FUSE-T here.
pub fn clean_up(ctx: &Ctx) -> Result<Option<usize>> {
    let Some(s) = Scene::look(ctx)? else { return Ok(None) };
    // SAFETY: this only tells who runs this.
    let me = unsafe { libc::getuid() };
    let mut n = 0;
    for dir in s.orphans().into_iter().filter(|d| !answers(d)) {
        if let Some(disk) = s.disk(dir) {
            let _ = ask(ctx, "/usr/bin/hdiutil", &["detach", disk, "-force"]);
        }
        n += usize::from(ask(ctx, "/sbin/umount", &["-f", dir]).is_ok());
    }
    for dir in s.empty(me) {
        // Without force it stays when something uses it after all.
        let args = if answers(dir) { vec![dir] } else { vec!["-f", dir] };
        let _ = ask(ctx, "/sbin/umount", &args);
    }
    let Some(s) = Scene::look(ctx)? else { return Ok(Some(n)) };
    let (mut servers, openers) = s.leftovers(me);
    if !s.idle() {
        // Another vault is open. macOS may have gone to this server for it.
        servers.retain(|p| !connected(ctx, p));
    }
    if servers.is_empty() {
        return Ok(Some(n));
    }
    // Asked nicely, a server also takes back its name on the network.
    signal(&servers, libc::SIGTERM);
    signal(&ended(ctx, servers.clone(), 2), libc::SIGKILL);
    // VeraCrypt stops by itself when its server is gone.
    signal(&ended(ctx, openers, 1), libc::SIGKILL);
    Ok(Some(n + servers.len()))
}

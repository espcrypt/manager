//! An open vault is held by a small process of its own: that decrypts what
//! programs read and encrypts what they write. So a vault stays open when the
//! command line is done, and is closed in order when espcrypt crashes.
//!
//! Vaults on a server have a keeper for this (see server::keeper), which opens
//! them in the same way.

use crate::apart;
use crate::drive::{Ask, Drive, Held};
use crate::linuxsys::{NeedsPassword, needs_password};
use crate::proc::Ctx;
use crate::util;
use crate::veracrypt::{BadHeader, Disk, Header, Secret, Volume, bad_header};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const HOLDER: &str = "--espcrypt-vault-holder";

/// Everything that is needed to open a vault as a drive.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Key {
    /// The first one that fits counts.
    pub secrets: Vec<Secret>,
    /// Empty when it is not known.
    pub hash: String,
    pub encryption: String,
    pub read_only: bool,
    pub ask: Ask,
}

/// An open vault, as the one that asked for it hears.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ready {
    pub target: String,
    /// Which of the secrets it was.
    pub which: usize,
    /// Its key could be read by who has the file (see Bare).
    pub bare: bool,
}

/// Why a vault did not open, for another process.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Why {
    Secret,
    Admin,
    Other,
}

impl Why {
    pub fn of(e: &anyhow::Error) -> Why {
        match e {
            e if bad_header(e) => Why::Secret,
            e if needs_password(e) => Why::Admin,
            _ => Why::Other,
        }
    }

    pub fn error(self, text: String) -> anyhow::Error {
        match self {
            Why::Secret => BadHeader.into(),
            Why::Admin => NeedsPassword.into(),
            Why::Other => anyhow!(text),
        }
    }
}

impl Key {
    fn header(&self, disk: &dyn Disk, size: u64) -> Result<(Header, usize)> {
        for (i, s) in self.secrets.iter().enumerate() {
            match Header::open(disk, size, s, &self.hash, &self.encryption) {
                Err(e) if bad_header(&e) => {}
                other => return Ok((other?, i)),
            }
        }
        Err(BadHeader.into())
    }

    /// Opens a vault of size bytes as a drive of this process, that other
    /// processes find under path.
    pub fn open(&self, ctx: &Ctx, disk: Arc<dyn Disk>, size: u64, path: &str, log: crate::drive::Log) -> Result<(Arc<Held>, Ready)> {
        let (h, which) = self.header(&*disk, size)?;
        ctx.check()?;
        if h.bare.is_some() && !self.read_only {
            let done = h.repair(&*disk, size, &self.secrets[which]);
            log(done.map_or_else(|e| format!("the header is still not encrypted: {e:#}"), |()| "the header was not encrypted, and is now".into()));
        }
        let drive = Drive::open(ctx, Volume::new(disk, &h, self.read_only)?, &self.ask, log)?;
        let held = Held::new(drive, path)?;
        let target = held.target().to_string();
        Ok((held, Ready { target, which, bare: h.bare.is_some() }))
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Job {
    path: String,
    key: Key,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "lowercase")]
enum News {
    Log { text: String },
    Ready(Ready),
    Failed { why: Why, text: String },
}

/// Opens a vault file for as long as it is a drive. Others can still read it,
/// to make a copy.
pub(super) fn take(path: &str, read_only: bool) -> Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(!read_only);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FILE_SHARE_READ};
        o.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OVERLAPPED);
    }
    let taken = "this vault is already open in another program, such as VeraCrypt; close it there first";
    let f = match o.open(path) {
        Err(e) if cfg!(windows) && e.raw_os_error() == Some(32) => bail!("{taken}"),
        f => f.with_context(|| format!("{path} does not open"))?,
    };
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // VeraCrypt takes its files in the same way.
        // SAFETY: all zeros is the whole file; f is open.
        let ok = unsafe {
            let mut l: libc::flock = std::mem::zeroed();
            l.l_type = if read_only { libc::F_RDLCK } else { libc::F_WRLCK } as _;
            libc::fcntl(f.as_raw_fd(), libc::F_SETLK, &l)
        };
        let busy = [Some(libc::EACCES), Some(libc::EAGAIN)];
        if ok < 0 && busy.contains(&std::io::Error::last_os_error().raw_os_error()) {
            bail!("{taken}");
        }
    }
    Ok(f)
}

/// What take gives, as the disk of a vault.
pub(super) fn disk_of(f: Arc<File>) -> Arc<dyn Disk> {
    #[cfg(windows)]
    return Arc::new(super::many::Many(f));
    #[cfg(not(windows))]
    f
}

/// The main function of the process that holds a vault.
pub fn run_holder() -> i32 {
    let mut from = BufReader::new(std::io::stdin());
    let mut line = Zeroizing::new(String::new());
    let job = from.read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Job>(&line).ok());
    drop(line);
    let Some(Job { path, key }) = job else { return 1 };
    let say = |n: &News| {
        let mut out = std::io::stdout();
        let _ = writeln!(out, "{}", serde_json::to_string(n).unwrap_or_default()).and_then(|()| out.flush());
    };
    let asked = Ctx::new();
    let ctx = asked.clone();
    std::thread::spawn(move || {
        // It only ends when nobody waits for the vault any more.
        let _ = from.read_to_end(&mut Vec::new());
        ctx.cancel();
    });
    let open = || {
        let f = Arc::new(take(&path, key.read_only)?);
        let size = f.metadata()?.len();
        let disk = disk_of(f.clone());
        let (held, ready) = key.open(&asked, disk, size, &path, Arc::new(move |text| say(&News::Log { text })))?;
        // Then the file is free for who hears that the vault is closed.
        held.at_close(move || {
            if !f.metadata().is_ok_and(|m| m.permissions().readonly()) {
                let _ = f.sync_all();
            }
            Ok(())
        });
        Ok((held, ready))
    };
    let (held, ready) = match open() {
        Ok(x) => x,
        Err(e) => {
            say(&News::Failed { why: Why::of(&e), text: format!("{e:#}") });
            return 1;
        }
    };
    drop(key);
    let h = held.clone();
    apart::on_stop(move || drop(h.close(true)));
    say(&News::Ready(ready));
    held.wait_closed();
    // Who asked for it still has to hear that it is closed.
    util::sleep_ms(500);
    0
}

/// Opens a vault file of this computer in a process of its own.
pub(super) fn start(ctx: &Ctx, path: &str, key: &Key, log: impl Fn(String) + Send + 'static) -> Result<Ready> {
    let (to, from) = apart::start(HOLDER, &Job { path: path.into(), key: key.clone() })?;
    let (tell, said) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            match serde_json::from_str(&line) {
                Ok(News::Log { text }) => log(text),
                Ok(News::Ready(r)) => return drop(tell.send(Ok(r))),
                Ok(News::Failed { why, text }) => return drop(tell.send(Err(why.error(text)))),
                Err(_) => {}
            }
        }
        let _ = tell.send(Err(anyhow!("the part of espcrypt that opens vaults stopped")));
    });
    // The process gives up when this goes away before it is ready.
    let _to = to;
    loop {
        match said.recv_timeout(Duration::from_millis(100)) {
            Ok(r) => return r,
            Err(_) => ctx.check()?,
        }
    }
}

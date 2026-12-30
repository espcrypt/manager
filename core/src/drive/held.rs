//! A drive that the other processes of espcrypt can find and close.

use super::{Drive, there};
use crate::httpd::{self, Reply, Request, Served};
use crate::util::{self, process_alive, same_path};
use crate::{config, drive};
use anyhow::{Context, Result, bail};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// What the file about an open vault tells.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Open {
    /// The vault: its file, or where it is on a server.
    pub path: String,
    /// The letter, or the folder.
    pub target: String,
    pid: u32,
    port: u16,
    token: String,
}

fn folder() -> PathBuf {
    config::dir().join("open")
}

/// The vaults that are open on this computer, whichever process holds them.
pub fn all() -> Vec<Open> {
    let mut left = false;
    let read = |f: &PathBuf| {
        let o: Open = util::from_json(&std::fs::read(f).ok()?).ok()?;
        if process_alive(o.pid) {
            return there(&o.target).then_some(o);
        }
        // Its process was ended by force.
        let _ = std::fs::remove_file(f);
        left = true;
        None
    };
    let found = util::files_like(&folder(), "", ".json").iter().filter_map(read).collect();
    if left {
        drive::clean_up();
    }
    found
}

pub fn find(path: &str) -> Option<Open> {
    all().into_iter().find(|o| same_path(&o.path, path))
}

impl Open {
    /// Closes the drive. False when a program still uses it.
    pub fn close(&self, force: bool) -> Result<bool> {
        let ask = format!("/close?force={}", u8::from(force));
        let said = httpd::call(self.port, "POST", &ask, &self.token, Duration::from_secs(180));
        match said.context("the part of espcrypt that holds this vault does not answer")?.as_slice() {
            b"closed" => Ok(true),
            b"busy" => Ok(false),
            e => match String::from_utf8_lossy(e).strip_prefix(LOST) {
                Some(why) => Err(NotSaved(why.into()).into()),
                None => bail!("{}", String::from_utf8_lossy(e)),
            },
        }
    }
}

type Last = Box<dyn FnOnce() -> Result<()> + Send>;

/// The drive is closed, but what was written in it last is not saved, and why.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NotSaved(String);

const LOST: &str = "lost: ";

/// A drive of this process.
pub struct Held {
    drive: Mutex<Drive>,
    target: String,
    file: PathBuf,
    closed: Mutex<bool>,
    change: Condvar,
    last: Mutex<Option<Last>>,
    door: Mutex<Option<Served>>,
}

impl Held {
    pub fn new(drive: Drive, path: &str) -> Result<Arc<Held>> {
        let token = hex::encode(util::random::<24>());
        let file = folder().join(format!("{}-{}.json", std::process::id(), &token[..8]));
        let target = drive.target.clone();
        let (closed, change, last, door) = Default::default();
        let held = Arc::new(Held { drive: drive.into(), target, file, closed, change, last, door });
        let (me, bearer) = (Arc::downgrade(&held), format!("Bearer {token}"));
        let door = httpd::serve(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?, 0, move |q: Request| {
            if q.headers.get("authorization") != Some(&bearer) || q.method != "POST" || q.path != "/close" {
                return 403.into();
            }
            Reply(200, match me.upgrade().map_or(Ok(true), |h| h.close(q.query == "force=1")) {
                Ok(true) => b"closed".to_vec(),
                Ok(false) => b"busy".to_vec(),
                Err(e) if e.is::<NotSaved>() => format!("{LOST}{e}").into_bytes(),
                Err(e) => format!("{e:#}").into_bytes(),
            })
        })?;
        let open = Open { path: path.into(), target: held.target.clone(), pid: std::process::id(), port: door.port, token };
        util::write_file(&held.file, &serde_json::to_vec(&open)?)?;
        *held.door.lock() = Some(door);
        let me = Arc::downgrade(&held);
        std::thread::spawn(move || {
            // Somebody can take the drive away outside espcrypt.
            let mut missing = 0;
            loop {
                util::sleep_ms(2000);
                let Some(h) = me.upgrade().filter(|h| h.open()) else { return };
                missing = if there(&h.target) { 0 } else { missing + 1 };
                if missing > 1 {
                    let _ = h.close(true);
                    return;
                }
            }
        });
        Ok(held)
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether it was not closed yet.
    pub fn open(&self) -> bool {
        !*self.closed.lock()
    }

    /// Does this when it closes, before anybody hears that it is closed.
    pub fn at_close(&self, f: impl FnOnce() -> Result<()> + Send + 'static) {
        *self.last.lock() = Some(Box::new(f));
    }

    pub fn wait_closed(&self) {
        let mut closed = self.closed.lock();
        while !*closed {
            self.change.wait(&mut closed);
        }
    }

    /// False when a program still uses it; nothing changed then.
    pub fn close(&self, force: bool) -> Result<bool> {
        let mut drive = self.drive.lock();
        if !drive.close(force)? {
            return Ok(false);
        }
        let saved = self.last.lock().take().map_or(Ok(()), |f| f());
        #[cfg(unix)]
        // The empty folder where it was.
        let _ = std::fs::remove_dir(&self.target);
        let _ = std::fs::remove_file(&self.file);
        *self.closed.lock() = true;
        self.change.notify_all();
        saved.map(|()| true).map_err(|e| NotSaved(format!("{e:#}")).into())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.close(true);
        let _ = std::fs::remove_file(&self.file);
    }
}

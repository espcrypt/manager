//! The connection of something that runs by itself, such as a machine: it signs
//! in with a key that only works for this one thing, so it needs no espvault.
//! And the door here through which a program reaches a disk on a server.

use super::conn::{read_helper, run};
use super::fail::{Fail, is};
use super::lease::{BEAT_EVERY, Disk, Lease, lease_error, parse_disks};
use super::record::{Record, line_of};
use super::ssh::{Auth, Client, Stream, Target, reach, runtime, wait};
use super::traffic::{Counted, Moved};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncRead, BufReader, copy_buf, split};
use tokio::sync::watch;
use tokio::task::JoinSet;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Session {
    pub host: String,
    pub port: i64,
    pub user: String,
    pub host_key: String,
    pub folder: String,
    pub kind: String,
    pub id: String,
    pub token: String,
    #[serde(with = "util::base64_text")]
    pub seed: Vec<u8>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub outside: String,
    #[serde(skip_serializing_if = "util::zero")]
    pub outside_port: i64,
    #[serde(rename = "noAES", skip_serializing_if = "util::no")]
    pub no_aes: bool,
}

/// A new key of a session: its seed, and the public part as in authorized_keys.
pub fn new_key() -> Result<(Vec<u8>, String)> {
    let seed = util::random::<32>();
    let Auth::Key(k) = Auth::seed(&seed)? else { unreachable!() };
    Ok((seed.to_vec(), line_of(&k.public_key().to_bytes()?)))
}

impl Record {
    pub fn session(&self, kind: &str, id: &str, token: &str, seed: Vec<u8>) -> Session {
        Session {
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            host_key: self.host_key.clone(),
            folder: self.folder.clone(),
            kind: kind.into(),
            id: id.into(),
            token: token.into(),
            seed,
            outside: self.outside.clone(),
            outside_port: self.outside_port,
            no_aes: false,
        }
    }
}

impl Session {
    fn target(&self) -> Target {
        Target {
            host: self.host.clone(),
            port: self.port as u16,
            user: self.user.clone(),
            host_key: self.host_key.clone(),
            outside: self.outside.clone(),
            outside_port: self.outside_port as u16,
            no_aes: self.no_aes,
        }
    }

    fn sign_in(&self, ctx: &Ctx) -> Result<Client> {
        super::Conn::try_sign_in(ctx, &self.target(), &Auth::seed(&self.seed)?)
    }
}

pub type Later<T> = Pin<Box<dyn Future<Output = T> + Send>>;
/// Makes a connection to one disk.
pub type Dial = Arc<dyn Fn() -> Later<Result<Stream>> + Send + Sync>;

#[derive(Clone)]
struct Up {
    client: Arc<Client>,
    sockets: Arc<HashMap<String, String>>,
}

pub struct Link {
    pub session: Session,
    log: Box<dyn Fn(String) + Send + Sync>,
    up: Arc<watch::Sender<Option<Up>>>,
    served: AtomicBool,
    /// Goes on after the server restarted, instead of saying so.
    any_boot: bool,
    reason: Mutex<String>,
    /// A connection that still has to sign in.
    early: Mutex<Option<Client>>,
}

impl Link {
    pub fn new(session: Session, any_boot: bool, log: impl Fn(String) + Send + Sync + 'static) -> Arc<Link> {
        let up = Arc::new(watch::channel(None).0);
        Arc::new(Link { session, log: Box::new(log), up, served: AtomicBool::new(false), any_boot, reason: Mutex::default(), early: Mutex::default() })
    }

    /// The key of this session only starts the helper, which reads what to do
    /// from the command.
    fn command(&self, ctx: &Ctx, client: &Client, input: Option<&[u8]>, line: &str) -> Result<String> {
        lease_error(None, &self.session.id, read_helper(run(ctx, client, line, input)))
    }

    /// Goes to the server while it does not know the key of this session yet.
    /// connect signs in on this connection, or makes another when it is gone.
    pub fn reach(&self, ctx: &Ctx) {
        let found = wait(&ctx.within(Duration::from_secs(90)), reach(&self.session.target()));
        *self.early.lock() = found.ok();
    }

    fn sign_in(&self, ctx: &Ctx) -> Result<Client> {
        if let Some(mut c) = self.early.lock().take().filter(|c| !c.gone()) {
            match wait(ctx, self.session.target().finish(&mut c, &Auth::seed(&self.session.seed)?)) {
                Ok(()) => return Ok(c),
                Err(e) if is(&e, Fail::Auth) => return Err(e),
                Err(_) => {}
            }
        }
        self.session.sign_in(ctx)
    }

    pub fn connect(&self, ctx: &Ctx) -> Result<()> {
        self.connect_to(ctx, Vec::new)
    }

    /// The same, when somebody else may have started the disk service for this
    /// session already.
    pub fn connect_to(&self, ctx: &Ctx, served: impl FnOnce() -> Vec<Disk>) -> Result<()> {
        let ctx = &ctx.within(Duration::from_secs(90));
        let client = Arc::new(self.sign_in(ctx)?);
        let mut disks = served();
        if disks.is_empty() {
            let again = self.served.load(SeqCst) && !self.any_boot;
            disks = parse_disks(&self.command(ctx, &client, None, if again { "serve again" } else { "serve" })?);
        }
        let sockets = disks.into_iter().map(|d| (d.name, d.socket)).collect();
        self.served.store(true, SeqCst);
        self.reason.lock().clear();
        let (up, end) = (self.up.clone(), client.end());
        let mine = Arc::downgrade(&client);
        self.up.send_replace(Some(Up { client, sockets: Arc::new(sockets) }));
        runtime().spawn(async move {
            end.await;
            up.send_if_modified(|u| {
                let is = u.as_ref().is_some_and(|u| Arc::as_ptr(&u.client) == mine.as_ptr());
                if is {
                    *u = None;
                }
                is
            });
        });
        Ok(())
    }

    fn current(&self) -> Option<Up> {
        self.up.borrow().clone().filter(|u| !u.client.gone())
    }

    pub fn up(&self) -> bool {
        self.current().is_some()
    }

    pub fn reason(&self) -> String {
        self.reason.lock().clone()
    }

    pub fn ms(&self) -> f64 {
        self.current().map(|u| super::traffic::round_trip(&u.client)).unwrap_or_default()
    }

    /// Connects to a disk, as soon as there is a connection.
    pub fn disk(self: &Arc<Self>, name: &str) -> Dial {
        let (up, name) = (self.up.clone(), name.to_string());
        Arc::new(move || {
            let (mut up, name) = (up.subscribe(), name.clone());
            Box::pin(async move {
                let now = up.wait_for(|u| u.as_ref().is_some_and(|u| !u.client.gone())).await.ok().and_then(|u| u.clone());
                let u = now.ok_or(Fail::Offline)?;
                let socket = u.sockets.get(&name).ok_or_else(|| anyhow!("the server has no disk {name}"))?;
                u.client.socket(socket).await
            })
        })
    }

    /// Keeps the connection, until ctx ends or this is no longer ours.
    pub fn keep(&self, ctx: &Ctx) -> Result<()> {
        let mut refused = 0;
        while !ctx.done() {
            let Some(u) = self.current() else {
                let e = match self.connect(ctx) {
                    Ok(()) => {
                        refused = 0;
                        (self.log)("the connection to the server is back".into());
                        continue;
                    }
                    Err(_) if ctx.done() => break,
                    Err(e) => e,
                };
                if is(&e, Fail::Lost) || is(&e, Fail::Restarted) {
                    return Err(e);
                }
                refused += usize::from(is(&e, Fail::Auth));
                if refused >= 2 {
                    return Err(Fail::Lost.into());
                }
                *self.reason.lock() = format!("{e:#}");
                ctx.sleep(Duration::from_secs(2));
                continue;
            };
            let end = async { Ok(tokio::time::timeout(BEAT_EVERY, u.client.end()).await.is_ok()) };
            match wait(ctx, end) {
                Err(_) => break,
                Ok(true) => (self.log)("the connection to the server was lost".into()),
                Ok(false) => match self.command(&ctx.within(BEAT_EVERY), &u.client, None, "beat") {
                    Err(e) if is(&e, Fail::Lost) => return Err(e),
                    _ => {}
                },
            }
        }
        Ok(())
    }

    /// Stores new settings.
    pub fn config(&self, ctx: &Ctx, sealed: &[u8]) -> Result<()> {
        loop {
            if let Some(u) = self.current() {
                return self.command(ctx, &u.client, Some(sealed), "config").map(drop);
            }
            ctx.check()?;
            ctx.sleep(Duration::from_millis(50));
        }
    }

    /// Makes giving the lease back quicker.
    pub fn get_ready(&self) {
        if let Some(u) = self.current() {
            u.client.get_ready();
        }
    }

    /// Gives the lease back; tries for as long as ctx goes on.
    pub fn release(&self, ctx: &Ctx) -> Result<()> {
        loop {
            let client = match self.current() {
                Some(u) => Ok(u.client),
                None => self.session.sign_in(ctx).map(Arc::new),
            };
            let r = client.and_then(|c| self.command(ctx, &c, None, "release"));
            let Err(e) = r else { return Ok(()) };
            if is(&e, Fail::Lost) || is(&e, Fail::Auth) {
                return Ok(());
            }
            if !ctx.sleep(Duration::from_secs(2)) {
                return Err(e);
            }
        }
    }

    /// Breaks the connection, so that keep makes a new one.
    pub fn break_now(&self) {
        if let Some(u) = self.current() {
            u.client.close();
        }
    }

    pub fn close(&self) {
        if let Some(u) = self.up.send_replace(None) {
            u.client.close();
        }
    }
}

enum Door {
    #[cfg(windows)]
    Port(u16),
    #[cfg(unix)]
    Socket(std::path::PathBuf, #[allow(dead_code)] tempfile::TempDir),
}

/// A door on this computer to a disk on a server, for programs that speak NBD.
pub struct Bridge {
    door: Door,
    stop: watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub moved: Arc<Moved>,
    after: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn big<R: AsyncRead>(r: R) -> impl AsyncBufRead {
    BufReader::with_capacity(256 << 10, r)
}

async fn carry<S: super::ssh::Duplex>(here: S, dial: Dial, moved: Arc<Moved>, mut stop: watch::Receiver<bool>) {
    let work = async {
        let Ok(Ok(there)) = tokio::time::timeout(Duration::from_secs(8), dial()).await else { return };
        let (from, mut to) = split(Counted(there, moved));
        let (from_here, mut to_here) = split(here);
        let (up, down) = (big(from_here), big(from));
        tokio::pin!(up, down);
        tokio::select! {
            _ = copy_buf(&mut up, &mut to) => {}
            _ = copy_buf(&mut down, &mut to_here) => {}
        }
    };
    tokio::select! {
        () = work => {}
        _ = stop.wait_for(|s| *s) => {}
    }
}

impl Bridge {
    pub fn new(dial: Dial) -> Result<Bridge> {
        runtime().block_on(async {
            #[cfg(windows)]
            let (l, door) = {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let port = l.local_addr()?.port();
                (l, Door::Port(port))
            };
            #[cfg(unix)]
            let (l, door) = {
                let dir = tempfile::Builder::new().prefix("ec").tempdir()?;
                let p = dir.path().join("d");
                (tokio::net::UnixListener::bind(&p)?, Door::Socket(p, dir))
            };
            let moved = Arc::<Moved>::default();
            let (stop, stopped) = watch::channel(false);
            let (count, mut end) = (moved.clone(), stopped.clone());
            let task = tokio::spawn(async move {
                let mut open = JoinSet::new();
                loop {
                    tokio::select! {
                        _ = end.changed() => break,
                        Some(_) = open.join_next() => {}
                        c = l.accept() => match c {
                            Ok((c, _)) => {
                                #[cfg(windows)]
                                let _ = c.set_nodelay(true);
                                open.spawn(carry(c, dial.clone(), count.clone(), stopped.clone()));
                            }
                            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                        },
                    }
                }
                drop(l);
                while open.join_next().await.is_some() {}
            });
            Ok(Bridge { door, stop, task: Mutex::new(Some(task)), moved, after: Mutex::default() })
        })
    }

    /// Runs f once this is closed.
    pub fn after(self, f: impl FnOnce() + Send + 'static) -> Bridge {
        *self.after.lock() = Some(Box::new(f));
        self
    }

    /// The options of QEMU for this disk, each one starting with prefix.
    pub fn options(&self, prefix: &str, export: &str) -> String {
        let place = match &self.door {
            #[cfg(windows)]
            Door::Port(p) => format!("server.type=inet,{prefix}server.host=127.0.0.1,{prefix}server.port={p}"),
            #[cfg(unix)]
            Door::Socket(p, _) => format!("server.type=unix,{prefix}server.path={}", p.to_string_lossy().replace(',', ",,")),
        };
        format!("{prefix}driver=nbd,{prefix}{place},{prefix}export={export}")
    }

    pub fn url(&self, export: &str) -> String {
        match &self.door {
            #[cfg(windows)]
            Door::Port(p) => format!("nbd://127.0.0.1:{p}/{export}"),
            #[cfg(unix)]
            Door::Socket(p, _) => format!("nbd+unix:///{export}?socket={}", p.display()),
        }
    }

    pub fn close(&self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.lock().take() {
            let _ = runtime().block_on(t);
        }
        if let Some(f) = self.after.lock().take() {
            f();
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}

impl Lease {
    pub fn dial(self: &Arc<Self>, d: &Disk) -> Dial {
        let (l, socket) = (self.clone(), d.socket.clone());
        Arc::new(move || {
            let (conn, socket) = (l.conn(), socket.clone());
            Box::pin(async move {
                let find = move || conn.client(&Ctx::new().within(Duration::from_secs(20)));
                tokio::task::spawn_blocking(find).await??.socket(&socket).await
            })
        })
    }

    pub fn bridge(self: &Arc<Self>, d: &Disk) -> Result<Bridge> {
        Bridge::new(self.dial(d))
    }
}

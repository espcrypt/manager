//! The connection to one server. It is made when something needs it, and again
//! when it broke.

use super::address::dial;
use super::fail::{Exit, Fail, exit_code, is};
use super::path;
use super::session::Session;
use super::sftp::{Files, random_name};
use super::ssh::{Auth, Client, Stream, Target, quote, runtime, wait};
use super::traffic::round_trip;
use crate::proc::Ctx;
use anyhow::{Result, anyhow};
use parking_lot::{Mutex, MutexGuard};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Weak};
use std::time::Duration;

const HELPER: &str = include_str!("server.sh");
const HELPER_NAME: &str = "server-3.sh";

type SignIn = Arc<dyn Fn() -> Result<Auth> + Send + Sync>;

pub struct Conn {
    pub target: Target,
    pub folder: Mutex<String>,
    auth: SignIn,
    lost: Box<dyn Fn() + Send + Sync>,
    now: Mutex<Now>,
    /// The same as now.client, readable while a sign-in holds it.
    up: AtomicBool,
    /// The last sign-in used the outside address.
    pub outside: AtomicBool,
}

#[derive(Default)]
struct Now {
    client: Option<Arc<Client>>,
    files: Option<Arc<Files>>,
    closed: bool,
    /// Whether the server is fast with AES, once it was asked.
    no_aes: Option<bool>,
}

impl Conn {
    pub fn new(target: Target, folder: &str, auth: SignIn, lost: impl Fn() + Send + Sync + 'static) -> Arc<Conn> {
        Arc::new(Conn {
            target,
            folder: Mutex::new(folder.into()),
            auth,
            lost: Box::new(lost),
            now: Mutex::default(),
            up: AtomicBool::new(false),
            outside: AtomicBool::new(false),
        })
    }

    fn lock(&self, ctx: &Ctx) -> Result<MutexGuard<'_, Now>> {
        loop {
            ctx.check()?;
            if let Some(n) = self.now.try_lock_for(Duration::from_millis(50)) {
                return Ok(n);
            }
        }
    }

    pub fn client(self: &Arc<Self>, ctx: &Ctx) -> Result<Arc<Client>> {
        self.client_in(ctx, &mut *self.lock(ctx)?)
    }

    fn client_in(self: &Arc<Self>, ctx: &Ctx, now: &mut Now) -> Result<Arc<Client>> {
        if now.closed {
            return Err(Fail::Closed.into());
        }
        if let Some(c) = now.client.as_ref().filter(|c| !c.gone()) {
            return Ok(c.clone());
        }
        let ask = self.auth.clone();
        let auth = wait(ctx, async { tokio::task::spawn_blocking(move || ask()).await? })?;
        let mut target = Target { no_aes: now.no_aes.unwrap_or_default(), ..self.target.clone() };
        let sign_in = |t: &Target| {
            let (c, outside) = wait(ctx, super::ssh::dial(t, &auth))?;
            self.outside.store(outside, SeqCst);
            anyhow::Ok(c)
        };
        let mut client = sign_in(&target)?;
        if now.no_aes.is_none() {
            target.no_aes = wait(ctx, async { Ok(client.slow_aes().await) })?;
            now.no_aes = Some(target.no_aes);
            if target.no_aes
                && let Ok(again) = sign_in(&target)
            {
                client = again;
            }
        }
        let client = Arc::new(client);
        (now.client, now.files) = (Some(client.clone()), None);
        self.up.store(true, SeqCst);
        self.watch(&client);
        Ok(client)
    }

    fn watch(self: &Arc<Self>, client: &Arc<Client>) {
        let (me, client, end): (Weak<Self>, Weak<Client>, _) = (Arc::downgrade(self), Arc::downgrade(client), client.end());
        runtime().spawn(async move {
            end.await;
            let _ = tokio::task::spawn_blocking(move || {
                let Some(me) = me.upgrade() else { return };
                let mut now = me.now.lock();
                // Another one may be in use by now, or it was dropped on purpose.
                let mine = now.client.as_ref().is_some_and(|c| Arc::as_ptr(c) == client.as_ptr());
                if mine {
                    (now.client, now.files) = (None, None);
                    me.up.store(false, SeqCst);
                }
                let gone = mine && !now.closed;
                drop(now);
                if gone {
                    (me.lost)();
                }
            })
            .await;
        });
    }

    pub fn files(self: &Arc<Self>, ctx: &Ctx) -> Result<Arc<Files>> {
        let mut now = self.lock(ctx)?;
        let client = self.client_in(ctx, &mut now)?;
        if let Some(f) = now.files.as_ref().filter(|f| !f.gone()) {
            return Ok(f.clone());
        }
        let f = wait(ctx, Files::over(&client)).map_err(|e| if is(&e, Fail::Gone) { e } else { anyhow!("the server offers no SFTP: {e:#}") })?;
        let f = Arc::new(f);
        now.files = Some(f.clone());
        Ok(f)
    }

    pub fn connected(&self) -> bool {
        self.up.load(SeqCst)
    }

    /// Gives a session of its own to this server the encryption that is fast
    /// there.
    pub fn tuned(&self, s: Session) -> Session {
        Session { no_aes: self.now.lock().no_aes.unwrap_or_default(), ..s }
    }

    /// Makes the next command quicker, when there is a connection already.
    pub fn get_ready(&self) {
        if let Some(c) = self.now.try_lock().and_then(|n| n.client.clone()) {
            c.get_ready();
        }
    }

    pub fn drop_now(&self) {
        let mut now = self.now.lock();
        let client = now.client.take();
        now.files = None;
        self.up.store(false, SeqCst);
        if let Some(c) = client {
            c.close();
        }
    }

    pub fn close(&self) {
        self.now.lock().closed = true;
        self.drop_now();
    }

    pub fn socket(self: &Arc<Self>, ctx: &Ctx, path: &str) -> Result<Stream> {
        let c = self.client(ctx)?;
        wait(ctx, c.socket(path))
    }

    /// The round trip; 0 while somebody signs in.
    pub fn ms(&self) -> f64 {
        self.now.try_lock().and_then(|n| n.client.as_ref().map(round_trip)).unwrap_or_default()
    }

    /// What the helper on the server said, and whether it worked.
    pub fn helper(self: &Arc<Self>, ctx: &Ctx, args: &[&str]) -> (String, Result<()>) {
        self.helper_with(ctx, args, None)
    }

    /// The same, when the answer does not matter after a failure.
    pub fn help(self: &Arc<Self>, ctx: &Ctx, args: &[&str]) -> Result<String> {
        let (out, r) = self.helper(ctx, args);
        r.map(|()| out)
    }

    pub fn helper_with(self: &Arc<Self>, ctx: &Ctx, args: &[&str], input: Option<&[u8]>) -> (String, Result<()>) {
        self.ask_helper(ctx, &self.line(args), input, &mut |_| {})
    }

    /// Asks two things, the second only when the first worked. hear gets what
    /// was said so far, every time that there is more.
    pub fn helper_twice(self: &Arc<Self>, ctx: &Ctx, first: &[&str], then: &[&str], hear: &mut dyn FnMut(&str)) -> (String, Result<()>) {
        let both = format!("{} && {}", self.line(first), self.line(then));
        self.ask_helper(ctx, &format!("sh -c {}", quote(&both)), None, hear)
    }

    fn line(&self, args: &[&str]) -> String {
        let mut line = format!("sh {}", quote(&path::join(&[&self.folder.lock(), ".espcrypt", HELPER_NAME])));
        for a in args {
            line += &format!(" {}", quote(a));
        }
        line
    }

    fn ask_helper(self: &Arc<Self>, ctx: &Ctx, line: &str, input: Option<&[u8]>, hear: &mut dyn FnMut(&str)) -> (String, Result<()>) {
        let mut attempt = || match self.client(ctx) {
            Err(e) => (String::new(), Err(e)),
            Ok(c) => {
                let r = wait(ctx, async { Ok(c.run_and_hear(line, input, hear).await) });
                read_helper(r.unwrap_or_else(|e| (String::new(), Err(e))))
            }
        };
        let first = attempt();
        match &first.1 {
            Err(e) if is(e, Fail::NoHelper) => match self.install_helper(ctx) {
                Ok(()) => attempt(),
                Err(e) => (String::new(), Err(e)),
            },
            _ => first,
        }
    }

    pub fn install_helper(self: &Arc<Self>, ctx: &Ctx) -> Result<()> {
        let files = self.files(ctx)?;
        let folder = self.folder.lock().clone();
        let dir = path::join(&[&folder, ".espcrypt"]);
        for d in ["", ".espcrypt", ".espcrypt/tmp", "machines", "containers", "vaults"] {
            let d = path::join(&[&folder, d]);
            if files.stat(&d).is_err() {
                files.mkdir_all(&d).map_err(|e| anyhow!("the folder {d} could not be made: {e:#}"))?;
                files.chmod(&d, 0o700)?;
            }
        }
        let script = HELPER.replace("\r\n", "\n");
        files.write(&path::join(&[&dir, "tmp", &random_name(8)]), &path::join(&[&dir, HELPER_NAME]), script.as_bytes(), 0o700)
    }

    /// Whether this signs in at all.
    pub fn try_sign_in(ctx: &Ctx, t: &Target, auth: &Auth) -> Result<Client> {
        dial(ctx, t, auth)
    }
}

/// Runs a command; what it said is there too when it failed.
pub fn run(ctx: &Ctx, c: &Client, line: &str, input: Option<&[u8]>) -> (String, Result<()>) {
    let r = wait(ctx, async { Ok(c.run(line, input).await) });
    r.unwrap_or_else(|e| (String::new(), Err(e)))
}

pub fn read_helper((out, r): (String, Result<()>)) -> (String, Result<()>) {
    let Err(e) = r else { return (out, r) };
    match exit_code(&e) {
        126 | 127 => return (String::new(), Err(Fail::NoHelper.into())),
        2 if out.is_empty() && not_found(&e) => return (String::new(), Err(Fail::NoHelper.into())),
        1 => {
            if let Some(m) = out.lines().find_map(|l| l.strip_prefix("error ")) {
                let e = anyhow!("{}", m.trim());
                return (out, Err(e));
            }
        }
        _ => {}
    }
    (out, Err(e))
}

/// Tells "sh could not open the script" (it ends with 2) apart from a script
/// that ran and failed, such as a syntax error, which must be seen as it is.
fn not_found(e: &anyhow::Error) -> bool {
    let said = e.chain().find_map(|c| c.downcast_ref::<Exit>()).map(|x| x.said.to_lowercase()).unwrap_or_default();
    said.is_empty() || ["no such file", "can't open", "cannot open"].iter().any(|s| said.contains(s))
}

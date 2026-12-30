//! Signing in to a server, running commands on it and reaching its sockets.
//! The SSH library works with tasks; everything here waits for them, so the
//! rest of the program has only normal threads.

use super::address::explain_routes;
use super::fail::{Exit, Fail, hasty, is};
use super::record::key_from_line;
use super::traffic::Pinger;
use crate::keys::{Signer, SshWriter};
use crate::proc::Ctx;
use anyhow::{Context, Result, anyhow, bail};
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{Channel, ChannelMsg, ChannelOpenFailure, ChannelWriteHalf, cipher};
use parking_lot::Mutex;
use std::borrow::Cow;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll, Waker, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::{Notify, watch};
use zeroize::Zeroizing;

const DIAL: Duration = Duration::from_secs(12);
const HANDSHAKE: Duration = Duration::from_secs(45);
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// How long a way that was opened ahead for a command is used.
const SPARE: Duration = Duration::from_secs(15);
/// How long the inside address has before the other one is tried. At home it is
/// the faster way, also where the outside address works too.
const HEAD_START: Duration = Duration::from_millis(600);

pub fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread().worker_threads(4).thread_name("ssh").enable_all().build().expect("no threads for the network")
    })
}

/// Waits for f, until ctx stops it.
pub fn wait<T>(ctx: &Ctx, f: impl Future<Output = Result<T>>) -> Result<T> {
    runtime().block_on(stoppable(ctx, f))
}

pub async fn stoppable<T>(ctx: &Ctx, f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::pin!(f);
    loop {
        ctx.check()?;
        tokio::select! {
            r = &mut f => return r,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type Stream = Box<dyn Duplex>;

/// How to sign in.
#[derive(Clone)]
pub enum Auth {
    /// The private key is on an espvault, which signs.
    Board(Arc<dyn Signer>),
    Key(Arc<PrivateKey>),
    Password(Zeroizing<String>),
    /// Some let you in without anything.
    Nothing,
}

impl Auth {
    pub fn seed(seed: &[u8]) -> Result<Auth> {
        let seed: [u8; 32] = seed.try_into().context("the key of this session is damaged")?;
        let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
        Ok(Auth::Key(Arc::new(PrivateKey::from(pair))))
    }
}

#[derive(Clone, Default, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub host_key: String,
    /// A second address of the same server, or empty.
    pub outside: String,
    pub outside_port: u16,
    /// The processor of the server has no instructions for AES.
    pub no_aes: bool,
}

impl Target {
    pub fn address(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }

    /// The ways to it, the one inside first.
    pub fn routes(&self) -> Vec<Target> {
        let first = Target { outside: String::new(), outside_port: 0, ..self.clone() };
        if self.outside.is_empty() {
            return vec![first];
        }
        let second = Target { host: self.outside.clone(), port: self.outside_port, ..first.clone() };
        vec![first, second]
    }

    async fn connect(&self) -> Result<TcpStream> {
        let found = tokio::net::lookup_host((self.host.as_str(), self.port)).await;
        let places: Vec<_> = found.map_err(|_| Fail::Offline.with(format_args!(": the name {:?} was not found", self.host)))?.collect();
        let go = async {
            let mut last = None;
            for p in places {
                match TcpStream::connect(p).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| std::io::ErrorKind::HostUnreachable.into()))
        };
        let tcp = match tokio::time::timeout(DIAL, go).await {
            Ok(r) => r.map_err(|e| self.explain(e.into()))?,
            Err(_) => return Err(self.timed_out()),
        };
        let _ = tcp.set_nodelay(true);
        let _ = socket2::SockRef::from(&tcp).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(15)));
        Ok(tcp)
    }

    fn timed_out(&self) -> anyhow::Error {
        Fail::Offline.with(format_args!(" at {} (timed out). Check the address, that the server is on, and your VPN if you use one", self.address()))
    }

    fn explain(&self, e: anyhow::Error) -> anyhow::Error {
        use std::io::ErrorKind::*;
        for f in [Fail::HostKey, Fail::OtherRoute, Fail::Auth, Fail::Offline] {
            if is(&e, f) {
                return e;
            }
        }
        let io = e.chain().find_map(|c| c.downcast_ref::<std::io::Error>()).map(|i| i.kind());
        match (e.downcast_ref::<russh::Error>(), io) {
            (Some(russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Key, .. }), _) => Fail::HostKey.into(),
            (Some(russh::Error::NoCommonAlgo { .. }), _) => anyhow!("the server and espcrypt have no safe encryption in common: {e:#}"),
            (_, Some(TimedOut)) => self.timed_out(),
            (_, Some(ConnectionRefused)) => {
                Fail::Offline.with(format_args!(": nothing listens on port {} of {}. Is the SSH server on?", self.port, self.host))
            }
            (Some(russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_)), _) | (_, Some(_)) => {
                Fail::Offline.with(format_args!(" at {}: {e:#}", self.address()))
            }
            _ => e,
        }
    }
}

fn host_algorithms(key: &PublicKey) -> Vec<Algorithm> {
    match key.algorithm() {
        Algorithm::Rsa { .. } => [HashAlg::Sha512, HashAlg::Sha256].map(|h| Algorithm::Rsa { hash: Some(h) }).to_vec(),
        a => vec![a],
    }
}

/// Looks at the key of the server when it connects.
struct Door {
    /// The key that was approved; without it, the key is only told.
    want: Option<PublicKey>,
    seen: watch::Sender<Option<PublicKey>>,
    /// Two addresses answer at the same time; only the first goes on.
    mine: Option<(Arc<AtomicUsize>, usize)>,
    /// Closed when the connection ends.
    _here: watch::Sender<()>,
}

impl client::Handler for Door {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Err(Fail::HostKey.into()) };
        self.seen.send_replace(Some(key.clone()));
        match &self.want {
            None => return Err(Fail::OtherRoute.into()),
            Some(w) if w.key_data() != key.key_data() => return Err(Fail::HostKey.into()),
            _ => {}
        }
        if let Some((winner, me)) = &self.mine
            && winner.compare_exchange(0, *me, SeqCst, SeqCst).is_err()
        {
            return Err(Fail::OtherRoute.into());
        }
        Ok(true)
    }
}

fn settings(keys: Vec<Algorithm>, no_aes: bool) -> client::Config {
    let mut ciphers = vec![cipher::AES_128_GCM, cipher::AES_256_GCM, cipher::CHACHA20_POLY1305, cipher::AES_128_CTR, cipher::AES_192_CTR, cipher::AES_256_CTR];
    if no_aes {
        ciphers.insert(0, cipher::CHACHA20_POLY1305);
        ciphers.remove(3);
    }
    let mut c = client::Config::default();
    c.client_id = russh::SshId::Standard(Cow::Borrowed("SSH-2.0-espcrypt"));
    c.window_size = 8 << 20;
    c.maximum_packet_size = 32768;
    c.channel_buffer_size = 1024;
    c.keepalive_interval = Some(KEEP_ALIVE);
    c.keepalive_max = 2;
    c.nodelay = true;
    c.preferred = russh::Preferred { key: keys.into(), cipher: ciphers.into(), ..Default::default() };
    c
}

/// A connection that can be cut at once: shutting a socket down does not wake
/// a task that waits for it everywhere.
///
/// Writing never waits. The SSH library reads nothing while it writes, so with
/// a server that does the same both would wait for each other. What the network
/// cannot take yet is kept here and goes out while reading; the windows of SSH
/// keep that small.
struct Cuttable {
    tcp: TcpStream,
    cut: Arc<Scissors>,
    later: Vec<u8>,
    /// How much of later is gone already.
    sent: usize,
}

impl Cuttable {
    fn catch_up(&mut self, cx: &mut TaskContext) -> Poll<std::io::Result<()>> {
        while self.sent < self.later.len() {
            self.sent += ready!(Pin::new(&mut self.tcp).poll_write(cx, &self.later[self.sent..]))?;
        }
        (self.later, self.sent) = (Vec::new(), 0);
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Scissors {
    cut: AtomicBool,
    /// Who waits to read, and who to write.
    waits: Mutex<[Option<Waker>; 2]>,
}

impl Scissors {
    fn cut(&self) {
        self.cut.store(true, SeqCst);
        let waits = std::mem::take(&mut *self.waits.lock());
        waits.into_iter().flatten().for_each(Waker::wake);
    }

    fn whole(&self, who: usize, cx: &TaskContext) -> std::io::Result<()> {
        self.waits.lock()[who] = Some(cx.waker().clone());
        if self.cut.load(SeqCst) { Err(std::io::ErrorKind::ConnectionAborted.into()) } else { Ok(()) }
    }
}

impl AsyncRead for Cuttable {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext, b: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        self.cut.whole(0, cx)?;
        if let Poll::Ready(Err(e)) = self.catch_up(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut self.tcp).poll_read(cx, b)
    }
}

impl AsyncWrite for Cuttable {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext, b: &[u8]) -> Poll<std::io::Result<usize>> {
        self.cut.whole(1, cx)?;
        if let Poll::Ready(r) = self.catch_up(cx) {
            r?;
            if let Poll::Ready(r) = Pin::new(&mut self.tcp).poll_write(cx, b) {
                return Poll::Ready(r);
            }
        }
        if self.sent > 1 << 20 {
            let sent = std::mem::take(&mut self.sent);
            self.later.drain(..sent);
        }
        self.later.extend_from_slice(b);
        Poll::Ready(Ok(b.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext) -> Poll<std::io::Result<()>> {
        self.cut.whole(1, cx)?;
        ready!(self.catch_up(cx))?;
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// A connection on which somebody is signed in. It closes with the last Arc.
pub struct Client {
    handle: Handle<Door>,
    here: watch::Receiver<()>,
    cut: Arc<Scissors>,
    pub ping: Pinger,
    /// The way for the next command, when it was opened ahead.
    spare: tokio::sync::Mutex<Option<(Instant, Channel<Msg>)>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

impl Target {
    /// Connects, without saying who this is.
    async fn knock(&self, keys: Vec<Algorithm>, door: Door, here: watch::Receiver<()>) -> Result<Client> {
        let tcp = self.connect().await?;
        let cut = Arc::<Scissors>::default();
        let config = Arc::new(settings(keys, self.no_aes));
        match client::connect_stream(config, Cuttable { tcp, cut: cut.clone(), later: Vec::new(), sent: 0 }, door).await {
            Ok(handle) => Ok(Client { handle, here, cut, ping: Pinger::default(), spare: Default::default() }),
            Err(e) => {
                let e = self.explain(e);
                Err(if is(&e, Fail::Offline) { Fail::Offline.hasty(format!("{e:#}").strip_prefix(Fail::Offline.text()).unwrap_or_default()) } else { e })
            }
        }
    }

    /// Asks which key the server has.
    pub async fn probe(&self) -> Result<PublicKey> {
        patiently(|| async {
            let (seen, look) = watch::channel(None);
            let (_here, here) = watch::channel(());
            let rsa = [HashAlg::Sha512, HashAlg::Sha256].map(|h| Algorithm::Rsa { hash: Some(h) });
            let mut keys = vec![Algorithm::Ed25519];
            keys.extend([EcdsaCurve::NistP256, EcdsaCurve::NistP384, EcdsaCurve::NistP521].map(|curve| Algorithm::Ecdsa { curve }));
            keys.extend(rsa);
            let go = self.knock(keys, Door { want: None, seen, mine: None, _here }, here);
            let e = match tokio::time::timeout(DIAL * 2, go).await {
                Ok(Ok(_)) => anyhow!("no host key"),
                Ok(Err(e)) => e,
                Err(_) => self.timed_out(),
            };
            look.borrow().clone().ok_or(e)
        })
        .await
    }

    /// Without auth it goes as far as it can.
    async fn sign_in(&self, auth: Option<&Auth>, mine: Option<(Arc<AtomicUsize>, usize)>) -> Result<Client> {
        let want = PublicKey::from_bytes(&key_from_line(&self.host_key)?).context("the saved key of this server is damaged")?;
        let go = async {
            let (here_too, here) = watch::channel(());
            let keys = host_algorithms(&want);
            let door = Door { want: Some(want), seen: watch::channel(None).0, mine, _here: here_too };
            let mut c = self.knock(keys, door, here).await?;
            match auth {
                Some(auth) => self.enter(&mut c, auth).await?,
                // What every SSH program asks first: how one can sign in here.
                None => match c.handle.authenticate_none(self.user.as_str()).await {
                    Ok(AuthResult::Failure { .. }) => {}
                    Ok(AuthResult::Success) => bail!("this server lets everybody in"),
                    Err(e) => return Err(self.explain(e.into())),
                },
            }
            Ok(c)
        };
        tokio::time::timeout(DIAL + HANDSHAKE, go).await.unwrap_or_else(|_| Err(self.timed_out()))
    }

    async fn enter(&self, c: &mut Client, auth: &Auth) -> Result<()> {
        if self.show(&mut c.handle, auth).await.map_err(|e| self.explain(e))? {
            return Ok(());
        }
        c.close();
        Err(Fail::Auth.with(format_args!(" for {}", self.user)))
    }

    /// Signs in on a connection that reach made.
    pub async fn finish(&self, c: &mut Client, auth: &Auth) -> Result<()> {
        tokio::time::timeout(HANDSHAKE, self.enter(c, auth)).await.unwrap_or_else(|_| Err(self.timed_out()))
    }

    async fn show(&self, h: &mut Handle<Door>, auth: &Auth) -> Result<bool> {
        let user = self.user.as_str();
        let hash = async |h: &mut Handle<Door>, rsa: bool| -> Option<HashAlg> {
            rsa.then_some(())?;
            Some(h.best_supported_rsa_hash().await.ok().flatten().flatten().unwrap_or(HashAlg::Sha512))
        };
        let refused = match auth {
            Auth::Key(k) => {
                let hash = hash(h, k.algorithm().is_rsa()).await;
                // The key is here, so there is no need to ask first whether it
                // is a good one.
                h.authenticate_publickey_direct(user, PrivateKeyWithHashAlg::new(k.clone(), hash)).await?
            }
            Auth::Board(s) => {
                let s = s.clone();
                let (s, public) = tokio::task::spawn_blocking(move || (s.clone(), s.public())).await?;
                let key = PublicKey::from_bytes(&public.ssh_wire())?;
                let hash = hash(h, key.algorithm().is_rsa()).await;
                h.authenticate_publickey_with(user, key, hash, &mut OnBoard(s)).await?
            }
            Auth::Nothing => h.authenticate_none(user).await?,
            Auth::Password(p) => {
                let r = h.authenticate_password(user, p.as_str()).await?;
                if let AuthResult::Failure { remaining_methods, .. } = &r
                    && remaining_methods.contains(&russh::MethodKind::KeyboardInteractive)
                {
                    return answer(h, user, p).await;
                }
                r
            }
        };
        Ok(matches!(refused, AuthResult::Success))
    }
}

/// Types the password into every question that does not show the answer.
async fn answer(h: &mut Handle<Door>, user: &str, password: &str) -> Result<bool> {
    let mut said = h.authenticate_keyboard_interactive_start(user, None::<String>).await?;
    for _ in 0..10 {
        match said {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let out = prompts.iter().map(|p| if p.echo { String::new() } else { password.to_string() }).collect();
                said = h.authenticate_keyboard_interactive_respond(out).await?;
            }
        }
    }
    Ok(false)
}

struct OnBoard(Arc<dyn Signer>);

impl russh::Signer for OnBoard {
    type Error = anyhow::Error;

    async fn auth_sign(&mut self, _: &russh::keys::agent::AgentIdentity, hash: Option<HashAlg>, data: Vec<u8>) -> Result<Vec<u8>> {
        let s = self.0.clone();
        let rsa = if hash == Some(HashAlg::Sha256) { "rsa-sha2-256" } else { "rsa-sha2-512" };
        tokio::task::spawn_blocking(move || {
            let sig = s.sign_ssh(&data, rsa)?;
            let mut w = SshWriter(data);
            w.bytes(&sig);
            Ok(w.0)
        })
        .await?
    }
}

/// Tries again when a busy server closed the connection in the first moments.
async fn patiently<T, F: Future<Output = Result<T>>>(mut f: impl FnMut() -> F) -> Result<T> {
    let mut pause = Duration::from_millis(300);
    loop {
        let r = f().await;
        if pause > Duration::from_secs(2) || !r.as_ref().is_err_and(hasty) {
            return r;
        }
        tokio::time::sleep(pause).await;
        pause *= 2;
    }
}

/// Signs in; true when that was over the outside address.
pub async fn dial(t: &Target, auth: &Auth) -> Result<(Client, bool)> {
    dial_as(t, Some(auth)).await
}

/// Reaches the server for a key that it does not know yet. finish does the
/// rest.
pub async fn reach(t: &Target) -> Result<Client> {
    Ok(dial_as(t, None).await?.0)
}

async fn dial_as(t: &Target, auth: Option<&Auth>) -> Result<(Client, bool)> {
    patiently(|| async {
        let routes = t.routes();
        match &routes[..] {
            [one] => Ok((one.sign_in(auth, None).await?, false)),
            _ => dial_routes(routes, auth).await,
        }
    })
    .await
}

/// Signs in over the first address where this server answers. Only that one
/// gets as far as signing in, so the espvault is asked once.
async fn dial_routes(routes: Vec<Target>, auth: Option<&Auth>) -> Result<(Client, bool)> {
    let winner = Arc::new(AtomicUsize::new(0));
    let next = Arc::new(Notify::new());
    let mut tasks = tokio::task::JoinSet::new();
    for (i, t) in routes.iter().cloned().enumerate() {
        let (winner, next, auth) = (winner.clone(), next.clone(), auth.cloned());
        tasks.spawn(async move {
            if i > 0 {
                let _ = tokio::time::timeout(HEAD_START, next.notified()).await;
            }
            (i, t.sign_in(auth.as_ref(), Some((winner, i + 1))).await)
        });
    }
    let mut errs: Vec<Option<anyhow::Error>> = routes.iter().map(|_| None).collect();
    while let Some(r) = tasks.join_next().await {
        let (i, r) = r?;
        match r {
            Ok(c) => return Ok((c, i > 0)),
            Err(e) if winner.load(SeqCst) == i + 1 => return Err(e),
            Err(e) => errs[i] = Some(e),
        }
        next.notify_one();
    }
    let errs: Vec<_> = errs.into_iter().map(|e| e.unwrap_or_else(|| Fail::Offline.into())).collect();
    Err(explain_routes(&routes, errs))
}

/// Closes a command that nobody waits for any more.
struct Running(Option<ChannelWriteHalf<Msg>>);

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(w) = self.0.take() {
            runtime().spawn(async move { w.close().await });
        }
    }
}

fn lost(e: russh::Error) -> anyhow::Error {
    match e {
        russh::Error::ChannelOpenFailure(_) | russh::Error::RequestDenied => anyhow!("{e}"),
        e => Fail::Gone.with(format_args!(": {e}")),
    }
}

/// What becomes of somebody who wants to go on to another machine from a server.
#[derive(Clone, Copy, PartialEq)]
pub enum Onward {
    Open,
    Forbidden,
    NoAnswer,
}

impl Client {
    pub fn close(&self) {
        self.cut.cut();
    }

    pub async fn onward(&self, host: &str, port: u16) -> Result<Onward> {
        use ChannelOpenFailure::{AdministrativelyProhibited, UnknownChannelType};
        let way = self.handle.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0);
        match tokio::time::timeout(DIAL, way).await {
            Ok(Ok(way)) => {
                let _ = way.close().await;
                Ok(Onward::Open)
            }
            Ok(Err(russh::Error::ChannelOpenFailure(AdministrativelyProhibited | UnknownChannelType))) => Ok(Onward::Forbidden),
            Ok(Err(russh::Error::ChannelOpenFailure(_))) | Err(_) => Ok(Onward::NoAnswer),
            Ok(Err(e)) => Err(lost(e)),
        }
    }

    pub fn gone(&self) -> bool {
        self.here.has_changed().is_err()
    }

    /// Ready when the connection ended. It does not keep it open.
    pub fn end(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut here = self.here.clone();
        async move { while here.changed().await.is_ok() {} }
    }

    /// Asks for an answer, and tells whether one came.
    pub async fn ping(&self) -> bool {
        let answer = self.handle.send_ping().await.is_ok();
        answer && !self.gone()
    }

    pub async fn socket(&self, path: &str) -> Result<Stream> {
        Ok(Box::new(self.handle.channel_open_direct_streamlocal(path).await.map_err(lost)?.into_stream()))
    }

    pub async fn subsystem(&self, name: &str) -> Result<Stream> {
        let mut c = self.handle.channel_open_session().await.map_err(lost)?;
        c.request_subsystem(true, name).await.map_err(lost)?;
        loop {
            match c.wait().await {
                Some(ChannelMsg::Success) => return Ok(Box::new(c.into_stream())),
                Some(ChannelMsg::WindowAdjusted { .. }) => {}
                Some(_) => bail!("subsystem request failed"),
                None => return Err(Fail::Gone.into()),
            }
        }
    }

    /// Opens the way for the next command, which then has to wait less.
    pub fn get_ready(self: &Arc<Self>) {
        let me = self.clone();
        runtime().spawn(async move {
            let mut spare = me.spare.lock().await;
            if spare.is_none() {
                *spare = me.handle.channel_open_session().await.ok().map(|c| (Instant::now(), c));
            }
        });
    }

    async fn way(&self) -> Result<Channel<Msg>> {
        if let Some((at, c)) = self.spare.lock().await.take() {
            if at.elapsed() < SPARE {
                return Ok(c);
            }
            drop(Running(Some(c.split().1)));
        }
        self.handle.channel_open_session().await.map_err(lost)
    }

    /// Runs a command; what it said is there too when it failed.
    pub async fn run(&self, command: &str, stdin: Option<&[u8]>) -> (String, Result<()>) {
        self.run_and_hear(command, stdin, &mut |_| {}).await
    }

    /// The same; hear gets what it said so far, every time that it says more.
    pub async fn run_and_hear(&self, command: &str, stdin: Option<&[u8]>, hear: &mut dyn FnMut(&str)) -> (String, Result<()>) {
        let mut out = Vec::new();
        let r = self.run_into(command, stdin, &mut out, hear).await;
        (String::from_utf8_lossy(&out).into_owned(), r)
    }

    async fn run_into(&self, command: &str, stdin: Option<&[u8]>, out: &mut Vec<u8>, tell: &mut dyn FnMut(&str)) -> Result<()> {
        let c = self.way().await?;
        let (mut from, to) = c.split();
        let to = Running(Some(to));
        let w = to.0.as_ref().context("closed")?;
        w.exec(true, command).await.map_err(lost)?;
        let send = async {
            if let Some(b) = stdin {
                let mut pipe = w.make_writer();
                let _ = pipe.write_all(b).await;
                let _ = pipe.flush().await;
            }
            let _ = w.eof().await;
        };
        let mut err = Vec::new();
        let hear = async {
            let mut code = None;
            while let Some(m) = from.wait().await {
                match m {
                    ChannelMsg::Data { data } => {
                        out.extend_from_slice(&data);
                        tell(&String::from_utf8_lossy(out));
                    }
                    ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => code = Some(i64::from(exit_status)),
                    ChannelMsg::ExitSignal { signal_name, .. } => {
                        err.extend_from_slice(format!("the command on the server was stopped ({signal_name:?})").as_bytes());
                        code = Some(128);
                    }
                    ChannelMsg::Failure => bail!("the server does not run commands"),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            code.ok_or_else(|| anyhow::Error::from(Fail::Gone))
        };
        let (_, code) = tokio::join!(send, hear);
        match code? {
            0 => Ok(()),
            code => Err(Exit { code, said: last_lines(&String::from_utf8_lossy(&err), 4) }.into()),
        }
    }

    /// Whether the server works out AES without help of its processor, as a
    /// small one does, or a virtual machine that does not get to see all of it.
    /// ChaCha20 is several times faster there.
    pub async fn slow_aes(&self) -> bool {
        let ask = format!("sh -c {}", quote("[ -r /proc/cpuinfo ] && { grep -qw aes /proc/cpuinfo || echo slow; }"));
        match tokio::time::timeout(Duration::from_secs(5), self.run(&ask, None)).await {
            Ok((out, _)) => out.trim() == "slow",
            Err(_) => false,
        }
    }
}

pub fn last_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.trim().lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n").trim().into()
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

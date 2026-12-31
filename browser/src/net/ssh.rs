//! Signing in to a server from a browser, with a key that stays on the
//! espvault or with a password.

use super::pipe::{Cut, Pipe, Way};
use crate::board::Board;
use crate::shared::board::SshKey;
use crate::shared::keys::SshWriter;
use crate::shared::server::{key_from_line, line_of};
use crate::wait::{secs, sleep, within};
use anyhow::{Context, Result, anyhow, bail};
use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKey};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelStream, ChannelWriteHalf, Pty, cipher};
use std::borrow::Cow;
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use wasm_bindgen_futures::spawn_local;
use zeroize::Zeroizing;

/// How to sign in.
#[derive(Clone)]
pub enum Auth {
    /// The private key is on an espvault, which signs.
    Board(Rc<Board>, SshKey),
    Password(Zeroizing<String>),
}

#[derive(Clone, Debug, Default)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The key that the server has to show, as in known_hosts without a name.
    pub host_key: String,
}

/// Another server answers than the one that was approved.
#[derive(Debug, thiserror::Error)]
#[error("this server shows another host key than the one you approved. Someone may be in between, or the server was installed again")]
struct HostKeyChanged;

pub fn other_host_key(e: &anyhow::Error) -> bool {
    e.is::<HostKeyChanged>()
}

#[derive(Debug, thiserror::Error)]
#[error("the server refused the sign-in for {0}")]
struct NoEntry(String);

/// Whether the server said no to who signs in.
pub fn no_entry(e: &anyhow::Error) -> bool {
    e.is::<NoEntry>()
}

/// Goes on only with the key that was approved; without one it only tells which
/// key there is.
struct Door {
    want: Option<Vec<u8>>,
    seen: Arc<Mutex<Option<Vec<u8>>>>,
    gone: Arc<AtomicBool>,
}

impl Drop for Door {
    fn drop(&mut self) {
        self.gone.store(true, Relaxed);
    }
}

impl client::Handler for Door {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool> {
        let russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Err(HostKeyChanged.into()) };
        let wire = key.to_bytes()?;
        let same = self.want.as_ref().map(|w| *w == wire);
        *self.seen.lock().expect("one thread") = Some(wire);
        match same {
            Some(true) => Ok(true),
            Some(false) => Err(HostKeyChanged.into()),
            None => bail!("only looking"),
        }
    }
}

fn settings(keys: Vec<Algorithm>) -> client::Config {
    let mut c = client::Config::default();
    c.client_id = russh::SshId::Standard(Cow::Borrowed("SSH-2.0-espcrypt"));
    c.window_size = 8 << 20;
    c.maximum_packet_size = 32768;
    c.channel_buffer_size = 1024;
    // A browser has no instructions for AES to give, and ChaCha20 is fast without.
    let ciphers = vec![cipher::CHACHA20_POLY1305, cipher::AES_128_GCM, cipher::AES_256_GCM, cipher::AES_128_CTR, cipher::AES_192_CTR, cipher::AES_256_CTR];
    c.preferred = russh::Preferred { key: keys.into(), cipher: ciphers.into(), ..Default::default() };
    c
}

fn rsa() -> [Algorithm; 2] {
    [HashAlg::Sha512, HashAlg::Sha256].map(|h| Algorithm::Rsa { hash: Some(h) })
}

fn explain(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<russh::Error>() {
        Some(russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Key, .. }) => HostKeyChanged.into(),
        Some(russh::Error::NoCommonAlgo { .. }) => anyhow!("the server and espcrypt have no safe encryption in common"),
        Some(russh::Error::Disconnect | russh::Error::HUP | russh::Error::IO(_)) => anyhow!("the server closed the connection"),
        _ => e,
    }
}

/// The key that a server shows.
#[derive(Clone, Debug, PartialEq)]
pub struct HostKey {
    pub line: String,
}

impl HostKey {
    pub fn fingerprint(&self) -> String {
        crate::shared::server::fingerprint(&self.line)
    }
}

/// Asks which key a server has, for somebody to approve it.
pub async fn host_key(way: &Way, host: &str, port: u16) -> Result<HostKey> {
    let pipe = Pipe::open(way, host, port).await?;
    let _cut = pipe.cut();
    let mut keys = vec![Algorithm::Ed25519];
    keys.extend([EcdsaCurve::NistP256, EcdsaCurve::NistP384, EcdsaCurve::NistP521].map(|curve| Algorithm::Ecdsa { curve }));
    keys.extend(rsa());
    let seen = Arc::<Mutex<_>>::default();
    let door = Door { want: None, seen: seen.clone(), gone: Arc::default() };
    let e = match within(secs(25), client::connect_stream(Arc::new(settings(keys)), pipe, door)).await {
        Some(Err(e)) => explain(e),
        _ => anyhow!("the server does not answer"),
    };
    let wire = seen.lock().expect("one thread").take();
    wire.map(|w| HostKey { line: line_of(&w) }).ok_or(e)
}

type Ask = (Vec<u8>, &'static str, oneshot::Sender<Result<Vec<u8>>>);

/// Signs with the key on the espvault. That happens in a task of its own,
/// because what SSH uses may go to another thread, and USB may not.
struct OnBoard(mpsc::UnboundedSender<Ask>);

impl OnBoard {
    fn new(board: Rc<Board>, key: SshKey) -> OnBoard {
        let (to, mut asked) = mpsc::unbounded::<Ask>();
        spawn_local(async move {
            while let Some((data, rsa, back)) = asked.next().await {
                let _ = back.send(board.sign_ssh(&key, &data, rsa).await);
            }
        });
        OnBoard(to)
    }
}

impl russh::Signer for OnBoard {
    type Error = anyhow::Error;

    async fn auth_sign(&mut self, _: &russh::keys::agent::AgentIdentity, hash: Option<HashAlg>, data: Vec<u8>) -> Result<Vec<u8>> {
        let rsa = if hash == Some(HashAlg::Sha256) { "rsa-sha2-256" } else { "rsa-sha2-512" };
        let (back, signed) = oneshot::channel();
        self.0.unbounded_send((data.clone(), rsa, back)).ok().context("the espvault is gone")?;
        let sig = signed.await.context("the espvault is gone")??;
        let mut w = SshWriter(data);
        w.bytes(&sig);
        Ok(w.0)
    }
}

/// A connection on which somebody is signed in. It closes with the last Rc.
pub struct Client {
    handle: Handle<Door>,
    gone: Arc<AtomicBool>,
    _cut: Cut,
}

impl Client {
    pub async fn open(way: &Way, t: &Target, auth: &Auth) -> Result<Rc<Client>> {
        let want = key_from_line(&t.host_key)?;
        let key = PublicKey::from_bytes(&want).context("the saved key of this server is damaged")?;
        let keys = match key.algorithm() {
            Algorithm::Rsa { .. } => rsa().to_vec(),
            a => vec![a],
        };
        let pipe = Pipe::open(way, &t.host, t.port).await?;
        let cut = pipe.cut();
        let gone = Arc::<AtomicBool>::default();
        let door = Door { want: Some(want), seen: Arc::default(), gone: gone.clone() };
        let go = client::connect_stream(Arc::new(settings(keys)), pipe, door);
        let handle = within(secs(30), go).await.context("the server does not answer")?.map_err(explain)?;
        let mut c = Client { handle, gone, _cut: cut };
        // Somebody may have to press a button for it.
        let entered = within(secs(75), c.enter(&t.user, auth)).await.context("signing in took too long")?;
        if !entered.map_err(explain)? {
            return Err(NoEntry(t.user.clone()).into());
        }
        let c = Rc::new(c);
        spawn_local(watch(Rc::downgrade(&c)));
        Ok(c)
    }

    async fn enter(&mut self, user: &str, auth: &Auth) -> Result<bool> {
        let h = &mut self.handle;
        let said = match auth {
            Auth::Board(board, key) => {
                let public = PublicKey::from_bytes(&key.public.ssh_wire())?;
                let hash = if public.algorithm().is_rsa() {
                    // It tells this right after the first words.
                    sleep(60).await;
                    Some(h.best_supported_rsa_hash().await.ok().flatten().flatten().unwrap_or(HashAlg::Sha512))
                } else {
                    None
                };
                h.authenticate_publickey_with(user, public, hash, &mut OnBoard::new(board.clone(), key.clone())).await?
            }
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
        Ok(matches!(said, AuthResult::Success))
    }

    pub fn gone(&self) -> bool {
        self.gone.load(Relaxed)
    }

    fn lost(&self, e: russh::Error) -> anyhow::Error {
        if self.gone() { anyhow!("the connection to the server is gone") } else { anyhow!("the server refused this: {e}") }
    }

    async fn channel(&self) -> Result<Channel<Msg>> {
        self.handle.channel_open_session().await.map_err(|e| self.lost(e))
    }

    pub async fn subsystem(&self, name: &str) -> Result<ChannelStream<Msg>> {
        let mut c = self.channel().await?;
        c.request_subsystem(true, name).await.map_err(|e| self.lost(e))?;
        loop {
            match c.wait().await {
                Some(ChannelMsg::Success) => return Ok(c.into_stream()),
                Some(ChannelMsg::WindowAdjusted { .. }) => {}
                _ => bail!("the server offers no {}", name.to_uppercase()),
            }
        }
    }

    /// Runs a command, and gives how it ended, what it said and what it
    /// complained about.
    pub async fn run(&self, line: &str) -> Result<(u32, String, String)> {
        self.run_with(line, &[]).await
    }

    /// The same, for a command that reads input.
    pub async fn run_with(&self, line: &str, input: &[u8]) -> Result<(u32, String, String)> {
        let mut c = self.channel().await?;
        c.exec(true, line).await.map_err(|e| self.lost(e))?;
        if !input.is_empty() {
            let _ = c.data_bytes(input.to_vec()).await;
        }
        let _ = c.eof().await;
        let (mut code, mut out, mut err) = (None, Vec::new(), Vec::new());
        while let Some(m) = c.wait().await {
            match m {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, .. } => err.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                ChannelMsg::ExitSignal { .. } => code = Some(128),
                ChannelMsg::Failure => bail!("the server does not run commands"),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
        Ok((code.context("the connection to the server is gone")?, text(out), text(err)))
    }

    /// Whether the server passes a connection on to this socket on it.
    pub async fn reaches(&self, socket: &str) -> bool {
        self.handle.channel_open_direct_streamlocal(socket).await.is_ok()
    }

    /// Opens a terminal of that many columns and rows.
    pub async fn shell(self: &Rc<Self>, cols: u32, rows: u32) -> Result<(Shell, Said)> {
        let c = self.channel().await?;
        let modes = [(Pty::ECHO, 1), (Pty::IUTF8, 1), (Pty::TTY_OP_ISPEED, 115_200), (Pty::TTY_OP_OSPEED, 115_200)];
        c.request_pty(false, "xterm-256color", cols, rows, 0, 0, &modes).await.map_err(|e| self.lost(e))?;
        c.request_shell(true).await.map_err(|e| self.lost(e))?;
        let (from, to) = c.split();
        Ok((Shell { to: Rc::new(to), _client: self.clone() }, Said { from }))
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

/// Asks every now and then whether the server is still there: neither the
/// server nor what is in between then thinks that nobody uses it.
async fn watch(c: Weak<Client>) {
    loop {
        sleep(20_000).await;
        let Some(c) = c.upgrade().filter(|c| !c.gone()) else { return };
        if within(secs(60), c.handle.send_ping()).await.is_none() {
            c.gone.store(true, Relaxed);
            return;
        }
    }
}

/// What is typed in a terminal goes here.
#[derive(Clone)]
pub struct Shell {
    to: Rc<ChannelWriteHalf<Msg>>,
    _client: Rc<Client>,
}

/// What a terminal says.
pub struct Said {
    from: ChannelReadHalf,
}

impl Shell {
    pub async fn write(&self, b: Vec<u8>) -> Result<()> {
        Ok(self.to.data_bytes(b).await?)
    }

    pub async fn resize(&self, cols: u32, rows: u32) {
        let _ = self.to.window_change(cols, rows, 0, 0).await;
    }

    pub async fn close(&self) {
        let _ = self.to.close().await;
    }
}

impl Said {
    /// None when the terminal ended.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.from.wait().await? {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => return Some(data.to_vec()),
                ChannelMsg::Failure => return None,
                ChannelMsg::Close => return None,
                _ => {}
            }
        }
    }
}

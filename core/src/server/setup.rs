//! Getting a server ready: signing in once, putting a key on it that never
//! leaves the espvault, and installing what is missing.

use super::address::{Address, dial, probe};
use super::fail::{Fail, is};
use super::record::{DEFAULT_FOLDER, Kept, Record, SECRET, board_line, clean_label, fingerprint, key_from_line, new_id};
use super::sftp::random_name;
use super::speed::Speed;
use super::ssh::{Auth, Client, Target, quote};
use super::{Board, Conn, Servers, conn, free_space, path};
use crate::keys::Alg;
use crate::proc::Ctx;
use crate::util::{self, b64};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Method {
    #[default]
    Password,
    KeyFile,
    /// An SSH key that is on the espvault already.
    Board,
}

#[derive(Clone, Default)]
pub struct SetupRequest {
    pub name: String,
    pub host: String,
    pub port: i64,
    pub user: String,
    pub folder: String,
    pub host_key: String,
    pub method: Method,
    pub password: Zeroizing<String>,
    pub key_path: String,
    pub key_passphrase: Zeroizing<String>,
    pub sudo_password: Zeroizing<String>,
    /// The key for Method::Board, as a line or by its name.
    pub use_key: String,
    pub outside: String,
    pub outside_port: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    #[default]
    Waiting,
    Running,
    Done,
    Failed,
}

/// What the wizard has to ask before it can go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ask {
    Fingerprint,
    Password,
    Passphrase,
    Sudo,
    Root,
    Folder,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SetupStep {
    pub id: &'static str,
    pub title: &'static str,
    pub state: StepState,
    pub detail: String,
    pub error: String,
    pub need: Option<Ask>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetupState {
    pub steps: Vec<SetupStep>,
    pub running: bool,
    pub done: bool,
    pub failed: bool,
    pub server_id: String,
    pub speed: Option<Speed>,
}

#[derive(Debug, thiserror::Error)]
#[error("{text}")]
struct Need {
    what: Ask,
    text: String,
}

fn need(what: Ask, text: impl Into<String>) -> anyhow::Error {
    Need { what, text: text.into() }.into()
}

fn needs(e: &anyhow::Error) -> Option<Ask> {
    e.chain().find_map(|c| c.downcast_ref::<Need>()).map(|n| n.what)
}

static USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._@\\-]*\$?$").expect("a good pattern"));
static FOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._/@+ ~-]+$").expect("a good pattern"));

fn check_folder(f: &str) -> Result<()> {
    if !f.is_empty() && (!FOLDER.is_match(f) || f.contains("..")) {
        bail!("use only letters, numbers, spaces and . _ - / in the folder name");
    }
    Ok(())
}

/// Checks what somebody typed, and fills in what can be known from it.
pub fn clean_request(r: &mut SetupRequest) -> Result<()> {
    (r.user, r.name, r.folder) = (r.user.trim().into(), clean_label(&r.name), r.folder.trim().into());
    if r.host.trim().is_empty() {
        (r.host, r.port) = (std::mem::take(&mut r.outside), std::mem::take(&mut r.outside_port));
    }
    let mut address = Address::new(&r.host, r.port);
    let user = address.clean()?;
    if r.user.is_empty() {
        r.user = user;
    }
    let mut outside = Address::default();
    if !r.outside.trim().is_empty() {
        outside = Address::new(&r.outside, r.outside_port);
        outside.clean()?;
    }
    if outside.same(&address) {
        outside = Address::default();
    }
    (r.host, r.port, r.outside, r.outside_port) = (address.host, address.port, outside.host, outside.port);
    if !USER.is_match(&r.user) {
        bail!("type the user name on the server");
    }
    check_folder(&r.folder)?;
    if r.name.is_empty() {
        r.name = r.host.clone();
    }
    Ok(())
}

impl SetupRequest {
    pub fn target(&self) -> Target {
        Target {
            host: self.host.clone(),
            port: self.port as u16,
            user: self.user.clone(),
            host_key: self.host_key.clone(),
            outside: self.outside.clone(),
            outside_port: self.outside_port as u16,
            no_aes: false,
        }
    }

    fn at(&self) -> Address {
        Address::new(&self.host, self.port)
    }

    /// How to sign in this once.
    pub(super) fn auth(&self, m: &Servers) -> Result<Auth> {
        match self.method {
            Method::Password if self.password.is_empty() => Err(need(Ask::Password, format!("type the password of {} on this server", self.user))),
            Method::Password => Ok(Auth::Password(self.password.clone())),
            Method::KeyFile => {
                let data = std::fs::read_to_string(&self.key_path).map(Zeroizing::new);
                let data = data.map_err(|e| need(Ask::Password, format!("the key file could not be read: {e}")))?;
                let words = Some(self.key_passphrase.as_str()).filter(|p| !p.is_empty());
                match russh::keys::decode_secret_key(&data, words) {
                    Ok(k) => Ok(Auth::Key(Arc::new(k))),
                    Err(russh::keys::Error::KeyIsEncrypted) => Err(need(Ask::Passphrase, "this key file has a passphrase; type it")),
                    Err(e) => Err(need(Ask::Passphrase, format!("the key file does not open: {e}"))),
                }
            }
            Method::Board if self.use_key.is_empty() => Err(need(Ask::Password, "choose the SSH key on your espvault")),
            Method::Board => {
                let board = m.active()?;
                let key = chosen_key(&board, &self.use_key)?;
                Record::of(Kept { name: self.host.clone(), key, ..Default::default() }, board).auth()
            }
        }
    }
}

/// A key that was chosen by its line or by its name.
fn chosen_key(b: &Board, want: &str) -> Result<String> {
    if key_from_line(want).is_ok_and(|k| russh::keys::PublicKey::from_bytes(&k).is_ok()) {
        return Ok(want.into());
    }
    let found = b.ssh_keys()?.into_iter().find(|k| k.label == want);
    found.map(|k| board_line(&k.public)).ok_or_else(|| need(Ask::Password, format!("the SSH key {want:?} is not on your espvault; choose another one")))
}

const LOOK: &str = r##"[ ! -r /etc/os-release ] || . /etc/os-release
echo "kernel $(uname -s)"
echo "id $ID"
echo "like $ID_LIKE"
echo "name $PRETTY_NAME"
echo "uid $(id -u)"
echo "home $HOME"
PATH=$PATH:/usr/sbin:/sbin:/usr/local/bin
for m in apt-get dnf yum pacman apk zypper; do command -v $m >/dev/null 2>&1 && { echo "manager $m"; break; }; done
if command -v sudo >/dev/null 2>&1; then if sudo -n true >/dev/null 2>&1; then echo "sudo free"; else echo "sudo asks"; fi; fi"##;

pub(super) const ADD_KEY: &str = r##"umask 077
K=$HOME/.ssh/authorized_keys
mkdir -p "$HOME/.ssh" || exit 1
[ -L "$K" ] && K=$(readlink -f "$K")
[ -e "$K" ] || : > "$K"
if grep -qF -- "$1" "$K"; then echo already; else
  if [ -s "$K" ] && [ "$(tail -c 1 "$K" | od -An -tx1 | tr -d ' ')" != 0a ]; then echo >> "$K"; fi
  echo "$1 $2" >> "$K" || exit 1
fi
chmod go-w "$HOME" "$HOME/.ssh" "$K" 2>/dev/null
command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" >/dev/null 2>&1
grep -qF -- "$1" "$K""##;

const DROP_KEY: &str = r##"K=$HOME/.ssh/authorized_keys
[ -L "$K" ] && K=$(readlink -f "$K")
[ -f "$K" ] || exit 0
cp -p "$K" "$K.espcrypt" || exit 1
grep -vF -- "$1" "$K" > "$K.espcrypt"
[ $? -le 1 ] || exit 1
mv -f "$K.espcrypt" "$K""##;

const ENABLE_SFTP: &str = r##"C=/etc/ssh/sshd_config
[ -f "$C" ] || exit 1
grep -Eiq '^[[:space:]]*Subsystem[[:space:]]+sftp' "$C" /etc/ssh/sshd_config.d/*.conf 2>/dev/null && exit 1
cp -p "$C" "$C.espcrypt" && { echo 'Subsystem sftp internal-sftp'; cat "$C.espcrypt"; } > "$C"
if ! sshd -t; then mv -f "$C.espcrypt" "$C"; exit 1; fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload"##;

/// Comes after a line that sets U to the user.
const ALLOW_FORWARDING: &str = r##"C=/etc/ssh/sshd_config
D=/etc/ssh/sshd_config.d
F=$D/espcrypt.conf
grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$C" || exit 1
mkdir -p "$D"
printf 'Match User %s\n\tAllowTcpForwarding local\n\tAllowStreamLocalForwarding local\n\tDisableForwarding no\n' "$U" > "$F.new" && mv -f "$F.new" "$F" && chmod 644 "$F"
if ! sshd -t; then rm -f "$F"; exit 1; fi
sshd -T -C "user=$U,host=espcrypt,addr=127.0.0.1" | grep -Eiq '^(allowtcpforwarding (no|remote)|allowstreamlocalforwarding (no|remote)|disableforwarding yes)' && { rm -f "$F"; exit 1; }
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload
echo changed"##;

pub(super) fn with_args(script: &str, args: &[&str]) -> String {
    let args: String = args.iter().map(|a| format!(" {}", quote(a))).collect();
    format!("sh -c {} sh{args}", quote(script))
}

pub(super) fn remove_key(ctx: &Ctx, c: &Client, line: &str) -> Result<()> {
    conn::run(ctx, c, &with_args(DROP_KEY, &[line]), None).1
}

pub(super) fn clean_comment(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || " -.".contains(*c)).collect()
}

/// What proves, in the folder on the server, which espvault it belongs to.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Marker {
    format: String,
    version: i64,
    id: String,
    mark: String,
}

fn marker_path(folder: &str) -> String {
    path::join(&[folder, ".espcrypt", "server.json"])
}

#[derive(Default)]
struct System {
    name: String,
    root: bool,
    sudo: bool,
    sudo_asks: bool,
    manager: String,
    home: String,
}

#[derive(Clone, Copy, Default)]
struct Missing {
    nbd: bool,
    flock: bool,
    sftp: bool,
}

type StepRun = fn(&mut Work, &Ctx, &Setup) -> Result<String>;

const PLAN: [(&str, &str, StepRun); 10] = [
    ("reach", "Reach the server and check its host key", Work::reach),
    ("login", "Sign in", Work::login),
    ("system", "Look at the system", Work::look_at),
    ("key", "Make an SSH key on your espvault", Work::make_key),
    ("install-key", "Put the key on the server", Work::install_key),
    ("key-login", "Sign in with only that key", Work::key_login),
    ("packages", "Install what is missing", Work::packages),
    ("folder", "Make the storage folder", Work::folder),
    ("save", "Save the server on your espvault", Work::save),
    ("test", "Test files and disks", Work::test),
];

pub struct Setup {
    m: Arc<Servers>,
    state: Mutex<SetupState>,
    ctx: Mutex<Ctx>,
    work: Mutex<Work>,
    on_change: Box<dyn Fn(&SetupState) + Send + Sync>,
}

#[derive(Default)]
struct Work {
    req: SetupRequest,
    first: Option<Arc<Client>>,
    keyed: Option<Arc<Conn>>,
    sys: System,
    record: Record,
    existing: bool,
    new_key: bool,
    sudo_ok: bool,
}

impl Servers {
    pub fn new_setup(&self, mut req: SetupRequest, on_change: impl Fn(&SetupState) + Send + Sync + 'static) -> Result<Arc<Setup>> {
        clean_request(&mut req)?;
        if req.host_key.is_empty() {
            bail!("check the fingerprint of the server first");
        }
        let steps = PLAN.map(|(id, title, _)| SetupStep { id, title, ..Default::default() }).into();
        Ok(Arc::new(Setup {
            m: self.me.upgrade().ok_or(Fail::Closed)?,
            state: Mutex::new(SetupState { steps, ..Default::default() }),
            ctx: Mutex::default(),
            work: Mutex::new(Work { req, ..Default::default() }),
            on_change: Box::new(on_change),
        }))
    }
}

impl Setup {
    pub fn state(&self) -> SetupState {
        self.state.lock().clone()
    }

    fn change(&self, f: impl FnOnce(&mut SetupState)) {
        let mut s = self.state.lock();
        f(&mut s);
        let now = s.clone();
        drop(s);
        (self.on_change)(&now);
    }

    fn detail(&self, text: &str) {
        self.change(|s| s.steps.iter_mut().filter(|s| s.state == StepState::Running).for_each(|s| s.detail = text.into()));
    }

    fn begin(&self, ctx: &Ctx) -> Result<Ctx> {
        let mut s = self.state.lock();
        if s.running || s.done {
            bail!("the wizard is busy already");
        }
        (s.running, s.failed) = (true, false);
        let ctx = ctx.child();
        *self.ctx.lock() = ctx.clone();
        Ok(ctx)
    }

    pub fn run(&self, ctx: &Ctx) -> Result<()> {
        let ctx = &self.begin(ctx)?;
        let mut w = self.work.lock();
        for (i, (_, title, step)) in PLAN.iter().enumerate() {
            if self.state.lock().steps[i].state == StepState::Done {
                continue;
            }
            self.change(|s| s.steps[i] = SetupStep { state: StepState::Running, id: s.steps[i].id, title, ..Default::default() });
            match step(&mut w, ctx, self) {
                Ok(detail) => self.change(|s| (s.steps[i].state, s.steps[i].detail) = (StepState::Done, detail)),
                Err(e) => {
                    self.m.log("error", format!("[Server] {}: {title} failed: {e:#}", w.req.host));
                    self.change(|s| {
                        let st = &mut s.steps[i];
                        (st.state, st.error, st.need) = (StepState::Failed, format!("{e:#}"), needs(&e));
                        (s.running, s.failed) = (false, true);
                    });
                    return Err(e);
                }
            }
        }
        w.forget_secrets();
        w.close();
        self.change(|s| (s.running, s.done, s.server_id) = (false, true, w.record.id.clone()));
        self.m.log("info", format!("[Server] {} is ready ({})", w.record.name, w.record.address()));
        self.m.hooks.changed();
        Ok(())
    }

    /// Goes on after a step failed, with what was asked for it.
    pub fn retry(&self, ctx: &Ctx, new: &SetupRequest) -> Result<()> {
        if self.state.lock().running {
            bail!("the wizard is busy already");
        }
        let folder = new.folder.trim();
        check_folder(folder)?;
        let mut w = self.work.lock();
        let r = &mut w.req;
        for (have, now) in [(&mut r.password, &new.password), (&mut r.sudo_password, &new.sudo_password), (&mut r.key_passphrase, &new.key_passphrase)] {
            if !now.is_empty() {
                *have = now.clone();
            }
        }
        (r.method, r.key_path) = (new.method, new.key_path.clone());
        match new.method {
            Method::Board if new.use_key.is_empty() => {}
            Method::Board => r.use_key = new.use_key.clone(),
            _ => r.use_key.clear(),
        }
        let moved = folder != r.folder;
        r.folder = folder.into();
        drop(w);
        let mut again = false;
        for s in &mut self.state.lock().steps {
            again |= moved && s.id == "system";
            if again || s.state == StepState::Failed {
                (s.state, s.need) = (StepState::Waiting, None);
                s.error.clear();
            }
        }
        self.run(ctx)
    }

    /// Stops, and takes a key that was made for nothing off the espvault.
    pub fn close(&self, ctx: &Ctx) {
        self.ctx.lock().cancel();
        let Some(mut w) = self.work.try_lock_for(Duration::from_secs(5)) else { return };
        if !self.state.lock().done && w.new_key && !w.existing && w.record.object == 0
            && let Ok(k) = w.record.ssh_key()
        {
            if let Some(c) = &w.first {
                let _ = remove_key(ctx, c, &w.record.key);
            }
            if w.record.board().and_then(|b| b.delete(k.id)).is_ok() {
                self.m.log("info", format!("[Server] The unused SSH key of {} was taken off your espvault", w.req.host));
            }
        }
        w.forget_secrets();
        w.close();
    }
}

impl Work {
    fn forget_secrets(&mut self) {
        let r = &mut self.req;
        (r.password, r.sudo_password, r.key_passphrase) = Default::default();
    }

    fn close(&mut self) {
        self.first = None;
        if let Some(k) = self.keyed.take() {
            k.close();
        }
    }

    fn reach(&mut self, ctx: &Ctx, _: &Setup) -> Result<String> {
        let (line, _) = probe(ctx, &self.req)?;
        if line != self.req.host_key {
            return Err(need(
                Ask::Fingerprint,
                format!("the server now shows another host key ({}) than the one you approved. Do not go on if you did not expect this", fingerprint(&line)),
            ));
        }
        Ok(fingerprint(&line))
    }

    /// The server as it is on an espvault already.
    fn known(&self, m: &Servers) -> Option<Record> {
        let list = m.records.list().ok()?;
        let mine = |r: &&Record| r.user == self.req.user;
        let same = list.iter().filter(mine).find(|r| r.host_key == self.req.host_key);
        let routes = self.req.target().routes();
        same.or_else(|| list.iter().filter(mine).find(|r| routes.iter().any(|t| r.has(&t.at())))).cloned()
    }

    fn login(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        self.first = None;
        let target = self.req.target();
        if self.req.password.is_empty()
            && self.req.key_path.is_empty()
            && let Some(auth) = self.known(&s.m).and_then(|r| r.auth().ok())
            && let Ok(c) = dial(ctx, &target, &auth)
        {
            self.first = Some(Arc::new(c));
            return Ok("with the key that is on your espvault already".into());
        }
        let auth = self.req.auth(&s.m)?;
        let c = dial(ctx, &target, &auth).map_err(|e| {
            let user = &self.req.user;
            match self.req.method {
                _ if !is(&e, Fail::Auth) => e,
                Method::Password => need(
                    Ask::Password,
                    format!("the server refused this user name or password. Some servers do not let {user} sign in with a password: use an existing key then"),
                ),
                _ => need(Ask::Password, format!("the server refused this key for {user}")),
            }
        })?;
        self.first = Some(Arc::new(c));
        Ok(format!("as {}", self.req.user))
    }

    fn shell(&self, ctx: &Ctx) -> Result<Arc<Client>> {
        match (&self.keyed, &self.first) {
            (Some(k), _) => k.client(ctx),
            (_, Some(f)) => Ok(f.clone()),
            _ => bail!("sign in first"),
        }
    }

    fn keyed(&self) -> Result<&Arc<Conn>> {
        self.keyed.as_ref().context("sign in first")
    }

    fn run(&self, ctx: &Ctx, command: &str) -> Result<String> {
        let (out, r) = conn::run(ctx, &*self.shell(ctx)?, &format!("sh -c {}", quote(command)), None);
        r.map(|()| out)
    }

    fn look_at(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        let out = self.run(ctx, LOOK).map_err(|e| e.context(format!("the server does not run commands for {}", self.req.user)))?;
        let mut sys = System::default();
        let mut kernel = "";
        for l in out.lines() {
            let (k, v) = l.trim().split_once(' ').unwrap_or((l.trim(), ""));
            match k {
                "kernel" => kernel = v,
                "name" => sys.name = v.into(),
                "uid" => sys.root = v == "0",
                "home" => sys.home = v.into(),
                "manager" => sys.manager = v.into(),
                "sudo" => (sys.sudo, sys.sudo_asks) = (true, v == "asks"),
                _ => {}
            }
        }
        if kernel != "Linux" {
            bail!("this is {kernel}; espcrypt needs a Linux server");
        }
        if !sys.home.starts_with('/') {
            bail!("this user has no home folder on the server");
        }
        let home = path::clean(&sys.home);
        let mut folder = match self.req.folder.as_str() {
            "" | "~" => path::join(&[&home, DEFAULT_FOLDER]),
            f if f.starts_with('/') => path::clean(f),
            f => path::join(&[&home, f.strip_prefix("~/").unwrap_or(f)]),
        };
        if folder == "/" || folder == home || folder == "/tmp" || folder.starts_with("/tmp/") {
            folder = path::join(&[&folder, DEFAULT_FOLDER]);
        }
        self.sys = sys;
        self.claim(ctx, s, &folder)?;
        let who = match &self.sys {
            s if s.root => "administrator",
            s if s.sudo_asks => "sudo with a password",
            s if s.sudo => "sudo",
            _ => "no sudo",
        };
        if self.sys.name.is_empty() {
            self.sys.name = "Linux".into();
        }
        Ok(format!("{} · {who}", self.sys.name))
    }

    fn read_marker(&self, ctx: &Ctx, folder: &str) -> Result<Option<Marker>> {
        let out = self.run(ctx, &format!("cat {} 2>/dev/null || true", quote(&marker_path(folder))))?;
        if out.trim().is_empty() {
            return Ok(None);
        }
        let m = util::from_json::<Marker>(out.as_bytes()).ok().filter(|m| m.format == "espcrypt-server");
        m.map(Some).ok_or_else(|| anyhow!("the file {} is damaged", marker_path(folder)))
    }

    /// Goes on with a server that the espvault knows.
    fn take(&mut self, r: Record, folder: &str) {
        let q = &self.req;
        let mut r = r;
        (r.user, r.host_key, r.name, r.folder) = (q.user.clone(), q.host_key.clone(), q.name.clone(), folder.into());
        if q.outside.is_empty() {
            r.meet(q.at());
        } else {
            (r.host, r.port, r.outside, r.outside_port) = (q.host.clone(), q.port, q.outside.clone(), q.outside_port);
        }
        (self.record, self.existing) = (r, true);
    }

    /// Finds out whose the folder is.
    fn claim(&mut self, ctx: &Ctx, s: &Setup, folder: &str) -> Result<()> {
        let list = s.m.records.list()?;
        if let Some(mark) = self.read_marker(ctx, folder)? {
            return match list.into_iter().find(|r| r.id == mark.id) {
                Some(r) if r.mark() == mark.mark => {
                    self.take(r, folder);
                    Ok(())
                }
                Some(_) => Err(need(Ask::Folder, format!("the folder {folder} belongs to another key than the one on your espvault. Choose another folder"))),
                None => Err(need(
                    Ask::Folder,
                    format!("the folder {folder} was made with another espvault, and only that one opens what is in it. Connect that espvault, or choose another folder"),
                )),
            };
        }
        if let Some(r) = self.known(&s.m) {
            let mut at = folder.to_string();
            if r.folder != folder && self.read_marker(ctx, &r.folder)?.is_some_and(|m| m.id == r.id) {
                if !self.req.folder.is_empty() {
                    let text = format!("this server is on your espvault already, with the folder {}. Leave the folder empty to use that one", r.folder);
                    return Err(need(Ask::Folder, text));
                }
                at = r.folder.clone();
            }
            self.take(r, &at);
            return Ok(());
        }
        if !self.record.id.is_empty() && !self.existing {
            self.record.folder = folder.into();
            return Ok(());
        }
        let board = s.m.active()?;
        let mut secret = Zeroizing::new(util::random::<SECRET>());
        if let Ok(extra) = board.0.new_keyfile_bytes(SECRET).map(Zeroizing::new) {
            secret.iter_mut().zip(extra.iter()).for_each(|(a, b)| *a ^= b);
        }
        let q = &self.req;
        let kept = Kept {
            id: new_id(),
            name: q.name.clone(),
            host: q.host.clone(),
            port: q.port,
            outside: q.outside.clone(),
            outside_port: q.outside_port,
            user: q.user.clone(),
            folder: folder.into(),
            host_key: q.host_key.clone(),
            secret: b64(&secret[..]),
            ..Default::default()
        };
        self.record = Record::of(kept, board);
        self.existing = false;
        Ok(())
    }

    fn make_key(&mut self, _: &Ctx, s: &Setup) -> Result<String> {
        if !self.record.key.is_empty() {
            if self.record.ssh_key().is_ok() {
                return Ok("uses the key that is there already".into());
            }
            self.record.key.clear();
        }
        let board = self.record.board()?.clone();
        if !self.req.use_key.is_empty() {
            self.record.key = chosen_key(&board, &self.req.use_key)?;
            if let Err(e) = self.record.ssh_key() {
                self.record.key.clear();
                return Err(e);
            }
            return Ok("uses the SSH key you chose".into());
        }
        s.detail("Your espvault makes the key; its private part never leaves it");
        let label = clean_label(&self.record.title());
        let made = board.new_ssh_key(&label, Some(Alg::Ed25519), 0).or_else(|e| {
            if format!("{e:#}").contains("only ECDSA P-256") { board.new_ssh_key(&label, Some(Alg::P256), 0) } else { Err(e) }
        });
        let k = made.map_err(|e| e.context("your espvault could not make the key"))?;
        (self.record.key, self.new_key) = (board_line(&k.public), true);
        Ok(format!("{} · {}", k.public.ssh_type(), fingerprint(&self.record.key)))
    }

    fn install_key(&mut self, ctx: &Ctx, _: &Setup) -> Result<String> {
        let comment = format!("{}@espcrypt", clean_comment(&self.record.name).replace(' ', "-"));
        let r = conn::run(ctx, &*self.shell(ctx)?, &with_args(ADD_KEY, &[&self.record.key, &comment]), None);
        r.1.map_err(|e| e.context("the key could not be added to ~/.ssh/authorized_keys"))?;
        Ok("in ~/.ssh/authorized_keys".into())
    }

    fn key_login(&mut self, ctx: &Ctx, _: &Setup) -> Result<String> {
        let r = self.record.clone();
        let conn = Conn::new(self.req.target(), &r.folder.clone(), Arc::new(move || r.auth()), || {});
        if let Err(e) = conn.client(ctx) {
            conn.close();
            if is(&e, Fail::Auth) {
                bail!("the server does not accept the new key. Its SSH settings (sshd_config) may turn off PubkeyAuthentication or use another AuthorizedKeysFile");
            }
            return Err(e);
        }
        self.close();
        self.keyed = Some(conn);
        Ok("the password is no longer needed for signing in".into())
    }

    fn as_root(&mut self, ctx: &Ctx, script: &str) -> Result<String> {
        let c = self.shell(ctx)?;
        let script = quote(&format!("PATH=$PATH:/usr/sbin:/sbin; export PATH LC_ALL=C; {script}"));
        let run = |line: String, input: Option<&[u8]>| {
            let (out, r) = conn::run(ctx, &c, &line, input);
            r.map(|()| out)
        };
        let user = &self.req.user;
        if self.sys.root {
            return run(format!("sh -c {script}"), None);
        }
        if !self.sys.sudo {
            return Err(need(
                Ask::Root,
                format!("{user} may not install programs on this server: there is no sudo. Sign in as root, or install these yourself: qemu-nbd (package qemu-utils or qemu-img), flock (util-linux) and an SFTP server"),
            ));
        }
        if !self.sys.sudo_asks {
            return run(format!("sudo -n sh -c {script}"), None);
        }
        let password = if self.req.sudo_password.is_empty() { &self.req.password } else { &self.req.sudo_password };
        if password.is_empty() {
            return Err(need(Ask::Sudo, "sudo on this server asks for a password; type it"));
        }
        let line = Zeroizing::new(format!("{}\n", password.as_str()));
        if !self.sudo_ok {
            if run("sudo -k -S -p '' true".into(), Some(line.as_bytes())).is_err() {
                let text = format!("sudo on this server did not accept the password, or {user} may not use sudo");
                self.req.sudo_password = Default::default();
                return Err(need(Ask::Sudo, text));
            }
            self.sudo_ok = true;
        }
        run(format!("sudo -S -p '' sh -c {script}"), Some(line.as_bytes()))
    }

    fn missing(&self, ctx: &Ctx) -> Result<Missing> {
        let ask = r#"PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin; for t in qemu-nbd flock; do command -v $t >/dev/null 2>&1 && echo "$t"; done; true"#;
        let out = self.run(ctx, ask)?;
        let keyed = self.keyed()?;
        let sftp = match keyed.files(ctx) {
            Ok(_) => false,
            Err(_) if keyed.connected() => true,
            Err(e) => return Err(e),
        };
        Ok(Missing { nbd: !out.contains("qemu-nbd"), flock: !out.contains("flock"), sftp })
    }

    fn packages(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        let t = self.missing(ctx)?;
        let mut done: Vec<String> = Vec::new();
        type Gone = fn(Missing) -> bool;
        let all: [(&str, &str, Gone); 3] = [("nbd", "qemu-nbd", |t| t.nbd), ("flock", "flock", |t| t.flock), ("sftp", "the SFTP server", |t| t.sftp)];
        for (key, name, gone) in all.into_iter().filter(|w| (w.2)(t)) {
            let options = package_names(&self.sys.manager, key);
            if options.is_empty() {
                bail!("espcrypt does not know how to install programs on {}. Install {name} yourself and try again", self.sys.name);
            }
            let mut last = None;
            let mut ok = false;
            for names in options {
                s.detail(&format!("Installing {names} with {}", self.sys.manager.trim_end_matches("-get")));
                last = self.as_root(ctx, &install_script(&self.sys.manager, names)).err();
                if let Some(e) = last.take_if(|e| needs(e).is_some() || ctx.done()) {
                    return Err(e);
                }
                ok = !gone(self.missing(ctx)?);
                if ok {
                    done.push((*names).into());
                    break;
                }
            }
            if !ok && key == "sftp" {
                s.detail("Turning on SFTP in the SSH server");
                last = self.as_root(ctx, ENABLE_SFTP).err();
                self.keyed()?.drop_now();
                ctx.sleep(Duration::from_secs(1));
                if self.missing(ctx).is_ok_and(|t| !t.sftp) {
                    ok = true;
                    done.push("SFTP in sshd_config".into());
                }
            }
            if !ok {
                let e = last.unwrap_or_else(|| anyhow!("the package is installed, but the program is still missing"));
                return Err(e.context(format!("installing {name} failed")));
            }
        }
        Ok(if done.is_empty() { "everything is there already".into() } else { format!("installed {}", done.join(", ")) })
    }

    fn folder(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        let mut folder = self.record.folder.clone();
        if self.read_marker(ctx, &folder)?.is_none() {
            let (f, own) = (quote(&folder), quote(&path::join(&[&folder, ".espcrypt"])));
            let ask = format!(r#"[ -d {f} ] && [ -n "$(ls -A {f} 2>/dev/null | grep -vx backups)" ] && [ ! -d {own} ] && echo full; true"#);
            if self.run(ctx, &ask)?.contains("full") {
                folder = path::join(&[&folder, DEFAULT_FOLDER]);
                if self.read_marker(ctx, &folder)?.is_some_and(|m| m.id != self.record.id) {
                    return Err(need(Ask::Folder, format!("the folder {folder} was made with another espvault. Choose another folder")));
                }
            }
        }
        let f = quote(&folder);
        if let Err(e) = self.run(ctx, &format!("mkdir -p {f} && chmod 700 {f} && [ -w {f} ]")) {
            let failed = format!("the folder {folder} could not be made");
            if self.sys.root {
                return Err(e.context(failed));
            }
            s.detail("Making the folder with sudo");
            let user = quote(&self.req.user);
            self.as_root(ctx, &format!("mkdir -p {f} && chown {user} {f} && chmod 700 {f}")).map_err(|e| e.context(failed))?;
            if self.run(ctx, &format!("[ -w {f} ]")).is_err() {
                return Err(need(Ask::Folder, format!("{} may not write in {folder}. Choose another folder", self.req.user)));
            }
        }
        self.record.folder = folder.clone();
        let keyed = self.keyed()?;
        *keyed.folder.lock() = folder.clone();
        keyed.install_helper(ctx)?;
        let (free, _) = free_space(&keyed.help(ctx, &["check"])?);
        Ok(if free > 0 { format!("{folder} · {} GB free", free >> 30) } else { folder })
    }

    fn save(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        let key = |r: &Record| {
            let text = [&r.id, &r.host, &r.outside, &r.user, &r.folder, &r.host_key, &r.key, &r.name].map(String::clone);
            (text, r.port, r.outside_port)
        };
        let same = s.m.records.list().is_ok_and(|l| l.iter().any(|h| key(h) == key(&self.record)));
        if !same {
            s.m.records.save(&mut self.record)?;
            s.m.forget(&self.record.id);
        }
        let mark = Marker { format: "espcrypt-server".into(), version: 1, id: self.record.id.clone(), mark: self.record.mark() };
        let tmp = self.record.path(&[".espcrypt", "tmp", &random_name(8)]);
        self.keyed()?.files(ctx)?.write(&tmp, &marker_path(&self.record.folder), &serde_json::to_vec(&mark)?, 0o600)?;
        Ok(if same { "it was there already" } else { "address, key, host key and folder" }.into())
    }

    fn test(&mut self, ctx: &Ctx, s: &Setup) -> Result<String> {
        let keyed = self.keyed()?.clone();
        let measure = |r: &Record| s.m.measure_over(ctx, r, &keyed, &|t| s.detail(t));
        let mut r = measure(&self.record);
        if let Some(e) = r.as_ref().err().filter(|e| is(e, Fail::NoForward)) {
            let e = format!("{e:#}");
            s.detail(&format!("Allowing the disk connection for {} in the SSH server", self.req.user));
            match self.as_root(ctx, &format!("U={}\n{ALLOW_FORWARDING}", quote(&self.req.user))) {
                Ok(out) if out.contains("changed") => {}
                Err(e) if needs(&e).is_some() => return Err(e),
                _ => bail!(e),
            }
            keyed.drop_now();
            ctx.sleep(Duration::from_secs(1));
            r = measure(&self.record);
        }
        let v = r?;
        self.first = None;
        s.change(|s| s.speed = Some(v));
        Ok(format!("files {:.0} MB/s up, {:.0} MB/s down · disks {:.0} MB/s, answer in {:.1} ms", v.upload, v.download, v.disk_read, v.latency))
    }
}

/// The packages with a program, the likeliest first.
fn package_names(manager: &str, what: &str) -> &'static [&'static str] {
    match (manager, what) {
        ("apt-get", "nbd") => &["qemu-utils"],
        ("dnf" | "yum" | "apk", "nbd") => &["qemu-img"],
        ("pacman", "nbd") => &["qemu-img", "qemu-base"],
        ("zypper", "nbd") => &["qemu-img", "qemu-tools"],
        ("apk", "flock") => &["flock", "util-linux"],
        ("apt-get" | "dnf" | "yum" | "pacman" | "zypper", "flock") => &["util-linux"],
        ("apt-get" | "apk", "sftp") => &["openssh-sftp-server"],
        ("dnf" | "yum", "sftp") => &["openssh-server"],
        ("pacman", "sftp") => &["openssh"],
        ("zypper", "sftp") => &["openssh-server", "openssh"],
        _ => &[],
    }
}

fn install_script(manager: &str, names: &str) -> String {
    match manager {
        "apt-get" => format!(
            "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -q; apt-get -o DPkg::Lock::Timeout=300 install -y -q --no-install-recommends {names}"
        ),
        "pacman" => format!("pacman -S --noconfirm --needed {names} || pacman -Sy --noconfirm --needed {names}"),
        "apk" => format!("apk add {names} || {{ apk update; apk add {names}; }}"),
        "zypper" => format!("zypper --non-interactive install --no-recommends {names}"),
        m => format!("{m} install -y {names}"),
    }
}

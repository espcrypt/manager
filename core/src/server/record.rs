//! What an espvault knows of a server: where it is, its host key, which SSH key
//! signs in, and the secret that everything on it is sealed with.

use super::address::{Address, port_text};
use super::fail::{Fail, is};
use super::ssh::{Auth, Target};
use super::{Board, Hooks, path};
use crate::board::SshKey;
use crate::keys::PublicKey;
use crate::util::{self, b64, unb64};
use crate::vault::SERVER_APP;
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroizing;

const VERSION: i64 = 1;
pub const SECRET: usize = 32;
const MOST_LABEL: usize = 64;
pub const DEFAULT_FOLDER: &str = "espcrypt";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    #[serde(rename = "v")]
    pub version: i64,
    pub rev: i64,
    pub id: String,
    #[serde(skip)]
    pub name: String,
    pub host: String,
    pub port: i64,
    pub user: String,
    pub folder: String,
    pub host_key: String,
    pub key: String,
    pub secret: String,
    /// A second address, for when this computer is not in the network of the
    /// server. host is then the one inside.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub outside: String,
    #[serde(skip_serializing_if = "util::zero")]
    pub outside_port: i64,

    #[serde(skip)]
    pub object: i64,
    #[serde(skip)]
    pub board: Option<Board>,
    #[serde(skip)]
    pub serial: String,
}

/// The ids of servers, vaults and machines.
pub fn valid_id(id: &str) -> bool {
    (6..=32).contains(&id.len()) && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn new_id() -> String {
    hex::encode(util::random::<6>())
}

pub fn key_from_line(line: &str) -> Result<Vec<u8>> {
    let raw = line.split_whitespace().nth(1).and_then(|f| unb64(f).ok()).context("the saved key of this server is damaged")?;
    Ok(raw)
}

/// A public key as in authorized_keys, without a comment.
pub fn line_of(wire: &[u8]) -> String {
    let kind = crate::keys::SshReader(wire).text().unwrap_or_default();
    format!("{kind} {}", b64(wire))
}

pub fn fingerprint(line: &str) -> String {
    use sha2::Digest;
    key_from_line(line).map(|k| format!("SHA256:{}", util::b64_raw(sha2::Sha256::digest(k)))).unwrap_or_default()
}

pub fn board_line(k: &PublicKey) -> String {
    line_of(&k.ssh_wire())
}

pub fn clean_label(name: &str) -> String {
    let name: String = name.trim().chars().filter(|c| *c >= ' ' && *c != '\x7f').collect();
    util::cut(name.trim(), MOST_LABEL).into()
}

impl Record {
    pub fn address(&self) -> String {
        if self.port == 22 || self.port == 0 { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    pub fn path(&self, parts: &[&str]) -> String {
        path::join(&[&[self.folder.as_str()], parts].concat())
    }

    /// A key for one purpose; None when the secret is damaged.
    pub fn derive(&self, purpose: &str, id: &str) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0; 32]);
        let secret = Zeroizing::new(unb64(&self.secret).unwrap_or_default());
        let kdf = hkdf::Hkdf::<sha2::Sha256>::new(None, &secret);
        kdf.expand(format!("espcrypt server v1|{purpose}|{id}").as_bytes(), &mut *out).expect("32 bytes");
        out
    }

    pub fn mark(&self) -> String {
        hex::encode(&self.derive("mark", &self.id)[..16])
    }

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

    pub fn addresses(&self) -> Vec<Address> {
        let mut out = vec![Address::new(&self.host, self.port)];
        if !self.outside.is_empty() {
            out.push(Address::new(&self.outside, self.outside_port));
        }
        out
    }

    pub fn has(&self, a: &Address) -> bool {
        self.addresses().iter().any(|b| b.same(a))
    }

    /// Gives it one more address, where it turned out to be as well. It takes
    /// the place of the one of its own kind.
    pub fn meet(&mut self, a: Address) {
        let old = Address::new(&self.host, self.port);
        if self.has(&a) {
            return;
        }
        if a.inside() {
            (self.host, self.port) = (a.host, a.port);
            if self.outside.is_empty() && !old.inside() {
                (self.outside, self.outside_port) = (old.host, old.port);
            }
        } else if self.outside.is_empty() && !old.inside() {
            (self.host, self.port) = (a.host, a.port);
        } else {
            (self.outside, self.outside_port) = (a.host, a.port);
        }
    }

    fn validate(&self) -> Result<()> {
        let port = |p| (1..=65535).contains(&p);
        let ok = valid_id(&self.id)
            && ![&self.host, &self.user].iter().any(|s| s.is_empty())
            && self.folder.starts_with('/')
            && port(self.port)
            && (self.outside.is_empty() || port(self.outside_port))
            && unb64(&self.secret).is_ok_and(|s| s.len() == SECRET);
        if !ok {
            bail!("the server record on your espvault is damaged");
        }
        key_from_line(&self.host_key).map(drop)
    }

    pub fn board(&self) -> Result<&Board> {
        self.board.as_ref().ok_or_else(|| Fail::NoBoard.into())
    }

    pub fn ssh_key(&self) -> Result<SshKey> {
        let board = self.board()?;
        let want = key_from_line(&self.key)?;
        board
            .ssh_keys()?
            .into_iter()
            .find(|k| k.public.ssh_wire() == want)
            .with_context(|| format!("the SSH key of {} is no longer on your espvault; add the server again to make a new one", self.name))
    }

    pub fn auth(&self) -> Result<Auth> {
        let k = self.ssh_key()?;
        Ok(Auth::Board(self.board()?.signer(&k)))
    }

    /// The name with the address behind it.
    pub fn title(&self) -> String {
        if self.name == self.host { self.name.clone() } else { format!("{} ({})", self.name, self.host) }
    }
}

type Cached = (u32, String, Vec<Record>);

/// The servers on the espvaults.
pub struct Records {
    hooks: Arc<dyn Hooks>,
    cache: Mutex<HashMap<String, Cached>>,
}

pub fn pick(list: &[Record], id: &str) -> Option<Record> {
    let by_name = || list.iter().find(|r| r.name.to_lowercase() == id.to_lowercase());
    list.iter().find(|r| r.id == id).or_else(by_name).cloned()
}

impl Records {
    pub fn new(hooks: Arc<dyn Hooks>) -> Records {
        Records { hooks, cache: Mutex::default() }
    }

    pub fn unlocked(&self) -> Result<Vec<Board>> {
        if let Some(b) = self.hooks.chosen() {
            let b = b?;
            if !b.pin_verified() {
                return Err(Fail::Locked.into());
            }
            return Ok(vec![b]);
        }
        let all = self.hooks.boards();
        if all.is_empty() {
            return Err(Fail::NoBoard.into());
        }
        let open: Vec<_> = all.into_iter().filter(|b| b.pin_verified()).collect();
        if open.is_empty() { Err(Fail::Locked.into()) } else { Ok(open) }
    }

    pub fn forget(&self) {
        self.cache.lock().clear();
    }

    pub fn list(&self) -> Result<Vec<Record>> {
        let boards = self.unlocked().inspect_err(|_| {
            if self.hooks.chosen().is_none() {
                self.forget();
            }
        })?;
        let mut best: HashMap<String, Record> = HashMap::new();
        let mut failed = None;
        for b in boards {
            match self.on_board(&b) {
                Err(e) => failed = Some(e),
                Ok(list) => {
                    for r in list {
                        if best.get(&r.id).is_none_or(|h| r.rev > h.rev) {
                            best.insert(r.id.clone(), r);
                        }
                    }
                }
            }
        }
        if let Some(e) = failed.filter(|_| best.is_empty()) {
            return Err(e);
        }
        let mut out: Vec<_> = best.into_values().collect();
        out.sort_by_cached_key(|r| (r.name.to_lowercase(), r.name.clone(), r.id.clone()));
        Ok(out)
    }

    fn on_board(&self, b: &Board) -> Result<Vec<Record>> {
        let serial = b.serial();
        let state = b.state().filter(|(_, hash)| !hash.is_empty());
        if let Some((rev, hash)) = &state
            && let Some((r, h, list)) = self.cache.lock().get(&serial)
            && (r, h) == (rev, hash)
        {
            return Ok(list.iter().map(|r| Record { board: Some(b.clone()), ..r.clone() }).collect());
        }
        let mut out = Vec::new();
        for o in b.list()?.into_iter().filter(|o| o.app == SERVER_APP) {
            let data = Zeroizing::new(b.peek(o.id)?);
            let Ok(r) = util::from_json::<Record>(&data) else { continue };
            let r = Record { name: o.label, object: o.id, board: Some(b.clone()), serial: serial.clone(), ..r };
            if r.version <= VERSION && r.validate().is_ok() {
                out.push(r);
            }
        }
        if let Some((rev, hash)) = state {
            let keep = out.iter().map(|r| Record { board: None, ..r.clone() }).collect();
            self.cache.lock().insert(serial, (rev, hash, keep));
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<Record> {
        pick(&self.list()?, id).ok_or_else(|| Fail::NoServer.into())
    }

    pub fn at(&self, serial: &str, id: &str) -> Result<Record> {
        let Some(b) = self.hooks.boards().into_iter().find(|b| b.serial() == serial) else { return Err(Fail::NoBoard.into()) };
        if !b.pin_verified() {
            return Err(Fail::Locked.into());
        }
        self.on_board(&b)?.into_iter().find(|r| r.id == id).ok_or_else(|| Fail::NoServer.into())
    }

    pub fn anywhere(&self, id: &str) -> Result<Record> {
        let mut failed = Fail::NoServer.into();
        for b in self.hooks.boards().into_iter().filter(|b| b.pin_verified()) {
            match self.on_board(&b) {
                Err(e) => failed = e,
                Ok(list) => {
                    if let Some(r) = list.into_iter().find(|r| r.id == id) {
                        return Ok(r);
                    }
                }
            }
        }
        Err(failed)
    }

    /// Whether this server is on the chosen espvault.
    pub fn mine(&self, id: &str) -> Result<()> {
        if self.hooks.chosen().is_none() {
            return Ok(());
        }
        match self.get(id) {
            Err(e) if is(&e, Fail::NoServer) => Err(Fail::Other.into()),
            r => r.map(drop),
        }
    }

    pub fn save(&self, r: &mut Record) -> Result<()> {
        let board = r.board()?.clone();
        (r.version, r.name) = (VERSION, clean_label(&r.name));
        r.rev += 1;
        if r.name.is_empty() {
            r.name = r.host.clone();
        }
        r.validate()?;
        let data = Zeroizing::new(serde_json::to_vec(r)?);
        let old = r.object;
        r.serial = board.serial();
        let made = board.create(&r.name, SERVER_APP, true, &data).map_err(|e| anyhow!("saving the server on your espvault failed: {e:#}"));
        self.forget();
        r.object = made?;
        if old != 0 && old != r.object {
            let gone = board.delete(old);
            self.forget();
            gone.map_err(|e| anyhow!("the old copy of this server stays on your espvault: {e:#}"))?;
        }
        Ok(())
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        let r = self.get(id)?;
        let name = clean_label(name);
        if name.is_empty() {
            bail!("give the server a name");
        }
        let out = r.board()?.rename(r.object, &name);
        self.forget();
        out
    }

    pub fn remove(&self, r: &Record, ssh_key: bool) -> Result<()> {
        let out = self.remove_now(r, ssh_key);
        self.forget();
        out
    }

    fn remove_now(&self, r: &Record, ssh_key: bool) -> Result<()> {
        let board = r.board()?;
        let mut object = r.object;
        if ssh_key && let Ok(k) = r.ssh_key() {
            board.delete(k.id)?;
            // A board that keeps everything in one place counts again then.
            if let Ok(list) = board.list()
                && !list.iter().any(|o| o.id == object && o.app == SERVER_APP && o.label == r.name)
                && let Some(o) = list.iter().find(|o| o.app == SERVER_APP && o.label == r.name)
            {
                object = o.id;
            }
        }
        board.delete(object)
    }
}

impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} ({}{})", self.name, self.host, port_text(self.port))
    }
}

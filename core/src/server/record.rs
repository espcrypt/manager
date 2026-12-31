//! The servers that are on the espvaults.

use super::address::{Address, port_text};
use super::fail::{Fail, is};
use super::ssh::{Auth, Target};
use super::{Board, Hooks};
use crate::board::SshKey;
use crate::keys::PublicKey;
use crate::vault::SERVER_APP;
use anyhow::{Context, Result, anyhow, bail};
pub use espcrypt_shared::server::{DEFAULT_FOLDER, Record as Kept, SECRET, clean_label, fingerprint, key_from_line, line_of, new_id, valid_id};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use zeroize::Zeroizing;

/// One, and the espvault that it is on.
#[derive(Clone, Default)]
pub struct Record {
    kept: Kept,
    pub object: i64,
    pub board: Option<Board>,
    pub serial: String,
}

impl Deref for Record {
    type Target = Kept;

    fn deref(&self) -> &Kept {
        &self.kept
    }
}

impl DerefMut for Record {
    fn deref_mut(&mut self) -> &mut Kept {
        &mut self.kept
    }
}

pub fn board_line(k: &PublicKey) -> String {
    line_of(&k.ssh_wire())
}

impl Record {
    pub fn of(kept: Kept, board: Board) -> Record {
        Record { kept, board: Some(board), ..Default::default() }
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
            if let Some(kept) = Kept::read(o.label, &data) {
                out.push(Record { kept, object: o.id, board: Some(b.clone()), serial: serial.clone() });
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
        let data = r.next()?;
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

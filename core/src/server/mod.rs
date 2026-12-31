//! Servers that keep vaults, files and machines. How to reach one is on an
//! espvault, and so is the key that signs in.

mod add_key;
mod address;
mod ahead;
mod backups;
mod between;
mod cache;
mod card_disk;
mod card_files;
mod conn;
mod containers;
mod door;
mod drives;
mod fail;
mod files;
mod folders;
mod keeper;
mod lease;
mod live;
mod nbd;
mod old_image;
pub(crate) mod record;
mod session;
mod setup;
mod sftp;
mod speed;
pub(crate) mod ssh;
mod stash;
mod traffic;
mod transfer;
mod vault_fs;
mod work;
mod write_back;

use espcrypt_shared::server::crypt;
pub use espcrypt_shared::server::path;
pub use add_key::{AddKeyRequest, AddedKey};
pub use address::{Address, probe};
pub use ahead::Ahead;
pub use backups::BackupFile;
pub use card_disk::{CARD_SIZES, card_vault, vault_on_card};
pub use card_files::{CardFiles, card_of, card_place};
pub use between::{How, Mirror, Stand, Tell, Twin, Way};
pub use conn::Conn;
pub use live::LiveDisk;
pub use containers::{ContainerConfig, ContainerView, human};
pub use drives::{DriveView, Drives};
pub use fail::{Fail, Said, is, offline, plain};
pub use files::{Entry, Expect, Fs};
pub use folders::{LOCAL, VAULTS, VaultInfo, VaultKey, files_place, vault_place};
pub use keeper::{KEEPER, guard, run_keeper};
pub use lease::{Busy, CONTAINERS, Disk, Item, Lease, MACHINES, Owner, busy, new_session, pc_name, seal_config};
pub use record::{DEFAULT_FOLDER, Record, Records, fingerprint, new_id, valid_id};
pub use session::{Bridge, Link, Session, new_key};
pub use setup::{Ask, Method, Setup, SetupRequest, SetupState, SetupStep, StepState, clean_request};
pub use sftp::random_name;
pub use speed::Speed;
pub use ssh::{runtime, stoppable, wait};
pub use stash::Stash;
pub use traffic::{Moved, Traffic, now_ms};
pub use transfer::{Policy, State as TransferState, State, Transfer, TransferRequest, What};
pub use work::{OpenFile, WorkState};

use crate::board::{DataObject, Device, SshKey};
use crate::keys::{Alg, Signer};
use crate::proc::Ctx;
use crate::util;
use crate::vault::Store;
use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Weak};
use std::time::Duration;

/// An espvault, as far as servers need it.
#[derive(Clone)]
pub struct Board(pub Arc<Device>);

impl Board {
    pub fn pin_verified(&self) -> bool {
        self.0.pin_verified()
    }

    pub fn serial(&self) -> String {
        self.0.serial()
    }

    pub fn store(&self) -> Store {
        crate::vault::store(&self.0)
    }

    /// Something that is different after every change of what is on it.
    fn state(&self) -> Option<(u32, String)> {
        let s = self.0.cached_status(Duration::from_secs(1)).ok()?;
        Some((s.rev, s.container_hash))
    }

    fn list(&self) -> Result<Vec<DataObject>> {
        self.0.list_data_objects()
    }

    fn peek(&self, id: i64) -> Result<Vec<u8>> {
        self.0.peek_data_object(id)
    }

    fn create(&self, label: &str, app: &str, private: bool, data: &[u8]) -> Result<i64> {
        self.0.create_data_object(label, app, private, data)
    }

    fn delete(&self, id: i64) -> Result<()> {
        self.0.delete_data_object(id)
    }

    fn rename(&self, id: i64, label: &str) -> Result<()> {
        self.0.rename_data_object(id, label)
    }

    fn ssh_keys(&self) -> Result<Vec<SshKey>> {
        self.0.list_ssh_keys()
    }

    fn new_ssh_key(&self, label: &str, alg: Option<Alg>, bits: i64) -> Result<SshKey> {
        self.0.new_ssh_key(label, alg, bits)
    }

    fn signer(&self, k: &SshKey) -> Arc<dyn Signer> {
        self.0.ssh_signer(k)
    }
}

/// What the servers need from the program around them.
pub trait Hooks: Send + Sync {
    fn boards(&self) -> Vec<Board>;
    /// The espvault that is chosen on the screen; None where all of them count.
    fn chosen(&self) -> Option<Result<Board>> {
        None
    }
    /// The one where something new goes to.
    fn active(&self) -> Result<Board>;
    fn log(&self, level: &str, text: String);
    fn changed(&self) {}
    fn transfer(&self, _: &Transfer) {}
    fn work(&self, _: &OpenFile) {}
    /// Another computer took a vault that is in use here.
    fn taken(&self, _server: &str, _id: &str) {}
    /// What is being done; a total of 0 is not known.
    fn progress(&self, _text: &str, _done: i64, _total: i64) {}
    /// Something the user should know now.
    fn notice(&self, _title: &str, _body: &str) {}
    /// Changes wait here until this server answers.
    fn waits(&self, _server: &str) {}
}

pub struct Servers {
    pub records: Records,
    hooks: Arc<dyn Hooks>,
    work_dir: PathBuf,
    now: Mutex<Now>,
    live: drives::Live,
    me: Weak<Servers>,
}

#[derive(Default)]
struct Now {
    conns: HashMap<String, (Arc<Conn>, i64)>,
    last: HashMap<String, Health>,
    vaults: HashMap<String, folders::OpenVault>,
    transfers: Vec<Arc<transfer::Job>>,
    work: HashMap<String, Arc<work::Work>>,
    /// Stops keeping a lease, by server/session.
    leases: HashMap<String, Ctx>,
    known: HashMap<String, Record>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Health {
    pub connected: bool,
    pub error: String,
    pub free: i64,
    pub total: i64,
    pub checked: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: i64,
    pub user: String,
    pub folder: String,
    pub fingerprint: String,
    pub key: String,
    /// The serial number of its espvault.
    pub board: String,
    /// The address from outside the network of the server, if it has one next
    /// to host.
    pub outside: String,
    pub outside_port: i64,
    /// host looks like one that only works inside.
    pub inside: bool,
    /// The address in use now: "inside", "outside", or empty with one.
    pub via: &'static str,
    #[serde(flatten)]
    pub health: Health,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RemoveOptions {
    pub server_key: bool,
    pub board_key: bool,
    pub data: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Contents {
    pub machines: usize,
    pub vaults: usize,
    pub containers: usize,
    pub reachable: bool,
    pub busy: bool,
}

#[derive(Clone, Debug)]
pub struct BoardKey {
    pub label: String,
    pub kind: &'static str,
    pub line: String,
}

/// Free and all bytes, in what the helper said.
pub(crate) fn free_space(out: &str) -> (i64, i64) {
    let read = |l: &str| match l.split_whitespace().collect::<Vec<_>>()[..] {
        ["free", f, t] => Some((f.parse().ok()?, t.parse().ok()?)),
        _ => None,
    };
    out.lines().filter_map(read).next_back().unwrap_or_default()
}

const DELETE_ALL: &str = r#"[ -f "$1/.espcrypt/server.json" ] || exit 1; rm -rf "$1/machines" "$1/containers" "$1/vaults" "$1/.espcrypt"; rmdir "$1" 2>/dev/null; true"#;

/// Runs a script on a server, with these as $1 and so on.
pub fn run_script(ctx: &Ctx, conn: &Arc<Conn>, script: &str, args: &[&str]) -> Result<String> {
    let client = conn.client(ctx)?;
    let (said, r) = conn::run(ctx, &client, &setup::with_args(script, args), None);
    r.map(|()| said)
}

impl Servers {
    pub fn new(hooks: Arc<dyn Hooks>, work_dir: PathBuf) -> Arc<Servers> {
        Arc::new_cyclic(|me| Servers { records: Records::new(hooks.clone()), hooks, work_dir, now: Mutex::default(), live: Default::default(), me: me.clone() })
    }

    pub fn log(&self, level: &str, text: String) {
        self.hooks.log(level, text);
    }

    pub fn work_dir(&self) -> &std::path::Path {
        &self.work_dir
    }

    /// The espvault for something new, unlocked.
    fn active(&self) -> Result<Board> {
        let b = self.hooks.active()?;
        if b.pin_verified() { Ok(b) } else { Err(Fail::Locked.into()) }
    }

    /// Forgets everything about one server that was worked out so far.
    fn forget(&self, id: &str) {
        let mut now = self.now.lock();
        let c = now.conns.remove(id);
        now.last.remove(id);
        now.known.remove(id);
        drop(now);
        if let Some((c, _)) = c {
            c.close();
        }
    }

    fn lookup(&self, id: &str) -> Result<Record> {
        let have = self.now.lock().known.get(id).map(|r| r.serial.clone());
        match have.filter(|_| self.hooks.chosen().is_some()) {
            None => self.records.get(id),
            Some(serial) => self.records.at(&serial, id).or_else(|e| self.records.get(id).map_err(|_| e)),
        }
    }

    /// Makes a server of another espvault than the chosen one known.
    pub fn meet(&self, id: &str) -> Result<()> {
        if self.lookup(id).is_err() {
            let r = self.records.anywhere(id)?;
            self.now.lock().known.insert(r.id.clone(), r);
        }
        Ok(())
    }

    pub fn record(&self, id: &str) -> Result<Record> {
        match self.lookup(id) {
            Ok(r) => {
                self.now.lock().known.insert(r.id.clone(), r.clone());
                Ok(r)
            }
            Err(e) if is(&e, Fail::NoServer) => Err(e),
            Err(e) => self.now.lock().known.get(id).cloned().ok_or(e),
        }
    }

    pub fn open(&self, id: &str) -> Result<(Record, Arc<Conn>)> {
        let r = self.record(id)?;
        let mut now = self.now.lock();
        if let Some((c, rev)) = now.conns.get(&r.id) {
            if *rev == r.rev {
                return Ok((r, c.clone()));
            }
            let old = c.clone();
            std::thread::spawn(move || old.close());
        }
        // Every sign-in looks up the board that is there now. The one of r is
        // closed for good once it was plugged in again or went from Wi-Fi to
        // USB, and this connection outlives that.
        let (me, id_now) = (self.me.clone(), r.id.clone());
        let auth = move || me.upgrade().ok_or(Fail::Closed)?.lookup(&id_now)?.auth();
        let (me, id_lost, name) = (self.me.clone(), r.id.clone(), r.name.clone());
        let lost = move || {
            let Some(m) = me.upgrade() else { return };
            m.note(&id_lost, |h| (h.connected, h.error) = (false, "the connection was lost".into()));
            m.log("warn", format!("[Server] The connection to {name} was lost"));
            m.hooks.changed();
        };
        let c = Conn::new(r.target(), &r.folder, Arc::new(auth), lost);
        now.conns.insert(r.id.clone(), (c.clone(), r.rev));
        Ok((r, c))
    }

    fn note(&self, id: &str, f: impl FnOnce(&mut Health)) {
        let mut now = self.now.lock();
        let h = now.last.entry(id.into()).or_default();
        f(h);
        h.checked = util::unix_now();
    }

    pub fn check(&self, ctx: &Ctx, id: &str) -> (Option<View>, Result<()>) {
        let (r, c) = match self.open(id) {
            Ok(x) => x,
            Err(e) => return (None, Err(e)),
        };
        let res = c.help(ctx, &["check"]);
        self.note(&r.id, |h| match &res {
            Err(e) => (h.connected, h.error) = (false, format!("{e:#}")),
            Ok(out) => {
                let (free, total) = free_space(out);
                let missing = out.contains("qemu-nbd missing");
                let error = if missing { "qemu-nbd is missing on the server; set the server up again" } else { "" };
                *h = Health { connected: true, free, total, error: error.into(), checked: 0 };
            }
        });
        (Some(self.view(&r)), res.map(drop))
    }

    pub fn view(&self, r: &Record) -> View {
        let now = self.now.lock();
        let mut health = now.last.get(&r.id).cloned().unwrap_or_default();
        let conn = now.conns.get(&r.id).map(|c| c.0.clone());
        drop(now);
        health.connected = conn.as_ref().is_some_and(|c| c.connected());
        let outside = conn.is_some_and(|c| c.outside.load(SeqCst));
        View {
            id: r.id.clone(),
            name: r.name.clone(),
            host: r.host.clone(),
            port: r.port,
            user: r.user.clone(),
            folder: r.folder.clone(),
            fingerprint: fingerprint(&r.host_key),
            key: r.key.clone(),
            board: r.serial.clone(),
            outside: r.outside.clone(),
            outside_port: r.outside_port,
            inside: !r.outside.is_empty() || Address::new(&r.host, r.port).inside(),
            via: match () {
                _ if !health.connected || r.outside.is_empty() => "",
                _ if outside => "outside",
                _ => "inside",
            },
            health,
        }
    }

    pub fn list(&self) -> Result<Vec<View>> {
        Ok(self.records.list()?.iter().map(|r| self.view(r)).collect())
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        self.records.rename(id, name)?;
        self.hooks.changed();
        Ok(())
    }

    pub fn contents(&self, ctx: &Ctx, id: &str) -> Result<Contents> {
        let (r, conn) = self.open(id)?;
        let mut c = Contents::default();
        for kind in [MACHINES, CONTAINERS] {
            let items = self.items(ctx, &r, &conn, kind)?;
            *(if kind == MACHINES { &mut c.machines } else { &mut c.containers }) = items.len();
            for mut o in items.into_iter().filter_map(|i| i.owner) {
                self.settle(&mut o);
                c.busy |= !o.here;
            }
        }
        c.vaults = conn.files(ctx)?.list(ctx, &r.path(&["vaults"])).map_or(0, |l| l.len());
        c.reachable = true;
        Ok(c)
    }

    pub fn remove(&self, ctx: &Ctx, id: &str, mut o: RemoveOptions) -> Result<()> {
        let (r, conn) = self.open(id)?;
        if o.server_key || o.data {
            let client = conn.client(ctx).map_err(|e| e.context("the key is still on the server, because it could not be reached"))?;
            if o.data {
                if self.contents(ctx, id)?.busy {
                    bail!("something on this server is still in use on a computer; close it first");
                }
                let gone = conn::run(ctx, &client, &setup::with_args(DELETE_ALL, &[&r.folder]), None).1;
                gone.map_err(|e| e.context("the files on the server could not be deleted"))?;
            }
            if o.server_key {
                setup::remove_key(ctx, &client, &r.key).map_err(|e| e.context("the key could not be taken off the server"))?;
            }
        }
        self.forget(&r.id);
        o.board_key &= !self.records.list().unwrap_or_default().iter().any(|x| x.id != r.id && x.key == r.key);
        self.records.remove(&r, o.board_key)?;
        self.log("info", format!("[Server] {} was removed from your espvault", r.name));
        self.hooks.changed();
        Ok(())
    }

    /// Closes everything of the espvault serial, or of all of them.
    pub fn close_for(&self, serial: &str) {
        let of = |r: &Record| serial.is_empty() || r.serial == serial;
        let mine: HashSet<String> = self.now.lock().known.iter().filter(|(_, r)| of(r)).map(|(id, _)| id.clone()).collect();
        // What goes to and from the card of a board that is only gone for a
        // moment waits for it.
        let here = self.hooks.boards().into_iter().map(|b| b.serial()).filter(|s| serial.is_empty() || s == serial);
        self.stop_transfers(&here.chain(mine.iter().cloned()).collect());
        self.shelve_work(&mine);
        let mut now = self.now.lock();
        now.leases.retain(|k, stop| {
            let keep = !mine.contains(k.split('/').next().unwrap_or_default());
            if !keep {
                stop.cancel();
            }
            keep
        });
        now.vaults.retain(|place, _| !mine.contains(folders::server_of(place)));
        let mut conns = Vec::new();
        for id in &mine {
            conns.extend(now.conns.remove(id));
            now.last.remove(id);
            now.known.remove(id);
        }
        drop(now);
        let (done, closed) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            conns.iter().for_each(|(c, _)| c.close());
            drop(done);
        });
        let _ = closed.recv_timeout(Duration::from_secs(3));
        self.records.forget();
        if !mine.is_empty() {
            self.hooks.changed();
        }
    }

    /// Files that are open and not on their server yet.
    pub fn unsaved(&self, serial: &str) -> Vec<String> {
        let files = self.open_files();
        let now = self.now.lock();
        let of = |f: &OpenFile| now.known.get(folders::server_of(&f.place)).is_some_and(|r| serial.is_empty() || r.serial == serial);
        files.into_iter().filter(|f| of(f) && matches!(f.state, WorkState::Waiting | WorkState::Failed)).map(|f| f.name).collect()
    }

    /// The SSH keys on the espvault that is chosen.
    pub fn board_keys(&self) -> Result<Vec<BoardKey>> {
        let keys = self.active()?.ssh_keys()?;
        Ok(keys.into_iter().map(|k| BoardKey { line: record::board_line(&k.public), kind: k.public.ssh_type(), label: k.label }).collect())
    }
}

/// Checks a name that somebody typed.
pub(crate) fn clean_name(name: &str) -> Result<String> {
    match name.trim() {
        "" => bail!("give it a name"),
        n if n.len() > 100 => bail!("this name is too long"),
        n => Ok(n.into()),
    }
}

pub(crate) fn no_such_vault() -> anyhow::Error {
    anyhow!("there is no such vault")
}

/// What a vault on a server needs to open, as its settings have it.
pub(crate) fn vault_meta(meta: &serde_json::Value) -> Option<crate::vault::Vault> {
    let mut meta = meta.clone();
    util::drop_nulls(&mut meta);
    serde_json::from_value(meta).ok()
}

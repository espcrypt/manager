//! The servers on an espvault: signing in to one, and what is on it.

use super::folder::Folder;
use super::hold::Live;
use super::pipe::{Refused, Way, refused};
use super::sftp::{Files, OURS, OWN, not_there};
use super::ssh::{Auth, Client, Target};
use crate::board::Board;
use crate::disk::{Disk, Volume};
use crate::shared::SERVER_APP;
use crate::shared::board::DataObject;
use crate::shared::server::scripts::quote;
use crate::shared::server::{CONFIG, CONTAINERS, ContainerConfig, DISK, FolderConfig, HELPER_NAME, MACHINES, Record, VAULTS, helper, key_from_line, new_id, path, valid_id};
use crate::shared::static_keys::is_keyfile;
use crate::shared::veracrypt::Secret;
use anyhow::{Context, Result, bail};
use futures_util::future::join_all;
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use tokio::sync::Mutex;

/// The servers on this espvault. One that was changed on another espvault can
/// be on it twice; the newest counts.
pub async fn servers(b: &Board) -> Result<Vec<Record>> {
    Ok(objects(b).await?.into_iter().map(|(_, r)| r).collect())
}

/// The same with the numbers under which they are on the espvault.
pub(super) async fn objects(b: &Board) -> Result<Vec<(i64, Record)>> {
    let mut best: HashMap<String, (i64, Record)> = HashMap::new();
    for o in b.objects().await?.into_iter().filter(|o| o.app == SERVER_APP) {
        let Some(r) = Record::read(o.label, &b.read(o.id, true).await?) else { continue };
        if best.get(&r.id).is_none_or(|(_, h)| r.rev > h.rev) {
            best.insert(r.id.clone(), (o.id, r));
        }
    }
    let mut out: Vec<_> = best.into_values().collect();
    out.sort_by_cached_key(|(_, r)| (r.name.to_lowercase(), r.id.clone()));
    Ok(out)
}

/// Where a server is, and as who.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Address {
    pub host: String,
    pub port: u16,
    pub user: String,
}

impl Address {
    /// Reads "user@host:port", of which only the host has to be there.
    pub fn read(text: &str) -> Option<Address> {
        let text = text.trim();
        let text = text.strip_prefix("ssh://").unwrap_or(text).trim_end_matches('/');
        let (user, rest) = text.rsplit_once('@').unwrap_or(("", text));
        let (host, port) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((host, "")) => (host, "22"),
            Some((host, port)) => (host, port.strip_prefix(':')?),
            // More than one is an address of IPv6.
            None if rest.matches(':').count() == 1 => rest.split_once(':')?,
            None => (rest, "22"),
        };
        let good = !host.is_empty() && host.len() <= 253 && host.bytes().all(|c| c.is_ascii_alphanumeric() || b".-_:".contains(&c)) && !user.contains(char::is_whitespace);
        let port = port.parse().ok().filter(|p| *p > 0)?;
        good.then(|| Address { host: host.into(), port, user: user.into() })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A VeraCrypt disk.
    Disk,
    /// A folder with encrypted files.
    Folder,
}

/// A vault on a server.
#[derive(Clone, Debug)]
pub struct Found {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub size: u64,
    pub created: i64,
    /// The computer that has it open now.
    pub open_on: Option<String>,
    /// What a VeraCrypt vault needs to open.
    pub meta: serde_json::Value,
    pub error: Option<String>,
}

/// What the app wrote down about a vault that says how it opens.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Needs {
    name: String,
    keyfile_id: i64,
    pub(super) keyfile_fid: String,
    next_keyfile_fid: String,
    key_label: String,
    has_password: bool,
    hash: String,
    pim: i64,
    encryption: String,
}

impl Needs {
    fn label(&self) -> String {
        if self.key_label.is_empty() { format!("Vault: {}", self.name) } else { self.key_label.clone() }
    }

    /// Whether this is the keyfile of this vault, and not that of another one
    /// with the same name.
    pub(super) fn is_key(&self, o: &DataObject) -> bool {
        let same = if self.keyfile_fid.is_empty() { o.id == self.keyfile_id } else { o.fid == self.keyfile_fid };
        is_keyfile(&o.app) && o.label == self.label() && same
    }

    /// What could open it: its keyfile, and the one that it was getting when
    /// somebody changed that and was cut off.
    async fn secrets(&self, b: &Board, password: &str) -> Result<Vec<Secret>> {
        let label = self.label();
        let mine = |o: &DataObject| is_keyfile(&o.app) && (!o.fid.is_empty() && [&self.keyfile_fid, &self.next_keyfile_fid].contains(&&o.fid) || o.label == label);
        let mut out = Vec::new();
        for o in b.objects().await?.iter().filter(|o| mine(o)) {
            let keyfiles = vec![b.read(o.id, false).await?];
            out.push(Secret { password: password.to_string().into(), keyfiles, pim: self.pim });
        }
        if out.is_empty() {
            bail!("the keyfile of this vault is not on your espvault");
        }
        Ok(out)
    }
}

impl Found {
    pub(super) fn needs(&self) -> Needs {
        serde_json::from_value(self.meta.clone()).unwrap_or_default()
    }

    pub fn has_password(&self) -> bool {
        self.needs().has_password
    }
}

/// A server on the espvault, and the connection to it when there is one.
pub struct Server {
    pub record: Record,
    pub(super) way: Way,
    pub(super) board: Rc<Board>,
    now: Mutex<Option<Rc<Client>>>,
    files: Mutex<Option<(Rc<Client>, Rc<Files>)>>,
    up: RefCell<Option<Rc<Client>>>,
}

impl Server {
    pub fn new(record: Record, proxy: String, board: Rc<Board>) -> Server {
        Server { way: Way { url: proxy, known: vec![record.clone()] }, record, board, now: Mutex::default(), files: Mutex::default(), up: RefCell::default() }
    }

    pub fn connected(&self) -> bool {
        self.up.borrow().as_ref().is_some_and(|c| !c.gone())
    }

    pub async fn close(&self) {
        *self.files.lock().await = None;
        *self.now.lock().await = None;
        self.up.take();
    }

    /// The connection, made now when there is none.
    pub async fn client(&self) -> Result<Rc<Client>> {
        let mut now = self.now.lock().await;
        if let Some(c) = now.as_ref().filter(|c| !c.gone()) {
            return Ok(c.clone());
        }
        *now = None;
        let r = &self.record;
        let want = key_from_line(&r.key)?;
        let key = self.board.ssh_keys().await?.into_iter().find(|k| k.public.ssh_wire() == want);
        let key = key.with_context(|| format!("the SSH key of {} is no longer on your espvault; add the server again to make a new one", r.name))?;
        let auth = Auth::Board(self.board.clone(), key);
        let mut ways = vec![(&r.host, r.port)];
        if !r.outside.is_empty() {
            ways.push((&r.outside, r.outside_port));
        }
        let mut failed = None;
        for (host, port) in ways {
            let t = Target { host: host.clone(), port: port as u16, user: r.user.clone(), host_key: r.host_key.clone() };
            match Client::open(&self.way, &t, &auth).await {
                Ok(c) => {
                    *now = Some(c.clone());
                    *self.up.borrow_mut() = Some(c.clone());
                    return Ok(c);
                }
                // That one is only for who is near it, so the other one tells more.
                Err(e) if refused(&e) == Some(Refused::Private) => drop(failed.get_or_insert(e)),
                Err(e) => failed = Some(e),
            }
        }
        Err(failed.unwrap_or_else(|| Refused::Address.into()))
    }

    pub async fn files(&self) -> Result<Rc<Files>> {
        let client = self.client().await?;
        let mut files = self.files.lock().await;
        if let Some((c, f)) = &*files
            && Rc::ptr_eq(c, &client)
        {
            return Ok(f.clone());
        }
        let f = Files::over(&client).await?;
        *files = Some((client, f.clone()));
        Ok(f)
    }

    /// The vaults on this server.
    pub async fn vaults(&self) -> Result<Vec<Found>> {
        let files = self.files().await?;
        let (a, b) = futures_util::join!(self.look(&files, Kind::Disk), self.look(&files, Kind::Folder));
        let mut out = a?;
        out.extend(b?);
        out.sort_by_cached_key(|v| (v.name.to_lowercase(), v.id.clone()));
        Ok(out)
    }

    async fn look(&self, files: &Rc<Files>, kind: Kind) -> Result<Vec<Found>> {
        let place = self.record.path(&[if kind == Kind::Disk { CONTAINERS } else { VAULTS }]);
        let all = match files.list(&place).await {
            Err(e) if not_there(&e) => return Ok(Vec::new()),
            l => l?,
        };
        let ids = all.into_iter().filter(|(n, m)| m.dir && valid_id(n)).map(|(n, _)| self.one(files, kind, n));
        Ok(join_all(ids).await)
    }

    async fn one(&self, files: &Rc<Files>, kind: Kind, id: String) -> Found {
        let r = &self.record;
        let mut out = Found { name: format!("Vault {id}"), kind, size: 0, created: 0, open_on: None, meta: Default::default(), error: None, id };
        let id = out.id.clone();
        let go = async {
            if kind == Kind::Folder {
                let c: FolderConfig = r.open_config(VAULTS, &id, &files.read(&r.path(&[VAULTS, &id, CONFIG]), 1 << 16).await?)?;
                (out.name, out.created) = (c.name, c.created);
                return Ok(());
            }
            let place = |n| r.path(&[CONTAINERS, &id, n]);
            let (config, disk, lock) = (place(CONFIG), place(DISK), place("lock"));
            let (config, disk, lock) = futures_util::join!(files.read(&config, 4 << 20), files.stat(&disk), files.read(&lock, 4096));
            let c: ContainerConfig = r.open_config(CONTAINERS, &id, &config?)?;
            (out.name, out.created, out.meta) = (c.name, c.created, c.meta);
            out.size = disk?.size;
            // Which computer it is comes second, sealed.
            if let Ok(lock) = lock {
                let label = String::from_utf8_lossy(&lock).lines().nth(1).unwrap_or_default().to_string();
                out.open_on = Some(r.open_label(&id, &label));
            }
            anyhow::Ok(())
        };
        if let Err(e) = go.await {
            out.error = Some(format!("{e:#}"));
        }
        out
    }

    /// Opens a VeraCrypt vault, straight from the disk on the server.
    pub async fn disk(self: &Rc<Self>, v: &Found, password: &str, told: &dyn Fn(usize, usize)) -> Result<Rc<Live>> {
        let need = v.needs();
        let secrets = need.secrets(&self.board, password).await?;
        let raw = Live::raw(self, &v.id, &self.record.path(&[CONTAINERS, &v.id, DISK])).await?;
        let volume = Volume::open(Rc::new(raw.clone()), &secrets, &need.hash, &need.encryption, told).await?;
        Live::over(raw, Disk::open(Rc::new(volume)).await?)
    }

    /// Asks the program on the server that knows who has what open: how it
    /// ended, and what it said. It is put there when it is missing.
    pub(super) async fn helper(&self, args: &[&str]) -> Result<(u32, String)> {
        self.helper_with(args, &[]).await
    }

    pub(super) async fn helper_with(&self, args: &[&str], input: &[u8]) -> Result<(u32, String)> {
        let script = self.record.path(&[OWN, HELPER_NAME]);
        let line = std::iter::once(&*script).chain(args.iter().copied()).fold(String::from("sh"), |l, a| format!("{l} {}", quote(a)));
        let first = self.client().await?.run_with(&line, input).await?;
        // How a shell says that it could not open a script.
        if !matches!(first.0, 2 | 126 | 127) || !first.1.is_empty() {
            return Ok((first.0, first.1));
        }
        let files = self.files().await?;
        // A new server has neither of them.
        for f in [&[OWN][..], &[OWN, "tmp"]] {
            let _ = files.mkdir(&self.record.path(f)).await;
        }
        files.write(&self.record.path(&[OWN, "tmp", &new_id()]), &script, helper().as_bytes(), 0o700).await?;
        let (code, out, _) = self.client().await?.run_with(&line, input).await?;
        Ok((code, out))
    }

    pub async fn folder(&self, id: &str) -> Result<Rc<Folder>> {
        let (r, files) = (&self.record, self.files().await?);
        let tmp = r.path(&[OWN, "tmp"]);
        Ok(Rc::new(Folder::open(files, r.path(&[VAULTS, id, "data"]), tmp, &r.vault_password(id)).await?))
    }

    /// Whether espcrypt itself keeps something in this folder. Nothing of that is
    /// changed as a loose file.
    pub async fn ours(&self, folder: &str) -> Result<bool> {
        let files = self.files().await?;
        let (at, own) = futures_util::join!(files.real(folder), self.real_folder(&files));
        let at = at?;
        Ok(inside(&at, &own?) || beside(&files, &at).await?)
    }

    /// Fails when a change of this would change what espcrypt has, or take it
    /// along. A server can have more than one path to the same place.
    pub async fn keep_off(&self, p: &str) -> Result<()> {
        let files = self.files().await?;
        let p = path::remote(p);
        let (at, own) = futures_util::join!(files.real(path::dir(&p)), self.real_folder(&files));
        let (at, own) = (path::join(&[&at?, path::base(&p)]), own?);
        if at == own || path::under(&own, &at) || inside(&at, &own) || beside(&files, &at).await? {
            bail!(OURS);
        }
        Ok(())
    }

    /// The folder of espcrypt on this server, as the server names it.
    async fn real_folder(&self, files: &Files) -> Result<String> {
        let folder = self.record.path(&[]);
        match files.stat(&folder).await {
            Err(e) if not_there(&e) => Ok(path::join(&[&files.home().await?, &folder])),
            _ => files.real(&folder).await,
        }
    }
}

/// Whether this is in a folder of espcrypt under another path than the one that
/// is known here, or in that of another espvault: what espcrypt keeps for itself
/// lies next to it.
async fn beside(files: &Files, p: &str) -> Result<bool> {
    for (i, _) in p.match_indices('/').filter(|(i, _)| [OWN, MACHINES, CONTAINERS, VAULTS].contains(&p[i + 1..].split('/').next().unwrap_or_default())) {
        match files.stat(&format!("{}/{OWN}", &p[..i])).await {
            Ok(_) => return Ok(true),
            Err(e) if not_there(&e) => {}
            Err(e) => return Err(e),
        }
    }
    match files.stat(&format!("{p}/{OWN}")).await {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

fn inside(p: &str, own: &str) -> bool {
    [OWN, MACHINES, CONTAINERS, VAULTS].iter().any(|n| {
        let n = path::join(&[own, n]);
        p == n || path::under(p, &n)
    })
}

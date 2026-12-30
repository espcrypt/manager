//! Vaults on a server that are a folder of encrypted files: the files in them
//! open one by one.

use super::card_files::{CardFiles, card_of};
use super::files::{Fs, Local, Plain, Remote};
use super::lease::seal_config;
use super::record::{Record, new_id, valid_id};
use super::sftp::{Files, each, random_name};
use super::vault_fs::{VaultFs, make_root};
use super::{Conn, Fail, Servers, clean_name, crypt, is, no_such_vault, path};
use crate::gocrypt::{self, CONFIG_NAME, Crypt};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const VAULTS: &str = "vaults";
pub const LOCAL: &str = "local";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    name: String,
    created: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultInfo {
    pub id: String,
    pub server: String,
    pub server_name: String,
    pub name: String,
    pub created: i64,
    pub open: bool,
    pub place: String,
    pub error: String,
}

pub struct VaultKey {
    pub folder: String,
    pub password: Zeroizing<String>,
}

pub(super) struct OpenVault(Arc<VaultFs>);

pub fn vault_place(server: &str, id: &str) -> String {
    format!("vault:{server}:{id}")
}

pub fn files_place(server: &str) -> String {
    format!("files:{server}")
}

pub(super) fn server_of(place: &str) -> &str {
    place.split(':').nth(1).unwrap_or_default()
}

impl Record {
    pub(super) fn vault_password(&self, id: &str) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.derive("vault", id)))
    }

    fn read_vault(&self, files: &Arc<Files>, id: &str) -> Result<Settings> {
        let data = files.read(&self.path(&[VAULTS, id, "config.enc"]), 1 << 16)?;
        let plain = crypt::open(&*self.derive("config", id), &format!("{VAULTS}|{id}"), &data)
            .map_err(|_| anyhow!("the settings of this vault do not open with the key on your espvault"))?;
        util::from_json(&plain)
    }

    fn tmp(&self) -> String {
        self.path(&[".espcrypt", "tmp", &random_name(12)])
    }
}

impl Servers {
    fn vault_info(&self, r: &Record, id: &str, c: Settings) -> VaultInfo {
        let place = vault_place(&r.id, id);
        VaultInfo {
            id: id.into(),
            server: r.id.clone(),
            server_name: r.name.clone(),
            name: c.name,
            created: c.created,
            open: self.now.lock().vaults.contains_key(&place),
            place,
            error: String::new(),
        }
    }

    fn reach(&self, ctx: &Ctx, server: &str) -> Result<(Record, Arc<Conn>, Arc<Files>)> {
        let (r, conn) = self.open(server)?;
        let files = conn.files(ctx)?;
        Ok((r, conn, files))
    }

    pub fn vaults(&self, ctx: &Ctx, server: &str) -> Result<Vec<VaultInfo>> {
        let (r, _, files) = self.reach(ctx, server)?;
        let list = match files.list(ctx, &r.path(&[VAULTS])) {
            Err(e) if is(&e, Fail::NotThere) => return Ok(vec![]),
            l => l?,
        };
        let ids = list.into_iter().filter(|(n, m)| m.dir && valid_id(n)).map(|(n, _)| n).collect();
        let out = Mutex::new(Vec::new());
        each(ids, 8, |id: String| {
            let v = match r.read_vault(&files, &id) {
                Ok(c) => self.vault_info(&r, &id, c),
                Err(e) => VaultInfo { name: format!("Vault {id}"), error: format!("{e:#}"), ..self.vault_info(&r, &id, Settings::default()) },
            };
            out.lock().push(v);
        });
        let mut out = out.into_inner();
        out.sort_by_cached_key(|v| (v.name.to_lowercase(), v.id.clone()));
        Ok(out)
    }

    pub fn create_vault(&self, ctx: &Ctx, server: &str, name: &str) -> Result<VaultInfo> {
        let name = clean_name(name)?;
        if let Some(v) = self.vaults(ctx, server)?.iter().find(|v| v.name.to_lowercase() == name.to_lowercase()) {
            bail!("there is already a vault called {} on this server", v.name);
        }
        let (r, conn, files) = self.reach(ctx, server)?;
        let id = new_id();
        let password = r.vault_password(&id);
        let conf = gocrypt::create(password.as_bytes())?;
        Crypt::open(&conf, password.as_bytes())?;
        let c = Settings { name: name.clone(), created: util::unix_now() };
        let sealed = seal_config(&*r.derive("config", &id), VAULTS, &id, &c)?;
        let tmp = r.tmp();
        let at = |n: &str| path::join(&[&tmp, n]);
        let made = (|| {
            files.mkdir(&tmp)?;
            let _ = files.chmod(&tmp, 0o700);
            make_root(&files, &at("data"), &conf)?;
            files.write(&at("config.new"), &at("config.enc"), &sealed, 0o600)?;
            files.rename(&tmp, &r.path(&[VAULTS, &id]))
        })();
        if let Err(e) = made {
            let _ = conn.help(&Ctx::new(), &["rm", &tmp]);
            return Err(e.context("the vault could not be made"));
        }
        self.log("info", format!("[Server] The vault {name} was made on {}", r.name));
        self.open_vault(ctx, server, &id)
    }

    pub fn open_vault(&self, ctx: &Ctx, server: &str, id: &str) -> Result<VaultInfo> {
        if !valid_id(id) {
            return Err(no_such_vault());
        }
        let (r, conn, files) = self.reach(ctx, server)?;
        let c = r.read_vault(&files, id).map_err(|e| if is(&e, Fail::NotThere) { anyhow!("this vault is no longer on the server") } else { e })?;
        let place = vault_place(&r.id, id);
        if !self.now.lock().vaults.contains_key(&place) {
            let root = r.path(&[VAULTS, id, "data"]);
            let conf = files.read(&path::join(&[&root, CONFIG_NAME]), 1 << 16)?;
            let crypt = Arc::new(Crypt::open(&conf, r.vault_password(id).as_bytes())?);
            let fs = VaultFs::new(Remote { conn, folder: r.folder.clone() }, root, crypt);
            self.now.lock().vaults.insert(place, OpenVault(Arc::new(fs)));
            self.log("info", format!("[Server] The vault {} on {} is open", c.name, r.name));
            self.hooks.changed();
        }
        Ok(self.vault_info(&r, id, c))
    }

    pub fn close_vault(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let place = vault_place(&self.record(server)?.id, id);
        if self.busy_with(&place) {
            bail!("files are still being copied; wait or cancel that first");
        }
        self.close_work(ctx, &place)?;
        self.now.lock().vaults.remove(&place);
        self.hooks.changed();
        Ok(())
    }

    pub fn rename_vault(&self, ctx: &Ctx, server: &str, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        let (r, _, files) = self.reach(ctx, server)?;
        let c = Settings { name, ..r.read_vault(&files, id)? };
        let sealed = seal_config(&*r.derive("config", id), VAULTS, id, &c)?;
        files.write(&r.tmp(), &r.path(&[VAULTS, id, "config.enc"]), &sealed, 0o600)?;
        self.hooks.changed();
        Ok(())
    }

    pub fn delete_vault(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err(no_such_vault());
        }
        self.close_vault(ctx, server, id)?;
        let (r, conn, files) = self.reach(ctx, server)?;
        let gone = r.tmp();
        files.rename(&r.path(&[VAULTS, id]), &gone)?;
        self.log("info", format!("[Server] A vault on {} was deleted", r.name));
        self.hooks.changed();
        conn.help(ctx, &["rm", &gone]).map(drop)
    }

    /// The folder and password of a vault, for gocryptfs without espcrypt.
    pub fn vault_key(&self, server: &str, id: &str) -> Result<VaultKey> {
        if !valid_id(id) {
            return Err(no_such_vault());
        }
        let r = self.record(server)?;
        Ok(VaultKey { folder: r.path(&[VAULTS, id, "data"]), password: r.vault_password(id) })
    }

    /// The files behind a place: "local", "files:server", "vault:server:id", or
    /// "card:" with the serial number of an espvault.
    pub fn place(&self, place: &str) -> Result<Arc<dyn Fs>> {
        if card_of(place).is_some() {
            return Ok(Arc::new(CardFiles::new(self.me.upgrade().ok_or(Fail::Closed)?, place)));
        }
        match place.split(':').collect::<Vec<_>>()[..] {
            [LOCAL] => Ok(Arc::new(Local)),
            ["files", server] => {
                let (r, conn) = self.open(server)?;
                Ok(Arc::new(Plain(Remote { conn, folder: r.folder })))
            }
            ["vault", server, _] => {
                let (_, conn) = self.open(server)?;
                let mut now = self.now.lock();
                let v = now.vaults.get_mut(place).ok_or_else(|| anyhow!("SERVER_VAULT_CLOSED: open this vault first"))?;
                if !Arc::ptr_eq(&v.0.at.conn, &conn) {
                    let at = Remote { conn, folder: v.0.at.folder.clone() };
                    v.0 = Arc::new(VaultFs::new(at, v.0.root.clone(), v.0.crypt.clone()));
                }
                Ok(v.0.clone())
            }
            _ => bail!("unknown place"),
        }
    }
}

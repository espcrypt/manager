//! Making a vault on a server, giving it another name and deleting it, as the
//! app does that.

use super::hold::{Busy, wrong};
use super::server::{Found, Kind, Server};
use super::sftp::{OWN, OpenFile};
use crate::board::Board;
use crate::disk::make::{Paper, Plan};
use crate::shared::server::{CONFIG, CONTAINERS, ContainerConfig, DISK, FolderConfig, VAULTS, crypt, new_id};
use crate::shared::time;
use crate::shared::util::size_text;
use crate::wait::now;
use anyhow::{Context, Result, bail};
use std::rc::Rc;
use zeroize::Zeroizing;

/// The keyfile of a new vault, which is on the espvault from now on.
pub struct Keyfile {
    pub id: i64,
    fid: String,
    label: String,
    pub data: Zeroizing<Vec<u8>>,
}

impl Keyfile {
    /// name is that of the vault, by which others find it.
    pub async fn new(b: &Board, name: &str) -> Result<Keyfile> {
        let data = b.random(64).await?;
        if data.len() != 64 {
            bail!("your espvault gave no keyfile");
        }
        let label = format!("Vault: {name}");
        let id = b.create(&label, "VeraCrypt", true, &data).await.context("storing the keyfile on your espvault failed")?;
        let made = async {
            if *b.read(id, true).await? != *data {
                bail!("the keyfile is not on your espvault as it was made");
            }
            Ok(b.objects().await?.into_iter().find(|o| o.id == id))
        };
        match made.await {
            // It may have made the label shorter.
            Ok(o) => {
                let (fid, label) = o.map_or((String::new(), label), |o| (o.fid, o.label));
                Ok(Keyfile { id, fid, label, data })
            }
            Err(e) => {
                let _ = b.delete(id).await;
                Err(e)
            }
        }
    }

    /// What the app has to know to open the vault, as it writes that itself.
    fn meta(&self, b: &Board, p: &Plan) -> serde_json::Value {
        let st = b.last();
        let mine = if st.device_id.is_empty() { &st.serial } else { &st.device_id };
        let serial = if mine.is_empty() { String::new() } else { format!("{} {mine}", st.chip) };
        let mut m = serde_json::json!({
            "id": "", "name": p.name, "path": "",
            "keyfileId": self.id, "keyfileFid": self.fid, "keyLabel": self.label,
            "hasPassword": !p.secret.password.is_empty(), "created": time::minute((now() / 1000.0) as i64),
            "deviceSerial": serial, "hash": p.hash, "encryption": p.encryption,
        });
        if p.secret.pim != 0 {
            m["pim"] = p.secret.pim.into();
        }
        m
    }
}

impl Paper for OpenFile {
    async fn put(&self, at: u64, b: Vec<u8>) -> Result<()> {
        self.write_at(at, &b).await
    }
}

pub fn good_name(name: &str) -> Result<String> {
    match name.trim() {
        "" => bail!("give it a name"),
        n if n.len() > 100 => bail!("this name is too long"),
        n => Ok(n.into()),
    }
}

impl Server {
    /// How many bytes are free for vaults.
    pub async fn free(&self) -> Result<u64> {
        let (code, out) = self.helper(&["check"]).await?;
        if code != 0 {
            bail!("{}", wrong(&out));
        }
        let free = out.lines().find_map(|l| l.strip_prefix("free ")?.split(' ').next()?.parse::<f64>().ok());
        Ok(free.unwrap_or_default() as u64)
    }

    async fn asked(&self, id: &str, args: &[&str], input: &[u8]) -> Result<()> {
        match self.helper_with(args, input).await? {
            (0, _) => Ok(()),
            (3 | 4, out) => Err(Busy::read(&self.record, id, &out).into()),
            (_, out) => bail!("{}", wrong(&out)),
        }
    }

    fn sealed(&self, kind: &str, id: &str, c: &impl serde::Serialize) -> Result<Vec<u8>> {
        Ok(crypt::seal(&*self.record.derive("config", id), &format!("{kind}|{id}"), &serde_json::to_vec(c)?))
    }

    /// Makes a new VeraCrypt vault here, and gives what is in the list of vaults
    /// from now on.
    pub async fn make(self: &Rc<Self>, p: &Plan, key: &Keyfile, all: bool, told: &dyn Fn(u64, u64)) -> Result<Found> {
        let name = good_name(&p.name)?;
        p.check()?;
        let free = self.free().await?;
        if free < p.size {
            bail!("the server has {} free, and this vault needs {}", size_text(free as i64), size_text(p.size as i64));
        }
        let id = new_id();
        let created = (now() / 1000.0) as i64;
        let c = ContainerConfig { name: name.clone(), size: p.size as i64, created, meta: key.meta(&self.board, p) };
        let go = async {
            self.asked(&id, &["image", CONTAINERS, &id, "disk", &p.size.to_string()], &[]).await?;
            let f = self.files().await?.open_to_write(&self.record.path(&[CONTAINERS, &id, DISK])).await?;
            p.write(&f, all, told).await?;
            f.sync().await?;
            f.close().await?;
            self.asked(&id, &["config", CONTAINERS, &id, "0"], &self.sealed(CONTAINERS, &id, &c)?).await
        };
        if let Err(e) = go.await {
            let _ = self.helper(&["drop", CONTAINERS, &id, "0"]).await;
            return Err(e);
        }
        Ok(Found { id, kind: Kind::Disk, name, size: p.size, created, open_on: None, meta: c.meta, error: None })
    }

    pub async fn rename_vault(&self, v: &Found, name: &str) -> Result<()> {
        let (name, id, r) = (good_name(name)?, v.id.as_str(), &self.record);
        let files = self.files().await?;
        let kind = if v.kind == Kind::Disk { CONTAINERS } else { VAULTS };
        // Another computer may have changed more of it since.
        let config = r.path(&[kind, id, CONFIG]);
        let now = files.read(&config, 4 << 20).await?;
        if v.kind == Kind::Folder {
            let c = FolderConfig { name, ..r.open_config(kind, id, &now)? };
            return files.write(&r.path(&[OWN, "tmp", &new_id()]), &config, &self.sealed(kind, id, &c)?, 0o600).await;
        }
        let c = ContainerConfig { name, ..r.open_config(kind, id, &now)? };
        self.asked(id, &["config", kind, id, "0"], &self.sealed(kind, id, &c)?).await
    }

    /// Deletes a vault, and with keyfile also what opens it. Says why that one
    /// stays when it does.
    pub async fn delete_vault(&self, v: &Found, keyfile: bool) -> Result<Option<&'static str>> {
        let r = &self.record;
        if v.kind == Kind::Folder {
            let gone = r.path(&[OWN, "tmp", &new_id()]);
            self.files().await?.rename(&r.path(&[VAULTS, &v.id]), &gone).await?;
            return self.asked(&v.id, &["rm", &gone], &[]).await.map(|()| None);
        }
        self.asked(&v.id, &["drop", CONTAINERS, &v.id, "0"], &[]).await?;
        if !keyfile {
            return Ok(None);
        }
        let need = v.needs();
        let Some(o) = self.board.objects().await?.into_iter().find(|o| need.is_key(o)) else {
            return Ok(Some("its keyfile was not found on your espvault"));
        };
        // A copy of a vault has the same keyfile.
        let others = self.vaults().await?;
        if others.iter().any(|x| x.kind == Kind::Disk && (x.error.is_some() || x.needs().is_key(&o))) {
            return Ok(Some("its keyfile stays on your espvault, because another vault may use it"));
        }
        self.board.delete(o.id).await?;
        Ok(None)
    }
}

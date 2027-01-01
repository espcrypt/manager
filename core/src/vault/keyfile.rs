//! Giving a vault another password or another keyfile.

use super::manager::{log, not_on_card};
use super::*;
use crate::veracrypt::{Disk, Header, Secret, bad_header};
use anyhow::{Context, anyhow, bail};
use std::fs::OpenOptions;

/// The lengths a new keyfile can have, in bytes. VeraCrypt mixes a keyfile down
/// to 64 bytes, so longer ones are not harder to guess.
pub const KEYFILE_SIZES: [usize; 3] = [32, 64, 256];

pub(super) fn size(n: usize) -> Result<usize> {
    match n {
        0 => Ok(64),
        n if KEYFILE_SIZES.contains(&n) => Ok(n),
        _ => bail!("a keyfile can be 32, 64 or 256 bytes"),
    }
}

type Save<'a> = Box<dyn Fn(&Vault) -> Result<()> + 'a>;

/// Where a locked vault is: its file, and where its settings are kept.
pub struct Home<'a> {
    pub disk: Arc<dyn Disk>,
    pub size: u64,
    pub save: Save<'a>,
}

pub(super) fn read_back(d: &Store, id: i64, want: &[u8]) -> Result<()> {
    let got = Zeroizing::new(d.read(id).context("the new keyfile could not be read back from your espvault")?);
    if *got != want {
        bail!("your espvault did not store the new keyfile correctly");
    }
    Ok(())
}

impl Manager {
    pub(super) fn home_of(&self, v: &Vault) -> Result<Home<'_>> {
        not_on_card(v)?;
        let (size, disk): (u64, Arc<dyn Disk>) = if parts::form_of(&v.path) != parts::Form::File {
            let p = parts::Parts::open(&v.path, false)?;
            (p.size(), Arc::new(p))
        } else {
            let f = OpenOptions::new().read(true).write(true).open(&v.path)?;
            (f.metadata()?.len(), Arc::new(f))
        };
        let id = v.id.clone();
        let save = move |n: &Vault| {
            self.update(&id, |x| {
                (x.keyfile_id, x.keyfile_fid, x.key_label) = (n.keyfile_id, n.keyfile_fid.clone(), n.key_label.clone());
                (x.device_serial, x.has_password) = (n.device_serial.clone(), n.has_password);
                (x.next_keyfile_id, x.next_keyfile_fid) = (n.next_keyfile_id, n.next_keyfile_fid.clone());
            })
        };
        Ok(Home { size, disk, save: Box::new(save) })
    }

    /// Changes the password of a locked vault.
    pub fn change_header(&self, v: &Vault, home: &Home, old: &str, new: &str) -> Result<()> {
        let keyfile = self.read_keyfile(v)?;
        let with = |p: &str| Secret { password: p.to_string().into(), keyfiles: vec![keyfile.clone()], pim: v.pim };
        self.progress("Changing the vault password…");
        let header = Header::open(&*home.disk, home.size, &with(old), &v.hash, &v.encryption);
        let header = header.map_err(|e| if bad_header(&e) { anyhow!("could not change the password: wrong current password?") } else { e })?;
        crate::veracrypt::allowed(new, v.pim, header.hash)?;
        header.write(&*home.disk, home.size, &with(new))?;
        log!(self, "info", "[Vault] Password of {:?} changed", v.name);
        Ok(())
    }

    /// The board a new keyfile goes to. Not the backup of a mirror: the next
    /// sync would overwrite it there.
    fn rekey_board(&self, v: &Vault) -> Result<Store> {
        let d = self.key_device(v)?;
        if !v.device_serial.is_empty() && !has_serial(&d, &v.device_serial) && self.hooks.same_data(&v.device_serial, &d.serial()) {
            bail!("connect {} for this: it is the espvault this vault was made on", chip_label(&v.device_serial));
        }
        Ok(d)
    }

    /// Puts a new keyfile on the board and notes it with the vault, before
    /// anything else changes.
    fn next_keyfile(&self, d: &Store, v: &Vault, home: &Home, size: usize) -> Result<(Vault, Zeroizing<Vec<u8>>)> {
        let next = Zeroizing::new(d.new_keyfile_bytes(size)?);
        if next.len() != size {
            bail!("your espvault did not make a keyfile");
        }
        let id = d.create(&v.label(), "VeraCrypt", true, &next).context("storing the new keyfile on your espvault failed")?;
        let fid = object_at(d, id).map(|o| o.fid).unwrap_or_default();
        let noted = Vault { key_label: v.label(), next_keyfile_id: id, next_keyfile_fid: fid, ..v.clone() };
        let kept = read_back(d, id, &next).and_then(|()| {
            if noted.next_keyfile_fid.is_empty() {
                bail!("your espvault did not store the new keyfile");
            }
            (home.save)(&noted)
        });
        if let Err(e) = kept {
            let _ = d.delete(id);
            return Err(e);
        }
        Ok((noted, next))
    }

    /// Gives a locked vault a new keyfile and deletes the old one. The files in
    /// the vault are not touched. Before anything changes, the new keyfile is on
    /// the espvault and noted with the vault, so a crash or a pulled plug at any
    /// moment leaves a vault that opens: this then goes on where it stopped. It
    /// gives what was left behind.
    pub fn rekey(&self, v: &Vault, home: &Home, password: &str, keyfile_size: usize) -> Result<(Vault, Option<String>)> {
        let keyfile_size = size(keyfile_size)?;
        let d = self.rekey_board(v)?;
        let with = |k: &Zeroizing<Vec<u8>>| Secret { password: password.to_string().into(), keyfiles: vec![k.clone()], pim: v.pim };
        let old = self.keyfile_id_on(&d, v).and_then(|id| Ok((id, Zeroizing::new(d.read(id)?))));
        let started = object_at(&d, v.next_keyfile_id)
            .filter(|o| v.next_keyfile_id > 0 && o.label == v.label() && o.fid == v.next_keyfile_fid);
        let next = started.map(|o| d.read(o.id)).transpose()?.map(Zeroizing::new);
        let secrets: Vec<Secret> = next.iter().chain(old.as_ref().ok().map(|(_, k)| k)).map(with).collect();
        let old = match old {
            Err(e) if secrets.is_empty() => return Err(e),
            old => old.ok().map(|(id, _)| id),
        };
        self.progress("Checking the vault…");
        let mut found = Err(anyhow!("no keyfile"));
        for s in &secrets {
            found = Header::open(&*home.disk, home.size, s, &v.hash, &v.encryption);
            if !found.as_ref().is_err_and(bad_header) {
                break;
            }
        }
        let header = match found {
            Err(e) if bad_header(&e) && v.has_password => bail!("could not unlock: wrong password?"),
            h => h?,
        };
        let (v, next) = match next {
            Some(n) => (v.clone(), n),
            None => {
                self.progress("Generating a new keyfile on your espvault…");
                self.next_keyfile(&d, v, home, keyfile_size)?
            }
        };
        self.progress("Giving the vault its new keyfile…");
        header
            .write(&*home.disk, home.size, &with(&next))
            .context("the new keyfile is not completely in use yet; unlock the vault or try again to finish it")?;
        let was = v.clone();
        let v = v.with_next(&d);
        (home.save)(&v).context("the vault has its new keyfile, but that could not be saved; unlock the vault to finish it")?;
        let left = old.and_then(|id| self.drop_old(&d, &Vault { keyfile_id: id, ..was }, v.keyfile_id));
        log!(self, "info", "[Vault] {:?} has a new keyfile ({})", v.name, v.keyfile_fid);
        Ok((v, left))
    }

    fn drop_old(&self, d: &Store, v: &Vault, in_use: i64) -> Option<String> {
        if let Some(why) = self.used_by(v) {
            return Some(format!("the old keyfile stays, {why}"));
        }
        let o = object_at(d, v.keyfile_id).filter(|o| o.id != in_use && o.label == v.label())?;
        d.delete(o.id).err().map(|_| "the old keyfile could not be removed from your espvault".into())
    }

    /// Gives a vault of this computer a new keyfile. An open vault is locked
    /// first and opened again afterwards.
    pub fn new_keyfile(&self, ctx: &Ctx, id: &str, password: &str, size: usize) -> Result<Option<String>> {
        let v = self.get(id)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        self.rekey_board(&v)?;
        self.lock(ctx, id, false)?;
        let out = self.home_of(&v).and_then(|home| self.rekey(&v, &home, password, size)).map(|(_, left)| left);
        if v.mounted {
            let again = self.unlock(ctx, id, password);
            if out.is_ok() {
                again.context("the vault has its new keyfile, but did not open again")?;
            }
        }
        out
    }
}

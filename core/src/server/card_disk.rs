//! A vault file on the SD card of an espvault, used as a disk: its blocks go over
//! the connection to the espvault as they are read and written. It is slow, so
//! such a vault is small.
//!
//! Its second sector, where VeraCrypt has only noise, gets new noise from every
//! computer that opens it. The espvault compares that whenever it had to look for
//! the file again, so a computer that was away while another one had the vault,
//! or that finds another card, never writes to it again.

use super::Servers;
use super::card_files::{CardFiles, beside, card_place};
use super::fail::Fail;
use super::live::LiveDisk;
use super::nbd::Refused;
use crate::board::{CardError, Device};
use crate::proc::Ctx;
use crate::util;
use crate::veracrypt::{self, CreateOptions};
use anyhow::{Context, Result, bail};
use std::sync::Arc;
use std::time::Duration;

/// In MB: making it, opening it and copying its files stays bearable.
pub const CARD_SIZES: [i64; 4] = [8, 16, 32, 64];
const SECTOR: usize = 512;
/// For an espvault that is only away for a moment.
const SHORT: Duration = Duration::from_secs(20);

/// The path of a vault on a card, as the list of this computer has it.
pub fn card_vault(serial: &str, file: &str) -> String {
    format!("{}:{file}", card_place(serial))
}

/// The place and the name there, for a vault on a card.
pub fn vault_on_card(path: &str) -> Option<(&str, &str)> {
    let end = path.strip_prefix("card:")?.find(":/")? + "card:".len();
    Some((&path[..end], &path[end + 1..]))
}

pub struct CardFile {
    files: CardFiles,
    /// With the mark that this computer gave it.
    name: String,
    sector: [u8; SECTOR],
    pub size: u64,
}

impl CardFile {
    async fn ask<T: Send + 'static>(self: &Arc<Self>, f: impl Fn(&CardFile, &Device) -> Result<T> + Send + 'static) -> Result<T> {
        let me = self.clone();
        let r = tokio::task::spawn_blocking(move || me.files.ask(|d| f(&me, d))).await?;
        r.map_err(|e| match e.downcast_ref() {
            Some(CardError::Damaged) => Fail::Lost.says("another computer opened this vault meanwhile, or this SD card does not have it any more"),
            Some(CardError::NotUsable) => Refused::Broken.into(),
            _ => e,
        })
    }

    pub async fn read(self: &Arc<Self>, at: u64, len: usize) -> Result<Vec<u8>> {
        self.ask(move |me, d| Ok(d.card_get(&me.name, at, len)?.to_vec())).await
    }

    pub async fn write(self: &Arc<Self>, at: u64, data: Arc<Vec<u8>>) -> Result<()> {
        let start = SECTOR as u64;
        // The mark stays, also when the noise at the start is written.
        let data = match start.checked_sub(at).map(|skip| skip as usize) {
            Some(skip) if skip + SECTOR <= data.len() => {
                let mut all = data.to_vec();
                all[skip..][..SECTOR].copy_from_slice(&self.sector);
                Arc::new(all)
            }
            _ => data,
        };
        self.ask(move |me, d| d.card_put(&me.name, at, &data)).await
    }

    pub async fn still_mine(self: &Arc<Self>) -> Result<()> {
        let size = self
            .ask(|me, d| {
                d.card_disk(&me.name, &[]).or_else(|e| match e.downcast_ref() {
                    // It was deleted.
                    Some(CardError::Other) if d.card_look(me.name.split('?').next().unwrap_or(""))?.is_none() => Err(CardError::Damaged.into()),
                    _ => Err(e),
                })
            })
            .await?;
        if size == self.size { Ok(()) } else { Err(Fail::Lost.into()) }
    }

    /// Another computer does not have to wait to open it.
    pub async fn free(self: &Arc<Self>) {
        let _ = self.ask(|me, d| d.card_free(&me.name)).await;
    }
}

impl Servers {
    fn card(&self, path: &str) -> Result<(CardFiles, String)> {
        let (place, name) = vault_on_card(path).context("this is not on an SD card")?;
        Ok((CardFiles::new(self.me.upgrade().ok_or(Fail::Closed)?, place), name.into()))
    }

    /// Takes a vault on a card for this computer.
    pub fn open_on_card(&self, ctx: &Ctx, path: &str) -> Result<Arc<LiveDisk>> {
        let (files, name) = self.card(path)?;
        ctx.check()?;
        let sector = util::random::<SECTOR>();
        let mark = u64::from_le_bytes(sector[..8].try_into()?);
        let marked = format!("{name}?{mark:016x}");
        // An answer that got lost is no problem: it has this mark then.
        let size = files.patient(&ctx.within(SHORT), |d| d.card_disk(&marked, &sector))?;
        let m = files.m.clone();
        let log = Arc::new(move |level: &str, text: String| m.log(level, text.replacen("[Server]", "[Card]", 1)));
        LiveDisk::on_card(ctx, util::base(&name), Arc::new(CardFile { files, name: marked, sector, size }), log)
    }

    /// Makes a vault on a card. It gets its name when it is whole.
    pub fn make_on_card(&self, ctx: &Ctx, path: &str, o: &CreateOptions, mut told: impl FnMut(u64)) -> Result<()> {
        let (files, name) = self.card(path)?;
        if o.size > (CARD_SIZES[CARD_SIZES.len() - 1] as u64) << 20 {
            bail!("a vault on an SD card can be 64 MB at most, as it is slow");
        }
        if files.patient(&ctx.within(SHORT), |d| d.card_look(&name))?.is_some() {
            return Err(Fail::Exists.into());
        }
        let part = beside(&name, "part");
        let mut make = || {
            let mut at = 0;
            while at < o.size {
                ctx.check()?;
                at = files.patient(ctx, |d| {
                    d.card_grow(&part, at, o.size).or_else(|e| match e.downcast_ref() {
                        // The answer to an earlier time got lost.
                        Some(CardError::Damaged | CardError::Exists) => Ok(d.card_look(&part)?.map_or(0, |f| f.size)),
                        _ => Err(e),
                    })
                })?;
                told(at);
            }
            let disk = self.open_on_card(ctx, &format!("{}:{part}", files.place))?;
            let filled = veracrypt::fill_in(ctx, disk.clone(), o, |_| {});
            disk.close().and(filled)?;
            files.give_name(ctx, &part, &name)
        };
        make().inspect_err(|_| files.clean(&part))
    }

    pub fn delete_on_card(&self, ctx: &Ctx, path: &str) -> Result<()> {
        let (files, name) = self.card(path)?;
        files.delete(ctx, &name)
    }
}

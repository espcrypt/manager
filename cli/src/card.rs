//! `espcrypt card`: the SD card in a board with a screen.

use crate::common::*;
use crate::link::Link;
use crate::server::{Place, files_in};
use crate::wireless::{all_boards, unlocked_board};
use anyhow::{Result, bail};
use espcrypt_core::board::CardError;
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::card_place;
use espcrypt_core::util::size_text;
use std::sync::Arc;

/// The board that is named, or else the one with a screen.
fn board_with_card(bs: &Boards) -> Result<Arc<Board>> {
    let b = named_board(bs)?;
    if b.st().screen && !b.st().card {
        return Err(CardError::Unknown.into());
    }
    Ok(b)
}

fn named_board(bs: &Boards) -> Result<Arc<Board>> {
    if selection().board.is_empty() && selection().host.is_empty() {
        let mut all = all_boards(bs);
        all.retain(|b| b.st().screen);
        if let [b] = &all[..] {
            ensure_unlocked(b)?;
            return Ok(b.clone());
        }
    }
    unlocked_board(bs, "")
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "to vault", "move replace keep-both skip pause")?;
    let (cmd, args) = sub(&f.args, "ls get put mkdir mv rm");
    if cmd.is_empty() && !args.is_empty() {
        bail!("usage: espcrypt card [ls|get|put|mkdir|mv|rm] (espcrypt help for details)");
    }
    if !matches!(cmd, "" | "ls") && args.is_empty() {
        bail!("name a file or folder (espcrypt help for details)");
    }
    let b = board_with_card(bs)?;
    let name = format!("the SD card in {}", b.label());
    if cmd.is_empty() {
        let space = b.dev.card_space()?;
        out!("{} free of {} on {name}", size_text(space.free), size_text(space.total));
        return Ok(());
    }
    let l = Link::new(&[b.clone()]);
    let place = card_place(&b.dev.serial());
    let fs = l.servers.place(&place)?;
    files_in(&l, &Ctx::new(), cmd, Place { place, fs, home: "/".into(), name }, args, &f)
}

/// Where the drive of a vault is that is open on this computer.
pub fn open_vault(l: &Link, name: &str) -> Result<String> {
    let open: Vec<_> = l.vaults.list().into_iter().filter(|v| v.mounted && !v.mount_point.is_empty()).collect();
    let mut like = open.iter().filter(|v| v.vault.name.eq_ignore_ascii_case(name));
    match (like.next(), like.next()) {
        (Some(v), None) => Ok(v.mount_point.clone()),
        (Some(_), _) => bail!("more than one open vault is called {name}; use --to with the folder of its drive"),
        _ if open.is_empty() => bail!("no vault is open on this computer; open one first"),
        _ => bail!("no open vault is called {name}; open are: {}", open.iter().map(|v| v.vault.name.as_str()).collect::<Vec<_>>().join(", ")),
    }
}

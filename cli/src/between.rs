//! Copying, moving and mirroring vaults and machines from one server to
//! another: `espcrypt server vault copy`, `espcrypt vm copy`, `espcrypt server sync`.

use crate::common::*;
use crate::link::Link;
use crate::server::{after, file_vault, shared_vault};
use anyhow::{Result, anyhow, bail};
use espcrypt_core::errors;
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::{CONTAINERS, How, MACHINES, Stand, Twin, VAULTS, View, Way, busy, plain};

/// Switches that these commands have.
pub const SWITCHES: &str = "auto manual off";

/// Something on a server.
pub struct Item {
    pub kind: &'static str,
    pub server: View,
    pub id: String,
    pub name: String,
}

pub fn vault(l: &Link, ctx: &Ctx, s: &View, name: &str) -> Result<Item> {
    let (kind, id, name) = match shared_vault(l, ctx, s, name) {
        Ok(v) => (VAULTS, v.id, v.name),
        Err(_) => {
            let v = file_vault(l, ctx, s, name).map_err(|_| anyhow!("no vault {name:?} on {}", s.name))?;
            (CONTAINERS, v.item.id, v.item.name)
        }
    };
    Ok(Item { kind, server: s.clone(), id, name })
}

fn in_use(e: anyhow::Error) -> anyhow::Error {
    if busy(&e).is_some() { anyhow!("{}; lock it or shut it down there first", plain(&e)) } else { e }
}

/// copy, move or mirror. usage is what to type, without what comes after --to.
pub fn across(l: &Link, ctx: &Ctx, cmd: &str, it: &Item, f: &Flags, usage: &str) -> Result<()> {
    if cmd == "mirror" && !f.has("to") {
        return change(l, ctx, it, f, usage);
    }
    if !f.has("to") {
        bail!("usage: {usage} --to <server>{}", if cmd == "mirror" { " [--manual]" } else { "" });
    }
    let to = l.find(f.val("to"))?;
    let auto = !f.has("manual");
    let how = match cmd {
        "copy" => How::Copy,
        "move" => How::Move,
        _ => How::Mirror { auto },
    };
    let (s, id) = (&it.server.id, &it.id);
    let made = after(match it.kind {
        MACHINES => l.remote.to_other(ctx, s, id, &to.id, how),
        CONTAINERS => l.drives.to_other(ctx, s, id, &to.id, how),
        _ => l.servers.vault_across(ctx, s, id, &to.id, how),
    });
    let (_, name) = made.map_err(in_use)?;
    match how {
        How::Copy => out!("{name} is on {} too now", to.name),
        How::Move => out!("{name} is on {} now", to.name),
        How::Mirror { .. } => {
            out!("{name} is mirrored on {} now", to.name);
            if auto {
                out!("The espcrypt app keeps the two the same while it runs and your espvault is unlocked. To do it now: espcrypt server sync {name:?}");
            } else {
                out!("Make the two the same again with: espcrypt server sync {name:?}");
            }
        }
    }
    Ok(())
}

/// The mirrors, and what is wrong with the servers that do not answer.
fn twins(l: &Link, ctx: &Ctx) -> Result<Vec<Twin>> {
    let (list, away) = after(l.servers.twins(ctx))?;
    for s in l.servers.list()?.iter().filter(|s| away.contains(&s.id)) {
        say!("{} does not answer, so its mirrors are not here", s.name);
    }
    Ok(list)
}

/// Changes a mirror that is there.
fn change(l: &Link, ctx: &Ctx, it: &Item, f: &Flags, usage: &str) -> Result<()> {
    if !["auto", "manual", "off"].iter().any(|n| f.has(n)) {
        bail!("usage: {usage} --to <server> [--manual], or --auto, --manual or --off for a mirror that is there");
    }
    let of = |t: &Twin| t.kind == it.kind && (t.server == it.server.id && t.id == it.id || t.note.server == it.server.id && t.note.item == it.id);
    let list: Vec<Twin> = twins(l, ctx)?.into_iter().filter(of).collect();
    if list.is_empty() {
        bail!("{} is not mirrored on another server", it.name);
    }
    for t in &list {
        if f.has("off") {
            l.servers.part_twin(ctx, t.kind, &t.server, &t.id)?;
            out!("{} on {} and {} are no longer kept the same; both stay", t.name, t.from_server, t.server_name);
        } else {
            l.servers.set_twin_auto(ctx, t.kind, &t.server, &t.id, !f.has("manual"))?;
            out!("{} on {} {}", t.name, t.server_name, if f.has("manual") { "is only synced when you ask now" } else { "is synced by itself now, while the espcrypt app runs" });
        }
    }
    Ok(())
}

fn stand(t: &Twin) -> String {
    match &t.stand {
        Stand::Same => "in sync".into(),
        Stand::Changed => "changed since the last sync".into(),
        Stand::Open(pc) if pc.is_empty() => "open on this computer".into(),
        Stand::Open(pc) => format!("open on {pc}"),
        Stand::Syncing => "syncing".into(),
        Stand::Conflict => "changed on both servers".into(),
        Stand::Gone => "the original is gone".into(),
        Stand::Failed(why) => why.clone(),
    }
}

pub fn mirrors(l: &Link, ctx: &Ctx) -> Result<()> {
    let list = twins(l, ctx)?;
    if list.is_empty() {
        out!("Nothing is mirrored between your servers (espcrypt server vault mirror <server> <vault> --to <server>)");
        return Ok(());
    }
    let row = |t: &Twin| {
        let kind = if t.kind == MACHINES { "machine" } else { "vault" };
        let from = if t.from_server.is_empty() { "?" } else { &t.from_server };
        let when = if t.note.auto { "automatic" } else { "by hand" };
        format!("{}\t{kind}\t{from}\t{}\t{when}\t{}\t{}", t.name, t.server_name, ago(t.note.last), stand(t))
    };
    table("NAME\tKIND\tFROM\tMIRROR ON\tSYNC\tLAST CHANGE\tSTATE", &list.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

/// Makes mirrors the same now: those with this name, or all of them.
pub fn sync(l: &Link, ctx: &Ctx, name: &str, f: &Flags) -> Result<()> {
    let keep = match f.val("use") {
        "" => None,
        "original" => Some(Way::There),
        "mirror" => Some(Way::Back),
        _ => bail!("--use is original or mirror"),
    };
    if keep.is_some() && name.is_empty() {
        bail!("say which one: espcrypt server sync <vault or machine> --use original|mirror");
    }
    let mut list = twins(l, ctx)?;
    list.retain(|t| name.is_empty() || t.id == name || same(&t.name, name) || same(&t.from_name, name));
    if list.is_empty() {
        bail!("{}", if name.is_empty() { "nothing is mirrored between your servers".into() } else { format!("no mirror {name:?} (espcrypt server mirrors)") });
    }
    let mut bad = 0;
    for t in &list {
        // Only choose a side when both were changed.
        let keep = keep.filter(|_| t.stand == Stand::Conflict);
        let on = |a: &str| format!("{} on {}", t.name, a);
        match after(l.servers.sync_twin(ctx, t.kind, &t.server, &t.id, keep, &|text, done, total| report(text, done >> 10, total >> 10))) {
            Ok(true) => out!("{} and {} are the same now", on(&t.from_server), t.server_name),
            Ok(false) => out!("{} and {} were the same already", on(&t.from_server), t.server_name),
            Err(e) => {
                bad += 1;
                let text = errors::text(&e);
                if text.starts_with("MIRROR_CONFLICT") {
                    say!("{} and {} were both changed. Choose which one stays: espcrypt server sync {:?} --use original|mirror (original: {})", on(&t.from_server), t.server_name, t.name, t.from_server);
                } else {
                    say!("{}: {}", on(&t.server_name), plain(&in_use(e)));
                }
            }
        }
    }
    if bad > 0 {
        bail!("{bad} of {} not synced", list.len());
    }
    Ok(())
}

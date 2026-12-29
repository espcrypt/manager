//! The passkeys on a board, and signing in to sudo with it.

use crate::board::uses;
use crate::common::*;
use crate::wireless::pick;
use anyhow::{Result, bail};
use espcrypt_core::passkey::{Credential, Passkeys, Status};
use espcrypt_core::{esp, pam};

/// One security key and what is on it.
struct Found {
    port: String,
    board: String,
    key: Passkeys,
    status: Status,
    list: Vec<Credential>,
    problem: String,
}

/// Through the open board when it is one of ours, else on its own.
fn read(bs: &Boards, port: &str, board: &str) -> Found {
    let open = bs.iter().find(|b| b.port == port);
    let key = open.map_or_else(|| Passkeys::Port(port.into()), |b| Passkeys::Board(b.dev.clone()));
    let mut f = Found { port: port.into(), board: board.into(), key, status: Status::default(), list: vec![], problem: String::new() };
    let all = f.key.status().and_then(|st| {
        f.status = st;
        f.key.list()
    });
    match all {
        Ok(l) => f.list = l,
        Err(e) => f.problem = format!("{e:#}"),
    }
    if f.board.is_empty() {
        f.board = f.status.device_id.clone();
    }
    f
}

/// Finds the security keys a command can be about.
fn find(bs: &Boards, sel: &str) -> Result<Vec<Found>> {
    let mut keys = Vec::new();
    if selection().host.is_empty() {
        let ports: Vec<String> = esp::list_ports().unwrap_or_default().into_iter().filter(|p| p.passkey).map(|p| p.name).collect();
        keys.extend(ports.iter().map(|p| read(bs, p, "")));
        keys.extend(bs.iter().filter(|b| (b.remote() || b.st().screen) && b.st().passkey && !ports.contains(&b.port)).map(|b| read(bs, &b.port, &b.id())));
    }
    if keys.is_empty() {
        let b = pick(bs, sel)?;
        if !b.st().passkey {
            bail!("passkeys need an espvault with espcrypt on an ESP32-S3 or with a touch screen");
        }
        keys.push(read(std::slice::from_ref(&b), &b.port, &b.id()));
    }
    let up = sel.to_uppercase();
    keys.retain(|k| k.board.to_uppercase().ends_with(&up) || same(&k.port, sel));
    if keys.is_empty() {
        bail!("no security key {sel:?}");
    }
    Ok(keys)
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list delete rename pin touch blink erase");
    let listing = cmd.is_empty() || cmd == "list";
    let own = selection().board;
    let mut keys = find(bs, if listing { or(arg(rest, 0), &own) } else { &own })?;
    if listing {
        keys.iter().for_each(show);
        return Ok(());
    }
    if keys.len() > 1 {
        bail!("{} security keys: name one with --board", keys.len());
    }
    let k = keys.remove(0);
    if !k.problem.is_empty() {
        bail!("{}", k.problem);
    }
    match cmd {
        "blink" => k.key.wink()?,
        "touch" => {
            let on = on_off(arg(rest, 0))?;
            k.key.set_touch(if on { "button" } else { "auto" })?;
            out!("{}", if on { "Signing in waits for a BOOT press" } else { "Signing in no longer waits for BOOT" });
        }
        "pin" => pin(&k)?,
        "delete" => {
            let c = one(&k, arg(rest, 0), arg(rest, 1), "delete <site> [account]")?;
            let who = or(&c.user_name, or(&c.display_name, "This account"));
            sure_on(None, &format!("{who} can no longer sign in to {} with this key.", c.rp_id))?;
            k.key.delete(&c.id)?;
            out!("Passkey deleted");
        }
        "rename" => {
            let (site, name) = (arg(rest, 0), arg(rest, 1).trim());
            if site.is_empty() || name.is_empty() {
                bail!("usage: espcrypt passkeys rename <site> <new name> [account]");
            }
            let c = one(&k, site, arg(rest, 2), "rename <site> <new name> [account]")?;
            if !k.status.rename {
                bail!("this board's firmware cannot rename passkeys yet; update it first");
            }
            k.key.rename(&c.id, name)?;
            out!("Passkey renamed");
        }
        _ => {
            sure_on(None, "Every passkey and the PIN on this key are erased for good.")?;
            say!("Confirm it on the board within 30 seconds (BOOT, or its screen)...");
            k.key.reset()?;
            out!("Security key erased");
        }
    }
    Ok(())
}

fn pin(k: &Found) -> Result<()> {
    let old = if k.status.pin_set { Some(secret("Current PIN: ")?) } else { None };
    let pin = new_secret("New PIN (4 to 63 characters): ", "")?;
    if !(4..=63).contains(&pin.len()) {
        bail!("a PIN has 4 to 63 characters");
    }
    match old {
        Some(old) => k.key.change_pin(&old, &pin)?,
        None => k.key.set_pin(&pin)?,
    }
    out!("PIN saved");
    Ok(())
}

fn show(k: &Found) {
    let name = or(&k.board, &k.port);
    if !k.problem.is_empty() {
        out!("{name}: {}", k.problem);
        return;
    }
    let st = &k.status;
    let pin = if st.pin_set { format!("PIN set, {} tries left", st.pin_retries) } else { "no PIN yet".into() };
    let touch = if st.touch == "button" { "BOOT press required" } else { "no BOOT press" };
    out!("{name}: {} of {} passkeys, {pin}, {touch}", st.credentials, st.max_credentials);
    let row = |c: &Credential| {
        let protect = match c.protect {
            2 => " (PIN to find)",
            3 => " (PIN only)",
            _ => "",
        };
        format!("{}{protect}\t{}\t{}\t{}", c.rp_id, or(&c.user_name, &c.display_name), uses(c.usage.uses), ago(c.usage.last_used))
    };
    if !k.list.is_empty() {
        table("SITE\tACCOUNT\tUSES\tLAST USED", &k.list.iter().map(row).collect::<Vec<_>>());
    }
}

fn one<'a>(k: &'a Found, site: &str, who: &str, usage: &str) -> Result<&'a Credential> {
    let fits = |c: &&Credential| same(&c.rp_id, site) && (who.is_empty() || same(&c.user_name, who) || same(&c.display_name, who));
    let hits: Vec<&Credential> = k.list.iter().filter(fits).collect();
    match hits[..] {
        [c] => Ok(c),
        [] => bail!("no such passkey: espcrypt passkeys {usage}"),
        _ => bail!("{} passkeys for {site}: name the account too", hits.len()),
    }
}

/// espcrypt pam [register]: signing in to sudo with the board.
pub fn pam(a: &[String]) -> Result<()> {
    let st = pam::status();
    if sub(a, "register").0 == "register" {
        if !st.supported {
            bail!("{}", st.note);
        }
        say!("Plug the board in over USB. Press BOOT when it blinks (and type the passkey PIN if it asks).");
        let n = pam::register_here()?;
        out!("Added. {} now has {n} key(s) in {}", st.user, st.keys_file.display());
        out!("\nLast step (as root), add this line to {}:\n  {}", st.pam_file, st.pam_line);
        if !st.note.is_empty() {
            out!("{}", st.note);
        }
        out!("Keep a root terminal open while you try `sudo -k; sudo true`, so a typo cannot lock you out.");
        return Ok(());
    }
    if !st.supported {
        out!("{}", st.note);
        return Ok(());
    }
    out!("Sign in to sudo with the board (pam-u2f), step by step:");
    let step = |n, done, text: String| out!("{} {n}. {text}", if done { "✓" } else { " " });
    step(1, st.tool.is_some(), format!("Install pam-u2f:  {}", st.install));
    step(2, st.registered > 0, format!("Add the board:    espcrypt pam register   ({} key(s) in {} now)", st.registered, st.keys_file.display()));
    step(3, false, format!("As root, add to {}:\n       {}", st.pam_file, st.pam_line));
    if !st.note.is_empty() {
        out!("\n{}", st.note);
    }
    if !st.login_file.is_empty() {
        out!("The login screen: the same line in {}.", st.login_file);
    }
    out!("\"sufficient\" means your password still works when the board is not plugged in.");
    Ok(())
}

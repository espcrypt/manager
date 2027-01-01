//! The vaults of this computer.

use crate::common::*;
use crate::files;
use crate::link::{known_vaults, manager, mirror_partners, serial_key};
use crate::wireless::{all_boards, unlocked_board};
use anyhow::{Result, anyhow, bail};
use espcrypt_core::proc::Ctx;
use espcrypt_core::util::{self, ext, size_text};
use espcrypt_core::veracrypt::{self, Doubt};
use espcrypt_core::{sealed, vault};
use std::sync::Arc;
use zeroize::Zeroizing;

pub fn list() -> Result<()> {
    let views = known_vaults();
    if views.is_empty() {
        out!("No vaults yet (espcrypt vault new <name>).");
        return Ok(());
    }
    let row = |v: &vault::View| {
        let state = match () {
            _ if v.mounted => format!("open at {}", v.mount_point),
            _ if !v.exists => "file missing".into(),
            _ => "closed".into(),
        };
        let size = if v.size > 0 { size_text(v.size as i64) } else { "-".into() };
        format!("{}\t{state}\t{size}\t{}\t{}", v.name, v.device_serial, v.path)
    };
    table("NAME\tSTATE\tSIZE\tBOARD\tPATH", &views.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

pub fn find(m: &vault::Manager, name: &str) -> Result<vault::View> {
    m.list().into_iter().find(|v| same(&v.name, name) || v.id == name).ok_or_else(|| anyhow!("no vault {name:?} (espcrypt vaults)"))
}

/// Reaches and unlocks the board that holds the keyfile of v, or else the
/// other board of the mirror, which holds the same one. The only one there is
/// can have a copy of it.
pub fn unlock_for(v: &vault::Vault, bs: &Boards) -> Result<Vec<Arc<Board>>> {
    let holds = |b: &&Arc<Board>| !b.id().is_empty() && v.device_serial.contains(&b.id());
    let all = if !selection().host.is_empty() || !bs.iter().any(|b| holds(&b)) { all_boards(bs) } else { bs.to_vec() };
    let partner = |b: &&Arc<Board>| mirror_partners(&v.device_serial, &serial_key(b));
    if let Some(b) = all.iter().find(holds).or_else(|| all.iter().find(partner)).or(all.first().filter(|_| all.len() == 1)) {
        ensure_unlocked(b)?;
    }
    Ok(all)
}

/// Asks for the password of a vault. Scripts give it in
/// ESPCRYPT_VAULT_PASSWORD; ESPCRYPT_PASSPHRASE also works when there is no
/// terminal to ask on, as it always did.
pub fn password(prompt: &str) -> Result<Zeroizing<String>> {
    let set = |name: &str| std::env::var(name).is_ok_and(|v| !v.is_empty());
    if !set("ESPCRYPT_VAULT_PASSWORD") && set("ESPCRYPT_PASSPHRASE") && !interactive() {
        return secret_or(prompt, "ESPCRYPT_PASSPHRASE");
    }
    secret_or(prompt, "ESPCRYPT_VAULT_PASSWORD")
}

pub fn password_of(v: &vault::Vault, prompt: &str) -> Result<Zeroizing<String>> {
    if v.has_password { password(prompt) } else { Ok(Zeroizing::default()) }
}

/// Reads a size such as 750 MB, in megabytes.
pub fn parse_size(s: &str) -> Result<i64> {
    let s = s.replace(' ', "").trim().to_uppercase();
    let units = [("TB", 1048576.0), ("GB", 1024.0), ("MB", 1.0), ("T", 1048576.0), ("G", 1024.0), ("M", 1.0)];
    let (number, unit) = units.iter().find_map(|(u, mb)| Some((s.strip_suffix(u)?, *mb))).unwrap_or((&s, 1.0));
    let n = number.replace(',', ".").parse::<f64>().ok().filter(|n| *n > 0.0 && n.is_finite());
    let mb = (n.ok_or_else(|| anyhow!("enter a size like 750 MB or 2.5 GB"))? * unit) as i64;
    if mb < 5 {
        bail!("a vault must be at least 5 MB");
    }
    Ok(mb)
}

pub fn keyfile_length(f: &Flags) -> Result<usize> {
    let n = usize::try_from(f.number("keyfile", 0)?).unwrap_or(1);
    if f.has("keyfile") && !vault::KEYFILE_SIZES.contains(&n) {
        bail!("--keyfile is 32, 64 or 256 (bytes)");
    }
    Ok(n)
}

/// What the flags say about a new vault.
pub fn request(name: &str, f: &Flags) -> Result<vault::CreateRequest> {
    Ok(vault::CreateRequest {
        name: name.into(),
        size_mb: parse_size(f.get("size", "1 GB"))?,
        encryption: f.val("encryption").into(),
        hash: f.val("hash").into(),
        filesystem: f.val("filesystem").into(),
        pim: f.number("pim", 0)?,
        full_format: f.has("full"),
        one_file: f.has("one-file"),
        keyfile_size: keyfile_length(f)?,
        ..Default::default()
    })
}

/// Asks what VeraCrypt asks about a short password and a small PIM. Without
/// somebody to ask it only says so.
pub fn sure_of(password: &str, pim: i64, hash: &str) -> Result<()> {
    veracrypt::allowed(password, pim, hash)?;
    let why = match veracrypt::doubt(password, pim, hash) {
        None => return Ok(()),
        Some(Doubt::Short) => "This password is short, so it is easy to guess; 20 characters or more is better.",
        Some(Doubt::SmallPim) => "This PIM is smaller than usual, which makes guessing faster.",
    };
    if !interactive() {
        say!("{why}");
    } else if !yes(&format!("{why} Use it anyway? [y/N] ")) {
        bail!("nothing was changed");
    }
    Ok(())
}

/// Asks for the password of a new vault, when --password is there.
pub fn ask_password(f: &Flags, r: &mut vault::CreateRequest) -> Result<()> {
    if f.has("password") {
        r.password = new_secret("Password for the vault: ", "ESPCRYPT_VAULT_PASSWORD")?;
        if r.password.is_empty() {
            bail!("the password is empty; leave --password out for a vault with only a keyfile");
        }
    }
    Ok(())
}

fn new(ctx: &Ctx, f: &Flags, bs: &Boards) -> Result<()> {
    let name = f.args.join(" ");
    if name.trim().is_empty() {
        bail!("usage: espcrypt vault new <name> [--size 1GB] [--password]");
    }
    let mut r = request(&name, f)?;
    let b = unlocked_board(bs, "")?;
    if f.has("path") {
        r.path = whole_path(f.val("path"));
    }
    ask_password(f, &mut r)?;
    sure_of(&r.password, r.pim, &r.hash)?;
    let v = manager(&[b]).create(ctx, r);
    end_report();
    let v = v?;
    out!("{} made in {} and open at {}", v.name, v.path, v.mount_point);
    Ok(())
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "new rename remove delete password show rekey expand transfer join split");
    // split and --parts are from version 0.0.181.
    let f = parse_flags(rest, "size path encryption hash filesystem pim keyfile", "password full force one-file parts")?;
    let ctx = Ctx::new();
    match cmd {
        "" => bail!("usage: espcrypt vault new|show|rename|remove|delete|password|rekey|expand|transfer|join <vault>"),
        "new" => return new(&ctx, &f, bs),
        _ => {}
    }
    let m = manager(bs);
    let v = find(&m, f.arg(0))?;
    match cmd {
        "show" => {
            reveal(&v.path);
            out!("{}", v.path);
        }
        "rename" => {
            let name = f.arg(1).trim();
            if name.is_empty() {
                bail!("give the old and the new name");
            }
            m.rename(&v.id, name)?;
            out!("Renamed to {name}");
        }
        "remove" => {
            m.forget(&v.id)?;
            out!("{} removed from the list; the vault file and its keyfile are kept", v.name);
        }
        "delete" => {
            let m = manager(&unlock_for(&v, bs)?);
            sure_on(None, &format!("Delete the vault {} ({}) and its keyfile? Everything in it is gone for good.", v.name, v.path))?;
            if f.has("force") {
                m.lock(&ctx, &v.id, true)?;
            }
            let left = m.destroy(&ctx, &v.id).map_err(|e| if vault::in_use(&e) { anyhow!("{e:#}; --force closes it anyway") } else { e })?;
            out!("{} deleted", v.name);
            left.iter().for_each(|l| out!("{l}"));
        }
        "password" => {
            let m = manager(&unlock_for(&v, bs)?);
            let old = if v.has_password { secret("Current password: ")? } else { Zeroizing::default() };
            let new = new_secret("New password (empty: keyfile only): ", "")?;
            sure_of(&new, v.pim, &v.hash)?;
            m.change_password(&ctx, &v.id, &old, &new)?;
            out!("Password changed");
        }
        "transfer" | "split" | "join" => {
            let open = vault::still_mounted(&v);
            let m = if open { manager(&unlock_for(&v, bs)?) } else { m };
            let pw = if open { password_of(&v, &format!("Password of {}: ", v.name))? } else { Zeroizing::default() };
            let file = cmd == "join";
            let done = if file { m.to_file(&ctx, &v.id, &pw) } else { m.transfer(&ctx, &v.id, &pw) };
            end_report();
            done?;
            out!("{} is {} now: {}", v.name, if file { "one file" } else { "a vault of the new version" }, m.find(&v.id)?.path);
        }
        "expand" => {
            if !f.has("size") {
                bail!("usage: espcrypt vault expand <vault> --size 20GB");
            }
            let mb = parse_size(f.val("size"))?;
            let m = manager(&unlock_for(&v, bs)?);
            let pw = password_of(&v, &format!("Password of {}: ", v.name))?;
            let what = "The recycle bin in it is not copied, and a hidden volume made with VeraCrypt itself is lost.";
            sure_on(None, &format!("Replace {} by a larger copy? {what}", v.name))?;
            let done = m.expand(&ctx, &v.id, &pw, mb);
            end_report();
            done?;
            out!("{} is {} now", v.name, size_text(mb << 20));
        }
        _ => {
            let size = keyfile_length(&f)?;
            let m = manager(&unlock_for(&v, bs)?);
            let pw = password_of(&v, &format!("Password of {}: ", v.name))?;
            let left = m.new_keyfile(&ctx, &v.id, &pw, size);
            end_report();
            let left = left?;
            out!("{} has a new keyfile; nothing in it changed", v.name);
            left.iter().for_each(|l| out!("{l}"));
        }
    }
    Ok(())
}

pub fn open(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "keyfile", "password no-start pause")?;
    let name = f.arg(0);
    if name.is_empty() {
        bail!("usage: espcrypt open <vault|file.hc32|file.vm32|file.ef32>");
    }
    let path = typed_path(name);
    if ext(&path).eq_ignore_ascii_case(sealed::EXT) {
        return files::open(&path, bs);
    }
    if ext(&path).eq_ignore_ascii_case(vault::MACHINE_EXT) {
        return crate::vm::open_file(name, &f, bs);
    }
    let v = match find(&manager(bs), name) {
        Ok(v) => v,
        Err(_) if std::path::Path::new(&path).is_file() || vault::is_folder(&path) => return open_file(&path, &f, bs),
        Err(e) => return Err(e),
    };
    if v.mounted {
        out!("{} is already open at {}", v.name, v.mount_point);
        return Ok(());
    }
    let m = manager(&unlock_for(&v, bs)?);
    let pw = password_of(&v, &format!("VeraCrypt password for {}: ", v.name))?;
    opened(&m.unlock(&Ctx::new(), &v.id, &pw)?);
    Ok(())
}

fn opened(v: &vault::View) {
    out!("{} open at {}", v.name, v.mount_point);
    if v.asks_new() {
        say!("This is a vault of the old version. Transfer it to the new one with: espcrypt vault transfer {:?}", v.name);
    }
}

/// The keyfile that --keyfile names.
pub fn keyfile_id(f: &Flags) -> Result<Option<i64>> {
    Ok(Some(f.number("keyfile", -1)?).filter(|n| *n >= 0))
}

/// Says which keyfiles there are to choose from.
pub fn choose(what: &str, list: &[vault::KeyfileChoice]) {
    out!("More than one keyfile can belong to this {what}. Choose one with --keyfile:");
    list.iter().for_each(|c| out!("  {}  {}", c.id, c.label));
}

/// Opens a vault file that may not be in the list yet.
fn open_file(path: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let id = keyfile_id(f)?;
    let b = unlocked_board(bs, "")?;
    let pw = if f.has("password") { password("Password of the vault: ")? } else { Zeroizing::default() };
    match manager(&[b]).open_file(&Ctx::new(), &whole_path(path), &pw, id, !pw.is_empty()) {
        Ok(vault::Opened::Vault(v)) => opened(&v),
        Ok(vault::Opened::Choose(list)) => choose("vault", &list),
        Err(e) if pw.is_empty() => bail!("{e:#}\nIf this vault has a password, add --password"),
        Err(e) => return Err(e),
    }
    Ok(())
}

pub fn close(a: &[String], bs: &Boards) -> Result<()> {
    let name = arg(a, 0);
    if name.is_empty() {
        bail!("usage: espcrypt close <vault> [--force] | --all");
    }
    let (m, ctx) = (manager(bs), Ctx::new());
    if name == "--all" {
        let (n, done) = m.lock_all(&ctx);
        done?;
        out!("closed {n} vault(s)");
        return Ok(());
    }
    let v = find(&m, name)?;
    let how = |e: anyhow::Error| match vault::in_use(&e) {
        true => anyhow!("{e:#}; `espcrypt close {:?} --force` closes it anyway, what is not saved is lost", v.name),
        false => e,
    };
    m.lock(&ctx, &v.id, arg(a, 1) == "--force").map_err(how)?;
    out!("{} closed", v.name);
    Ok(())
}

/// Shows a file in the file manager.
fn reveal(p: &str) {
    if cfg!(windows) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Explorer wants the quotes around the path only.
            let _ = util::hidden("explorer.exe").raw_arg(format!("/select,\"{p}\"")).spawn();
        }
    } else if cfg!(target_os = "macos") {
        let _ = util::hidden("open").args(["-R", p]).spawn();
    } else if let Some(dir) = std::path::Path::new(p).parent() {
        open_path(&dir.to_string_lossy());
    }
}

/// VeraCrypt itself is not used any more.
pub fn veracrypt() -> Result<()> {
    out!("espcrypt opens and makes VeraCrypt vaults by itself; there is nothing to install");
    Ok(())
}

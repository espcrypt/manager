//! `espcrypt backup` and `espcrypt restore`.

use crate::board::ask_new_passphrase;
use crate::common::*;
use crate::link::{Link, close_vaults_of, manager};
use crate::settings::{self, app_closed, backup_folder, note_backup, raw, value};
use crate::wireless::{pick, unlocked_board};
use anyhow::{Context, Result, bail};
use espcrypt_core::backup::{self, File, Kind, Opened, Part};
use espcrypt_core::board::{Device, Status};
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::View;
use espcrypt_core::util::{base, size_text};
use espcrypt_core::{quick_unlock, time, util, vault};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    match sub(a, "daily server get") {
        ("daily", _) => return daily_command(bs),
        ("server", rest) => return server(rest, bs),
        ("get", rest) => return get(rest, bs),
        _ => {}
    }
    let b = pick(bs, "")?;
    // Only unlocked does the backup hold the passkeys and codes too.
    if b.st().passkey || b.st().totp {
        ensure_unlocked(&b)?;
    }
    let (path, note) = save(&b, &typed_path(or(arg(a, 0), ".")))?;
    note_backup(&b);
    out!("Saved {path}{note}");
    Ok(())
}

/// Writes a backup to a folder or a new file, and gives where and what it
/// leaves out.
fn save(b: &Board, dest: &str) -> Result<(String, String)> {
    let m = backup::make(&b.dev)?;
    let mut path = PathBuf::from(dest);
    if path.is_dir() {
        path = Path::new(dest).join(&m.name);
        let name = m.name.trim_end_matches(".espcrypt");
        for i in 2.. {
            if !path.exists() {
                break;
            }
            path = Path::new(dest).join(format!("{name}-{i}.espcrypt"));
        }
    } else if path.exists() {
        bail!("{dest} already exists");
    }
    let path = path.to_string_lossy().into_owned();
    write_private(&path, &m.data)?;
    Ok((path, m.note))
}

// ---- Putting one back ----

struct Held {
    file: File,
    sealed: Vec<u8>,
    opened: Opened,
    pass: Zeroizing<String>,
}

fn open(path: &str) -> Result<Held> {
    if path.is_empty() {
        bail!("name the backup file");
    }
    let (file, sealed) = backup::parse(&read_file(path)?)?;
    let pass = secret_or(&format!("Passphrase of the backup (in use on {}): ", file.created), "ESPCRYPT_BACKUP_PASSPHRASE")?;
    let opened = backup::decrypt(file.clone(), &sealed, &pass)?;
    Ok(Held { file, sealed, opened, pass })
}

pub fn kind(k: Kind) -> &'static str {
    match k {
        Kind::Keyfile => "keyfile",
        Kind::Ssh => "ssh",
        Kind::Slot => "slot",
        Kind::Key => "key",
        Kind::Server => "server",
        Kind::Files => "files",
        Kind::Other => "other",
    }
}

pub fn show(a: &[String]) -> Result<()> {
    let o = open(arg(a, 0))?;
    out!("{} {}, made {}", o.file.chip, o.file.device_id, o.file.created);
    let mut rows: Vec<String> = o.opened.list().iter().map(|e| format!("{}\t{}\t{}\t{}", e.index + 1, e.label, kind(e.kind), e.bytes)).collect();
    if !o.file.passkeys.is_empty() {
        rows.push("-\tPasskeys\tpasskeys\t-".into());
    }
    if !o.file.slots.is_empty() {
        rows.push(format!("-\t{} codes and passwords\tcodes\t-", o.file.slot_count));
    }
    table("NR\tNAME\tKIND\tBYTES", &rows);
    Ok(())
}

/// Puts back what has to wait until the board is unlocked, and tells how that
/// went.
fn put_back(d: &Device, p: &Part) -> String {
    let mut notes = Vec::new();
    let mut note = |what: &str, r: Result<()>| {
        notes.push(match r {
            Ok(()) => format!("{what} restored"),
            Err(e) => format!("{what} not restored: {e:#}"),
        });
    };
    if !p.passkeys.is_empty() {
        note("passkeys", d.import_passkeys(&p.passkeys));
    }
    if !p.slots.is_empty() {
        note("codes", d.import_slots(&p.slots));
    }
    if !p.passwords.is_empty() {
        note("passwords", d.import_passwords(&p.passwords, p.password_bytes));
    }
    notes.join("; ")
}

fn prepare(ctx: &Ctx, vm: &vault::Manager, b: &Board) -> Result<Status> {
    let st = b.dev.status()?;
    if !st.storage_ready {
        b.dev.initialize_storage()?;
    }
    close_vaults_of(ctx, vm, b)?;
    Ok(st)
}

/// Replaces everything on a board with a whole backup.
fn restore_all(ctx: &Ctx, vm: &vault::Manager, b: &Board, o: &Held) -> Result<()> {
    let st = prepare(ctx, vm, b)?;
    let f = &o.file;
    b.dev.import_container(&o.sealed, f.rev)?;
    let open = b.dev.status().is_ok_and(|s| s.unlocked);
    b.change(|s| s.unlocked = open);
    let mut msg = if open {
        "Backup restored and still unlocked: it uses the same passphrase.".to_string()
    } else {
        quick_unlock::forget(&st.device_id);
        "Backup restored. Unlock the board with the passphrase that was in use when the backup was made.".into()
    };
    let mut rest = Part::default();
    if st.passkey {
        rest.passkeys.clone_from(&f.passkeys);
    } else if !f.passkeys.is_empty() {
        msg += " The passkeys need espcrypt or espcrypt CYD on this board.";
    }
    if st.password_store {
        (rest.passwords, rest.password_bytes) = (f.passwords.clone(), f.password_bytes);
    } else if !f.passwords.is_empty() {
        msg += " The passwords need newer firmware on this board.";
    }
    if st.totp {
        rest.slots.clone_from(&f.slots);
    } else if !f.slots.is_empty() {
        msg += &format!(" The {} codes are not restored: they need espcrypt on an ESP32-S3.", f.slot_count);
    }
    out!("{msg}");
    if [&rest.passkeys, &rest.slots, &rest.passwords].iter().any(|p| !p.is_empty()) {
        let pass = if o.pass.is_empty() { backup::NO_PASSPHRASE } else { &o.pass };
        b.dev.unlock(pass).context("the passkeys and codes are not restored yet")?;
        out!("{}", put_back(&b.dev, &rest));
    }
    Ok(())
}

/// Puts the chosen entries on a board, sealed with its own passphrase.
fn restore_some(ctx: &Ctx, vm: &vault::Manager, b: &Board, o: &Held, picked: &[usize], (passkeys, slots): (bool, bool), pass: &str) -> Result<String> {
    let st = b.dev.status()?;
    let part = backup::build(&o.opened, &b.dev, &st, &b.label(), picked, passkeys, slots, pass)?;
    prepare(ctx, vm, b)?;
    b.dev.import_container(&part.blob, part.rev)?;
    let msg = format!("Restored {} of {} entries.", picked.len(), o.opened.list().len());
    if b.dev.unlock(if st.no_passphrase { backup::NO_PASSPHRASE } else { pass }).is_err() {
        return Ok(msg + " Unlock the board with its passphrase to use them.");
    }
    b.change(|s| s.unlocked = true);
    let more = put_back(&b.dev, &part);
    let more = if more.is_empty() { more } else { format!(" {more}.") };
    Ok(format!("{msg} The board keeps its own passphrase and is unlocked.{more}"))
}

pub fn restore(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "only", "no-passkeys no-codes")?;
    let o = open(f.arg(0))?;
    let b = pick(bs, "")?;
    let (ctx, vm) = (Ctx::new(), manager(std::slice::from_ref(&b)));
    let warn = format!("Everything on {} is replaced by the backup of {} {} from {}.", b.label(), o.file.chip, short(&o.file.device_id), o.file.created);
    if f.is_empty() {
        sure_on(Some(&b), &format!("{warn} Afterwards it opens with the passphrase of the backup."))?;
        return restore_all(&ctx, &vm, &b, &o);
    }
    let entries = o.opened.list();
    let picked: Vec<usize> = if f.has("only") {
        let one = |n: &str| find_named(&entries, n.trim(), "entry", |e| e.label.clone(), |e| e.index as i64 + 1).map(|e| e.index);
        f.val("only").split(',').map(one).collect::<Result<_>>()?
    } else {
        entries.iter().map(|e| e.index).collect()
    };
    sure_on(Some(&b), &format!("{warn} {} of {} entries are put back; the board keeps its own passphrase.", picked.len(), entries.len()))?;
    let st = b.st();
    let target = match () {
        () if st.no_passphrase => Zeroizing::default(),
        () if st.initialized => passphrase(&format!("Passphrase of {}: ", b.label()))?,
        () => ask_new_passphrase()?,
    };
    let more = (!f.has("no-passkeys") && !o.file.passkeys.is_empty(), !f.has("no-codes") && !o.file.slots.is_empty());
    out!("{}", restore_some(&ctx, &vm, &b, &o, &picked, more, &target)?);
    Ok(())
}

// ---- Every day ----

fn daily_command(bs: &Boards) -> Result<()> {
    let b = unlocked_board(bs, "")?;
    out!("Saved {}", daily(&b)?);
    Ok(())
}

fn daily(b: &Board) -> Result<String> {
    let all = raw();
    let (folder, keep) = backup_folder(&all);
    let (path, note) = backup::daily(&b.dev, &b.id(), &folder, keep)?;
    note_backup(b);
    let id: String = value(&all, "backupServer");
    let shown = path.display();
    if id.is_empty() {
        return Ok(format!("{shown}{note}"));
    }
    let name: String = value(&all, "backupServerName");
    send(b, &id, &path, keep).with_context(|| format!("the backup is saved in {shown}, but not on {name}"))?;
    Ok(format!("{shown}{note}, and on {name}"))
}

fn send(b: &Board, id: &str, path: &Path, keep: usize) -> Result<()> {
    if b.st().no_passphrase {
        bail!("this board has no passphrase, so anybody on the server could open its backup");
    }
    let made = util::unix(std::fs::metadata(path)?.modified()?);
    let data = std::fs::read(path)?;
    let l = one(b);
    l.servers.save_backup(&Ctx::new().within(Duration::from_secs(120)), id, base(&path.to_string_lossy()), &data, made, keep)
}

// ---- On a server ----

fn one(b: &Board) -> std::sync::Arc<Link> {
    Link::new(&[Board::new(b.port.clone(), b.dev.clone(), b.st())])
}

/// The server that gets the daily backups, or the one named.
fn server_of(l: &Link, name: &str) -> Result<View> {
    let own: String = value(&raw(), "backupServer");
    l.find(or(name, &own))
}

fn server(a: &[String], bs: &Boards) -> Result<()> {
    let name = arg(a, 0);
    if !name.is_empty() {
        app_closed()?;
    }
    if same(name, "off") {
        settings::set("backupServer", "")?;
        out!("Daily backups stay on this computer");
        return Ok(());
    }
    let b = unlocked_board(bs, "")?;
    let l = one(&b);
    let s = server_of(&l, name)?;
    if !name.is_empty() {
        settings::set("backupServer", s.id.as_str())?;
        settings::set("backupServerName", s.name.as_str())?;
        out!("Daily backups go to {} too", s.name);
    }
    let list = l.servers.backups(&Ctx::new(), &s.id)?;
    if list.is_empty() {
        out!("No backups on {} yet", s.name);
        return Ok(());
    }
    let rows: Vec<String> = list.iter().map(|f| format!("{}\t{}\t{}", f.name, size_text(f.size), time::minute(f.modified))).collect();
    table("BACKUP\tSIZE\tMADE", &rows);
    Ok(())
}

/// Brings a backup from the server to this computer.
fn get(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "server", "")?;
    let b = unlocked_board(bs, "")?;
    let l = one(&b);
    let s = server_of(&l, f.val("server"))?;
    let list = l.servers.backups(&Ctx::new(), &s.id)?;
    let want = match f.arg(0) {
        _ if list.is_empty() => bail!("no backups on {} yet", s.name),
        "" | "latest" => &list[0],
        name => list.iter().find(|x| x.name == name).with_context(|| format!("no backup {name:?} on {} (espcrypt backup server lists them)", s.name))?,
    };
    let data = l.servers.read_backup(&Ctx::new(), &s.id, &want.path)?;
    let mut to = PathBuf::from(typed_path(or(f.arg(1), ".")));
    if to.is_dir() {
        to = to.join(&want.name);
    }
    let to = to.to_string_lossy();
    if Path::new(&*to).exists() {
        bail!("{to} exists already");
    }
    write_private(&to, &data)?;
    out!("Saved {to}");
    Ok(())
}

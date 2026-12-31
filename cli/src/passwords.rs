//! The logins on a board: names, passwords, 2FA codes and notes.

use crate::common::*;
use crate::wireless::unlocked_board;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::passwords::{self, Account, Field, Passwords, Totp, View, Would, check, import, leaks};
use espcrypt_core::proc::Ctx;
use espcrypt_core::{time, util::unix_now};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const USAGE: &str = include_str!("help/passwords.txt");

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list show copy add edit delete import check generate");
    let switches = "secrets generate no-password code new-password remove-code all no-passwords no-codes leaked copy";
    let f = parse_flags(rest, "username email url folder notes length field name", switches)?;
    let b = unlocked_board(bs, "")?;
    if cmd == "generate" {
        return generate(&b, &f);
    }
    let st = b.st();
    if !st.password_store {
        bail!("firmware {} keeps no logins yet (espcrypt update)", st.version);
    }
    let mut db = passwords::load(&b.dev)?;
    let mut name = f.args.join(" ");
    match cmd {
        "" | "list" => return list(&db, &name),
        "check" => return check_all(&db, f.has("leaked")),
        "import" => return import_file(&b, &mut db, &f),
        "add" => {
            if name.trim().is_empty() {
                bail!("{}", USAGE.trim_end());
            }
            let acc = fill(&b, Account { title: name, ..Default::default() }, &f)?;
            return save(&b, &mut db, acc);
        }
        _ => {}
    }
    let mut field = String::new();
    if let ("copy", [first @ .., last]) = (cmd, &f.args[..])
        && !first.is_empty()
        && ["password", "username", "email", "code"].contains(&last.to_lowercase().as_str())
    {
        (field, name) = (last.to_lowercase(), first.join(" "));
    }
    let acc = find_named(&db.accounts, &name, "login", |a| a.title.clone(), |a| a.id)?;
    match cmd {
        "show" => out!("{}", describe(&acc, f.has("secrets"))),
        "copy" => {
            if field.is_empty() {
                field = if acc.password.is_empty() && acc.totp.is_some() { "code" } else { "password" }.into();
            }
            let value = Zeroizing::new(passwords::field(&acc, &field)?);
            copy_out(&value, &format!("{}: {field}", acc.title))?;
        }
        "edit" => {
            if f.is_empty() {
                bail!("say what to change (espcrypt passwords help)");
            }
            let acc = fill(&b, acc, &f)?;
            save(&b, &mut db, acc)?;
        }
        _ => {
            let more = if acc.totp.is_some() { " Make sure you can still sign in to this account another way." } else { "" };
            sure_on(Some(&b), &format!("{} is erased from {}.{more}", acc.title, b.label()))?;
            db.delete(acc.id)?;
            passwords::save(&mut db, &b.dev)?;
            out!("{} deleted", acc.title);
        }
    }
    Ok(())
}

fn save(b: &Board, db: &mut Passwords, acc: Account) -> Result<()> {
    let title = acc.title.clone();
    passwords::put(db, acc)?;
    passwords::save(db, &b.dev)?;
    out!("{title} saved");
    Ok(())
}

fn list(db: &Passwords, search: &str) -> Result<()> {
    let low = search.to_lowercase();
    let fits = |v: &View| format!("{} {} {} {} {}", v.title, v.username, v.email, v.folder, v.urls.join(" ")).to_lowercase().contains(&low);
    let row = |v: View| {
        let code = if v.has_totp { format!("{} ({} s)", v.code, v.remaining) } else { "-".into() };
        let user = or(&v.username, or(&v.email, "-"));
        format!("{}\t{}\t{user}\t{}\t{code}\t{}", v.id, v.title, if v.has_password { "yes" } else { "-" }, or(&v.folder, "-"))
    };
    let rows: Vec<String> = passwords::list(db, unix_now()).into_iter().filter(fits).map(row).collect();
    if rows.is_empty() {
        if !search.is_empty() {
            bail!("no login has that in it");
        }
        out!("No logins yet (espcrypt passwords add <name>, or import <file>).");
        return Ok(());
    }
    table("ID\tNAME\tUSER\tPASSWORD\t2FA CODE\tFOLDER", &rows);
    Ok(())
}

/// A login with a line for everything in it; the secrets only when asked for.
pub fn describe(acc: &Account, secrets: bool) -> String {
    let mut lines = Vec::new();
    let mut add = |name: &str, value: &str| {
        if !value.is_empty() {
            lines.push(format!("{name:<10} {value}"));
        }
    };
    let hide = |s: &str| if s.is_empty() || secrets { s.to_string() } else { format!("({} characters)", s.chars().count()) };
    add("Name", &acc.title);
    add("Username", &acc.username);
    add("Email", &acc.email);
    add("Password", &hide(&acc.password));
    if let Some(t) = &acc.totp {
        let (code, left) = passwords::code(t, unix_now()).unwrap_or_default();
        add("2FA code", &format!("{code} ({left} s)"));
        if secrets {
            add("2FA key", &t.secret);
        }
    }
    add("Websites", &acc.urls.join(", "));
    add("Folder", &acc.folder);
    acc.fields.iter().for_each(|x| add(&x.name, &hide(&x.value)));
    if acc.updated > 0 {
        add("Changed", &time::date(acc.updated));
    }
    add("Notes", &hide(&acc.notes));
    lines.join("\n")
}

/// Changes what the flags say, and asks for the secrets.
fn fill(b: &Board, mut acc: Account, f: &Flags) -> Result<Account> {
    for (name, to) in [("name", &mut acc.title), ("username", &mut acc.username), ("email", &mut acc.email), ("folder", &mut acc.folder), ("notes", &mut acc.notes)] {
        if f.has(name) {
            *to = f.val(name).into();
        }
    }
    if f.has("url") {
        acc.urls = f.val("url").split(',').map(str::trim).filter(|u| !u.is_empty()).map(String::from).collect();
    }
    if f.has("field") {
        let Some((name, value)) = f.val("field").split_once('=').filter(|(n, _)| !n.trim().is_empty()) else {
            bail!("--field is name=value");
        };
        acc.fields.retain(|x| !same(&x.name, name));
        if !value.is_empty() {
            acc.fields.push(Field { name: name.into(), value: value.into() });
        }
    }
    if f.has("generate") {
        acc.password = new_password(b, f.number("length", 24)?)?;
    } else if f.has("no-password") {
        acc.password.clear();
    } else if f.has("new-password") || acc.id == 0 {
        acc.password = new_secret("Password: ", "")?.to_string();
    }
    if f.has("remove-code") {
        acc.totp = None;
    }
    if f.has("code") {
        acc.totp = Some(parse_code(&*secret("2FA key (Base32) or otpauth link: ")?)?);
    }
    Ok(acc)
}

pub fn parse_code(key: &str) -> Result<Totp> {
    let t = import::only_totp(key.trim()).filter(|t| passwords::code(t, unix_now()).is_some_and(|c| !c.0.is_empty()));
    t.ok_or_else(|| anyhow!("this is not a 2FA key: it has the letters A to Z and the digits 2 to 7, or starts with otpauth://"))
}

pub fn new_password(b: &Board, length: i64) -> Result<String> {
    if !(8..=64).contains(&length) {
        bail!("a password has 8 to 64 characters");
    }
    passwords::generate(|n| b.dev.new_keyfile_bytes(n), length as usize)
}

fn generate(b: &Board, f: &Flags) -> Result<()> {
    let length = f.args.first().map_or(Ok(24), |s| s.parse()).map_err(|_| anyhow!("the length is a number"))?;
    let pw = Zeroizing::new(new_password(b, length)?);
    if f.has("copy") {
        return copy_out(&pw, "Password");
    }
    out!("{}", *pw);
    Ok(())
}

fn import_file(b: &Board, db: &mut Passwords, f: &Flags) -> Result<()> {
    let Some((file, names)) = f.args.split_first() else { bail!("usage: espcrypt passwords import <file> [name ...|--all]") };
    let found = import::parse(&Zeroizing::new(read_file(file)?))?;
    let rows = passwords::preview(db, &found);
    found.skipped.iter().for_each(|s| say!("skipped {s}"));
    let mut picked: Vec<usize> = if f.has("all") { rows.iter().map(|r| r.index).collect() } else { vec![] };
    for name in names {
        let before = picked.len();
        picked.extend(rows.iter().filter(|r| same(&r.title, name)).map(|r| r.index));
        if picked.len() == before {
            bail!("no login {name:?} in this file");
        }
    }
    if picked.is_empty() {
        let row = |r: &passwords::Row| {
            let note = match r.status {
                Would::New => "new",
                Would::Adds => "adds to a login that is there",
                Would::Same => "is there already",
            };
            format!("{}\t{}\t{note}", r.title, or(&r.username, or(&r.email, "-")))
        };
        table("NAME\tUSER\tON THE BOARD", &rows.iter().map(row).collect::<Vec<_>>());
        out!("{} found ({}). Name the ones to add, or use --all.", rows.len(), found.format);
        return Ok(());
    }
    let sum = passwords::import(db, &found, &picked, !f.has("no-passwords"), !f.has("no-codes"));
    if sum.added + sum.merged > 0 {
        passwords::save(db, &b.dev)?;
    }
    out!("{} added, {} completed, {} were there already; {} logins on the board", sum.added, sum.merged, sum.duplicate, sum.left);
    Ok(())
}

// ---- What is wrong with them ----

fn check_all(db: &Passwords, leaked: bool) -> Result<()> {
    let mut counts = HashMap::new();
    if leaked {
        let tell = |done: usize, total: usize| report("Comparing with the list of leaked passwords", done as i64, total as i64);
        let found = leaks::leaks(&Ctx::new(), &db.accounts, &tell);
        end_report();
        counts.extend(found?.into_iter().map(|l| (l.id, l.count)));
    }
    let all = check::check(&db.accounts, unix_now());
    let mut rows = Vec::new();
    for r in &all {
        let n = counts.get(&r.id).copied().unwrap_or(0);
        let mut why = Vec::new();
        if n > 0 {
            why.push(format!("leaked: seen {n} times in stolen lists"));
        }
        why.extend(r.weak.map(|w| format!("weak: {w}")));
        if !r.same.is_empty() {
            why.push(format!("same password as {}", r.same.join(", ")));
        }
        if r.old {
            why.push(format!("not changed since {}", time::date(r.updated)));
        }
        let worst = [n > 0, r.weak.is_some(), !r.same.is_empty()].iter().position(|x| *x).unwrap_or(3);
        if !why.is_empty() {
            rows.push((worst, format!("{}\t{}\t{}\t{}", r.id, r.title, or(&r.username, "-"), why.join(" · "))));
        }
    }
    if rows.is_empty() {
        out!("{} passwords checked, nothing wrong with them", all.len());
    } else {
        rows.sort_by_key(|r| r.0);
        table("ID\tNAME\tUSER\tWHAT IS WRONG", &rows.iter().map(|r| r.1.clone()).collect::<Vec<_>>());
        out!("{} of {} passwords need attention", rows.len(), all.len());
    }
    if !leaked {
        out!("espcrypt passwords check --leaked also looks for stolen ones.");
    }
    Ok(())
}

//! `espcrypt server`: your own Linux servers, with their files and vaults.

use crate::between;
use crate::card::open_vault;
use crate::common::*;
use crate::link::Link;
use crate::vaults;
use crate::wireless::unlocked_board;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::proc::{Ctx, find};
use espcrypt_core::server::{
    self, Address, Ask, DriveView, Fs, LOCAL, Method, Owner, Policy, RemoveOptions, SetupRequest, Speed, StepState, TransferRequest, TransferState, VaultInfo, View,
    What, WorkState, card_of,
};
use espcrypt_core::util::size_text;
use espcrypt_core::{time, vault};
use parking_lot::Mutex;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const USAGE: &str = include_str!("help/server.txt");

/// The servers of one board, which is unlocked for it.
pub fn link(bs: &Boards) -> Result<Arc<Link>> {
    Ok(Link::new(&[unlocked_board(bs, "")?]))
}

/// Ends the line of the reports before what comes of it is printed.
pub fn after<T>(r: Result<T>) -> Result<T> {
    end_report();
    r
}

pub fn shared_vault(l: &Link, ctx: &Ctx, s: &View, name: &str) -> Result<VaultInfo> {
    let all = l.servers.vaults(ctx, &s.id)?;
    all.into_iter().find(|v| v.id == name || same(&v.name, name)).ok_or_else(|| anyhow!("no shared vault {name:?} on {}", s.name))
}

pub fn file_vault(l: &Link, ctx: &Ctx, s: &View, name: &str) -> Result<DriveView> {
    let all = l.drives.list(ctx, &s.id)?;
    all.into_iter().find(|v| v.item.id == name || same(&v.item.name, name)).ok_or_else(|| anyhow!("no VeraCrypt vault {name:?} on {}", s.name))
}

pub fn owner_text(o: Option<&Owner>) -> String {
    match o {
        None => "free".into(),
        // Left behind by this computer, so nothing uses it.
        Some(o) if o.here => "free".into(),
        Some(o) if o.mine => "in use here".into(),
        Some(o) if o.silent() => format!("in use on {} (silent)", o.pc),
        Some(o) => format!("in use on {}", o.pc),
    }
}

fn address(text: &str) -> Result<(String, Address)> {
    let mut a = Address::new(text, 0);
    let user = a.clean()?;
    Ok((user, a))
}

/// Asks what is needed to sign in to a server that espcrypt does not know yet:
/// is it the right one, and the password or key file.
pub fn sign_in_once(ctx: &Ctx, to: &str, f: &Flags) -> Result<SetupRequest> {
    let (user, at) = address(to)?;
    let mut r = SetupRequest { name: f.val("name").into(), host: at.host, port: at.port, user, folder: f.val("folder").into(), ..Default::default() };
    if f.has("outside") {
        let (_, a) = address(f.val("outside"))?;
        (r.outside, r.outside_port) = (a.host, a.port);
    }
    if f.has("key") {
        (r.method, r.key_path) = (Method::KeyFile, whole_path(f.val("key")));
    }
    server::clean_request(&mut r)?;
    let (key, note) = server::probe(ctx, &r)?;
    r.host_key = key;
    if !note.is_empty() {
        say!("{note}");
    }
    let print = server::fingerprint(&r.host_key);
    let want = f.val("fingerprint");
    if !want.is_empty() {
        if want != print {
            bail!("the server has host key {print}, not {want}; it may be another computer");
        }
    } else if !interactive() {
        bail!("the server has host key {print}; check it and add --fingerprint {print}");
    } else {
        say!("{} has host key\n  {print}\nOn the server itself this shows it: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", r.host);
        if !yes("Is this your server? [y/N] ") {
            bail!("cancelled");
        }
    }
    if r.method == Method::Password {
        r.password = secret_or(&format!("Password of {} on {} (used once, never stored): ", r.user, r.host), "ESPCRYPT_SERVER_PASSWORD")?;
    }
    Ok(r)
}

fn show_speed(s: &Speed) {
    out!("Files  {:4.0} MB/s up, {:4.0} MB/s down", s.upload, s.download);
    out!("Disk   {:4.0} MB/s write, {:4.0} MB/s read, {:.1} ms", s.disk_write, s.disk_read, s.latency);
}

const SUDO: &str = "ESPCRYPT_SERVER_SUDO";

fn add(l: &Link, ctx: &Ctx, to: &str, f: &Flags) -> Result<()> {
    let r = sign_in_once(ctx, to, f)?;
    let (name, user) = (r.name.clone(), r.user.clone());
    let again = SetupRequest { folder: r.folder.clone(), method: r.method, key_path: r.key_path.clone(), ..Default::default() };
    let shown = Mutex::new(Vec::new());
    let setup = l.servers.new_setup(r, move |st| {
        let mut shown = shown.lock();
        shown.resize(st.steps.len(), StepState::Waiting);
        for (s, had) in st.steps.iter().zip(shown.iter_mut()) {
            if *had == s.state {
                continue;
            }
            *had = s.state;
            match s.state {
                StepState::Done if s.detail.is_empty() => out!("  ok      {}", s.title),
                StepState::Done => out!("  ok      {}: {}", s.title, s.detail),
                StepState::Failed => out!("  failed  {}: {}", s.title, s.error),
                _ => {}
            }
        }
    })?;
    let mut sudo_given = false;
    let mut go = || -> Result<()> {
        let mut done = setup.run(ctx);
        while let Err(e) = done {
            let need = setup.state().steps.into_iter().find(|s| s.state == StepState::Failed).and_then(|s| s.need);
            let ready = need == Some(Ask::Sudo) && !sudo_given && std::env::var_os(SUDO).is_some();
            if !interactive() && !ready {
                return Err(e);
            }
            let mut r = again.clone();
            match need {
                Some(Ask::Password) => r.password = secret(&format!("Password of {user}: "))?,
                Some(Ask::Passphrase) => r.key_passphrase = secret("Passphrase of the key: ")?,
                Some(Ask::Sudo) => {
                    let ask = "Password for sudo on the server: ";
                    r.sudo_password = if ready { secret_or(ask, SUDO)? } else { secret(ask)? };
                    sudo_given = true;
                }
                _ if yes("Try this step again? [y/N] ") => {}
                _ => return Err(e),
            }
            done = setup.retry(ctx, &r);
        }
        Ok(())
    };
    let done = go();
    let st = setup.state();
    setup.close(&Ctx::new().within(Duration::from_secs(20)));
    done?;
    if let Some(s) = &st.speed {
        show_speed(s);
    }
    let name = l.servers.records.get(&st.server_id).map_or(name, |r| r.name.clone());
    out!("{name} is ready. Its address and key are on your espvault, so it is there on every computer you use it on.");
    Ok(())
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest_) = sub(a, "list add test rename address remove ls get put mkdir mv rm edit vaults vault mirrors sync");
    let values = "name key folder fingerprint outside vault to password keyfile size encryption hash filesystem pim use";
    let switches = format!("full keep-key keep-files replace keep-both skip keep take-over force {}", between::SWITCHES);
    let f = parse_flags(rest_, values, &switches)?;
    if cmd.is_empty() {
        print(USAGE);
        return Ok(());
    }
    let ctx = &Ctx::new();
    let l = link(bs)?;
    match cmd {
        "list" => return list(&l),
        "add" if f.args.len() != 1 => bail!("usage: espcrypt server add user@address[:port]"),
        "add" => return add(&l, ctx, f.arg(0), &f),
        "vault" => return vault_command(&l, ctx, &f),
        "mirrors" => return between::mirrors(&l, ctx),
        "sync" => return between::sync(&l, ctx, &f.args.join(" "), &f),
        _ => {}
    }
    let s = l.find(f.arg(0))?;
    let args = rest(&f.args, 1);
    match cmd {
        "test" => {
            let (v, done) = l.servers.check(ctx, &s.id);
            done?;
            let h = v.unwrap_or_default().health;
            let c = l.servers.contents(ctx, &s.id)?;
            out!("{} answers. {} of {} free.", s.name, size_text(h.free), size_text(h.total));
            out!("{} machine(s), {} shared vault(s), {} VeraCrypt vault(s)", c.machines, c.vaults, c.containers);
            show_speed(&after(l.servers.measure(ctx, &s.id, &|text| report(text, 0, 0)))?);
        }
        "rename" => {
            let name = args.join(" ");
            if name.trim().is_empty() {
                bail!("usage: espcrypt server rename <server> <name>");
            }
            l.servers.rename(&s.id, name.trim())?;
            out!("{} is called {} now", s.name, name.trim());
        }
        "address" => {
            if args.len() > 1 || args.is_empty() && !f.has("outside") {
                bail!("usage: espcrypt server address <server> [<host[:port]>] [--outside <host[:port]>|none]");
            }
            let at = if args.is_empty() { Address::new(&s.host, s.port) } else { address(&args[0])?.1 };
            let outside = match f.val("outside") {
                "" => Address::new(&s.outside, s.outside_port),
                "none" => Address::default(),
                to => address(to)?.1,
            };
            let note = l.servers.set_addresses(ctx, &s.id, &at, &outside)?;
            if !note.is_empty() {
                say!("{note}");
            }
            out!("{} is at {at}{}", s.name, if outside.host.is_empty() { String::new() } else { format!(", and at {outside} from outside") });
        }
        "remove" => {
            let data = !f.has("keep-files");
            let name = &s.name;
            let what = if data {
                format!("{name} is taken off your espvault, and every vault and machine espcrypt keeps on it is deleted. This cannot be undone.")
            } else {
                format!("{name} is taken off your espvault; the vaults and machines on it stay.")
            };
            sure_on(None, &what)?;
            l.servers.remove(ctx, &s.id, RemoveOptions { server_key: !f.has("keep-key"), board_key: true, data })?;
            out!("{name} is removed");
        }
        "vaults" => return list_vaults(&l, ctx, &s),
        _ => return files(&l, ctx, cmd, &s, args, &f),
    }
    Ok(())
}

pub fn print(text: &str) {
    out!("{}", text.trim_end());
}

fn list(l: &Link) -> Result<()> {
    let all = l.servers.list()?;
    if all.is_empty() {
        out!("No servers yet (espcrypt server add user@address)");
        return Ok(());
    }
    let row = |s: &View| {
        let outside = Address::new(&s.outside, s.outside_port).to_string();
        format!("{}\t{}@{}\t{}\t{}\t{}\t{}", s.name, s.user, s.host, s.port, or(&outside, "-"), s.folder, s.fingerprint)
    };
    table("SERVER\tADDRESS\tPORT\tFROM OUTSIDE\tFOLDER\tHOST KEY", &all.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

// ---- Files ----

/// Somewhere with files.
pub struct Place {
    pub place: String,
    pub fs: Arc<dyn Fs>,
    /// Where a path without a / starts.
    pub home: String,
    pub name: String,
}

/// On the server, or in one of its shared vaults.
fn place(l: &Link, ctx: &Ctx, s: &View, f: &Flags) -> Result<Place> {
    let (place, home) = if f.has("vault") {
        let v = shared_vault(l, ctx, s, f.val("vault"))?;
        (l.servers.open_vault(ctx, &s.id, &v.id)?.place, "/".to_string())
    } else {
        (server::files_place(&s.id), l.servers.files(&s.id)?.home(ctx)?)
    };
    let fs = l.servers.place(&place)?;
    Ok(Place { place, fs, home, name: s.name.clone() })
}

fn remote_path(home: &str, p: &str) -> String {
    match p.strip_prefix("~/").unwrap_or(p) {
        "" | "~" => home.into(),
        p if p.starts_with('/') => p.into(),
        p => format!("{}/{p}", home.trim_end_matches('/')),
    }
}

fn transfer(l: &Link, mut r: TransferRequest, f: &Flags) -> Result<()> {
    let stop = on_interrupt();
    r.policy = match () {
        () if f.has("replace") => Policy::Replace,
        () if f.has("skip") => Policy::Skip,
        () => Policy::Keep,
    };
    if !["replace", "skip", "keep-both"].iter().any(|n| f.has(n)) {
        let have = l.servers.conflicts(&stop.ctx, &r)?;
        if !have.is_empty() {
            bail!("{} exists already; add --replace, --keep-both or --skip", have.join(", "));
        }
    }
    let copy = r.kind == What::Copy;
    let t = l.servers.start_transfer(r)?;
    let t = after(l.servers.wait_transfer(&stop.ctx, &t.id)).map_err(|e| if stop.ctx.cancelled() { anyhow!("stopped") } else { e })?;
    if t.state != TransferState::Done {
        bail!("{}", t.errors.join("\n"));
    }
    let speed = if copy && t.speed > 0.0 { format!(", {:.1} MB/s", t.speed / 1e6) } else { String::new() };
    let skipped = if t.skipped > 0 { format!(", {} skipped", t.skipped) } else { String::new() };
    out!("{} file(s) done{speed}{skipped}", t.files_done);
    Ok(())
}

fn files(l: &Link, ctx: &Ctx, cmd: &str, s: &View, args: &[String], f: &Flags) -> Result<()> {
    if cmd != "ls" && args.is_empty() {
        bail!("name a file or folder (espcrypt server for the commands)");
    }
    files_in(l, ctx, cmd, place(l, ctx, s, f)?, args, f)
}

/// Does a command for files; ls can do without a path.
pub fn files_in(l: &Link, ctx: &Ctx, cmd: &str, at: Place, args: &[String], f: &Flags) -> Result<()> {
    let Place { place, fs, home, name } = at;
    let there = |p: &String| remote_path(&home, p);
    let on_server = || args.iter().map(there).collect::<Vec<_>>();
    match cmd {
        "ls" => {
            for e in fs.list(ctx, &remote_path(&home, arg(args, 0)))? {
                let (size, slash) = if e.dir { (String::new(), "/") } else { (size_text(e.size), "") };
                out!("{size:>10}  {}  {}{slash}", time::minute(e.modified), e.name);
            }
        }
        "get" => {
            let dir = if f.has("vault") && card_of(&place).is_some() { open_vault(l, f.val("vault"))? } else { whole_path(f.get("to", ".")) };
            std::fs::create_dir_all(&dir)?;
            let kind = if f.has("move") { What::Move } else { What::Copy };
            return transfer(l, TransferRequest { kind, from: place, paths: on_server(), to: LOCAL.into(), dir, ..Default::default() }, f);
        }
        "put" => {
            let paths: Vec<String> = args.iter().map(|p| whole_path(p)).collect();
            if let Some(p) = paths.iter().find(|p| !std::path::Path::new(p).exists()) {
                bail!("file not found: {p}");
            }
            let dir = remote_path(&home, f.val("to"));
            return transfer(l, TransferRequest { from: LOCAL.into(), paths, to: place, dir, ..Default::default() }, f);
        }
        "mkdir" => fs.mkdir(ctx, &there(&args[0]))?,
        "mv" => {
            let [from, to] = args else { bail!("mv needs a path and the new path") };
            fs.rename(ctx, &there(from), &there(to), f.has("replace"))?;
        }
        "edit" => return edit(l, ctx, &place, &there(&args[0])),
        _ => {
            sure_on(None, &format!("{} is deleted from {}. This cannot be undone.", args.join(", "), name))?;
            return transfer(l, TransferRequest { kind: What::Delete, from: place, paths: on_server(), ..Default::default() }, f);
        }
    }
    Ok(())
}

/// $VISUAL or $EDITOR, which can have arguments too.
fn editor() -> Option<Command> {
    let line = ["VISUAL", "EDITOR"].into_iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))?;
    if find(&line).is_some() || std::path::Path::new(&line).exists() {
        return Some(Command::new(line));
    }
    let mut words = line.split_whitespace();
    let mut c = Command::new(words.next()?);
    c.args(words);
    Some(c)
}

/// Opens a file of a server in the editor of the terminal, or else in the
/// program this computer uses for it. Every save goes back to the server.
fn edit(l: &Link, ctx: &Ctx, place: &str, path: &str) -> Result<()> {
    let text = format!("Opening {path}");
    let f = after(l.servers.open_for_edit(ctx, place, path, &|n, all| report(&text, n >> 10, all >> 10)))?;
    l.on_work(|f| {
        if matches!(f.state, WorkState::Conflict | WorkState::Failed | WorkState::Waiting) {
            say!("{}: {}", f.name, f.message);
        }
    });
    match editor().filter(|_| interactive()) {
        Some(mut c) => {
            if let Err(e) = c.arg(&f.local).status() {
                say!("{}: {e}", c.get_program().to_string_lossy());
            }
        }
        None => {
            open_path(&f.local);
            out!("Open at {}", f.local);
            out!("Every save goes back to the server. Close the file, then press Ctrl+C here.");
            let stop = on_interrupt();
            while stop.ctx.sleep(Duration::from_secs(3600)) {}
        }
    }
    l.servers.close_file(ctx, &f.id, false).map_err(|e| anyhow!("{e:#} (your copy stays at {})", f.local))?;
    out!("{} is saved on the server", f.name);
    Ok(())
}

// ---- Vaults ----

fn list_vaults(l: &Link, ctx: &Ctx, s: &View) -> Result<()> {
    let more = |e: &str| if e.is_empty() { String::new() } else { format!(" ({e})") };
    let shared = l.servers.vaults(ctx, &s.id)?;
    let mut rows: Vec<String> = shared.iter().map(|v| format!("{}\tshared\t\tany number of computers at once{}", v.name, more(&v.error))).collect();
    for v in l.drives.list(ctx, &s.id)? {
        let state = if v.mounted { format!("open at {}", v.mount_point) } else { owner_text(v.item.owner.as_ref()) };
        rows.push(format!("{}\tVeraCrypt\t{}\t{state}{}", v.item.name, size_text(v.item.size), more(&v.item.error)));
    }
    if rows.is_empty() {
        out!("No vaults on {} yet (espcrypt server vault new {:?} <name>)", s.name, s.name);
    } else {
        table("VAULT\tKIND\tSIZE\tSTATE", &rows);
    }
    Ok(())
}

/// What to add when another computer has something open.
fn busy_hint(e: anyhow::Error, hint: &str) -> anyhow::Error {
    if server::busy(&e).is_some() { anyhow!("{} ({hint})", server::plain(&e)) } else { e }
}

fn password_for(v: &DriveView, f: &Flags, prompt: &str) -> Result<Zeroizing<String>> {
    match f.val("password") {
        "" if v.has_password => vaults::password(&format!("{prompt} of {}: ", v.item.name)),
        p => Ok(Zeroizing::new(p.into())),
    }
}

fn vault_command(l: &Link, ctx: &Ctx, f: &Flags) -> Result<()> {
    let (cmd, args) = sub(&f.args, "new rename delete key open close copy move mirror fetch rekey password");
    if cmd.is_empty() {
        bail!("usage: espcrypt server vault new|rename|delete|key|open|close|copy|move|mirror|fetch|rekey|password (espcrypt server for details)");
    }
    if cmd == "move" {
        let name = args.join(" ");
        if name.is_empty() || !f.has("to") {
            bail!("usage: espcrypt server vault move <vault> --to <server> [--keep], or espcrypt server vault move <server> <vault> --to <server>");
        }
        // One of this computer, unless it says on which server it is.
        if args.len() > 1 && vaults::find(&l.vaults, &name).is_err() && let Ok(s) = l.find(&args[0]) {
            return between::across(l, ctx, cmd, &between::vault(l, ctx, &s, &args[1..].join(" "))?, f, "");
        }
        let s = l.find(f.val("to"))?;
        let v = vaults::find(&l.vaults, &name)?;
        after(l.drives.move_to_server(ctx, &v.id, &s.id, f.has("keep")))?;
        out!("{} is on {} now", v.name, s.name);
        return Ok(());
    }
    if args.len() < 2 {
        bail!("usage: espcrypt server vault {cmd} <server> <vault>");
    }
    let s = l.find(&args[0])?;
    let name = args[1..].join(" ");
    match cmd {
        "copy" | "mirror" => {
            let usage = format!("espcrypt server vault {cmd} <server> <vault>");
            between::across(l, ctx, cmd, &between::vault(l, ctx, &s, &name)?, f, &usage)?;
        }
        "new" if f.has("size") => {
            let mut r = vaults::request(&name, f)?;
            r.password = Zeroizing::new(f.val("password").into());
            if f.has("password") && r.password.is_empty() {
                r.password = new_secret("Password for the vault: ", "ESPCRYPT_VAULT_PASSWORD")?;
            }
            vaults::sure_of(&r.password, r.pim, &r.hash)?;
            after(l.drives.create(ctx, &s.id, r))?;
            out!("{name} is ready; open it with: espcrypt server vault open {:?} {name:?}", s.name);
        }
        "new" => {
            let v = l.servers.create_vault(ctx, &s.id, &name)?;
            out!("{} is ready; put files in it with: espcrypt server put {:?} <file> --vault {:?}", v.name, s.name, v.name);
        }
        "rename" => {
            let [_, old, new] = args else { bail!("usage: espcrypt server vault rename <server> <vault> <name>") };
            match shared_vault(l, ctx, &s, old) {
                Ok(v) => l.servers.rename_vault(ctx, &s.id, &v.id, new)?,
                Err(_) => l.drives.rename(ctx, &s.id, &file_vault(l, ctx, &s, old)?.item.id, new)?,
            }
            out!("Renamed to {new}");
        }
        "delete" => {
            let shared = shared_vault(l, ctx, &s, &name).ok();
            let file = if shared.is_none() { Some(file_vault(l, ctx, &s, &name)?) } else { None };
            sure_on(None, &format!("The vault {name} and everything in it is deleted from {}. This cannot be undone.", s.name))?;
            if let Some(v) = shared {
                l.servers.delete_vault(ctx, &s.id, &v.id)?;
            }
            if let Some(v) = file {
                let left = after(l.drives.delete(ctx, &s.id, &v.item.id, f.has("force")));
                let left = left.map_err(|e| busy_hint(e, "--force deletes it anyway; only do that when the other computer is off"))?;
                left.iter().for_each(|t| out!("{t}"));
            }
            out!("{name} is deleted");
        }
        "key" => {
            let v = shared_vault(l, ctx, &s, &name)?;
            let k = l.servers.vault_key(&s.id, &v.id)?;
            out!("{} is a normal gocryptfs folder.\nFolder    {}\nPassword  {}", v.name, k.folder, *k.password);
        }
        "open" => {
            let v = file_vault(l, ctx, &s, &name).map_err(|e| match shared_vault(l, ctx, &s, &name) {
                Ok(v) => anyhow!("{} is a shared vault: use espcrypt server ls|get|put with --vault, or the app", v.name),
                Err(_) => e,
            })?;
            let pw = password_for(&v, f, "Password")?;
            let open = after(l.drives.open(ctx, &s.id, &v.item.id, f.has("take-over"), &pw));
            let hint = "--take-over opens it here anyway; only do that when the other computer crashed or is off";
            let open = open.map_err(|e| busy_hint(e, hint))?;
            let close = format!("espcrypt server vault close {:?} {:?}", s.name, open.name);
            if !l.drives.any_live() {
                out!("{} is open at {}\nLock it with: {close}", open.name, open.mount_point);
                return Ok(());
            }
            out!("{} is open at {}, live on the server", open.name, open.mount_point);
            out!("Leave this running. Lock it with Ctrl-C, or from another window: {close}");
            keep_open(l, ctx, &s.id, &v.item.id, &open.name)?;
        }
        "rekey" => {
            let size = vaults::keyfile_length(f)?;
            let v = file_vault(l, ctx, &s, &name)?;
            let pw = password_for(&v, f, "Password")?;
            let left = after(l.drives.new_keyfile(ctx, &s.id, &v.item.id, &pw, size))?;
            out!("{} has a new keyfile; nothing in it changed", v.item.name);
            left.iter().for_each(|t| out!("{t}"));
        }
        "password" => {
            let v = file_vault(l, ctx, &s, &name)?;
            let old = password_for(&v, f, "Current password")?;
            let new = new_secret("New password (empty: keyfile only): ", "")?;
            vaults::sure_of(&new, 0, "")?;
            after(l.drives.change_password(ctx, &s.id, &v.item.id, &old, &new))?;
            out!("Password changed");
        }
        "close" => {
            let v = file_vault(l, ctx, &s, &name)?;
            let name = &v.item.name;
            if v.vault_id.is_empty() {
                bail!("{name} is not open on this computer");
            }
            after(l.drives.close(ctx, &s.id, &v.item.id, f.has("force")))
                .map_err(|e| if vault::in_use(&e) { anyhow!("{e:#}; --force closes it anyway, what is not saved is lost") } else { e })?;
            out!("{name} is locked");
        }
        _ => {
            let v = file_vault(l, ctx, &s, &name)?;
            let to = if f.has("to") { whole_path(f.val("to")) } else { String::new() };
            let here = after(l.drives.move_to_computer(ctx, &s.id, &v.item.id, &to, f.has("keep")))?;
            out!("{} is on this computer now: {}", here.name, here.path);
        }
    }
    Ok(())
}

/// Stays until the vault is locked: this process is its disk.
fn keep_open(l: &Link, ctx: &Ctx, server: &str, id: &str, name: &str) -> Result<()> {
    let watch = ctx.child();
    let (drives, until) = (l.drives.clone(), watch.clone());
    std::thread::spawn(move || drives.watch(&until));
    let stop = on_interrupt();
    let mut now = stop.ctx.clone();
    let done = loop {
        if !l.drives.any_live() {
            out!("{name} is locked");
            break Ok(());
        }
        if now.sleep(Duration::from_millis(500)) {
            continue;
        }
        match l.drives.close(ctx, server, id, false) {
            Err(e) if vault::in_use(&e) => {
                say!("{name} is still in use: close the files in it and press Ctrl-C again");
                now = next_interrupt();
            }
            Err(e) => break Err(e),
            Ok(()) => {
                out!("{name} is locked; everything is saved on the server");
                break Ok(());
            }
        }
    };
    watch.cancel();
    done
}

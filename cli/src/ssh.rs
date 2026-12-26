//! `espcrypt ssh`, `ssh-config` and `agent`.

use crate::common::*;
use crate::items::rename;
use crate::keys::{self, comment, read_input, read_key};
use crate::link::Link;
use crate::server::sign_in_once;
use crate::settings;
use crate::wireless::{pick, unlocked_board};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::board::SshKey;
use espcrypt_core::keys::{Alg, PublicKey};
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::AddKeyRequest;
use espcrypt_core::sign::git;
use espcrypt_core::ssh::{agent, cert, config};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;

const TYPES: &str = "--type is ed25519, p256, p384, rsa2048, rsa3072 or rsa4096";

pub fn kind(name: &str) -> Result<(Alg, i64)> {
    Ok(match name.to_lowercase().as_str() {
        "ed25519" | "ed" => (Alg::Ed25519, 0),
        "p256" | "p-256" | "ecdsa" => (Alg::P256, 0),
        "p384" | "p-384" => (Alg::P384, 0),
        "rsa" | "rsa3072" => (Alg::Rsa, 3072),
        "rsa2048" => (Alg::Rsa, 2048),
        "rsa4096" => (Alg::Rsa, 4096),
        _ => bail!(TYPES),
    })
}

fn line(k: &SshKey) -> String {
    k.public.openssh(&comment(&k.label))
}

fn find(list: &[SshKey], name: &str) -> Result<SshKey> {
    find_named(list, name, "SSH key", |k| k.label.clone(), |k| k.id)
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest_) = sub(a, "list new import add use unuse rename delete cert git-sign git-unsign git-status");
    let f = parse_flags(rest_, "type name passphrase principals days id email key fingerprint", "host")?;
    match cmd {
        "new" => return new(bs, &f.args.join(" "), "", f.val("type")),
        "git-status" => {
            let st = git::status();
            if !st.sign || st.format != "ssh" {
                out!("Git does not sign commits with a key of your espvault (espcrypt ssh git-sign <key>)");
                return Ok(());
            }
            out!("Git signs commits and tags as {}", st.email);
            socket_hint(&st);
            return Ok(());
        }
        "git-unsign" => {
            git::stop()?;
            out!("Git no longer signs commits");
            return Ok(());
        }
        _ => {}
    }
    let list = ["", "list"].contains(&cmd);
    let b = unlocked_board(bs, if list { f.arg(0) } else { "" })?;
    if cmd == "import" {
        return import(&b, &f);
    }
    if cmd == "use" || cmd == "unuse" {
        return offer(&b, f.arg(0), cmd == "use");
    }
    let all = b.dev.list_ssh_keys()?;
    if list {
        for k in &all {
            out!("{}", line(k));
            say!("  {}", k.public.name());
        }
        return Ok(());
    }
    if cmd == "add" {
        return add(&b, &all, &f);
    }
    let k = find(&all, f.arg(0))?;
    match cmd {
        "rename" => rename(&b, k.id, &f.args),
        "cert" => certify(&b, &k, &f),
        "git-sign" => {
            let have = git::status().email;
            let email = f.get("email", &have);
            if email.is_empty() {
                bail!("give the e-mail of your commits with --email");
            }
            git::setup(&line(&k), email)?;
            out!("Git now signs commits and tags with {:?} ({email})", k.label);
            socket_hint(&git::status());
            out!("Keep the agent running (espcrypt agent) while you commit.");
            Ok(())
        }
        _ => {
            if k.key.is_some() {
                out!("This key is in Keys & certificates; 'espcrypt ssh unuse' keeps it there and stops SSH use.");
            }
            sure_on(Some(&b), &format!("SSH key {} is erased from {}. It exists nowhere else: servers that only trust it no longer let you in.", k.label, b.label()))?;
            b.dev.delete_data_object(k.id)?;
            out!("SSH key {} deleted", k.label);
            Ok(())
        }
    }
}

fn socket_hint(st: &git::Status) {
    if !st.env_set {
        out!("Signing reaches the espcrypt agent through SSH_AUTH_SOCK; run once:\n  {}", st.env_line);
    }
}

pub fn new(bs: &Boards, label: &str, board: &str, want: &str) -> Result<()> {
    let label = label.trim();
    if label.is_empty() {
        bail!("usage: espcrypt ssh new <name> [--type ed25519|p256|p384|rsa2048|rsa3072|rsa4096]");
    }
    let want = if want.is_empty() { None } else { Some(kind(want)?) };
    let b = unlocked_board(bs, board)?;
    let modern = !b.st().ssh_key_types.is_empty();
    let want = want.or(modern.then_some((Alg::Ed25519, 0)));
    match want {
        Some((Alg::Rsa, bits)) => say!("Making an RSA-{bits} SSH key with the chip's RSA accelerator…"),
        Some((alg, _)) => say!("Making an {} SSH key on the board…", alg.name(0)),
        None => {}
    }
    let k = b.dev.new_ssh_key(label, want.map(|w| w.0), want.map_or(0, |w| w.1))?;
    out!("{}", line(&k));
    Ok(())
}

fn too_old(b: &Board, what: &str) -> Result<()> {
    let st = b.st();
    if st.ssh_key_types.is_empty() {
        bail!("{} runs firmware {}, which cannot {what} yet (espcrypt update)", b.label(), st.version);
    }
    Ok(())
}

fn import(b: &Board, f: &Flags) -> Result<()> {
    too_old(b, "store SSH keys from files")?;
    if f.arg(0).is_empty() {
        bail!("usage: espcrypt ssh import <file|-> [--name <name>] [--passphrase <p>]");
    }
    let (name, p) = read_key(f)?;
    if !p.private {
        bail!("that file holds only a public key; an SSH key needs its private key");
    }
    let k = b.dev.import_key(&name, &p.der)?;
    b.dev.set_key_ssh(k.id, true)?;
    say!("{} SSH key {name:?} stored on {}; delete the file if you no longer need it", k.public.name(), b.label());
    out!("{}", k.public.openssh(&comment(&k.label)));
    Ok(())
}

/// Lets the agent offer a key of Keys & certificates, or no longer.
fn offer(b: &Board, name: &str, on: bool) -> Result<()> {
    too_old(b, "use these keys for SSH")?;
    let k = keys::find(&b.dev.list_keys()?, name)?;
    if on && !k.private {
        bail!("only a key with its private key can sign in");
    }
    b.dev.set_key_ssh(k.id, on)?;
    if on {
        out!("{:?} ({}) is now an SSH key", k.label, k.public.name());
    } else {
        out!("{:?} is no longer offered for SSH (it stays in Keys & certificates)", k.label);
    }
    Ok(())
}

/// Puts a key on a server: one of espcrypt by its name, or user@host.
fn add(b: &Arc<Board>, all: &[SshKey], f: &Flags) -> Result<()> {
    let (name, to) = (f.arg(0), f.arg(1));
    if name.is_empty() || to.is_empty() {
        bail!("usage: espcrypt ssh add <key> <server | user@host[:port]> [--key <file>] [--fingerprint SHA256:...]");
    }
    let mut q = AddKeyRequest::default();
    match find(all, name) {
        Ok(k) => (q.key, q.name) = (line(&k), k.label),
        Err(e) => {
            // One of Keys & certificates; ssh offers it from now on.
            let Ok(k) = keys::find(&b.dev.list_keys()?, name) else { return Err(e) };
            if k.private && !b.st().ssh_key_types.is_empty() {
                offer(b, name, true)?;
            }
            (q.key, q.name) = (k.public.openssh(&comment(&k.label)), k.label);
        }
    }
    let ctx = Ctx::new();
    let l = Link::new(std::slice::from_ref(b));
    if to.contains('@') {
        q.setup = sign_in_once(&ctx, to, f)?;
    } else {
        q.server_id = l.find(to)?.id;
    }
    let name = q.name.clone();
    let done = l.servers.add_key(&ctx, q)?;
    let works = if done.works { "; signing in with it works" } else { "" };
    if done.already {
        out!("{} knew {name:?} already{works}", done.server);
    } else {
        out!("{name:?} is on {} now{works}", done.server);
    }
    if !done.note.is_empty() {
        say!("{}", done.note);
    }
    Ok(())
}

fn certify(b: &Board, ca: &SshKey, f: &Flags) -> Result<()> {
    let path = f.arg(1);
    if path.is_empty() {
        bail!("usage: espcrypt ssh cert <ca key> <key.pub|-> --principals jeff,root [--host] [--days 30] [--id name]");
    }
    let public_key = String::from_utf8_lossy(&read_input(path)?).into_owned();
    let days = f.number("days", 30)?;
    let r = cert::Request { public_key, host: f.has("host"), principals: vec![f.val("principals").into()], days, key_id: f.val("id").into() };
    say!("Signing on the board (press BOOT if it asks)…");
    let c = cert::sign(&*b.dev.ssh_signer(ca), &r)?;
    if let Some(name) = typed_path(path).strip_suffix(".pub") {
        let to = format!("{name}-cert.pub");
        keys::write_file(&to, format!("{}\n", c.line))?;
        say!("Saved {to}");
    }
    out!("{}", c.line);
    say!("Valid for {}, {days} days", c.principals.join(", "));
    Ok(())
}

pub fn config_command(a: &[String]) -> Result<()> {
    if !arg(a, 0).is_empty() {
        config::set(on_off(arg(a, 0))?)?;
    }
    if config::installed() {
        out!("~/.ssh/config uses the espcrypt agent on {}", agent::CONFIG_PATH);
    } else {
        out!("~/.ssh/config does not use the espcrypt agent (espcrypt ssh-config on)");
    }
    Ok(())
}

// ---- The agent ----

/// A board, and its keys as they were when it was last unlocked: a locked board
/// still offers them.
struct Backend(Vec<(Arc<Board>, Mutex<Vec<SshKey>>)>);

impl agent::Backend for Backend {
    fn keys(&self) -> Result<Vec<agent::Key>> {
        let mut out = Vec::new();
        for (b, keys) in &self.0 {
            let mut keys = keys.lock();
            if let Ok(now) = b.dev.list_ssh_keys() {
                *keys = now;
            }
            out.extend(keys.iter().map(|k| agent::Key { comment: comment(&k.label), signer: b.dev.ssh_signer(k) }));
        }
        Ok(out)
    }

    fn approve(&self, name: &str, key: &PublicKey) -> Result<()> {
        let has = |x: &&(Arc<Board>, Mutex<Vec<SshKey>>)| x.1.lock().iter().any(|k| k.public == *key);
        let (b, _) = self.0.iter().find(has).context("the board with this key is gone")?;
        if !b.dev.status()?.unlocked {
            say!("SSH wants {name}; waiting for {} to be unlocked", b.label());
            let wait = Ctx::new().within(Duration::from_secs(90));
            while !b.dev.status()?.unlocked {
                if !wait.sleep(Duration::from_secs(1)) {
                    bail!("{} stayed locked", b.label());
                }
            }
        }
        if settings::on("confirmSign") {
            static ONE: Mutex<()> = Mutex::new(());
            let _one = ONE.lock();
            if !interactive() {
                bail!("no terminal to ask on");
            }
            if !yes(&format!("Sign in with SSH key {name} ({})? [y/N] ", key.fingerprint())) {
                bail!("denied by user");
            }
        }
        Ok(())
    }

    fn signed(&self, name: &str) {
        out!("SSH signature made with {name}");
    }
}

/// Runs the SSH agent in this terminal until Ctrl+C.
pub fn agent_command(a: &[String]) -> Result<()> {
    match sub(a, "status env").0 {
        "env" => {
            git::set_agent_environment().map_err(|e| anyhow!("{e:#}: {}", git::status().env_line))?;
            out!("New programs find the agent through SSH_AUTH_SOCK");
            return Ok(());
        }
        "status" => {
            if agent::answers() {
                out!("running on {}", agent::socket_path());
            } else {
                out!("not running");
            }
            return Ok(());
        }
        _ => {}
    }
    if agent::answers() {
        bail!("an SSH agent already runs on {}", agent::socket_path());
    }
    let all = boards()?;
    let done = serve(a, &all);
    close_all(&all);
    done
}

fn serve(a: &[String], all: &Boards) -> Result<()> {
    let sel = selection();
    let name = or(arg(a, 0), &sel.board);
    let mine = if !sel.host.is_empty() || all.is_empty() || !name.is_empty() { vec![pick(all, name)?] } else { all.to_vec() };
    for o in all.iter().filter(|o| !mine.iter().any(|b| Arc::ptr_eq(b, o))) {
        o.dev.close();
    }
    let mut with = Vec::new();
    for b in mine.into_iter().filter(|b| b.st().initialized) {
        ensure_unlocked(&b)?;
        let keys = b.dev.list_ssh_keys()?;
        out!("{}: {} SSH key(s)", b.label(), keys.len());
        with.push((b, Mutex::new(keys)));
    }
    if with.is_empty() {
        bail!("this board has no passphrase yet: run `espcrypt setup`");
    }
    let running = agent::Agent::start(Arc::new(Backend(with)))?;
    out!("SSH agent running on {}. Ctrl+C stops it.", running.path);
    if !config::installed() {
        out!("ssh uses it after `espcrypt ssh-config on`.");
    }
    let stop = on_interrupt();
    while stop.ctx.sleep(Duration::from_secs(3600)) {}
    out!("");
    Ok(())
}

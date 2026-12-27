//! Setting up SSH in a Linux machine that runs.

use super::typing::{Keyboard, can_type};
use super::{CONTROL, Request, Vm, re, shell_quote, socket};
use crate::httpd;
use crate::keys::Signer;
use crate::proc::Ctx;
use crate::server::record::line_of;
use crate::server::ssh::{self, Auth, Client, Target};
use crate::util::{b64, random, unb64};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use regex_lite::Regex;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, LazyLock, mpsc};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const OFF: &str = "off";
pub const PASSWORD: &str = "password";
/// No password at all, only from this computer.
pub const OPEN: &str = "open";
pub const KEY: &str = "key";

const SCRIPT: &str = include_str!("ssh.sh");

static PUBLIC_KEY: LazyLock<Regex> = LazyLock::new(|| re("^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]{40,}$"));
static USER: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z_][a-z0-9_.-]{0,31}\$?$"));
static RESULT: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^espcrypt-(ok|error): (.{1,300})$"));

#[derive(Clone, Default)]
pub struct SshSetup {
    pub mode: String,
    /// Empty for the first normal user.
    pub user: String,
    /// Only for PASSWORD; empty keeps the one it has.
    pub password: Zeroizing<String>,
    /// What user signs in with in the machine now, to set it up. Not kept.
    pub login: Zeroizing<String>,
    /// The public key, only for KEY.
    pub key: String,
    /// These can sign in for the setup itself and prove that the key works.
    pub signers: Vec<Arc<dyn Signer>>,
}

/// Starts the name of a key that was made for a machine.
pub const KEY_PREFIX: &str = "VM ";

/// What the key for a machine is called on the espvault.
pub fn key_name(machine: &str) -> String {
    format!("{KEY_PREFIX}{}", machine.trim()).chars().take(40).collect()
}

/// An authorized_keys line without its comment, or None when it is not one.
pub fn public_key(line: &str) -> Option<String> {
    let mut f = line.split_whitespace();
    let key = format!("{} {}", f.next()?, f.next()?);
    (key.len() < 1424 && PUBLIC_KEY.is_match(&key)).then_some(key)
}

impl SshSetup {
    fn clean(&mut self) -> Result<()> {
        self.user = self.user.trim().into();
        if !self.user.is_empty() && !USER.is_match(&self.user) {
            bail!("this is not a user name of a Linux system");
        }
        match self.mode.as_str() {
            KEY => self.key = public_key(&self.key).context("the SSH key is not valid")?,
            PASSWORD if self.password.contains(['\r', '\n', '\0']) => bail!("this password has characters that cannot be used"),
            OFF | OPEN | PASSWORD => {}
            _ => bail!("choose how to sign in with SSH"),
        }
        Ok(())
    }

    /// Signs in the way the user will.
    fn prove(&self, ctx: &Ctx, port: i64, user: &str) -> Result<()> {
        let auth: Vec<Auth> = match self.mode.as_str() {
            KEY => self.signers.iter().cloned().map(Auth::Board).collect(),
            PASSWORD if self.password.is_empty() => vec![],
            PASSWORD => vec![Auth::Password(self.password.clone())],
            _ => vec![Auth::Nothing],
        };
        if auth.is_empty() {
            return Ok(());
        }
        let mut last = None;
        for _ in 0..8 {
            match sign_in(ctx, port, user, &auth) {
                Ok(c) => {
                    c.close();
                    return Ok(());
                }
                Err(e) => last = Some(e),
            }
            if !ctx.sleep(Duration::from_secs(1)) {
                ctx.check()?;
            }
        }
        Err(last.unwrap_or_else(|| anyhow!("no answer")).context("SSH is set up, but signing in does not work yet"))
    }
}

impl Request {
    pub(super) fn clean_ssh(&mut self) -> Result<()> {
        if self.ssh.is_empty() {
            self.ssh = PASSWORD.into();
        }
        self.user = self.user.trim().into();
        if !USER.is_match(&self.user) {
            bail!("choose a user name of small letters and digits for the new system");
        }
        if self.ssh == OPEN {
            self.password.clear();
        } else if self.password.is_empty() {
            bail!("choose a password for the new system");
        }
        let mut s = SshSetup { mode: self.ssh.clone(), user: self.user.clone(), key: std::mem::take(&mut self.ssh_key), ..Default::default() };
        s.clean()?;
        if s.mode == KEY {
            self.ssh_key = s.key;
        }
        Ok(())
    }
}

/// Sets SSH up when it runs as root in a machine. With report it also sends its
/// answer to that address.
pub(super) fn ssh_script(s: &SshSetup, report: &str) -> String {
    let password = if s.mode == PASSWORD && !s.password.is_empty() { b64(s.password.as_bytes()) } else { String::new() };
    let asked = if s.user.is_empty() { "" } else { "1" };
    let values = [("MODE", s.mode.as_str()), ("U", &s.user), ("ASKED", asked), ("KEY", &s.key), ("PW", &password)];
    let head: String = values.map(|(k, v)| format!("{k}={}\n", shell_quote(v))).concat();
    let body = SCRIPT.replace("\r\n", "\n");
    if report.is_empty() {
        return format!("#!/bin/sh\n{head}{body}");
    }
    let to = shell_quote(report);
    format!(
        "#!/bin/sh\n{head}main() {{\n{body}}}\necho 'espcrypt is setting up SSH...'\nOUT=$( (main) 2>/dev/null)\necho \"$OUT\"\n\
         curl -fsS --data-binary \"$OUT\" {to} >/dev/null 2>&1 || wget -qO- --post-data=\"$OUT\" {to} >/dev/null 2>&1\n"
    )
}

fn script_result(out: &str) -> Result<String> {
    let out = out.replace('\r', "");
    let c = RESULT.captures(&out).context("the machine did not finish setting up SSH")?;
    let said = c[2].trim();
    if &c[1] == "error" {
        bail!("{}", CONTROL.replace_all(said, " "));
    }
    if !USER.is_match(said) {
        bail!("the machine gave a strange answer");
    }
    Ok(said.into())
}

// Three ways into a machine. None: this way does not go there.

/// The guest agent, when the machine has one that allows it.
fn through_agent(ctx: &Ctx, path: &str, script: &str) -> Result<Option<String>> {
    if path.is_empty() {
        return Ok(None);
    }
    let Ok(c) = socket::connect(Path::new(path), Duration::from_secs(3)) else { return Ok(None) };
    let mut from = BufReader::new(&c);
    // The machine is not trusted: its answers are limited in size.
    let mut hear = |wait: u64| -> Option<Value> {
        c.set_read_timeout(Some(Duration::from_secs(wait))).ok()?;
        let mut line = Vec::new();
        from.by_ref().take(1 << 20).read_until(b'\n', &mut line).ok()?;
        let start = line.iter().position(|b| *b != 0xff)?;
        serde_json::from_slice::<Value>(&line[start..]).ok()
    };
    let mut ask = |command: &str, arguments: Value, wait: u64| -> Option<Value> {
        (&c).write_all(format!("{}\n", json!({ "execute": command, "arguments": arguments })).as_bytes()).ok()?;
        hear(wait)?.get_mut("return").map(Value::take)
    };
    // Skips what an earlier conversation left behind.
    let id = i64::from(u32::from_le_bytes(random()) >> 8);
    let mut got = ask("guest-sync", json!({ "id": id }), 3);
    for _ in 0..20 {
        if got.as_ref().is_none_or(|g| g.as_i64() == Some(id)) {
            break;
        }
        got = hear(3).and_then(|mut v| v.get_mut("return").map(Value::take));
    }
    if got.and_then(|g| g.as_i64()) != Some(id) {
        return Ok(None);
    }
    let mut ask = |command: &str, arguments: Value, wait: u64| -> Option<Value> {
        (&c).write_all(format!("{}\n", json!({ "execute": command, "arguments": arguments })).as_bytes()).ok()?;
        hear(wait)?.get_mut("return").map(Value::take)
    };
    let started = ask("guest-exec", json!({ "path": "/bin/sh", "input-data": b64(script), "capture-output": true }), 10);
    let Some(pid) = started.and_then(|s| s["pid"].as_i64()) else { return Ok(None) };
    loop {
        if !ctx.sleep(Duration::from_millis(700)) {
            ctx.check()?;
        }
        let st = ask("guest-exec-status", json!({ "pid": pid }), 20).context("the machine stopped answering while SSH was set up")?;
        if st["exited"] == true {
            let out = unb64(st["out-data"].as_str().unwrap_or_default()).unwrap_or_default();
            return Ok(Some(String::from_utf8_lossy(&out).into_owned()));
        }
    }
}

/// Signs in with the first way that works. The other end is a port of this
/// computer that leads into the machine, so its key says nothing.
fn sign_in(ctx: &Ctx, port: i64, user: &str, auth: &[Auth]) -> Result<Client> {
    let mut t = Target { host: "127.0.0.1".into(), port: port as u16, user: user.into(), ..Default::default() };
    ssh::wait(ctx, async {
        t.host_key = line_of(&t.probe().await?.to_bytes()?);
        let mut last = anyhow!("no way to sign in");
        for a in auth {
            match ssh::dial(&t, a).await {
                Ok((c, _)) => return Ok(c),
                Err(e) => last = e,
            }
        }
        Err(last)
    })
}

fn through_ssh(ctx: &Ctx, vm: &Vm, signers: &[Arc<dyn Signer>], script: &str) -> Result<Option<String>> {
    if vm.ssh_port == 0 || vm.user.is_empty() {
        return Ok(None);
    }
    let mut auth: Vec<Auth> = if vm.ssh == KEY { signers.iter().cloned().map(Auth::Board).collect() } else { vec![Auth::Nothing] };
    if !vm.password.is_empty() && vm.ssh != KEY && vm.ssh != OPEN {
        auth.insert(0, Auth::Password(vm.password.clone().into()));
    }
    let Ok(c) = sign_in(&ctx.within(Duration::from_secs(40)), vm.ssh_port, &vm.user, &auth) else {
        ctx.check()?;
        return Ok(None);
    };
    let run = |command: &str, input: &str| ssh::wait(ctx, async { Ok(c.run(command, Some(input.as_bytes())).await) });
    if run("sudo -n true", "")?.1.is_ok() {
        return Ok(Some(run("sudo -n sh", script)?.0));
    }
    let password = Zeroizing::new(format!("{}\n", vm.password));
    if !vm.password.is_empty() && run("sudo -S -p '' true", &password)?.1.is_ok() {
        let input = Zeroizing::new(format!("{}{script}", *password));
        return Ok(Some(run("sudo -S -p '' sh", &input)?.0));
    }
    Ok(None)
}

/// What user runs in the machine to become root for the script at the address.
/// It comes in over a pipe, so the password is in no list of programs.
/// sudo that remembers a password does not read it again: it would then be run
/// as a command.
fn root_script(login: &str, base: &str) -> String {
    let password = shell_quote(login);
    format!(
        "S=$(curl -fsS {base} || wget -qO- {base})\nP={password}\n\
         if [ \"$(id -u)\" = 0 ]; then printf '%s\\n' \"$S\" | sh\n\
         elif sudo -n true 2>/dev/null; then printf '%s\\n' \"$S\" | sudo -n sh\n\
         elif printf '%s\\n' \"$P\" | sudo -S -p '' true 2>/dev/null; then\n\
         if sudo -n true 2>/dev/null; then printf '%s\\n' \"$S\" | sudo -n sh\n\
         else printf '%s\\n%s\\n' \"$P\" \"$S\" | sudo -S -p '' sh; fi\n\
         else E='espcrypt-error: this account may not use sudo in the machine; fill in one that may'\n\
         curl -fsS --data-binary \"$E\" {base} || wget -qO- --post-data=\"$E\" {base}\nfi >/dev/null 2>&1\n"
    )
}

/// How long the machine may take to ask for the script after the sign-in.
const FETCH: Duration = Duration::from_secs(20);

/// Offers the script to the machine, with a command that is run there: typed by
/// espcrypt itself when it knows how to sign in, and else by the user. Its
/// address cannot be guessed, and only the first answer counts.
fn by_command(ctx: &Ctx, s: &SshSetup, agent: &str, login: Option<(&str, &str)>, show: &dyn Fn(&str)) -> Result<String> {
    let path = format!("/{}", hex::encode(random::<10>()));
    let first = format!("/{}", hex::encode(random::<10>()));
    let l = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let host = format!("http://10.0.2.2:{}", l.local_addr()?.port());
    let base = format!("{host}{path}");
    let (got, answer) = mpsc::sync_channel(1);
    let (inside, fetched) = mpsc::sync_channel(1);
    let script = ssh_script(s, &base);
    let root = Mutex::new(login.map(|(_, p)| Zeroizing::new(root_script(p, &base))));
    let begin = first.clone();
    let _served = httpd::serve(l, 4096, move |q| match q.method.as_str() {
        // The password in it is given out one time.
        "GET" if q.path == begin => match root.lock().take() {
            Some(r) => {
                let _ = inside.try_send(());
                r.to_string().into()
            }
            None => 404.into(),
        },
        _ if q.path != path => 404.into(),
        "GET" => script.clone().into(),
        "POST" => {
            let _ = got.try_send(String::from_utf8_lossy(&q.body).into_owned());
            200.into()
        }
        _ => 405.into(),
    })?;
    let typed = match login {
        Some((user, password)) => {
            let url = format!("{host}{first}");
            type_it(ctx, agent, user, password, &format!("(curl -fsS {url}||wget -qO- {url})|sh"), &fetched)?
        }
        None => false,
    };
    if !typed {
        show(&format!("(curl -fsS {base} || wget -qO- {base}) | sudo sh"));
    }
    loop {
        if let Ok(a) = answer.recv_timeout(Duration::from_millis(100)) {
            // Its own end of the connection gets the time to close.
            std::thread::sleep(Duration::from_millis(100));
            return Ok(a);
        }
        ctx.check()?;
    }
}

/// Signs in at the keyboard of the machine and runs the command there. False:
/// this machine has no text screen for that.
fn type_it(ctx: &Ctx, agent: &str, user: &str, password: &str, command: &str, fetched: &mpsc::Receiver<()>) -> Result<bool> {
    if !can_type(user) || !can_type(password) {
        return Ok(false);
    }
    let Some(keys) = Keyboard::open(ctx, agent) else { return Ok(false) };
    let done = keys.signed_in(user, password, |k| {
        // Not every shell knows the same words; this one does.
        k.write("exec sh\n")?;
        k.pause(800)?;
        k.write(&format!("{command};exit\n"))?;
        let till = Instant::now() + FETCH;
        while Instant::now() < till {
            if fetched.try_recv().is_ok() {
                return Ok(true);
            }
            k.pause(200)?;
        }
        Ok(false)
    })?;
    match done {
        None => Ok(false),
        Some(true) => Ok(true),
        Some(false) => bail!("espcrypt could not sign in to the machine; check the user name and the password"),
    }
}

/// Sets SSH up in a running machine. When espcrypt cannot get into it, it calls
/// show with a command for the user to run there, and waits.
pub(super) fn set_up(ctx: &Ctx, vm: &Vm, agent: &str, mut s: SshSetup, show: &dyn Fn(&str)) -> Result<Vm> {
    s.clean()?;
    if !vm.linux() {
        bail!("this works for Linux machines");
    }
    if vm.network != "nat" || vm.ssh_port == 0 {
        bail!("SSH from this computer needs the network “Internet only (NAT)”; choose that under Edit");
    }
    if s.user.is_empty() {
        s.user = vm.user.clone();
    }
    let script = Zeroizing::new(ssh_script(&s, ""));
    let mut out = through_agent(ctx, agent, &script)?;
    if out.is_none() {
        out = through_ssh(ctx, vm, &s.signers, &script)?;
    }
    // Given now, or known since the system was made.
    let login = if s.login.is_empty() && s.user == vm.user { Zeroizing::new(vm.password.clone()) } else { s.login.clone() };
    let login = (!login.is_empty() && !s.user.is_empty()).then_some((s.user.as_str(), login.as_str()));
    if let (None, Some((user, password))) = (&out, login) {
        let with = Vm { user: user.into(), password: password.into(), ssh: PASSWORD.into(), ..vm.clone() };
        out = through_ssh(ctx, &with, &[], &script)?;
    }
    let out = match out {
        Some(o) => o,
        None => by_command(ctx, &s, agent, login, show)?,
    };
    let user = script_result(&out)?;
    if s.mode != OFF {
        s.prove(ctx, vm.ssh_port, &user)?;
    }
    let mut vm = Vm { ssh: s.mode, ssh_key: s.key, user, ..vm.clone() };
    if vm.ssh == OPEN {
        vm.password.clear();
    } else if !s.password.is_empty() {
        vm.password = s.password.to_string();
    }
    Ok(vm)
}

impl Vm {
    /// Takes over what set_up changed.
    pub(super) fn take_ssh(&mut self, from: Vm) {
        (self.ssh, self.ssh_key, self.user, self.password) = (from.ssh, from.ssh_key, from.user, from.password);
    }

    /// The command that signs in to the machine, or nothing when SSH is not set
    /// up in it. agent is where ssh finds the keys of the espvault, when it has
    /// to be told.
    pub fn ssh_command(&self, agent: &str) -> Option<String> {
        let usable = [PASSWORD, OPEN, KEY].contains(&self.ssh.as_str()) || self.ssh.is_empty() && self.auto;
        if !self.linux() || self.network != "nat" || self.ssh_port == 0 || !usable {
            return None;
        }
        let user = if self.user.is_empty() { "user" } else { &self.user };
        let agent = if self.ssh == KEY && !agent.is_empty() { format!(r#" -o IdentityAgent="{agent}""#) } else { String::new() };
        // Ports are used again by other machines; the name keeps their host keys
        // apart.
        Some(format!("ssh -p {}{agent} -o HostKeyAlias=espcrypt-{} {user}@127.0.0.1", self.ssh_port, self.id))
    }
}

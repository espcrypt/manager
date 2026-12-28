//! `espcrypt vm`: virtual machines, on this computer or with their disk on a
//! server.

use crate::between;
use crate::common::*;
use crate::link::Link;
use crate::server::{after, file_vault, link, owner_text, print};
use crate::vaults::{self, parse_size};
use crate::wireless::{pick, unlocked_board};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::board::SshKey;
use espcrypt_core::errors::says;
use espcrypt_core::keys::Alg;
use espcrypt_core::machine::{self, Opened, Request, ServerMachine, SshSetup, Status, Vm};
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::MACHINES;
use espcrypt_core::ssh::{agent, config};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const USAGE: &str = include_str!("help/vm.txt");
/// What `vm set` changes.
const SET: &str = "name memory cpus network bridge gpu pci iso arch usb forward cpu-model threads mac extra lock-after bypass with-desktop";

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list distros check install-qemu new open portable start stop delete copy move mirror share upgrade set ssh usb redo");
    let values = format!("distro os disk user password storage cipher keyfile server to folder ssh ssh-key {SET}");
    let f = parse_flags(rest, &values, "auto manual desktop force win11 keep-drive no-start take-over keep off")?;
    let ctx = &Ctx::new();
    match cmd {
        "" => {
            print(USAGE);
            return Ok(());
        }
        "distros" => {
            for d in machine::DISTROS {
                let auto = if d.auto { " (automatic install)" } else { "" };
                out!("{:<9} {:<24} {}{auto}", d.id, d.name, d.arches.join(", "));
            }
            return Ok(());
        }
        "check" => {
            check();
            return Ok(());
        }
        "usb" => return usb(ctx, &f),
        "install-qemu" => return install(ctx),
        "list" => return list(ctx, bs),
        "new" => return new(ctx, &f, bs),
        _ => {}
    }
    let name = f.args.join(" ");
    if name.is_empty() {
        bail!("usage: espcrypt vm {cmd} <name>");
    }
    let l = Link::new(bs);
    match cmd {
        "open" => return open_file(&name, &f, bs),
        "set" => return set(ctx, &l, &name, &f, bs),
        "redo" => {
            let m = the_machine(ctx, &l, &name, bs)?;
            match &m.on {
                Some((far, server)) => far.remote.set_up_again(ctx, server, &m.vm.id)?,
                None => l.local.set_up_again(&m.vm.id)?,
            }
            out!("{} starts from its installer the next time: espcrypt vm start {:?}", m.vm.name, m.vm.name);
            return Ok(());
        }
        "share" => return share(ctx, &l, &f, bs),
        "portable" if l.local.store.get(&name).is_ok() => {
            unlock_for(&l, &name, bs)?;
            let vm = after(l.local.make_portable(ctx, &name))?;
            out!("{} now works on every computer. Its old drive stays in your vaults (espcrypt vaults) until you delete it.", vm.name);
            return Ok(());
        }
        "move" => return move_it(ctx, &name, &f, bs),
        "copy" | "mirror" => return across(ctx, cmd, &name, &f, bs),
        "ssh" if !f.has("ssh") => {
            let vm = the_machine(ctx, &l, &name, bs)?.vm;
            let line = ssh_line(&vm).with_context(|| {
                format!("{} has no SSH from this computer. Start it with SSH set up: espcrypt vm start <name> --ssh password|key|open|off", vm.name)
            })?;
            out!("{line}");
            return Ok(());
        }
        _ => {}
    }
    let vm = match l.local.store.get(&name) {
        Ok(vm) => vm,
        Err(_) if !bs.is_empty() => return on_server(ctx, cmd, &name, &f, bs),
        Err(e) => return Err(e),
    };
    match cmd {
        "upgrade" => bail!("{} is on this computer; only a machine on a server needs this", vm.name),
        "start" => {
            need_qemu(ctx)?;
            unlock_for(&l, &vm.id, bs)?;
            after(l.local.start(ctx, &vm.id))?;
            if f.has("ssh") {
                // Starting can read other settings from its drive.
                let now = l.local.store.get(&vm.id)?;
                let set = |ctx: &Ctx, s: SshSetup, show: &dyn Fn(&str)| l.local.set_up_ssh(ctx, &vm.id, s, show);
                if let Err(e) = set_up_ssh(ctx, pick(bs, "").ok().as_deref(), &now, &f, set) {
                    say!("SSH is not set up: {e:#}");
                }
            }
            while_running(&l, &vm.id)
        }
        "ssh" => bail!("a machine of this computer gets SSH while it starts: espcrypt vm start <name> --ssh {}", f.val("ssh")),
        "stop" => {
            l.local.stop(&vm.id, f.has("force"))?;
            wait_stopped(&vm.name, || l.local.is_running(&vm.id))
        }
        _ => {
            let _ = unlock_for(&l, &vm.id, bs);
            let keep = f.has("keep-drive");
            let what = if keep { "Its encrypted drive stays." } else { "Its disk goes too: everything in it is gone for good." };
            sure_on(None, &format!("The machine {} is deleted. {what}", vm.name))?;
            let left = after(l.local.delete(ctx, &vm.id, !keep))?;
            if let Ok(b) = pick(bs, "") {
                drop_key(&b, &vm);
            }
            if let Err(e) = l.local.hand_usb(ctx, &vm.usb, &[]) {
                say!("warning: {e:#}");
            }
            out!("{} deleted{}", vm.name, left.map(|t| format!("; {t}")).unwrap_or_default());
            Ok(())
        }
    }
}

// ---- QEMU ----

fn check() {
    let i = machine::detect();
    out!("QEMU installed:  {}", yes_no(i.installed));
    out!("Architectures:   {}", i.arches.join(", "));
    out!("Accelerator:     {}", i.accel);
    out!("GPU passthrough: {}", yes_no(i.can_pci));
    for d in machine::list_pci() {
        out!("  {}  {:<5}  {}  (driver {})", d.address, d.class, d.name, d.driver);
    }
    if !i.installed {
        out!("Install with:    espcrypt vm install-qemu (or yourself: {})", i.install);
    }
}

fn install(ctx: &Ctx) -> Result<()> {
    if machine::detect().installed {
        out!("QEMU is installed already");
        return Ok(());
    }
    say!("Installing QEMU; this can take a few minutes…");
    machine::install(ctx)?;
    out!("QEMU is installed");
    Ok(())
}

/// Machines run in QEMU; offers to get it when it is not there.
fn need_qemu(ctx: &Ctx) -> Result<()> {
    let i = machine::detect();
    if i.installed {
        return Ok(());
    }
    if i.can_install && interactive() && yes("Machines need QEMU, and it is not installed yet. Install it now? [y/N] ") {
        return install(ctx);
    }
    bail!("machines need QEMU: espcrypt vm install-qemu (or yourself: {})", i.install)
}

fn usb(ctx: &Ctx, f: &Flags) -> Result<()> {
    if let ("back", rest) = sub(&f.args, "back") {
        let [id] = rest else { bail!("usage: espcrypt vm usb back <vendor:product>") };
        return machine::share_usb(ctx, &[], &[id.to_lowercase()]);
    }
    let all = machine::list_usb();
    if all.is_empty() {
        out!("No USB devices that a machine can use.");
        return Ok(());
    }
    let by = |ready| if cfg!(windows) && ready { "machines" } else { "this computer" };
    table("DEVICE\tNAME\tUSED BY", &all.iter().map(|d| format!("{}\t{}\t{}", d.id, d.name, by(d.ready))).collect::<Vec<_>>());
    Ok(())
}

// ---- The list ----

fn state(v: &Status) -> &'static str {
    match () {
        () if !v.running => "stopped",
        () if v.stopping > 0 => "stopping",
        () if v.setup => "setup",
        () => "running",
    }
}

fn line(v: &Status, state: &str, rest: &str) {
    out!("{:<20} {:<8} {state:<8} {:2} CPU  {:5} MB  {:4} GB  {rest}", v.name, v.os, v.cpus, v.memory_mb, v.disk_gb);
}

fn notes(v: &Status) {
    if v.setup {
        out!("  {}", or(&v.stalled, &v.setup_text));
    }
    v.notes.iter().for_each(|n| out!("  {n}"));
}

fn list(ctx: &Ctx, bs: &Boards) -> Result<()> {
    let all = Link::new(bs).local.list();
    if all.is_empty() {
        out!("No virtual machines yet (espcrypt vm new <name> --distro ubuntu)");
    }
    for v in &all {
        line(v, state(v), &format!("net {}  gpu {}", v.network, v.gpu));
        if !v.file.is_empty() {
            out!("  {}{}", v.file, if v.exists { "" } else { "  (not found)" });
        }
        notes(v);
    }
    if bs.is_empty() {
        return Ok(());
    }
    let l = match link(bs) {
        Ok(l) => l,
        Err(e) => {
            say!("Machines on servers are not shown: {e:#}");
            return Ok(());
        }
    };
    for s in l.servers.list()? {
        let list = match l.remote.list(ctx, &s.id) {
            Ok(list) => list,
            Err(e) => {
                say!("{}: {e:#}", s.name);
                continue;
            }
        };
        for m in list {
            let owner = m.owner.as_ref().filter(|_| !m.running).map(|o| owner_text(Some(o)));
            line(&m, owner.as_deref().unwrap_or(state(&m)), &format!("on {} ({})", s.name, s.host));
            if !m.error.is_empty() {
                out!("  {}", m.error);
            }
            notes(&m);
        }
    }
    Ok(())
}

// ---- Keys on the board ----

fn key_of(b: &Board, public: &str) -> Option<SshKey> {
    if public.is_empty() {
        return None;
    }
    let is = |k: &SshKey| machine::public_key(&k.public.openssh("")).is_some_and(|l| l == public);
    b.dev.list_ssh_keys().ok()?.into_iter().find(is)
}

/// Makes a key for a machine: its public part and its number on the board.
fn add_key(b: &Board, machine: &str) -> Result<(String, i64)> {
    let ed = b.st().ssh_key_types.iter().any(|t| t == Alg::Ed25519.id());
    let k = b.dev.new_ssh_key(&machine::key_name(machine), Some(if ed { Alg::Ed25519 } else { Alg::P256 }), 0)?;
    let line = machine::public_key(&k.public.openssh("")).context("the board made no key")?;
    Ok((line, k.id))
}

/// Deletes the key that was made for a machine.
fn drop_key(b: &Board, vm: &Vm) {
    if let Some(k) = key_of(b, &vm.ssh_key).filter(|k| k.label.starts_with(machine::KEY_PREFIX))
        && let Err(e) = b.dev.delete_data_object(k.id)
    {
        say!("The SSH key of {} stays on your espvault: {e:#}", vm.name);
    }
}

/// Makes the key on the board that a new machine gets with --ssh key.
fn with_key(b: &Board, mut r: Request, create: impl FnOnce(Request) -> Result<Vm>) -> Result<Vm> {
    if !r.auto || r.ssh != machine::KEY || !r.ssh_key.is_empty() {
        return create(r);
    }
    let (line, id) = add_key(b, &r.name)?;
    r.ssh_key = line;
    create(r).inspect_err(|_| drop(b.dev.delete_data_object(id)))
}

pub fn ssh_line(vm: &Vm) -> Option<String> {
    vm.ssh_command(if config::installed() { "" } else { agent::CONFIG_PATH })
}

/// Sets SSH up in a machine that runs, and waits for the user when espcrypt
/// cannot get into it.
fn set_up_ssh(ctx: &Ctx, b: Option<&Board>, vm: &Vm, f: &Flags, go: impl FnOnce(&Ctx, SshSetup, &dyn Fn(&str)) -> Result<Vm>) -> Result<()> {
    let ctx = ctx.within(Duration::from_secs(20 * 60));
    let mode = f.val("ssh");
    let mut s = SshSetup { mode: mode.into(), user: f.val("user").into(), password: Zeroizing::new(f.val("password").into()), ..Default::default() };
    let mut made = None;
    match b {
        Some(b) => {
            let have = key_of(b, &vm.ssh_key);
            if mode == machine::KEY {
                s.key = if have.is_some() {
                    vm.ssh_key.clone()
                } else {
                    let (line, id) = add_key(b, &vm.name)?;
                    made = Some(id);
                    line
                };
            }
            let keys = if made.is_some() { key_of(b, &s.key) } else { None };
            s.signers = keys.iter().chain(&have).map(|k| b.dev.ssh_signer(k)).collect();
        }
        None if mode == machine::KEY => bail!("--ssh key needs your espvault: connect it"),
        None => {}
    }
    let show = |command: &str| out!("Run this in the machine itself, then it goes on by itself:\n\n  {command}\n");
    let done = go(&ctx, s, &show).inspect_err(|_| {
        if let (Some(b), Some(id)) = (b, made) {
            let _ = b.dev.delete_data_object(id);
        }
    })?;
    if let Some(b) = b.filter(|_| mode != machine::KEY) {
        drop_key(b, vm);
    }
    match ssh_line(&done) {
        Some(line) => out!("SSH is ready: {line}"),
        None => out!("SSH in {}: {mode}", done.name),
    }
    Ok(())
}

// ---- New machines ----

fn new_request(name: &str, f: &Flags) -> Result<Request> {
    let mut ssh_key = String::new();
    if f.has("ssh-key") {
        let p = f.val("ssh-key");
        ssh_key = machine::public_key(&String::from_utf8_lossy(&read_file(p)?)).with_context(|| format!("{p} is not a public SSH key; use the .pub file"))?;
    }
    let path = |n: &str| if f.val(n).is_empty() { String::new() } else { whole_path(f.val(n)) };
    let text = |n: &str| f.val(n).to_string();
    let win11 = f.has("win11");
    Ok(Request {
        name: name.into(),
        os: f.get("os", "linux").into(),
        distro: text("distro"),
        iso: path("iso"),
        auto: f.has("auto"),
        user: text("user"),
        password: text("password"),
        ssh: f.get("ssh", if ssh_key.is_empty() { "" } else { machine::KEY }).into(),
        ssh_key,
        desktop: f.has("desktop"),
        disk_gb: parse_size(f.get("disk", "40GB"))? / 1024,
        memory_mb: parse_size(f.get("memory", "4GB"))?,
        cpus: f.number("cpus", 2)?,
        network: f.get("network", "nat").into(),
        bridge: text("bridge"),
        gpu: f.get("gpu", "std").into(),
        pci: words(f.val("pci")),
        arch: text("arch"),
        win11,
        bypass: win11,
        storage: f.get("storage", "any").into(),
        cipher: f.get("cipher", "fast").into(),
        folder: path("folder"),
    })
}

/// The parts between commas.
fn words(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(Into::into).collect()
}

fn new(ctx: &Ctx, f: &Flags, bs: &Boards) -> Result<()> {
    let name = f.args.join(" ");
    if name.is_empty() {
        bail!("usage: espcrypt vm new <name> --distro ubuntu [--disk 40GB --memory 4GB --cpus 4] [--server <server>]");
    }
    let r = new_request(&name, f)?;
    need_qemu(ctx)?;
    let b = unlocked_board(bs, "")?;
    let l = Link::new(std::slice::from_ref(&b));
    if f.has("server") {
        let s = l.find(f.val("server"))?;
        let vm = after(with_key(&b, r, |r| l.remote.create(ctx, &s.id, r)))?;
        out!("{} is ready on {}; start it with: espcrypt vm start {:?}", vm.name, s.name, vm.name);
        return Ok(());
    }
    let vm = after(with_key(&b, r, |r| l.local.create(ctx, r)))?;
    out!("{} is ready on its own encrypted drive; start it with: espcrypt vm start {:?}", vm.name, vm.name);
    Ok(())
}

// ---- Machines of this computer ----

/// Unlocks the board that opens the drive of a machine.
fn unlock_for(l: &Link, name: &str, bs: &Boards) -> Result<()> {
    let vm = l.local.store.get(name)?;
    match l.vaults.get(&vm.vault_id) {
        Ok(v) => vaults::unlock_for(&v, bs).map(drop),
        Err(_) => Ok(()),
    }
}

/// Opens a machine from its file and starts it.
pub fn open_file(name: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let path = whole_path(name);
    if !std::path::Path::new(&path).is_file() {
        bail!("file not found: {path}");
    }
    let id = vaults::keyfile_id(f)?;
    let ctx = &Ctx::new();
    if !f.has("no-start") {
        need_qemu(ctx)?;
    }
    let bs = match Link::new(bs).vaults.find_by_path(&path) {
        Some(v) => vaults::unlock_for(&v, bs)?,
        None => vec![unlocked_board(bs, "")?],
    };
    let l = Link::new(&bs);
    let vm = match after(l.local.open_file(ctx, &path, id))? {
        Opened::Choose(list) => {
            vaults::choose("machine", &list);
            return Ok(());
        }
        Opened::Machine(vm, added) => {
            if added {
                out!("{} is added to your machines", vm.name);
            }
            vm
        }
    };
    if f.has("no-start") {
        return l.vaults.lock(ctx, &vm.vault_id, false);
    }
    after(l.local.start(ctx, &vm.id))?;
    while_running(&l, &vm.id)
}

fn wait_stopped(name: &str, runs: impl Fn() -> bool) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end {
        if !runs() {
            out!("{name} is off");
            return Ok(());
        }
        espcrypt_core::util::sleep_ms(300);
    }
    bail!("{name} does not shut down by itself. Cut its power with: espcrypt vm stop {name:?} --force")
}

/// Stays until the machine is off, and shuts it down on Ctrl+C.
fn while_running(l: &Link, id: &str) -> Result<()> {
    let name = l.local.store.get(id)?.name;
    let status = || l.local.list().into_iter().find(|s| s.id == id).unwrap_or_default();
    let mut setup = status().setup;
    if setup {
        out!("{name} sets itself up now, without a window; it opens when that is ready. Press Ctrl+C to turn it off");
    } else {
        out!("{name} is running; close its window or press Ctrl+C to stop");
    }
    let stop = on_interrupt();
    let (mut now, mut force, mut said) = (stop.ctx.clone(), false, String::new());
    loop {
        let turn = now.within(Duration::from_secs(5));
        l.local.wait(&turn, id);
        end_report();
        if now.cancelled() {
            if force {
                out!("Cutting the power of {name}");
            } else {
                out!("Shutting down {name}; press Ctrl+C again to cut its power");
            }
            if let Err(e) = l.local.stop(id, force) {
                say!("{e:#}");
            }
            (now, force) = (next_interrupt(), true);
        } else if !turn.done() {
            return Ok(());
        }
        let s = status();
        if !s.stalled.is_empty() && s.stalled != said {
            say!("{}", s.stalled);
            said.clone_from(&s.stalled);
        }
        if setup && s.running && !s.setup {
            out!("{name} is ready");
        }
        setup = s.setup;
    }
}

/// Lets a machine use a vault, or no longer.
fn share(ctx: &Ctx, l: &Link, f: &Flags, bs: &Boards) -> Result<()> {
    let [name, vault] = &f.args[..] else { bail!("usage: espcrypt vm share <name> <vault> [--off]") };
    let here = l.vaults.list().into_iter().find(|v| v.id == *vault || same(&v.name, vault));
    let (key, vault) = match here {
        Some(v) => (machine::share_key(&v), v.name.clone()),
        None => {
            let far = link(bs)?;
            let on = |s: &espcrypt_core::server::View| Some((s.id.clone(), file_vault(&far, ctx, s, vault).ok()?));
            let (server, v) = far.servers.list()?.iter().find_map(on).with_context(|| format!("no vault {vault:?}"))?;
            (format!("{server}/{}", v.item.id), v.item.name)
        }
    };
    let mut m = the_machine(ctx, l, name, bs)?;
    m.vm.shares.retain(|k| *k != key);
    if !f.has("off") {
        m.vm.shares.push(key);
    }
    m.save(ctx, l)?;
    if f.has("off") {
        out!("{} no longer uses {vault}", m.vm.name);
    } else {
        out!("{} can read and change everything in {vault}, when that vault is open before the machine starts", m.vm.name);
    }
    Ok(())
}

// ---- Changing one ----

/// A machine of this computer, or of the server in on.
struct Found {
    vm: Vm,
    on: Option<(Arc<Link>, String)>,
}

impl Found {
    fn save(&self, ctx: &Ctx, l: &Link) -> Result<()> {
        match &self.on {
            Some((far, server)) => far.remote.update(ctx, server, &self.vm),
            None => l.local.update(&self.vm),
        }
    }
}

fn the_machine(ctx: &Ctx, l: &Link, name: &str, bs: &Boards) -> Result<Found> {
    match l.local.store.get(name) {
        Ok(vm) => return Ok(Found { vm, on: None }),
        Err(e) if bs.is_empty() => return Err(e),
        Err(_) => {}
    }
    let far = link(bs)?;
    let m = far.remote.find(ctx, name)?;
    Ok(Found { vm: m.status.vm, on: Some((far, m.server)) })
}

fn set(ctx: &Ctx, l: &Link, name: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let mut m = the_machine(ctx, l, name, bs)?;
    if !SET.split_whitespace().any(|n| f.has(n)) {
        out!("{}", describe(&m.vm));
        return Ok(());
    }
    let vm = &mut m.vm;
    let usb = vm.usb.clone();
    for (n, to) in [
        ("name", &mut vm.name),
        ("network", &mut vm.network),
        ("bridge", &mut vm.bridge),
        ("gpu", &mut vm.gpu),
        ("arch", &mut vm.arch),
        ("cpu-model", &mut vm.cpu_model),
        ("mac", &mut vm.mac),
        ("extra", &mut vm.extra),
    ] {
        if f.has(n) {
            *to = f.val(n).into();
        }
    }
    if f.has("iso") {
        vm.iso = if f.val("iso").is_empty() { String::new() } else { whole_path(f.val("iso")) };
    }
    for (n, to) in [("pci", &mut vm.pci), ("usb", &mut vm.usb), ("forward", &mut vm.forwards)] {
        if f.has(n) {
            *to = words(f.val(n));
        }
    }
    for (n, to) in [("lock-after", &mut vm.lock_after), ("bypass", &mut vm.bypass), ("with-desktop", &mut vm.desktop)] {
        if f.has(n) {
            *to = on_off(f.val(n))?;
        }
    }
    vm.cpus = f.number("cpus", vm.cpus)?;
    vm.threads = f.number("threads", vm.threads)?;
    if f.has("memory") {
        vm.memory_mb = parse_size(f.val("memory"))?;
    }
    m.save(ctx, l)?;
    out!("{} saved", m.vm.name);
    if f.has("usb") {
        l.local.hand_usb(ctx, &usb, &m.vm.usb)?;
    }
    Ok(())
}

/// The settings of a machine, under the names of the flags that change them.
pub fn describe(vm: &Vm) -> String {
    let text = |s: &str| or(s, "-").to_string();
    let list = |s: &[String]| or(&s.join(","), "-").to_string();
    let lines = [
        ("name", vm.name.clone()),
        ("os", format!("{} {}", vm.os, vm.arch)),
        ("disk", format!("{} GB", vm.disk_gb)),
        ("--memory", format!("{}MB", vm.memory_mb)),
        ("--cpus", vm.cpus.to_string()),
        ("--threads", vm.threads.to_string()),
        ("--cpu-model", text(&vm.cpu_model)),
        ("--network", vm.network.clone()),
        ("--bridge", text(&vm.bridge)),
        ("--mac", text(&vm.mac)),
        ("--forward", list(&vm.forwards)),
        ("--gpu", vm.gpu.clone()),
        ("--pci", list(&vm.pci)),
        ("--usb", list(&vm.usb)),
        ("--iso", text(&vm.iso)),
        ("--lock-after", on_word(vm.lock_after).into()),
        ("--with-desktop", on_word(vm.desktop).into()),
        ("--extra", text(&vm.extra)),
        ("ssh", ssh_line(vm).unwrap_or_else(|| "-".into())),
    ];
    lines.map(|(n, v)| format!("{n:<14} {v}")).join("\n")
}

// ---- Machines on a server ----

fn on_server(ctx: &Ctx, cmd: &str, name: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let b = unlocked_board(bs, "")?;
    let l = Link::new(std::slice::from_ref(&b));
    let m = l.remote.find(ctx, name)?;
    match cmd {
        "start" => {
            if m.running {
                bail!("{} runs on this computer already", m.name);
            }
            need_qemu(ctx)?;
            let take = f.has("take-over");
            if let Some(o) = m.owner.as_ref().filter(|o| !o.mine && !o.here && !take) {
                bail!("{} is {}. Only when that computer crashed or is off: espcrypt vm start {:?} --take-over", m.name, owner_text(Some(o)), m.name);
            }
            after(l.remote.start(ctx, &m.server, &m.id, take)).map_err(|e| {
                if !says(&e, "MACHINE_UPGRADE") {
                    return e;
                }
                anyhow!("{} was made by an older espcrypt and needs a safer disk first: espcrypt vm upgrade {:?}", m.name, m.name)
            })?;
            if f.has("ssh")
                && let Err(e) = server_ssh(ctx, &l, &b, &m, f)
            {
                say!("SSH is not set up: {e:#}");
            }
            out!("{} runs from {}; it keeps running when this command ends. Stop it with: espcrypt vm stop {:?}", m.name, m.server_name, m.name);
        }
        "ssh" => return server_ssh(ctx, &l, &b, &m, f),
        "upgrade" => {
            need_qemu(ctx)?;
            after(l.remote.upgrade(ctx, &m.server, &m.id))?;
            out!("{} has a disk now that is encrypted completely", m.name);
        }
        "stop" => {
            l.remote.stop(&m.id, f.has("force"))?;
            return wait_stopped(&m.name, || machine::runs_here(&m.id));
        }
        "delete" => {
            sure_on(None, &format!("{} and its disk on {} are deleted for every computer. This cannot be undone.", m.name, m.server_name))?;
            l.remote.delete(ctx, &m.server, &m.id, f.has("force"))?;
            drop_key(&b, &m.status.vm);
            out!("{} deleted", m.name);
        }
        _ => bail!("{} is on a server: it works on every computer already", m.name),
    }
    Ok(())
}

fn server_ssh(ctx: &Ctx, l: &Link, b: &Board, m: &ServerMachine, f: &Flags) -> Result<()> {
    set_up_ssh(ctx, Some(b), &m.status.vm, f, |ctx, s, show| l.remote.set_up_ssh(ctx, &m.server, &m.id, s, show))
}

/// From one server to another.
fn across(ctx: &Ctx, cmd: &str, name: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let l = link(bs)?;
    if l.local.store.get(name).is_ok() {
        bail!("{name} is on this computer; put it on a server with: espcrypt vm move {name:?} --to <server> --keep");
    }
    let m = l.remote.find(ctx, name)?;
    let it = between::Item { kind: MACHINES, server: l.find(&m.server)?, id: m.id.clone(), name: m.name.clone() };
    between::across(&l, ctx, cmd, &it, f, &format!("espcrypt vm {cmd} <name>"))
}

fn move_it(ctx: &Ctx, name: &str, f: &Flags, bs: &Boards) -> Result<()> {
    let to = f.val("to");
    if to.is_empty() {
        bail!("usage: espcrypt vm move <name> --to <server>|local [--keep]");
    }
    let l = link(bs)?;
    let keep = f.has("keep");
    if same(to, "local") || same(to, "here") {
        let m = l.remote.find(ctx, name)?;
        let folder = if f.has("folder") { whole_path(f.val("folder")) } else { String::new() };
        let vm = after(l.remote.move_to_local(ctx, &m.server, &m.id, &folder, f.get("storage", "any"), keep))?;
        out!("{} is on this computer now", vm.name);
        return Ok(());
    }
    let s = l.find(to)?;
    let Ok(vm) = l.local.store.get(name) else { return across(ctx, "move", name, f, bs) };
    let vm = after(l.remote.move_to_server(ctx, &vm.id, &s.id, keep))?;
    out!("{} is on {} now", vm.name, s.name);
    Ok(())
}

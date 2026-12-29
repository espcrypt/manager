//! The machines on servers.

use super::file::{DISK, FORMAT, Saved, one_of, read as read_file};
use super::fit::{Host, free_port};
use super::guest::{SshSetup, set_up};
use super::images::{self, HALF, Images, OLD, SAFE, vars_for};
use super::manager::{Hooks, Manager, Status, Undo, disc_fits, drive_size_mb, free_file, log, needs_qemu, port_free, room_for};
use super::process::{is_qemu, kill};
use super::qemu::detect;
use super::runner::{Job, Note, RunState, find_run, forget, run_file, running, runs_here, spawn, write_json};
use super::uefi::{file_size, vars_file};
use super::{Request, Vm, clean_name, folder, in_drive, new_id, usb};
use crate::proc::Ctx;
use crate::server::{Conn, Fail, How, Item, MACHINES, Owner, Record, Servers, is, new_key, new_session, now_ms, offline};
use crate::{config, util, vault};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// The word that the screens look for when a machine needs a safer disk.
const UPGRADE: &str = "MACHINE_UPGRADE: this machine was made by an older espcrypt and needs a safer disk first";
/// Added to the name of a machine that stays on the server as a copy.
const OLD_COPY: &str = " old copy";
const GB: f64 = (1u64 << 30) as f64;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerMachine {
    #[serde(flatten)]
    pub status: Status,
    pub server: String,
    pub server_name: String,
    /// The computer that has it open.
    pub owner: Option<Owner>,
    pub here: bool,
    pub state: String,
    pub state_text: String,
    pub error: String,
    pub used: i64,
}

impl std::ops::Deref for ServerMachine {
    type Target = Status;

    fn deref(&self) -> &Status {
        &self.status
    }
}

/// What this computer decides about a machine on a server: its own hardware,
/// files and vaults.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Part {
    iso: String,
    pci: Vec<String>,
    bridge: String,
    ssh_port: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    usb: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    forwards: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    cpu_model: String,
    #[serde(skip_serializing_if = "util::zero")]
    threads: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    mac: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    extra: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shares: Vec<String>,
}

fn parts_file() -> std::path::PathBuf {
    config::dir().join("server-machines.json")
}

fn parts() -> HashMap<String, Part> {
    std::fs::read(parts_file()).ok().and_then(|b| util::from_json(&b).ok()).unwrap_or_default()
}

/// The machine with these settings as it is on this computer.
fn here(f: &Saved, id: &str) -> Vm {
    let p = parts().remove(id).unwrap_or_default();
    let vm = f.machine.clone().apply(Vm { id: id.into(), iso: p.iso, ssh_port: p.ssh_port, ..Default::default() }, "");
    Vm {
        pci: p.pci,
        bridge: p.bridge,
        usb: p.usb,
        forwards: p.forwards,
        cpu_model: p.cpu_model,
        threads: p.threads,
        mac: p.mac,
        extra: p.extra,
        shares: p.shares,
        fresh: f.machine.fresh && !f.machine.seeded,
        layout: f.version.max(OLD),
        rev: f.rev,
        changed: f.changed,
        ..vm
    }
}

pub struct Remote {
    pub servers: Arc<Servers>,
    pub local: Arc<Manager>,
    hooks: Arc<dyn Hooks>,
    /// The settings of each version of a machine that were read already.
    known: Mutex<HashMap<String, (String, Result<Saved, String>)>>,
    busy: Mutex<HashSet<String>>,
    parts: Mutex<()>,
}

type There = (Record, Arc<Conn>);

impl Remote {
    pub fn new(servers: Arc<Servers>, local: Arc<Manager>, hooks: Arc<dyn Hooks>) -> Arc<Remote> {
        Arc::new(Remote { servers, local, hooks, known: Mutex::default(), busy: Mutex::default(), parts: Mutex::default() })
    }

    /// One thing at a time with a machine.
    fn hold(&self, id: &str) -> Result<impl Drop> {
        if !self.busy.lock().insert(id.into()) {
            bail!("this machine is busy already");
        }
        let free = move || {
            self.busy.lock().remove(id);
        };
        Ok(Undo(free, true))
    }

    fn progress(&self, stage: &str) {
        self.hooks.progress(stage, 0, 0);
    }

    // The settings.

    fn read(&self, ctx: &Ctx, (rec, conn): &There, id: &str) -> Result<Saved> {
        let f: Saved = self.servers.read_config(ctx, rec, conn, MACHINES, id).map_err(|e| match () {
            _ if is(&e, Fail::NotThere) => anyhow!("this machine is no longer on the server"),
            _ => e,
        })?;
        if f.format != FORMAT {
            bail!("the settings of this machine are damaged");
        }
        if f.version > HALF {
            bail!("this machine was saved by a newer espcrypt; update espcrypt to open it");
        }
        Ok(f)
    }

    fn config(&self, ctx: &Ctx, at: &There, it: &Item) -> Result<Saved, String> {
        let key = format!("{}/{}", at.0.id, it.id);
        if let Some((v, f)) = self.known.lock().get(&key)
            && *v == it.version
            && !v.is_empty()
        {
            return f.clone();
        }
        let r = self.read(ctx, at, &it.id);
        let away = r.as_ref().is_err_and(offline);
        let r = r.map_err(|e| format!("{e:#}"));
        if !it.version.is_empty() && !away {
            self.known.lock().insert(key, (it.version.clone(), r.clone()));
        }
        r
    }

    fn commit(&self, ctx: &Ctx, (rec, conn): &There, vm: &mut Vm) -> Result<()> {
        let next = vm.next();
        self.servers.write_item(ctx, rec, conn, MACHINES, &vm.id, "0", &next.saved(next.layout.max(OLD)))?;
        *vm = next;
        Ok(())
    }

    fn edit_parts(&self, f: impl FnOnce(&mut HashMap<String, Part>)) {
        let _one = self.parts.lock();
        let mut all = parts();
        f(&mut all);
        let _ = config::make();
        let _ = write_json(&parts_file(), &all);
    }

    fn remember(&self, vm: &Vm) {
        let v = vm.clone();
        let p = Part {
            iso: v.iso,
            pci: v.pci,
            bridge: v.bridge,
            ssh_port: v.ssh_port,
            usb: v.usb,
            forwards: v.forwards,
            cpu_model: v.cpu_model,
            threads: v.threads,
            mac: v.mac,
            extra: v.extra,
            shares: v.shares,
        };
        self.edit_parts(|all| drop(all.insert(v.id, p)));
    }

    fn forget(&self, id: &str) {
        forget(id);
        self.edit_parts(|all| drop(all.remove(id)));
    }

    // Looking.

    pub fn list(&self, ctx: &Ctx, server: &str) -> Result<Vec<ServerMachine>> {
        let at = self.servers.open(server)?;
        let items: Vec<Item> = self.servers.items(ctx, &at.0, &at.1, MACHINES)?.into_iter().filter(|i| i.version != "none").collect();
        let host = Host::here(detect());
        let runs: HashMap<String, RunState> = running().into_iter().filter(|s| s.server == at.0.id).map(|s| (s.id.clone(), s)).collect();
        let mut out = Vec::new();
        // Each one asks the server and a process here, so a few at a time.
        for some in items.chunks(8) {
            std::thread::scope(|s| {
                let (at, host, runs) = (&at, &host, &runs);
                let looks: Vec<_> = some.iter().map(|i| s.spawn(move || self.look(ctx, at, i, host, runs))).collect();
                out.extend(looks.into_iter().filter_map(|l| l.join().ok()));
            });
        }
        out.sort_by(|a, b| a.created.cmp(&b.created));
        Ok(out)
    }

    fn look(&self, ctx: &Ctx, at: &There, it: &Item, host: &Host, runs: &HashMap<String, RunState>) -> ServerMachine {
        let mut m = ServerMachine { server: at.0.id.clone(), server_name: at.0.name.clone(), owner: it.owner.clone(), used: it.used, ..Default::default() };
        match self.config(ctx, at, it) {
            Ok(f) => {
                m.status.vm = here(&f, &it.id);
                m.status.notes = host.fit(&m.status.vm).1;
            }
            Err(e) => {
                m.status.vm = here(&Saved::default(), &it.id);
                m.status.vm.name = format!("Machine {}", it.id);
                m.error = e;
            }
        }
        let st = &mut m.status;
        st.vm.password.clear();
        (st.exists, st.size, st.key_ready) = (true, it.used, true);
        if let Some(s) = runs.get(&it.id) {
            let mine = it.owner.as_ref().is_some_and(|o| o.session == s.session);
            if let Some(now) = s.status() {
                (st.running, st.setup, st.screen) = (true, now.state == "setup", !s.screen.is_empty());
                (st.setup_text, st.stalled, st.stopping) = (now.text.clone(), now.stalled, now.stopping);
                (m.here, m.state, m.state_text) = (true, now.state, now.text);
                if let Some(o) = m.owner.as_mut().filter(|_| mine) {
                    o.mine = true;
                }
            } else if mine {
                m.owner = None;
            }
        }
        if !st.running {
            // Left behind by this computer, for example after a crash.
            m.owner = m.owner.take().and_then(|mut o| {
                self.servers.settle(&mut o);
                (!o.here).then_some(o)
            });
        }
        m.status.unlocked = m.status.running || m.owner.is_some();
        m
    }

    pub fn find(&self, ctx: &Ctx, name: &str) -> Result<ServerMachine> {
        let mut last = anyhow!("no such virtual machine");
        for s in self.servers.list()? {
            match self.list(ctx, &s.id) {
                Ok(l) => {
                    if let Some(m) = l.into_iter().find(|m| m.id == name || m.name.eq_ignore_ascii_case(name)) {
                        return Ok(m);
                    }
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// What happened to machines while nobody looked, once.
    pub fn take_notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for f in util::files_like(&folder("vm-running"), "", ".note") {
            let Ok(data) = std::fs::read(&f) else { continue };
            if std::fs::remove_file(&f).is_err() {
                continue;
            }
            if let Some(n) = util::from_json::<Note>(&data).ok().filter(|n| !n.message.is_empty()) {
                log!(self, "warn", "[VM] {}: {}", n.name, n.message);
                out.push(format!("{}: {}", n.name, n.message));
            }
        }
        out
    }

    /// Reads the settings of a machine.
    pub fn get(&self, ctx: &Ctx, server: &str, id: &str) -> Result<Vm> {
        let at = self.servers.open(server)?;
        Ok(here(&self.read(ctx, &at, id)?, id))
    }

    /// The machine, when it does not run on this computer.
    fn idle(&self, ctx: &Ctx, server: &str, id: &str) -> Result<(There, Vm)> {
        let at = self.servers.open(server)?;
        if runs_here(id) {
            bail!("shut the machine down first");
        }
        let vm = here(&self.read(ctx, &at, id)?, id);
        Ok((at, vm))
    }

    fn taken(&self, ctx: &Ctx, server: &str, name: &str, id: &str) -> Result<()> {
        let same = |i: &str, n: &str| i != id && n.eq_ignore_ascii_case(name);
        if self.list(ctx, server)?.iter().any(|m| same(&m.id, &m.name)) {
            bail!("a machine with this name exists already on this server");
        }
        if self.local.store.all().iter().any(|m| same(&m.id, &m.name)) {
            bail!("a machine with this name exists already");
        }
        Ok(())
    }

    // Making one.

    /// Makes the disks on the server and lets fill put something on them.
    fn build(&self, ctx: &Ctx, at: &There, vm: &mut Vm, fill: impl FnOnce(&Images) -> Result<()>) -> Result<()> {
        let (rec, conn) = at;
        let free = self.free(ctx, rec)?;
        if free < 2 << 30 {
            bail!("the server has only {:.1} GB free", free as f64 / GB);
        }
        let vars = vars_for(&vm.arch)?;
        self.progress("Making room on the server");
        let id = vm.id.clone();
        let drop_it = || {
            if let Err(e) = conn.help(&Ctx::new(), &["drop", MACHINES, &id, "0"]) {
                log!(self, "warn", "[VM] An unfinished disk stays on the server: {e:#}");
            }
        };
        let mut undo = Undo(drop_it, true);
        images::make(&self.servers, ctx, conn, &vm.id, vm.disk_gb)?;
        {
            let x = Images::open(&self.servers, self.hooks.clone(), ctx, rec, conn, &vm.id)?;
            x.format(ctx, vm.disk_gb, vars)?;
            fill(&x)?;
        }
        vm.layout = SAFE;
        self.commit(ctx, at, vm)?;
        undo.1 = false;
        Ok(())
    }

    fn free(&self, ctx: &Ctx, rec: &Record) -> Result<i64> {
        let (view, r) = self.servers.check(ctx, &rec.id);
        r?;
        let h = view.context("no such server")?.health;
        if !h.error.is_empty() {
            bail!("{}", h.error);
        }
        Ok(h.free)
    }

    pub fn create(&self, ctx: &Ctx, server: &str, mut r: Request) -> Result<Vm> {
        r.clean(&detect())?;
        let at = self.servers.open(server)?;
        self.taken(ctx, &at.0.id, &r.name, "")?;
        let download = self.local.fetch(ctx, &r)?;
        let mut vm = Vm { storage: "any".into(), cipher: "fast".into(), ..r.machine(download.as_deref()) };
        self.remember(&vm);
        vm.fresh = vm.auto && download.is_some();
        let (auto, arch) = (vm.auto, vm.arch.clone());
        let fill = |x: &Images| {
            if let Some(system) = download.as_deref().filter(|_| auto) {
                x.put_system(ctx, system)?;
            }
            x.put_vars(ctx, &arch, None)
        };
        self.build(ctx, &at, &mut vm, fill).inspect_err(|_| self.forget(&vm.id))?;
        log!(self, "info", "[VM] {} created on {}", vm.name, at.0.name);
        self.hooks.changed();
        Ok(vm)
    }

    // Running it.

    pub fn start(&self, ctx: &Ctx, server: &str, id: &str, take: bool) -> Result<()> {
        let _one = self.hold(id)?;
        let info = detect();
        if !info.installed {
            bail!("QEMU is not installed yet");
        }
        let at = self.servers.open(server)?;
        let (rec, conn) = &at;
        let mut token = new_session();
        if let Some(old) = find_run(id) {
            if old.status().is_some() {
                bail!("this machine is running already");
            }
            if old.qemu > 0 && is_qemu(old.qemu) {
                kill(old.qemu);
                util::sleep_ms(300);
            }
            if old.server == rec.id && !old.session.is_empty() {
                token = old.session;
            }
            let _ = std::fs::remove_file(run_file(id));
        }
        let mut vm = here(&self.read(ctx, &at, id)?, id);
        if vm.layout < SAFE {
            bail!(UPGRADE);
        }
        needs_qemu(&info, &vm.arch)?;
        disc_fits(&vm)?;
        if vm.layout == HALF {
            self.start_over(ctx, &at, &mut vm, take)?;
        }
        usb::make_ready(ctx, &vm, &*self.hooks);
        if vm.ssh_port <= 0 || !port_free(vm.ssh_port) {
            vm.ssh_port = free_port().map_or(0, i64::from);
        }
        self.remember(&vm);
        let items = self.servers.items(ctx, rec, conn, MACHINES).unwrap_or_default();
        let blank = items.iter().any(|i| i.id == id && i.used < 1 << 30);
        self.progress(&format!("Connecting the disk on {}", rec.name));
        let (seed, public) = new_key()?;
        let lease = self.servers.acquire_here(ctx, rec, conn, MACHINES, id, &token, &public, take)?;
        let (disk_key, vars_key) = images::keys(rec, id);
        let name = vm.name.clone();
        let job = Job {
            shares: self.local.shares(&vm),
            vm,
            server: rec.id.clone(),
            server_name: rec.name.clone(),
            session: conn.tuned(rec.session(MACHINES, id, &token, seed)),
            config_key: rec.derive("config", id).to_vec(),
            disk_key,
            vars_key,
            blank,
            board: rec.board().map(|b| b.serial()).unwrap_or_default(),
            in_app: self.local.hooks.in_app(),
        };
        if let Err(e) = spawn(&job) {
            if find_run(id).is_none() {
                let _ = lease.release(&Ctx::new());
            }
            return Err(e);
        }
        lease.hand_over(find_run(id).map_or(0, |s| s.pid));
        log!(self, "info", "[VM] {name} started from {}", rec.name);
        self.hooks.changed();
        Ok(())
    }

    /// Makes the disks of a machine again, whose setup ended while a part of it
    /// was only on the computer that did it. There is nothing of anybody in it.
    fn start_over(&self, ctx: &Ctx, at: &There, vm: &mut Vm, take: bool) -> Result<()> {
        let (rec, conn) = at;
        let ask = Request { distro: vm.distro.clone(), arch: vm.arch.clone(), auto: true, ..Default::default() };
        let system = self.local.fetch(ctx, &ask)?.context("unknown distribution")?;
        // This also stops another computer that is still busy with it.
        self.servers.acquire_here(ctx, rec, conn, MACHINES, &vm.id, &new_session(), "", take)?.release(ctx)?;
        let mut x = Images::open(&self.servers, self.hooks.clone(), ctx, rec, conn, &vm.id)?;
        // Read again now that no other computer can change it: that one may
        // have finished the setup after all.
        *vm = here(&self.read(ctx, at, &vm.id)?, &vm.id);
        if vm.layout != HALF {
            return Ok(());
        }
        if !vm.fresh {
            bail!("the settings of this machine are damaged");
        }
        log!(self, "info", "[VM] The setup of {} was not finished, so it starts over", vm.name);
        self.progress("Making room on the server");
        (x.disk, x.vars) = (None, None);
        images::make(&self.servers, ctx, conn, &vm.id, vm.disk_gb)?;
        x.serve(ctx)?;
        x.format(ctx, vm.disk_gb, vars_for(&vm.arch)?)?;
        x.put_system(ctx, &system)?;
        x.put_vars(ctx, &vm.arch, None)?;
        let next = Vm { layout: SAFE, ..vm.next() };
        self.servers.write_config(ctx, rec, conn, MACHINES, &vm.id, &x.lease.session, &next.saved(SAFE))?;
        *vm = next;
        Ok(())
    }

    pub fn stop(&self, id: &str, force: bool) -> Result<()> {
        let s = find_run(id).context("this machine is not running on this computer")?;
        if s.stop(if force { "force" } else { "soft" }).is_err() {
            // The process that connects its disk is gone, so nothing can be saved.
            if s.qemu == 0 || !is_qemu(s.qemu) {
                bail!("this machine is not running on this computer");
            }
            kill(s.qemu);
        }
        Ok(())
    }

    /// Sets SSH up in a machine that runs here, see set_up.
    pub fn set_up_ssh(&self, ctx: &Ctx, server: &str, id: &str, s: SshSetup, show: &dyn Fn(&str)) -> Result<Vm> {
        let at = self.servers.open(server)?;
        let run = find_run(id).context("start the machine on this computer first")?;
        if run.status().is_none_or(|s| s.state != "running") {
            bail!("the machine is not ready yet; try again in a moment");
        }
        let done = set_up(ctx, &here(&self.read(ctx, &at, id)?, id), &run.agent, s, show)?;
        // Keeps what changed in the meantime.
        let mut vm = here(&self.read(ctx, &at, id)?, id);
        vm.take_ssh(done);
        let vm = vm.next();
        self.servers.write_config(ctx, &at.0, &at.1, MACHINES, id, &run.session, &vm.saved(vm.layout.max(OLD)))?;
        self.hooks.changed();
        Ok(vm)
    }

    // Changing it.

    pub fn update(&self, ctx: &Ctx, server: &str, new: &Vm) -> Result<()> {
        let (at, mut vm) = self.idle(ctx, server, &new.id)?;
        vm.change(new)?;
        let name = clean_name(&new.name);
        if !name.is_empty() && name != vm.name {
            self.taken(ctx, &at.0.id, &name, &vm.id)?;
            vm.name = name;
        }
        self.commit(ctx, &at, &mut vm)?;
        self.remember(&vm);
        self.hooks.changed();
        Ok(())
    }

    /// Gives it another name and changes nothing else, so that a mirror is still
    /// the same as its original. Vm leaves out what is not on this computer, such
    /// as an installer disc, so this changes what is saved.
    pub fn rename(&self, ctx: &Ctx, server: &str, id: &str, name: &str) -> Result<()> {
        let (at, vm) = self.idle(ctx, server, id)?;
        let name = clean_name(name);
        if name.is_empty() || name == vm.name {
            return Ok(());
        }
        self.taken(ctx, &at.0.id, &name, &vm.id)?;
        let mut f: serde_json::Value = self.servers.read_config(ctx, &at.0, &at.1, MACHINES, id)?;
        f["machine"]["name"] = name.into();
        (f["rev"], f["changed"]) = ((vm.rev + 1).into(), now_ms().into());
        self.servers.write_item(ctx, &at.0, &at.1, MACHINES, id, "0", &f)?;
        self.hooks.changed();
        Ok(())
    }

    pub fn set_up_again(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let (at, mut vm) = self.idle(ctx, server, id)?;
        vm.again()?;
        self.commit(ctx, &at, &mut vm)?;
        self.hooks.changed();
        Ok(())
    }

    /// Removes a machine from the server; with force also when another computer
    /// has it open.
    pub fn delete(&self, ctx: &Ctx, server: &str, id: &str, force: bool) -> Result<()> {
        let (rec, conn) = self.servers.open(server)?;
        if runs_here(id) {
            bail!("shut the machine down first");
        }
        self.servers.drop_item(ctx, &rec, &conn, MACHINES, id, force)?;
        self.forget(id);
        log!(self, "info", "[VM] A machine was deleted from {}", rec.name);
        self.hooks.changed();
        Ok(())
    }

    /// Moves a machine of this computer to a server.
    pub fn move_to_server(&self, ctx: &Ctx, id: &str, server: &str, keep_old: bool) -> Result<Vm> {
        let vm = self.local.store.get(id)?;
        let vm_id = vm.id.clone();
        let _one = self.hold(&vm_id)?;
        if self.local.is_running(&vm.id) {
            bail!("shut the machine down first");
        }
        let at = self.servers.open(server)?;
        self.taken(ctx, &at.0.id, &vm.name, &vm.id)?;
        let mut view = self.local.vaults.get(&vm.vault_id).ok().context("the encrypted drive of this machine is missing")?;
        if !view.mounted {
            self.progress("Unlocking the drive with your espvault");
            view = self.local.vaults.unlock(ctx, &vm.vault_id, "")?;
        }
        let copy = || -> Result<(Vm, Vm)> {
            let vm = self.local.sync(vm.clone(), &view)?;
            let mut next = Vm { vault_id: String::new(), storage: "any".into(), cipher: "fast".into(), ..vm.clone() };
            self.build(ctx, &at, &mut next, |x| {
                x.put_disk(ctx, &in_drive(&view.mount_point, DISK))?;
                let size = vars_for(&vm.arch)?;
                let vars = vars_file(&view.mount_point, size);
                x.put_vars(ctx, &vm.arch, Some(&*vars).filter(|v| file_size(v) == Some(size)))
            })?;
            Ok((vm, next))
        };
        let r = copy();
        if let Err(e) = self.local.vaults.lock(&Ctx::new(), &vm.vault_id, false) {
            log!(self, "warn", "[VM] The drive of {} stays unlocked: {e:#}", vm.name);
        }
        let (vm, next) = r?;
        self.remember(&next);
        let gone = if keep_old {
            let _ = self.local.vaults.rename(&vm.vault_id, &format!("VM {} (old drive)", vm.name));
            self.local.store.remove(&vm.id)
        } else {
            self.local.delete(ctx, &vm.id, true).map(drop)
        };
        gone.context("the machine is on the server now, but its old drive could not be removed")?;
        log!(self, "info", "[VM] {} moved to {}", vm.name, at.0.name);
        self.local.hooks.changed();
        self.hooks.changed();
        Ok(next)
    }

    /// Moves a machine of a server to a drive on this computer.
    pub fn move_to_local(&self, ctx: &Ctx, server: &str, id: &str, folder: &str, storage: &str, keep_old: bool) -> Result<Vm> {
        let _one = self.hold(id)?;
        let (at, mut vm) = self.idle(ctx, server, id)?;
        if vm.layout == HALF {
            bail!("the setup of this machine was not finished; start it first");
        }
        if self.local.store.all().iter().any(|m| m.id == id || m.name.eq_ignore_ascii_case(&vm.name)) {
            bail!("a machine with this name exists already on this computer");
        }
        let mut old = vm.clone();
        room_for(folder, drive_size_mb(vm.disk_gb))?;
        let view = {
            let x = Images::open(&self.servers, self.hooks.clone(), ctx, &at.0, &at.1, id)?;
            let from = x.source(ctx, &at.0, id, vm.layout)?;
            let dir = if folder.is_empty() { vault::default_dir() } else { folder.into() };
            (vm.storage, vm.cipher) = (one_of(storage, &["any", "local"]).into(), "fast".into());
            let view = self.local.make_drive(ctx, &vm, free_file(&dir, &vm.name), "")?;
            let vars = vars_for(&vm.arch).ok().map(|size| vars_file(&view.mount_point, size));
            from.copy_to(&x, ctx, &in_drive(&view.mount_point, DISK), vars.as_deref()).inspect_err(|_| self.local.unmake(&view))?;
            view
        };
        if keep_old {
            vm.id = new_id();
        }
        (vm.layout, vm.fresh) = (0, false);
        vm.vault_id.clone_from(&view.id);
        let saved = self.local.commit(&mut vm).and_then(|()| read_file(&view.mount_point)?.context("no machine settings in this file"));
        saved.inspect_err(|_| {
            let _ = self.local.store.remove(&vm.id);
            self.local.unmake(&view);
        })?;
        if let Err(e) = self.local.vaults.lock(ctx, &view.id, false) {
            log!(self, "warn", "[VM] The drive of {} stays unlocked: {e:#}", vm.name);
        }
        log!(self, "info", "[VM] {} moved from {} to this computer", vm.name, at.0.name);
        let gone = if keep_old {
            old.name = format!("{}{OLD_COPY}", old.name.strip_suffix(OLD_COPY).unwrap_or(&old.name));
            self.commit(ctx, &at, &mut old)
        } else {
            self.delete(ctx, &at.0.id, id, false)
        };
        self.local.hooks.changed();
        self.hooks.changed();
        gone.context("the machine is on this computer now, but the server still has the old one")?;
        Ok(vm)
    }

    /// Copies or moves a machine to another server. Gives its id and its name
    /// there.
    pub fn to_other(&self, ctx: &Ctx, server: &str, id: &str, to: &str, how: How) -> Result<(String, String)> {
        let _one = self.hold(id)?;
        if !detect().installed {
            bail!("QEMU is not installed yet");
        }
        let (at, vm) = self.idle(ctx, server, id)?;
        if vm.layout < SAFE {
            bail!(UPGRADE);
        }
        let (disk, vars) = images::keys(&at.0, id);
        let keys = |ctx: &Ctx, rec: &Record, conn: &Arc<Conn>, new: &str| {
            self.progress("Giving the copy the key of its server");
            Images::open(&self.servers, self.hooks.clone(), ctx, rec, conn, new)?.new_keys(ctx, &disk, &vars)
        };
        let (new, name) = self.servers.copy_across(ctx, MACHINES, &at.0.id, id, to, how, &keys)?;
        if new != id {
            // Two that run at the same time cannot have the same address.
            self.remember(&Vm { id: new.clone(), name: name.clone(), ssh_port: 0, mac: String::new(), ..vm });
        }
        self.hooks.changed();
        Ok((new, name))
    }

    /// Gives a machine of an older espcrypt disks that are encrypted completely.
    /// The old disks stay until the copy is checked and in use; when it stops
    /// halfway, the machine is as it was and it can simply run again.
    pub fn upgrade(&self, ctx: &Ctx, server: &str, id: &str) -> Result<()> {
        let _one = self.hold(id)?;
        if !detect().installed {
            bail!("QEMU is not installed yet");
        }
        let (at, _) = self.idle(ctx, server, id)?;
        let (rec, conn) = &at;
        let mut x = Images::open(&self.servers, self.hooks.clone(), ctx, rec, conn, id)?;
        // Read again now that no other computer can change it.
        let vm = here(&self.read(ctx, &at, id)?, id);
        if vm.layout >= SAFE {
            return Ok(());
        }
        let free = self.free(ctx, rec)?;
        if let Some(it) = self.servers.items(ctx, rec, conn, MACHINES)?.iter().find(|i| i.id == id) {
            let need = it.used + it.used / 20 + (256 << 20);
            if free < need {
                bail!("the server needs {:.1} GB free for this, and has {:.1} GB. The old disk is deleted when the new one is checked", need as f64 / GB, free as f64 / GB);
            }
        }
        let vars = vars_for(&vm.arch)?;
        self.progress("Making room on the server");
        (x.disk, x.vars) = (None, None);
        images::make(&self.servers, ctx, conn, id, vm.disk_gb)?;
        let lease = x.lease.clone();
        // An unfinished copy only takes room.
        let mut undo = Undo(|| drop(lease.prune(&Ctx::new(), "new")), true);
        x.serve(ctx)?;
        {
            let from = x.source(ctx, rec, id, OLD)?;
            x.format(ctx, vm.disk_gb, vars)?;
            x.copy(ctx, &from)?;
        }
        // From here on the new disks may be in use.
        undo.1 = false;
        let next = Vm { layout: SAFE, rev: vm.rev + 1, ..vm };
        self.servers.write_config(ctx, rec, conn, MACHINES, id, &lease.session, &next.saved(SAFE))?;
        if let Err(e) = lease.prune(&Ctx::new(), "old") {
            log!(self, "warn", "[VM] {}: {e:#}", next.name);
        }
        log!(self, "info", "[VM] The disk of {} on {} is now encrypted completely", next.name, rec.name);
        self.hooks.changed();
        Ok(())
    }
}

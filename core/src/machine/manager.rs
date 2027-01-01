//! The machines on drives of this computer.

use super::catalog::{Source, resolve};
use super::file::{self, DISK};
use super::fit::{Host, arch_label, free_port, iso_arch};
use super::guest::{SshSetup, set_up};
use super::process::{began, own_group};
use super::qemu::{Info, Paths, build_launch, detect};
use super::running::{Here, Proc, SECOND, Setup, press_any_key, put_stick, watch_setup};
use super::stick::windows_stick;
use super::uefi::{self, file_size};
use super::{EXT, NOT_IN_WORD, Request, Share, Store, Vm, bundle, cache_dir, clean_name, expert, in_drive, new_id, run_tool, seed, usb};
use crate::proc::Ctx;
use crate::time::stamp_now;
use crate::util::{self, cut, hidden, same_path, unix_now};
use crate::vault::{self, CreateRequest, KeyfileChoice, View};
use crate::http;
use anyhow::{Context, Result, anyhow, bail, ensure};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

pub trait Hooks: Send + Sync {
    fn progress(&self, _stage: &str, _done: i64, _total: i64) {}
    fn log(&self, _level: &str, _text: String) {}
    fn changed(&self) {}
    /// The app shows the screens, so QEMU opens no window itself.
    fn in_app(&self) -> bool {
        false
    }
}

macro_rules! log {
    ($m:expr, $level:literal, $($x:tt)*) => { $m.hooks.log($level, format!($($x)*)) };
}
pub(super) use log;

pub struct Manager {
    pub store: Store,
    pub vaults: Arc<vault::Manager>,
    pub(super) hooks: Arc<dyn Hooks>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: HashMap<String, Arc<Proc>>,
    restarting: HashSet<String>,
    starting: HashSet<String>,
    /// Switched off during a restart.
    halt: HashSet<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    #[serde(flatten)]
    pub vm: Vm,
    pub running: bool,
    pub unlocked: bool,
    pub disk_path: String,
    pub vault_name: String,
    pub setup: bool,
    pub setup_text: String,
    pub stalled: String,
    /// How many seconds ago it was asked to switch off.
    pub stopping: i64,
    /// Where its screen is, for the app.
    pub screen: bool,
    pub ssh_command: String,
    pub file: String,
    pub exists: bool,
    pub size: i64,
    pub portable: bool,
    pub key_ready: bool,
    pub own: bool,
    pub board: String,
    /// An espvault is connected, but not the one of this machine.
    pub other_board: bool,
    /// What is different on this computer.
    pub notes: Vec<String>,
}

impl std::ops::Deref for Status {
    type Target = Vm;

    fn deref(&self) -> &Vm {
        &self.vm
    }
}

pub enum Opened {
    /// The machine, and whether it is new here.
    Machine(Box<Vm>, bool),
    /// More keyfiles could fit; somebody has to say which one.
    Choose(Vec<KeyfileChoice>),
}

/// The filesystems for a drive, the best one first.
fn filesystems(storage: &str) -> &'static [&'static str] {
    match () {
        _ if storage != "local" => &["exFAT"],
        _ if cfg!(target_os = "macos") => &["MacOsExt", "APFS", "exFAT"],
        _ if cfg!(windows) => &["NTFS", "exFAT"],
        _ => &["Ext4", "exFAT"],
    }
}

/// The free space in a folder in GB, None when that is not known.
pub fn free_gb(folder: &str) -> Option<i64> {
    let dir = if folder.is_empty() { vault::default_dir() } else { folder.into() };
    let _ = std::fs::create_dir_all(&dir);
    vault::free_space(&dir).map(|b| b >> 30)
}

pub(super) fn drive_size_mb(disk_gb: i64) -> i64 {
    let mb = disk_gb * 1024 + disk_gb * 1024 / 20 + 256;
    (mb + 127) / 128 * 128
}

pub(super) fn room_for(dir: &str, size_mb: i64) -> Result<()> {
    if let Some(free) = free_gb(dir).filter(|f| size_mb > f * 1024 - 1024) {
        let need = size_mb / 1024 + 1;
        bail!("not enough free space: this drive needs about {need} GB and only {free} GB is free there. Choose a smaller drive or another location");
    }
    Ok(())
}

/// A name for a file in dir that nothing has yet.
pub(super) fn free_file(dir: &Path, name: &str) -> String {
    let name = vault::safe_name(name);
    let mut names = std::iter::once(format!("{name}{EXT}")).chain((2..).map(|n| format!("{name} {n}{EXT}")));
    let free = names.find_map(|n| Some(dir.join(n)).filter(|p| std::fs::symlink_metadata(p).is_err()));
    free.unwrap_or_default().to_string_lossy().into_owned()
}

/// Names a vault in Vm::shares.
pub fn share_key(v: &vault::Vault) -> String {
    if v.server.is_empty() { v.id.clone() } else { format!("{}/{}", v.server, v.server_item) }
}

/// Why a machine cannot get another processor type. One that installs itself
/// has a system for its own type on the drive from the start, also when its
/// setup is not ready yet.
pub(super) fn may_change_arch(vm: &Vm) -> Result<()> {
    if vm.auto {
        bail!("the processor type cannot change: the system on its drive is made for {}. Make a new machine for another type", arch_label(&vm.arch));
    }
    Ok(())
}

pub(super) fn needs_qemu(info: &Info, arch: &str) -> Result<()> {
    if !info.has(arch) {
        bail!("this machine needs qemu-system-{arch}, which is not installed on this computer ({})", info.install);
    }
    Ok(())
}

pub(super) fn disc_fits(vm: &Vm) -> Result<()> {
    let a = iso_arch(&vm.iso);
    if !a.is_empty() && a != vm.arch {
        bail!("this installer disc is for {} but the machine is {}. Edit the machine: set the processor type to {a} (emulated, slower), or choose another disc", arch_label(a), arch_label(&vm.arch));
    }
    Ok(())
}

impl Request {
    pub(super) fn clean(&mut self, info: &Info) -> Result<()> {
        if !info.installed {
            bail!("QEMU is not installed yet");
        }
        self.name = clean_name(&self.name);
        if self.name.is_empty() {
            bail!("give the machine a name");
        }
        if self.arch.is_empty() {
            self.arch = info.host_arch.into();
        }
        if !info.has(&self.arch) {
            bail!("qemu-system-{} is not installed", self.arch);
        }
        self.os = file::one_of(&self.os, &["linux", "windows", "other"]).into();
        self.disk_gb = self.disk_gb.clamp(8, 2048);
        self.memory_mb = self.memory_mb.clamp(512, 1 << 20);
        self.cpus = self.cpus.clamp(1, 256);
        self.network = file::one_of(&self.network, &["nat", "bridged", "hostonly", "none"]).into();
        self.gpu = file::one_of(&self.gpu, &["std", "virtio", "virtio-gl", "vga", "passthrough", "none"]).into();
        if self.auto {
            if self.os != "linux" || !["ubuntu", "debian"].contains(&self.distro.as_str()) {
                bail!("automatic install works for Ubuntu and Debian");
            }
            self.clean_ssh()?;
        } else if self.iso.is_empty() && self.distro.is_empty() {
            bail!("choose a system to install: pick a Linux, or select an ISO file");
        }
        if !self.iso.is_empty() {
            if !Path::new(&self.iso).exists() {
                bail!("the ISO file was not found");
            }
            let (a, b) = (iso_arch(&self.iso), arch_label(&self.arch));
            if !a.is_empty() && a != self.arch {
                bail!("this ISO is for {} but the machine would be {b}. Choose processor type {a} (emulated, slower) or use an ISO for {b}", arch_label(a));
            }
        }
        Ok(())
    }

    /// The machine it asks for. download is the disc that was fetched for it.
    pub(super) fn machine(self, download: Option<&Path>) -> Vm {
        let mut iso = self.iso;
        if let Some(d) = download.filter(|_| iso.is_empty() && !self.auto) {
            iso = d.to_string_lossy().into_owned();
        }
        Vm {
            id: new_id(),
            name: self.name,
            os: self.os,
            arch: self.arch,
            disk_gb: self.disk_gb,
            memory_mb: self.memory_mb,
            cpus: self.cpus,
            network: self.network,
            bridge: self.bridge,
            gpu: self.gpu,
            pci: self.pci,
            iso,
            distro: self.distro,
            auto: self.auto,
            user: self.user,
            password: self.password,
            ssh: self.ssh,
            ssh_key: self.ssh_key,
            desktop: self.auto && self.desktop,
            desktop_set: true,
            win11: self.win11,
            bypass: self.bypass,
            storage: self.storage,
            cipher: self.cipher,
            created: stamp_now(),
            lock_after: true,
            ssh_port: free_port().map_or(0, i64::from),
            ..Default::default()
        }
    }
}

impl Vm {
    /// Takes over what somebody changed in the settings, except the name.
    pub(super) fn change(&mut self, new: &Vm) -> Result<()> {
        if !new.arch.is_empty() && new.arch != self.arch {
            may_change_arch(self)?;
            self.arch.clone_from(&new.arch);
        }
        if new.gpu == "passthrough" && new.pci.is_empty() {
            bail!("choose the graphics card to pass through");
        }
        if !new.iso.is_empty() {
            if !Path::new(&new.iso).exists() {
                bail!("the ISO file was not found");
            }
            self.boot_disc |= new.iso != self.iso;
        }
        self.memory_mb = new.memory_mb.clamp(512, 1 << 20);
        self.cpus = new.cpus.clamp(1, 256);
        (self.bypass, self.desktop, self.desktop_set) = (new.bypass, self.auto && new.desktop, true);
        let n = new.clone();
        (self.network, self.bridge, self.gpu, self.pci, self.iso, self.shares) = (n.network, n.bridge, n.gpu, n.pci, n.iso, n.shares);
        expert::apply(self, new)
    }

    /// Another start of the setup, or of the installer disc.
    pub(super) fn again(&mut self) -> Result<()> {
        if !self.auto && self.iso.is_empty() {
            bail!("choose an installer disc first");
        }
        if self.auto {
            // By now it can have files of somebody, except when it was never
            // ready at all.
            (self.seeded, self.fresh) = (false, self.layout == super::images::HALF);
        } else {
            self.boot_disc = true;
        }
        Ok(())
    }

    /// A newer version of the settings, for who writes them down.
    pub(super) fn next(&self) -> Vm {
        Vm { rev: self.rev + 1, changed: crate::server::now_ms(), ..self.clone() }
    }
}

/// Undoes something unless the work got to its end.
pub(super) struct Undo<F: FnMut()>(pub F, pub bool);

impl<F: FnMut()> Drop for Undo<F> {
    fn drop(&mut self) {
        if self.1 {
            (self.0)();
        }
    }
}

impl Manager {
    pub fn new(vaults: Arc<vault::Manager>, hooks: Arc<dyn Hooks>) -> Arc<Manager> {
        Arc::new(Manager { store: Store::new(), vaults, hooks, state: Mutex::default() })
    }

    pub fn list(self: &Arc<Self>) -> Vec<Status> {
        let list = self.store.all();
        if list.is_empty() {
            return vec![];
        }
        let views: HashMap<String, View> = self.vaults.list().into_iter().map(|v| (v.id.clone(), v)).collect();
        let host = Host::here(detect());
        self.recover();
        let running = self.state.lock().running.clone();
        let look = |vm: Vm| {
            let mut st = Status { notes: host.fit(&vm).1, own: true, ..Default::default() };
            if let Some(p) = running.get(&vm.id) {
                (st.running, st.screen, st.stopping) = (true, !p.sockets.screen.is_empty(), p.stopping_for());
                if p.shown().is_some() {
                    (st.setup, st.setup_text, st.stalled) = (true, p.setup_text(), p.stalled().into());
                }
            }
            if let Some(v) = views.get(&vm.vault_id) {
                (st.unlocked, st.vault_name, st.file, st.exists, st.size) = (v.mounted, v.name.clone(), v.path.clone(), v.exists, v.size);
                (st.key_ready, st.own, st.board, st.other_board) = (v.key_ready, v.own, v.board.clone(), v.other_board);
                st.portable = vm.rev > 0 && vm.storage != "local" && is_machine(&v.path);
                if v.mounted {
                    st.disk_path = in_drive(&v.mount_point, DISK).to_string_lossy().into_owned();
                }
            }
            st.vm = vm;
            st
        };
        list.into_iter().map(look).collect()
    }

    pub(super) fn progress(&self, stage: &str) {
        self.hooks.progress(stage, 0, 0);
    }

    pub(super) fn download(&self, ctx: &Ctx, src: &Source) -> Result<PathBuf> {
        let dest = cache_dir().join(&src.file);
        let good = |p: &Path| src.sha256.is_empty() || util::sha256_file(p).is_ok_and(|s| s == src.sha256);
        if file_size(&dest).is_some_and(|s| s > 0) && good(&dest) {
            return Ok(dest);
        }
        let tmp = cache_dir().join(format!("{}.part", src.file));
        let stage = format!("Downloading {}", src.file);
        http::download(ctx, &src.url, &tmp, |done, total| self.hooks.progress(&stage, done, total))?;
        if !src.sha256.is_empty() {
            self.progress("Checking the download");
            if !good(&tmp) {
                let _ = std::fs::remove_file(&tmp);
                bail!("the download is damaged (checksum differs); try again");
            }
        }
        std::fs::rename(&tmp, &dest)?;
        Ok(dest)
    }

    /// The system that a new machine asks for, when espcrypt has to get it.
    pub(super) fn fetch(&self, ctx: &Ctx, r: &Request) -> Result<Option<PathBuf>> {
        if r.distro.is_empty() || !(r.iso.is_empty() || r.auto) {
            return Ok(None);
        }
        self.progress(&format!("Finding the latest {}", r.distro));
        self.download(ctx, &resolve(ctx, &r.distro, &r.arch, r.auto)?).map(Some)
    }

    /// A new encrypted drive, with the first filesystem that this computer can
    /// make.
    pub(super) fn make_drive(&self, ctx: &Ctx, vm: &Vm, path: String, keyfile_of: &str) -> Result<View> {
        self.progress("Creating the encrypted drive with keyfiles on your espvault");
        let mut last = anyhow!("no filesystem");
        for fs in filesystems(&vm.storage) {
            let r = CreateRequest {
                name: format!("VM {}", vm.name),
                path: path.clone(),
                size_mb: drive_size_mb(vm.disk_gb),
                filesystem: (*fs).into(),
                encryption: if vm.cipher == "max" { "AES(Twofish(Serpent))" } else { "AES" }.into(),
                keyfile_of: keyfile_of.into(),
                one_file: true,
                ..Default::default()
            };
            match self.vaults.create(ctx, r) {
                Ok(v) => return Ok(v),
                Err(e) => last = e,
            }
            let why = format!("{last:#}").to_lowercase();
            if !["size", "format", "filesystem"].iter().any(|w| why.contains(w)) {
                break;
            }
            log!(self, "warn", "[VM] {fs} did not work ({why}), trying the next drive type");
        }
        Err(last)
    }

    /// Takes a drive away that was only just made.
    pub(super) fn unmake(&self, view: &View) {
        let _ = self.vaults.lock(&Ctx::new(), &view.id, false);
        if let Err(e) = self.vaults.destroy(&Ctx::new(), &view.id) {
            log!(self, "warn", "[VM] The unfinished drive stays: {e:#}");
        }
    }

    pub fn create(&self, ctx: &Ctx, mut r: Request) -> Result<Vm> {
        r.clean(&detect())?;
        if self.store.all().iter().any(|v| v.name.eq_ignore_ascii_case(&r.name)) {
            bail!("a machine with this name exists already");
        }
        let download = self.fetch(ctx, &r)?;
        room_for(&r.folder, drive_size_mb(r.disk_gb))?;
        let dir = if r.folder.is_empty() { vault::default_dir() } else { r.folder.clone().into() };
        let path = dir.join(format!("{}{EXT}", vault::safe_name(&r.name)));
        let mut vm = r.machine(download.as_deref());
        let view = self.make_drive(ctx, &vm, path.to_string_lossy().into(), "")?;
        let mut undo = Undo(|| self.unmake(&view), true);
        let disk = in_drive(&view.mount_point, DISK).to_string_lossy().into_owned();
        let size = format!("{}G", vm.disk_gb);
        self.progress("Preparing the virtual disk");
        match download.filter(|_| vm.auto) {
            Some(system) => {
                run_tool(ctx, "qemu-img", &["convert", "-O", "qcow2", &system.to_string_lossy(), &disk])?;
                run_tool(ctx, "qemu-img", &["resize", &disk, &size])?;
            }
            None => drop(run_tool(ctx, "qemu-img", &["create", "-f", "qcow2", &disk, &size])?),
        }
        vm.vault_id.clone_from(&view.id);
        self.commit(&mut vm)?;
        undo.1 = false;
        log!(self, "info", "[VM] {} created on its own encrypted drive", vm.name);
        self.hooks.changed();
        Ok(vm)
    }

    fn lock_drive(&self, vm: &Vm) {
        if let Err(e) = self.vaults.lock(&Ctx::new(), &vm.vault_id, false) {
            log!(self, "warn", "[VM] The drive of {} stays unlocked: {e:#}", vm.name);
        }
    }

    pub fn start(self: &Arc<Self>, ctx: &Ctx, id: &str) -> Result<()> {
        let vm = self.store.get(id)?;
        if self.is_running(&vm.id) {
            bail!("this machine is running already");
        }
        if !self.state.lock().starting.insert(vm.id.clone()) {
            bail!("this machine is starting already");
        }
        let free = || {
            self.state.lock().starting.remove(&vm.id);
        };
        let _started = Undo(free, true);
        let mut view = self.vaults.get(&vm.vault_id).ok().context("the encrypted drive of this machine is missing")?;
        let info = detect();
        if !info.installed {
            bail!("QEMU is not installed yet");
        }
        needs_qemu(&info, &vm.arch)?;
        if !view.mounted {
            if !view.exists {
                bail!("the file of this machine was not found: {}. If you moved it, open it from its new place", view.path);
            }
            self.give_ext(&vm, &view);
            self.progress("Unlocking the drive with your espvault");
            view = self.vaults.unlock(ctx, &vm.vault_id, "")?;
        }
        self.start_on(ctx, vm.clone(), &view, &info).inspect_err(|_| {
            if vm.lock_after && !self.is_running(&vm.id) {
                self.lock_drive(&vm);
            }
        })
    }

    fn start_on(self: &Arc<Self>, ctx: &Ctx, vm: Vm, view: &View, info: &Info) -> Result<()> {
        let disk = in_drive(&view.mount_point, DISK);
        let size = file_size(&disk).context("the virtual disk is missing in the drive")?;
        let mut vm = self.sync(vm, view)?;
        needs_qemu(info, &vm.arch)?;
        usb::make_ready(ctx, &vm, &*self.hooks);
        self.free_ssh_port(&mut vm);
        let mut paths = Paths { disk: disk.to_string_lossy().into(), disc_first: size < 1 << 30 || vm.boot_disc, ..Default::default() };
        if Path::new(&vm.iso).is_file() {
            disc_fits(&vm)?;
            paths.iso = Some(vm.iso.clone());
        }
        let stick = windows_stick(&vm, paths.disc_first);
        if !stick.is_empty() && paths.iso.is_some() {
            paths.unattend = Some(put_stick(&vm, &stick)?);
        }
        paths.uefi = uefi::find(&vm.arch)?;
        paths.vars = uefi::prepare_vars(&view.mount_point, &vm.arch, &paths.uefi).map(|p| p.to_string_lossy().into());
        paths.shares = self.shares(&vm);
        let (mut launched, notes) = Host::here(info.clone()).fit(&vm);
        for n in notes {
            log!(self, "info", "[VM] {}: {n}", vm.name);
        }
        let first = vm.auto && !vm.seeded;
        let setup = first.then(|| new_setup(&mut launched));
        let served = setup.as_ref().map(|s| seed::serve(&vm, 0, s.clone())).transpose().context("could not prepare the automatic install")?;
        let port = served.as_ref().map(|s| s.port);
        let mut launch = build_launch(&launched, &paths, first, port, setup.as_ref().and_then(|s| s.serial.as_deref()))?;
        let sockets = launch.sockets(&vm, self.hooks.in_app());
        let mut cmd = hidden(bundle::binary(&launch.binary, &vm));
        own_group(&mut cmd).args(bundle::args(&launch.binary, launch.args));
        let p = Proc::start(&mut cmd, sockets.clone(), setup.clone(), None).inspect_err(|_| sockets.close())?;
        let mut here = Here {
            id: vm.id.clone(),
            qemu: p.pid,
            began: began(p.pid),
            dir: sockets.dir.clone(),
            control: sockets.control.clone(),
            screen: sockets.screen.clone(),
            agent: sockets.agent.clone(),
            serial: setup.as_ref().and_then(|s| s.serial.as_ref()).map(|s| s.to_string_lossy().into()).unwrap_or_default(),
            seed: port.unwrap_or(0),
            setup: p.shown().is_some(),
            slow: setup.as_ref().is_some_and(|s| s.slow),
            started: unix_now(),
            ..Default::default()
        };
        here.take();
        self.state.lock().running.insert(vm.id.clone(), p.clone());
        if std::mem::take(&mut vm.boot_disc) {
            let _ = self.store.save(&vm);
        }
        log!(self, "info", "[VM] {} started", vm.name);
        self.hooks.changed();
        if setup.is_some() {
            self.wait_for_setup(&vm.id, &p);
        }
        if vm.windows() && paths.iso.is_some() && paths.disc_first {
            let p = p.clone();
            std::thread::spawn(move || press_any_key(&p));
        }
        let me = self.clone();
        std::thread::spawn(move || {
            p.ended.wait();
            drop(served);
            here.forget();
            sockets.close();
            me.ended(&vm, true);
            log!(me, "info", "[VM] {} stopped", vm.name);
            me.hooks.changed();
        });
        Ok(())
    }

    fn ended(&self, vm: &Vm, mine: bool) {
        let restarting = {
            let mut s = self.state.lock();
            s.running.remove(&vm.id);
            s.restarting.contains(&vm.id)
        };
        if mine && !restarting {
            self.lock_after(&vm.id);
        }
    }

    /// Watches a setup, and restarts the machine when it is ready.
    fn wait_for_setup(self: &Arc<Self>, id: &str, p: &Arc<Proc>) {
        let watched = p.clone();
        std::thread::spawn(move || watch_setup(&watched, true));
        let (me, id, p) = (self.clone(), id.to_string(), p.clone());
        std::thread::spawn(move || {
            let ready = || p.setup.as_ref().is_some_and(|s| s.ready.load(SeqCst));
            while !ready() && !p.gone(Duration::from_millis(200)) {}
            if ready() {
                me.finish_setup(&id, &p);
            }
        });
    }

    /// Restarts a machine that is set up into its new system, unless it was
    /// switched off in the meantime.
    fn finish_setup(self: &Arc<Self>, id: &str, p: &Arc<Proc>) {
        let Ok(mut vm) = self.store.get(id) else { return };
        {
            let mut s = self.state.lock();
            s.restarting.insert(id.into());
            if p.stopping_for() > 0 {
                s.halt.insert(id.into());
            }
        }
        let halted = || self.state.lock().halt.contains(id);
        let end = || {
            let running = {
                let mut s = self.state.lock();
                s.restarting.remove(id);
                s.halt.remove(id);
                s.running.contains_key(id)
            };
            if !running {
                self.lock_after(id);
            }
            self.hooks.changed();
        };
        let _end = Undo(end, true);
        vm.seeded = true;
        if let Err(e) = self.commit(&mut vm) {
            log!(self, "warn", "[VM] The settings of {} could not be saved: {e:#}", vm.name);
        }
        log!(self, "info", "[VM] {} is set up; restarting into it", vm.name);
        if let Err(e) = p.end_setup() {
            log!(self, "error", "[VM] {}: {e:#}", vm.name);
            return;
        }
        for _ in 0..50 {
            if !self.state.lock().running.contains_key(id) {
                break;
            }
            util::sleep_ms(100);
        }
        if halted() {
            return;
        }
        if let Err(e) = self.start(&Ctx::new(), id) {
            log!(self, "error", "[VM] {} is ready but did not open: {e:#}", vm.name);
            return;
        }
        if halted()
            && let Some(p) = self.find(id)
        {
            let _ = p.end();
        }
    }

    // Machines that run without this program having started them.

    fn recover(self: &Arc<Self>) {
        for h in Here::all() {
            let known = |s: &State| s.running.contains_key(&h.id) || s.restarting.contains(&h.id) || s.starting.contains(&h.id);
            if known(&self.state.lock()) {
                continue;
            }
            if !h.alive() {
                if !h.owned() {
                    h.forget();
                }
                continue;
            }
            let Ok(vm) = self.store.get(&h.id) else { continue };
            let p = Proc::found(&h);
            {
                let mut s = self.state.lock();
                if known(&s) {
                    continue;
                }
                s.running.insert(h.id.clone(), p.clone());
            }
            let me = self.clone();
            std::thread::spawn(move || me.follow(&vm, &p, h));
        }
    }

    /// Waits for the end of a machine that another espcrypt started. When that
    /// espcrypt is gone, this one does its work.
    fn follow(self: &Arc<Self>, vm: &Vm, p: &Arc<Proc>, mut h: Here) {
        let (mut mine, mut served) = (false, None);
        if p.setup.is_some() {
            // Only to see how it goes.
            let p = p.clone();
            std::thread::spawn(move || watch_setup(&p, false));
        }
        let mut round = 0;
        while h.is_still(round) {
            if !mine && round % 7 == 0 && !h.owned() {
                mine = true;
                h.take();
                if let Some(s) = &p.setup {
                    served = seed::serve(vm, h.seed, s.clone()).ok();
                    self.wait_for_setup(&vm.id, p);
                }
            }
            round += 1;
            util::sleep_ms(700);
        }
        drop(served);
        p.ended.open();
        if mine {
            h.forget();
        }
        self.ended(vm, mine);
        self.hooks.changed();
    }

    fn lock_after(&self, id: &str) {
        if let Ok(vm) = self.store.get(id)
            && vm.lock_after
            && self.vaults.get(&vm.vault_id).is_ok_and(|v| v.mounted)
        {
            self.lock_drive(&vm);
        }
    }

    /// A machine that runs on this computer, whoever started it.
    pub(super) fn find(self: &Arc<Self>, id: &str) -> Option<Arc<Proc>> {
        self.recover();
        self.state.lock().running.get(id).cloned()
    }

    pub fn is_running(self: &Arc<Self>, id: &str) -> bool {
        self.find(id).is_some()
    }

    /// The name of a machine that runs, and the socket of its screen.
    pub fn screen(self: &Arc<Self>, id: &str) -> Result<(String, String)> {
        if let Some(r) = super::runner::find_run(id).filter(|r| !r.screen.is_empty()) {
            return Ok((r.name, r.screen));
        }
        let vm = self.store.get(id).ok().context("this machine is not running")?;
        let p = self.find(id).context("this machine is not running")?;
        ensure!(!p.sockets.screen.is_empty(), "{} has no screen to show here", vm.name);
        Ok((vm.name, p.sockets.screen.clone()))
    }

    pub fn stop(self: &Arc<Self>, id: &str, force: bool) -> Result<()> {
        let vm = self.store.get(id)?;
        let p = self.find(&vm.id);
        let restarting = {
            let mut s = self.state.lock();
            let r = s.restarting.contains(&vm.id);
            if r {
                s.halt.insert(vm.id.clone());
            }
            r
        };
        let Some(p) = p else {
            return if restarting { Ok(()) } else { Err(anyhow!("this machine is not running")) };
        };
        let r = if force { p.force() } else { p.shut_down() };
        self.hooks.changed();
        r
    }

    /// Before the drive of a machine locks, it is switched off.
    pub fn stop_for_vault(self: &Arc<Self>, ctx: &Ctx, vault_id: &str) {
        let Some(vm) = self.store.all().into_iter().find(|v| v.vault_id == vault_id) else { return };
        let Some(p) = self.find(&vm.id) else {
            let mut s = self.state.lock();
            if s.restarting.contains(&vm.id) {
                s.halt.insert(vm.id);
            }
            return;
        };
        log!(self, "info", "[VM] Shutting down the machine before its drive locks");
        let _ = self.stop(&vm.id, false);
        if !p.gone(25 * SECOND) {
            let _ = self.stop(&vm.id, true);
            for _ in 0..60 {
                if ctx.done() || p.gone(SECOND / 10) {
                    break;
                }
            }
        }
        util::sleep_ms(700);
    }

    /// Waits until a machine is off, also when it starts again by itself.
    pub fn wait(self: &Arc<Self>, ctx: &Ctx, id: &str) {
        let Ok(vm) = self.store.get(id) else { return };
        while !ctx.done() {
            if let Some(p) = self.find(&vm.id) {
                p.gone(SECOND);
            } else if !self.state.lock().restarting.contains(&vm.id) {
                return;
            }
            util::sleep_ms(100);
        }
    }

    pub fn delete(self: &Arc<Self>, ctx: &Ctx, id: &str, remove_drive: bool) -> Result<Option<String>> {
        let vm = self.store.get(id)?;
        if self.is_running(&vm.id) {
            bail!("stop the machine first");
        }
        let mut left = None;
        if let Ok(v) = self.vaults.get(&vm.vault_id) {
            if remove_drive {
                left = self.vaults.destroy(ctx, &vm.vault_id)?;
            } else {
                self.vaults.lock(ctx, &vm.vault_id, false)?;
                if vm.rev > 0 && is_machine(&v.path) {
                    self.vaults.forget(&vm.vault_id)?;
                }
            }
        }
        self.store.remove(&vm.id)?;
        if super::ID.is_match(&vm.id) {
            let _ = std::fs::remove_file(serial_file(&vm.id));
            let _ = std::fs::remove_dir_all(cache_dir().join(format!("unattend-{}", vm.id)));
        }
        self.hooks.changed();
        Ok(left)
    }

    pub fn set_up_again(self: &Arc<Self>, id: &str) -> Result<()> {
        let mut vm = self.store.get(id)?;
        if self.is_running(&vm.id) {
            bail!("shut the machine down first");
        }
        vm.again()?;
        self.commit(&mut vm)?;
        self.hooks.changed();
        Ok(())
    }

    pub fn update(self: &Arc<Self>, new: &Vm) -> Result<()> {
        let mut vm = self.store.get(&new.id)?;
        if self.is_running(&vm.id) {
            bail!("stop the machine to change it");
        }
        vm.change(new)?;
        vm.lock_after = new.lock_after;
        let name = clean_name(&new.name);
        if !name.is_empty() && name != vm.name {
            if self.store.all().iter().any(|o| o.id != vm.id && o.name.eq_ignore_ascii_case(&name)) {
                bail!("a machine with this name exists already");
            }
            vm.name = name;
            let _ = self.vaults.rename(&vm.vault_id, &format!("VM {}", vm.name));
        }
        self.commit(&mut vm)?;
        self.hooks.changed();
        Ok(())
    }

    /// Sets SSH up in a machine that runs, see set_up.
    pub fn set_up_ssh(self: &Arc<Self>, ctx: &Ctx, id: &str, s: SshSetup, show: &dyn Fn(&str)) -> Result<Vm> {
        let vm = self.store.get(id)?;
        let p = self.find(&vm.id).context("start the machine first")?;
        if p.shown().is_some() {
            bail!("the machine is still being set up; try again when it is ready");
        }
        let done = set_up(ctx, &vm, &p.sockets.agent, s, show)?;
        // Keeps what changed in the meantime.
        let mut vm = self.store.get(id)?;
        vm.take_ssh(done);
        self.commit(&mut vm)?;
        self.hooks.changed();
        Ok(vm)
    }

    /// A port for SSH that is free now, and the machine keeps it.
    fn free_ssh_port(&self, vm: &mut Vm) {
        if vm.ssh_port <= 0 || port_free(vm.ssh_port) {
            return;
        }
        if let Ok(p) = free_port() {
            vm.ssh_port = p.into();
            if let Err(e) = self.store.save(vm) {
                log!(self, "warn", "[VM] The SSH port of {} could not be saved: {e:#}", vm.name);
            }
        }
    }

    /// The open vaults that the user lets this machine use.
    pub(super) fn shares(&self, vm: &Vm) -> Vec<Share> {
        let own: HashSet<String> = self.store.all().into_iter().map(|v| v.vault_id).collect();
        let open = self.vaults.list().into_iter().filter(|v| !own.contains(&v.id) && v.mounted && !v.mount_point.is_empty());
        let tag = |name: &str| format!("vault-{}", NOT_IN_WORD.replace_all(name, "-").trim_matches('-'));
        open.filter(|v| vm.shares.contains(&share_key(v))).map(|v| Share { tag: cut(&tag(&v.name), 30).into(), path: v.mount_point.clone() }).collect()
    }

    // The settings, here and on the drive.

    fn save(&self, vm: &Vm) -> Result<()> {
        self.store.save(vm)?;
        if let Ok(v) = self.vaults.get(&vm.vault_id)
            && v.mounted
            && let Err(e) = file::write(&v.mount_point, vm)
        {
            log!(self, "warn", "[VM] The settings of {} could not be written into its file: {e:#}", vm.name);
        }
        Ok(())
    }

    pub(super) fn commit(&self, vm: &mut Vm) -> Result<()> {
        *vm = vm.next();
        self.save(vm)
    }

    fn unique_name(&self, name: &str, id: &str) -> String {
        let used: Vec<String> = self.store.all().into_iter().filter(|v| v.id != id).map(|v| v.name.to_lowercase()).collect();
        let mut names = std::iter::once(name.to_string()).chain((2..).map(|n| format!("{name} {n}")));
        names.find(|n| !used.contains(&n.to_lowercase())).unwrap_or_default()
    }

    /// The newest settings: those of the drive, or those of this computer.
    pub(super) fn sync(&self, mut vm: Vm, view: &View) -> Result<Vm> {
        let Some(f) = file::read(&view.mount_point)? else {
            self.commit(&mut vm)?;
            return Ok(vm);
        };
        let other = f.machine.id != vm.id;
        let (there, here) = ((f.rev, f.changed), (vm.rev, vm.changed));
        if other || there > here {
            vm = f.machine.apply(vm, &view.path);
            vm.name = self.unique_name(&vm.name, &vm.id);
            (vm.rev, vm.changed) = there;
            let _ = self.vaults.rename(&vm.vault_id, &format!("VM {}", vm.name));
            log!(self, "info", "[VM] {}: settings read from its file", vm.name);
            if other { self.commit(&mut vm)? } else { self.store.save(&vm)? }
        } else if there.0 < here.0 || there.1 < here.1 {
            self.save(&vm)?;
        }
        Ok(vm)
    }

    /// Opens the file of a machine that this computer may not know yet.
    pub fn open_file(&self, ctx: &Ctx, path: &str, keyfile: Option<i64>) -> Result<Opened> {
        let path = std::path::absolute(path)?.to_string_lossy().into_owned();
        let known: Option<View> = self.vaults.list().into_iter().find(|v| same_path(&v.path, &path));
        if let Some(vm) = known.as_ref().and_then(|v| self.store.all().into_iter().find(|vm| vm.vault_id == v.id)) {
            return Ok(Opened::Machine(Box::new(vm), false));
        }
        self.progress(&format!("Opening {}", util::base(&path)));
        let view = match self.vaults.open_file(ctx, &path, "", keyfile, false)? {
            vault::Opened::Vault(v) => *v,
            vault::Opened::Choose(c) => return Ok(Opened::Choose(c)),
        };
        let vm = self.adopt(&view).inspect_err(|_| {
            let _ = self.vaults.lock(ctx, &view.id, false);
            if known.is_none() {
                let _ = self.vaults.forget(&view.id);
            }
        })?;
        let _ = self.vaults.rename(&view.id, &format!("VM {}", vm.name));
        if !detect().has(&vm.arch) {
            self.lock_drive(&vm);
        }
        log!(self, "info", "[VM] {} opened from {path}", vm.name);
        self.hooks.changed();
        Ok(Opened::Machine(Box::new(vm), true))
    }

    fn adopt(&self, view: &View) -> Result<Vm> {
        if view.mount_point.is_empty() {
            bail!("this computer cannot read the drive inside this file. On the computer where it was made, choose “Make portable” first");
        }
        let has_disk = in_drive(&view.mount_point, DISK).exists();
        let Some(f) = file::read(&view.mount_point)? else {
            if has_disk {
                bail!("this machine still misses its settings. Start it once with this espcrypt on the computer where it was made, then copy the file again");
            }
            bail!("there is no virtual machine in this file");
        };
        if !has_disk {
            bail!("the virtual disk is missing in this file");
        }
        let there = f.machine.id.clone();
        let mut id = if super::ID.is_match(&there) { there.clone() } else { new_id() };
        if let Some(mut old) = self.store.get(&id).ok().filter(|o| o.id == id) {
            if self.vaults.get(&old.vault_id).is_ok_and(|v| v.exists) {
                id = new_id();
            } else {
                let _ = self.vaults.forget(&old.vault_id);
                old.vault_id.clone_from(&view.id);
                self.store.save(&old)?;
                return self.sync(old, view);
            }
        }
        let mut vm = f.machine.apply(Vm { id: id.clone(), vault_id: view.id.clone(), ..Default::default() }, &view.path);
        vm.name = self.unique_name(&vm.name, &id);
        (vm.rev, vm.changed) = (f.rev, f.changed);
        if vm.ssh_port == 0 {
            vm.ssh_port = free_port().map_or(0, i64::from);
        }
        if id == there { self.store.save(&vm)? } else { self.commit(&mut vm)? }
        Ok(vm)
    }

    /// A drive from an older version gets the name of a machine file.
    fn give_ext(&self, vm: &Vm, view: &View) {
        if is_machine(&view.path) {
            return;
        }
        let to = free_file(Path::new(&view.path).parent().unwrap_or(Path::new("")), &vm.name);
        match self.vaults.move_file(&view.id, &to) {
            Ok(()) => log!(self, "info", "[VM] {} is now the file {to}", vm.name),
            Err(e) => log!(self, "warn", "[VM] {} keeps its old file name: {e:#}", vm.name),
        }
    }

    /// Copies a machine to a drive that every computer can read.
    pub fn make_portable(self: &Arc<Self>, ctx: &Ctx, id: &str) -> Result<Vm> {
        let vm = self.store.get(id)?;
        if self.is_running(&vm.id) {
            bail!("shut the machine down first");
        }
        let mut old = self.vaults.get(&vm.vault_id).ok().context("the encrypted drive of this machine is missing")?;
        if vm.storage != "local" {
            bail!("this machine already works on every computer");
        }
        let dir = Path::new(&old.path).parent().unwrap_or(Path::new("")).to_path_buf();
        room_for(&dir.to_string_lossy(), drive_size_mb(vm.disk_gb))?;
        if !old.mounted {
            self.progress("Unlocking the drive with your espvault");
            old = self.vaults.unlock(ctx, &vm.vault_id, "")?;
        }
        let _lock = Undo(|| drop(self.vaults.lock(&Ctx::new(), &old.id, false)), true);
        let mut next = Vm { storage: "any".into(), ..vm.clone() };
        let view = self.make_drive(ctx, &next, free_file(&dir, &vm.name), &old.id)?;
        // Its keyfile is the one of the old drive, so that stays.
        let unmake = || {
            let _ = self.vaults.lock(&Ctx::new(), &view.id, false);
            let _ = std::fs::remove_file(&view.path);
            let _ = self.vaults.forget(&view.id);
        };
        let mut undo = Undo(unmake, true);
        self.copy_drive(ctx, &old.mount_point, &view.mount_point)?;
        next.vault_id.clone_from(&view.id);
        self.commit(&mut next)?;
        if let Err(e) = file::read(&view.mount_point).and_then(|f| f.context("no machine settings in this file")) {
            let _ = self.store.save(&vm);
            return Err(e);
        }
        undo.1 = false;
        let _ = self.vaults.rename(&old.id, &format!("VM {} (old drive)", vm.name));
        self.lock_drive(&next);
        log!(self, "info", "[VM] {} now works on every computer: {}", vm.name, view.path);
        self.hooks.changed();
        Ok(next)
    }

    fn copy_drive(&self, ctx: &Ctx, from: &str, to: &str) -> Result<()> {
        let (src, dst) = (in_drive(from, DISK), in_drive(to, DISK));
        let total = file_size(&src).context("the virtual disk is missing in the drive")? as i64;
        let (a, b) = (src.to_string_lossy(), dst.to_string_lossy());
        let end = super::gate::Gate::default();
        std::thread::scope(|s| {
            s.spawn(|| {
                while !end.within(SECOND / 2) {
                    if let Some(done) = file_size(&dst) {
                        self.hooks.progress("Copying the machine", (done as i64).min(total * 99 / 100), total);
                    }
                }
            });
            let r = run_tool(ctx, "qemu-img", &["convert", "-f", "qcow2", "-O", "qcow2", &a, &b]);
            end.open();
            r
        })?;
        self.progress("Checking the copy");
        run_tool(ctx, "qemu-img", &["compare", "-f", "qcow2", "-F", "qcow2", &a, &b]).context("the copy is not the same as the original")?;
        for v in util::files_like(&in_drive(from, ""), "vars", ".fd") {
            std::fs::write(in_drive(to, &v.file_name().unwrap_or_default().to_string_lossy()), std::fs::read(&v)?)?;
        }
        Ok(())
    }

    /// Follows a change of the USB devices of a machine: the new ones are made
    /// ready for it, and those that no machine has any more go back to this
    /// computer.
    pub fn hand_usb(&self, ctx: &Ctx, before: &[String], after: &[String]) -> Result<()> {
        let used: Vec<String> = self.store.all().into_iter().flat_map(|v| v.usb).chain(after.iter().cloned()).collect();
        let back: Vec<String> = before.iter().filter(|id| !used.contains(id)).cloned().collect();
        usb::share_usb(ctx, after, &back)
    }
}

fn is_machine(path: &str) -> bool {
    path.to_lowercase().ends_with(EXT)
}

pub(super) fn port_free(port: i64) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port as u16)).is_ok()
}

fn serial_file(id: &str) -> PathBuf {
    cache_dir().join(format!("serial-{id}.log"))
}

/// For a new system. It runs without a screen while espcrypt tells how it goes;
/// a machine with its own graphics card shows that itself.
pub(super) fn new_setup(vm: &mut Vm) -> Arc<Setup> {
    let mut s = Setup { since: unix_now(), slow: super::qemu::accel_for(&vm.arch) == "tcg", ..Default::default() };
    if vm.gpu != "passthrough" {
        vm.gpu = "none".into();
        let file = serial_file(&vm.id);
        let _ = std::fs::remove_file(&file);
        s.serial = Some(file);
    }
    Arc::new(s)
}

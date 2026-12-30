//! Servers, and the virtual machines there and on this computer.
//!
//! Most of it is in App::servers, drives, machines and remote. Pages reach what
//! is on a server through servers_on, drives_on and machines_on, which check
//! that it belongs to the chosen espvault: another one can be chosen while a page
//! still shows the old one.

use super::*;
use crate::keys::Alg;
use crate::machine::{Opened, Request, SshSetup, Status, Vm};
use crate::server::{Entry as FileEntry, Fail, Setup, SetupRequest, SetupState, Traffic, View};
use crate::ssh::{agent as ssh_agent, config as ssh_config};
use anyhow::{Context, bail};

/// A machine that did not answer is left alone for a while: on Windows a closed
/// port takes seconds to say so.
const QUIET: Duration = secs(15);

#[derive(Default)]
pub(super) struct Now {
    setup: Option<Arc<Setup>>,
    /// The servers where what was left from last time is put away.
    recovered: HashSet<String>,
    /// Stops setting up SSH in a machine.
    ssh: Option<Ctx>,
    quiet: HashMap<String, Instant>,
    /// By server, for the board that has them.
    tries: HashMap<String, Try>,
    tried_for: String,
}

/// How often in a row a server was tried by itself.
#[derive(Default)]
struct Try {
    busy: bool,
    /// It can wait for a yes on the board, and everything else with it.
    slow: bool,
    failed: u32,
    /// None: not before the board is opened again.
    next: Option<Instant>,
}

/// What answers at an address that somebody typed.
#[derive(Clone, Default)]
pub struct Probed {
    pub request: SetupRequest,
    pub fingerprint: String,
    /// The name of the server, when it is here already.
    pub known: Option<String>,
    /// About an address that could not be checked from here.
    pub note: String,
}

fn entry_name(name: &str) -> Result<&str> {
    match name.trim() {
        "" => bail!("type a name"),
        n if n == "." || n == ".." || n.contains(['/', '\0']) => bail!("a name cannot contain /"),
        n => Ok(n),
    }
}

/// Where the folder is, or the folder of the user without it.
fn home(folder: &str) -> String {
    let home = dirs::home_dir().unwrap_or_default();
    let dir = home.join(folder);
    if dir.is_dir() { dir } else { home }.to_string_lossy().into_owned()
}

impl App {
    pub(super) fn own_server(&self, id: &str) -> Result<()> {
        self.servers.records.mine(id)
    }

    pub fn servers_on(&self, id: &str) -> Result<&Arc<server::Servers>> {
        self.own_server(id).map(|()| &self.servers)
    }

    pub fn drives_on(&self, id: &str) -> Result<&Arc<server::Drives>> {
        self.own_server(id).map(|()| &self.drives)
    }

    pub fn machines_on(&self, id: &str) -> Result<&Arc<machine::Remote>> {
        self.own_server(id).map(|()| &self.remote)
    }

    /// Closes everything of a board, or of all of them.
    pub(super) fn close_servers(&self, serial: &str, stop_machines: bool) {
        self.stop_copies();
        self.close_files(serial, !stop_machines);
        if stop_machines {
            let ctx = Ctx::new().within(secs(40));
            machine::stop_running(&ctx, |s| serial.is_empty() || s.board == serial);
        }
        if serial.is_empty() {
            self.drives.close_all(&Ctx::new().within(secs(120)), "");
        }
        self.servers.close_for(serial);
    }

    pub(super) fn watch_servers(&self) {
        self.go(|a| {
            a.drives.clean_stale(&a.ctx);
            a.emit(Event::Vaults);
        });
        self.drives.watch(&self.ctx);
    }

    /// Connects with every server of the chosen board when that is open, and goes
    /// on trying those that do not answer, also while no window is there.
    pub(super) fn keep_servers(&self) {
        while self.ctx.sleep(secs(1)) {
            let e = self.active().filter(|e| {
                self.settings().auto_connect && !self.rom_busy() && !self.aside() && e.device.last_status(secs(60)).is_some_and(|st| st.unlocked)
            });
            let Some((e, list)) = e.and_then(|e| Some((e, self.servers.list().ok()?))) else {
                self.server.lock().tries.retain(|_, t| t.busy);
                continue;
            };
            let mut now = self.server.lock();
            if now.tried_for != e.id {
                now.tried_for.clone_from(&e.id);
                now.tries.retain(|_, t| t.busy);
            }
            // Those at home first: a sign-in elsewhere can ask something.
            let mut list: Vec<_> = list.iter().filter(|s| !s.health.connected).collect();
            list.sort_by_key(|s| !s.inside);
            for s in list {
                let others = now.tries.iter().any(|(id, t)| t.busy && *id != s.id && (t.slow || !s.inside));
                let t = now.tries.entry(s.id.clone()).or_insert_with(|| Try { next: Some(Instant::now()), ..Try::default() });
                if t.busy || others || t.next.is_none_or(|at| Instant::now() < at) {
                    continue;
                }
                (t.busy, t.slow) = (true, !s.inside);
                let (id, name) = (s.id.clone(), s.name.clone());
                self.go(move |a| a.try_server(&id, &name));
            }
        }
    }

    fn try_server(&self, id: &str, name: &str) {
        let r = self.check_server(id);
        let mut now = self.server.lock();
        let Some(t) = now.tries.get_mut(id) else { return };
        t.busy = false;
        match r {
            Ok(_) => (t.failed, t.next) = (0, Some(Instant::now() + secs(5))),
            Err(e) => {
                t.failed += 1;
                // Another key, or a no on the board, stays that way.
                let again = server::offline(&e) || self.ctx.done() || format!("{e:#}").contains("timed out");
                t.next = again.then(|| Instant::now() + secs([5, 10, 20, 40][(t.failed as usize - 1).min(3)]));
                if t.failed > 1 {
                    return;
                }
                let then = if again { "; trying again until it does" } else { "" };
                say!(self, "warn", "[Server] Could not connect to {name} by itself{then}: {e:#}");
            }
        }
        drop(now);
        self.emit(Event::Servers);
    }

    /// The machines on servers run in processes of their own, which leave notes
    /// about what went wrong.
    pub(super) fn watch_machines(&self) {
        while self.ctx.sleep(secs(3)) {
            for note in self.remote.take_notes() {
                self.notify("Virtual machine", &note, "machines");
                self.emit(Event::Warn(note));
                self.emit(Event::Machines);
            }
        }
    }

    /// Asks a server how it is. The first time, what was left there from last
    /// time is put away too.
    pub fn check_server(&self, id: &str) -> Result<View> {
        let (view, res) = self.servers_on(id)?.check(&self.ctx.within(secs(25)), id);
        res?;
        let view = view.context(Fail::NoServer)?;
        if self.server.lock().recovered.insert(view.id.clone()) {
            let v = view.clone();
            self.go(move |a| a.recover_server(&v));
        }
        Ok(view)
    }

    /// Something still waits here until the server answers.
    pub(super) fn recover_later(&self, id: &str) {
        self.server.lock().recovered.remove(id);
    }

    fn recover_server(&self, v: &View) {
        match self.servers.recover(&self.ctx, &v.id) {
            Ok(0) => {}
            Ok(n) => {
                say!(self, "info", "[Server] {n} changed file(s) from last time are on {} now", v.name);
                self.emit(Event::Servers);
            }
            Err(e) => {
                say!(self, "warn", "[Server] Some changes from last time are not on {} yet: {e:#}", v.name);
                self.recover_later(&v.id);
            }
        }
        if self.drives.recover(&self.ctx, &v.id).is_err() {
            self.recover_later(&v.id);
        }
        self.emit(Event::Vaults);
    }

    // ---- Adding one ----

    pub fn probe_server(&self, mut r: SetupRequest) -> Result<Probed> {
        for s in [&mut r.password, &mut r.sudo_password, &mut r.key_passphrase] {
            *s = Default::default();
        }
        server::clean_request(&mut r)?;
        let (line, note) = server::probe(&self.ctx.within(secs(30)), &r)?;
        let fingerprint = server::fingerprint(&line);
        let list = self.servers.list().unwrap_or_default();
        let known = list.into_iter().find(|s| s.fingerprint == fingerprint).map(|s| s.name);
        r.host_key = line;
        Ok(Probed { request: r, fingerprint, known, note })
    }

    pub fn start_server_setup(&self, r: SetupRequest) -> Result<SetupState> {
        self.close_server_setup();
        let me = self.me.clone();
        let changed = move |_: &SetupState| {
            if let Some(a) = me.upgrade() {
                a.emit(Event::Setup);
            }
        };
        let s = self.servers.new_setup(r, changed)?;
        self.server.lock().setup = Some(s.clone());
        let run = s.clone();
        self.go(move |a| drop(run.run(&a.ctx)));
        Ok(s.state())
    }

    /// The setup that goes on, also when its page was left meanwhile.
    pub fn server_setup(&self) -> Option<SetupState> {
        let s = self.server.lock().setup.clone();
        s.map(|s| s.state())
    }

    pub fn retry_server_setup(&self, r: SetupRequest) -> Result<()> {
        let s = self.server.lock().setup.clone().context("start the wizard again")?;
        self.go(move |a| drop(s.retry(&a.ctx, &r)));
        Ok(())
    }

    pub fn close_server_setup(&self) {
        let s = self.server.lock().setup.take();
        if let Some(s) = s {
            s.close(&self.ctx.within(secs(20)));
        }
    }

    pub fn choose_server_key(&self) -> Result<String> {
        let ask = Files::new("Choose the private key you use for this server").at(home(".ssh")).later();
        self.pick(Files { hidden: true, ..ask })
    }

    pub fn remove_server(&self, id: &str, o: server::RemoveOptions) -> Result<()> {
        self.own_server(id)?;
        if let Some(s) = machine::running().into_iter().find(|s| s.server == id) {
            bail!("{} still runs from this server; shut it down first", s.name);
        }
        if let Some(v) = self.vaults.list().into_iter().find(|v| v.server == id && v.mounted) {
            bail!("the vault {} from this server is still open; lock it first", v.name);
        }
        self.servers.remove(&self.ctx, id, o)?;
        if self.settings().backup_server == id {
            self.set_backup_server(None)?;
        }
        Ok(())
    }

    // ---- Files ----

    /// Where to start in a place.
    pub fn place_home(&self, place: &str) -> Result<String> {
        match place.strip_prefix("files:") {
            Some(id) => self.servers.files(id)?.home(&self.ctx),
            None if place == server::LOCAL => Ok(home("")),
            None => Ok("/".into()),
        }
    }

    pub fn list_folder(&self, place: &str, dir: &str) -> Result<Vec<FileEntry>> {
        self.servers.place(place)?.list(&self.ctx.within(secs(60)), dir).map_err(|e| {
            let io = e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>()).any(|i| i.kind() == std::io::ErrorKind::NotFound);
            if io || server::is(&e, Fail::NotThere) { e.context("SERVER_NO_FOLDER: this folder is no longer there") } else { e }
        })
    }

    /// Gives the name as it became.
    pub fn make_folder(&self, place: &str, dir: &str, name: &str) -> Result<String> {
        let name = entry_name(name)?;
        let fs = self.servers.place(place)?;
        fs.mkdir(&self.ctx, &fs.join(dir, name))?;
        Ok(name.into())
    }

    pub fn rename_entry(&self, place: &str, path: &str, name: &str) -> Result<String> {
        let name = entry_name(name)?;
        let fs = self.servers.place(place)?;
        let (dir, old) = fs.split(path);
        if old != name {
            fs.rename(&self.ctx, path, &fs.join(&dir, name), false)?;
        }
        Ok(name.into())
    }

    pub fn choose_uploads(&self, folder: bool) -> Result<Vec<String>> {
        if folder {
            return Ok(vec![self.pick_folder(Files::new("Choose a folder to upload"))?]);
        }
        self.pick_many(Files::new("Choose files to upload").later())
    }

    pub fn choose_download_folder(&self) -> Result<String> {
        self.pick_folder(Files::new("Where should the files go?").at(home("Downloads")))
    }

    /// Opens a file of a server in the program for it; what is saved there goes
    /// back to the server.
    pub fn open_server_file(&self, place: &str, path: &str) -> Result<server::OpenFile> {
        let (_, name) = self.servers.place(place)?.split(path);
        let text = format!("Opening {name}…");
        self.progress("server", 0, 0, &text);
        let f = self.servers.open_for_edit(&self.ctx, place, path, &|n, all| self.progress("server", n, all, &text))?;
        self.open_path(&f.local);
        Ok(f)
    }

    // ---- Vaults on a server ----

    pub(super) fn vault_taken(&self, server: &str, id: &str) {
        for v in self.vaults.registry().iter().filter(|v| v.server == server && v.server_item == id) {
            let body = "That computer took it over, so changes you make here are no longer saved. Lock it here.";
            self.notify(&format!("{} was opened on another computer", v.name), body, "vaults");
            self.emit(Event::Vaults);
        }
        self.emit(Event::Servers);
    }

    /// take is for one that another computer has open.
    pub fn open_server_vault(&self, server: &str, id: &str, take: bool, password: &str) -> Result<vault::View> {
        let _busy = self.busy(screen::VAULT, &screen::far(server, id), "", "open");
        self.make_way(server::CONTAINERS, server, id);
        let v = self.drives_on(server)?.open(&self.ctx, server, id, take, password);
        self.emit(Event::Servers);
        let v = v?;
        self.reveal_open(&v);
        Ok(v)
    }

    // ---- Machines ----

    /// Starts one of this computer, or of a server; take is for one that
    /// another computer runs.
    pub fn start_machine(&self, server: Option<&str>, id: &str, take: bool) -> Result<()> {
        let Some(s) = server else {
            let _busy = self.busy(screen::MACHINE, id, "", "open");
            return self.machines.start(&self.ctx, id);
        };
        let _busy = self.busy(screen::MACHINE, &screen::far(s, id), "", "open");
        self.make_way(server::MACHINES, s, id);
        self.machines_on(s)?.start(&self.ctx, s, id, take)
    }

    pub fn stop_machine(&self, server: Option<&str>, id: &str, force: bool) -> Result<()> {
        match server {
            Some(_) => self.remote.stop(id, force),
            None => self.machines.stop(id, force),
        }
    }

    /// Where ssh finds the keys of the espvault, when its settings do not say so.
    pub fn ssh_command(vm: &Vm) -> Option<String> {
        vm.ssh_command(if ssh_config::installed() { "" } else { ssh_agent::CONFIG_PATH })
    }

    pub fn list_machines(&self) -> Vec<Status> {
        let mut list = self.machines.list();
        for m in &mut list {
            m.ssh_command = App::ssh_command(&m.vm).unwrap_or_default();
        }
        list
    }

    pub fn list_server_machines(&self, server: &str) -> Result<Vec<machine::ServerMachine>> {
        let mut list = self.machines_on(server)?.list(&self.ctx.within(secs(25)), server)?;
        for m in &mut list {
            m.status.ssh_command = App::ssh_command(&m.status.vm).unwrap_or_default();
        }
        Ok(list)
    }

    /// A machine on a server, or on this computer without one.
    fn find_machine(&self, server: Option<&str>, id: &str) -> Result<Vm> {
        match server {
            Some(s) => self.machines_on(s)?.get(&self.ctx, s, id),
            None => self.machines.store.get(id),
        }
    }

    /// Makes a key for a machine: its id, and the public part.
    fn new_machine_key(&self, name: &str) -> Result<(i64, String)> {
        let modern = self.ssh_kinds().iter().any(|k| k.alg == Alg::Ed25519 && k.here);
        let k = self.new_ssh_key(&machine::key_name(name), if modern { Alg::Ed25519 } else { Alg::P256 }, 0)?;
        Ok((k.key.id, machine::public_key(&k.line).unwrap_or_default()))
    }

    fn machine_key(&self, public: &str) -> Option<SshItem> {
        if public.is_empty() {
            return None;
        }
        self.ssh_keys().ok()?.into_iter().find(|k| machine::public_key(&k.line).as_deref() == Some(public))
    }

    /// Whether a copy of a machine lets this key in too, also when a server that
    /// may have one does not answer.
    fn others_use(&self, vm: &Vm) -> bool {
        let same = |m: &Vm| m.id != vm.id && m.ssh_key == vm.ssh_key;
        let ctx = self.ctx.within(secs(15));
        self.machines.store.all().iter().any(same)
            || self.servers.list().unwrap_or_default().iter().any(|s| self.remote.list(&ctx, &s.id).map_or(true, |l| l.iter().any(|m| same(&m.vm))))
    }

    /// Deletes the key that was made for a machine that is gone.
    fn drop_machine_key(&self, vm: &Vm) {
        if let Some(k) = self.machine_key(&vm.ssh_key)
            && k.key.label.starts_with(machine::KEY_PREFIX)
            && !self.others_use(vm)
            && let Err(e) = self.delete_ssh_key(k.key.id)
        {
            say!(self, "warn", "The SSH key of {} stays on your espvault: {e:#}", vm.name);
        }
    }

    /// Makes a machine, and the SSH key for it when it needs one.
    pub fn create_machine(&self, server: Option<&str>, mut r: Request) -> Result<Vm> {
        if let Some(s) = server {
            self.own_server(s)?;
        }
        let key = if r.auto && r.ssh == machine::KEY { Some(self.new_machine_key(&r.name)?) } else { None };
        if let Some((_, public)) = &key {
            r.ssh_key.clone_from(public);
        }
        let made = match server {
            Some(s) => self.remote.create(&self.ctx, s, r),
            None => self.machines.create(&self.ctx, r),
        };
        match (key, &made) {
            (Some((id, _)), Err(_)) => drop(self.delete_ssh_key(id)),
            (Some(_), Ok(_)) => drop(self.start_agent()),
            _ => {}
        }
        made
    }

    pub fn update_machine(&self, server: Option<&str>, vm: &Vm) -> Result<()> {
        let was = self.find_machine(server, &vm.id).unwrap_or_default();
        match server {
            Some(s) => self.remote.update(&self.ctx, s, vm)?,
            None => self.machines.update(vm)?,
        }
        self.hand_usb(&was.usb, &vm.usb)
    }

    /// Gives this computer or its machines the USB devices they should have.
    fn hand_usb(&self, before: &[String], after: &[String]) -> Result<()> {
        if before.is_empty() && after.is_empty() {
            return Ok(());
        }
        self.machines.hand_usb(&self.ctx, before, after).map_err(|e| anyhow::anyhow!("the settings are saved, but {e:#}"))
    }

    /// Deletes a machine, and with files its drive too. Gives what was left
    /// behind.
    pub fn delete_machine(&self, id: &str, files: bool) -> Result<Option<String>> {
        let vm = self.machines.store.get(id).unwrap_or_default();
        let left = self.machines.delete(&self.ctx, id, files)?;
        if files {
            self.drop_machine_key(&vm);
        }
        let _ = self.hand_usb(&vm.usb, &[]);
        Ok(left)
    }

    /// force is for one that another computer has open.
    pub fn delete_server_machine(&self, server: &str, id: &str, force: bool) -> Result<()> {
        self.make_way(server::MACHINES, server, id);
        let vm = self.machines_on(server)?.get(&self.ctx, server, id).unwrap_or_default();
        self.remote.delete(&self.ctx, server, id, force)?;
        self.drop_machine_key(&vm);
        let _ = self.hand_usb(&vm.usb, &[]);
        Ok(())
    }

    /// Sets SSH up in a machine that runs. When espcrypt cannot get into it, the
    /// event MachineSsh has a command to run there, and this waits for that. Gives
    /// the ssh command.
    pub fn set_up_machine_ssh(&self, server: Option<&str>, id: &str, mut s: SshSetup) -> Result<String> {
        if let Some(srv) = server {
            self.own_server(srv)?;
        }
        let ctx = self.ctx.within(secs(20 * 60));
        if let Some(old) = self.server.lock().ssh.replace(ctx.clone()) {
            old.cancel();
        }
        let vm = self.find_machine(server, id)?;
        let mut made = None;
        s.key.clear();
        if s.mode == machine::KEY {
            s.key = if self.machine_key(&vm.ssh_key).is_some() {
                vm.ssh_key.clone()
            } else {
                let (key, public) = self.new_machine_key(&vm.name)?;
                made = Some(key);
                public
            };
        }
        let keys = [&s.key, &vm.ssh_key].into_iter().filter_map(|p| self.machine_key(p));
        s.signers = keys.map(|k| k.board.device.ssh_signer(&k.key)).collect();
        let by_key = s.mode == machine::KEY;
        let mode = s.mode.clone();
        let show = |command: &str| self.emit(Event::MachineSsh { id: id.into(), command: command.into() });
        let done = match server {
            Some(srv) => self.remote.set_up_ssh(&ctx, srv, id, s, &show),
            None => self.machines.set_up_ssh(&ctx, id, s, &show),
        };
        let done = done.inspect_err(|_| {
            if let Some(key) = made {
                let _ = self.delete_ssh_key(key);
            }
        })?;
        if by_key {
            let _ = self.start_agent();
        } else {
            self.drop_machine_key(&vm);
        }
        say!(self, "info", "SSH in {}: {mode}", done.name);
        Ok(App::ssh_command(&done).unwrap_or_default())
    }

    /// Ends a setup of SSH that waits for the user.
    pub fn stop_machine_ssh(&self) {
        if let Some(c) = &self.server.lock().ssh {
            c.cancel();
        }
    }

    /// Goes on with dragging files of a server outside the window. The second of
    /// each is whether it is a folder. False: they were not let go anywhere.
    pub fn drag_out(&self, place: &str, files: &[(String, bool)]) -> Result<bool> {
        use crate::server::{LOCAL, Policy, State, TransferRequest, What};
        let root = std::env::temp_dir().join("espcrypt-drag");
        std::fs::create_dir_all(&root)?;
        // What was dropped earlier: the other program had its time to copy it.
        for e in std::fs::read_dir(&root)?.flatten() {
            let old = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|t| t > secs(2 * 3600)));
            if old {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let dir = tempfile::Builder::new().tempdir_in(&root)?;
        let mut here = Vec::new();
        for (path, folder) in files {
            let at = dir.path().join(crate::util::safe_name_on(path.rsplit('/').next().unwrap_or(path), cfg!(windows)));
            if *folder { std::fs::create_dir(&at)? } else { std::fs::write(&at, [])? }
            here.push(at);
        }
        let done = self.front.drag_out(&here, &|| {
            let paths = files.iter().map(|f| f.0.clone()).collect();
            let to = dir.path().to_string_lossy().into_owned();
            let t = self.servers.start_transfer(TransferRequest { kind: What::Copy, from: place.into(), paths, to: LOCAL.into(), dir: to, policy: Policy::Replace })?;
            let t = self.servers.wait_transfer(&self.ctx, &t.id)?;
            match t.state {
                State::Done => Ok(()),
                State::Cancelled => Err(Cancelled.into()),
                _ => bail!("{}", t.errors.first().map_or("the files could not be fetched", String::as_str)),
            }
        })?;
        if done {
            let _ = dir.keep();
        }
        Ok(done)
    }

    /// Shows the screen of a machine that runs.
    pub fn show_machine(&self, id: &str) -> Result<()> {
        let (name, path) = self.machines.screen(id)?;
        self.front.screen(id, &name, &path)
    }

    pub fn open_machine_file(&self, path: &str, keyfile: Option<i64>) -> Result<Opened> {
        self.machines.open_file(&self.ctx, path, keyfile)
    }

    pub fn pick_machine_file(&self) -> Result<String> {
        let _ = std::fs::create_dir_all(vault::default_dir());
        let ext = format!("*{}", machine::EXT);
        let ask = Files::new("Open a virtual machine").at(vault::default_dir().to_string_lossy()).in_place();
        self.pick(ask.only(&format!("Virtual machine ({ext})"), &ext))
    }

    pub fn choose_iso(&self) -> Result<String> {
        self.pick(Files::new("Choose an ISO file").in_place().only("Disc image (*.iso)", "*.iso"))
    }

    pub fn choose_drive_folder(&self) -> Result<String> {
        self.pick_folder(Files::new("Where should the machine's drive be stored?"))
    }

    pub fn install_qemu(&self) -> Result<()> {
        self.progress("vm", 0, 0, "Installing QEMU…");
        machine::install(&self.ctx)
    }

    /// The keyfiles that belong to machines, with the name of the machine.
    pub fn machine_keyfiles(&self) -> HashMap<String, String> {
        let mine: HashMap<String, String> = self.machines.store.all().into_iter().map(|m| (m.vault_id, m.name)).collect();
        if mine.is_empty() {
            return HashMap::new();
        }
        let vaults = self.vaults.list().into_iter().filter(|v| !v.keyfile_fid.is_empty());
        vaults.filter_map(|v| Some((v.keyfile_fid.clone(), mine.get(&v.id)?.clone()))).collect()
    }

    /// What every live vault, and every machine with its disk on a server, has
    /// moved over the network.
    pub fn traffic(&self) -> Vec<Traffic> {
        let mut out = self.drives.traffic();
        let (tx, rx) = std::sync::mpsc::channel();
        let list = {
            let mut now = self.server.lock();
            now.quiet.retain(|_, t| t.elapsed() < QUIET);
            machine::running().into_iter().filter(|s| !now.quiet.contains_key(&s.session)).take(64).collect::<Vec<_>>()
        };
        for s in list {
            let tx = tx.clone();
            self.go(move |a| match s.status() {
                Some(st) => {
                    let _ = tx.send(Traffic {
                        kind: "machine".into(),
                        server: s.server.clone(),
                        id: s.id.clone(),
                        read: st.read,
                        written: st.written,
                        ms: st.ms,
                        up: st.up,
                        at: st.at,
                    });
                }
                None => drop(a.server.lock().quiet.insert(s.session.clone(), Instant::now())),
            });
        }
        drop(tx);
        let end = Instant::now() + Duration::from_millis(700);
        while let Ok(t) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if t.at > 0 {
                out.push(t);
            }
        }
        out
    }
}

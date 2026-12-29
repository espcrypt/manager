//! What the buttons of a machine do. One without a server is on this computer.

use super::vaults::{At, ask_take};
use super::{copies, name_of, server_title};
use crate::desk::{Desk, Topic, ask};
use crate::sheets;
use espcrypt_core::app::App;
use espcrypt_core::machine::{Opened, ServerMachine, Vm};
use espcrypt_core::server::MACHINES;
use espcrypt_core::t;

pub fn key(m: &ServerMachine) -> String {
    format!("vm{}/{}", m.server, m.id)
}

/// A machine on a server, for what goes to another one.
pub fn copied(m: &ServerMachine) -> copies::Item {
    let at = At { id: m.server.clone(), name: m.server_name.clone() };
    copies::Item { kind: MACHINES, at, id: m.id.clone(), name: m.name.clone(), busy: key(m) }
}

pub fn place(m: &ServerMachine) -> Option<&str> {
    Some(m.server.as_str()).filter(|s| !s.is_empty())
}

/// Another computer has it open now.
pub fn elsewhere(m: &ServerMachine) -> bool {
    m.owner.as_ref().is_some_and(|o| !o.mine) && !m.here
}

pub fn owner(m: &ServerMachine) -> String {
    match m.owner.as_ref().map(|o| o.pc.as_str()) {
        None | Some("") => t!("another computer").into(),
        Some(pc) => pc.into(),
    }
}

/// SSH can be set up in it by espcrypt.
pub fn can_ssh(m: &ServerMachine) -> bool {
    m.linux() && m.network == "nat" && m.error.is_empty() && (!m.auto || m.seeded)
}

fn start_now(a: &App, server: Option<&str>, id: &str, take: bool) -> anyhow::Result<()> {
    match server {
        Some(s) => {
            a.make_way(MACHINES, s, id);
            a.machines_on(s)?.start(&a.ctx, s, id, take)
        }
        None => a.machines.start(&a.ctx, id),
    }
}

/// Starts it and gives whether that worked.
pub fn start_and_wait(d: &Desk, m: &ServerMachine, take: bool) -> bool {
    let why = t!("Unlock your espvault to start {0}.", m.name);
    let ok = d.open_and("StartMachine", &why, |a| start_now(a, place(m), &m.id, take)).is_some();
    d.turn(Topic::Machines);
    ok
}

pub fn start(d: &Desk, m: &ServerMachine) {
    let m = m.clone();
    d.flow(move |d| {
        let take = elsewhere(&m);
        if take {
            let quiet = m.owner.as_ref().map_or(0, |o| o.quiet);
            let why = t!("Only do this when that computer crashed, lost its network or is off. If the machine still runs there, it stops at once, and what it did not write to its disk yet is lost.");
            if !ask_take(d, &m.name, &owner(&m), quiet, why) {
                return;
            }
        }
        let _busy = d.busy(&key(&m));
        if place(&m).is_some() && m.layout < 2 && !upgrade(d, &m) {
            return;
        }
        start_and_wait(d, &m, take);
    });
}

/// A machine that an older version made on a server: the server could tamper
/// with the layout of its disk.
fn upgrade(d: &Desk, m: &ServerMachine) -> bool {
    let why = t!("This machine was made by an older version. Its files were encrypted, but not the table of contents of its disk, so a hacked server could change that. The disk is copied to a new one that is encrypted completely, checked, and then the old one is deleted. This happens once and can take a while; it needs free space on {0} for a second copy.", m.server_name);
    if !d.ask(ask(t!("{0} needs a safer disk first", m.name), why, t!("Make it safer"))) {
        return false;
    }
    let said = t!("{0} has its safer disk", m.name);
    let ok = d.run_say("UpgradeMachine", &said, |a| a.machines_on(&m.server)?.upgrade(&a.ctx, &m.server, &m.id)).is_some();
    d.turn(Topic::Machines);
    ok
}

pub fn stop(d: &Desk, m: &ServerMachine, force: bool) {
    let m = m.clone();
    d.flow(move |d| {
        let said = if force { t!("Stopped") } else if m.setup { t!("Turning off") } else { t!("Shutting down") };
        d.run_say("StopMachine", said, |a| if m.server.is_empty() { a.machines.stop(&m.id, force) } else { a.remote.stop(&m.id, force) });
        d.turn(Topic::Machines);
    });
}

pub fn show(d: &Desk, m: &ServerMachine) {
    let id = m.id.clone();
    d.flow(move |d| {
        d.run("", |a| a.show_machine(&id));
    });
}

pub fn ssh(d: &Desk, m: &ServerMachine) {
    d.open(sheets::MachineSsh::new(m));
}

// ---- opening a file

pub fn open_file(d: &Desk) {
    d.flow(|d| {
        if let Some(path) = d.run("", |a| a.pick_machine_file()) {
            open(d, &path, None);
        }
    });
}

pub fn open(d: &Desk, path: &str, keyfile: Option<i64>) {
    if d.is_busy("machine") {
        return;
    }
    d.go("machines");
    let _busy = d.busy("machine");
    let r = d.open_and("OpenMachine", t!("Unlock your espvault to open the machine."), |a| a.open_machine_file(path, keyfile));
    let vm = match r {
        None => return,
        Some(Opened::Choose(l)) => return d.open(sheets::Chooser::machine(path, l)),
        Some(Opened::Machine(vm, _)) => vm,
    };
    d.changed();
    if d.app.machines.is_running(&vm.id) {
        return d.toast(&t!("{0} is running already", vm.name));
    }
    let why = t!("Unlock your espvault to start {0}.", vm.name);
    if d.open_and("StartMachine", &why, |a| a.machines.start(&a.ctx, &vm.id)).is_some() {
        d.toast(&t!("{0} is starting", vm.name));
    }
    d.changed();
}

// ---- moving

pub fn to_server(d: &Desk, m: &ServerMachine) {
    let m = m.clone();
    d.flow(move |d| {
        let servers = d.run("", |a| a.servers.list()).unwrap_or_default();
        let to = match &servers[..] {
            [] => {
                d.toast(t!("Add a server first"));
                return d.go("servers");
            }
            [one] => one.id.clone(),
            more => {
                let choices = more.iter().map(|s| (s.id.clone(), server_title(s))).collect();
                let Some(to) = d.choose(&t!("Which server for {0}?", m.name), choices, "", t!("Next")) else { return };
                to
            }
        };
        let Some(server) = servers.iter().find(|s| s.id == to) else { return };
        let choices = vec![("move".into(), t!("Move it: only on the server afterwards").into()), ("copy".into(), t!("Copy it: also stays on this computer").into())];
        let why = t!("Its disk ({0} GB at most) is copied to the server, encrypted. It then runs on any computer with this espvault, on one at a time. Large disks take a while.", m.disk_gb);
        let Some(how) = d.choose(&t!("Put {0} on {1}", m.name, server.name), choices, &why, t!("Start")) else { return };
        let _busy = d.busy(&key(&m));
        let said = t!("{0} is on the server now", m.name);
        d.run_say("MachineToServer", &said, |a| a.machines_on(&to)?.move_to_server(&a.ctx, &m.id, &to, how == "copy"));
        d.changed();
    });
}

pub fn bring_here(d: &Desk, m: &ServerMachine) {
    let m = m.clone();
    d.flow(move |d| {
        let mirrored = copies::places(d, MACHINES, &m.server, &m.id);
        let mut choices = vec![("copy".into(), t!("Copy it: also stays on {0}", mirrored.as_ref().map_or(m.server_name.clone(), |p| p.names())))];
        if mirrored.is_none() {
            choices.insert(0, ("move".into(), t!("Move it: only on this computer afterwards").into()));
        }
        let title = t!("Bring {0} to this computer", m.name);
        let Some(how) = d.choose(&title, choices, t!("Its whole disk is downloaded and checked."), t!("Choose folder…")) else { return };
        let Some(folder) = d.run("", |a| a.choose_drive_folder()) else { return };
        let _busy = d.busy(&key(&m));
        let said = t!("{0} is on this computer now", m.name);
        d.run_say("MachineHere", &said, |a| a.machines_on(&m.server)?.move_to_local(&a.ctx, &m.server, &m.id, &folder, "any", how == "copy"));
        d.changed();
    });
}

pub fn make_portable(d: &Desk, m: &ServerMachine) {
    let m = m.clone();
    d.flow(move |d| {
        let _busy = d.busy(&key(&m));
        let said = t!("{0} now works on every computer. Its old drive stays in Vaults until you delete it.", m.name);
        d.run_say("CopyMachine", &said, |a| a.machines.make_portable(&a.ctx, &m.id));
        d.changed();
    });
}

pub fn delete(d: &Desk, m: &ServerMachine) {
    let m = m.clone();
    d.flow(move |d| if m.server.is_empty() { delete_here(d, &m) } else { delete_there(d, &m) });
}

/// The other places of a machine that is mirrored get its new name too; all
/// other settings go along when it syncs.
pub fn rename_mirrors(d: &Desk, m: &ServerMachine, name: &str) {
    for p in copies::places(d, MACHINES, &m.server, &m.id).iter().flat_map(|p| p.others(&m.server, &m.id)) {
        d.run("SaveMachine", |a| a.machines_on(&p.at.id)?.rename(&a.ctx, &p.at.id, &p.id, name));
    }
}

fn delete_there(d: &Desk, m: &ServerMachine) {
    if let Some(p) = copies::places(d, MACHINES, &m.server, &m.id) {
        let Some(list) = p.ask_delete(d, &m.name, &m.server, &m.id) else { return };
        let _busy = d.busy(&key(m));
        let said = t!("{0} is deleted", m.name);
        let gone = |p: &copies::Place| d.run_say("DeleteMachine", &said, |a| a.delete_server_machine(&p.at.id, &p.id, false)).is_some();
        let done: Vec<_> = list.into_iter().take_while(gone).collect();
        p.deleted(d, &done);
        return d.changed();
    }
    let away = elsewhere(m);
    let what = t!("Its disk is deleted from {0} for every computer. Everything inside is gone for good.", m.server_name);
    let what = if away { t!("It is in use on {0} now, which stops it at once. {1}", owner(m), what) } else { what };
    if !d.ask(ask(t!("Delete {0}?", m.name), what, if away { t!("Delete anyway") } else { t!("Delete") }).danger()) {
        return;
    }
    let _busy = d.busy(&key(m));
    d.run_say("DeleteMachine", &t!("{0} is deleted", m.name), |a| a.delete_server_machine(&m.server, &m.id, away));
    d.changed();
}

fn delete_here(d: &Desk, m: &ServerMachine) {
    let keep = if m.portable { t!("Keep the file: you can open it again any time") } else { t!("Keep the drive: it stays in Vaults, so you can still open its files") };
    let choices = vec![("keep".into(), keep.into()), ("all".into(), t!("Delete everything: its encrypted drive and its keyfile too").into())];
    let mut why = t!("Without its drive and keyfile everything inside is gone for good, and copies of the file on other computers no longer open.").to_string();
    if !m.key_ready {
        let board = if m.board.is_empty() { t!("The espvault of this machine") } else { &m.board };
        why = t!("{0} {1} is not connected or not unlocked, so the keyfile stays behind on it.", why, board);
    }
    let Some(how) = d.choose(&t!("Delete {0}?", m.name), choices, &why, t!("Delete")) else { return };
    let all = how == "all";
    let _busy = d.busy(&key(m));
    if let Some(left) = d.run("DeleteMachine", |a| a.delete_machine(&m.id, all)) {
        d.toast(&match left {
            _ if !all && m.portable => t!("Removed; {0} stays", name_of(&m.file)),
            _ if !all => t!("Removed; the drive stays in Vaults").into(),
            Some(left) if !left.is_empty() => t!("{0} is deleted; {1}", m.name, left),
            _ => t!("Deleted, with its drive and keyfile").into(),
        });
    }
    d.changed();
}

/// The next start sets the system up again, or begins from the disc.
pub fn set_up_again(d: &Desk, m: &ServerMachine, desktop: bool) -> bool {
    let place = place(m);
    let ok = d.run("SetupMachine", |a| {
        if m.auto && desktop != m.desktop {
            a.update_machine(place, &Vm { desktop, ..m.vm.clone() })?;
        }
        match place {
            Some(s) => a.machines_on(s)?.set_up_again(&a.ctx, s, &m.id),
            None => a.machines.set_up_again(&m.id),
        }
    });
    if ok.is_some() {
        d.toast(if m.auto { t!("The next start sets the system up again") } else { t!("The next start begins from the disc") });
        d.turn(Topic::Machines);
    }
    ok.is_some()
}

/// Where the file of its drive is.
pub fn reveal(d: &Desk, m: &ServerMachine) {
    let id = m.vault_id.clone();
    d.flow(move |d| {
        d.run("", |a| a.reveal_vault(&id));
    });
}


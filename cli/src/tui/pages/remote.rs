//! Servers and virtual machines. Most of what they do asks things or takes a
//! while, so the commands do it.

use super::super::command::quoted;
use crate::common::whole_path;
use super::super::input::{Field, Form};
use super::super::style::{dim, ok, warn};
use super::super::{Model, Row};
use super::or;
use crate::vm::describe;
use espcrypt_core::machine::{DISTROS, Status};
use espcrypt_core::server::View;
use std::rc::Rc;

impl Model {
    pub(super) fn server_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.servers.iter().map(|s| self.server_row(s)).collect();
        if out.is_empty() {
            out.push(self.nothing("No servers", "your own Linux server, for files, vaults and the disks of machines"));
        }
        let add = "connect over SSH and set it up; the key stays on your espvault";
        out.push(Row::action("+ Server", add, Model::add_server));
        out.push(Row::action("All server commands", "files, vaults, moving vaults to a server and back", |m| m.run_line("server")));
        out
    }

    fn server_row(&self, s: &View) -> Row {
        let at = if self.snap.boards.len() > 1 { format!("--board {} ", s.board) } else { String::new() };
        let name = quoted(&s.name);
        let mut detail = format!("{}@{}", s.user, s.host);
        if s.port != 22 {
            detail += &format!(":{}", s.port);
        }
        if !s.outside.is_empty() {
            detail += &format!(" or {}", s.outside);
            if ![0, 22].contains(&s.outside_port) {
                detail += &format!(":{}", s.outside_port);
            }
        }
        Row::new(&s.name, format!("{detail} · {}", s.folder))
            .line('\n', format!("{at}server vaults {name}"))
            .line('t', format!("{at}server test {name}"))
            .ask('f', format!("{at}server ls {name} |"))
            .ask('g', format!("{at}server get {name} | --to ."))
            .ask('p', format!("{at}server put {name} |"))
            .ask('o', format!("{at}server vault open {name} |"))
            .ask('v', format!("{at}server vault new {name} |"))
            .ask('e', format!("{at}server rename {name} |"))
            .ask('a', format!("{at}server address {name} |"))
            .line('x', format!("{at}server remove {name}"))
    }

    pub(super) fn add_server(&mut self) {
        self.ask_line("server add |user@address --name \"\"");
    }

    // ---- Machines ----

    pub(super) fn machine_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.machines.iter().map(machine_row).collect();
        if out.is_empty() {
            out.push(Row::new("No virtual machines on this computer", "Linux or Windows on its own encrypted drive").styled(dim()));
        }
        out.push(Row::action("+ Virtual machine", "fully automatic Ubuntu or Debian, another system, or your own ISO", Model::new_machine));
        out.push(Row::action("↗ Open a .vm32 file", "a machine that was made on another computer", Model::open_machine));
        out.push(Row::action("USB devices", "what this computer can hand to a machine", |m| m.run_line("vm usb")));
        out.push(Row::action("Check QEMU", "what runs the machines", |m| m.run_line("vm check")));
        if !self.snap.servers.is_empty() {
            out.push(Row::action("Machines on your servers", "list them; start one with :vm start <name>", |m| m.run_line("vm list")));
        }
        out
    }

    pub(super) fn open_machine(&mut self) {
        self.ask_line("vm open \"|\"");
    }

    pub(super) fn new_machine(&mut self) {
        let auto = |f: &Form| f.is(1, "yes");
        let fields = vec![
            Field::text("Name", "e.g. Work"),
            Field::yes("Install by itself (Ubuntu and Debian)"),
            Field::choice("System", DISTROS.map(|d| d.id)),
            Field::text("ISO file instead of that system", "empty = download it").when(move |f| !auto(f)),
            Field::text("User name", "small letters").when(auto),
            Field::secret("Password", "").when(auto),
            Field::no("Desktop").when(auto),
            Field::choice("SSH", ["password", "key", "open", "off"]).when(auto),
            Field::text("Disk", "40GB"),
            Field::text("Memory", "4GB"),
            Field::text("Processors", "2"),
        ];
        let form = Form::new("New virtual machine", fields, |m, v| {
            if v[0].trim().is_empty() {
                return m.fail("Give the machine a name");
            }
            let mut a = vec!["vm", "new", &v[0], "--disk", or(&v[8], "40GB"), "--memory", or(&v[9], "4GB"), "--cpus", or(&v[10], "2")];
            let iso = whole_path(&v[3]);
            if v[1] == "yes" {
                a.extend(["--distro", &v[2], "--auto", "--user", &v[4], "--ssh", &v[7], "--password", &v[5]]);
                if v[6] == "yes" {
                    a.push("--desktop");
                }
            } else if !v[3].trim().is_empty() {
                a.extend(["--iso", &iso]);
            } else {
                a.extend(["--distro", &v[2]]);
            }
            m.run_words(&format!("vm new {}", quoted(&v[0])), a.into_iter().map(String::from).collect());
        });
        self.open(form.note("On its own encrypted drive. For everything else: :vm new"));
    }
}

fn machine_row(v: &Status) -> Row {
    let name = quoted(&v.name);
    let row = Row::new(&v.name, "");
    let (row, enter) = match () {
        _ if v.running && v.stopping > 0 => (row.part("shutting down; enter cuts its power", warn()), format!("vm stop {name} --force")),
        _ if v.running => (row.part(if v.setup { "setup" } else { "running" }, ok()), format!("vm stop {name}")),
        _ => (row.also("stopped"), format!("vm start {name}")),
    };
    let mut row = row.also(format!(" · {} · {} CPU · {} MB · {} GB", v.os, v.cpus, v.memory_mb, v.disk_gb));
    if v.setup {
        row = row.also(format!(" · {}", or(&v.stalled, &v.setup_text)));
    }
    if !v.exists && !v.file.is_empty() {
        row = row.also(" · ").part("file not found", warn());
    }
    row.line('\n', enter)
        .with('i', &Rc::new(v.clone()), |m, v| m.info(&v.name, &describe(v)))
        .ask('e', format!("vm set {name} --|"))
        .line('h', format!("vm ssh {name}"))
        .ask('S', format!("vm start {name} --ssh |key"))
        .ask('v', format!("vm share {name} |"))
        .ask('m', format!("vm move {name} --to |"))
        .line('d', format!("vm redo {name}"))
        .line('x', format!("vm delete {name}"))
}

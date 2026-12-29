//! What the pages show, read in a thread of its own.

use super::front::app_runs;
use espcrypt_core::app::{AgentStatus, App, Entry, MirrorStatus, PasskeyBoard, Settings};
use espcrypt_core::board::{DataObject, Key, LedSettings, SshKey, Status, has_led};
use espcrypt_core::esp::PortInfo;
use espcrypt_core::passkey::Credential;
use espcrypt_core::passwords::{Account, Passwords};
use espcrypt_core::slots::{Slot, Slots};
use espcrypt_core::{firmware, machine, server, ssh, static_keys, vault};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct Board {
    pub id: String,
    pub chip: String,
    pub serial: String,
    pub port: String,
    /// "Wi-Fi" or "Bluetooth" for one without a cable.
    pub air: Option<&'static str>,
    pub st: Status,
}

impl Board {
    fn of(e: &Entry, st: Status) -> Board {
        Board { id: e.id.clone(), chip: e.chip.clone(), serial: e.serial.clone(), port: e.port.clone(), air: e.remote().then(|| e.way()), st }
    }

    pub fn label(&self) -> String {
        format!("{} · {}", self.chip, short(&self.id))
    }

    /// With how it is reached, when that is not a cable.
    pub fn name(&self) -> String {
        self.with_way(&self.label())
    }

    pub fn with_way(&self, name: &str) -> String {
        self.air.map_or_else(|| name.into(), |a| format!("{name} ({a})"))
    }

    /// The board types codes itself when BOOT is pressed.
    pub fn types(&self) -> bool {
        firmware::of(&self.st) == firmware::FULL
    }
}

pub fn short(id: &str) -> &str {
    &id[id.char_indices().rev().nth(5).map_or(0, |(i, _)| i)..]
}

/// Something with the board that it is on.
#[derive(Clone)]
pub struct On<T> {
    pub board: String,
    pub it: T,
}

#[derive(Clone)]
pub struct Snap {
    pub at: Instant,
    pub boards: Vec<Board>,
    /// Ports that the app holds.
    pub busy: Vec<String>,
    pub vaults: Vec<vault::View>,
    pub logins: Vec<On<Account>>,
    pub keys: Vec<On<Key>>,
    pub ssh: Vec<On<SshKey>>,
    pub keyfiles: Vec<On<DataObject>>,
    pub static_keys: Vec<On<DataObject>>,
    pub slots: Vec<On<Slot>>,
    pub slot_errors: Vec<(String, String)>,
    pub led: HashMap<String, LedSettings>,
    pub servers: Vec<server::View>,
    pub machines: Vec<machine::Status>,
    pub passkeys: Vec<(PasskeyBoard, Vec<Credential>)>,
    pub ports: Vec<PortInfo>,
    pub app_runs: bool,
    pub settings: Settings,
    pub mirror: MirrorStatus,
    pub agent: AgentStatus,
    /// Another espcrypt has the agent.
    pub agent_elsewhere: bool,
}

impl Default for Snap {
    fn default() -> Snap {
        Snap {
            at: Instant::now(),
            boards: vec![],
            busy: vec![],
            vaults: vec![],
            logins: vec![],
            keys: vec![],
            ssh: vec![],
            keyfiles: vec![],
            static_keys: vec![],
            slots: vec![],
            slot_errors: vec![],
            led: HashMap::new(),
            servers: vec![],
            machines: vec![],
            passkeys: vec![],
            ports: vec![],
            app_runs: false,
            settings: Settings::default(),
            mirror: MirrorStatus::default(),
            agent: AgentStatus::default(),
            agent_elsewhere: false,
        }
    }
}

impl Snap {
    pub fn board(&self, id: &str) -> Option<&Board> {
        self.boards.iter().find(|b| b.id == id)
    }

    pub fn unlocked(&self) -> Vec<Board> {
        self.boards.iter().filter(|b| b.st.unlocked).cloned().collect()
    }

    pub fn open_vaults(&self) -> usize {
        self.vaults.iter().filter(|v| v.mounted).count()
    }

    /// The board with the keyfile of a vault, or else the other one of the
    /// mirror, which holds the same.
    pub fn board_of(&self, v: &vault::View) -> Option<&Board> {
        let plain = |s: &str| s.trim().replace(':', " ").to_uppercase();
        let on = |id: &str| self.boards.iter().find(|b| plain(&b.id) == plain(id));
        let mirror = &self.settings.mirror;
        on(&v.device_serial).or_else(|| match plain(&v.device_serial) {
            s if s.is_empty() => None,
            s if s == plain(&mirror.main) => on(&mirror.backup),
            s if s == plain(&mirror.backup) => on(&mirror.main),
            _ => None,
        })
    }

    /// Nothing secret stays in it.
    pub fn forget(&mut self) {
        self.logins.clear();
        self.slots.clear();
    }

    /// A code on the page no longer works.
    pub fn expired(&self) -> bool {
        let age = self.at.elapsed().as_secs() as i64;
        self.slots.iter().any(|s| !s.it.code.is_empty() && s.it.remaining <= age)
    }
}

/// How much is read again.
#[derive(Clone, Copy, Default, PartialEq, PartialOrd)]
pub enum Read {
    /// What costs the boards nothing.
    #[default]
    Look,
    /// Also the codes.
    Codes,
    /// What changed, by asking the boards now.
    Changed,
    All,
}

/// What was read from a board, as long as nothing changes there.
#[derive(Default)]
struct Items {
    seen: (u32, Option<u32>, u32, bool),
    logins: Vec<Account>,
    keys: Vec<Key>,
    ssh: Vec<SshKey>,
    objects: Vec<DataObject>,
    slots: Vec<Slot>,
    slot_error: String,
    led: Option<LedSettings>,
}

#[derive(Default)]
pub struct Reader {
    items: HashMap<String, Items>,
    passkeys: Vec<(PasskeyBoard, Vec<Credential>)>,
}

impl Reader {
    pub fn set_led(&mut self, id: &str, led: &LedSettings) {
        if let Some(i) = self.items.get_mut(id) {
            i.led = Some(led.clone());
        }
    }

    pub fn read(&mut self, app: &Arc<App>, how: Read) -> Snap {
        let app_runs = app_runs();
        app.step_aside(app_runs);
        let mut snap = Snap { app_runs, ..Default::default() };
        let entries = app.entries();
        self.items.retain(|id, _| entries.iter().any(|e| e.id == *id));
        let mut changed = how == Read::All;
        for e in &entries {
            let now = if how >= Read::Changed { e.device.status() } else { e.status(5) };
            let Some(st) = now.ok().or_else(|| e.device.last_status(Duration::from_secs(600))) else { continue };
            changed |= self.read_board(app, e, &st, how);
            snap.boards.push(Board::of(e, st));
        }
        snap.boards.sort_by(|a, b| a.serial.cmp(&b.serial));
        if changed {
            let creds = |b: PasskeyBoard| {
                let list = if b.status.credentials > 0 { app.passkeys(&b.at).unwrap_or_default() } else { vec![] };
                (b, list)
            };
            self.passkeys = app.passkey_boards().into_iter().map(creds).collect();
        }
        for b in &snap.boards {
            let Some(i) = self.items.get(&b.id) else { continue };
            fn on<T: Clone>(b: &Board, l: &[T]) -> Vec<On<T>> {
                l.iter().map(|it| On { board: b.id.clone(), it: it.clone() }).collect()
            }
            snap.slots.extend(on(b, &i.slots));
            if !i.slot_error.is_empty() {
                snap.slot_errors.push((b.id.clone(), i.slot_error.clone()));
            }
            snap.led.extend(i.led.clone().map(|l| (b.id.clone(), l)));
            snap.logins.extend(on(b, &i.logins));
            snap.keys.extend(on(b, &i.keys));
            snap.ssh.extend(on(b, &i.ssh));
            let (own, rest): (Vec<_>, Vec<_>) = on(b, &i.objects).into_iter().partition(|o| o.it.app == static_keys::APP);
            snap.static_keys.extend(own);
            snap.keyfiles.extend(rest.into_iter().filter(|o| static_keys::is_keyfile(&o.it.app)));
        }
        snap.logins.sort_by_key(|l| l.it.title.to_lowercase());
        snap.passkeys = self.passkeys.clone();
        if !snap.unlocked().is_empty() {
            snap.servers = app.servers.list().unwrap_or_default();
        }
        snap.vaults = app.list_vaults();
        snap.machines = app.list_machines();
        snap.ports = app.list_ports().unwrap_or_default();
        if app_runs {
            snap.busy = snap.ports.iter().filter(|p| p.vault || (p.usb_jtag || p.bridge) && p.known).map(|p| p.name.clone()).collect();
        }
        snap.settings = app.settings();
        snap.mirror = app.mirror();
        snap.agent = app.agent_status();
        snap.agent_elsewhere = !snap.agent.running && ssh::agent::answers();
        snap
    }

    /// Reads what is on a board. Gives whether that may be something else now.
    fn read_board(&mut self, app: &Arc<App>, e: &Arc<Entry>, st: &Status, how: Read) -> bool {
        let seen = (st.rev, st.slot_rev, st.passkey_rev, st.unlocked);
        let old = self.items.get(&e.id);
        let same = old.is_some_and(|i| i.seen == seen) && how < Read::All && (how < Read::Changed || st.rev != 0 && st.slot_rev.is_some());
        if st.busy && old.is_some() || same && how != Read::Codes {
            return false;
        }
        let d = &e.device;
        let log = |level: &str, t: String| app.log(if level == "warn" { "warn" } else { "info" }, t);
        let slots = Slots::of(d, &log).and_then(|s| s.list());
        let i = self.items.entry(e.id.clone()).or_default();
        i.slot_error = slots.as_ref().err().map(App::plain).unwrap_or_default();
        i.slots = slots.unwrap_or_default();
        if same {
            return false;
        }
        i.seen = seen;
        if has_led(&st.chip) && (i.led.is_none() || how == Read::All) {
            // Firmware without this answers with an error: nothing to set.
            i.led = Some(d.led_settings().unwrap_or_default());
        }
        if !st.unlocked {
            (i.logins, i.keys, i.ssh, i.objects) = Default::default();
            return true;
        }
        i.logins = if st.password_store { Passwords::load(d).map(|p| p.accounts).unwrap_or_default() } else { vec![] };
        i.keys = if st.rsa_keys { d.list_keys().unwrap_or_default() } else { vec![] };
        i.ssh = d.list_ssh_keys().unwrap_or_default();
        i.objects = d.list_data_objects().unwrap_or_default();
        true
    }
}

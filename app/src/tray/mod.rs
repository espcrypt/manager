//! The icon next to the clock: the menu of what is used most, and notifications.

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
mod system;

pub use system::Icon;

use crate::front::Window;
use espcrypt_core::app::{App, Event, Front};
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
enum Do {
    Open,
    Unlock,
    Lock,
    LockAll,
    Agent,
    Vault(String),
    Code(i64),
    Key(i64),
    Page(&'static str),
    Quit,
}

#[derive(Clone, Debug, PartialEq)]
enum Item {
    Line,
    /// Only tells something.
    Text(String),
    Press(String, Do),
    Tick(String, bool, Do),
    More(String, Vec<Item>),
}

/// What is on the board, read before somebody opens the menu.
#[derive(Default)]
struct Known {
    codes: Vec<(i64, String)>,
    keys: Vec<(i64, String)>,
}

pub struct Tray {
    front: Arc<Window>,
    app: Arc<App>,
    known: Mutex<Known>,
}

pub fn start(front: &Arc<Window>, app: &Arc<App>) -> Icon {
    let t = Arc::new(Tray { front: front.clone(), app: app.clone(), known: Mutex::default() });
    let me = t.clone();
    let icon = Icon::new(t);
    let changed = icon.clone();
    std::thread::spawn(move || {
        let (mut was, mut read) = (false, None::<Instant>);
        loop {
            let open = me.app.chosen().is_some_and(|c| c.pin.verified);
            if open != was || read.is_none_or(|t| t.elapsed() > Duration::from_secs(120)) {
                (was, read) = (open, Some(Instant::now()));
                let mut k = Known::default();
                if open {
                    k.codes = me.app.slots().unwrap_or_default().into_iter().map(|s| (s.id, s.label)).collect();
                    k.keys = me.app.static_keys().unwrap_or_default().into_iter().map(|k| (k.id, k.label)).collect();
                }
                *me.known.lock() = k;
            }
            changed.refresh();
            std::thread::sleep(Duration::from_secs(3));
        }
    });
    icon
}

impl Tray {
    /// What a board is like now, and whether it can be unlocked or locked.
    fn state(&self) -> (String, Option<bool>) {
        let Some(c) = self.app.chosen() else { return (t!("No espvault connected").into(), None) };
        let (text, open) = match () {
            _ if c.pin.verified => (t!("espvault unlocked"), Some(true)),
            _ if c.pin.not_initialized => (t!("espvault has no passphrase"), None),
            _ if !c.answers => (t!("espvault does not respond"), None),
            _ => (t!("espvault locked"), Some(false)),
        };
        (if c.board.remote() { format!("{text} · {}", c.board.way()) } else { text.into() }, open)
    }

    fn menu(&self) -> Vec<Item> {
        let press = |text: &str, act| Item::Press(text.into(), act);
        let (state, open) = self.state();
        let mut m = vec![press(t!("Open espcrypt"), Do::Open), Item::Line, Item::Text(state)];
        match open {
            Some(true) => m.push(press(t!("Lock espvault"), Do::Lock)),
            Some(false) => m.push(press(t!("Unlock…"), Do::Unlock)),
            None => {}
        }
        m.push(Item::Line);
        let mut vaults = self.app.vaults.list();
        vaults.retain(|v| v.own || v.mounted);
        if !vaults.is_empty() {
            let line = |v: &espcrypt_core::vault::View| {
                let text = if v.mounted { t!("Lock {0}", v.name) } else { t!("Unlock {0}", v.name) };
                Item::Press(text, Do::Vault(v.id.clone()))
            };
            m.push(Item::More(t!("Vaults").into(), vaults.iter().map(line).collect()));
        }
        let k = self.known.lock();
        if open == Some(true) && !k.codes.is_empty() {
            m.push(Item::More(t!("Copy code or password").into(), k.codes.iter().map(|(id, s)| press(s, Do::Code(*id))).collect()));
        }
        if open == Some(true) && !k.keys.is_empty() {
            m.push(Item::More(t!("Copy static key").into(), k.keys.iter().map(|(id, s)| press(s, Do::Key(*id))).collect()));
        }
        drop(k);
        if vaults.iter().any(|v| v.mounted) {
            m.push(press(t!("Lock all vaults"), Do::LockAll));
        }
        m.push(Item::Tick(t!("SSH agent").into(), self.app.agent_status().running, Do::Agent));
        m.push(Item::Line);
        let pages = [("vaults", t!("Vaults")), ("accounts", t!("Passwords & 2FA")), ("keys", t!("Static keys")), ("ssh", t!("SSH keys")), ("esp32", t!("Firmware")), ("settings", t!("Settings")), ("log", t!("Activity log"))];
        m.push(Item::More(t!("Go to").into(), pages.into_iter().map(|(page, name)| press(name, Do::Page(page))).collect()));
        m.push(press(t!("Quit espcrypt"), Do::Quit));
        m
    }

    /// Does what was chosen. It can take a while, so it goes in a thread of its own.
    fn act(self: &Arc<Self>, act: Do) {
        let me = self.clone();
        std::thread::spawn(move || me.done(act));
    }

    fn done(&self, act: Do) {
        let a = &self.app;
        match act {
            Do::Open => self.front.show(),
            Do::Page(page) => a.show(page),
            Do::Quit => self.front.quit(),
            Do::Unlock => {
                self.front.show();
                a.emit(Event::Unlock { board: String::new(), why: String::new() });
            }
            Do::Lock => {
                self.failed(t!("Could not lock the espvault"), "dashboard", a.lock(""));
                a.emit(Event::Boards);
            }
            Do::LockAll => {
                self.failed(t!("Could not lock the vaults"), "vaults", a.lock_all_vaults());
                a.emit(Event::Vaults);
            }
            Do::Agent if a.agent_status().running => a.stop_agent(),
            Do::Agent => self.failed(t!("The SSH agent could not start"), "agent", a.start_agent()),
            Do::Code(id) => self.copied(t!("Code"), a.copy_slot(id)),
            Do::Key(id) => self.copied(t!("Key"), a.copy_static_key(id)),
            Do::Vault(id) => {
                let Some(v) = a.vaults.list().into_iter().find(|v| v.id == id) else { return };
                if v.mounted {
                    self.failed(&t!("Could not lock {0}", v.name), "vaults", a.lock_vault(&id, false));
                } else if v.has_password || self.state().1 != Some(true) {
                    a.show("vaults");
                } else {
                    self.failed(&t!("Could not unlock {0}", v.name), "vaults", a.unlock_vault(&id, "").map(drop));
                }
                a.emit(Event::Vaults);
            }
        }
    }

    fn failed(&self, what: &str, page: &'static str, r: anyhow::Result<()>) {
        if let Err(e) = r {
            a_log(&self.app, what, &e);
            self.app.notify(what, &espcrypt_ui::desk::clean(&e), page);
        }
    }

    fn copied(&self, what: &str, r: anyhow::Result<()>) {
        match r {
            Ok(()) => self.app.notify(&t!("{0} copied", what), t!("The clipboard clears in 30 seconds."), ""),
            r => self.failed(&t!("Could not copy: {0}", what), "log", r),
        }
    }

    /// A notification was clicked.
    fn clicked(&self, page: &'static str) {
        self.app.show(page);
    }
}

fn a_log(a: &App, what: &str, e: &anyhow::Error) {
    a.log("error", format!("{what}: {e:#}"));
}

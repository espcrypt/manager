//! The vaults, servers and machines for the boards of a command.

use crate::common::*;
use crate::settings;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::proc::Ctx;
use espcrypt_core::server::{Drives, OpenFile, Servers, Transfer, TransferState, View, What};
use espcrypt_core::vault::{self, Store};
use espcrypt_core::{config, machine, server};
use parking_lot::Mutex;
use std::sync::{Arc, OnceLock, Weak};

type OnWork = Box<dyn Fn(&OpenFile) + Send>;

struct Hooks {
    bs: Vec<Arc<Board>>,
    link: OnceLock<Weak<Link>>,
    on_work: Mutex<Option<OnWork>>,
}

pub struct Link {
    pub vaults: Arc<vault::Manager>,
    pub servers: Arc<Servers>,
    pub drives: Arc<Drives>,
    pub local: Arc<machine::Manager>,
    pub remote: Arc<machine::Remote>,
    hooks: Arc<Hooks>,
}

/// Only what goes wrong; the rest of the log is for the app.
fn log(level: &str, text: &str) {
    if level == "warn" || level == "error" {
        end_report();
        say!("{text}");
    }
}

impl Hooks {
    fn new(bs: &Boards) -> Arc<Hooks> {
        Arc::new(Hooks { bs: bs.to_vec(), link: OnceLock::new(), on_work: Mutex::new(None) })
    }

    fn link(&self) -> Option<Arc<Link>> {
        self.link.get()?.upgrade()
    }

    fn one(&self) -> Option<&Arc<Board>> {
        self.bs.first().filter(|_| self.bs.len() == 1)
    }
}

/// Whether two boards are the two sides of the mirror and so hold the same
/// keyfiles.
pub fn mirror_partners(x: &str, y: &str) -> bool {
    let c = settings::mirror();
    let norm = |s: &str| s.trim().replace(':', " ").to_uppercase();
    let (x, y, m, b) = (norm(x), norm(y), norm(&c.main), norm(&c.backup));
    c.on() && (x == m && y == b || x == b && y == m)
}

impl vault::Hooks for Hooks {
    fn device(&self) -> Option<Store> {
        self.one().map(|b| vault::store(&b.dev))
    }

    fn devices(&self) -> Vec<Store> {
        self.bs.iter().map(|b| vault::store(&b.dev)).collect()
    }

    fn progress(&self, text: &str) {
        report(text, 0, 0);
    }

    fn step(&self, done: i64, total: i64, text: &str) {
        report(text, done, total);
    }

    fn log(&self, level: &str, text: String) {
        log(level, &text);
    }

    fn notice(&self, title: &str, body: &str) {
        log("warn", &format!("{title}. {body}"));
    }

    fn same_data(&self, a: &str, b: &str) -> bool {
        mirror_partners(a, b)
    }

    fn before_lock(&self, ctx: &Ctx, id: &str) -> Result<()> {
        if let Some(l) = self.link() {
            l.local.stop_for_vault(ctx, id);
        }
        Ok(())
    }

    fn after_lock(&self, ctx: &Ctx, v: &vault::Vault) -> Result<()> {
        if let Some(l) = self.link().filter(|_| !v.server.is_empty()) {
            l.drives.after_lock(ctx, v);
        }
        Ok(())
    }

    fn used_elsewhere(&self, v: &vault::Vault) -> Option<String> {
        self.link().unwrap_or_else(|| Link::new(&self.bs)).drives.uses_keyfile(v)
    }
}

impl machine::Hooks for Hooks {
    fn progress(&self, stage: &str, done: i64, total: i64) {
        report(stage, done >> 10, total >> 10);
    }

    fn log(&self, level: &str, text: String) {
        log(level, &text);
    }
}

impl server::Hooks for Hooks {
    fn boards(&self) -> Vec<server::Board> {
        self.bs.iter().map(|b| server::Board(b.dev.clone())).collect()
    }

    fn active(&self) -> Result<server::Board> {
        self.one().map(|b| server::Board(b.dev.clone())).ok_or_else(|| anyhow!("several boards connected: choose one with --board"))
    }

    fn log(&self, level: &str, text: String) {
        log(level, &text);
    }

    fn transfer(&self, t: &Transfer) {
        if t.state != TransferState::Running {
            return;
        }
        let what = match t.kind {
            What::Copy => "Copying",
            What::Move => "Moving",
            What::Delete => "Deleting",
        };
        let text = if t.note.is_empty() { format!("{what} {}", t.title) } else { t.note.clone() };
        report(&text, t.done >> 10, t.total >> 10);
    }

    fn work(&self, f: &OpenFile) {
        if let Some(tell) = &*self.on_work.lock() {
            tell(f);
        }
    }

    fn progress(&self, text: &str, done: i64, total: i64) {
        report(text, done >> 10, total >> 10);
    }

    fn notice(&self, title: &str, body: &str) {
        end_report();
        say!("{title}. {body}");
    }
}

/// The vaults of this computer.
pub fn manager(bs: &Boards) -> vault::Manager {
    vault::Manager::new(Hooks::new(bs))
}

pub fn known_vaults() -> Vec<vault::View> {
    vault::Manager::new(Arc::new(vault::NoBoard)).list()
}

/// How a vault names the board that holds its keyfile.
pub fn serial_key(b: &Board) -> String {
    let st = b.st();
    format!("{} {}", st.chip, st.device_id)
}

/// Closes the vaults whose keyfile is on a board, so nothing stays open when
/// the board is locked, replaced or erased.
pub fn close_vaults_of(ctx: &Ctx, vm: &vault::Manager, b: &Board) -> Result<()> {
    let done = vm.lock_for_device(ctx, &serial_key(b)).1;
    done.map_err(|e| e.context(format!("close the vaults that use {} first (files may be in use)", b.label())))
}

pub fn lock_board(ctx: &Ctx, vm: &vault::Manager, b: &Board) -> Result<()> {
    close_vaults_of(ctx, vm, b)?;
    b.dev.lock()?;
    b.change(|s| s.unlocked = false);
    Ok(())
}

impl Link {
    pub fn new(bs: &Boards) -> Arc<Link> {
        let hooks = Hooks::new(bs);
        let vaults = Arc::new(vault::Manager::new(hooks.clone()));
        let servers = Servers::new(hooks.clone(), config::dir().join("server-files"));
        let drives = Arc::new(Drives { servers: servers.clone(), vaults: vaults.clone(), apart: true });
        let local = machine::Manager::new(vaults.clone(), hooks.clone());
        let remote = machine::Remote::new(servers.clone(), local.clone(), hooks.clone());
        let l = Arc::new(Link { vaults, servers, drives, local, remote, hooks });
        let _ = l.hooks.link.set(Arc::downgrade(&l));
        l
    }

    /// Gets every change of a file that is open from a server.
    pub fn on_work(&self, f: impl Fn(&OpenFile) + Send + 'static) {
        *self.hooks.on_work.lock() = Some(Box::new(f));
    }

    pub fn find(&self, name: &str) -> Result<View> {
        let list = self.servers.list()?;
        if let ("", [s]) = (name, &list[..]) {
            return Ok(s.clone());
        }
        let is = |s: &&View| s.id == name || same(&s.name, name) || same(&s.host, name) || !s.outside.is_empty() && same(&s.outside, name);
        if let Some(s) = list.iter().find(is) {
            return Ok(s.clone());
        }
        if list.is_empty() {
            bail!("no server on your espvault yet (espcrypt server add user@address)");
        }
        let names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
        bail!("no server {name:?} (you have: {})", names.join(", "))
    }
}

/// The connections end with the command.
impl Drop for Link {
    fn drop(&mut self) {
        self.servers.close_for("");
    }
}

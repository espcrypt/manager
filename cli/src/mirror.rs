//! Two boards that are kept the same.

use crate::common::*;
use crate::link::{close_vaults_of, manager};
use crate::settings;
use crate::wireless::{self, all_boards, pairings};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::app::MirrorConfig;
use espcrypt_core::board::Status;
use espcrypt_core::proc::Ctx;
use espcrypt_core::slots::{self, Conflict, Side, SyncBoard, SyncState};
use espcrypt_core::util::unix_now;
use espcrypt_core::vault;
use espcrypt_core::{backup, time};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn serial_of(id: &str) -> &str {
    id.rsplit(':').next().unwrap_or(id)
}

/// How the app names a board in its settings.
fn board_key(st: &Status) -> String {
    format!("{}:{}", st.chip.trim(), st.device_id.trim()).to_uppercase()
}

fn now() -> String {
    time::second(unix_now())
}

/// The same with main and backup the other way round. Passkeys that still wait
/// go from the same board as before.
fn swapped(mut c: MirrorConfig) -> MirrorConfig {
    std::mem::swap(&mut c.main, &mut c.backup);
    if c.passkeys_pending {
        c.passkey_from = if c.passkey_from == "backup" { "main" } else { "backup" }.into();
    }
    c.slots = c.slots.swapped();
    c
}

struct Half {
    name: &'static str,
    board: Arc<Board>,
    via: String,
}

impl Half {
    fn st(&self) -> Status {
        self.board.st()
    }

    fn read(&self) -> Result<Status> {
        let st = self.board.dev.status()?;
        self.board.change(|s| *s = st.clone());
        Ok(st)
    }

    fn sync(&self) -> SyncBoard<'_> {
        SyncBoard { name: self.name, dev: &self.board.dev }
    }
}

/// Both boards of the mirror, reached over USB or Wi-Fi.
struct Mirror {
    cfg: MirrorConfig,
    main: Half,
    backup: Half,
    /// Which one has newer data; none when they are the same.
    side: Option<Side>,
}

/// What of the rest is newer.
#[derive(Clone, Copy, PartialEq)]
enum Newer {
    Nothing,
    At(Side),
    /// One is locked, so it cannot be copied.
    Locked,
}

/// Nothing was overwritten: the user has to choose a side.
#[derive(Debug)]
struct Keep(String);

impl std::fmt::Display for Keep {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} (nothing was overwritten)", self.0)
    }
}

impl std::error::Error for Keep {}

fn reach(name: &'static str, id: &str, bs: &Boards) -> Result<Half> {
    let serial = serial_of(id);
    if let Some(b) = bs.iter().find(|b| b.id().eq_ignore_ascii_case(serial)) {
        let st = b.dev.cached_status(Duration::from_secs(2)).with_context(|| format!("the {name} board ({serial}) does not answer"))?;
        b.change(|s| *s = st);
        let via = if b.remote() { b.port.clone() } else { "USB".into() };
        return Ok(Half { name, board: b.clone(), via });
    }
    let pairs = pairings();
    let Some(p) = pairs.get(&serial.to_uppercase()) else {
        bail!("the {name} board ({serial}) is not on USB and this computer is not paired with it");
    };
    let host = selection().host;
    let board = wireless::dial(p, or(&host, &p.last_ip), "")
        .with_context(|| format!("the {name} board ({serial}) is not on USB or reachable over Wi-Fi"))?;
    Ok(Half { name, via: board.port.clone(), board })
}

/// Which side changed since the last sync.
fn compare(main: &str, backup: &str, last: &str) -> Option<Side> {
    match (main != last, backup != last) {
        _ if main == backup => None,
        (true, false) => Some(Side::Main),
        (false, true) => Some(Side::Backup),
        _ => Some(Side::Both),
    }
}

/// Adds what was done to a message; "In sync." is not true any more then.
fn and(msg: &str, more: &str) -> String {
    let before = if msg == "In sync." { String::new() } else { format!("{msg} ") };
    before + more
}

impl Mirror {
    fn reach(bs: &Boards) -> Result<Mirror> {
        let cfg = settings::mirror();
        if !cfg.on() {
            bail!("no mirror set up: `espcrypt mirror start <main> <backup>` makes one");
        }
        let (main, backup) = (reach("main", &cfg.main, bs)?, reach("backup", &cfg.backup, bs)?);
        let side = compare(&main.st().container_hash, &backup.st().container_hash, &cfg.hash);
        Ok(Mirror { cfg, main, backup, side })
    }

    fn halves(&self) -> [&Half; 2] {
        [&self.main, &self.backup]
    }

    fn both_open(&self) -> bool {
        self.halves().iter().all(|h| h.st().unlocked)
    }

    fn save(&self) -> Result<()> {
        settings::set_mirror(&self.cfg)
    }

    /// From which one to which one, for a side that is not Both.
    fn way(&self, side: Side) -> (&Half, &Half) {
        if side == Side::Backup { (&self.backup, &self.main) } else { (&self.main, &self.backup) }
    }

    /// Why no side can be copied on its own without losing data.
    fn conflict(&self) -> Option<String> {
        match self.cfg.conflict.as_str() {
            "" if self.side == Some(Side::Both) => Some("Both boards changed since the last sync: choose which one to keep.".into()),
            "" => None,
            why => Some(format!("{why} Choose which one to keep.")),
        }
    }

    /// Keeps a conflict for the app, and gives it as an error.
    fn stuck(&mut self, why: String) -> anyhow::Error {
        self.cfg.conflict = why;
        let _ = self.save();
        Keep(self.conflict().unwrap_or_default()).into()
    }

    fn passkeys(&self) -> Newer {
        let (m, b, c) = (self.main.st(), self.backup.st(), &self.cfg);
        if !m.passkey || !b.passkey || !c.passkeys_pending && m.passkey_rev == b.passkey_rev {
            return Newer::Nothing;
        }
        if !m.unlocked || !b.unlocked {
            return Newer::Locked;
        }
        Newer::At(match (m.passkey_rev != c.passkey_rev, b.passkey_rev != c.passkey_rev) {
            _ if c.passkeys_pending => if c.passkey_from == "backup" { Side::Backup } else { Side::Main },
            (true, false) => Side::Main,
            (false, true) => Side::Backup,
            _ => Side::Both,
        })
    }

    /// The same for the codes and passwords; Both is compared and joined by the
    /// sync.
    fn codes(&self) -> Newer {
        match self.cfg.slots.side(&self.main.st(), &self.backup.st()) {
            None => Newer::Nothing,
            Some(_) if !self.both_open() => Newer::Locked,
            Some(s) => Newer::At(s),
        }
    }

    /// Older firmware does not tell when its codes changed.
    fn uncounted(&self) -> bool {
        let (m, b) = (self.main.st(), self.backup.st());
        m.totp && b.totp && (m.slot_rev.is_none() || b.slot_rev.is_none())
    }

    fn lines(&self) {
        for h in self.halves() {
            let st = h.st();
            let state = if st.unlocked { "unlocked" } else { "locked" };
            out!("{:<6} {}  {state}  over {}  rev {}  {}", h.name, st.device_id, h.via, st.rev, st.container_hash);
        }
    }

    fn summary(&self) -> String {
        if let Some(why) = self.conflict() {
            return why;
        }
        if let Some(side) = self.side {
            let (src, dst) = self.way(side);
            return format!("Out of sync: {} has newer data than {}.", src.name, dst.name);
        }
        match (self.passkeys(), self.codes()) {
            (Newer::Locked, _) => LOCKED,
            (Newer::At(Side::Both), _) => PASSKEYS,
            (Newer::At(_), _) => "Out of sync: the passkeys changed.",
            (_, Newer::Locked) => "Unlock both boards (same passphrase) to sync the codes.",
            (_, Newer::At(_)) => "Out of sync: the codes changed.",
            _ if self.uncounted() => {
                "In sync. Codes changed later sync with `espcrypt sync`; with firmware 0.1.50 on both boards they sync by themselves."
            }
            _ => "In sync.",
        }
        .into()
    }

    /// Copies the newer side to the other, then the passkeys and codes, and
    /// gives what it did.
    fn sync(&mut self) -> Result<String> {
        if let Some(why) = self.conflict() {
            return Err(Keep(why).into());
        }
        let Some(side) = self.side else {
            let st = self.main.st();
            if self.cfg.hash != st.container_hash {
                (self.cfg.hash, self.cfg.rev) = (st.container_hash, st.rev);
                let _ = self.save();
            }
            return self.the_rest("In sync.".into());
        };
        // Never remove on its own what only the other board holds, and keep a
        // copy of what is replaced.
        let (src, dst) = self.way(side);
        let only = backup::only_on(&dst.board.dev, &src.board.dev);
        if !only.is_empty() {
            let why = format!("{} holds {} that {} does not.", dst.name, only.join(", "), src.name);
            return Err(self.stuck(why));
        }
        let msg = self.copy(side)?;
        self.the_rest(msg)
    }

    /// Puts the data of one side on the other.
    fn copy(&mut self, side: Side) -> Result<String> {
        let (src, dst) = self.way(side);
        backup::save_before_sync(&dst.board.dev, &backup::safety_dir())
            .with_context(|| format!("could not keep a copy of {} before syncing, so nothing was changed", dst.name))?;
        let start = Instant::now();
        let (data, rev) = src.board.dev.export_container().with_context(|| format!("reading {}", src.name))?;
        dst.board.dev.import_container(&data, rev).with_context(|| format!("writing {}", dst.name))?;
        let msg = format!("Copied {} -> {} over {} in {:.1} s.", src.name, dst.name, dst.via, start.elapsed().as_secs_f64());
        if let Ok(st) = dst.read() {
            self.cfg.hash = st.container_hash;
        }
        (self.cfg.rev, self.cfg.last_sync) = (rev, now());
        self.save()?;
        self.side = None;
        Ok(msg)
    }

    /// Copies newer passkeys and codes and adds to msg what came of it.
    fn the_rest(&mut self, msg: String) -> Result<String> {
        let msg = self.copy_passkeys(msg)?;
        let side = match self.codes() {
            Newer::Nothing if self.both_open() && self.uncounted() => Side::Both, // compare them
            Newer::Nothing => return Ok(msg),
            Newer::Locked if msg.contains("Unlock both") => return Ok(msg),
            Newer::Locked => return Ok(and(&msg, "Unlock both boards (same passphrase) to sync the codes.")),
            Newer::At(s) => s,
        };
        let (next, done) = match slots::sync(self.main.sync(), self.backup.sync(), Some(side), &backup::safety_dir()) {
            Ok(x) => x,
            Err(e) => match e.downcast::<Conflict>() {
                Ok(c) => return Err(self.stuck(c.0)),
                Err(e) => return Err(e),
            },
        };
        if !done.is_empty() {
            self.cfg.last_sync = now();
        }
        if next != self.cfg.slots || !done.is_empty() {
            self.cfg.slots = next;
            self.save()?;
        }
        self.halves().iter().for_each(|h| drop(h.read()));
        Ok(if done.is_empty() { msg } else { and(&msg, &format!("{}.", done.join("; "))) })
    }

    fn copy_passkeys(&mut self, msg: String) -> Result<String> {
        let side = match self.passkeys() {
            Newer::Nothing => return Ok(msg),
            Newer::Locked => return Ok(and(&msg, LOCKED)),
            Newer::At(Side::Both) => return Err(Keep(PASSKEYS.into()).into()),
            Newer::At(s) => s,
        };
        let (src, dst) = self.way(side);
        let (data, rev) = src.board.dev.export_passkeys().with_context(|| format!("reading passkeys from {}", src.name))?;
        dst.board.dev.import_passkeys(&data).with_context(|| format!("writing passkeys to {}", dst.name))?;
        let _ = dst.read();
        let done = format!("Passkeys copied {} -> {}.", src.name, dst.name);
        (self.cfg.passkey_rev, self.cfg.passkeys_pending, self.cfg.last_sync) = (rev, false, now());
        self.save()?;
        Ok(and(&msg, &done))
    }

    /// Copies one side over the other whatever changed.
    fn keep(&mut self, ctx: &Ctx, vm: &vault::Manager, side: Side) -> Result<String> {
        close_vaults_of(ctx, vm, &self.way(side).1.board)?;
        let id = if side == Side::Main { "main" } else { "backup" };
        self.cfg.conflict.clear();
        if self.main.st().passkey && self.backup.st().passkey {
            (self.cfg.passkeys_pending, self.cfg.passkey_from) = (true, id.into());
        }
        self.cfg.slots = SyncState { pending: id.into(), ..Default::default() };
        let msg = self.copy(side)?;
        self.the_rest(msg)
    }
}

const LOCKED: &str = "Unlock both boards (same passphrase) to sync the passkeys and codes.";
const PASSKEYS: &str = "The passkeys changed on both boards since the last sync: choose which one to keep.";
const CHOOSE: &str = "Run `espcrypt mirror keep main` or `espcrypt mirror keep backup`";

fn show(bs: &Boards) -> Result<()> {
    let m = Mirror::reach(bs)?;
    m.lines();
    out!("{}", m.summary());
    if m.conflict().is_some() || m.passkeys() == Newer::At(Side::Both) {
        out!("{CHOOSE}.");
    } else if m.side.is_some() || m.passkeys() != Newer::Nothing || m.codes() != Newer::Nothing {
        out!("Run `espcrypt sync` to copy it.");
    }
    Ok(())
}

pub fn sync(_: &[String], bs: &Boards) -> Result<()> {
    let mut m = Mirror::reach(bs)?;
    m.lines();
    if (m.passkeys() == Newer::Locked || m.codes() == Newer::Locked) && m.conflict().is_none() {
        for h in m.halves() {
            ensure_unlocked(&h.board)?;
        }
    }
    let msg = m.sync().map_err(|e| if e.is::<Keep>() { anyhow!("{e:#}\n{CHOOSE}") } else { e })?;
    out!("{msg}");
    Ok(())
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "start swap stop keep");
    let ctx = Ctx::new();
    match cmd {
        "start" => {
            if rest.len() < 2 {
                bail!("usage: espcrypt mirror start <main board> <backup board>");
            }
            settings::app_closed()?;
            let all = all_boards(bs);
            let (main, other) = (pick_from(&all, &rest[0])?, pick_from(&all, &rest[1])?);
            if Arc::ptr_eq(&main, &other) {
                bail!("name two different boards");
            }
            sure_on(Some(&main), &format!("Everything on {} is replaced by the data on {}.", other.label(), main.label()))?;
            out!("{}", start(&ctx, &manager(&all), &main, &other)?);
        }
        "keep" => {
            let side = match arg(rest, 0).to_lowercase().as_str() {
                "main" => Side::Main,
                "backup" => Side::Backup,
                _ => bail!("usage: espcrypt mirror keep main|backup"),
            };
            let mut m = Mirror::reach(bs)?;
            let src = m.way(side).0;
            sure_on(Some(&src.board), &format!("The other board is overwritten with the data of {}.", src.name))?;
            out!("{}", m.keep(&ctx, &manager(bs), side)?);
        }
        "swap" | "stop" => {
            let c = settings::mirror();
            if c.main.is_empty() {
                bail!("no mirror set up");
            }
            settings::app_closed()?;
            settings::set_mirror(&if cmd == "stop" { MirrorConfig::default() } else { swapped(c) })?;
            out!("{}", if cmd == "stop" { "Mirror stopped; both boards keep their data" } else { "Main and backup swapped" });
        }
        _ => show(bs)?,
    }
    Ok(())
}

/// Makes backup a copy of main and saves the pair, like the app does.
fn start(ctx: &Ctx, vm: &vault::Manager, main: &Arc<Board>, other: &Arc<Board>) -> Result<String> {
    let half = |name, b: &Arc<Board>| Half { name, board: b.clone(), via: String::new() };
    let (m, b) = (half("main", main), half("backup", other));
    if m.st().device_id == b.st().device_id {
        bail!("choose two different boards");
    }
    let ms = m.read()?;
    if !ms.initialized {
        bail!("set a passphrase on the main board first");
    }
    if !b.read()?.storage_ready {
        other.dev.initialize_storage().with_context(|| format!("preparing {}", other.label()))?;
    }
    close_vaults_of(ctx, vm, other)?;
    backup::save_before_sync(&other.dev, &backup::safety_dir())
        .with_context(|| format!("could not keep a copy of {} first, so nothing was changed", other.label()))?;
    let (data, rev) = main.dev.export_container().with_context(|| format!("reading {}", main.label()))?;
    other.dev.import_container(&data, rev).with_context(|| format!("writing {}", other.label()))?;
    let hash = b.read().map(|st| st.container_hash).unwrap_or_default();
    let bs = b.st();
    let cfg = MirrorConfig {
        main: board_key(&ms),
        backup: board_key(&bs),
        rev,
        hash,
        passkeys_pending: ms.passkey && bs.passkey,
        passkey_from: "main".into(),
        slots: SyncState { pending: "main".into(), ..Default::default() },
        last_sync: now(),
        ..Default::default()
    };
    settings::set_mirror(&cfg)?;
    Mirror { cfg, main: m, backup: b, side: None }.the_rest(format!("{} now mirrors {}.", other.label(), main.label()))
}

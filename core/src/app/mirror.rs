//! Two espvaults that are kept the same.

use super::boards::same_board;
use super::*;
use crate::backup;
use crate::board::Status;
use crate::slots::{self, Side, SyncBoard, SyncState};
use anyhow::{Context, bail};

/// One of the two on the page.
#[derive(Clone, Default)]
pub struct MirrorBoard {
    pub id: String,
    pub label: String,
    /// None when it is not here, or does not answer.
    pub status: Option<Status>,
    pub board: Option<Arc<Entry>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MirrorState {
    #[default]
    Off,
    Waiting,
    Conflict,
    Unlock,
    Busy,
    Same,
    Failed,
}

#[derive(Clone, Default)]
pub struct MirrorStatus {
    pub main: MirrorBoard,
    pub backup: MirrorBoard,
    pub state: MirrorState,
    pub message: String,
    pub last_sync: String,
    pub note: &'static str,
}

/// Which board has the newer container, by its hash or on older firmware by its
/// counter.
fn container_side(c: &MirrorConfig, m: &Status, b: &Status) -> Option<Side> {
    let of = |m, b| match (m, b) {
        (true, false) => Some(Side::Main),
        (false, true) => Some(Side::Backup),
        _ => Some(Side::Both),
    };
    let (mh, bh) = (&m.container_hash, &b.container_hash);
    let hashes = !mh.is_empty() && !bh.is_empty();
    if hashes && mh == bh {
        return None;
    }
    if hashes && !c.hash.is_empty() {
        return of(*mh != c.hash, *bh != c.hash);
    }
    if m.rev == b.rev {
        return hashes.then_some(Side::Both);
    }
    of(m.rev != c.rev, b.rev != c.rev)
}

/// The board that has to be unlocked before the data can be copied the way side
/// says: a board only lets its data out unlocked, and the one that is written to
/// is saved first.
fn still_locked<'a>(side: Option<Side>, m: (&'a str, &Status), b: (&'a str, &Status)) -> Option<&'a str> {
    let (src, dst) = match side? {
        Side::Main => (m, b),
        Side::Backup => (b, m),
        Side::Both => return None,
    };
    let locked = |s: &Status| s.leaves_unlocked() && !s.unlocked;
    if locked(src.1) {
        return Some(src.0);
    }
    (locked(dst.1) && dst.1.initialized).then_some(dst.0)
}

fn slots_uncounted(m: &Status, b: &Status) -> bool {
    slots::holds(m) && slots::holds(b) && (m.slot_rev.is_none() || b.slot_rev.is_none())
}

fn passkeys_wait(c: &MirrorConfig, m: &Status, b: &Status) -> bool {
    m.passkey && b.passkey && (c.passkeys_pending || m.passkey_rev != b.passkey_rev)
}

fn now() -> String {
    time::second(crate::util::unix_now())
}

const CONNECT_BOTH: &str = "connect both espvaults first";

impl App {
    fn mirror_entry(&self, id: &str) -> Option<Arc<Entry>> {
        self.entry(id).or_else(|| self.entries().into_iter().find(|e| same_board(&e.id, id)))
    }

    fn set_mirror(&self, c: MirrorConfig) {
        self.remember(|s| s.mirror = c);
        self.emit(Event::Mirror);
        self.emit(Event::Boards);
    }

    fn set_mirror_error(&self, e: Option<anyhow::Error>) {
        let msg = e.map(|e| crate::errors::text(&e)).unwrap_or_default();
        let mut now = self.mirror_error.lock();
        if *now != msg {
            now.clone_from(&msg);
            drop(now);
            if !msg.is_empty() {
                say!(self, "error", "[Mirror] {msg}");
            }
            self.emit(Event::Mirror);
        }
    }

    /// Whether two boards are the two of the mirror.
    pub(super) fn mirror_partners(&self, x: &str, y: &str) -> bool {
        let c = self.settings.lock().mirror.clone();
        let same = |a: &str, b: &str| {
            let norm = |s: &str| s.trim().replace(':', " ").to_uppercase();
            norm(a) == norm(b)
        };
        c.on() && (same(x, &c.main) && same(y, &c.backup) || same(x, &c.backup) && same(y, &c.main))
    }

    /// What to do about a side that is not here.
    fn mirror_missing(&self, b: &MirrorBoard) -> String {
        let label = &b.label;
        if b.board.is_some() {
            return format!("{label} is connected but does not answer.");
        }
        if self.pairing(b.id.rsplit(':').next().unwrap_or(&b.id)).is_none() {
            return format!("{label} is not connected. Plug it in by USB; to sync over the air, first pair it with this computer on its Wireless page.");
        }
        if !self.settings().auto_connect {
            return format!("{label} is not connected, and connecting by itself is off in the settings.");
        }
        format!("{label} is not found on USB, Wi-Fi or Bluetooth.")
    }

    fn mirror_board(&self, id: &str) -> MirrorBoard {
        let board = self.mirror_entry(id);
        let label = board.as_ref().map_or_else(|| id.replacen(':', " · ", 1), |e| e.label.clone());
        let status = board.as_ref().and_then(|e| e.status(5).ok()).map(|mut s| {
            if s.busy {
                s.container_hash.clear();
            }
            s
        });
        MirrorBoard { id: id.into(), label, status, board }
    }

    pub fn mirror(&self) -> MirrorStatus {
        let c = self.settings().mirror;
        if !c.on() {
            return MirrorStatus { last_sync: c.last_sync, ..Default::default() };
        }
        let (main, backup) = (self.mirror_board(&c.main), self.mirror_board(&c.backup));
        let (state, message, note) = self.mirror_state(&c, &main, &backup);
        MirrorStatus { main, backup, state, message, note, last_sync: c.last_sync }
    }

    fn mirror_state(&self, c: &MirrorConfig, main: &MirrorBoard, backup: &MirrorBoard) -> (MirrorState, String, &'static str) {
        use MirrorState::*;
        let say = |state, text: &str| (state, text.to_string(), "");
        let (Some(m), Some(b)) = (&main.status, &backup.status) else {
            let missing: Vec<String> = [main, backup].iter().filter(|x| x.status.is_none()).map(|x| self.mirror_missing(x)).collect();
            return say(Waiting, &missing.join(" "));
        };
        let error = self.mirror_error.lock().clone();
        if !error.is_empty() {
            return say(Failed, &format!("Sync failed: {error}"));
        }
        if !c.conflict.is_empty() {
            return say(Conflict, &format!("{} Choose which one to keep; the other is saved as a backup on this computer first.", c.conflict));
        }
        let side = container_side(c, m, b);
        if side == Some(Side::Both) {
            return say(Conflict, "Both ESP32s changed since the last sync. Choose which one to keep.");
        }
        if let Some(who) = still_locked(side, (&main.label, m), (&backup.label, b)) {
            return say(Unlock, &format!("Unlock {who} to sync: it keeps its data sealed with its chip, so the data only leaves it unlocked."));
        }
        if side.is_some() {
            return say(Busy, "Syncing…");
        }
        let codes = c.slots.side(m, b).is_some();
        if !(m.unlocked && b.unlocked) && (codes || passkeys_wait(c, m, b)) {
            return say(Unlock, "Unlock both espvaults to sync the passkeys and codes.");
        }
        if passkeys_wait(c, m, b) && !c.passkeys_pending && m.passkey_rev != c.passkey_rev && b.passkey_rev != c.passkey_rev {
            return say(Conflict, "The passkeys changed on both ESP32s since the last sync. Choose which one to keep.");
        }
        if codes {
            return say(Busy, "Syncing the codes…");
        }
        let old = "Update the firmware of both espvaults to 0.1.50 or newer: then changed codes sync by themselves. Until then, use Sync now.";
        (Same, "In sync".into(), if slots_uncounted(m, b) { old } else { "" })
    }

    /// Writes the container of one board over that of the other, which is saved
    /// on this computer first.
    fn copy_container(&self, src: &Entry, dst: &Entry, close_vaults: bool) -> Result<u32> {
        let (from, to) = (&src.label, &dst.label);
        let saved = backup::save_before_sync(&dst.device, &backup::safety_dir())
            .with_context(|| format!("could not keep a copy of {to} before syncing, so nothing was changed"))?;
        if let Some(p) = saved {
            say!(self, "info", "[Mirror] Saved {to}'s data before the sync: {}", p.display());
        }
        let (data, rev) = src.device.export_container().with_context(|| format!("reading {from}"))?;
        if close_vaults {
            self.lock_vaults_of(&dst.key()).with_context(|| format!("close the vaults that use {to} first"))?;
            if self.is_active(&dst.id) {
                self.lock_all_vaults()?;
            }
        }
        dst.device.import_container(&data, rev).with_context(|| format!("writing {to}"))?;
        say!(self, "info", "[Mirror] Vault data copied from {from} to {to} (revision {rev})");
        Ok(rev)
    }

    fn copy_passkeys(&self, src: &Entry, dst: &Entry) -> Result<u32> {
        let (data, rev) = src.device.export_passkeys().with_context(|| format!("reading passkeys from {}", src.label))?;
        dst.device.import_passkeys(&data).with_context(|| format!("writing passkeys to {}", dst.label))?;
        say!(self, "info", "[Mirror] Passkeys copied from {} to {}", src.label, dst.label);
        Ok(rev)
    }

    pub(super) fn watch_mirror(&self) {
        while self.ctx.sleep(secs(3)) {
            self.restore_pending();
            if !self.aside() {
                self.sync_mirror(false);
            }
        }
    }

    /// Syncs the two boards when one changed. fresh asks both for their status
    /// now; otherwise what the app already has is enough to see that nothing
    /// changed, which keeps a link over the air free for other commands.
    fn sync_mirror(&self, fresh: bool) {
        let Some(_one) = self.mirror.try_lock() else { return };
        let before = self.settings().mirror;
        if self.rom_busy() || !before.on() {
            return;
        }
        let (Some(m), Some(b)) = (self.mirror_entry(&before.main), self.mirror_entry(&before.backup)) else { return };
        let mut c = before.clone();
        let done = self.sync_boards(&m, &b, &mut c, fresh);
        if c != before {
            self.set_mirror(c);
        }
        match done {
            // Both answer: an error from before is over.
            Ok(true) => self.set_mirror_error(None),
            Ok(false) => {}
            Err(e) => self.set_mirror_error(Some(e)),
        }
    }

    /// False when the boards had no time.
    fn sync_boards(&self, m: &Entry, b: &Entry, c: &mut MirrorConfig, fresh: bool) -> Result<bool> {
        let ask = |e: &Entry, fresh| if fresh { e.device.status() } else { e.status(1) }.with_context(|| format!("{} does not answer", e.label));
        let (mut ms, mut bs) = (ask(m, fresh)?, ask(b, fresh)?);
        let work = container_side(c, &ms, &bs).is_some() || ms.unlocked && bs.unlocked && (c.slots.side(&ms, &bs).is_some() || passkeys_wait(c, &ms, &bs));
        if !fresh && work {
            // Never copy on an old answer.
            (ms, bs) = (ask(m, true)?, ask(b, true)?);
        }
        if ms.busy || bs.busy {
            return Ok(false);
        }
        if c.conflict.is_empty()
            && let Some(side) = container_side(c, &ms, &bs)
        {
            let (src, dst) = match side {
                Side::Main => (m, b),
                Side::Backup => (b, m),
                Side::Both => return Ok(true),
            };
            // The page asks to unlock it; trying now only fails.
            if still_locked(Some(side), ("", &ms), ("", &bs)).is_some() {
                return Ok(true);
            }
            // Never remove by itself what only the other board holds: a keyfile
            // made there is the only copy, and a vault without it is lost.
            let only = backup::only_on(&dst.device, &src.device);
            if !only.is_empty() {
                c.conflict = format!("{} holds {} that {} does not.", dst.label, only.join(", "), src.label);
                say!(self, "warn", "[Mirror] Not syncing: {}", c.conflict);
                return Ok(true);
            }
            c.rev = self.copy_container(src, dst, false)?;
            c.last_sync = now();
            c.hash.clear();
            (ms, bs) = (ask(m, true)?, ask(b, true)?);
            if ms.container_hash == bs.container_hash {
                c.hash.clone_from(&ms.container_hash);
            }
        } else if !ms.container_hash.is_empty() && c.hash != ms.container_hash {
            c.hash.clone_from(&ms.container_hash);
            c.rev = ms.rev;
        }
        if !ms.unlocked || !bs.unlocked {
            return Ok(true);
        }

        if passkeys_wait(c, &ms, &bs) {
            let way = match (ms.passkey_rev != c.passkey_rev, bs.passkey_rev != c.passkey_rev) {
                _ if c.passkeys_pending && c.passkey_from == "backup" => Some((b, m)),
                _ if c.passkeys_pending => Some((m, b)),
                (true, false) => Some((m, b)),
                (false, true) => Some((b, m)),
                _ => None,
            };
            if let Some((src, dst)) = way {
                (c.passkey_rev, c.passkeys_pending) = (self.copy_passkeys(src, dst)?, false);
                c.last_sync = now();
            }
        }

        let mut side = c.slots.side(&ms, &bs);
        if fresh && side.is_none() && slots_uncounted(&ms, &bs) {
            // Older firmware does not tell: compare them.
            side = Some(Side::Both);
        }
        if side.is_some() && c.conflict.is_empty() && ms.container_hash == bs.container_hash {
            let of = |e: &'_ Entry| (e.label.clone(), e.device.clone());
            let ((mn, md), (bn, bd)) = (of(m), of(b));
            match slots::sync(SyncBoard { name: &mn, dev: &md }, SyncBoard { name: &bn, dev: &bd }, side, &backup::safety_dir()) {
                Err(e) => match e.downcast::<slots::Conflict>() {
                    Ok(slots::Conflict(text)) => {
                        say!(self, "warn", "[Mirror] Not syncing: {text}");
                        c.conflict = text;
                    }
                    Err(e) => return Err(e),
                },
                Ok((state, done)) => {
                    c.slots = state;
                    if !done.is_empty() {
                        say!(self, "info", "[Mirror] {}", done.join("; "));
                        c.last_sync = now();
                    }
                }
            }
        }
        Ok(true)
    }

    /// Makes backup a copy of main, and keeps it that way.
    pub fn start_mirror(&self, main: &str, backup: &str) -> Result<()> {
        let _one = self.mirror.lock();
        if main.is_empty() || backup.is_empty() || main == backup {
            bail!("choose two different espvaults");
        }
        let (m, b) = self.entry(main).zip(self.entry(backup)).context(CONNECT_BOTH)?;
        let ms = m.device.status()?;
        if !ms.initialized {
            bail!("set up a Vault passphrase on the main ESP32 first");
        }
        let bs = b.device.status()?;
        if !bs.storage_ready {
            b.device.initialize_storage().with_context(|| format!("preparing {}", b.label))?;
        }
        let rev = self.copy_container(&m, &b, true)?;
        self.set_mirror(MirrorConfig {
            main: main.into(),
            backup: backup.into(),
            rev,
            hash: b.device.status().map(|s| s.container_hash).unwrap_or_default(),
            passkeys_pending: ms.passkey && bs.passkey,
            passkey_from: "main".into(),
            slots: SyncState { pending: "main".into(), ..Default::default() },
            last_sync: now(),
            ..Default::default()
        });
        say!(self, "info", "[Mirror] {} now mirrors {}", b.label, m.label);
        Ok(())
    }

    /// Both keep what they have.
    pub fn stop_mirror(&self) {
        self.set_mirror(MirrorConfig::default());
        self.set_mirror_error(None);
        say!(self, "info", "[Mirror] Mirror mode stopped; both ESP32s keep their data");
    }

    /// Stops the mirror when this is one of its boards.
    pub(super) fn leave_mirror(&self, e: &Entry) {
        let _one = self.mirror.lock();
        let c = self.settings().mirror;
        if same_board(&c.main, &e.id) || same_board(&c.backup, &e.id) {
            self.set_mirror(MirrorConfig::default());
            say!(self, "info", "[Mirror] Stopped: {} was reset", e.label);
        }
    }

    pub fn swap_mirror(&self) {
        let _one = self.mirror.lock();
        let mut c = self.settings().mirror;
        std::mem::swap(&mut c.main, &mut c.backup);
        // Passkeys that still wait go from the same board as before the swap.
        if c.passkeys_pending {
            c.passkey_from = if c.passkey_from == "backup" { "main" } else { "backup" }.into();
        }
        c.slots = c.slots.swapped();
        self.set_mirror(c);
    }

    pub fn sync_mirror_now(&self) -> MirrorStatus {
        self.sync_mirror(true);
        self.mirror()
    }

    /// Ends a conflict: the other board gets what this one has.
    pub fn resolve_mirror(&self, keep: Side) -> Result<()> {
        let _one = self.mirror.lock();
        let mut c = self.settings().mirror;
        let (m, b) = self.mirror_entry(&c.main).zip(self.mirror_entry(&c.backup)).context(CONNECT_BOTH)?;
        let (src, dst, from) = match keep {
            Side::Main => (m, b, "main"),
            Side::Backup => (b, m, "backup"),
            Side::Both => bail!("choose main or backup"),
        };
        let passkeys = src.device.status()?.passkey && dst.device.status()?.passkey;
        c.rev = self.copy_container(&src, &dst, true)?;
        if let Ok(st) = dst.device.status() {
            c.hash = st.container_hash;
        }
        if passkeys {
            (c.passkeys_pending, c.passkey_from) = (true, from.into());
        }
        c.slots = SyncState { pending: from.into(), ..Default::default() };
        c.last_sync = now();
        c.conflict.clear();
        self.set_mirror(c);
        Ok(())
    }
}

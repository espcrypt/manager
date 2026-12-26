//! Closing the vaults and locking the boards when nobody is there.

use super::*;
use crate::away::{self, Reason, Rules};
use crate::board::Leaving;

impl App {
    pub(super) fn watch_away(&self) {
        let (a, b) = (self.me.clone(), self.me.clone());
        away::watch(
            &self.ctx,
            move || a.upgrade().map_or(Rules::default(), |a| a.away_rules()),
            move |why| {
                if let Some(a) = b.upgrade() {
                    a.lock_away(why);
                }
            },
        );
    }

    fn away_rules(&self) -> Rules {
        let s = self.settings();
        Rules { screen_lock: s.lock_on_screen_lock, sleep: s.lock_on_sleep, after: secs(s.lock_after_minutes.max(0) as u64 * 60), used: self.front.last_used() }
    }

    /// Closes the vaults and locks the boards because nobody is there; a board
    /// that another computer uses stays open for that one. As after Lock, only
    /// the user unlocks them again, also with Stay unlocked on. It never loses
    /// work: a vault that a program uses closes when that program is done.
    fn lock_away(&self, why: Reason) {
        let boards = self.entries();
        let open = self.any_vault_open();
        let unlocked: Vec<_> = boards.iter().filter(|e| e.device.last_status(secs(600)).is_some_and(|s| s.unlocked)).cloned().collect();
        self.hold_all(&boards);
        self.forget_passwords();
        self.revoke_browsers();
        if unlocked.is_empty() && !open {
            return;
        }
        say!(self, "info", "Locking: {}", why.text());
        self.emit(Event::Away);

        // Vaults first, as they may have to tell their server; but the board does
        // not wait for a slow one, and not at all when the computer goes to sleep.
        let a = self.me();
        let vaults = move || {
            if a.close_unused() || a.lock.locking_away.swap(true, SeqCst) {
                return;
            }
            a.notify("A vault is still open", "Something still uses it. It closes as soon as that is done.", "vaults");
            a.go(move |a| {
                a.close_when_unused(&boards);
                a.lock.locking_away.store(false, SeqCst);
            });
        };
        let each = unlocked.into_iter().map(|e| {
            let a = self.me();
            move || a.lock_held(e)
        });
        if why == Reason::Asleep {
            let jobs = each.map(|f| Box::new(f) as Box<dyn FnOnce() + Send>).chain([Box::new(vaults) as Box<dyn FnOnce() + Send>]);
            within(Duration::from_millis(1500), jobs);
        } else {
            within(secs(10), std::iter::once(vaults));
            within(Duration::ZERO, each);
        }
    }

    /// Locks a board, and tries again while it does not answer, for example
    /// because the computer went to sleep halfway. One that the user unlocked
    /// meanwhile stays unlocked.
    fn lock_held(&self, mut e: Arc<Entry>) {
        for n in 0..20 {
            if n > 0 {
                std::thread::sleep(secs(3));
            }
            // A firmware update first ends.
            while self.rom_busy() {
                std::thread::sleep(secs(1));
            }
            // It may be back under a new connection.
            e = self.by_serial(&e.serial).unwrap_or(e);
            if !self.is_held(&e.serial) {
                return;
            }
            let Ok(how) = e.device.leave(&self.paired_as(&e.serial)) else { continue };
            match how {
                Leaving::Locked => say!(self, "info", "{} locked", e.label),
                Leaving::Shared => {
                    say!(self, "info", "{} stays open: another computer uses it", e.label);
                    let serial = e.serial.clone();
                    self.go(move |a| a.lock_after_others(&serial));
                }
                Leaving::Unsure => {
                    say!(self, "warn", "{} stays open: its firmware cannot tell whether another computer uses it", e.label);
                    self.notify(&format!("{} stays open", e.label), "Another computer may be using it. Update its firmware so that it can tell.", "esp32");
                }
            }
            self.emit(Event::Boards);
            return;
        }
        say!(self, "warn", "{} could not be locked: it does not answer", e.label);
    }

    /// Locks a board as soon as the other computers are done with it too, for as
    /// long as nobody is back here.
    fn lock_after_others(&self, serial: &str) {
        let id = serial.to_uppercase();
        if !self.lock.leaving.lock().insert(id.clone()) {
            return;
        }
        while self.ctx.sleep(away::AGAIN) && self.is_held(serial) && away::still(&self.away_rules()) {
            let Some(e) = self.by_serial(serial).filter(|_| !self.rom_busy()) else { continue };
            match e.device.leave(&self.paired_as(serial)) {
                Err(_) | Ok(Leaving::Shared) => continue,
                Ok(Leaving::Locked) => say!(self, "info", "{} locked, now that no other computer uses it", e.label),
                Ok(Leaving::Unsure) => {}
            }
            self.emit(Event::Boards);
            break;
        }
        self.lock.leaving.lock().remove(&id);
    }

    fn any_vault_open(&self) -> bool {
        self.files.any_open() || self.vaults.list().iter().any(|v| v.mounted)
    }

    /// Closes what nothing uses: not the vault of a running virtual machine, nor
    /// the servers while one runs or files are still copied.
    fn close_unused(&self) -> bool {
        let used: HashSet<String> = self.machines.list().iter().filter(|m| m.running).map(|m| m.vault_id.clone()).collect();
        let mut all = true;
        for v in self.vaults.list().iter().filter(|v| v.mounted) {
            all &= !used.contains(&v.id) && self.vaults.lock(&self.ctx, &v.id, false).is_ok();
        }
        self.emit(Event::Vaults);
        if !all || machine::any_running() || self.servers.transfers().iter().any(|t| t.ended == 0) {
            return false;
        }
        self.close_servers("", true);
        self.emit(Event::Vaults);
        true
    }

    fn close_when_unused(&self, boards: &[Arc<Entry>]) {
        while self.ctx.sleep(secs(5)) {
            // The user is back.
            if boards.iter().any(|e| !self.is_held(&e.serial)) {
                return;
            }
            // The same, at a board that stayed open for another computer.
            if boards.iter().any(|e| e.device.last_status(secs(60)).is_some_and(|s| s.unlocked)) && !away::still(&self.away_rules()) {
                return;
            }
            if self.close_unused() {
                say!(self, "info", "Closed the vaults, now that nothing uses them");
                return;
            }
        }
    }
}

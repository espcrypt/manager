//! Unlocking and locking boards, and the vaults that need them.

use super::boards::good_pin;
use super::*;
use crate::errors::{says, text};
use crate::quick_unlock;
use crate::vault::chip_label;
use anyhow::{Context, bail};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const WRONG: &str = "incorrect passphrase";

#[derive(Default)]
pub(super) struct Lock {
    pins: Mutex<Pins>,
    /// Boards that are being unlocked now, by the app or the user, so that
    /// nobody starts a second unlock on top of it.
    unlocking: Mutex<HashMap<String, usize>>,
    pub locking_away: AtomicBool,
    /// Boards that stay open until other computers are done with them.
    pub leaving: Mutex<HashSet<String>>,
}

/// By the serial number of a board.
#[derive(Default)]
struct Pins {
    known: HashMap<String, Zeroizing<String>>,
    failed: HashSet<String>,
    /// Locked by the user, so not for the app to unlock.
    held: HashSet<String>,
}

#[derive(Clone, Debug, Default)]
pub struct QuickUnlock {
    /// Touch ID or Windows Hello works here.
    pub available: bool,
    /// And the user wants it.
    pub enabled: bool,
    /// The passphrase of this board is behind it.
    pub saved: bool,
    /// How many passphrases are on this computer, of any espvault.
    pub kept: usize,
    /// The user locked it, so the app does not ask by itself.
    pub held: bool,
}

impl App {
    /// Unlocks a board. Only with keep is the passphrase saved on this computer,
    /// behind Touch ID or Windows Hello.
    /// With what somebody typed just now for this board.
    pub fn unlock(&self, id: &str, pin: &str, keep: bool) -> Result<()> {
        self.unlock_board(id, pin, keep, true)
    }

    pub(super) fn unlock_board(&self, id: &str, pin: &str, keep: bool, typed: bool) -> Result<()> {
        let e = self.board(id)?;
        let st = e.status(10)?;
        if !st.storage_ready {
            bail!("initialize Vault storage before setting or checking the passphrase");
        }
        if !st.initialized {
            bail!("set a passphrase for the espvault first");
        }
        let start = Instant::now();
        self.unlock_entry(&e, pin, typed).inspect_err(|x| say!(self, "error", "Unlock of {} failed: {x:#}", e.label))?;
        let took = start.elapsed().as_secs_f64();
        self.remember_pin(&e.serial, pin);
        if keep {
            self.keep_for_quick_unlock(&e.serial, pin);
        }
        let how = e.device.status().ok().filter(|s| !s.kdf.is_empty()).map_or(String::new(), |s| format!(" with its {}", s.kdf));
        say!(self, "info", "{} unlocked in {took:.1} s{how}", e.label);
        self.emit(Event::Boards);
        Ok(())
    }

    /// `typed` is false for one that is kept: that is no reason for a board to
    /// erase itself.
    fn unlock_entry(&self, e: &Arc<Entry>, pin: &str, typed: bool) -> Result<()> {
        let mark = |d: isize| {
            let mut u = self.lock.unlocking.lock();
            let n = u.entry(e.id.clone()).or_default();
            *n = n.saturating_add_signed(d);
            if *n == 0 {
                u.remove(&e.id);
            }
            drop(u);
            self.emit(Event::Unlocking);
        };
        mark(1);
        let done = if typed { e.device.unlock_typed(pin) } else { e.device.unlock(pin) };
        mark(-1);
        if done.is_ok() {
            self.lock.pins.lock().held.remove(&up(&e.serial));
            let e = e.clone();
            self.go(move |a| a.recover_files(&e));
        }
        done
    }

    pub fn is_unlocking(&self, id: &str) -> bool {
        self.lock.unlocking.lock().contains_key(id)
    }

    /// Locks a board and the vaults that need it.
    pub fn lock(&self, id: &str) -> Result<()> {
        let e = self.board(id)?;
        if self.is_active(&e.id) {
            self.lock_own_vaults(&e).context("close the open vaults first (files may be in use)")?;
        } else {
            self.lock_vaults_of(&e.key()).with_context(|| format!("close the vaults that use {} first (files may be in use)", chip_label(&e.key())))?;
        }
        self.hold(&e.serial);
        self.forget_passwords();
        self.lock.pins.lock().known.remove(&up(&e.serial));
        e.device.lock()?;
        say!(self, "info", "{} locked", e.label);
        self.emit(Event::Boards);
        Ok(())
    }

    // ---- Stay unlocked ----

    /// Keeps a board that the user locked from being unlocked by the app.
    pub(super) fn hold(&self, serial: &str) {
        self.lock.pins.lock().held.insert(up(serial));
    }

    /// It was opened on its own screen.
    pub(super) fn no_hold(&self, serial: &str) {
        self.lock.pins.lock().held.remove(&up(serial));
    }

    pub(super) fn is_held(&self, serial: &str) -> bool {
        self.lock.pins.lock().held.contains(&up(serial))
    }

    /// Forgets every remembered passphrase, also of a board that is not here now:
    /// it would open again by itself when it comes back.
    pub(super) fn hold_all(&self, boards: &[Arc<Entry>]) {
        let mut p = self.lock.pins.lock();
        let known: Vec<String> = p.known.drain().map(|(id, _)| id).collect();
        p.held.extend(known.into_iter().chain(boards.iter().map(|e| up(&e.serial))));
    }

    fn remember_pin(&self, serial: &str, pin: &str) {
        if serial.is_empty() || !self.settings().stay_unlocked {
            return;
        }
        let mut p = self.lock.pins.lock();
        p.known.insert(up(serial), Zeroizing::new(pin.into()));
        p.failed.remove(&up(serial));
    }

    pub(super) fn forget_pin(&self, serial: &str) {
        self.lock.pins.lock().known.remove(&up(serial));
    }

    /// Unlocks a board that locked itself again, when the user wants that.
    pub(super) fn keep_unlocked(&self, e: &Arc<Entry>) {
        let id = up(&e.serial);
        let pin = {
            let p = self.lock.pins.lock();
            if p.failed.contains(&id) || p.held.contains(&id) { None } else { p.known.get(&id).cloned() }
        };
        let Some(pin) = pin.filter(|_| self.settings().stay_unlocked) else { return };
        let Ok(st) = e.status(2) else { return };
        if st.busy || st.unlocked || !st.initialized {
            return;
        }
        if let Err(x) = self.unlock_entry(e, &pin, false) {
            if says(&x, WRONG) {
                self.lock.pins.lock().failed.insert(id);
                say!(self, "warn", "{} locked itself and the remembered passphrase no longer opens it: {x:#}", e.label);
            }
            return;
        }
        if !self.lock.pins.lock().known.contains_key(&id) {
            // It was locked on purpose while this was unlocking it.
            self.hold(&e.serial);
            let _ = e.device.lock();
            return;
        }
        let why = match st.reset_reason.as_str() {
            "" => "restart, sleep or USB reset".into(),
            r => format!("restarted {}s ago, reason: {r}", st.uptime.round()),
        };
        say!(self, "info", "{} had locked itself ({why}); unlocked it again", e.label);
        self.emit(Event::Boards);
    }

    // ---- Touch ID and Windows Hello ----

    pub fn quick_unlock_status(&self, id: &str) -> QuickUnlock {
        let available = quick_unlock::available();
        let mut q = QuickUnlock { available, enabled: available && !self.settings().no_quick_unlock, kept: quick_unlock::count(), ..Default::default() };
        if q.enabled
            && let Ok(e) = self.board(id)
        {
            q.saved = quick_unlock::saved(&e.serial);
            q.held = self.is_held(&e.serial);
        }
        q
    }

    pub fn quick_unlock(&self, id: &str) -> Result<()> {
        let e = self.board(id).context("connect your espvault first")?;
        let pin = quick_unlock::open(&e.serial, &crate::i18n::tr("unlock your espvault"))?;
        if let Err(x) = self.unlock_entry(&e, &pin, false) {
            if says(&x, WRONG) {
                quick_unlock::forget(&e.serial);
                bail!("the passphrase of this espvault has changed; type it once");
            }
            return Err(x);
        }
        self.remember_pin(&e.serial, &pin);
        say!(self, "info", "{} unlocked with {}", e.label, quick_unlock::NAME);
        self.emit(Event::Boards);
        Ok(())
    }

    /// Erases every passphrase kept on this computer, also of boards that are not
    /// here.
    pub fn forget_quick_unlock(&self) -> Result<()> {
        quick_unlock::forget_all()?;
        say!(self, "info", "Erased the passphrases kept on this computer");
        Ok(())
    }

    fn keep_for_quick_unlock(&self, serial: &str, pin: &str) {
        if self.settings().no_quick_unlock {
            return;
        }
        let (serial, pin) = (serial.to_string(), Zeroizing::new(pin.to_string()));
        self.go(move |a| {
            let saved = quick_unlock::saved(&serial);
            if !quick_unlock::available() || cfg!(windows) && saved {
                return;
            }
            let name = quick_unlock::NAME;
            match quick_unlock::save(&serial, &pin) {
                Ok(()) if saved => {}
                Ok(()) => {
                    say!(a, "info", "Passphrase saved for {name}");
                    a.emit(Event::Say(format!("From now on {name} is enough")));
                }
                Err(e) if e.is::<quick_unlock::Cancelled>() => {}
                Err(e) => {
                    say!(a, "warn", "Could not save the passphrase for {name}: {e:#}");
                    a.emit(Event::Warn(format!("{name} could not be set up: {}", text(&e))));
                }
            }
        });
    }

    // ---- The vaults of a board ----

    pub(super) fn lock_vaults_of(&self, key: &str) -> Result<()> {
        self.vaults.lock_for_device(&self.ctx, key).1?;
        self.close_servers(key, true);
        Ok(())
    }

    pub(super) fn lock_own_vaults(&self, e: &Entry) -> Result<()> {
        let key = e.key();
        if key.is_empty() || self.entries().len() <= 1 {
            return self.lock_all_vaults();
        }
        self.vaults.lock_for_lost(&self.ctx, &key).1?;
        self.close_servers(&key, true);
        Ok(())
    }

    /// Whether what this board made belongs on the page now.
    pub(super) fn is_own(&self, serial: &str) -> bool {
        let key = self.active().map(|e| e.key()).unwrap_or_default();
        serial.is_empty() || key.is_empty() || chip_label(serial).eq_ignore_ascii_case(&chip_label(&key)) || self.mirror_partners(serial, &key)
    }

    /// Closes the vaults of a board that is gone.
    pub(super) fn lock_on_removal(&self, e: &Arc<Entry>) {
        if !self.settings().lock_on_remove || self.aside() {
            return;
        }
        let partner = |o: &Arc<Entry>| !o.remote() && o.id != e.id && self.mirror_partners(&o.id, &e.id) && o.status(2).is_ok_and(|s| s.unlocked);
        if let Some(p) = self.entries().iter().find(|o| partner(o)) {
            say!(self, "info", "{} is gone; vaults stay open because {} holds the same keys", e.label, p.label);
            return;
        }
        let Err(x) = self.lock_lost(e, "") else { return };
        say!(self, "error", "Could not lock the vaults that use {}: {x:#}", e.label);
        self.notify("A vault is still open", &format!("{} is gone, but a program still uses its vault. It closes as soon as that program lets go.", e.label), "vaults");
        // Never by force: that loses what the program has not saved.
        let e = e.clone();
        self.go(move |a| {
            while a.ctx.sleep(secs(5)) && a.settings().lock_on_remove && a.by_serial(&e.serial).is_none() {
                if a.lock_lost(&e, ", now that nothing uses them").is_ok() {
                    return;
                }
            }
        });
    }

    fn lock_lost(&self, e: &Entry, now: &str) -> Result<()> {
        let (n, done) = self.vaults.lock_for_lost(&self.ctx, &e.key());
        done?;
        self.close_servers(&e.key(), true);
        if n > 0 {
            say!(self, "info", "Locked {n} vault(s) that need {}{now}", e.label);
            self.emit(Event::Vaults);
        }
        Ok(())
    }

    /// Whether this is a passphrase that a board takes.
    pub fn check_pin(pin: &str) -> Result<()> {
        good_pin(pin, false)
    }
}

fn up(serial: &str) -> String {
    serial.to_uppercase()
}

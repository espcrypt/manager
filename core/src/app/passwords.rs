//! The passwords on the chosen board.

use super::*;
use crate::board::Device;
use crate::passwords::{self as logins, Account, Passwords, check, import, leaks};
use anyhow::Context;
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Open {
    /// As they are on a board, with its serial number and what it counted then.
    now: Option<(Passwords, String, (u32, Option<u32>))>,
    /// Read from a file, for the user to choose from.
    found: Option<import::Found>,
}

impl App {
    /// Does something with the passwords. They are read again only when the board
    /// has changed since, also on its own screen. For a change the board is
    /// asked itself: what is known of it can be some seconds old.
    fn with_passwords<T>(&self, change: bool, f: impl FnOnce(&mut Open, &Device) -> Result<T>) -> Result<T> {
        let mut open = self.passwords.lock();
        self.key_store()?;
        let e = self.chosen_board()?;
        let st = if change { e.device.status()? } else { e.status(2)? };
        let rev = (st.rev, st.slot_rev);
        let old = open.now.as_ref().is_none_or(|(_, serial, r)| *serial != e.serial || *r != rev);
        // Older firmware does not count the changes to passwords.
        if old || rev.0 == 0 || rev.1.is_none() {
            open.now = Some((logins::load(&e.device)?, e.serial.clone(), rev));
        }
        f(&mut open, &e.device)
    }

    fn read_passwords<T>(&self, f: impl FnOnce(&Passwords) -> Result<T>) -> Result<T> {
        self.with_passwords(false, |open, _| f(&open.now.as_ref().context("the espvault is locked")?.0))
    }

    /// Changes them on the board too.
    fn change_passwords<T>(&self, f: impl FnOnce(&mut Passwords, Option<&import::Found>) -> Result<T>) -> Result<T> {
        self.with_passwords(true, |open, d| {
            // Whatever comes of it, they are read again after this.
            let (mut db, ..) = open.now.take().context("the espvault is locked")?;
            let was = db.clone();
            let out = f(&mut db, open.found.as_ref())?;
            if db != was {
                logins::save(&mut db, d)?;
            }
            Ok(out)
        })
    }

    pub(super) fn forget_passwords(&self) {
        *self.passwords.lock() = Open::default();
    }

    pub fn accounts(&self) -> Result<Vec<logins::View>> {
        self.read_passwords(|db| Ok(logins::list(db, crate::util::unix_now())))
    }

    pub fn account(&self, id: i64) -> Result<Account> {
        self.read_passwords(|db| db.find(id).cloned())
    }

    /// Without an id it is a new one. Gives the id.
    pub fn save_account(&self, a: Account) -> Result<i64> {
        let title = a.title.clone();
        let id = self.change_passwords(|db, _| logins::put(db, a))?;
        say!(self, "info", "Account {title:?} saved on the espvault");
        Ok(id)
    }

    pub fn delete_account(&self, id: i64) -> Result<()> {
        let title = self.change_passwords(|db, _| {
            let title = db.find(id)?.title.clone();
            db.delete(id).map(|()| title)
        })?;
        say!(self, "info", "Account {title:?} deleted");
        Ok(())
    }

    /// field is "username", "password", "code" and so on.
    pub fn copy_account(&self, id: i64, field: &str) -> Result<()> {
        let text = self.read_passwords(|db| logins::field(db.find(id)?, field).map(Zeroizing::new))?;
        self.copy_secret(&text)
    }

    pub fn generate_password(&self, length: usize) -> Result<String> {
        let d = self.key_store()?;
        logins::generate(|n| d.new_keyfile_bytes(n), length)
    }

    // ---- From another program ----

    /// Reads the file of another program, and tells its format, its accounts and
    /// what was left out.
    pub fn pick_passwords(&self) -> Result<(String, Vec<logins::Row>, Vec<String>)> {
        let path = self.pick(Files::new("Import passwords and codes"))?;
        let found = import::parse(&Zeroizing::new(std::fs::read(&path)?))?;
        say!(self, "info", "Read {} accounts ({}) from {path}", found.accounts.len(), found.format);
        let out = (found.format.clone(), self.read_passwords(|db| Ok(logins::preview(db, &found)))?, found.skipped.clone());
        self.passwords.lock().found = Some(found);
        Ok(out)
    }

    pub fn import_passwords(&self, indexes: &[usize], passwords: bool, codes: bool) -> Result<logins::Summary> {
        let sum = self.change_passwords(|db, found| Ok(logins::import(db, found.context("choose a file to import first")?, indexes, passwords, codes)))?;
        self.cancel_import();
        let n = sum.added + sum.merged;
        say!(self, "info", "Imported {n} accounts ({} added, {} merged, {} already there)", sum.added, sum.merged, sum.duplicate);
        Ok(sum)
    }

    pub fn cancel_import(&self) {
        self.passwords.lock().found = None;
    }

    // ---- How good they are ----

    /// Looks for weak, reused and old ones, here on this computer.
    pub fn check_passwords(&self) -> Result<Vec<check::Row>> {
        self.read_passwords(|db| Ok(check::check(&db.accounts, crate::util::unix_now())))
    }

    /// Compares them with the public list of stolen ones. Only when the user asks
    /// for it.
    pub fn leaked_passwords(&self) -> Result<Vec<leaks::Leak>> {
        let accounts = self.read_passwords(|db| Ok(db.accounts.clone()))?;
        let found = leaks::leaks(&self.ctx, &accounts, &|done, total| self.emit(Event::Checked { done, total }))?;
        say!(self, "info", "Compared the passwords with the public list of leaked ones");
        Ok(found)
    }
}

//! The SD card of an espvault with a screen, as a place with files. The board is
//! looked for at every step: it can come back over another connection.

use super::fail::Fail;
use super::files::{Body, Entry, Expect, Fs, sorted};
use super::sftp::{Stopping, random_name};
use super::transfer::again;
use super::{Servers, path};
use crate::board::{CardError, CardFile, Device, card_refused};
use crate::errors::{Known, text};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, bail};
use std::cell::Cell;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// So much is asked or sent before the progress goes on.
const CHUNK: usize = 32 << 10;
const SECTOR: u64 = 512;
/// How long the board may take to give a file its name back.
const BACK: Duration = Duration::from_secs(30);

/// The place of the card in the espvault with this serial number.
pub fn card_place(serial: &str) -> String {
    format!("card:{serial}")
}

/// The serial number of the espvault, when the place is a card.
pub fn card_of(place: &str) -> Option<&str> {
    place.strip_prefix("card:")
}

#[derive(Clone)]
pub struct CardFiles {
    pub(super) m: Arc<Servers>,
    pub(super) place: String,
}

/// What other code does something with; the rest stays as the board said it.
fn plain(e: anyhow::Error) -> anyhow::Error {
    match e.downcast_ref::<CardError>() {
        Some(CardError::Exists) => Fail::Exists.into(),
        Some(CardError::Locked) => Fail::Locked.into(),
        Some(_) => e,
        None if card_refused(&e) || e.is::<Known>() || e.is::<Fail>() => e,
        None => Fail::Offline.says(format!("the espvault does not answer: {}", text(&e))),
    }
}

impl Entry {
    fn on_card(f: CardFile) -> Entry {
        Entry { name: f.name, size: f.size as i64, modified: f.changed, dir: f.folder, ..Default::default() }
    }
}

impl CardFiles {
    pub(super) fn new(m: Arc<Servers>, place: &str) -> CardFiles {
        CardFiles { m, place: place.into() }
    }

    fn board(&self) -> Result<Arc<Device>> {
        let serial = card_of(&self.place).unwrap_or_default();
        let all = self.m.hooks.boards();
        let found = all.into_iter().find(|b| b.serial().eq_ignore_ascii_case(serial));
        found.map(|b| b.0).ok_or_else(|| Fail::Offline.says("connect the espvault that has this SD card"))
    }

    pub(super) fn ask<T>(&self, f: impl Fn(&Device) -> Result<T>) -> Result<T> {
        let mut tries = 0;
        loop {
            match f(&*self.board()?) {
                // Something else on the board had it for a moment.
                Err(e) if e.downcast_ref() == Some(&CardError::Memory) && tries < 5 => util::sleep_ms(200 << tries),
                r => return r.map_err(plain),
            }
            tries += 1;
        }
    }

    /// The same, for as long as the board can come back.
    pub(super) fn patient<T>(&self, ctx: &Ctx, f: impl Fn(&Device) -> Result<T>) -> Result<T> {
        again(ctx, |on| self.m.waits_for(&self.place, on), || self.ask(&f))
    }

    pub(super) fn look(&self, name: &str) -> Result<Option<CardFile>> {
        self.ask(|d| d.card_look(name))
    }

    fn there(&self, name: &str) -> Result<CardFile> {
        self.look(name)?.ok_or(Fail::NotThere.into())
    }

    /// Everything of body goes to a new file. After a broken connection the
    /// board tells how much of it is there, and it goes on from there.
    fn fill(&self, ctx: &Ctx, name: &str, body: &mut dyn Read) -> Result<()> {
        let mut body = Stopping(ctx, body);
        let mut chunk = Zeroizing::new(vec![0; CHUNK]);
        let mut at = 0;
        loop {
            let mut n = 0;
            while n < CHUNK {
                match body.read(&mut chunk[n..])? {
                    0 => break,
                    more => n += more,
                }
            }
            if n > 0 || at == 0 {
                let broken = Cell::new(false);
                self.patient(ctx, |d| {
                    let (mut done, mut unsure) = (0, broken.replace(true));
                    loop {
                        if unsure {
                            let now = d.card_look(name)?.map_or(0, |f| f.size);
                            done = match now.checked_sub(at) {
                                Some(done) if done <= n as u64 => done as usize,
                                _ => return Err(CardError::Damaged.into()),
                            };
                            if done == n && n > 0 {
                                return Ok(());
                            }
                        }
                        match d.card_add(name, at + done as u64, &chunk[done..n]) {
                            // It can have gone twice over a connection that broke.
                            Err(e) if !unsure && matches!(e.downcast_ref(), Some(CardError::Damaged | CardError::Exists)) => unsure = true,
                            r => return r,
                        }
                    }
                })?;
            }
            at += n as u64;
            if n < CHUNK {
                return Ok(());
            }
        }
    }

    /// Gives something that is there another name in its folder. When the answer
    /// got lost, it has it already.
    pub(super) fn give_name(&self, ctx: &Ctx, from: &str, to: &str) -> Result<()> {
        self.patient(ctx, |d| {
            d.card_rename(from, path::base(to)).or_else(|e| {
                let done = card_refused(&e) && d.card_look(from)?.is_none() && d.card_look(to)?.is_some();
                if done { Ok(()) } else { Err(e) }
            })
        })
    }

    /// Fine as well when it is not there any more: the answer can get lost.
    pub(super) fn delete(&self, ctx: &Ctx, name: &str) -> Result<()> {
        self.patient(ctx, |d| d.card_delete(name).or_else(|e| if card_refused(&e) && d.card_look(name)?.is_none() { Ok(()) } else { Err(e) }))
    }

    /// Takes away what did not get finished, when the board is there.
    pub(super) fn clean(&self, part: &str) {
        let _ = self.delete(&Ctx::new().within(Duration::from_secs(3)), part);
    }

    /// Puts a file in the place of another one, which only goes when that worked.
    fn replace(&self, ctx: &Ctx, old: &str, by: &str) -> Result<()> {
        let aside = beside(old, "old");
        self.give_name(ctx, old, &aside)?;
        self.give_name(ctx, by, old).inspect_err(|_| drop(self.give_name(&Ctx::new().within(BACK), &aside, old)))?;
        // The new one is there; an old one that stays has a name that says so.
        let _ = self.delete(ctx, &aside);
        Ok(())
    }
}

/// A name in the same folder that is not there yet. Not a hidden one: when this
/// computer goes away halfway, people see on the board what is left.
pub(super) fn beside(name: &str, what: &str) -> String {
    path::join(&[path::dir(name), &format!("{}.{}.{what}", util::cut(path::base(name), 200), random_name(3))])
}

struct Reading {
    files: CardFiles,
    ctx: Ctx,
    name: String,
    at: u64,
    size: u64,
    part: Zeroizing<Vec<u8>>,
    used: usize,
}

impl Read for Reading {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.used == self.part.len() {
            let n = (self.size - self.at).min(CHUNK as u64);
            if n == 0 {
                return Ok(0);
            }
            let whole = n.next_multiple_of(SECTOR) as usize;
            let part = self.files.patient(&self.ctx, |d| d.card_get(&self.name, self.at, whole));
            self.part = part.map_err(|e| std::io::Error::other(text(&e)))?;
            self.part.truncate(n as usize);
            self.at += n;
            self.used = 0;
        }
        let n = out.len().min(self.part.len() - self.used);
        out[..n].copy_from_slice(&self.part[self.used..self.used + n]);
        self.used += n;
        Ok(n)
    }
}

impl Fs for CardFiles {
    fn safe_name(&self, name: &str) -> String {
        util::safe_name_on(name, true)
    }

    /// The espvault counts in whole MB, rounded down.
    fn has_room(&self, bytes: i64) -> Result<()> {
        if bytes >= self.ask(|d| d.card_space())?.free + (1 << 20) { Err(CardError::Full.into()) } else { Ok(()) }
    }

    fn list(&self, _: &Ctx, dir: &str) -> Result<Vec<Entry>> {
        let dir = path::remote(dir);
        let list = self.ask(|d| d.card_list(&dir)).or_else(|e| if dir != "/" && card_refused(&e) && self.look(&dir)?.is_none() { Err(Fail::NotThere.into()) } else { Err(e) });
        Ok(sorted(list?.into_iter().map(Entry::on_card).collect()))
    }

    fn stat(&self, _: &Ctx, name: &str) -> Result<Entry> {
        let name = path::remote(name);
        if name == "/" {
            return Ok(Entry { name, dir: true, ..Default::default() });
        }
        self.there(&name).map(Entry::on_card)
    }

    fn open(&self, ctx: &Ctx, name: &str) -> Result<(Body, Entry)> {
        let name = path::remote(name);
        let f = self.there(&name)?;
        if f.folder {
            bail!("this is a folder");
        }
        let r = Reading { files: self.clone(), ctx: ctx.clone(), name, at: 0, size: f.size, part: Default::default(), used: 0 };
        Ok((Box::new(r), Entry::on_card(f)))
    }

    fn version(&self, _: &Ctx, name: &str) -> Result<String> {
        Ok(self.look(&path::remote(name))?.map_or("none".into(), |f| format!("{} {}", f.size, f.changed)))
    }

    fn write(&self, ctx: &Ctx, name: &str, body: &mut dyn Read, _: Option<i64>, expect: &Expect) -> Result<()> {
        let name = path::remote(name);
        // What is there, or an error when this may not go over it.
        let old = || -> Result<Option<CardFile>> {
            let old = self.patient(ctx, |d| d.card_look(&name))?;
            match (expect, &old) {
                (_, Some(f)) if f.folder => Err(Fail::Exists.into()),
                (Expect::Nothing, Some(_)) => Err(Fail::Exists.into()),
                (Expect::Version(v), _) if *v != self.version(ctx, &name)? => Err(Fail::Changed.into()),
                _ => Ok(old),
            }
        };
        old()?;
        let part = beside(&name, "part");
        let r = self.fill(ctx, &part, body).and_then(|()| match old()? {
            Some(_) => self.replace(ctx, &name, &part),
            None => self.give_name(ctx, &part, &name),
        });
        if r.is_err() {
            self.clean(&part);
        }
        r
    }

    fn mkdir(&self, _: &Ctx, name: &str) -> Result<()> {
        self.ask(|d| d.card_folder(&path::remote(name)))
    }

    fn rename(&self, ctx: &Ctx, from: &str, to: &str, replace: bool) -> Result<()> {
        let (from, to) = (path::remote(from), path::remote(to));
        if from == to {
            return Ok(());
        }
        if path::under(&to, &from) {
            bail!("a folder cannot be moved into itself");
        }
        // Upper and lower case are the same name on a card.
        if !from.eq_ignore_ascii_case(&to)
            && let Some(old) = self.look(&to)?
        {
            if !replace || old.folder {
                return Err(Fail::Exists.into());
            }
            let near = path::join(&[path::dir(&to), path::base(&from)]);
            if near != from {
                self.ask(|d| d.card_move(&from, path::dir(&to)))?;
            }
            return self.replace(ctx, &to, &near);
        }
        let (dir, base) = (path::dir(&to), path::base(&to));
        if path::dir(&from) == dir {
            return self.ask(|d| d.card_rename(&from, base));
        }
        self.ask(|d| d.card_move(&from, dir))?;
        let moved = path::join(&[dir, path::base(&from)]);
        if moved == to { Ok(()) } else { self.ask(|d| d.card_rename(&moved, base)) }
    }

    fn copy(&self, _: &Ctx, _: &str, _: &str) -> Result<()> {
        bail!("copying from one place on the SD card to another is done on the screen of the espvault")
    }

    fn remove(&self, ctx: &Ctx, name: &str, _: bool) -> Result<()> {
        self.delete(ctx, &path::remote(name))
    }
}

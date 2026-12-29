//! The boards themselves: unlocking, their passphrase, options and health.

use super::super::input::{Field, Form, Info, Over};
use super::super::snap::{Board, Read, short};
use super::super::style::{err, muted, ok, plain, warn};
use super::super::{Model, Row};
use super::{Page, at};
use crate::board::{check_passphrase, details};
use anyhow::{Result, bail};
use espcrypt_core::app::App;
use espcrypt_core::health::Level;
use espcrypt_core::{firmware, quick_unlock};
use ratatui::text::{Line, Span};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

fn press(b: &Board) -> &'static str {
    if b.st.screen { "Answer on the screen of the board…" } else { "Press BOOT on the board, then hold BOOT for 2 seconds…" }
}

fn good_passphrase(new: &str, again: &str) -> Result<()> {
    check_passphrase(new)?;
    if new != again {
        bail!("the two passphrases differ");
    }
    Ok(())
}

impl Board {
    /// It has no passphrase yet, and has to get one.
    pub fn is_new(&self) -> bool {
        !self.st.initialized && !self.st.no_passphrase
    }
}

impl Model {
    pub(super) fn board_rows(&self) -> Vec<Row> {
        if self.snap.boards.is_empty() {
            let detail = match &self.snap.busy[..] {
                [] => "plug in an espvault over USB".into(),
                ports => format!("in use by the espcrypt app ({}): quit the app to use it here", ports.join(", ")),
            };
            return vec![
                Row::new("No board", detail).styled(warn()),
                Row::action("Wireless…", "use a board over Wi-Fi or Bluetooth", |m| m.go(Page::Wireless)),
            ];
        }
        self.snap.boards.iter().map(|b| self.board_row(b)).collect()
    }

    fn board_row(&self, b: &Board) -> Row {
        let row = Row::new(b.name(), "");
        let mut row = match () {
            _ if b.is_new() => row.part("no passphrase", warn()),
            _ if b.st.unlocked => row.part("unlocked", ok()),
            _ => row.part("locked", warn()),
        };
        if let Some(v) = self.newer_firmware(b) {
            row = row.also(" · ").part(format!("{v} available"), warn());
        }
        let fw = firmware::display_name(firmware::of(&b.st));
        row.also(format!(" · {} · {fw} {} · {}", b.st.storage.text(), b.st.version, b.port))
            .with('\n', &Rc::new(b.clone()), |m, b| match () {
                _ if b.is_new() => m.set_up_board(&b.id),
                _ if b.st.unlocked => m.lock_board(b),
                _ => m.unlock_board(&b.id, |_| {}),
            })
            .with('i', &Rc::new(b.clone()), |m, b| m.info(b.label(), &details(&b.st, &b.port)))
            .with('p', &Rc::new(b.clone()), |m, b| m.change_passphrase(b))
            .with('u', &Rc::new(b.clone()), |m, b| {
                if b.air.is_some() { m.fail("Firmware updates go over USB: plug the board in") } else { m.update_board(&b.id) }
            })
            .with('l', &Rc::new(b.clone()), |m, b| m.lock_board(b))
            .with('h', &Rc::new(b.clone()), |m, b| m.board_health(b))
            .with('o', &Rc::new(b.clone()), |m, b| m.toggle_passphrase(b))
            .with('b', &Rc::new(b.clone()), |m, b| m.toggle_confirm(b))
            .key('R', |m| {
                m.notify("Looking for boards over the air…");
                m.refresh(Read::Changed);
            })
    }

    /// Unlocks a board and then goes on: with Touch ID or Windows Hello when its
    /// passphrase is kept there, and otherwise it asks.
    pub fn unlock_board(&mut self, id: &str, next: impl FnOnce(&mut Model) + 'static) {
        let serial = super::serial(id);
        if quick_unlock::NAME.is_empty() || self.snap.settings.no_quick_unlock || !quick_unlock::saved(serial) {
            return self.ask_passphrase(id, next);
        }
        let (on, id) = (id.to_string(), id.to_string());
        let start = Instant::now();
        // What went wrong is no reason to stop: it asks for the passphrase then.
        let open = move |a: &Arc<App>| Ok(a.quick_unlock(&on));
        self.work(format!("Unlock {} with {}…", short(&id), quick_unlock::NAME), open, move |m, done| match m.check(done) {
            Some(()) => m.unlocked(&id, start, next),
            None => m.ask_passphrase(&id, next),
        });
    }

    fn ask_passphrase(&mut self, id: &str, next: impl FnOnce(&mut Model) + 'static) {
        let mut fields = vec![Field::secret("Passphrase", "board passphrase")];
        if !quick_unlock::NAME.is_empty() && !self.snap.settings.no_quick_unlock && !quick_unlock::saved(super::serial(id)) {
            fields.push(Field::no(format!("Next time with {} (keeps the passphrase on this computer)", quick_unlock::NAME)));
        }
        let id = id.to_string();
        let title = format!("Unlock {}", short(&id));
        let submit = move |m: &mut Model, v: Vec<String>| {
            let (on, start) = (id.clone(), Instant::now());
            let open = move |a: &Arc<App>| a.unlock(&on, &v[0], v.get(1).is_some_and(|v| v == "yes"));
            m.work(format!("Unlocking {}…", short(&id)), open, move |m, ()| m.unlocked(&id, start, next));
        };
        self.open(Form::new(title, fields, submit).note("Unlocking can take a while: the board stretches the passphrase."));
    }

    fn unlocked(&mut self, id: &str, start: Instant, next: impl FnOnce(&mut Model)) {
        if let Some(b) = self.snap.boards.iter_mut().find(|b| b.id == id) {
            b.st.unlocked = true;
            let label = b.label();
            self.notify(format!("{label} unlocked in {:.1} s", start.elapsed().as_secs_f64()));
        }
        self.refresh(Read::Changed);
        next(self);
    }

    fn lock_board(&mut self, b: &Board) {
        let (id, label) = (b.id.clone(), b.label());
        self.run(format!("Locking {}…", short(&b.id)), move |a| a.lock(&id).map(|()| format!("{label} locked")));
    }

    pub(super) fn set_up_board(&mut self, id: &str) {
        let id = id.to_string();
        let fields = vec![Field::secret("Passphrase", "4 to 64 characters"), Field::secret("Again", "repeat it")];
        let title = format!("Set a passphrase on {}", short(&id));
        let submit = move |m: &mut Model, v: Vec<String>| {
            if m.check(good_passphrase(&v[0], &v[1])).is_none() {
                return;
            }
            m.run("Setting up the board…", move |a| {
                let e = at(a, &id)?.board(&id)?;
                if !e.device.status()?.storage_ready {
                    a.prepare_storage()?;
                }
                a.set_up_pin(&v[0])?;
                Ok(format!("{} is ready", e.label))
            });
        };
        self.open(Form::new(title, fields, submit).note("There is no way to recover it: without it the data on the board is lost."));
    }

    fn change_passphrase(&mut self, b: &Board) {
        let id = b.id.clone();
        let fields =
            vec![Field::secret("Current passphrase", ""), Field::secret("New passphrase", "4 to 64 characters"), Field::secret("Again", "repeat it")];
        self.open(Form::new(format!("Change passphrase of {}", short(&b.id)), fields, move |m, v| {
            if m.check(good_passphrase(&v[1], &v[2])).is_some() {
                m.run("Changing the passphrase…", move |a| at(a, &id)?.change_pin(&v[0], &v[1]).map(|()| "Passphrase changed".into()));
            }
        }));
    }

    fn board_health(&mut self, b: &Board) {
        let id = b.id.clone();
        self.work(
            "Checking the board…",
            move |a| at(a, &id)?.health(),
            |m, h| {
                let mut body = Vec::new();
                for i in h.items {
                    let mark = match i.level {
                        Level::Ok => Span::styled("✓", ok()),
                        Level::Warn => Span::styled("!", warn()),
                        Level::Bad => Span::styled("✗", err()),
                        Level::Unknown => Span::styled("·", muted()),
                    };
                    body.push(Line::from(vec![mark, Span::styled(format!(" {}: {}", i.title, i.value), plain())]));
                    if !i.detail.is_empty() {
                        body.push(Line::styled(format!("  {}", i.detail), muted()));
                    }
                }
                m.over = Over::Info(Info { title: format!("Health of {}", h.label), body, secret: false });
            },
        );
    }

    fn toggle_confirm(&mut self, b: &Board) {
        let (id, on) = (b.id.clone(), b.st.skip_confirm);
        self.run(if on { "Saving…" } else { press(b) }, move |a| {
            at(a, &id)?.set_board_confirm(on)?;
            Ok(format!("The board asks before dangerous steps: {}", if on { "on" } else { "off" }))
        });
    }

    fn toggle_passphrase(&mut self, b: &Board) {
        let (id, label, press) = (b.id.clone(), b.label(), press(b));
        if b.st.no_passphrase {
            let fields = vec![Field::secret("New passphrase", "4 to 64 characters"), Field::secret("Again", "")];
            let form = Form::new(format!("Passphrase for {label}"), fields, move |m, v| {
                if m.check(good_passphrase(&v[0], &v[1])).is_some() {
                    m.run(press, move |a| at(a, &id)?.turn_on_pin(&v[0]).map(|()| format!("{label} has a passphrase again")));
                }
            });
            return self.open(form.note("There is no way to recover it. After this, press BOOT on the board and then hold it for 2 seconds."));
        }
        let form = Form::new("Work without a passphrase", vec![Field::secret("Current passphrase", "")], move |m, v| {
            m.run(press, move |a| at(a, &id)?.turn_off_pin(&v[0]).map(|()| format!("{label} works without a passphrase now")));
        });
        self.open(form.note(
            "Everybody who has the board can then use what is on it. After this, press BOOT on the board and then hold it for 2 seconds.",
        ));
    }
}

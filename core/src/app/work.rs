//! What this computer is opening, closing or making now, and how far that is.
//! A board with a screen shows it, and the log says which step took long.

use super::*;
use std::cell::Cell;

/// A step that took this long is in the log.
const LONG: Duration = Duration::from_secs(5);

thread_local! {
    /// The work that this thread does.
    static MINE: Cell<u32> = const { Cell::new(0) };
}

#[derive(Clone)]
pub(super) struct Work {
    id: u32,
    /// The board that asked for it, and what that calls it.
    pub wish: Option<(String, u32)>,
    pub sort: &'static str,
    /// What it is about, as in the list for the boards; empty for a new one.
    pub thing: String,
    pub name: String,
    pub what: &'static str,
    pub since: Instant,
    /// The step it is at, since when, and how far in percent.
    pub step: String,
    at: Instant,
    pub part: Option<i64>,
}

#[derive(Default)]
pub(super) struct Works {
    last: u32,
    pub list: Vec<Work>,
}

/// It is done when this is dropped.
pub(super) struct Busy<'a> {
    app: &'a App,
    id: u32,
}

impl App {
    /// None inside of other work: opening a vault for a machine is a part of
    /// starting that.
    pub(super) fn busy(&self, sort: &'static str, thing: &str, name: &str, what: &'static str) -> Option<Busy<'_>> {
        self.busy_for(None, sort, thing, name, what)
    }

    pub(super) fn busy_for(
        &self,
        wish: Option<(String, u32)>,
        sort: &'static str,
        thing: &str,
        name: &str,
        what: &'static str,
    ) -> Option<Busy<'_>> {
        if MINE.get() != 0 {
            return None;
        }
        let mut works = self.works.lock();
        works.last = works.last.wrapping_add(1).max(1);
        let (id, now) = (works.last, Instant::now());
        works.list.push(Work {
            id,
            wish,
            sort,
            thing: thing.into(),
            name: name.into(),
            what,
            since: now,
            step: String::new(),
            at: now,
            part: None,
        });
        drop(works);
        MINE.set(id);
        self.tell_soon();
        Some(Busy { app: self, id })
    }

    /// The next step of the work of this thread, or of the only work there is.
    pub(super) fn step(&self, done: i64, total: i64, text: &str) {
        let mut works = self.works.lock();
        let only = works.list.len() == 1;
        let mine = MINE.get();
        let Some(w) = works.list.iter_mut().find(|w| w.id == mine || mine == 0 && only) else { return };
        w.part = (total > 0).then(|| (done.saturating_mul(100) / total).clamp(0, 100));
        if text.is_empty() || w.step == text {
            return;
        }
        let before = std::mem::replace(&mut w.step, text.into());
        let took = std::mem::replace(&mut w.at, Instant::now()).elapsed();
        drop(works);
        self.note_step(&before, took);
        self.tell_soon();
    }

    fn note_step(&self, step: &str, took: Duration) {
        if took >= LONG {
            let step = if step.is_empty() { "Getting ready" } else { step.trim_end_matches('…') };
            say!(self, "info", "[Time] {step}: {} s", took.as_secs());
        }
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        MINE.set(0);
        let mut works = self.app.works.lock();
        let Some(at) = works.list.iter().position(|w| w.id == self.id) else { return };
        let w = works.list.remove(at);
        drop(works);
        self.app.note_step(&w.step, w.at.elapsed());
        if w.since.elapsed() >= LONG {
            let name = if w.name.is_empty() { w.sort } else { &w.name };
            say!(self.app, "info", "[Time] {} {name}: {} s in all", w.what, w.since.elapsed().as_secs());
        }
        self.app.tell_soon();
    }
}

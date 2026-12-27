//! Over the air nothing says that a board lost its power: the connection just
//! goes quiet, and a command waits many seconds before it gives up. So the
//! board is asked every few seconds whether it is still there. Its firmware
//! answers that apart from its commands, also while one is running.

use super::*;

/// The pause between two checks.
pub const LINK_CHECK_INTERVAL: Duration = secs(2);

const ANSWER: Duration = secs(1);
const MISSES: u32 = 4;

#[derive(Default)]
pub(super) struct Watch {
    /// It answered a check at least once on this network.
    answered: bool,
    misses: u32,
    heard: Option<Instant>,
}

impl Watch {
    pub fn alive(&mut self) {
        (self.misses, self.heard) = (0, Some(Instant::now()));
    }
}

impl Device {
    /// The board answered something over the air a moment ago.
    pub fn link_alive(&self) -> bool {
        if self.link_broken() {
            return false;
        }
        // Here the system says when it is gone.
        if self.transport() == "ble" {
            return true;
        }
        let w = self.watch.lock();
        w.misses == 0 && w.heard.is_some_and(|h| h.elapsed() < secs(10))
    }

    /// The system says that the connection over Bluetooth is gone.
    pub fn link_broken(&self) -> bool {
        self.link.as_ref().is_some_and(|l| l.broken())
    }

    pub fn restarted(&self) -> bool {
        self.restarted.load(SeqCst)
    }

    /// Whether a board that now runs for this many seconds restarted since the
    /// last time: over the air it can be back before its connection is missed.
    /// sent is when it was asked.
    pub(super) fn restarted_since((was, heard): (f64, Instant), now: f64, sent: Instant) -> bool {
        // Two answers right after each other can swap places.
        if now + 3.0 < was {
            return true;
        }
        // It runs for longer than between these two, unless it began anew. Three
        // seconds for rounding and for an answer that took its time.
        let since = sent.saturating_duration_since(heard).as_secs_f64();
        now + 3.0 < since
    }

    /// Asks a board over the air whether it is still there: true once it
    /// missed several checks in a row (after about 12 seconds), or restarted. On a network
    /// that does not let the checks through it is always false, and a lost
    /// board then shows by its commands failing.
    pub fn link_lost(&self) -> bool {
        let Some(link) = self.link.as_ref().filter(|_| !self.gone()) else { return false };
        if self.restarted.load(SeqCst) {
            return true;
        }
        let id = self.cache.lock().last.device_id.clone();
        if id.is_empty() {
            return false;
        }
        if link.transport() == "ble" {
            // The system notices by itself that the connection is gone. The
            // board may only have been out of reach for a moment.
            return link.broken() && (self.status().is_err() || self.restarted.load(SeqCst));
        }
        let began = Instant::now();
        let mine = |b: &WifiBoard| b.id.eq_ignore_ascii_case(&id);
        let mut ok = probe(&link.address(), ANSWER).is_ok_and(|b| mine(&b));
        if !ok {
            let look = {
                let w = self.watch.lock();
                w.answered && w.misses == MISSES - 1
            };
            // Last look: the router may have given it another address.
            ok = look && discover(ANSWER).iter().any(mine);
        }
        let mut w = self.watch.lock();
        if ok {
            w.answered = true;
            w.alive();
        } else if w.heard.is_some_and(|h| h > began) {
            w.misses = 0;
        } else if w.answered {
            w.misses += 1;
        }
        w.misses >= MISSES
    }
}

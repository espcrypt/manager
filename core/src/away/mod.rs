//! Tells when nobody is at the computer: its screen is locked, it goes to
//! sleep, or nothing was typed or clicked for a while.

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
mod os;

use crate::proc::Ctx;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    ScreenLocked,
    Asleep,
    Idle,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::ScreenLocked => "the screen was locked",
            Reason::Asleep => "the computer goes to sleep",
            Reason::Idle => "nobody used the computer",
        }
    }
}

/// When to leave.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rules {
    pub screen_lock: bool,
    pub sleep: bool,
    /// Zero is never.
    pub after: Duration,
    /// How long ago somebody used the app from another place than the keyboard
    /// of this computer.
    pub used: Option<Duration>,
}

impl Rules {
    fn idle(&self) -> Option<Duration> {
        match (os::idle_time(), self.used) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Calls leave each time a rule says that nobody is there, until ctx ends. For
/// Asleep it has about a second before the computer stops.
pub fn watch(ctx: &Ctx, rules: impl Fn() -> Rules + Clone + Send + Sync + 'static, leave: impl Fn(Reason) + Clone + Send + Sync + 'static) {
    let (r, l) = (rules.clone(), leave.clone());
    let _stop = os::on_sleep(Box::new(move || {
        if r().sleep {
            l(Reason::Asleep);
        }
    }));
    let mut seen = Seen::default();
    while ctx.sleep(Duration::from_secs(1)) {
        if let Some(why) = seen.step(&rules()) {
            leave(why);
        }
    }
}

#[derive(Default)]
struct Seen {
    locked: bool,
    idle: bool,
}

impl Seen {
    /// Each lock of the screen and each idle spell once: unlocking the board
    /// from elsewhere meanwhile is not undone every second.
    fn step(&mut self, r: &Rules) -> Option<Reason> {
        let mut why = None;
        if r.after.is_zero() {
            self.idle = false;
        } else if let Some(d) = r.idle() {
            let now = d >= r.after;
            if now && !self.idle {
                why = Some(Reason::Idle);
            }
            self.idle = now;
        }
        if !r.screen_lock {
            self.locked = false;
        } else if let Some(now) = os::screen_locked() {
            if now && !self.locked {
                why = Some(Reason::ScreenLocked);
            }
            self.locked = now;
        }
        why
    }
}

/// How often a board that stayed open for another computer hears that still
/// nobody is at this one, so that the last one to leave locks it. The firmware
/// counts on it.
pub const AGAIN: Duration = Duration::from_secs(10);

/// Whether nobody is back yet.
pub fn still(r: &Rules) -> bool {
    os::screen_locked() == Some(true) || !r.after.is_zero() && r.idle().is_some_and(|d| d >= r.after)
}

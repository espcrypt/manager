//! Something that happens once, and that others wait for.

use parking_lot::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Gate(Mutex<bool>, Condvar);

impl Gate {
    pub fn open(&self) {
        *self.0.lock() = true;
        self.1.notify_all();
    }

    pub fn is_open(&self) -> bool {
        *self.0.lock()
    }

    /// Whether it is open within this time.
    pub fn within(&self, t: Duration) -> bool {
        let till = Instant::now() + t;
        let mut open = self.0.lock();
        while !*open {
            if self.1.wait_until(&mut open, till).timed_out() {
                return *open;
            }
        }
        true
    }

    pub fn wait(&self) {
        let mut open = self.0.lock();
        while !*open {
            self.1.wait(&mut open);
        }
    }
}

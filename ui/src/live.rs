//! Reads how fast what is open on servers goes, once a second and only while a
//! meter is on the screen.

use crate::desk::{Desk, Res};
use crate::kit::{BARS, Live};
use espcrypt_core::server::Traffic;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Default)]
pub struct Meters {
    read: Res<Vec<Traffic>>,
    last: HashMap<String, (i64, i64, i64)>,
    pub now: HashMap<String, Live>,
}

pub fn key(kind: &str, server: &str, id: &str) -> String {
    format!("{kind}/{server}/{id}")
}

impl Meters {
    /// Call it when a page has something to measure.
    pub fn look(&mut self, d: &Desk) {
        if d.still() {
            return;
        }
        let Some(list) = self.read.every(d, 0, 0, Duration::from_secs(1), |a| Ok(a.traffic())).data else { return };
        let mut seen = Vec::new();
        for t in list.iter() {
            let key = key(&t.kind, &t.server, &t.id);
            let before = self.last.insert(key.clone(), (t.at, t.read, t.written));
            let now = self.now.entry(key.clone()).or_default();
            seen.push(key);
            (now.ms, now.on, now.read, now.written) = (t.ms, t.up, t.read, t.written);
            let Some((at, read, written)) = before else { continue };
            let secs = (t.at - at) as f64 / 1000.0;
            if secs == 0.0 {
                continue;
            }
            // Opened again, or the window was away for a while: start fresh.
            if secs < 0.0 || secs > 5.0 || t.read < read || t.written < written {
                (now.down, now.up) = (0.0, 0.0);
                now.bars.clear();
                continue;
            }
            let (down, up) = ((t.read - read) as f64 / secs, (t.written - written) as f64 / secs);
            now.bars.push([down, up]);
            let extra = now.bars.len().saturating_sub(BARS);
            now.bars.drain(..extra);
            // The number is a short average, so that it can be read; it drops to
            // nothing at once when the traffic stops.
            let calm = |was: f64, is: f64| if is < 1024.0 { 0.0 } else if was > 0.0 { was * 0.4 + is * 0.6 } else { is };
            (now.down, now.up) = (calm(now.down, down), calm(now.up, up));
        }
        self.now.retain(|k, _| seen.contains(k));
        self.last.retain(|k, _| seen.contains(k));
    }
}

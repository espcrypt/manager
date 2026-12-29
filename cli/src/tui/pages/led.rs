//! How bright the LED of a board is.

use super::super::input::{Field, Form};
use super::super::snap::Board;
use super::super::style::{dim, from_hex, muted};
use super::super::{Model, Row};
use super::at;
use espcrypt_core::board::{LedSettings, has_led};
use ratatui::style::Style;
use std::collections::BTreeMap;

const STATES: [(&str, &str, &str); 10] = [
    ("locked", "Locked", "#ff0000"),
    ("unlocked", "Unlocked", "#00ff00"),
    ("noPassphrase", "No passphrase yet", "#ff6000"),
    ("unlocking", "Unlocking", "#ff0000"),
    ("backupSync", "Backup and sync", "#ff0000"),
    ("updating", "Updating firmware", "#ff6000"),
    ("bootConfirm", "Waiting for BOOT", "#ffffff"),
    ("wireless", "On a charger, Wi-Fi", "#0030ff"),
    ("bluetooth", "On a charger, Bluetooth", "#0030ff"),
    ("radioOff", "On a charger, wireless off", "#ff6000"),
];

fn percent(level: i64) -> i64 {
    (level * 100 + 127) / 255
}

fn level(percent: i64) -> i64 {
    (percent * 255 + 50) / 100
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

impl Model {
    pub(super) fn led_rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for b in self.snap.boards.iter().filter(|b| has_led(&b.st.chip)) {
            match self.snap.led.get(&b.id).filter(|s| s.adjustable || s.switchable) {
                None => out.push(Row::new(b.label(), "no LED to set").styled(dim())),
                Some(s) => self.led_of(b, s, &mut out),
            }
        }
        if out.is_empty() {
            out.push(match self.snap.boards.is_empty() {
                true => Row::new("No board", "connect a board to set its LED").styled(dim()),
                false => Row::new("No LED", "the connected board has no LED to set").styled(dim()),
            });
        }
        out
    }

    fn led_of(&self, b: &Board, s: &LedSettings, out: &mut Vec<Row>) {
        if self.snap.boards.len() > 1 {
            out.push(Row::new(b.name(), "").styled(dim()));
        }
        for (state, label, color) in STATES.into_iter().filter(|x| s.has(x.0)) {
            let now = percent(s.level(state));
            let set = |to: i64| {
                let id = b.id.clone();
                move |m: &mut Model| m.set_led(&id, BTreeMap::from([(state.to_string(), to)]))
            };
            let row = Row::new(format!("{label:<27}"), "");
            if !s.adjustable {
                let flip = if now > 0 { 0 } else { 255 };
                out.push(row.also(on_off(now > 0)).enter(set(flip)).key('+', set(flip)).key('=', set(flip)).key('-', set(flip)));
                continue;
            }
            let color = from_hex(s.colors.get(state).map_or(color, String::as_str));
            let full = (now / 10).clamp(0, 10) as usize;
            let up = level(((now + 10) / 10 * 10).min(100));
            let down = level(((now - 10).max(0) / 10 * 10).max(0));
            let id = b.id.clone();
            let ask = move |m: &mut Model| {
                let id = id.clone();
                let field = Field::text("Brightness (0 to 100)", "").with(&now.to_string());
                m.open(Form::new(format!("{label}: LED brightness"), vec![field], move |m, v| {
                    match v[0].trim().trim_end_matches('%').trim().parse::<i64>() {
                        Ok(n) if (0..=100).contains(&n) => m.set_led(&id, BTreeMap::from([(state.to_string(), level(n))])),
                        _ => m.fail("Give a brightness from 0 to 100"),
                    }
                }));
            };
            out.push(
                row.part("● ", Style::new().fg(color))
                    .also("█".repeat(full))
                    .part("░".repeat(10 - full), dim())
                    .part(format!(" {now:3}%"), muted())
                    .enter(ask)
                    .key('+', set(up))
                    .key('=', set(up))
                    .key('-', set(down)),
            );
        }
        let (id, usual) = (b.id.clone(), s.clone());
        out.push(Row::action("Reset to the default", "every state back to what it was at first", move |m| {
            m.set_led(&id, STATES.iter().filter(|x| usual.has(x.0)).map(|x| (x.0.to_string(), usual.usual(x.0))).collect());
        }));
    }

    fn set_led(&mut self, id: &str, levels: BTreeMap<String, i64>) {
        let (on, id, reader) = (id.to_string(), id.to_string(), self.reader.clone());
        let save = move |a: &std::sync::Arc<espcrypt_core::app::App>| {
            let s = at(a, &on)?.set_led(&levels)?;
            reader.lock().set_led(&on, &s);
            Ok(s)
        };
        self.work("Saving…", save, move |m, s| drop(m.snap.led.insert(id, s)));
    }
}

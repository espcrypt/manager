//! What the LED of a board shows, and how bright.

use super::{connect_first, nothing, page};
use crate::desk::{Desk, Doing, Res, clean_text};
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::{Align, Color32, Layout, Ui, vec2};
use espcrypt_core::board::{LedSettings, has_led};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct LedPage {
    pub now: Res<LedSettings>,
    doing: Doing,
    /// The slider that is being moved.
    moved: Option<(&'static str, f32)>,
}

/// The board always blinks while it waits for BOOT.
const BOOT: &str = "bootConfirm";

type State = (&'static str, &'static str, &'static str);

/// The ID, name and usual colour of what this board shows.
fn states(l: &LedSettings) -> impl Iterator<Item = State> {
    let on_wifi = if l.has("bluetooth") { t!("On a charger, Wi-Fi") } else { t!("Wireless only") };
    let all = [
        ("locked", t!("Locked"), "#ff0000"),
        ("unlocked", t!("Unlocked"), "#00ff00"),
        ("noPassphrase", t!("No passphrase yet"), "#ff6000"),
        ("unlocking", t!("Unlocking"), "#ff0000"),
        ("backupSync", t!("Backup and sync"), "#ff0000"),
        ("updating", t!("Updating firmware"), "#ff6000"),
        (BOOT, t!("Waiting for BOOT"), "#ffffff"),
        ("wireless", on_wifi, "#0030ff"),
        ("bluetooth", t!("On a charger, Bluetooth"), "#0030ff"),
        ("radioOff", t!("On a charger, wireless off"), "#ff6000"),
    ];
    let known = all.map(|s| Some(s).filter(|s| l.has(s.0)));
    known.into_iter().flatten()
}

impl LedPage {
    fn save(&self, d: &Desk, levels: BTreeMap<String, i64>, said: &'static str) {
        let now = self.now.clone();
        self.doing.flow(d, "save", move |d| {
            let made = if said.is_empty() { d.run("", |a| a.set_led(&levels)) } else { d.run_say("", said, |a| a.set_led(&levels)) };
            let good = made.is_some();
            if let Some(l) = made {
                now.put(l);
            }
            good
        });
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        let busy = self.doing.on();
        let (port, chip) = d.see(|s| s.board().map_or_else(Default::default, |b| (b.port.clone(), b.chip.clone())));
        let seen = (!port.is_empty()).then(|| self.now.see(d, &port, 0, |a| a.led()));
        let led = seen.as_ref().and_then(|s| s.data.clone());
        let mut reset = false;
        let can = led.as_ref().is_some_and(|l| l.adjustable || l.switchable) && !busy;
        let right = |ui: &mut Ui| reset = button(t!("Reset")).icon(icon::REFRESH).on(can).show(ui);
        page(ui, d, t!("LED"), busy, right, |ui| {
            let Some(seen) = seen else { return connect_first(ui) };
            let Some(l) = &led else {
                if seen.error.is_empty() {
                    crate::kit::busy(ui, t!("Reading the LED settings…"), 3);
                } else if failed(ui, &tr(&clean_text(&seen.error))) {
                    self.now.again();
                }
                return;
            };
            if l.adjustable {
                self.sliders(ui, d, l, busy);
            } else if l.switchable {
                self.switches(ui, d, l, busy);
            } else if has_led(&chip) {
                nothing(ui, t!("This board has no LED to set. If it does have one, update its firmware first."));
            } else {
                nothing(ui, t!("This board has no LED to set."));
            }
        });
        if reset && let Some(l) = led {
            self.save(d, states(&l).map(|(id, ..)| (id.to_string(), l.usual(id))).collect(), t!("LED reset"));
        }
    }

    fn sliders(&mut self, ui: &mut Ui, d: &Desk, l: &LedSettings, busy: bool) {
        head(ui, t!("Brightness per state"));
        group(ui, |g| {
            for (id, name, usual) in states(l) {
                let color = l.colors.get(id).map_or(usual, String::as_str);
                let color = Color32::from_hex(color).unwrap_or(INK);
                g.row(Row::new(name).mark(Mark::Dot(color)), |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let at = self.moved.filter(|(m, _)| *m == id).map_or(l.level(id) as f32 / 255.0, |(_, v)| v);
                            let (rect, _) = ui.allocate_exact_size(vec2(44.0, 20.0), egui::Sense::hover());
                            words(format!("{}%", (at * 100.0).round())).mono().size(12.5).color(TEXT).one().paint(ui, rect.with_min_x(rect.left() + 8.0));
                            let (new, done) = slider(ui, at, 280.0, 0.05);
                            if let Some(v) = new {
                                self.moved = Some((id, v));
                            }
                            if (done || new.is_some() && !ui.input(|i| i.pointer.any_down())) && let Some((_, v)) = self.moved.take() {
                                let mut levels = l.brightness.clone();
                                levels.insert(id.into(), (v * 255.0).round() as i64);
                                self.now.put(LedSettings { brightness: levels, ..l.clone() });
                                self.save(d, [(id.to_string(), (v * 255.0).round() as i64)].into(), "");
                            }
                        });
                    });
                });
            }
        });
        below(ui, t!("0% turns a light off; the BOOT prompt stays faintly visible."));
        if l.has("bluetooth") {
            below(ui, t!("On a charger the light breathes blue and green on Wi-Fi, blue and white on Bluetooth, and stays on when wireless is off."));
        }
        if l.colors.is_empty() {
            below(ui, t!("The firmware of this board is older and has fewer colours; update it to give every state its own."));
        }
    }

    fn switches(&mut self, ui: &mut Ui, d: &Desk, l: &LedSettings, busy: bool) {
        let all: Vec<_> = states(l).filter(|s| s.0 != BOOT).collect();
        let any = all.iter().any(|s| l.level(s.0) > 0);
        let to = |on: bool| if on { 255 } else { 0 };
        group(ui, |g| {
            let why = if any { t!("Blinks in the states below") } else { t!("Off; only blinks when the board waits for BOOT") };
            if let Some(on) = g.toggle(any, t!("Status LED"), why, !busy) {
                self.save(d, all.iter().map(|s| (s.0.to_string(), to(on))).collect(), if on { t!("LED on") } else { t!("LED off") });
            }
        });
        if any {
            head(ui, t!("Blink when"));
            group(ui, |g| {
                for (id, name, _) in all {
                    if let Some(on) = g.toggle(l.level(id) > 0, name, "", !busy) {
                        self.save(d, [(id.to_string(), to(on))].into(), "");
                    }
                }
            });
        }
    }
}

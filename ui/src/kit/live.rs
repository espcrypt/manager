//! The speed and the delay of what is open on a server.

use super::words;
use crate::theme::*;
use egui::{Color32, Rect, Sense, Shape, Stroke, Ui, Vec2, pos2, vec2};
use espcrypt_core::t;

pub const BARS: usize = 48;

/// What is known of one vault or disk.
#[derive(Clone, Debug, Default)]
pub struct Live {
    pub down: f64,
    pub up: f64,
    pub ms: f64,
    pub on: bool,
    pub read: i64,
    pub written: i64,
    pub bars: Vec<[f64; 2]>,
}

const MB: f64 = 1024.0 * 1024.0;

/// The number and its unit.
pub fn speed(n: f64) -> (String, &'static str) {
    if n < 1024.0 {
        return ("0".into(), "KB/s");
    }
    let (v, unit) = if n < MB { (n / 1024.0, "KB/s") } else if n < 1024.0 * MB { (n / MB, "MB/s") } else { (n / 1024.0 / MB, "GB/s") };
    (if v < 10.0 { format!("{v:.1}") } else { format!("{v:.0}") }, unit)
}

fn pace(n: f64) -> (Color32, &'static str) {
    match n {
        _ if n < 1024.0 => (FAINT, t!("idle")),
        _ if n < 2.0 * MB => (SLOW, t!("slow")),
        _ if n < 20.0 * MB => (MID, t!("normal")),
        _ => (FAST, t!("fast")),
    }
}

fn delay(ms: f64) -> (usize, Color32, &'static str) {
    match ms {
        _ if ms <= 0.0 => (0, FAINT, t!("measuring")),
        _ if ms < 15.0 => (4, FAST, t!("excellent connection")),
        _ if ms < 50.0 => (3, FAST, t!("good connection")),
        _ if ms < 150.0 => (2, SLOW, t!("fair connection")),
        _ => (1, BAD, t!("slow connection")),
    }
}

impl Live {
    pub fn show(&self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            self.signal(ui);
            if self.on {
                arrow(ui, true, self.down, self.read);
                arrow(ui, false, self.up, self.written);
            } else {
                words(t!("Connecting again…")).size(12.5).color(MUTE).show(ui);
            }
            self.graph(ui);
        });
    }

    fn signal(&self, ui: &mut Ui) {
        let (level, tone, word) = if self.on { delay(self.ms) } else { (0, SLOW, "") };
        let (rect, r) = ui.allocate_exact_size(vec2(78.0, 28.0), Sense::hover());
        for i in 0..4 {
            let n = i as f32;
            let bar = Rect::from_min_size(rect.min + vec2(1.5 + n * 3.5, 6.0 + 10.5 - n * 2.7), vec2(2.4, 3.5 + n * 2.7));
            ui.painter().rect_filled(bar, 1.0, if i < level { tone } else { part(tone, 28) });
        }
        let left = rect.left() + 22.0;
        if self.on {
            let n = if self.ms <= 0.0 { "–".into() } else if self.ms < 10.0 { format!("{:.1}", self.ms) } else { format!("{:.0}", self.ms) };
            number(ui, rect, left, &n, "ms", tone);
            r.on_hover_text(t!("Delay to the server: {0}", word));
        } else {
            words(t!("Offline")).size(12.5).bold().color(tone).paint(ui, rect.with_min_x(left));
            r.on_hover_text(t!("Connecting to the server again"));
        }
    }

    fn graph(&self, ui: &mut Ui) {
        let wide = ui.available_width().clamp(0.0, 340.0);
        ui.add_space((ui.available_width() - wide - 4.0).max(0.0));
        let (rect, r) = ui.allocate_exact_size(vec2(wide, 28.0), Sense::hover());
        let step = rect.width() / BARS as f32;
        let middle = rect.center().y;
        ui.painter().hline(rect.x_range(), middle, Stroke::new(0.5, EDGE));
        // Small traffic stays visible next to a big peak: the height is a root.
        let top = self.bars.iter().flatten().fold(MB, |a, b| a.max(*b));
        let tall = |n: f64| if n < 1024.0 { 0.0 } else { ((n / top).sqrt() * 12.0).max(1.8) as f32 };
        let skip = BARS - self.bars.len().min(BARS);
        let mut shapes = Vec::new();
        for (i, [down, up]) in self.bars.iter().enumerate() {
            let x = rect.left() + (skip + i) as f32 * step;
            let mut bar = |from: f32, to: f32, c: Color32| {
                shapes.push(Shape::rect_filled(Rect::from_min_max(pos2(x, from), pos2(x + step * 0.68, to)), 0.8, c));
            };
            if tall(*down) > 0.0 {
                bar(middle - 0.6 - tall(*down), middle - 0.6, pace(*down).0);
            }
            if tall(*up) > 0.0 {
                bar(middle + 0.6, middle + 0.6 + tall(*up), part(pace(*up).0, 65));
            }
        }
        ui.painter().extend(shapes);
        r.on_hover_text(t!("Last {0} seconds: download above, upload below", BARS));
    }
}

fn number(ui: &Ui, rect: Rect, left: f32, n: &str, unit: &str, tone: Color32) {
    let g = words(n).size(12.5).bold().color(tone).one().paint(ui, rect.with_min_x(left));
    words(unit).size(11.0).color(MUTE).one().paint(ui, rect.with_min_x(left + g.size().x + 4.0));
}

fn arrow(ui: &mut Ui, down: bool, n: f64, total: i64) {
    let (tone, word) = pace(n);
    let (rect, r) = ui.allocate_exact_size(vec2(92.0, 28.0), Sense::hover());
    // It moves a little while something goes through.
    let mut off = 0.0;
    if n >= 1024.0 {
        let t = ui.input(|i| i.time) as f32;
        off = (t * std::f32::consts::TAU).sin() * if down { 1.25 } else { -1.25 };
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
    }
    let at = Rect::from_center_size(pos2(rect.left() + 8.0, rect.center().y + off), Vec2::splat(16.0));
    let p = |x: f32, y: f32| at.min + vec2(x, y);
    let pen = Stroke::new(1.8, tone);
    let lines = if down { ([p(8.0, 3.0), p(8.0, 12.0)], [p(4.5, 8.7), p(8.0, 12.2), p(11.5, 8.7)]) } else { ([p(8.0, 13.0), p(8.0, 4.0)], [p(4.5, 7.3), p(8.0, 3.8), p(11.5, 7.3)]) };
    ui.painter().line_segment(lines.0, pen);
    ui.painter().line(lines.1.to_vec(), pen);
    let (v, unit) = speed(n);
    number(ui, rect, rect.left() + 22.0, &v, unit, tone);
    let name = if down { t!("Download") } else { t!("Upload") };
    r.on_hover_text(t!("{0}: {1} · {2} since it was opened", name, word, super::bytes(total)));
}

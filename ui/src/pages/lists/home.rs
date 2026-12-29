//! The first page: how the board is, how much is on it, and its vaults.

use super::line::{Cx, Line, Thing};
use super::store::{Data, Kind};
use super::{Lists, Section, name_of};
use crate::desk::Phase;
use crate::flows::{self, vaults};
use crate::icon;
use crate::kit::*;
use crate::live::Meters;
use crate::theme::*;
use egui::{Align, Color32, Layout, Rect, Sense, Stroke, StrokeKind, Ui, UiBuilder, Vec2, pos2, vec2};
use espcrypt_core::health::{Fix, Level};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use std::time::Duration;

fn tone(l: Level) -> Color32 {
    match l {
        Level::Unknown => FAINT,
        Level::Ok => ACCENT,
        Level::Warn => WARN,
        Level::Bad => BAD,
    }
}

pub fn show(me: &mut Lists, ui: &mut Ui, cx: &Cx, m: &mut Meters, data: &Data, sections: &[Section]) {
    gap(ui, 2.0);
    hero(me, ui, cx);
    tiles(ui, cx, data, sections);
    let of = |k: Kind| sections.iter().find(|s| s.kind == k).map_or(&[][..], |s| &s.lines);
    open_vaults(ui, cx, m, of(Kind::Vaults));
    health(me, ui, cx);
}

/// The board itself.
fn hero(me: &mut Lists, ui: &mut Ui, cx: &Cx) {
    let d = cx.d;
    let phase = d.phase();
    let (mark, name, color) = match phase {
        Phase::Unlocked => (icon::UNLOCK, t!("Unlocked"), ACCENT),
        Phase::Locked => (icon::LOCK, t!("Locked"), WARN),
        Phase::None => (icon::USB, t!("Not connected"), MUTE),
        Phase::Setup => (icon::SHIELD, t!("Choose a passphrase"), WARN),
        Phase::Storage => (icon::SHIELD, t!("Prepare the storage"), WARN),
        Phase::Reading => (icon::CHIP, t!("Reading your espvault"), MUTE),
        Phase::Searching => {
            let s = d.see(|s| s.search.clone());
            (if s.ble || s.both { icon::BLUETOOTH } else { icon::WIFI }, crate::frame::looking(&s), MUTE)
        }
        Phase::Boot => (icon::CHIP, t!("Starting"), MUTE),
    };
    let about = d.see(|s| match &s.chosen {
        Some(c) => {
            let b = &c.board;
            let tail = b.serial.get(b.serial.len().saturating_sub(6)..).unwrap_or(&b.serial);
            let firmware = [crate::pages::firmware_name(c.firmware), c.status.version.as_str()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            [b.chip.as_str(), tail, b.way(), &firmware].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ")
        }
        None if phase == Phase::Searching => s.search.waiting.join(", "),
        None => t!("It connects by itself").into(),
    });
    card(ui, |ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 48.0), Sense::hover());
        let at = Rect::from_min_size(rect.min, Vec2::splat(48.0));
        ui.painter().rect_filled(at, 12.0, if color == MUTE { RAISED } else { part(color, 15) });
        let inside = Rect::from_center_size(at.center(), Vec2::splat(20.0));
        if matches!(phase, Phase::Reading | Phase::Searching | Phase::Boot) {
            spin(ui, inside, color);
        } else {
            mark.paint(ui, inside, color);
        }
        let mut child = ui.new_child(UiBuilder::new().id_salt("hero").max_rect(rect).layout(Layout::right_to_left(Align::Center)));
        match phase {
            Phase::Unlocked if button(t!("Lock")).icon(icon::LOCK).show(&mut child) => {
                flows::lock_board(d);
            }
            Phase::Setup | Phase::Storage if primary(t!("Continue")).show(&mut child) => {
                d.set(|s| (s.setup.done, s.setup.running) = (false, true));
            }
            _ => {}
        }
        let end = child.min_rect().left().min(rect.right()) - 12.0;
        let left = rect.left() + 62.0;
        let line = |y: f32, high: f32| Rect::from_min_max(pos2(left, rect.top() + y), pos2(end, rect.top() + y + high));
        words(name).size(16.0).bold().color(INK).one().paint(ui, line(3.0, 24.0));
        words(about).size(12.5).color(MUTE).one().paint(ui, line(27.0, 18.0));
        if phase == Phase::Locked {
            gap(ui, 16.0);
            me.fields.show(ui, d, "", t!("your espvault"), false);
        }
    });
}

/// How many there are of each kind; pressing one goes there.
fn tiles(ui: &mut Ui, cx: &Cx, data: &Data, sections: &[Section]) {
    let all = [(Kind::Vaults, icon::DISK, "vaults"), (Kind::Accounts, icon::PASSWORD, "accounts"), (Kind::Static, icon::CODE, "keys"), (Kind::Ssh, icon::TERMINAL, "ssh")];
    let list: Vec<_> = all.into_iter().filter_map(|(k, i, page)| Some((sections.iter().find(|s| s.kind == k)?, i, page))).collect();
    if list.is_empty() {
        return;
    }
    gap(ui, 20.0);
    let n = list.len() as f32;
    let wide = (ui.available_width() - 12.0 * (n - 1.0)) / n;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        for (s, icon, page) in list {
            let name = match s.kind {
                Kind::Accounts => t!("Accounts"),
                Kind::Static => t!("Keys"),
                k => name_of(k, false),
            };
            let count = (!data.pending(s.kind)).then(|| s.lines.iter().filter(|l| !l.note).count());
            let hit = press(ui, vec2(wide, 118.0), "", |ui, rect, over| {
                let p = ui.painter();
                p.rect_filled(rect, 12.0, if over { HOVER.lerp_to_gamma(SURFACE, 0.55) } else { SURFACE });
                p.rect_stroke(rect, 12.0, Stroke::new(1.0, if over { EDGE } else { LINE }), StrokeKind::Inside);
                let in_ = rect.shrink(14.0);
                let mark = Rect::from_min_size(in_.min, Vec2::splat(32.0));
                p.rect_filled(mark, 8.0, part(ACCENT, 12));
                icon.paint(ui, mark.shrink(8.0), ACCENT);
                let line = |y: f32, high: f32| Rect::from_min_size(pos2(in_.left(), in_.top() + y), vec2(in_.width(), high));
                match count {
                    Some(n) => {
                        words(n.to_string()).size(22.0).bold().color(INK).one().paint(ui, line(44.0, 28.0));
                    }
                    None => {
                        ui.painter().rect_filled(Rect::from_min_size(line(48.0, 20.0).min, vec2(24.0, 20.0)), 5.0, RAISED);
                    }
                }
                words(name).size(12.5).color(MUTE).one().paint(ui, line(72.0, 18.0));
            });
            if hit {
                cx.d.go(page);
            }
        }
    });
}

fn mounted(l: &Line) -> bool {
    matches!(l.what, Thing::Vault(v, _) if v.mounted)
}

fn open_vaults(ui: &mut Ui, cx: &Cx, m: &mut Meters, all: &[Line]) {
    if all.is_empty() {
        return;
    }
    head_with(ui, t!("Vaults"), |ui| {
        if all.iter().filter(|l| mounted(l)).count() > 1 && button(t!("Lock all")).icon(icon::LOCK).show(ui) {
            vaults::lock_all(cx.d);
        }
    });
    let mut first: Vec<&Line> = all.iter().collect();
    first.sort_by_key(|l| !mounted(l));
    group(ui, |g| {
        for l in first.into_iter().take(3) {
            l.show(g, cx, m, false, false);
        }
    });
}

/// Storage, wear, connection and the last backup.
fn health(me: &mut Lists, ui: &mut Ui, cx: &Cx) {
    let d = cx.d;
    let phase = d.phase();
    if !matches!(phase, Phase::Unlocked | Phase::Locked) {
        return;
    }
    let (serial, turn) = (d.see(|s| s.serial()), d.turns(&[crate::desk::Topic::Backup, crate::desk::Topic::Mirror]));
    let Some(h) = me.store.health.every(d, &serial, (phase, turn), Duration::from_secs(30), |a| a.health()).data else { return };
    if h.items.is_empty() {
        return;
    }
    let bad = h.items.iter().filter(|i| matches!(i.level, Level::Warn | Level::Bad)).count();
    head_with(ui, t!("Health"), |ui| match h.level {
        Level::Ok => pill(ui, t!("All good"), Some(ACCENT)),
        Level::Unknown => {}
        _ => pill(ui, &t!("{0} to look at", bad), Some(WARN)),
    });
    group(ui, |g| {
        for i in &h.items {
            let row = Row::new(tr(i.title)).sub(tr(&i.detail)).mark(Mark::Dot(tone(i.level))).press(i.action.is_some()).plain();
            let r = g.row(row, |ui| {
                let color = if i.level == Level::Ok { INK } else if i.level == Level::Unknown { MUTE } else { tone(i.level) };
                let w = words(tr(&i.value)).medium().color(color).one();
                let wide = w.width(ui).ceil().min(ui.available_width() * 0.4);
                let (rect, _) = ui.allocate_exact_size(vec2(wide, 20.0), Sense::hover());
                w.paint(ui, rect.with_max_x(rect.right() + 1.0));
                if let Some(p) = i.percent {
                    let (rect, _) = ui.allocate_exact_size(vec2(96.0, 6.0), Sense::hover());
                    paint_meter(ui, rect, Some((p.max(2) as f32 / 100.0).min(1.0)), tone(i.level));
                }
            });
            if r.clicked() {
                match i.action {
                    Some(Fix::Backup) => d.go("mirror"),
                    Some(Fix::Update) => d.go("esp32"),
                    None => {}
                }
            }
        }
    });
}

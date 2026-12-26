//! What a page is made of around its rows.

use super::{Group, button, group, hint, words};
use crate::icon::{self, Icon};
use crate::theme::*;
use egui::{Align, Color32, Frame, Layout, Margin, Rect, ScrollArea, Sense, Shape, Stroke, StrokeKind, Ui, UiBuilder, Vec2, pos2, vec2};
use espcrypt_core::t;

pub fn gap(ui: &mut Ui, high: f32) {
    ui.add_space(high);
}

/// The name of a page. right adds buttons, from right to left.
pub fn page_head(ui: &mut Ui, name: &str, about: &str, right: impl FnOnce(&mut Ui)) {
    let high = if about.is_empty() { 28.0 } else { 45.0 };
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), high + 34.0), Sense::hover());
    let inner = Rect::from_min_max(rect.min + vec2(24.0, 20.0), rect.max - vec2(24.0, 14.0));
    let mut child = ui.new_child(UiBuilder::new().id_salt("head").max_rect(inner).layout(Layout::right_to_left(Align::Center)));
    child.spacing_mut().item_spacing.x = 8.0;
    right(&mut child);
    let end = child.min_rect().left().min(inner.right()) - 8.0;
    let top = Rect::from_min_max(inner.min, pos2(end, inner.top() + 28.0));
    words(name).size(20.0).bold().color(INK).one().paint(ui, top);
    if !about.is_empty() {
        words(about).size(12.5).color(MUTE).one().paint(ui, Rect::from_min_max(pos2(inner.left(), top.bottom()), pos2(end, inner.bottom())));
    }
}

/// The name of a page that was opened from another one. Gives whether to go back.
pub fn back_head(ui: &mut Ui, name: &str, busy: bool, right: impl FnOnce(&mut Ui)) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 60.0), Sense::hover());
    let inner = Rect::from_min_max(rect.min + vec2(20.0, 20.0), rect.max - vec2(24.0, 8.0));
    let mut child = ui.new_child(UiBuilder::new().id_salt("head").max_rect(inner).layout(Layout::left_to_right(Align::Center)));
    child.spacing_mut().item_spacing.x = 8.0;
    let mut back = super::icon_button(icon::BACK, t!("Back (Esc)")).show(&mut child);
    words(name).size(20.0).bold().color(INK).one().show(&mut child);
    if busy {
        spinner(&mut child, 14.0, MUTE);
    }
    child.with_layout(Layout::right_to_left(Align::Center), right);
    let ctx = ui.ctx();
    if !ctx.any_popup_open() && !super::sheet_open(ctx) && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
        back = true;
    }
    back
}

/// The part of a page that scrolls.
pub fn body<R>(ui: &mut Ui, id: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ScrollArea::vertical().id_salt(id).auto_shrink(false).show(ui, |ui| {
        Frame::new().inner_margin(Margin { left: 24, right: 24, top: 0, bottom: 32 }).show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
    })
    .inner
}

/// The name above a card. right adds something at the end of that line.
pub fn head_with(ui: &mut Ui, name: &str, right: impl FnOnce(&mut Ui)) {
    let first = ui.min_rect().height() < 4.0;
    ui.add_space(if first { 8.0 } else { 24.0 });
    // A button there makes the line higher.
    let id = ui.scope_id().with(("head", name));
    let high = ui.data(|d| d.get_temp::<f32>(id)).unwrap_or(18.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), high), Sense::hover());
    let mut child = ui.new_child(UiBuilder::new().id_salt(("head", name)).max_rect(rect).layout(Layout::right_to_left(Align::Center)));
    child.spacing_mut().item_spacing.x = 8.0;
    right(&mut child);
    let used = child.min_rect();
    let need = used.height().max(18.0);
    if (need - high).abs() > 0.5 {
        ui.data_mut(|d| d.insert_temp(id, need));
        ui.ctx().request_discard("the line above a card is higher");
    }
    let end = used.left().min(rect.right());
    words(name).bold().color(INK).one().paint(ui, rect.with_max_x(end));
    ui.add_space(8.0);
}

pub fn head(ui: &mut Ui, name: &str) {
    head_with(ui, name, |_| {});
}

/// A card with anything on it.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    card_with(ui, Margin::same(16), add)
}

pub fn card_with<R>(ui: &mut Ui, margin: Margin, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new().fill(SURFACE).stroke(Stroke::new(1.0, LINE)).corner_radius(12).inner_margin(margin).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        add(ui)
    })
    .inner
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Warn,
    Bad,
}

/// Something to know, in a box. right adds buttons, from right to left.
pub fn note_with(ui: &mut Ui, tone: Tone, mark: Option<Icon>, text: &str, right: impl FnOnce(&mut Ui)) {
    let (back, ink, edge) = match tone {
        Tone::Plain => (SURFACE, TEXT, LINE),
        Tone::Warn => (part(WARN, 10), Color32::from_rgb(0xf3, 0xc6, 0x78), part(WARN, 20)),
        Tone::Bad => (part(BAD, 10), Color32::from_rgb(0xff, 0x9a, 0x9a), part(BAD, 20)),
    };
    let shape = ui.painter().add(Shape::Noop);
    let width = ui.available_width();
    let id = ui.next_auto_id().with("note");
    let known: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(38.0);
    let rect = Rect::from_min_size(ui.cursor().min, vec2(width, known));
    let mut left = rect.left() + 14.0;
    if let Some(i) = mark {
        let color = if tone == Tone::Plain { ACCENT } else { ink };
        i.paint(ui, Rect::from_center_size(pos2(left + 8.0, rect.center().y), Vec2::splat(16.0)), color);
        left += 26.0;
    }
    let mut end = rect.right() - 14.0;
    let space = Rect::from_min_max(pos2(left, rect.top()), pos2(end, rect.bottom()));
    let mut child = ui.new_child(UiBuilder::new().id_salt(id).max_rect(space).layout(Layout::right_to_left(Align::Center)));
    child.spacing_mut().item_spacing.x = 8.0;
    right(&mut child);
    let used = end - child.min_rect().left().min(end);
    if used > 0.5 {
        end -= used + 12.0;
    }
    let g = words(text).size(12.5).color(ink).apart(1.4).galley(ui, end - left);
    let height = (g.size().y + 20.0).max(if used > 0.5 { 44.0 } else { 0.0 }).round();
    ui.painter().galley(pos2(left, rect.center().y - g.size().y / 2.0), g, ink);
    let rect = rect.with_max_y(rect.top() + height);
    ui.allocate_rect(rect, Sense::hover());
    if height != known {
        ui.data_mut(|d| d.insert_temp(id, height));
        ui.ctx().request_discard("the height of a note");
    }
    ui.painter().set(shape, egui::epaint::RectShape::new(rect, 12.0, back, Stroke::new(1.0, edge), StrokeKind::Inside));
}

pub fn note(ui: &mut Ui, tone: Tone, text: &str) {
    note_with(ui, tone, None, text, |_| {});
}

/// A page with nothing on it yet.
pub fn empty(ui: &mut Ui, mark: Icon, name: &str, text: &str, buttons: impl FnOnce(&mut Ui)) {
    ui.add_space(56.0);
    big_mark(ui, mark, 56.0);
    ui.add_space(16.0);
    words(name).size(15.0).bold().color(INK).center().show(ui);
    if !text.is_empty() {
        ui.add_space(4.0);
        narrow(ui, 384.0, |ui| {
            words(text).color(MUTE).apart(1.6).center().show(ui);
        });
    }
    ui.add_space(16.0);
    centered(ui, buttons);
    ui.add_space(56.0);
}

/// The square with an icon in the middle of a page. Gives where it is.
pub fn big_mark(ui: &mut Ui, mark: Icon, size: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), size), Sense::hover());
    let at = Rect::from_center_size(rect.center(), Vec2::splat(size));
    ui.painter().rect_filled(at, 16.0, part(ACCENT, 10));
    mark.paint(ui, Rect::from_center_size(at.center(), Vec2::splat((size * 0.43).round())), ACCENT);
    at
}

/// Something in the middle that is not wider than this.
pub fn narrow<R>(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let side = ((ui.available_width() - width) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(side);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width().min(width));
            ui.spacing_mut().item_spacing.y = 0.0;
            add(ui)
        })
        .inner
    })
    .inner
}

/// A few things next to each other, in the middle.
pub fn centered<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let id = ui.next_auto_id().with("centered");
    let known: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(0.0);
    let side = ((ui.available_width() - known) / 2.0).max(0.0);
    let out = ui.horizontal(|ui| {
        ui.add_space(side);
        let r = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            add(ui)
        });
        (r.inner, r.response.rect.width())
    });
    let (r, wide) = out.inner;
    if (wide - known).abs() > 0.5 {
        ui.data_mut(|d| d.insert_temp(id, wide));
        ui.ctx().request_discard("the middle");
    }
    r
}

fn now(ui: &Ui) -> f32 {
    ui.input(|i| i.time) as f32
}

/// A turning circle.
pub fn spin(ui: &Ui, rect: Rect, color: Color32) {
    let r = rect.width() / 2.0 - 1.0;
    let from = now(ui) * std::f32::consts::TAU;
    ui.painter().circle_stroke(rect.center(), r, Stroke::new(2.0, color.gamma_multiply(0.25)));
    let points = (0..=8).map(|i| rect.center() + Vec2::angled(from + i as f32 / 8.0 * 1.57) * r).collect();
    ui.painter().line(points, Stroke::new(2.0, color));
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
}

pub fn spinner(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        spin(ui, rect, color);
    }
}

/// How far something is, or that nobody knows.
pub fn meter(ui: &mut Ui, part: Option<f32>, height: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    paint_meter(ui, rect, part, color);
}

pub fn paint_meter(ui: &Ui, rect: Rect, part: Option<f32>, color: Color32) {
    let round = rect.height() / 2.0;
    ui.painter().rect_filled(rect, round, white(0x14));
    match part {
        Some(t) => {
            let wide = (rect.width() * t.clamp(0.0, 1.0)).max(rect.height());
            ui.painter().rect_filled(rect.with_max_x(rect.left() + wide), round, color);
        }
        None => {
            let t = (now(ui) / 1.3).fract();
            let t = t * t * (3.0 - 2.0 * t);
            let wide = rect.width() / 3.0;
            let x = rect.left() - wide + t * (rect.width() + 2.0 * wide);
            let bar = Rect::from_min_size(pos2(x, rect.top()), vec2(wide, rect.height()));
            ui.painter().rect_filled(bar.intersect(rect), round, color);
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(25));
        }
    }
}

/// Reading something that is not known yet.
pub fn busy(ui: &mut Ui, text: &str, rows: usize) {
    ui.add_space(12.0);
    centered(ui, |ui| {
        spinner(ui, 14.0, MUTE);
        words(text).size(12.0).color(MUTE).show(ui);
    });
    ui.add_space(12.0);
    if rows == 0 {
        return;
    }
    group(ui, |g: &mut Group| {
        for i in 0..rows {
            g.item(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
                let c = RAISED.gamma_multiply(1.0 - i as f32 * 0.2);
                let p = ui.painter();
                p.rect_filled(Rect::from_min_size(rect.min + vec2(0.0, 2.0), Vec2::splat(28.0)), 6.0, c);
                p.rect_filled(Rect::from_min_size(rect.min + vec2(40.0, 6.0), vec2(112.0, 8.0)), 4.0, c);
                p.rect_filled(Rect::from_min_size(rect.min + vec2(40.0, 20.0), vec2(176.0, 8.0)), 4.0, c);
            });
        }
    });
}

/// A line that opens more below it.
/// How full the storage of a board is.
pub fn room(ui: &mut Ui, used: i64, all: i64) {
    let full = (used as f32 / all.max(1) as f32).min(1.0);
    meter(ui, Some(full.max(0.01)), 6.0, if full >= 0.9 { WARN } else { ACCENT });
}

/// The name of a part that has a number.
pub fn step(ui: &mut Ui, n: usize, name: &str, done: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
    let mark = Rect::from_min_size(rect.min, Vec2::splat(24.0));
    let color = if done { FAST } else { ACCENT };
    ui.painter().circle_filled(mark.center(), 12.0, part(color, 14));
    if done {
        icon::CHECK.paint(ui, mark.shrink(5.0), color);
    } else {
        words(n.to_string()).size(12.0).bold().color(color).center().one().paint(ui, mark);
    }
    words(name).size(14.0).bold().color(INK).one().paint(ui, rect.with_min_x(mark.right() + 10.0));
}

/// A small line that says what goes on.
pub fn working(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        spinner(ui, 13.0, MUTE);
        ui.add_space(8.0);
        hint(text).show(ui);
    });
}

pub fn disclosure(ui: &mut Ui, open: &mut bool, name: &str) {
    let w = words(name).size(12.0).color(MUTE).one();
    let pressed = super::press(ui, vec2(ui.available_width(), 28.0), "", |ui, rect, hover| {
        let color = if hover { INK } else { MUTE };
        icon::CHEVRON.turned(ui, Rect::from_center_size(pos2(rect.left() + 8.0, rect.center().y), Vec2::splat(16.0)), color, u8::from(*open));
        w.clone().color(color).paint(ui, rect.with_min_x(rect.left() + 24.0));
    });
    if pressed {
        *open = !*open;
    }
}

/// A small word with a background.
pub fn pill(ui: &mut Ui, text: &str, tone: Option<Color32>) {
    let (back, ink) = tone.map_or((RAISED, MUTE), |c| (part(c, 15), c));
    let w = words(text).size(11.0).medium().color(ink).one();
    let (rect, _) = ui.allocate_exact_size(vec2(w.width(ui).ceil() + 16.0, 20.0), Sense::hover());
    ui.painter().rect_filled(rect, 10.0, back);
    w.center().paint(ui, rect);
}

/// Something went wrong while reading; try again.
pub fn failed(ui: &mut Ui, text: &str) -> bool {
    let mut again = false;
    note_with(ui, Tone::Bad, Some(icon::WARNING), &super::capital(text), |ui| {
        again = button(t!("Try again")).small().show(ui);
    });
    again
}

/// The parts of a sheet have some room between them.
pub fn roomy(ui: &mut Ui) {
    ui.spacing_mut().item_spacing.y = 14.0;
}

/// Rows from side to side in a sheet, that scroll when there are many.
pub fn sheet_list(ui: &mut Ui, id: &str, most: f32, add: impl FnOnce(&mut Group)) {
    let at = ui.cursor().min;
    let rect = Rect::from_min_size(at - vec2(20.0, 0.0), vec2(ui.available_width() + 40.0, most));
    let mut child = ui.new_child(UiBuilder::new().id_salt(id).max_rect(rect).layout(Layout::top_down(Align::Min)));
    child.spacing_mut().item_spacing.y = 0.0;
    ScrollArea::vertical().id_salt(id).max_height(most).auto_shrink([false, true]).show(&mut child, |ui| {
        super::row::group_bare_at(ui, 20.0, add);
    });
    let high = child.min_rect().height();
    let line = Stroke::new(1.0, LINE);
    ui.painter().hline(rect.x_range(), rect.top() - 0.5, line);
    ui.painter().hline(rect.x_range(), rect.top() + high + 0.5, line);
    ui.allocate_exact_size(vec2(ui.available_width(), high), Sense::hover());
}

/// An explanation below something.
pub fn below(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    hint(text).show(ui);
}

/// A name and what it is, next to each other.
pub fn fact(ui: &mut Ui, name: &str, what: super::Words) {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(96.0, 18.0), Sense::hover());
        words(name).size(12.5).color(MUTE).one().paint(ui, rect);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            what.select().show(ui);
        });
    });
}

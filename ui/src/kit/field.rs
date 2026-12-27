//! Fields to type in and things to switch.

use super::{Group, button, hint, words};
use crate::icon::{self, Icon};
use crate::theme::*;
use egui::{Align, Align2, CursorIcon, Id, Rect, Response, Sense, Stroke, StrokeKind, TextEdit, Ui, Vec2, pos2, vec2};
use espcrypt_core::t;

/// The dark box of a field.
pub fn well(ui: &Ui, rect: Rect, hover: bool, focus: bool) {
    let faded = if ui.is_enabled() { 1.0 } else { 0.5 };
    let p = ui.painter();
    if focus {
        p.rect_stroke(rect, 8.0, Stroke::new(3.0, part(ACCENT, 18)), StrokeKind::Outside);
    }
    p.rect_filled(rect, 8.0, FIELD.gamma_multiply(faded));
    let edge = if focus { ACCENT } else if hover { white(0x36) } else { EDGE };
    p.rect_stroke(rect, 8.0, Stroke::new(1.0, edge.gamma_multiply(faded)), StrokeKind::Inside);
}

pub struct Input<'a> {
    text: &'a mut String,
    hint: String,
    secret: bool,
    size: f32,
    height: f32,
    width: f32,
    center: bool,
    right: bool,
    mono: bool,
    rows: usize,
    limit: usize,
    focus: bool,
    start: Option<Icon>,
    end: Option<(Icon, u8)>,
    id: Option<Id>,
}

pub struct Typed {
    pub response: Response,
    /// The button at its end was pressed.
    pub end: bool,
}

pub fn input(text: &mut String) -> Input<'_> {
    Input::new(text)
}

/// A field that hides what is typed, with an eye to see it.
pub fn password(text: &mut String) -> Input<'_> {
    Input { secret: true, ..Input::new(text) }
}

impl<'a> Input<'a> {
    pub fn new(text: &'a mut String) -> Input<'a> {
        Input { text, hint: String::new(), secret: false, size: 13.0, height: 36.0, width: 0.0, center: false, right: false, mono: false, rows: 1, limit: 0, focus: false, start: None, end: None, id: None }
    }

    pub fn hint(self, hint: impl Into<String>) -> Self {
        Input { hint: hint.into(), ..self }
    }

    pub fn large(self) -> Self {
        Input { height: 40.0, size: 14.0, ..self }
    }

    pub fn width(self, width: f32) -> Self {
        Input { width, ..self }
    }

    pub fn center(self) -> Self {
        Input { center: true, ..self }
    }

    pub fn right(self) -> Self {
        Input { right: true, ..self }
    }

    pub fn mono(self) -> Self {
        Input { mono: true, size: 12.0, ..self }
    }

    pub fn rows(self, rows: usize) -> Self {
        Input { rows, ..self }
    }

    pub fn limit(self, limit: usize) -> Self {
        Input { limit, ..self }
    }

    /// Gets the keyboard when the sheet opens.
    pub fn focus(self) -> Self {
        Input { focus: true, ..self }
    }

    pub fn id(self, id: impl std::hash::Hash + std::fmt::Debug) -> Self {
        Input { id: Some(Id::unique(("input", id))), ..self }
    }

    /// An icon in front of the text.
    pub fn start(self, icon: Icon) -> Self {
        Input { start: Some(icon), ..self }
    }

    pub fn end(self, icon: Icon, turn: u8) -> Self {
        Input { end: Some((icon, turn)), ..self }
    }

    pub fn show(self, ui: &mut Ui) -> Response {
        self.output(ui).response
    }

    pub fn output(self, ui: &mut Ui) -> Typed {
        let id = self.id.unwrap_or_else(|| ui.next_auto_id().with("input"));
        let width = if self.width > 0.0 { self.width } else { ui.available_width() };
        let many = self.rows > 1;
        let face = if self.mono { Face::Mono } else { Face::Regular };
        let line = (self.size * 1.4).round();
        let height = if many { line * self.rows as f32 + 16.0 } else { self.height };
        let (rect, over) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
        let focused = ui.memory(|m| m.has_focus(id));
        well(ui, rect, over.contains_pointer(), focused);

        let seen = id.with("seen");
        let mut show = ui.data(|d| d.get_temp::<bool>(seen)).unwrap_or(false) && !self.text.is_empty();
        let end = self.secret || self.end.is_some();
        let pad = if end { 38.0 } else { 12.0 };
        let left = if self.start.is_some() { 36.0 } else if self.center && end { pad } else { 12.0 };
        if let Some(i) = self.start {
            i.paint(ui, Rect::from_center_size(pos2(rect.left() + 20.0, rect.center().y), Vec2::splat(16.0)), FAINT);
        }
        let high = if many { 8.0 } else { 1.0 };
        let inside = Rect::from_min_max(rect.min + vec2(left, high), rect.max - vec2(pad, high));
        let on = ui.is_enabled();
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inside).layout(egui::Layout::top_down(Align::Min)));
        child.shrink_clip_rect(inside.expand2(vec2(2.0, 0.0)));
        // What was left of an earlier choice is not undone here.
        let edit = if many { TextEdit::multiline(self.text) } else { TextEdit::singleline(self.text) };
        let across = if self.center { Align::Center } else if self.right { Align::Max } else { Align::Min };
        let mut edit = edit
            .id(id)
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::ZERO)
            .font(face.at(self.size))
            .text_color(if on { INK } else { part(INK, 50) })
            .hint_text(egui::RichText::new(&self.hint).color(FAINT).font(face.at(self.size)))
            .password(self.secret && !show)
            .align(Align2([across, if many { Align::Min } else { Align::Center }]))
            .desired_width(inside.width());
        if self.limit > 0 {
            edit = edit.char_limit(self.limit);
        }
        let r = if many {
            let area = egui::ScrollArea::vertical().id_salt(id).auto_shrink(false);
            area.show(&mut child, |ui| ui.add(edit.desired_rows(self.rows))).inner
        } else {
            child.add_sized(inside.size(), edit)
        };
        if many && r.has_focus() {
            // Before the lock on the data: asking for it inside waits for that lock for ever.
            let pass = ui.ctx().cumulative_pass_nr();
            ui.data_mut(|d| d.insert_temp(Id::unique("typing lines"), pass));
        }
        // A click beside the text, but still in the box.
        if on && over.contains_pointer() && ui.input(|i| i.pointer.primary_pressed()) && !r.contains_pointer() {
            r.request_focus();
        }
        if super::take_focus(ui, self.focus) && on {
            r.request_focus();
        }

        let mut pressed = false;
        if end {
            let at = Rect::from_min_max(pos2(rect.right() - 40.0, rect.top()), rect.max);
            let (icon, turn) = self.end.unwrap_or((if show { icon::EYEOFF } else { icon::EYE }, 0));
            let b = ui.interact(at, id.with("end"), if on { Sense::click() } else { Sense::hover() });
            let color = if b.hovered() && on { INK } else { MUTE };
            icon.turned(ui, Rect::from_center_size(at.center(), Vec2::splat(if self.secret { 16.0 } else { 14.0 })), color, turn);
            pressed = b.clicked();
            let b = b.on_hover_cursor(CursorIcon::PointingHand);
            if self.secret {
                b.on_hover_text(if show { t!("Hide") } else { t!("Show") });
                if pressed {
                    show = !show;
                    r.request_focus();
                }
                ui.data_mut(|d| d.insert_temp(seen, show));
            }
        }
        Typed { response: r, end: pressed }
    }
}

/// Whether Enter was pressed in this field.
pub fn entered(ui: &Ui, r: &Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// A name above a field.
pub fn field<R>(ui: &mut Ui, name: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        words(name).size(12.5).medium().color(MUTE).show(ui);
        ui.add_space(6.0);
        add(ui)
    })
    .inner
}

/// Two fields next to each other.
pub fn halves(ui: &mut Ui, add: impl FnOnce(&mut [Ui; 2])) {
    ui.spacing_mut().item_spacing.x = 12.0;
    ui.columns_const(|c| {
        for ui in c.iter_mut() {
            ui.spacing_mut().item_spacing.x = 0.0;
        }
        add(c)
    });
    ui.spacing_mut().item_spacing.x = 0.0;
}

fn knob(ui: &Ui, rect: Rect, on: bool, id: Id) {
    let t = ui.ctx().animate_bool_with_time(id, on, 0.12);
    let faded = if ui.is_enabled() { 1.0 } else { 0.4 };
    let p = ui.painter();
    p.rect_filled(rect, 10.0, EDGE.lerp_to_gamma(ACCENT, t).gamma_multiply(faded));
    let x = egui::lerp(rect.left() + 10.0..=rect.right() - 10.0, t);
    let off = egui::Color32::from_rgb(0xc9, 0xc9, 0xd2);
    p.circle_filled(pos2(x, rect.center().y + 0.5), 8.0, egui::Color32::from_black_alpha(0x40));
    p.circle_filled(pos2(x, rect.center().y), 8.0, off.lerp_to_gamma(egui::Color32::WHITE, t).gamma_multiply(faded));
}

impl Group<'_> {
    /// A line with a switch. Gives the new value when it was pressed.
    pub fn toggle(&mut self, on: bool, name: &str, explain: &str, enabled: bool) -> Option<bool> {
        let r = self.row(super::Row::new(name).explain(explain).press(enabled).on(enabled).plain(), |ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(36.0, 20.0), Sense::hover());
            let id = ui.scope_id().with("knob");
            knob(ui, rect, on, id);
        });
        r.clicked().then_some(!on)
    }
}

pub(super) fn tick(ui: &Ui, rect: Rect, on: bool, hover: bool, round: bool) {
    let faded = if ui.is_enabled() { 1.0 } else { 0.4 };
    let p = ui.painter();
    let edge = if on { ACCENT } else if hover { white(0x70) } else { white(0x45) };
    let radius = if round { 8.5 } else { 5.0 };
    let back = if !on { FIELD } else if round { ON_ACCENT } else { ACCENT };
    p.rect_filled(rect, radius, back.gamma_multiply(faded));
    p.rect_stroke(rect, radius, Stroke::new(if on && round { 5.0 } else { 1.5 }, edge.gamma_multiply(faded)), StrokeKind::Inside);
    if on && !round {
        let at = |x: f32, y: f32| rect.min + vec2(x, y) * (17.0 / 16.0);
        p.line(vec![at(3.8, 8.4), at(6.5, 11.1), at(12.2, 5.1)], Stroke::new(2.4, ON_ACCENT.gamma_multiply(faded)));
    }
}

fn choice(ui: &mut Ui, on: bool, text: &str, round: bool) -> bool {
    let enabled = ui.is_enabled();
    let width = ui.available_width();
    let w = words(text).color(if enabled { TEXT } else { part(TEXT, 50) });
    let g = w.galley(ui, if width.is_finite() { (width - 27.0).max(20.0) } else { width });
    let size = vec2(27.0 + g.size().x, g.size().y.max(20.0));
    let (rect, r) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    tick(ui, Rect::from_center_size(pos2(rect.left() + 8.5, rect.top() + 10.0), Vec2::splat(17.0)), on, r.hovered(), round);
    ui.painter().galley(pos2(rect.left() + 27.0, rect.top() + (rect.height() - g.size().y) / 2.0), g, TEXT);
    if r.has_focus() {
        super::ring(ui, rect, 4.0);
    }
    r.widget_info(|| egui::WidgetInfo::selected(if round { egui::Role::RadioButton } else { egui::Role::CheckBox }, enabled, on, text));
    r.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

pub fn check(ui: &mut Ui, on: &mut bool, text: &str) -> bool {
    let pressed = choice(ui, *on, text, false);
    if pressed {
        *on = !*on;
    }
    pressed
}

pub fn radio<T: PartialEq>(ui: &mut Ui, now: &mut T, this: T, text: &str) -> bool {
    let pressed = choice(ui, *now == this, text, true);
    if pressed {
        *now = this;
    }
    pressed
}

/// Only the box, for in a row.
pub fn tick_box(ui: &mut Ui, on: bool) -> bool {
    let (rect, r) = ui.allocate_exact_size(Vec2::splat(17.0), if ui.is_enabled() { Sense::click() } else { Sense::hover() });
    tick(ui, rect, on, r.hovered(), false);
    r.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// A few choices next to each other. Gives whether another one was chosen.
pub fn seg<T: PartialEq + Clone>(ui: &mut Ui, now: &mut T, choices: &[(T, String)]) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::hover());
    seg_in(ui, rect, now, choices)
}

/// The same, only as wide as its words.
pub fn seg_small<T: PartialEq + Clone>(ui: &mut Ui, now: &mut T, choices: &[(T, String)]) -> bool {
    let wide = choices.iter().map(|(_, t)| words(t).size(12.5).medium().width(ui)).fold(0.0, f32::max) + 24.0;
    let (rect, _) = ui.allocate_exact_size(vec2(wide * choices.len() as f32 + 6.0, 32.0), Sense::hover());
    seg_in(ui, rect, now, choices)
}

fn seg_in<T: PartialEq + Clone>(ui: &mut Ui, rect: Rect, now: &mut T, choices: &[(T, String)]) -> bool {
    let id = ui.next_auto_id().with("seg");
    ui.skip_ahead_auto_ids(1);
    let on = ui.is_enabled();
    ui.painter().rect_filled(rect, 8.0, FIELD);
    ui.painter().rect_stroke(rect, 8.0, Stroke::new(1.0, LINE), StrokeKind::Inside);
    let inner = rect.shrink(3.0);
    // Longer words get more room.
    let widths: Vec<f32> = choices.iter().map(|(_, t)| words(t).size(12.5).medium().width(ui) + 16.0).collect();
    let spare = (inner.width() - widths.iter().sum::<f32>()) / choices.len().max(1) as f32;
    let even = inner.width() / choices.len().max(1) as f32;
    let fits = widths.iter().all(|w| *w <= even);
    let mut x = inner.left();
    let mut changed = false;
    for (i, (v, text)) in choices.iter().enumerate() {
        let w = if fits { even } else { widths[i] + spare };
        let at = Rect::from_min_size(pos2(x, inner.top()), vec2(w, inner.height()));
        x += w;
        let r = ui.interact(at, id.with(i), if on { Sense::click() } else { Sense::hover() });
        let chosen = v == now;
        if chosen {
            ui.painter().rect_filled(at.translate(vec2(0.0, 1.0)), 6.0, egui::Color32::from_black_alpha(0x40));
            ui.painter().rect_filled(at, 6.0, RAISED);
            ui.painter().rect_stroke(at, 6.0, Stroke::new(1.0, LINE), StrokeKind::Inside);
        }
        if r.has_focus() {
            super::ring(ui, at, 6.0);
        }
        let color = if chosen || r.hovered() && on { INK } else { MUTE };
        words(text).size(12.5).medium().color(if on { color } else { part(color, 50) }).one().center().paint(ui, at.shrink2(vec2(2.0, 0.0)));
        r.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, on, chosen, text));
        if r.on_hover_cursor(CursorIcon::PointingHand).clicked() && !chosen {
            *now = v.clone();
            changed = true;
        }
    }
    changed
}

/// A slider from 0 to 1. Gives the new place, and whether it was let go.
pub fn slider(ui: &mut Ui, at: f32, width: f32, step: f32) -> (Option<f32>, bool) {
    let on = ui.is_enabled();
    let (rect, r) = ui.allocate_exact_size(vec2(width, 22.0), if on { Sense::click_and_drag() } else { Sense::hover() });
    let faded = if on { 1.0 } else { 0.4 };
    let track = Rect::from_center_size(rect.center(), vec2(rect.width(), 6.0));
    let place = |t: f32| egui::lerp(rect.left() + 9.0..=rect.right() - 9.0, t.clamp(0.0, 1.0));
    let mut new = None;
    if let Some(p) = r.interact_pointer_pos().filter(|_| on && (r.dragged() || r.clicked() || r.is_pointer_button_down_on())) {
        new = Some(((p.x - rect.left() - 9.0) / (rect.width() - 18.0)).clamp(0.0, 1.0));
    }
    if r.has_focus() {
        let steps = ui.input(|i| {
            let n = |k| i.num_presses(k) as f32;
            n(egui::Key::ArrowRight) + n(egui::Key::ArrowUp) - n(egui::Key::ArrowLeft) - n(egui::Key::ArrowDown)
        });
        if steps != 0.0 {
            new = Some((at + steps * step).clamp(0.0, 1.0));
        }
    }
    let shown = new.unwrap_or(at);
    let p = ui.painter();
    p.rect_filled(track, 3.0, white(0x1a).gamma_multiply(faded));
    p.rect_filled(track.with_max_x(place(shown)), 3.0, ACCENT.gamma_multiply(faded));
    let knob = pos2(place(shown), rect.center().y);
    p.circle_filled(knob + vec2(0.0, 1.0), 9.5, egui::Color32::from_black_alpha(0x50));
    p.circle_filled(knob, 9.0, egui::Color32::WHITE.gamma_multiply(faded));
    if r.has_focus() {
        p.circle_stroke(knob, 11.0, Stroke::new(2.0, ACCENT));
    }
    let done = r.drag_stopped() || r.clicked();
    r.on_hover_cursor(CursorIcon::PointingHand);
    (new, done)
}

/// A size in whole GB. The slider goes up faster further to the right, so that
/// 5 GB and 2 TB can both be chosen; the box next to it takes an exact number.
pub fn size_slider(ui: &mut Ui, gb: &mut i64, min: i64, max: i64, name: &str) {
    let max = max.max(min);
    let clamp = |n: i64| n.clamp(min, max);
    *gb = clamp(*gb);
    field(ui, name, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            let unit = words("GB").color(MUTE).one();
            let far = (max as f64 / min as f64).ln();
            let at = if max > min { (*gb as f64 / min as f64).ln() / far } else { 0.0 };
            let (new, _) = slider(ui, at as f32, ui.available_width() - 96.0 - 24.0 - unit.width(ui).ceil(), 0.01);
            if let Some(t) = new {
                *gb = clamp((min as f64 * (far * t as f64).exp()).round() as i64);
            }
            ui.add_space(12.0);
            let id = ui.next_auto_id().with("gb");
            // What is typed counts when it is ready.
            let mut text = ui.data(|d| d.get_temp::<String>(id)).unwrap_or_else(|| gb.to_string());
            let r = input(&mut text).width(96.0).right().limit(7).show(ui);
            if r.has_focus() {
                text.retain(|c| c.is_ascii_digit());
                ui.data_mut(|d| d.insert_temp(id, text));
            } else {
                if r.lost_focus() {
                    *gb = clamp(text.parse().unwrap_or(*gb));
                }
                ui.data_mut(|d| d.remove::<String>(id));
            }
            ui.add_space(12.0);
            unit.show(ui);
        });
    });
}

/// How long a keyfile is.
pub fn key_length(ui: &mut Ui, size: &mut usize) {
    let lengths = [
        (32, t!("Short"), t!("256 bits, as strong as the AES-256 encryption of the vault itself. Takes the least room on your espvault.")),
        (64, t!("Standard"), t!("512 bits, the best choice for almost everyone. Exactly as much as VeraCrypt can use of a keyfile.")),
        (256, t!("Long"), t!("2048 bits. VeraCrypt mixes it down to 512 bits, so it is not harder to guess than Standard. It only takes more room on your espvault.")),
    ];
    field(ui, t!("Keyfile length"), |ui| {
        let choices = lengths.map(|(n, name, _)| (n, format!("{name} · {n} bytes")));
        seg(ui, size, &choices);
        ui.add_space(6.0);
        if let Some((_, _, why)) = lengths.iter().find(|(n, _, _)| n == size) {
            hint(*why).show(ui);
        }
    });
}

/// A command to copy.
pub fn command(ui: &mut Ui, text: &str) -> bool {
    let width = ui.available_width();
    let w = words(text).mono().size(11.5).color(INK);
    let g = w.galley(ui, width - 24.0 - 24.0);
    let height = (g.size().y + 16.0).max(32.0);
    super::press(ui, vec2(width, height), t!("Copy"), |ui, rect, hover| {
        ui.painter().rect_filled(rect, 8.0, if hover { HOVER } else { RAISED });
        ui.painter().rect_stroke(rect, 8.0, Stroke::new(1.0, white(0x0f)), StrokeKind::Inside);
        ui.painter().galley(pos2(rect.left() + 12.0, rect.center().y - g.size().y / 2.0), g, INK);
        icon::COPY.paint(ui, Rect::from_center_size(pos2(rect.right() - 20.0, rect.center().y), Vec2::splat(16.0)), if hover { INK } else { MUTE });
    })
}

/// A field with a button behind it.
pub fn with_button(ui: &mut Ui, text: &mut String, hint: &str, name: &str) -> bool {
    ui.horizontal(|ui| {
        let b = button(name).tall();
        let wide = b.size(ui).x;
        input(text).hint(hint).width(ui.available_width() - wide - 8.0).show(ui);
        ui.add_space(8.0);
        b.show(ui)
    })
    .inner
}

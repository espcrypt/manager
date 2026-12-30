//! Buttons.

use super::Words;
use crate::icon::Icon;
use crate::theme::*;
use egui::{Color32, CursorIcon, Rect, Response, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Look {
    Plain,
    Primary,
    Danger,
    /// At the bottom of a sheet.
    Alarm,
    /// Without a background until the pointer is on it.
    Quiet,
}

pub struct Button {
    text: String,
    icon: Option<Icon>,
    look: Look,
    height: f32,
    /// 0 is as wide as its text.
    width: f32,
    on: bool,
    spin: bool,
    tip: String,
}

pub fn button(text: impl Into<String>) -> Button {
    Button { text: text.into(), icon: None, look: Look::Plain, height: 32.0, width: 0.0, on: true, spin: false, tip: String::new() }
}

pub fn primary(text: impl Into<String>) -> Button {
    button(text).look(Look::Primary)
}

pub fn quiet(text: impl Into<String>) -> Button {
    button(text).look(Look::Quiet)
}

pub fn danger(text: impl Into<String>) -> Button {
    button(text).look(Look::Danger)
}

/// Only an icon; tip says what it does.
pub fn icon_button(icon: Icon, tip: impl Into<String>) -> Button {
    Button { icon: Some(icon), tip: tip.into(), ..quiet("") }
}

/// The square one that makes something new; tip says what.
pub fn plus(tip: impl Into<String>) -> Button {
    primary("").icon(crate::icon::PLUS).tip(tip)
}

impl Button {
    pub fn look(self, look: Look) -> Button {
        Button { look, ..self }
    }

    pub fn icon(self, icon: Icon) -> Button {
        Button { icon: Some(icon), ..self }
    }

    /// 28 high, for in a line of text.
    pub fn small(self) -> Button {
        self.height(28.0)
    }

    /// 36 high, like an input field.
    pub fn tall(self) -> Button {
        self.height(36.0)
    }

    pub fn height(self, height: f32) -> Button {
        Button { height, ..self }
    }

    pub fn width(self, width: f32) -> Button {
        Button { width, ..self }
    }

    pub fn on(self, on: bool) -> Button {
        Button { on, ..self }
    }

    /// Something is going on because of it.
    pub fn spin(self, spin: bool) -> Button {
        Button { spin, ..self }
    }

    pub fn tip(self, tip: impl Into<String>) -> Button {
        Button { tip: tip.into(), ..self }
    }

    fn colours(&self, hover: bool) -> (Color32, Color32, Color32) {
        let none = Color32::TRANSPARENT;
        match (self.look, hover) {
            (Look::Plain, false) => (RAISED, INK, white(0x0f)),
            (Look::Plain, true) => (HOVER, INK, white(0x0f)),
            (Look::Primary, false) => (ACCENT, ON_ACCENT, none),
            (Look::Primary, true) => (ACCENT_HI, ON_ACCENT, none),
            (Look::Danger, false) => (part(BAD, 15), Color32::from_rgb(0xff, 0x8a, 0x8a), part(BAD, 25)),
            (Look::Danger, true) | (Look::Alarm, false) => (BAD, Color32::WHITE, none),
            (Look::Alarm, true) => (Color32::from_rgb(0xf4, 0x76, 0x76), Color32::WHITE, none),
            (Look::Quiet, false) => (none, MUTE, none),
            (Look::Quiet, true) => (RAISED, INK, none),
        }
    }

    pub fn full(self, ui: &Ui) -> Button {
        let width = ui.available_width();
        self.width(width)
    }

    /// How wide it wants to be.
    pub fn size(&self, ui: &Ui) -> Vec2 {
        let icon = if self.icon.is_some() || self.spin { 16.0 } else { 0.0 };
        if self.text.is_empty() {
            return Vec2::splat(self.height);
        }
        let text = Words::from_button(&self.text, Color32::WHITE).width(ui);
        let wide = text.ceil() + 24.0 + if icon > 0.0 { icon + 6.0 } else { 0.0 };
        vec2(if self.width > 0.0 { self.width } else { wide }, self.height)
    }

    pub fn response(self, ui: &mut Ui) -> Response {
        let size = self.size(ui);
        let on = self.on && ui.is_enabled();
        let (rect, r) = ui.allocate_exact_size(size, if on { Sense::click() } else { Sense::hover() });
        if ui.is_rect_visible(rect) {
            self.paint(ui, rect, &r, on);
        }
        let name = if self.text.is_empty() { &self.tip } else { &self.text };
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, on, name));
        let r = if on { r.on_hover_cursor(CursorIcon::PointingHand) } else { r };
        if self.tip.is_empty() { r } else { r.on_hover_text(&self.tip) }
    }

    fn paint(&self, ui: &mut Ui, rect: Rect, r: &Response, on: bool) {
        let (back, ink, edge) = self.colours(on && r.hovered());
        let faded = if on { 1.0 } else { 0.4 };
        let fade = |c: Color32| c.gamma_multiply(faded);
        let radius = 8.0;
        let rect = if on && r.is_pointer_button_down_on() { rect.translate(vec2(0.0, 0.5)) } else { rect };
        let p = ui.painter();
        if self.look != Look::Quiet && on {
            // The light shadow below it.
            p.rect_filled(rect.translate(vec2(0.0, 1.0)), radius, Color32::from_black_alpha(0x30));
        }
        p.rect_filled(rect, radius, fade(back));
        if edge != Color32::TRANSPARENT {
            p.rect_stroke(rect, radius, Stroke::new(1.0, fade(edge)), StrokeKind::Inside);
        }
        if r.has_focus() {
            ring(ui, rect, radius);
        }
        let ink = fade(ink);
        let text = Words::from_button(&self.text, ink);
        let g = text.galley(ui, (rect.width() - 12.0).max(1.0));
        let mark = if self.icon.is_some() || self.spin { 16.0 } else { 0.0 };
        let gap = if mark > 0.0 && !self.text.is_empty() { 6.0 } else { 0.0 };
        let left = rect.center().x - (mark + gap + g.size().x) / 2.0;
        let at = Rect::from_center_size(pos2(left + mark / 2.0, rect.center().y), Vec2::splat(16.0));
        if self.spin {
            super::spin(ui, at.shrink(1.0), ink);
        } else if let Some(icon) = self.icon {
            icon.paint(ui, at, ink);
        }
        ui.painter().galley(pos2(left + mark + gap, rect.center().y - g.size().y / 2.0), g, ink);
    }

    /// Whether it was pressed.
    pub fn show(self, ui: &mut Ui) -> bool {
        self.response(ui).clicked()
    }
}

impl Words {
    fn from_button(text: &str, color: Color32) -> Words {
        super::words(text).medium().color(color).one()
    }
}

/// Around what has the keyboard.
pub fn ring(ui: &Ui, rect: Rect, radius: f32) {
    ui.painter().rect_stroke(rect.expand(1.0), radius + 1.0, Stroke::new(2.0, ACCENT), StrokeKind::Outside);
}

/// Something to press that draws itself.
pub fn press(ui: &mut Ui, size: Vec2, tip: &str, draw: impl FnOnce(&mut Ui, Rect, bool)) -> bool {
    let on = ui.is_enabled();
    let (rect, r) = ui.allocate_exact_size(size, if on { Sense::click() } else { Sense::hover() });
    draw(ui, rect, on && r.hovered());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, on, tip));
    let clicked = r.clicked();
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    if !tip.is_empty() {
        r.on_hover_text(tip);
    }
    clicked
}

/// A few words in a text that do something.
pub fn link(ui: &mut Ui, text: &str, size: f32) -> bool {
    let w = super::words(text).size(size).color(MUTE);
    let g = w.galley(ui, f32::INFINITY);
    let (rect, r) = ui.allocate_exact_size(g.size(), Sense::click());
    let color = if r.hovered() { INK } else { MUTE };
    ui.painter().galley_with_override_text_color(rect.min, g, color);
    ui.painter().hline(rect.x_range(), rect.bottom() - 1.5, Stroke::new(1.0, color));
    r.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

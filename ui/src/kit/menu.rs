//! The menu behind the three dots, and lists to choose from.

use super::words;
use crate::icon::{self, Icon};
use crate::theme::*;
use egui::{Color32, CornerRadius, CursorIcon, Frame, Popup, Rect, Response, Sense, Ui, Vec2, pos2, vec2};
use espcrypt_core::t;

pub struct Menu<'a> {
    ui: &'a mut Ui,
}

fn frame() -> Frame {
    Frame::new().fill(MENU).stroke(egui::Stroke::new(1.0, EDGE)).corner_radius(CornerRadius::same(10)).inner_margin(4).shadow(egui::Shadow {
        offset: [0, 10],
        blur: 28,
        spread: 0,
        color: Color32::from_black_alpha(0xb0),
    })
}

impl Menu<'_> {
    fn line(&mut self, icon: Icon, text: &str, ink: Color32, mark: Color32) -> bool {
        let own = (words(text).width(self.ui) + 16.0 + 10.0 + 20.0).max(182.0);
        // The first round finds the widest line, after that every line is as wide.
        let wide = if self.ui.is_sizing_pass() { own } else { own.max(self.ui.available_width()) };
        let (rect, r) = self.ui.allocate_exact_size(vec2(wide, 32.0), Sense::click());
        if r.hovered() || r.has_focus() {
            self.ui.painter().rect_filled(rect, 6.0, white(0x14));
        }
        let at = Rect::from_center_size(pos2(rect.left() + 18.0, rect.center().y), Vec2::splat(16.0));
        icon.paint(self.ui, at, mark);
        words(text).color(ink).one().paint(self.ui, Rect::from_min_max(pos2(rect.left() + 36.0, rect.top()), rect.max));
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text));
        r.on_hover_cursor(CursorIcon::PointingHand).clicked()
    }

    pub fn item(&mut self, icon: Icon, text: impl AsRef<str>) -> bool {
        self.line(icon, text.as_ref(), INK, MUTE)
    }

    pub fn danger(&mut self, icon: Icon, text: impl AsRef<str>) -> bool {
        self.line(icon, text.as_ref(), BAD, BAD)
    }
}

/// The three dots; items makes the menu while it is open.
pub fn menu(ui: &mut Ui, items: impl FnOnce(&mut Menu)) {
    let r = super::button("").icon(icon::MORE).tip(t!("More")).response(ui);
    popup(&r, items);
}

pub fn popup(r: &Response, items: impl FnOnce(&mut Menu)) {
    Popup::menu(r).frame(frame()).gap(2.0).align(egui::RectAlign::BOTTOM_END).show(|ui| {
        egui::ScrollArea::vertical().max_height(ui.ctx().content_rect().height() - 24.0).show(ui, |ui| items(&mut Menu { ui }));
    });
}

/// A list below something, as wide as that.
fn list(r: &Response, width: f32, open: Option<bool>, rows: impl FnOnce(&mut Ui)) {
    let p = Popup::menu(r).frame(frame()).gap(4.0).width(width).align(egui::RectAlign::BOTTOM_START);
    let p = match open {
        Some(open) => p.open(open).close_behavior(egui::PopupCloseBehavior::IgnoreClicks),
        None => p,
    };
    p.show(|ui| {
        ui.set_width(width - 10.0);
        egui::ScrollArea::vertical().max_height(236.0).show(ui, rows);
    });
}

fn choice(ui: &mut Ui, text: &str, chosen: bool, lit: bool) -> bool {
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
    if r.hovered() || lit || r.has_focus() {
        ui.painter().rect_filled(rect, 6.0, white(0x14));
    }
    let end = if chosen { rect.right() - 28.0 } else { rect.right() - 8.0 };
    words(text).color(INK).one().paint(ui, Rect::from_min_max(pos2(rect.left() + 10.0, rect.top()), pos2(end, rect.bottom())));
    if chosen {
        icon::CHECK.paint(ui, Rect::from_center_size(pos2(rect.right() - 16.0, rect.center().y), Vec2::splat(14.0)), ACCENT);
    }
    if lit {
        r.scroll_to_me(None);
    }
    r.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// One of a list. Gives whether another one was chosen.
pub fn select<T: PartialEq + Clone>(ui: &mut Ui, now: &mut T, choices: &[(T, String)]) -> bool {
    let on = ui.is_enabled();
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), if on { Sense::click() } else { Sense::hover() });
    super::well(ui, rect, r.hovered(), r.has_focus());
    let text = choices.iter().find(|(v, _)| v == now).map_or("", |(_, t)| t);
    let ink = if on { INK } else { part(INK, 50) };
    words(text).color(ink).one().paint(ui, Rect::from_min_max(pos2(rect.left() + 12.0, rect.top()), pos2(rect.right() - 30.0, rect.bottom())));
    icon::CHEVRON.turned(ui, Rect::from_center_size(pos2(rect.right() - 17.0, rect.center().y), Vec2::splat(14.0)), MUTE, 1);
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ComboBox, on, text));
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    let mut changed = false;
    list(&r, rect.width(), None, |ui| {
        for (v, text) in choices {
            if choice(ui, text, v == now, false) && v != now {
                *now = v.clone();
                changed = true;
            }
        }
    });
    changed
}

/// A field with a list of earlier values: choose one or type a new one.
pub fn combo(ui: &mut Ui, text: &mut String, choices: &[String], hint: &str, limit: usize) -> Response {
    #[derive(Clone, Copy, Default)]
    struct Now {
        open: bool,
        typed: bool,
        at: usize,
    }
    let id = ui.next_auto_id().with("combo");
    let mut now: Now = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let was = text.clone();
    let shown: Vec<String> = {
        let q = text.trim().to_lowercase();
        choices.iter().filter(|c| !now.typed || q.is_empty() || c.to_lowercase().contains(&q)).cloned().collect()
    };
    let open = now.open && !shown.is_empty();
    let (up, down, enter) = if open {
        ui.input_mut(|i| {
            let none = egui::Modifiers::NONE;
            (i.consume_key(none, egui::Key::ArrowUp), i.consume_key(none, egui::Key::ArrowDown), now.at > 0 && i.consume_key(none, egui::Key::Enter))
        })
    } else {
        (false, false, false)
    };
    let mut field = super::Input::new(text).hint(hint).limit(limit);
    if !choices.is_empty() {
        field = field.end(icon::CHEVRON, if open { 3 } else { 1 });
    }
    let out = field.output(ui);
    let r = out.response;
    if r.gained_focus() || r.clicked() {
        now = Now { open: true, ..Default::default() };
    }
    if out.end {
        now = Now { open: !open, ..Default::default() };
        r.request_focus();
    }
    if r.changed() || *text != was {
        now = Now { open: true, typed: true, at: 0 };
    }
    if shown.is_empty() {
        now.at = 0;
    } else {
        // 0 is nothing yet.
        if down {
            now.at = now.at % shown.len() + 1;
        }
        if up {
            now.at = if now.at <= 1 { shown.len() } else { now.at - 1 };
        }
    }
    let mut chosen = None;
    if enter {
        chosen = shown.get(now.at - 1).cloned();
    }
    let mut over = false;
    if open {
        list(&r, r.rect.width(), Some(true), |ui| {
            for (i, c) in shown.iter().enumerate() {
                if choice(ui, c, c == text, i + 1 == now.at) {
                    chosen = Some(c.clone());
                }
            }
            over = ui.rect_contains_pointer(ui.min_rect().expand(6.0));
        });
    }
    if let Some(c) = chosen {
        *text = c;
        now = Now::default();
        r.request_focus();
    } else if !r.has_focus() && !over && !r.gained_focus() && !out.end {
        now.open = false;
    }
    ui.data_mut(|d| d.insert_temp(id, now));
    r
}


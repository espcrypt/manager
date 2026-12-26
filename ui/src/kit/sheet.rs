//! The window over a page: a question or something to fill in.

use super::{Button, Look, icon_button, words};
use crate::icon;
use crate::theme::*;
use egui::{Align, Color32, Context, Frame, Id, Layout, Margin, Order, Rect, ScrollArea, Sense, Stroke, Ui, UiBuilder, vec2};
use espcrypt_core::t;

fn focus_id() -> Id {
    Id::unique("what gets the keyboard")
}

/// The first field of a sheet that opens gets the keyboard, or the one that
/// asks for it.
pub fn take_focus(ui: &Ui, asks: bool) -> bool {
    let left: u8 = ui.data(|d| d.get_temp(focus_id())).unwrap_or(0);
    let mine = left > 0 && (asks || left <= 2);
    if mine {
        ui.data_mut(|d| d.insert_temp(focus_id(), 0u8));
    }
    mine
}

fn count_id() -> Id {
    Id::unique("open sheets")
}

pub fn sheet_open(ctx: &Context) -> bool {
    let (pass, _): (u64, u8) = ctx.data(|d| d.get_temp(count_id())).unwrap_or_default();
    pass + 1 >= ctx.cumulative_pass_nr() && pass > 0
}

/// The buttons at the bottom; all as wide.
pub struct Foot<'a> {
    ui: &'a mut Ui,
    wide: f32,
    used: usize,
}

impl Foot<'_> {
    pub fn show(&mut self, b: Button) -> bool {
        self.used += 1;
        b.tall().width(self.wide).show(self.ui)
    }

    pub fn cancel(&mut self) -> bool {
        self.show(super::button(t!("Cancel")))
    }

    pub fn main(&mut self, text: &str, on: bool, busy: bool) -> bool {
        self.show(super::primary(text).on(on && !busy).spin(busy))
    }

    pub fn alarm(&mut self, text: &str, on: bool, busy: bool) -> bool {
        self.show(super::button(text).look(Look::Alarm).on(on && !busy).spin(busy))
    }
}

pub struct Shown {
    pub close: bool,
    /// Enter was pressed.
    pub enter: bool,
}

/// Draws a sheet in the middle. level says what is on top of what.
pub fn sheet(ctx: &Context, id: Id, level: usize, name: &str, closable: bool, add: impl FnOnce(&mut Ui), under: impl FnOnce(&mut Ui), foot: Option<&mut dyn FnMut(&mut Foot)>) -> Shown {
    let screen = ctx.content_rect();
    let bar = ctx.data(|d| d.get_temp::<f32>(Id::unique("bar"))).unwrap_or(BAR);
    let room = Rect::from_min_max(screen.min + vec2(0.0, bar), screen.max);
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|d| d.insert_temp(count_id(), (pass, level as u8)));

    let opened = id.with("opened");
    let time = ctx.input(|i| i.time);
    let (since, last): (f64, u64) = ctx.data(|d| d.get_temp(opened)).unwrap_or((time, 0));
    let fresh = last + 2 < pass;
    let since = if fresh { time } else { since };
    ctx.data_mut(|d| d.insert_temp(opened, (since, pass)));
    if fresh {
        ctx.data_mut(|d| d.insert_temp(focus_id(), 5u8));
    } else {
        // Two passes for a field that asks, then the first one of all.
        ctx.data_mut(|d| {
            let left = d.get_temp_mut_or_default::<u8>(focus_id());
            *left = left.saturating_sub(1);
        });
    }
    let shown = if ctx.data(|d| d.get_temp::<bool>(Id::unique("still"))).unwrap_or(false) { 1.0 } else { ((time - since) / 0.14).clamp(0.0, 1.0) as f32 };
    if shown < 1.0 {
        ctx.request_repaint();
    }

    let area = egui::Area::new(id).order(Order::Middle).fixed_pos(room.min).constrain(false).fade_in(false);
    let layer = area.layer();
    ctx.memory_mut(|m| m.set_modal_layer(layer));
    ctx.move_to_top(layer);
    let mut out = Shown { close: false, enter: false };
    area.show(ctx, |ui| {
        ui.set_clip_rect(room);
        ui.allocate_rect(room, Sense::click_and_drag());
        ui.painter().rect_filled(room, 0.0, Color32::from_black_alpha((0xa0 as f32 * shown) as u8));
        let known = id.with("height");
        let high: f32 = ui.data(|d| d.get_temp(known)).unwrap_or(200.0);
        let most = room.height() - 32.0;
        let width = 440f32.min(room.width() - 32.0);
        let top = room.center().y - high.min(most) / 2.0 + (1.0 - shown) * 10.0;
        let rect = Rect::from_min_size(egui::pos2((room.center().x - width / 2.0).round(), top.round()), vec2(width, most));
        let mut child = ui.new_child(UiBuilder::new().id_salt("sheet").max_rect(rect).layout(Layout::top_down(Align::Min)));
        child.set_opacity(shown);
        let ui = &mut child;
        let shadow = egui::Shadow { offset: [0, 16], blur: 40, spread: 0, color: Color32::from_black_alpha(0x90) };
        let frame = Frame::new().fill(SURFACE).stroke(Stroke::new(1.0, EDGE)).corner_radius(16).shadow(shadow);
        let made = frame.show(ui, |ui| {
            ui.set_width(width - 2.0);
            let (head, _) = ui.allocate_exact_size(vec2(ui.available_width(), 60.0), Sense::hover());
            words(name).size(16.0).bold().color(INK).one().paint(ui, Rect::from_min_max(head.min + vec2(20.0, 4.0), head.max - vec2(52.0, 0.0)));
            if closable {
                let at = Rect::from_center_size(egui::pos2(head.right() - 28.0, head.center().y + 2.0), vec2(32.0, 32.0));
                let mut b = ui.new_child(UiBuilder::new().id_salt("close").max_rect(at));
                out.close = icon_button(icon::X, t!("Close (Esc)")).show(&mut b);
            }
            let foot_high = if foot.is_some() { 69.0 } else { 0.0 };
            let under_id = id.with("under");
            let under_high: f32 = ui.data(|d| d.get_temp(under_id)).unwrap_or(0.0);
            ScrollArea::vertical().id_salt(id).max_height(most - 62.0 - foot_high - under_high).show(ui, |ui| {
                Frame::new().inner_margin(Margin { left: 20, right: 20, top: 2, bottom: 20 }).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 0.0;
                    add(ui);
                });
            });
            let r = ui.vertical(|ui| under(ui)).response.rect.height();
            ui.data_mut(|d| d.insert_temp(under_id, r));
            if let Some(foot) = foot {
                ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top() + 0.5, Stroke::new(1.0, LINE));
                Frame::new().inner_margin(Margin { left: 20, right: 20, top: 17, bottom: 16 }).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let many = id.with("buttons");
                        let n: usize = ui.data(|d| d.get_temp(many)).unwrap_or(2).max(1);
                        let wide = (ui.available_width() - 8.0 * (n as f32 - 1.0)) / n as f32;
                        let mut f = Foot { ui, wide, used: 0 };
                        foot(&mut f);
                        let used = f.used;
                        if used != n && used > 0 {
                            ui.data_mut(|d| d.insert_temp(many, used));
                            ui.ctx().request_discard("the buttons of a sheet");
                        }
                    });
                });
            }
        });
        let now = made.response.rect.height();
        if (now - high).abs() > 0.5 {
            ui.data_mut(|d| d.insert_temp(known, now));
            ui.ctx().request_discard("the height of a sheet");
        }
    });
    let busy = ctx.any_popup_open();
    let typing = ctx.data(|d| d.get_temp::<u64>(Id::unique("typing lines"))) == Some(pass);
    if !busy && closable && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
        out.close = true;
    }
    // A button with the keyboard is pressed by Enter itself.
    let field = ctx.memory(|m| m.focused()).is_none_or(|f| egui::TextEdit::load_state(ctx, f).is_some());
    if !busy && !typing && field && ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
        out.enter = true;
    }
    out
}

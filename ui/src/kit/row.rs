//! Lists of rows on a card.

use super::{sub, title, words};
use crate::icon::{self, Icon};
use crate::theme::*;
use egui::layers::ShapeIdx;
use egui::{Align, Color32, CornerRadius, CursorIcon, Id, Layout, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui, UiBuilder, Vec2, pos2, vec2};

/// The card with rows; a thin line is between them.
pub struct Group<'a> {
    pub ui: &'a mut Ui,
    /// What was drawn behind a row, to give the first and the last one round
    /// corners when all are known.
    lit: Vec<(ShapeIdx, Rect, Color32)>,
    rows: usize,
    /// The room at both sides.
    pad: f32,
}

/// A picture at the start of a row.
#[derive(Clone, Copy)]
pub enum Mark {
    Icon(Icon),
    Dim(Icon),
    Brand(&'static str),
    /// Something goes on with it.
    Busy,
    Done,
    /// Only a small dot of this colour.
    Dot(Color32),
}

pub struct Row {
    mark: Option<Mark>,
    title: String,
    ink: Color32,
    sub: String,
    tone: Color32,
    /// The second line may take more lines.
    explain: bool,
    value: String,
    tag: Option<(String, Color32)>,
    press: bool,
    chevron: bool,
    on: bool,
    chosen: bool,
    dim: bool,
    tick: Option<bool>,
}

impl Row {
    pub fn new(title: impl Into<String>) -> Row {
        Row {
            mark: None,
            title: title.into(),
            ink: INK,
            sub: String::new(),
            tone: MUTE,
            explain: false,
            value: String::new(),
            tag: None,
            press: false,
            chevron: true,
            on: true,
            chosen: false,
            dim: false,
            tick: None,
        }
    }

    pub fn icon(self, icon: Icon) -> Row {
        self.mark(Mark::Icon(icon))
    }

    pub fn mark(self, mark: Mark) -> Row {
        Row { mark: Some(mark), ..self }
    }

    pub fn sub(self, sub: impl Into<String>) -> Row {
        Row { sub: sub.into(), ..self }
    }

    pub fn explain(self, sub: impl Into<String>) -> Row {
        Row { sub: sub.into(), explain: true, ..self }
    }

    pub fn tone(self, tone: Color32) -> Row {
        Row { tone, ..self }
    }

    pub fn ink(self, ink: Color32) -> Row {
        Row { ink, ..self }
    }

    pub fn value(self, value: impl Into<String>) -> Row {
        Row { value: value.into(), ..self }
    }

    /// A small word behind the title.
    pub fn tag(self, text: impl Into<String>, color: Color32) -> Row {
        Row { tag: Some((text.into(), color)), ..self }
    }

    /// The row can be pressed and leads somewhere.
    pub fn press(self, press: bool) -> Row {
        Row { press, ..self }
    }

    /// Without the arrow at the end.
    pub fn plain(self) -> Row {
        Row { chevron: false, ..self }
    }

    pub fn on(self, on: bool) -> Row {
        Row { on, ..self }
    }

    pub fn chosen(self, chosen: bool) -> Row {
        Row { chosen, ..self }
    }

    /// A box at the start that is on or off.
    pub fn tick(self, on: bool) -> Row {
        Row { tick: Some(on), ..self }
    }

    /// Lighter, for what is not there now.
    pub fn dim(self, dim: bool) -> Row {
        Row { dim, ..self }
    }
}

pub fn group<R>(ui: &mut Ui, add: impl FnOnce(&mut Group) -> R) -> R {
    group_on(ui, SURFACE, 14.0, add)
}

/// Rows without a card of their own, inside another card.
pub fn group_bare<R>(ui: &mut Ui, add: impl FnOnce(&mut Group) -> R) -> R {
    group_on(ui, Color32::TRANSPARENT, 14.0, add)
}

pub(super) fn group_bare_at<R>(ui: &mut Ui, pad: f32, add: impl FnOnce(&mut Group) -> R) -> R {
    group_on(ui, Color32::TRANSPARENT, pad, add)
}

fn group_on<R>(ui: &mut Ui, back: Color32, pad: f32, add: impl FnOnce(&mut Group) -> R) -> R {
    let shade = ui.painter().add(Shape::Noop);
    let card = ui.painter().add(Shape::Noop);
    let out = ui.vertical(|ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut g = Group { ui, lit: Vec::new(), rows: 0, pad };
        let r = add(&mut g);
        (r, std::mem::take(&mut g.lit), g.rows)
    });
    let rect = out.response.rect;
    let (r, lit, rows) = out.inner;
    let p = ui.painter();
    if rows > 0 && back != Color32::TRANSPARENT {
        p.set(shade, egui::epaint::RectShape::filled(rect.translate(vec2(0.0, 1.0)), 12.0, Color32::from_black_alpha(0x38)));
        p.set(card, egui::epaint::RectShape::new(rect, 12.0, back, Stroke::new(1.0, LINE), StrokeKind::Inside));
    }
    for (at, lit, color) in lit {
        let round = |edge: bool| if edge && back != Color32::TRANSPARENT { 12 } else { 0 };
        let (top, bottom) = (round(lit.top() <= rect.top() + 1.0), round(lit.bottom() >= rect.bottom() - 1.0));
        p.set(at, egui::epaint::RectShape::filled(lit, CornerRadius { nw: top, ne: top, sw: bottom, se: bottom }, color));
    }
    r
}

impl Group<'_> {
    fn between(&mut self) -> f32 {
        let at = self.ui.cursor().min;
        if self.rows > 0 {
            let x = at.x..=at.x + self.ui.available_width();
            self.ui.painter().hline(x, at.y + 0.5, Stroke::new(1.0, LINE));
            self.ui.add_space(1.0);
        }
        self.rows += 1;
        at.y
    }

    /// A row that draws itself, with the usual space around it.
    pub fn item<R>(&mut self, add: impl FnOnce(&mut Ui) -> R) -> R {
        self.between();
        egui::Frame::new().inner_margin(egui::Margin::symmetric(self.pad as i8, 10)).show(self.ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
    }

    /// right adds what is at the end, from right to left.
    pub fn row(&mut self, row: Row, right: impl FnOnce(&mut Ui)) -> Response {
        self.between();
        let pad = self.pad;
        let ui = &mut *self.ui;
        let id = ui.next_auto_id().with("row");
        let known: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(52.0);
        let width = ui.available_width();
        let on = row.on && ui.is_enabled();
        let rect = Rect::from_min_size(ui.cursor().min, vec2(width, known));
        let r = ui.interact(rect, id, if row.press && on { Sense::click() } else { Sense::hover() });
        // Long lists only draw what is on the screen.
        if ui.data(|d| d.get_temp::<f32>(id)).is_some() && !ui.is_rect_visible(rect) {
            ui.allocate_rect(rect, Sense::hover());
            return r;
        }
        let back = ui.painter().add(Shape::Noop);

        let faded = if row.on { 1.0 } else { 0.4 };
        let fade = |c: Color32| c.gamma_multiply(faded);
        let mut left = rect.left() + pad;
        let mut end = rect.right() - pad;
        if let Some(on) = row.tick {
            super::field::tick(ui, Rect::from_center_size(pos2(left + 8.5, rect.center().y), Vec2::splat(17.0)), on, r.hovered(), false);
            left += 29.0;
        }
        if let Some(mark) = row.mark {
            let wide = if matches!(mark, Mark::Dot(_)) { 8.0 } else { 32.0 };
            let at = Rect::from_center_size(pos2(left + wide / 2.0, rect.center().y), Vec2::splat(wide));
            let inside = Rect::from_center_size(at.center(), Vec2::splat(16.0));
            let (back, ink) = match mark {
                Mark::Icon(_) if !row.dim => (part(ACCENT, 12), ACCENT),
                _ => (RAISED, MUTE),
            };
            if wide > 8.0 {
                ui.painter().rect_filled(at, 8.0, fade(back));
            }
            match mark {
                Mark::Icon(i) | Mark::Dim(i) => i.paint(ui, inside, fade(ink)),
                Mark::Brand(b) => icon::brand(ui, b, inside),
                Mark::Busy => super::spin(ui, inside.shrink(1.0), MUTE),
                Mark::Done => icon::CHECK.paint(ui, inside, ACCENT),
                Mark::Dot(c) => {
                    ui.painter().circle_filled(at.center(), 4.0, fade(c));
                }
            }
            left += wide + 12.0;
        }
        if row.press && row.chevron {
            icon::CHEVRON.paint(ui, Rect::from_center_size(pos2(end - 8.0, rect.center().y), Vec2::splat(16.0)), fade(FAINT));
            end -= 28.0;
        }
        let space = Rect::from_min_max(pos2(left, rect.top()), pos2(end, rect.bottom()));
        let builder = UiBuilder::new().id_salt(id.with("right")).max_rect(space).layout(Layout::right_to_left(Align::Center));
        let mut child = ui.new_child(builder);
        child.spacing_mut().item_spacing.x = 8.0;
        if !row.on {
            child.disable();
        }
        right(&mut child);
        let used = end - child.min_rect().left().min(end);
        if used > 0.5 {
            end -= used + 12.0;
        }
        if !row.value.is_empty() {
            let w = words(&row.value).size(12.5).color(fade(MUTE)).one();
            let wide = w.width(ui).ceil().min((end - left) * 0.6);
            w.paint(ui, Rect::from_min_max(pos2(end - wide, rect.top()), pos2(end + 1.0, rect.bottom())));
            end -= wide + 12.0;
        }

        let room = (end - left).max(10.0);
        let first = title(&row.title).color(fade(if row.dim { MUTE } else { row.ink }));
        let tag = row.tag.as_ref().map(|(t, c)| words(t).size(11.5).medium().color(fade(*c)).one());
        let beside = tag.as_ref().map_or(0.0, |t| t.width(ui).ceil() + 8.0);
        let a = first.galley(ui, (room - beside).max(20.0));
        let second = if row.explain { sub(&row.sub).lines(0).apart(1.4) } else { sub(&row.sub) };
        let b = (!row.sub.is_empty()).then(|| second.color(fade(row.tone)).galley(ui, room));
        let text = a.size().y + b.as_ref().map_or(0.0, |b| b.size().y);
        let height = (text + 16.0).max(52.0).max(if row.explain { text + 18.0 } else { 0.0 }).round();
        let mut y = rect.center().y - text / 2.0;
        let cut = a.elided || b.as_ref().is_some_and(|b| b.elided);
        ui.painter().galley(pos2(left, y), a.clone(), INK);
        if let Some(t) = tag {
            t.paint(ui, Rect::from_min_size(pos2(left + a.size().x + 8.0, y), vec2(beside, a.size().y)));
        }
        y += a.size().y;
        if let Some(b) = b {
            ui.painter().galley(pos2(left, y), b, MUTE);
        }

        ui.allocate_rect(rect.with_max_y(rect.top() + height), Sense::hover());
        if height != known {
            ui.data_mut(|d| d.insert_temp(id, height));
            ui.ctx().request_discard("the height of a row");
        }
        let rect = rect.with_max_y(rect.top() + height);
        if row.chosen {
            self.lit.push((back, rect, part(ACCENT, 10)));
        } else if row.press && on && (r.hovered() || r.has_focus()) {
            self.lit.push((back, rect, white(0x08)));
        }
        if r.has_focus() {
            super::ring(self.ui, rect.shrink(2.0), 8.0);
        }
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, on, format!("{} {}", row.title, row.sub)));
        if row.press && on {
            return r.on_hover_cursor(CursorIcon::PointingHand);
        }
        // What does not fit can still be read.
        if cut {
            let all = [row.title, row.sub].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
            return r.on_hover_text(all);
        }
        r
    }

    /// A line over the whole width that draws itself and can be pressed.
    pub fn bar(&mut self, high: f32, draw: impl FnOnce(&mut Ui, Rect)) -> bool {
        self.between();
        let (rect, r) = self.ui.allocate_exact_size(vec2(self.ui.available_width(), high), Sense::click());
        let back = self.ui.painter().add(Shape::Noop);
        self.lit.push((back, rect, white(if r.hovered() || r.has_focus() { 0x0d } else { 0x05 })));
        draw(self.ui, rect.shrink2(vec2(self.pad, 0.0)));
        r.on_hover_cursor(CursorIcon::PointingHand).clicked()
    }

    /// Something that belongs to the row above it.
    pub fn under<R>(&mut self, left: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
        let pad = self.pad as i8;
        egui::Frame::new().inner_margin(egui::Margin { left: pad + left as i8, right: pad, top: 0, bottom: 10 }).show(self.ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
    }

    /// Only text, or a row that leads somewhere.
    pub fn line(&mut self, row: Row) -> bool {
        self.row(row, |_| {}).clicked()
    }

    pub fn id(&self) -> Id {
        self.ui.scope_id()
    }
}

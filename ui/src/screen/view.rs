//! Draws the picture of a machine, and gives it the mouse.

use super::{Part, Picture, Vnc};
use egui::{Color32, ColorImage, CursorIcon, Event, MouseWheelUnit, PointerButton, Pos2, Rect, TextureHandle, TextureOptions, Ui, Vec2, pos2, vec2};
use std::time::{Duration, Instant};

const WHOLE: Rect = Rect { min: Pos2::ZERO, max: Pos2::new(1.0, 1.0) };

#[derive(Default)]
pub struct View {
    picture: Option<TextureHandle>,
    cursor: Option<(TextureHandle, Vec2)>,
    size: [usize; 2],
    buttons: u8,
    wheel: Vec2,
    /// The size that was asked for last, and when it changed.
    fitted: [u16; 2],
    wanted: ([u16; 2], Option<Instant>),
}

impl View {
    pub fn size(&self) -> [usize; 2] {
        self.size
    }

    /// Takes over what is new.
    fn load(&mut self, ui: &Ui, from: &Picture) {
        let (size, source, part, whole, cursor) = {
            let mut n = from.now.lock();
            let whole = std::mem::take(&mut n.whole);
            (n.size, n.source.clone(), n.new.take(), whole, n.cursor.take())
        };
        if let Some(c) = cursor {
            let hot = vec2(c.hot[0] as f32, c.hot[1] as f32);
            self.cursor = Some((ui.ctx().load_texture("mouse", c.image, TextureOptions::LINEAR), hot));
        }
        let Some(source) = source.filter(|_| size[0] > 0 && size[1] > 0) else { return };
        let options = TextureOptions::LINEAR;
        let read = |p: Part| ColorImage::new([p.w, p.h], source.read(p));
        match &mut self.picture {
            Some(t) if !whole && size == self.size => {
                if let Some(p) = part {
                    t.set_partial([p.x, p.y], read(p), options);
                }
            }
            Some(t) => t.set(read(Part::all(size)), options),
            t => *t = Some(ui.ctx().load_texture("machine", read(Part::all(size)), options)),
        }
        self.size = size;
    }

    /// Where the picture goes, on whole points of the screen.
    fn place(&self, room: Rect, ppp: f32) -> Rect {
        let (all, size) = (room.size() * ppp, vec2(self.size[0] as f32, self.size[1] as f32));
        let same = (all - size).abs().max_elem() < 1.0;
        let scale = if same { 1.0 } else { (all.x / size.x).min(all.y / size.y) };
        let min = if same { room.min } else { room.center() - size * scale / ppp / 2.0 };
        let round = |v: f32| (v * ppp).round() / ppp;
        Rect::from_min_size(pos2(round(min.x), round(min.y)), size * scale / ppp)
    }

    /// free: the mouse is for the machine, not for something over it.
    pub fn show(&mut self, ui: &mut Ui, room: Rect, from: &Picture, vnc: &Vnc, free: bool) {
        self.load(ui, from);
        ui.painter().rect_filled(room, 0.0, Color32::BLACK);
        let Some(t) = &self.picture else { return };
        let at = self.place(room, ui.ctx().pixels_per_point());
        ui.painter().image(t.id(), at, WHOLE, Color32::WHITE);
        self.mouse(ui, room, at, vnc, free);
    }

    fn mouse(&mut self, ui: &Ui, room: Rect, at: Rect, vnc: &Vnc, free: bool) {
        let scale = vec2(self.size[0] as f32, self.size[1] as f32) / at.size();
        let spot = |p: Pos2| {
            let v = (p - at.min) * scale;
            (v.x.clamp(0.0, self.size[0] as f32 - 1.0) as u16, v.y.clamp(0.0, self.size[1] as f32 - 1.0) as u16)
        };
        let events = ui.input(|i| i.events.clone());
        let mut last = None;
        for e in events {
            match e {
                // A press that began in the picture goes on outside it.
                Event::PointerMoved(p) if self.buttons != 0 || free && room.contains(p) => last = Some(spot(p)),
                Event::PointerButton { pos, button, pressed, .. } => {
                    let bit = match button {
                        PointerButton::Primary => 1,
                        PointerButton::Middle => 2,
                        PointerButton::Secondary => 4,
                        _ => continue,
                    };
                    if pressed && !(free && room.contains(pos)) || !pressed && self.buttons & bit == 0 {
                        continue;
                    }
                    self.buttons = if pressed { self.buttons | bit } else { self.buttons & !bit };
                    let (x, y) = spot(pos);
                    vnc.pointer(self.buttons, x, y);
                    last = None;
                }
                Event::MouseWheel { unit, delta, .. } if free => {
                    let step = if unit == MouseWheelUnit::Point { 50.0 } else { 1.0 };
                    self.wheel += delta / step;
                    let Some((x, y)) = ui.input(|i| i.pointer.latest_pos()).filter(|p| room.contains(*p)).map(spot) else { continue };
                    for (value, more, less) in [(&mut self.wheel.y, 8, 16), (&mut self.wheel.x, 32, 64)] {
                        // A touchpad that goes fast must not fill the line.
                        for _ in 0..value.abs().min(10.0) as u32 {
                            let bit = if *value > 0.0 { more } else { less };
                            vnc.pointer(self.buttons | bit, x, y);
                            vnc.pointer(self.buttons, x, y);
                        }
                        *value = value.fract();
                    }
                }
                Event::WindowFocused(false) if self.buttons != 0 => {
                    self.buttons = 0;
                    let (x, y) = ui.input(|i| i.pointer.latest_pos()).map_or((0, 0), spot);
                    vnc.pointer(0, x, y);
                }
                _ => {}
            }
        }
        if let Some((x, y)) = last {
            vnc.pointer(self.buttons, x, y);
        }
        let over = ui.input(|i| i.pointer.latest_pos()).filter(|p| free && at.contains(*p));
        if let (Some(p), Some((t, hot))) = (over, &self.cursor) {
            ui.ctx().set_cursor_icon(CursorIcon::None);
            ui.painter().with_clip_rect(at).image(t.id(), Rect::from_min_size(p - *hot / scale, t.resolution_vec2() / scale), WHOLE, Color32::WHITE);
        }
    }

    /// Asks for a picture as large as the room, but not at every step while the
    /// window is pulled larger. fit gives whether the machine could be asked.
    pub fn fit(&mut self, ui: &Ui, room: Rect, fit: impl FnOnce(u16, u16) -> bool) {
        const REST: Duration = Duration::from_millis(120);
        let size = room.size() * ui.ctx().pixels_per_point();
        let size = [size.x.round() as u16, size.y.round() as u16];
        if size != self.wanted.0 {
            self.wanted = (size, Some(Instant::now()));
        }
        if size == self.fitted || size.contains(&0) {
            return;
        }
        match self.wanted.1.map(|t| t.elapsed()) {
            Some(t) if t < REST => ui.ctx().request_repaint_after(REST - t),
            _ => {
                if fit(size[0], size[1]) {
                    self.fitted = size;
                }
            }
        }
    }

    /// Asks again, because somebody else does it now.
    pub fn refit(&mut self) {
        self.fitted = [0, 0];
    }
}

//! The screen of a machine, over the pages.

use crate::browser::Machine;
use egui::{Align, Color32, Id, Layout, Order, Rect, UiBuilder, pos2, vec2};
use espcrypt_core::t;
use espcrypt_ui::kit::{big_mark, button, hint, primary, spinner, words};
use espcrypt_ui::screen::{Picture, View, Vnc, keys};
use espcrypt_ui::{icon, theme};
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HIGH: f32 = 44.0;

enum Link {
    Connecting,
    On,
    Stopped,
}

type Got = Arc<Mutex<Option<anyhow::Result<Vnc>>>>;

/// What the page has to do.
#[derive(PartialEq)]
pub enum Want {
    Full(bool),
    Clipboard,
    Close,
}

pub struct Screen {
    about: Machine,
    picture: Arc<Picture>,
    got: Got,
    link: Link,
    vnc: Option<Vnc>,
    view: View,
    held: BTreeSet<u16>,
    tries: u32,
    again: Option<Instant>,
    note: Option<(&'static str, Instant)>,
    /// The bar in full screen, and what it will be when.
    bar: bool,
    aim: Option<(bool, Instant)>,
    full: bool,
    pub wants: Vec<Want>,
}

impl Screen {
    pub fn new(about: Machine, wake: impl Fn() + Send + Sync + 'static) -> Screen {
        let me = Screen {
            about,
            picture: Picture::new(wake),
            got: Got::default(),
            link: Link::Connecting,
            vnc: None,
            view: View::default(),
            held: BTreeSet::new(),
            tries: 0,
            again: None,
            note: None,
            bar: true,
            aim: None,
            full: false,
            wants: Vec::new(),
        };
        me.connect();
        me
    }

    fn connect(&self) {
        let (path, picture, got) = (self.about.path.clone(), self.picture.clone(), self.got.clone());
        std::thread::spawn(move || {
            let r = Vnc::open(path.as_ref(), picture.clone());
            *got.lock() = Some(r);
            picture.wake();
        });
    }

    fn follow(&mut self, ctx: &egui::Context) {
        let got = self.got.lock().take();
        match got {
            Some(Ok(v)) => {
                (self.link, self.vnc, self.tries) = (Link::On, Some(v), 0);
                self.view.refit();
            }
            Some(Err(_)) => self.lost(),
            None => {}
        }
        if self.vnc.as_ref().is_some_and(Vnc::gone) {
            self.lost();
        }
        match self.again {
            Some(t) if Instant::now() >= t => {
                self.again = None;
                self.connect();
            }
            Some(t) => ctx.request_repaint_after(t - Instant::now()),
            None => {}
        }
    }

    fn lost(&mut self) {
        self.vnc = None;
        self.held.clear();
        self.tries += 1;
        if self.tries <= 3 {
            self.link = Link::Connecting;
            self.again = Some(Instant::now() + Duration::from_millis(700));
        } else {
            self.link = Link::Stopped;
        }
    }

    pub fn key(&mut self, code: &str, key: &str, down: bool) {
        let (Some(vnc), Some(scan)) = (&self.vnc, keys::scan(code)) else { return };
        if down {
            let any = |l: [&str; 2]| l.iter().filter_map(|c| keys::scan(c)).any(|c| self.held.contains(&c));
            if code == "Enter" && any(["ControlLeft", "ControlRight"]) && any(["AltLeft", "AltRight"]) {
                self.wants.push(Want::Full(!self.full));
                return;
            }
            self.held.insert(scan);
        } else if !self.held.remove(&scan) {
            // It went down before the machine had the keys.
            return;
        }
        let typed = match key.as_bytes() {
            _ if code.starts_with("Numpad") => keys::numpad(key),
            // QEMU sees at the letters whether Caps Lock is on.
            [c] if c.is_ascii_alphabetic() => u32::from(*c),
            _ => 0,
        };
        vnc.key(scan, typed, down);
    }

    /// Lifts every key: the machine would keep them down.
    pub fn release(&mut self) {
        let held = std::mem::take(&mut self.held);
        if let Some(vnc) = &self.vnc {
            held.into_iter().for_each(|k| vnc.key(k, 0, false));
        }
    }

    pub fn type_text(&mut self, text: &str) {
        let note = match &self.vnc {
            _ if text.is_empty() => t!("There is no text on your clipboard"),
            _ if text.chars().count() > 2000 => t!("That is too much text to type; 2000 characters at most"),
            Some(v) if !v.type_text(text) => t!("This text has characters that are not on a US keyboard, so nothing was typed"),
            _ => return,
        };
        self.note = Some((note, Instant::now() + Duration::from_secs(4)));
    }

    pub fn show(&mut self, ui: &mut egui::Ui, full: bool) {
        let ctx = ui.ctx().clone();
        self.follow(&ctx);
        let all = ui.max_rect();
        let float = self.float(&ctx, all, full);
        self.full = full;
        let room = if full { all } else { all.with_min_y(all.top() + HIGH) };
        let bar = if full { float } else { all.with_max_y(all.top() + HIGH) };
        let shown = !full || self.bar;
        ui.painter().rect_filled(all, 0.0, Color32::BLACK);
        if let Some(v) = &self.vnc {
            let over = shown && ctx.input(|i| i.pointer.latest_pos()).is_some_and(|p| bar.contains(p));
            self.view.show(ui, room, &self.picture, v, !over);
            self.view.fit(ui, room, |w, h| v.fit(w, h));
        }
        if !matches!(self.link, Link::On) {
            self.stopped(ui, room);
        }
        if shown {
            self.title(&ctx, bar, full);
        }
    }

    fn title(&mut self, ctx: &egui::Context, rect: Rect, full: bool) {
        self.note = self.note.filter(|n| n.1 > Instant::now());
        if let Some((_, t)) = self.note {
            ctx.request_repaint_after(t - Instant::now());
        }
        let on = matches!(self.link, Link::On);
        let text = match (self.note, &self.link) {
            (Some((n, _)), _) => n,
            (_, Link::On) if full => t!("This bar: mouse to the top. Leave: Ctrl+Alt+Enter"),
            (_, Link::On) => "",
            (_, Link::Connecting) => t!("Connecting…"),
            (_, Link::Stopped) => t!("Not running"),
        };
        egui::Area::new(Id::unique("machine bar")).order(Order::Foreground).fixed_pos(rect.min).constrain(false).fade_in(false).show(ctx, |ui| {
            ui.allocate_rect(rect, egui::Sense::click());
            let edge = egui::Stroke::new(1.0, if full { theme::EDGE } else { theme::LINE });
            ui.painter().rect(rect, if full { 10.0 } else { 0.0 }, theme::RAIL, edge, egui::StrokeKind::Inside);
            let mut c = ui.new_child(UiBuilder::new().id_salt("name").max_rect(rect.shrink2(vec2(14.0, 0.0))).layout(Layout::left_to_right(Align::Center)));
            c.spacing_mut().item_spacing.x = 8.0;
            icon::VM.show(&mut c, 16.0, theme::ACCENT);
            let left = Rect::from_min_max(pos2(c.cursor().left(), rect.top()), rect.max - vec2(10.0, 0.0));
            let mut c = ui.new_child(UiBuilder::new().id_salt("buttons").max_rect(left).layout(Layout::right_to_left(Align::Center)));
            c.spacing_mut().item_spacing.x = 8.0;
            if button(t!("Close window")).small().show(&mut c) {
                self.wants.push(Want::Close);
            }
            if button(if full { t!("Leave full screen") } else { t!("Full screen") }).small().show(&mut c) {
                self.wants.push(Want::Full(!full));
            }
            if button("Ctrl+Alt+Del").small().on(on).tip(t!("Send Ctrl+Alt+Del to the machine")).show(&mut c)
                && let Some(v) = &self.vnc
            {
                v.ctrl_alt_del();
            }
            if button(t!("Type clipboard")).small().on(on).tip(t!("Type the text on your clipboard into the machine (US keyboard)")).show(&mut c) {
                self.wants.push(Want::Clipboard);
            }
            let left = left.with_max_x(c.min_rect().left() - 12.0);
            let title = words(&self.about.name).bold().color(theme::INK).one();
            let wide = title.width(ui).ceil().min(left.width() * if text.is_empty() { 1.0 } else { 0.5 });
            title.paint(ui, left.with_max_x(left.left() + wide + 1.0));
            hint(text).one().paint(ui, left.with_min_x(left.left() + wide + 12.0));
        });
    }

    /// In full screen the bar goes away. It comes back when the mouse rests
    /// against the top, in the middle: the corners belong to the machine.
    fn float(&mut self, ctx: &egui::Context, all: Rect, full: bool) -> Rect {
        let wide = (all.width() - 32.0).min(860.0);
        let rect = Rect::from_min_size(pos2(all.center().x - wide / 2.0, all.top() + 8.0), vec2(wide, HIGH));
        let now = Instant::now();
        if !full || !matches!(self.link, Link::On) {
            (self.bar, self.aim) = (true, None);
            return rect;
        }
        if !self.full {
            self.aim = Some((false, now + Duration::from_millis(3500)));
        }
        let (at, moved, down) = ctx.input(|i| (i.pointer.latest_pos(), i.pointer.is_moving(), i.pointer.any_down()));
        if let Some(p) = at.filter(|_| moved) {
            let middle = (p.x - all.center().x).abs() < all.width() / 4.0;
            let (show, wait) = match self.bar {
                true if middle && p.y < rect.bottom() + 24.0 => (true, 0),
                true => (false, 600),
                false if middle && p.y <= all.top() + 1.0 && !down => (true, 250),
                false => (false, 0),
            };
            if self.aim.is_none_or(|a| a.0 != show) {
                self.aim = Some((show, now + Duration::from_millis(wait)));
            }
        }
        if let Some((show, when)) = self.aim {
            if now >= when {
                self.bar = show;
            } else {
                ctx.request_repaint_after(when - now);
            }
        }
        rect
    }

    fn stopped(&mut self, ui: &mut egui::Ui, room: Rect) {
        ui.painter().rect_filled(room, 0.0, Color32::from_black_alpha(0xcc));
        let at = Rect::from_center_size(room.center(), vec2(420.0, 170.0));
        egui::Area::new(Id::unique("state")).order(Order::Foreground).fixed_pos(at.min).constrain(false).show(ui.ctx(), |ui| {
            ui.set_max_size(at.size());
            ui.vertical_centered(|ui| {
                if matches!(self.link, Link::Connecting) {
                    ui.add_space(60.0);
                    spinner(ui, 18.0, theme::ACCENT);
                    ui.add_space(10.0);
                    words(t!("Connecting to the screen…")).color(theme::MUTE).show(ui);
                    return;
                }
                big_mark(ui, icon::VM, 40.0);
                ui.add_space(10.0);
                words(t!("{0} is not running here any more", self.about.name)).bold().color(theme::INK).center().show(ui);
                ui.add_space(4.0);
                hint(t!("Start it in espcrypt and choose Connect.")).center().show(ui);
                ui.add_space(14.0);
                let (first, second) = (button(t!("Try again")), primary(t!("Close window")));
                let wide = first.size(ui).x + second.size(ui).x + 8.0;
                ui.allocate_ui(vec2(wide, 36.0), |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if first.show(ui) {
                            (self.tries, self.link) = (0, Link::Connecting);
                            self.connect();
                        }
                        if second.show(ui) {
                            self.wants.push(Want::Close);
                        }
                    });
                });
            });
        });
    }
}

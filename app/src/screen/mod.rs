//! The screen of a machine has a window of its own, in a process of its own: it
//! stays when espcrypt stops, for as long as the machine runs.

mod keyboard;
#[cfg(windows)]
mod dbus;
#[cfg(windows)]
mod direct;
#[cfg(windows)]
mod grab;

use anyhow::{Context, Result};
use eframe::UserEvent;
use eframe::egui::{self, Align, Id, Layout, Order, Rect, UiBuilder, ViewportCommand, pos2, vec2};
use espcrypt_core::machine::picture_of;
use espcrypt_core::{i18n, t};
use espcrypt_ui::frame::title_bar;
use espcrypt_ui::kit::{big_mark, button, hint, primary, spinner, words};
use espcrypt_ui::screen::{Picture, View, Vnc};
use espcrypt_ui::{icon, theme};
use keyboard::{Keys, Listener};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

pub const ARG: &str = "--espcrypt-screen";

#[derive(Serialize, Deserialize)]
struct Job {
    name: String,
    path: String,
    /// Where QEMU gives the picture straight from its memory, when it can.
    picture: Option<PathBuf>,
    language: String,
}

/// The windows that are open.
#[derive(Default)]
pub struct Windows(Arc<Mutex<HashMap<String, (String, ChildStdin)>>>);

impl Windows {
    /// Opens the window of a machine, or brings it to the front.
    pub fn show(&self, id: &str, name: &str, path: &str) -> Result<()> {
        let mut all = self.0.lock();
        if let Some((p, to)) = all.get_mut(id) {
            #[cfg(windows)]
            crate::win::let_others_show();
            if p == path && to.write_all(b"show\n").is_ok() {
                return Ok(());
            }
        }
        let failed = "the window could not be opened";
        let mut child = Command::new(std::env::current_exe()?).arg(ARG).stdin(Stdio::piped()).spawn().context(failed)?;
        let mut to = child.stdin.take().context(failed)?;
        let job = Job { name: name.into(), path: path.into(), picture: picture_of(path), language: i18n::language().into() };
        let mut line = serde_json::to_vec(&job)?;
        line.push(b'\n');
        to.write_all(&line).context(failed)?;
        all.insert(id.into(), (path.into(), to));
        let (all, id, path) = (self.0.clone(), id.to_string(), path.to_string());
        std::thread::spawn(move || {
            let _ = child.wait();
            let mut all = all.lock();
            if all.get(&id).is_some_and(|w| w.0 == path) {
                all.remove(&id);
            }
        });
        Ok(())
    }
}

#[derive(Default)]
enum Link {
    #[default]
    Connecting,
    On,
    Stopped,
}

/// What the thread that connects brings.
#[derive(Default)]
struct Got {
    done: Option<Result<Arc<Vnc>>>,
    #[cfg(windows)]
    direct: Option<direct::Direct>,
}

struct Window {
    job: Arc<Job>,
    picture: Arc<Picture>,
    got: Arc<Mutex<Got>>,
    keys: Arc<Keys>,
    handle: Arc<AtomicIsize>,
    link: Link,
    vnc: Option<Arc<Vnc>>,
    #[cfg(windows)]
    direct: Option<direct::Direct>,
    #[cfg(windows)]
    grab: Option<grab::Grab>,
    view: View,
    tries: u32,
    /// When to connect again.
    again: Option<Instant>,
    note: Option<(&'static str, Instant)>,
    clipboard: Option<arboard::Clipboard>,
    /// The bar in full screen, and what it will be when.
    bar: bool,
    aim: Option<(bool, Instant)>,
    was_full: bool,
}

/// The window. Gives the code that the process ends with.
pub fn run() -> i32 {
    let mut line = String::new();
    let mut from = std::io::stdin().lock();
    let job = from.read_line(&mut line).ok().and_then(|_| serde_json::from_str::<Job>(&line).ok());
    drop(from);
    let Some(job) = job.map(Arc::new) else { return 1 };
    i18n::choose(&job.language);
    i32::from(open(job).is_err())
}

fn open(job: Arc<Job>) -> Result<()> {
    let viewport = egui::ViewportBuilder::default()
        .with_title(&job.name)
        .with_app_id("espcrypt")
        .with_icon(crate::window::icon())
        .with_inner_size([1100.0, 760.0])
        .with_min_inner_size([620.0, 360.0]);
    let options = eframe::NativeOptions { viewport: crate::window::bare(viewport), centered: true, ..Default::default() };
    let l = winit::event_loop::EventLoop::<UserEvent>::with_user_event().build()?;
    let (keys, handle) = (Arc::<Keys>::default(), Arc::<AtomicIsize>::default());
    let (k, h) = (keys.clone(), handle.clone());
    let made = eframe::create_native("espcrypt", options, Box::new(move |c| {
        theme::apply(&c.egui_ctx);
        #[cfg(windows)]
        h.store(crate::win::dress(c), SeqCst);
        listen(c.egui_ctx.clone(), h.clone());
        Ok(Box::new(Window::new(job, k, h, &c.egui_ctx)))
    }), &l);
    Ok(l.run_app(&mut Listener { inner: made, keys })?)
}

/// The app may stop; the window stays for as long as the machine runs.
fn listen(ctx: egui::Context, handle: Arc<AtomicIsize>) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            if line.is_ok_and(|l| l == "show") {
                #[cfg(windows)]
                crate::win::to_front(handle.load(SeqCst));
                #[cfg(not(windows))]
                {
                    let _ = &handle;
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                ctx.request_repaint();
            }
        }
    });
}

impl Window {
    fn new(job: Arc<Job>, keys: Arc<Keys>, handle: Arc<AtomicIsize>, ctx: &egui::Context) -> Window {
        let wake = ctx.clone();
        let me = Window {
            job,
            picture: Picture::new(move || wake.request_repaint()),
            got: Arc::default(),
            keys,
            handle,
            link: Link::Connecting,
            vnc: None,
            #[cfg(windows)]
            direct: None,
            #[cfg(windows)]
            grab: None,
            view: View::default(),
            tries: 0,
            again: None,
            note: None,
            clipboard: None,
            bar: true,
            aim: None,
            was_full: false,
        };
        me.connect();
        me
    }

    fn connect(&self) {
        let (job, picture, got) = (self.job.clone(), self.picture.clone(), self.got.clone());
        std::thread::spawn(move || {
            let r = Vnc::open(job.path.as_ref(), picture.clone()).map(Arc::new);
            let ok = r.is_ok();
            got.lock().done = Some(r);
            picture.wake();
            #[cfg(windows)]
            if let Some(at) = job.picture.as_ref().filter(|_| ok)
                && let Ok(d) = direct::Direct::open(at, picture.clone())
            {
                got.lock().direct = Some(d);
                picture.wake();
            }
            #[cfg(not(windows))]
            let _ = ok;
        });
    }

    fn follow(&mut self, ctx: &egui::Context) {
        let done = self.got.lock().done.take();
        match done {
            Some(Ok(v)) => {
                *self.keys.to.lock() = Some(v.clone());
                (self.link, self.vnc, self.tries) = (Link::On, Some(v), 0);
                self.view.refit();
            }
            Some(Err(_)) => self.lost(),
            None => {}
        }
        #[cfg(windows)]
        {
            if let (Some(d), Some(v)) = (self.got.lock().direct.take(), &self.vnc) {
                v.pause(true, self.picture.size());
                self.direct = Some(d);
                self.view.refit();
            }
            if self.direct.as_ref().is_some_and(direct::Direct::gone) {
                // The picture goes on the slow way, when the machine still runs.
                self.direct = None;
                self.view.refit();
                if let Some(v) = &self.vnc {
                    v.pause(false, self.picture.size());
                }
            }
        }
        if self.vnc.as_ref().is_some_and(|v| v.gone()) {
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
        *self.keys.to.lock() = None;
        self.vnc = None;
        #[cfg(windows)]
        {
            self.direct = None;
            self.got.lock().direct = None;
        }
        self.tries += 1;
        if self.tries <= 3 {
            self.link = Link::Connecting;
            self.again = Some(Instant::now() + Duration::from_millis(700));
        } else {
            self.link = Link::Stopped;
        }
    }

    fn type_clipboard(&mut self) {
        if self.clipboard.is_none() {
            self.clipboard = arboard::Clipboard::new().ok();
        }
        let text = self.clipboard.as_mut().and_then(|c| c.get_text().ok()).unwrap_or_default();
        let text = zeroize::Zeroizing::new(text);
        let note = match &self.vnc {
            _ if text.is_empty() => t!("There is no text on your clipboard"),
            _ if text.chars().count() > 2000 => t!("That is too much text to type; 2000 characters at most"),
            Some(v) if !v.type_text(&text) => t!("This text has characters that are not on a US keyboard, so nothing was typed"),
            _ => return,
        };
        self.note = Some((note, Instant::now() + Duration::from_secs(4)));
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
        let name = self.job.name.clone();
        let (mut typed, mut keys, mut screen) = (false, false, false);
        title_bar(ctx, rect, false, &|| ctx.send_viewport_cmd(ViewportCommand::Close), |ui| {
            icon::VM.show(ui, 16.0, theme::ACCENT);
            // Beside the buttons of the window itself.
            let own = if cfg!(target_os = "macos") || full { 10.0 } else { 3.0 * 46.0 + 10.0 };
            let left = Rect::from_min_max(ui.cursor().min, rect.max - vec2(own, 0.0));
            let mut c = ui.new_child(UiBuilder::new().id_salt("buttons").max_rect(left).layout(Layout::right_to_left(Align::Center)));
            c.spacing_mut().item_spacing.x = 8.0;
            screen = button(if full { t!("Leave full screen") } else { t!("Full screen") }).small().show(&mut c);
            keys = button("Ctrl+Alt+Del").small().on(on).tip(t!("Send Ctrl+Alt+Del to the machine")).show(&mut c);
            typed = button(t!("Type clipboard")).small().on(on).tip(t!("Type the text on your clipboard into the machine (US keyboard)")).show(&mut c);
            let left = left.with_max_x(c.min_rect().left() - 12.0).with_min_y(rect.top()).with_max_y(rect.bottom());
            let title = words(&name).bold().color(theme::INK).one();
            let wide = title.width(ui).ceil().min(left.width() * if text.is_empty() { 1.0 } else { 0.5 });
            title.paint(ui, left.with_max_x(left.left() + wide + 1.0));
            hint(text).one().paint(ui, left.with_min_x(left.left() + wide + 12.0));
        });
        if typed {
            self.type_clipboard();
        }
        if let (true, Some(v)) = (keys, &self.vnc) {
            v.ctrl_alt_del();
        }
        if screen {
            self.keys.toggle.store(true, SeqCst);
        }
    }

    /// In full screen the bar goes away. It comes back when the mouse rests
    /// against the top, in the middle: the corners belong to the machine.
    fn float(&mut self, ctx: &egui::Context, all: Rect, full: bool) -> Rect {
        let wide = (all.width() - 32.0).min(860.0);
        let top = all.top() + if cfg!(target_os = "macos") { 64.0 } else { 8.0 };
        let rect = Rect::from_min_size(pos2(all.center().x - wide / 2.0, top), vec2(wide, HIGH));
        let now = Instant::now();
        if !full || !matches!(self.link, Link::On) {
            (self.bar, self.aim) = (true, None);
            return rect;
        }
        if !self.was_full {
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
        ui.painter().rect_filled(room, 0.0, egui::Color32::from_black_alpha(0xcc));
        let ctx = ui.ctx().clone();
        let at = Rect::from_center_size(room.center(), vec2(420.0, 170.0));
        let area = egui::Area::new(Id::unique("state")).order(Order::Foreground).fixed_pos(at.min).constrain(false);
        area.show(&ctx, |ui| {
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
                words(t!("{0} is not running here any more", self.job.name)).bold().color(theme::INK).center().show(ui);
                ui.add_space(4.0);
                hint(t!("Start it in espcrypt and choose Connect.")).center().show(ui);
                ui.add_space(14.0);
                let (first, second) = (button(t!("Try again")), primary(t!("Close window")));
                let wide = first.size(ui).x + second.size(ui).x + 8.0;
                ui.allocate_ui(vec2(wide, 36.0), |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if first.show(ui) {
                            self.tries = 0;
                            self.link = Link::Connecting;
                            self.connect();
                        }
                        if second.show(ui) {
                            ctx.send_viewport_cmd(ViewportCommand::Close);
                        }
                    });
                });
            });
        });
    }
}

const HIGH: f32 = 44.0;

/// The edges of a window that draws its own title bar.
#[cfg(not(target_os = "macos"))]
fn edges(ctx: &egui::Context, all: Rect) -> bool {
    const NEAR: f32 = 6.0;
    let Some(p) = ctx.input(|i| i.pointer.latest_pos()) else { return false };
    let (l, r, t, b) = (p.x < all.left() + NEAR, p.x > all.right() - NEAR, p.y < all.top() + NEAR, p.y > all.bottom() - NEAR);
    use egui::{CursorIcon as C, ResizeDirection};
    let (way, look) = match (l, r, t, b) {
        (true, _, true, _) => (ResizeDirection::NorthWest, C::ResizeNwSe),
        (_, true, _, true) => (ResizeDirection::SouthEast, C::ResizeNwSe),
        (_, true, true, _) => (ResizeDirection::NorthEast, C::ResizeNeSw),
        (true, _, _, true) => (ResizeDirection::SouthWest, C::ResizeNeSw),
        (true, ..) => (ResizeDirection::West, C::ResizeHorizontal),
        (_, true, ..) => (ResizeDirection::East, C::ResizeHorizontal),
        (_, _, true, _) => (ResizeDirection::North, C::ResizeVertical),
        (.., true) => (ResizeDirection::South, C::ResizeVertical),
        _ => return false,
    };
    ctx.set_cursor_icon(look);
    if ctx.input(|i| i.pointer.primary_pressed()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(way));
    }
    true
}

impl eframe::App for Window {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.follow(&ctx);
        let (full, big) = ctx.input(|i| (i.viewport().fullscreen.unwrap_or(false), i.viewport().maximized.unwrap_or(false)));
        if self.keys.toggle.swap(false, SeqCst) {
            ctx.send_viewport_cmd(ViewportCommand::Fullscreen(!full));
        }
        let all = ui.max_rect();
        #[cfg(target_os = "macos")]
        let edge = { let _ = big; false };
        #[cfg(not(target_os = "macos"))]
        let edge = !full && !big && edges(&ctx, all);
        let float = self.float(&ctx, all, full);
        let room = if full { all } else { all.with_min_y(all.top() + HIGH) };
        let bar = if full { float } else { all.with_max_y(all.top() + HIGH) };
        let shown = !full || self.bar;
        let over_bar = shown && ctx.input(|i| i.pointer.latest_pos()).is_some_and(|p| bar.contains(p));

        if let Some(v) = self.vnc.clone() {
            self.view.show(ui, room, &self.picture, &v, !over_bar && !edge);
            #[cfg(windows)]
            let direct = self.direct.as_ref();
            self.view.fit(ui, room, |w, h| {
                #[cfg(windows)]
                if let Some(d) = direct {
                    let hertz = frame.winit_window().and_then(|w| w.current_monitor()?.refresh_rate_millihertz()).unwrap_or(60_000);
                    d.fit(w, h, 96.0 * ctx.pixels_per_point(), f64::from(hertz) / 1000.0);
                    return true;
                }
                v.fit(w, h)
            });
            let _ = &frame;
        }
        if !matches!(self.link, Link::On) {
            self.stopped(ui, room);
        }
        if shown {
            self.title(&ctx, bar, full);
        }
        #[cfg(windows)]
        {
            let want = full && matches!(self.link, Link::On);
            if want != self.grab.is_some() {
                self.grab = want.then(|| grab::Grab::new(self.handle.load(SeqCst), self.keys.clone()));
            }
        }
        #[cfg(not(windows))]
        let _ = &self.handle;
        self.was_full = full;
    }

    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        egui::Color32::BLACK.to_normalized_gamma_f32()
    }
}

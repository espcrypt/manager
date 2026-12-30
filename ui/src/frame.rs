//! The window around the pages: its title, the list of pages, the chosen board
//! and what comes over a page.

use crate::desk::{Desk, Kind, OnBoard, Phase, Tab};
use crate::icon::{self, Icon};
use crate::jobs;
use crate::kit::*;
use crate::live::Meters;
use crate::pages::Pages;
use crate::pane::Handed;
use crate::theme::*;
use crate::unlock::Fields;
use egui::{Align, Color32, Context, CursorIcon, Frame, Id, Key, Layout, Modifiers, Order, Rect, ScrollArea, Sense, Stroke, Ui, UiBuilder, Vec2, ViewportCommand, pos2, vec2};
use espcrypt_core::app::{Confirmed, Searching};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use espcrypt_core::vault::kind;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

pub struct Screens {
    pub desk: Desk,
    pages: Pages,
    meters: Meters,
    picker: bool,
    fields: Fields,
    /// Which question the fields are for.
    asked: Option<String>,
    /// When a port without an espvault was seen first.
    ports: HashMap<String, Instant>,
    boards: HashSet<String>,
}

fn all() -> [(Tab, Icon, &'static str, &'static str); 13] {
    [
        (Tab::Home, icon::HOME, t!("Home"), ""),
        (Tab::Vaults, icon::DISK, t!("Vaults"), t!("Storage")),
        (Tab::Servers, icon::SERVER, t!("Servers"), ""),
        (Tab::Machines, icon::VM, t!("Virtual machines"), ""),
        (Tab::Send, icon::SEND, t!("Send"), ""),
        (Tab::Codes, icon::PASSWORD, t!("Passwords & 2FA"), t!("Secrets")),
        (Tab::Passkeys, icon::KEY, t!("Passkeys"), ""),
        (Tab::Keys, icon::CODE, t!("Static keys"), ""),
        (Tab::Ssh, icon::TERMINAL, t!("SSH keys"), ""),
        (Tab::Rsa, icon::SHIELD, t!("Keys & certs"), ""),
        (Tab::CodeSign, icon::FILE, t!("Code signing"), ""),
        (Tab::Device, icon::CHIP, t!("Device"), ""),
        (Tab::Settings, icon::SLIDERS, t!("Settings"), ""),
    ]
}

/// What it is looking for the board on.
pub fn looking(s: &Searching) -> &'static str {
    if s.both { t!("Checking Wi-Fi and Bluetooth") } else if s.ble { t!("Checking Bluetooth") } else { t!("Checking Wi-Fi") }
}

impl Phase {
    fn name(self, search: &Searching) -> &'static str {
        match self {
            Phase::Boot => t!("Starting"),
            Phase::Reading => t!("Reading"),
            Phase::Searching => looking(search),
            Phase::None => t!("Not connected"),
            Phase::Storage | Phase::Setup => t!("Set up"),
            Phase::Locked => t!("Locked"),
            Phase::Unlocked => t!("Unlocked"),
        }
    }

    fn dot(self) -> Color32 {
        match self {
            Phase::Unlocked => ACCENT,
            Phase::None | Phase::Boot => FAINT,
            _ => WARN,
        }
    }
}

/// The name of the key for shortcuts on this computer.
pub fn command_key() -> &'static str {
    if cfg!(target_os = "macos") { "⌘" } else { "Ctrl+" }
}

fn enter(desk: &Desk, ctx: &Context) {
    apply(ctx);
    if desk.web {
        ctx.data_mut(|d| d.insert_temp(Id::unique("bar"), 0f32));
    }
    if desk.still() {
        ctx.data_mut(|d| d.insert_temp(Id::unique("still"), true));
    }
    desk.attach(ctx);
}

impl Screens {
    /// Goes on in a new window, where the last one was.
    pub fn enter(&mut self, ctx: &Context) {
        enter(&self.desk, ctx);
    }

    pub fn new(desk: Desk, ctx: &Context) -> Screens {
        enter(&desk, ctx);
        let me = Screens {
            pages: Pages::default(),
            meters: Meters::default(),
            picker: false,
            fields: Fields::default(),
            asked: None,
            ports: HashMap::new(),
            boards: HashSet::new(),
            desk,
        };
        // The boards are looked at every two seconds while somebody may see it.
        me.desk.flow(|d| {
            loop {
                if d.see(|s| !s.booted) || d.in_view() {
                    d.look();
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        me
    }

    pub fn pages(&mut self) -> &mut Pages {
        &mut self.pages
    }

    pub fn meters(&mut self) -> &mut Meters {
        &mut self.meters
    }

    fn tabs(&self) -> Vec<(Tab, Icon, &'static str, &'static str)> {
        let st = self.desk.status();
        let ssh = self.desk.see(|s| s.can_ssh());
        all().into_iter().filter(|(t, ..)| match t {
            Tab::Ssh => ssh,
            Tab::Passkeys => st.passkey,
            Tab::CodeSign => st.certificates,
            _ => true,
        })
        .collect()
    }

    pub fn show(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let d = self.desk.clone();
        self.shortcuts(&ctx);
        self.handed();
        let screen = ui.max_rect();
        ui.painter().rect_filled(screen, 0.0, RAIL);
        let top = if d.web { 0.0 } else { BAR };
        if !d.web {
            title_bar(&ctx, screen.with_max_y(screen.top() + BAR), true, &|| d.app.close_window(), |ui| {
                icon::logo(ui, 16.0, ACCENT);
                words("espcrypt").bold().color(INK).show(ui);
            });
        }
        let below = screen.with_min_y(screen.top() + top);
        let side = below.with_max_x(below.left() + SIDE);
        let main = below.with_min_x(side.right());
        let builder = |id: &str, r: Rect| UiBuilder::new().id_salt(id).max_rect(r).layout(Layout::top_down(Align::Min));

        let mut c = ui.new_child(builder("side", side));
        c.set_clip_rect(side);
        self.side(&mut c, side);
        ui.painter().rect_filled(main, 0.0, BG);
        ui.painter().vline(side.right() - 0.5, side.y_range(), Stroke::new(1.0, LINE));

        let mut c = ui.new_child(builder("main", main));
        c.set_clip_rect(main);
        self.main(&mut c, main);

        self.setup(&ctx);
        self.sheet(&ctx);
        self.unlock(&ctx);
        self.question(&ctx);
        self.toasts(&ctx, screen);
        self.dropped(&ctx);
    }

    fn main(&mut self, ui: &mut Ui, main: Rect) {
        let d = self.desk.clone();
        self.update_bar(ui);
        self.new_board(ui);

        let jobs = d.jobs.lock().shown();
        let sheet = d.see(|s| s.sheet.as_ref().map_or(u64::MAX, |o| o.id));
        let mine: Vec<_> = jobs.into_iter().filter(|j| j.sheet != sheet).collect();
        let high = jobs_height(mine.len());
        let page = ui.available_rect_before_wrap().with_max_y(main.bottom() - high);
        let tab = d.see(|s| s.tab);
        let mut c = ui.new_child(UiBuilder::new().id_salt(("page", tab)).max_rect(page).layout(Layout::top_down(Align::Min)));
        c.set_clip_rect(page);
        self.pages.show(&mut c, &d, &mut self.meters, tab);

        let bar = main.with_min_y(main.bottom() - high);
        let mut c = ui.new_child(UiBuilder::new().id_salt("jobs").max_rect(bar).layout(Layout::top_down(Align::Min)));
        jobs_bar(&mut c, &mine, 24.0);
        if d.jobs.lock().waiting() {
            ui.ctx().request_repaint_after(Duration::from_millis(200));
        }
    }

    // ---- at the top of a page

    fn update_bar(&mut self, ui: &mut Ui) {
        let d = &self.desk;
        let (later, updating) = d.see(|s| (s.later, s.updating));
        let Some(u) = d.app.update().filter(|u| u.available && !later) else { return };
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 45.0), Sense::hover());
        ui.painter().rect_filled(rect, 0.0, part(ACCENT, 10));
        ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, LINE));
        let inner = rect.shrink2(vec2(0.0, 0.0)).with_min_x(rect.left() + 24.0).with_max_x(rect.right() - 16.0);
        let mut c = ui.new_child(UiBuilder::new().id_salt("update").max_rect(inner).layout(Layout::right_to_left(Align::Center)));
        c.spacing_mut().item_spacing.x = 8.0;
        let text = if updating { t!("Updating…") } else { t!("Update") };
        if primary(text).small().on(!updating).spin(updating).show(&mut c) {
            d.set(|s| s.updating = true);
            d.flow(|d| {
                if d.run_say("InstallUpdate", t!("Installing; espcrypt restarts"), |a| a.install_update()).is_none() {
                    d.set(|s| s.updating = false);
                }
            });
        }
        if quiet(t!("Later")).small().on(!updating).show(&mut c) {
            d.set(|s| s.later = true);
        }
        words(t!("Version {0} is available", u.latest)).color(INK).one().paint(ui, inner.with_max_x(c.min_rect().left() - 8.0));
    }

    /// A board without our firmware was plugged in.
    fn new_board(&mut self, ui: &mut Ui) {
        let d = &self.desk;
        let (tab, screen, ports, boards) = d.see(|s| {
            let boards: Vec<String> = s.boards.iter().map(|b| b.board.port.clone()).collect();
            (s.tab, s.screen, s.ports.clone(), boards)
        });
        self.boards.extend(boards);
        self.ports.retain(|p, _| ports.iter().any(|x| x.name == *p));
        let found = ports.iter().find(|p| {
            // Just plugged in: it may still turn out to be an espvault.
            let since = *self.ports.entry(p.name.clone()).or_insert_with(Instant::now);
            // One with a screen can have a vault already: the pages offer to connect it.
            p.likely && !p.bridge && !p.passkey && !p.known && !self.boards.contains(&p.name) && since.elapsed() > Duration::from_secs(12)
        });
        let Some(p) = found.filter(|_| !(tab == Tab::Device && screen == "firmware")) else { return };
        let name = short_port(&p.name).to_string();
        Frame::new().inner_margin(egui::Margin { left: 24, right: 24, top: 16, bottom: 0 }).show(ui, |ui| {
            note_with(ui, Tone::Plain, None, &t!("New ESP32 board on {0}", name), |ui| {
                if button(t!("Install")).small().show(ui) {
                    d.set(|s| s.flash_port = p.name.clone());
                    d.go("esp32");
                }
            });
        });
    }

    // ---- the list of pages

    fn side(&mut self, ui: &mut Ui, side: Rect) {
        let d = self.desk.clone();
        let phase = d.phase();
        let foot = self.picker(ui, side, phase);
        let tabs = self.tabs();
        let now = d.see(|s| s.tab);
        let place = |ui: &mut Ui, (tab, icon, name, group): (Tab, Icon, &str, &str)| {
            if !group.is_empty() {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.add_space(10.0);
                    words(group).size(11.5).medium().color(FAINT).show(ui);
                });
                ui.add_space(4.0);
            }
            let chosen = tab == now;
            let pressed = press(ui, vec2(ui.available_width(), 32.0), "", |ui, rect, hover| {
                if chosen || hover {
                    ui.painter().rect_filled(rect, 8.0, white(if chosen { 0x12 } else { 0x0a }));
                }
                let ink = if chosen || hover { INK } else { MUTE };
                icon.paint(ui, Rect::from_center_size(pos2(rect.left() + 18.0, rect.center().y), Vec2::splat(16.0)), if chosen { ACCENT } else { ink });
                words(name).medium().color(ink).one().paint(ui, rect.with_min_x(rect.left() + 36.0).with_max_x(rect.right() - 6.0));
            });
            ui.add_space(1.0);
            if pressed {
                d.set(|s| (s.tab, s.screen) = (tab, ""));
            }
        };
        let split = tabs.len() - 2;
        let bottom = Rect::from_min_max(pos2(side.left() + 10.0, foot - 82.0), pos2(side.right() - 10.0, foot));
        let mut c = ui.new_child(UiBuilder::new().id_salt("bottom").max_rect(bottom).layout(Layout::top_down(Align::Min)));
        c.add_space(8.0);
        for t in &tabs[split..] {
            place(&mut c, *t);
        }
        let top = Rect::from_min_max(side.min, pos2(side.right() - 1.0, bottom.top()));
        let mut c = ui.new_child(UiBuilder::new().id_salt("top").max_rect(top).layout(Layout::top_down(Align::Min)));
        if d.web {
            c.add_space(16.0);
            c.horizontal(|ui| {
                ui.add_space(20.0);
                icon::logo(ui, 16.0, ACCENT);
                ui.add_space(8.0);
                words("espcrypt").bold().color(INK).show(ui);
            });
        }
        ScrollArea::vertical().id_salt("pages").auto_shrink(false).show(&mut c, |ui| {
            Frame::new().inner_margin(10).show(ui, |ui| {
                ui.set_width(ui.available_width());
                for t in &tabs[..split] {
                    place(ui, *t);
                }
            });
        });
    }

    /// Which board the pages are about. Gives where it starts.
    fn picker(&mut self, ui: &mut Ui, side: Rect, phase: Phase) -> f32 {
        let d = self.desk.clone();
        let (mut boards, search, problem) = d.see(|s| (s.boards.clone(), s.search.clone(), s.problem().map(str::to_string)));
        boards.sort_by(|a, b| a.board.label.cmp(&b.board.label));
        let active = boards.iter().find(|b| b.active).cloned();
        let any = !boards.is_empty() || !search.connecting.is_empty() || problem.is_some();
        let switching = d.is_busy("board");
        let unlocking = d.is_unlocking("");
        let busy = matches!(phase, Phase::Searching | Phase::Reading) || switching || unlocking;
        self.picker &= any;
        let ctx = ui.ctx().clone();
        if self.picker && !sheet_open(&ctx) && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape)) {
            self.picker = false;
        }

        let name = |b: &espcrypt_core::app::BoardView| board_name(&b.board);
        let how = |b: &espcrypt_core::app::BoardView| b.board.way();
        let line = |ui: &Ui, rect: Rect, first: &str, second: &str| {
            let (a, b) = (words(first).medium().color(INK).one(), words(second).size(11.5).color(MUTE).one());
            if second.is_empty() {
                a.paint(ui, rect);
            } else {
                a.paint(ui, Rect::from_min_size(pos2(rect.left(), rect.center().y - 17.0), vec2(rect.width(), 18.0)));
                b.paint(ui, Rect::from_min_size(pos2(rect.left(), rect.center().y + 1.0), vec2(rect.width(), 16.0)));
            }
        };

        let foot = side.with_min_y(side.bottom() - 57.0).with_max_x(side.right() - 1.0);
        ui.painter().hline(foot.x_range(), foot.top() + 0.5, Stroke::new(1.0, LINE));
        let foot = foot.with_min_y(foot.top() + 1.0);
        let lockable = matches!(phase, Phase::Locked | Phase::Unlocked);
        let split = if lockable { foot.right() - 44.0 } else { foot.right() };
        let id = ui.scope_id().with("picker");
        let whole = foot.with_max_x(split);
        let r = ui.interact(whole, id, if any { Sense::click() } else { Sense::hover() });
        if any && r.hovered() {
            ui.painter().rect_filled(whole, 0.0, white(0x0a));
        }
        let dot = pos2(whole.left() + 22.0, whole.center().y);
        if busy {
            spin(ui, Rect::from_center_size(dot, Vec2::splat(14.0)), ACCENT);
        } else {
            ui.painter().circle_filled(dot, 4.0, phase.dot());
        }
        let state = if unlocking { t!("Unlocking") } else { phase.name(&search) };
        let text = Rect::from_min_max(pos2(whole.left() + 42.0, whole.top()), pos2(whole.right() - if any { 22.0 } else { 14.0 }, whole.bottom()));
        match active.filter(|_| phase != Phase::None) {
            Some(b) => line(ui, text, &if boards.len() > 1 { name(&b).replace("ESP32-", "") } else { kind(&b.board.chip).to_string() }, &format!("{state} · {}", how(&b))),
            None => line(ui, text, state, ""),
        }
        if any {
            let at = Rect::from_center_size(pos2(whole.right() - 11.0, whole.center().y), Vec2::splat(14.0));
            icon::CHEVRON.turned(ui, at, MUTE, if self.picker { 1 } else { 3 });
        }
        let toggled = r.clicked();
        r.on_hover_cursor(if any { CursorIcon::PointingHand } else { CursorIcon::Default });
        if lockable {
            let at = foot.with_min_x(split);
            let open = phase == Phase::Unlocked;
            let on = !unlocking && !switching;
            let r = ui.interact(at, id.with("lock"), if on { Sense::click() } else { Sense::hover() });
            let lit = on && r.hovered();
            if lit {
                ui.painter().rect_filled(at, 0.0, white(0x0a));
            }
            let ink = if lit { INK } else if on { MUTE } else { part(MUTE, 40) };
            let mark = if open { icon::LOCK } else { icon::UNLOCK };
            mark.paint(ui, Rect::from_center_size(at.center(), Vec2::splat(16.0)), ink);
            if r.clicked() {
                self.lock_or_unlock();
            }
            let tip = if open { t!("Lock ({0}L)", command_key()) } else { t!("Unlock ({0}L)", command_key()) };
            r.on_hover_cursor(CursorIcon::PointingHand).on_hover_text(tip);
        }

        let top = foot.top() - 1.0;
        if self.picker {
            let more = search.connecting.len() as f32 * 44.0 + if problem.is_some() { 64.0 } else { 0.0 };
            let high = (boards.len() as f32 * 48.0 + more).min(side.height() * 0.45);
            let rect = Rect::from_min_max(pos2(side.left(), top - high), pos2(side.right() - 1.0, top));
            let mut chosen = None;
            let area = egui::Area::new(id.with("list")).order(Order::Foreground).fixed_pos(rect.min).constrain(false);
            area.show(&ctx, |ui| {
                ui.painter().rect_filled(rect, 0.0, SURFACE);
                ui.painter().hline(rect.x_range(), rect.top() + 0.5, Stroke::new(1.0, EDGE));
                ui.set_max_size(rect.size());
                ScrollArea::vertical().id_salt("boards").auto_shrink(false).show(ui, |ui| {
                    for b in &boards {
                        let pressed = press(ui, vec2(rect.width(), 48.0), "", |ui, r, hover| {
                            let back = if b.active { part(ACCENT, 8) } else if hover { white(0x0d) } else { Color32::TRANSPARENT };
                            ui.painter().rect_filled(r, 0.0, back);
                            if b.active {
                                ui.painter().rect_filled(r.with_max_x(r.left() + 2.0), 0.0, ACCENT);
                                icon::CHECK.paint(ui, Rect::from_center_size(pos2(r.right() - 22.0, r.center().y), Vec2::splat(16.0)), ACCENT);
                            }
                            icon::CHIP.paint(ui, Rect::from_center_size(pos2(r.left() + 22.0, r.center().y), Vec2::splat(16.0)), if b.active { ACCENT } else { MUTE });
                            let text = r.with_min_x(r.left() + 42.0).with_max_x(r.right() - 32.0);
                            let state = if !b.answers { t!("No answer") } else if b.unlocked { t!("Unlocked") } else { t!("Locked") };
                            line(ui, text, &name(b), &format!("{state} · {}", how(b)));
                        });
                        if pressed {
                            chosen = Some(b.clone());
                        }
                    }
                    for who in &search.connecting {
                        let (r, _) = ui.allocate_exact_size(vec2(rect.width(), 44.0), Sense::hover());
                        spin(ui, Rect::from_center_size(pos2(r.left() + 22.0, r.center().y), Vec2::splat(16.0)), ACCENT);
                        words(t!("Connecting to {0}…", who)).size(12.0).color(MUTE).one().paint(ui, r.with_min_x(r.left() + 42.0).with_max_x(r.right() - 8.0));
                    }
                    if let Some(p) = &problem {
                        ui.horizontal_top(|ui| {
                            ui.add_space(14.0);
                            ui.vertical(|ui| {
                                ui.add_space(10.0);
                                icon::WIFI.show(ui, 16.0, WARN);
                            });
                            ui.add_space(12.0);
                            ui.vertical(|ui| {
                                ui.add_space(9.0);
                                ui.set_width(rect.width() - 52.0);
                                words(tr(p)).size(11.5).color(MUTE).show(ui);
                                ui.add_space(9.0);
                            });
                        });
                    }
                });
            });
            let away = ctx.input(|i| i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !rect.contains(p) && !whole.contains(p)));
            if let Some(b) = chosen {
                self.picker = false;
                if !b.active && !switching {
                    d.flow(move |d| {
                        let _busy = d.busy("board");
                        d.run("", |a| a.choose(&b.board.id));
                        d.changed();
                    });
                }
            } else if away {
                self.picker = false;
            }
        }
        if toggled {
            self.picker = !self.picker;
        }
        top
    }

    fn lock_or_unlock(&self) {
        let d = &self.desk;
        match d.phase() {
            Phase::Unlocked => crate::flows::lock_board(d),
            Phase::Locked => d.ask_unlock(),
            _ => {}
        }
    }

    fn shortcuts(&mut self, ctx: &Context) {
        let d = self.desk.clone();
        if d.see(|s| s.sheet.is_some() || s.unlock.is_some() || !s.questions.is_empty() || s.setup.running) || d.app.rescue().is_some() || ctx.any_popup_open() {
            return;
        }
        let pressed = |k| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, k));
        if pressed(Key::K) || pressed(Key::F) {
            self.pages.search(&d);
        }
        if pressed(Key::L) {
            self.lock_or_unlock();
        }
        if pressed(Key::R) {
            d.changed();
        }
        if pressed(Key::Comma) {
            d.go("settings");
        }
        if !d.web && pressed(Key::W) {
            d.app.close_window();
        }
        let digits = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5, Key::Num6, Key::Num7, Key::Num8, Key::Num9];
        for (i, k) in digits.into_iter().enumerate() {
            if pressed(k) {
                if let Some(t) = self.tabs().get(i) {
                    d.set(|s| (s.tab, s.screen) = (t.0, ""));
                }
            }
        }
    }

    // ---- over the pages

    fn setup(&mut self, ctx: &Context) {
        let d = self.desk.clone();
        if let Some(r) = d.app.rescue() {
            return self.pages.rescue.show(ctx, &d, &r);
        }
        let (running, round) = d.see(|s| (s.setup.running && !s.setup.done, s.setup.round));
        if running {
            self.pages.first(ctx, &d, round);
        }
    }

    fn sheet(&mut self, ctx: &Context) {
        let d = self.desk.clone();
        // It is taken out while it draws, so that it can use the desk itself.
        let Some(mut open) = d.hold(|s| s.sheet.take()) else { return };
        let id = Id::unique(("sheet", open.id));
        let name = open.pane.title();
        let jobs: Vec<_> = d.jobs.lock().shown().into_iter().filter(|j| j.sheet == open.id).collect();
        let (closable, foot) = (open.pane.can_close(), open.pane.has_foot());
        d.hold(|s| s.drawing = Some(open.id));
        let pane = std::cell::RefCell::new(&mut open.pane);
        let mut buttons = |f: &mut Foot| pane.borrow_mut().foot(f, &d);
        let shown = sheet(ctx, id, 1, &name, closable, |ui| pane.borrow_mut().body(ui, &d), |ui| jobs_bar(ui, &jobs, 20.0), if foot { Some(&mut buttons) } else { None });
        if shown.enter {
            open.pane.enter(&d);
        }
        if shown.close {
            open.pane.closed(&d);
        }
        d.hold(|s| {
            // It closed itself, or another one came in its place.
            if s.drawing.take() == Some(open.id) && !shown.close {
                s.sheet = Some(open);
            }
        });
    }

    fn unlock(&mut self, ctx: &Context) {
        let d = self.desk.clone();
        let Some((reason, board, name, open)) = d.see(|s| {
            let u = s.unlock.as_ref()?;
            let (id, name) = u.board.clone().unwrap_or_default();
            let open = if id.is_empty() { s.phase() == Phase::Unlocked } else { s.boards.iter().any(|b| b.board.id == id && b.unlocked) };
            Some((u.reason.clone(), id, name, open))
        }) else {
            self.asked = None;
            return;
        };
        if self.asked.as_ref() != Some(&board) {
            self.asked = Some(board.clone());
            self.fields = Fields::default();
        }
        if open {
            d.unlock_done(true);
            return;
        }
        let name = if name.is_empty() { t!("your espvault").to_string() } else { name };
        let mut done = false;
        let fields = &mut self.fields;
        let shown = sheet(ctx, Id::unique("unlock"), 2, &t!("Unlock {0}", name), true, |ui| {
            if !reason.is_empty() {
                hint(&reason).show(ui);
                gap(ui, 14.0);
            }
            done = fields.show(ui, &d, &board, &name, true);
        }, |_| {}, None);
        if done || shown.close {
            d.unlock_done(done);
        }
    }

    fn question(&mut self, ctx: &Context) {
        let d = self.desk.clone();
        let Some(mut q) = d.hold(|s| (!s.questions.is_empty()).then(|| s.questions.remove(0))) else { return };
        let (off, screen) = (d.status().skip_confirm, d.status().screen);
        let id = Id::unique(("question", q.id));
        let mut press = None;
        let asks = q.ask.board == OnBoard::Confirm && !q.on_screen;
        let confirm = match () {
            _ if q.waiting => t!("Waiting for the board…").to_string(),
            _ if asks && !off => t!("Confirm on the board").into(),
            _ => q.ask.confirm.clone(),
        };
        let mut foot = |f: &mut Foot| {
            if f.show(button(q.ask.careful.as_deref().unwrap_or(t!("Cancel"))).on(!q.waiting)) {
                press = Some(false);
            }
            let look = if q.ask.danger { Look::Alarm } else { Look::Primary };
            if f.show(button(&confirm).look(look).on(!q.waiting)) {
                press = Some(true);
            }
        };
        let (kind, text) = (&mut q.kind, &mut q.text);
        let (ask, waiting, on_screen, error) = (&q.ask, q.waiting, q.on_screen, &q.error);
        let shown = sheet(ctx, id, 3, &ask.title, !waiting, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;
            if !ask.message.is_empty() {
                words(&ask.message).apart(1.6).show(ui);
            }
            match kind {
                Kind::Yes => {}
                Kind::Choose(choices) => {
                    select(ui, text, choices.as_slice());
                }
                Kind::Type { secret: true } => {
                    password(text).id(q.id).focus().show(ui);
                }
                Kind::Type { secret: false } => {
                    input(text).id(q.id).focus().show(ui);
                }
            }
            let small = |ui: &mut Ui, s: &str| {
                words(s).color(MUTE).show(ui);
            };
            match ask.board {
                OnBoard::No => {}
                _ if off => small(ui, t!("The BOOT confirmation is off for this espvault (Device → Passphrase & safety).")),
                OnBoard::Confirm if waiting => {
                    Frame::new().stroke(Stroke::new(1.0, LINE)).corner_radius(12).inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            spinner(ui, 16.0, ACCENT);
                            ui.add_space(8.0);
                            words(if screen { t!("Answer the question on the screen of the espvault.") } else { t!("On the espvault: press BOOT once, then hold BOOT for 2 seconds.") }).color(INK).show(ui);
                        });
                    });
                }
                OnBoard::Confirm if on_screen => small(ui, t!("This board cannot confirm on its own yet (update its firmware), so confirm here.")),
                OnBoard::Confirm if screen => small(ui, t!("You confirm this on the screen of the espvault.")),
                OnBoard::Confirm => small(ui, t!("You confirm this on the espvault itself: press BOOT, then hold BOOT for 2 seconds.")),
                OnBoard::After if screen => small(ui, t!("After this, the espvault asks for a yes on its screen.")),
                OnBoard::After => small(ui, t!("After this, the espvault asks you to press BOOT and then hold BOOT for 2 seconds.")),
            }
            if !error.is_empty() {
                words(error).color(BAD).show(ui);
            }
        }, |_| {}, Some(&mut foot));
        if shown.close {
            press = Some(false);
        } else if shown.enter && !q.waiting && q.ask.careful.is_none() {
            press = Some(true);
        }
        match press {
            Some(true) if asks => {
                (q.waiting, q.error) = (true, String::new());
                let id = q.id;
                d.flow(move |d| {
                    let r = d.app.confirm_on_board();
                    let q = d.set(|s| {
                        let at = s.questions.iter().position(|q| q.id == id)?;
                        s.questions[at].waiting = false;
                        match &r {
                            Ok(Confirmed::Yes) => return Some(s.questions.remove(at)),
                            Ok(_) => s.questions[at].on_screen = true,
                            Err(e) => {
                                let text = crate::desk::clean(e);
                                let late = espcrypt_core::errors::says(e, "not confirmed");
                                s.questions[at].error = if late { t!("Not confirmed on the board in time. Try again.").into() } else { capital(&text) };
                            }
                        }
                        None
                    });
                    if let Some(q) = q {
                        q.answer(true);
                    }
                });
            }
            Some(yes) => {
                q.answer(yes);
                ctx.request_repaint();
                return;
            }
            None => {}
        }
        d.hold(|s| s.questions.insert(0, q));
    }

    fn toasts(&self, ctx: &Context, screen: Rect) {
        let d = &self.desk;
        let now = Instant::now();
        let bars = d.jobs.lock().shown().len();
        let list: Vec<(u64, String, bool)> = d.hold(|s| {
            s.toasts.retain(|t| t.until > now);
            if let Some(next) = s.toasts.iter().map(|t| t.until).min() {
                ctx.request_repaint_after(next - now);
            }
            s.toasts.iter().map(|t| (t.id, t.text.clone(), t.bad)).collect()
        });
        if list.is_empty() {
            return;
        }
        let mut bottom = screen.bottom() - 16.0 - jobs_height(bars);
        for (id, text, bad) in list.into_iter().rev() {
            let area = egui::Area::new(Id::unique(("toast", id))).order(Order::Foreground).constrain(false).fade_in(false);
            let at = area.fixed_pos(pos2(screen.right() - 16.0, bottom)).pivot(egui::Align2::RIGHT_BOTTOM);
            let shadow = egui::Shadow { offset: [0, 6], blur: 18, spread: 0, color: Color32::from_black_alpha(0x90) };
            let made = at.show(ctx, |ui| {
                let frame = Frame::new().fill(RAISED).stroke(Stroke::new(1.0, EDGE)).corner_radius(10).shadow(shadow);
                let r = frame.inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        let (mark, tone) = if bad { (icon::WARNING, BAD) } else { (icon::CHECK, ACCENT) };
                        ui.add_space(0.0);
                        mark.show(ui, 16.0, tone);
                        ui.add_space(10.0);
                        ui.vertical(|ui| {
                            ui.set_width(320.0 - 28.0 - 26.0);
                            words(&text).color(INK).apart(1.4).show(ui);
                        });
                    });
                });
                let click = ui.interact(r.response.rect, ui.scope_id().with("toast"), Sense::click());
                click.on_hover_cursor(CursorIcon::PointingHand).clicked()
            });
            bottom = made.response.rect.top() - 8.0;
            if made.inner {
                d.set(|s| s.toasts.retain(|t| t.id != id));
            }
        }
    }

    /// Files dragged onto the window.
    fn dropped(&mut self, ctx: &Context) {
        let paths: Vec<String> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_string_lossy().into_owned()).collect());
        if !paths.is_empty() {
            self.drop_files(paths);
        }
    }

    pub fn drop_files(&mut self, paths: Vec<String>) {
        let d = self.desk.clone();
        if let Some(left) = self.hand(&d, Handed::Dropped, paths) {
            self.pages.files(&d, left);
        }
    }

    /// Gives files to the sheet that is open.
    fn hand(&mut self, d: &Desk, how: Handed, paths: Vec<String>) -> Option<Vec<String>> {
        let Some(mut open) = d.hold(|s| s.sheet.take()) else { return Some(paths) };
        let left = open.pane.files(d, how, paths);
        d.hold(|s| s.sheet = Some(open));
        left
    }

    fn handed(&mut self) {
        let d = self.desk.clone();
        for (how, paths) in d.hold(|s| std::mem::take(&mut s.handed)) {
            if let Some(left) = self.hand(&d, how, paths) {
                d.open(crate::sheets::FilesSheet::new(how == Handed::Encrypt, left));
            }
        }
    }
}

/// "COM5", or the address of a board over the air.
pub fn short_port(p: &str) -> &str {
    let p = p.strip_prefix("wifi://").or_else(|| p.strip_prefix("ble://")).unwrap_or(p);
    let p = p.strip_prefix("/dev/").unwrap_or(p);
    p.strip_prefix("cu.").or_else(|| p.strip_prefix("tty.")).unwrap_or(p)
}

/// "ESP32-S3 46D98C"
pub fn board_name(b: &espcrypt_core::app::Entry) -> String {
    let code = if b.serial.is_empty() { short_port(&b.port) } else { &b.serial[b.serial.len().saturating_sub(6)..] };
    format!("{} {code}", kind(&b.chip))
}

const MOST: usize = 3;

fn jobs_height(n: usize) -> f32 {
    if n == 0 { 0.0 } else { n.min(MOST) as f32 * 36.0 + 1.0 + if n > MOST { 24.0 } else { 0.0 } }
}

pub fn jobs_bar(ui: &mut Ui, list: &[jobs::Job], side: f32) {
    if list.is_empty() {
        return;
    }
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), jobs_height(list.len())), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, part(SURFACE, 60));
    ui.painter().hline(rect.x_range(), rect.top() + 0.5, Stroke::new(1.0, LINE));
    let now = Instant::now();
    for (i, j) in list.iter().take(MOST).enumerate() {
        let line = Rect::from_min_size(rect.min + vec2(side, 1.0 + i as f32 * 36.0), vec2(rect.width() - 2.0 * side, 36.0));
        let r = j.reach(now);
        let note = if j.ended.is_some() {
            t!("Done").to_string()
        } else if r.counted {
            let (n, unit) = speed(j.speed);
            let fast = if j.speed >= 1024.0 { format!("{n} {unit}") } else { String::new() };
            let percent = format!("{}%", (r.part.unwrap_or(0.0) * 100.0) as u32);
            [fast, jobs::left(j.left), percent].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ")
        } else if r.steps > 0 {
            t!("Step {0} of {1}", r.step, r.steps)
        } else {
            String::new()
        };
        let text = words(tr(&j.text)).size(12.5).color(INK).one();
        let wide = text.width(ui).ceil().min(line.width() * 0.6);
        text.paint(ui, line.with_max_x(line.left() + wide + 1.0));
        let mut end = line.right();
        if !note.is_empty() {
            let w = words(&note).size(12.5).color(if j.ended.is_some() { ACCENT } else { MUTE }).one();
            let wide = w.width(ui).ceil();
            w.paint(ui, line.with_min_x(end - wide));
            end -= wide + 12.0;
        }
        let bar = Rect::from_min_max(pos2(line.left() + wide + 12.0, line.center().y - 2.0), pos2(end, line.center().y + 2.0));
        if bar.width() > 8.0 {
            paint_meter(ui, bar, r.part, ACCENT);
        }
    }
    if list.len() > MOST {
        let at = Rect::from_min_max(pos2(rect.left() + side, rect.bottom() - 26.0), rect.max);
        hint(t!("and {0} more", list.len() - MOST)).paint(ui, at);
    }
    ui.ctx().request_repaint_after(Duration::from_millis(200));
}

/// The bar at the top of a window: the system draws none. fixed: the window
/// has one size, so only minimise and close.
pub fn title_bar(ctx: &Context, rect: Rect, fixed: bool, shut: &dyn Fn(), name: impl FnOnce(&mut Ui)) {
    let mac = cfg!(target_os = "macos");
    let front = ctx.input(|i| i.viewport().focused.unwrap_or(true));
    let (big, full) = ctx.input(|i| (i.viewport().maximized.unwrap_or(false), i.viewport().fullscreen.unwrap_or(false)));
    egui::Area::new(Id::unique("title bar")).order(Order::Foreground).fixed_pos(rect.min).constrain(false).fade_in(false).show(ctx, |ui| {
        let r = ui.allocate_rect(rect, Sense::click_and_drag());
        if full {
            // It floats over what fills the screen.
            ui.painter().rect(rect, 10.0, RAIL, Stroke::new(1.0, EDGE), egui::StrokeKind::Inside);
        } else {
            ui.painter().rect_filled(rect, 0.0, RAIL);
            ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, LINE));
        }
        if r.drag_started() && !full {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        if r.double_clicked() && !fixed && !full {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!big));
        }
        if !front {
            ui.set_opacity(0.55);
        }
        let mut left = rect.left() + 14.0;
        if mac {
            left += lights(ui, rect, fixed, full, front, shut);
        }
        let mut c = ui.new_child(UiBuilder::new().id_salt("name").max_rect(rect.with_min_x(left)).layout(Layout::left_to_right(Align::Center)));
        c.spacing_mut().item_spacing.x = 8.0;
        name(&mut c);
        if mac || full {
            return;
        }
        let mut right = rect.right();
        let mut control = |ui: &mut Ui, tip: &str, close: bool, draw: &dyn Fn(&Ui, Rect, Stroke)| {
            let at = Rect::from_min_max(pos2(right - 46.0, rect.top()), pos2(right, rect.bottom() - 1.0));
            right -= 46.0;
            let r = ui.interact(at, ui.scope_id().with(tip), Sense::click());
            let down = r.is_pointer_button_down_on();
            let back = match (close, down) {
                _ if !r.hovered() => Color32::TRANSPARENT,
                (true, false) => Color32::from_rgb(0xd9, 0x3a, 0x3a),
                (true, true) => Color32::from_rgb(0xb8, 0x30, 0x30),
                (false, false) => white(0x14),
                (false, true) => white(0x0d),
            };
            ui.painter().rect_filled(at, 0.0, back);
            let ink = if !r.hovered() { MUTE } else if close { Color32::WHITE } else { INK };
            draw(ui, Rect::from_center_size(at.center(), Vec2::splat(10.0)), Stroke::new(1.0, ink));
            r.clicked()
        };
        let close = control(ui, "close", true, &|ui, b, pen| {
            ui.painter().line_segment([b.min, b.max], pen);
            ui.painter().line_segment([b.right_top(), b.left_bottom()], pen);
        });
        if close {
            shut();
        }
        if !fixed && control(ui, "size", false, &|ui, b, pen| {
            if big {
                let small = Rect::from_min_max(b.min + vec2(0.0, 2.0), b.max - vec2(2.0, 0.0));
                ui.painter().rect_stroke(small, 0.0, pen, egui::StrokeKind::Middle);
                ui.painter().line(vec![b.min + vec2(2.0, 2.0), b.min + vec2(2.0, 0.0), b.right_top(), b.right_bottom() - vec2(0.0, 2.0), b.max - vec2(2.0, 2.0)], pen);
            } else {
                ui.painter().rect_stroke(b, 0.0, pen, egui::StrokeKind::Middle);
            }
        }) {
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!big));
        }
        if control(ui, "small", false, &|ui, b, pen| {
            ui.painter().hline(b.x_range(), b.center().y.round() + 0.5, pen);
        }) {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
    });
}

/// The three round buttons of a Mac. Gives how wide they are.
fn lights(ui: &mut Ui, rect: Rect, fixed: bool, full: bool, front: bool, shut: &dyn Fn()) -> f32 {
    let n = if fixed { 2 } else { 3 };
    let place = |i: usize| pos2(rect.left() + 20.0 + i as f32 * 20.0, rect.center().y);
    let all = Rect::from_min_max(pos2(rect.left(), rect.top()), pos2(place(n - 1).x + 12.0, rect.bottom()));
    let over = ui.rect_contains_pointer(all);
    let ctx = ui.ctx().clone();
    for (i, color) in [BAD, WARN, FAST].into_iter().take(n).enumerate() {
        let c = place(i);
        let r = ui.interact(Rect::from_center_size(c, Vec2::splat(16.0)), ui.scope_id().with(("light", i)), Sense::click());
        ui.painter().circle_filled(c, 6.0, if front || over { color } else { white(0x38) });
        if over {
            let pen = Stroke::new(1.3, Color32::from_black_alpha(0xb0));
            let p = ui.painter();
            match i {
                0 => {
                    p.line_segment([c - vec2(2.3, 2.3), c + vec2(2.3, 2.3)], pen);
                    p.line_segment([c + vec2(-2.3, 2.3), c + vec2(2.3, -2.3)], pen);
                }
                1 => {
                    p.line_segment([c - vec2(3.0, 0.0), c + vec2(3.0, 0.0)], pen);
                }
                _ => {
                    p.line_segment([c - vec2(3.0, 0.0), c + vec2(3.0, 0.0)], pen);
                    p.line_segment([c - vec2(0.0, 3.0), c + vec2(0.0, 3.0)], pen);
                }
            }
        }
        if r.clicked() {
            match i {
                0 => shut(),
                1 => ctx.send_viewport_cmd(ViewportCommand::Minimized(true)),
                _ => ctx.send_viewport_cmd(ViewportCommand::Fullscreen(!full)),
            }
        }
    }
    all.width()
}

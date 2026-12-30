//! The first steps with a new board, over the pages.

use crate::desk::{Desk, Doing, Phase};
use crate::icon::{self, Icon};
use crate::kit::*;
use crate::pages::device::good_new;
use crate::pages::settings::{Browsers, set, system};
use crate::sheets::ImportLogins;
use crate::theme::*;
use egui::{Context, Id, Order, Rect, Sense, Ui, UiBuilder, pos2, vec2};
use espcrypt_core::t;

#[derive(Clone, Copy, Default, PartialEq, PartialOrd)]
pub enum Step {
    #[default]
    Welcome,
    Features,
    Protect,
    Passwords,
    Browser,
    Done,
}

const STEPS: [Step; 6] = [Step::Welcome, Step::Features, Step::Protect, Step::Passwords, Step::Browser, Step::Done];

#[derive(Default)]
pub struct SetupPage {
    /// Which time this is; another board starts from the beginning.
    round: u64,
    pub step: Step,
    new: String,
    again: String,
    /// The user chose to have no passphrase.
    open: bool,
    imported: bool,
    doing: Doing,
}

pub(super) fn heading(ui: &mut Ui, name: &str, text: &str) {
    words(name).size(24.0).bold().color(INK).center().show(ui);
    gap(ui, 6.0);
    words(text).size(14.0).color(MUTE).apart(1.5).center().show(ui);
    gap(ui, 22.0);
}

pub(super) fn mark(ui: &mut Ui, icon: Icon) {
    big_mark(ui, icon, 60.0);
    gap(ui, 18.0);
}

pub(super) fn wide(ui: &mut Ui, b: Button) -> bool {
    b.tall().full(ui).show(ui)
}

/// A screen over the pages, below the title bar.
pub(super) fn over(ctx: &Context, name: &'static str, add: impl FnOnce(&mut Ui, Rect)) {
    let screen = ctx.content_rect();
    let bar = ctx.data(|d| d.get_temp::<f32>(Id::unique("bar"))).unwrap_or(BAR);
    let room = Rect::from_min_max(screen.min + vec2(0.0, bar), screen.max);
    egui::Area::new(Id::unique(name)).order(Order::Background).fixed_pos(room.min).constrain(false).fade_in(false).show(ctx, |ui| {
        ui.set_clip_rect(room);
        ui.allocate_rect(room, Sense::click_and_drag());
        ui.painter().rect_filled(room, 0.0, BG);
        add(ui, room);
    });
}

/// What is in the middle of it, by how high it was the last time.
pub(super) fn middle(ui: &mut Ui, room: Rect, step: (&'static str, u8), add: impl FnOnce(&mut Ui)) {
    let middle = Rect::from_center_size(pos2(room.center().x, room.center().y - 4.0), vec2(448.0, room.height() - 96.0));
    let mut c = ui.new_child(UiBuilder::new().id_salt(step).max_rect(middle));
    let known = Id::unique(step);
    let high: f32 = c.data(|d| d.get_temp(known)).unwrap_or(320.0);
    egui::ScrollArea::vertical().auto_shrink(false).show(&mut c, |ui| {
        gap(ui, ((middle.height() - high) / 2.0).max(0.0));
        let top = ui.cursor().top();
        add(ui);
        let now = ui.min_rect().bottom() - top;
        if (now - high).abs() > 0.5 {
            ui.data_mut(|d| d.insert_temp(known, now));
            ui.ctx().request_discard("the height of a step");
        }
    });
}

impl SetupPage {
    pub fn show(&mut self, ctx: &Context, d: &Desk, round: u64, browsers: &mut Browsers) {
        if self.round != round {
            *self = SetupPage { round, ..Default::default() };
            browsers.done = false;
        }
        match self.doing.done() {
            Some("begin") => self.step = Step::Features,
            Some(how @ ("pin" | "skip")) => {
                self.new.clear();
                self.again.clear();
                (self.open, self.step) = (how == "skip", Step::Passwords);
            }
            _ => {}
        }
        over(ctx, "setup", |ui, room| {
            self.dots(ui, room);
            middle(ui, room, ("step", self.step as u8), |ui| self.step(ui, d, browsers));
            if self.step > Step::Welcome && self.step < Step::Done {
                self.foot(ui, d, room);
            }
        });
    }

    fn dots(&self, ui: &Ui, room: Rect) {
        let wide = |s: Step| if s == self.step { 24.0 } else { 6.0 };
        let all: f32 = STEPS.iter().map(|s| wide(*s) + 6.0).sum::<f32>() - 6.0;
        let mut x = room.center().x - all / 2.0;
        for s in STEPS {
            let color = if s == self.step { ACCENT } else if s < self.step { part(ACCENT, 60) } else { EDGE };
            ui.painter().rect_filled(Rect::from_min_size(pos2(x, room.top() + 24.0), vec2(wide(s), 6.0)), 3.0, color);
            x += wide(s) + 6.0;
        }
    }

    fn finish(d: &Desk) {
        d.set(|s| (s.setup.done, s.setup.running) = (true, false));
    }

    fn foot(&mut self, ui: &mut Ui, d: &Desk, room: Rect) {
        let line = Rect::from_min_max(pos2(room.left() + 24.0, room.bottom() - 48.0), room.max - vec2(24.0, 16.0));
        let mut c = ui.new_child(UiBuilder::new().id_salt("foot").max_rect(line).layout(egui::Layout::left_to_right(egui::Align::Center)));
        let back = match self.step {
            Step::Protect => Some(Step::Features),
            Step::Browser => Some(Step::Passwords),
            _ => None,
        };
        if let Some(to) = back
            && quiet(t!("Back")).on(!self.doing.on()).show(&mut c)
        {
            self.step = to;
        }
        c.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if quiet(t!("Skip setup")).on(!self.doing.on()).show(ui) {
                Self::finish(d);
            }
        });
    }

    fn step(&mut self, ui: &mut Ui, d: &Desk, browsers: &mut Browsers) {
        let (phase, busy) = (d.phase(), self.doing.on());
        match self.step {
            Step::Welcome => {
                mark(ui, icon::CHIP);
                heading(ui, t!("Welcome to your espvault"), t!("We set it up in 4 quick steps."));
                if !phase.connected() || phase == Phase::Reading {
                    centered(ui, |ui| working(ui, t!("Looking for your espvault…")));
                    gap(ui, 8.0);
                    hint(t!("Plug it in with the USB cable.")).center().show(ui);
                } else if wide(ui, primary(t!("Start")).spin(busy).on(!busy)) {
                    self.doing.flow(d, "begin", move |d| {
                        let good = phase != Phase::Storage || d.run("", |a| a.prepare_storage()).is_some();
                        d.look();
                        good
                    });
                }
            }
            Step::Features => {
                heading(ui, t!("What should it do?"), t!("You can change all of this later."));
                self.features(ui, d);
                gap(ui, 18.0);
                if wide(ui, primary(t!("Next"))) {
                    self.step = if matches!(phase, Phase::Setup | Phase::Storage) { Step::Protect } else { Step::Passwords };
                }
            }
            Step::Protect => self.protect(ui, d, phase, busy),
            Step::Passwords => {
                mark(ui, icon::PASSWORD);
                heading(ui, t!("Bring your passwords"), t!("Have them in Chrome, 1Password, Bitwarden or another app? Move them here in one go."));
                if wide(ui, button(t!("Choose a file…")).look(if self.imported { Look::Plain } else { Look::Primary })) {
                    self.imported = true;
                    d.open(ImportLogins::default());
                }
                gap(ui, 10.0);
                let next = if self.imported { primary(t!("Continue")) } else { quiet(t!("Not now")) };
                if wide(ui, next) {
                    self.step = if d.web { Step::Done } else { Step::Browser };
                }
            }
            Step::Browser => {
                mark(ui, icon::EXTERNAL);
                heading(ui, t!("Use it in your browser"), t!("Passwords fill in on websites, with one click."));
                browsers.show(ui, d);
                gap(ui, 18.0);
                let next = if browsers.done { primary(t!("Done, next")) } else { quiet(t!("Not now")) };
                if wide(ui, next) {
                    self.step = Step::Done;
                }
            }
            Step::Done => {
                mark(ui, icon::CHECK);
                let text = if self.open { t!("It is ready. You can add a passphrase any time.") } else { t!("It is protected and ready to use.") };
                heading(ui, t!("Success with your espvault!"), text);
                if wide(ui, primary(t!("Open my espvault"))) {
                    Self::finish(d);
                }
            }
        }
    }

    fn features(&self, ui: &mut Ui, d: &Desk) {
        let s = d.app.settings();
        group(ui, |g| {
            if let Some(v) = g.toggle(s.auto_connect, t!("Connect by itself"), t!("Finds your espvault when you plug it in"), true) {
                set(d, move |s| s.auto_connect = v);
            }
            if d.web {
                return;
            }
            let why = t!("Starts with {0}, ready when you need it", system());
            if let Some(v) = g.toggle(s.run_in_background, t!("Keep running in the background"), &why, true) {
                set(d, move |s| {
                    s.run_in_background = v;
                    if v {
                        s.no_start_at_login = false;
                    }
                });
            }
            if let Some(v) = g.toggle(s.notify_on_connect, t!("Tell me when it connects"), "", true) {
                set(d, move |s| s.notify_on_connect = v);
            }
            if let Some(v) = g.toggle(!s.no_browser_extension, t!("Work with the browser"), t!("Fills in passwords and codes on websites"), true) {
                set(d, move |s| s.no_browser_extension = !v);
            }
            if let Some(v) = g.toggle(!s.no_auto_update, t!("Update by itself"), t!("Keeps the app and your espvault safe and new"), true) {
                set(d, move |s| s.no_auto_update = !v);
            }
        });
    }

    fn protect(&mut self, ui: &mut Ui, d: &Desk, phase: Phase, busy: bool) {
        heading(ui, t!("Lock it with a passphrase"), t!("Pick something you can remember. There is no way to recover it."));
        let (mut enter, digits) = (false, d.status().only_digits());
        ui.add_enabled_ui(!busy, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            password(&mut self.new).large().id("new").hint(if digits { t!("Passphrase (4 or more digits)") } else { t!("Passphrase (4 or more characters)") }).show(ui);
            let r = password(&mut self.again).large().id("again").hint(t!("Type it again")).show(ui);
            enter = entered(ui, &r);
        });
        gap(ui, 12.0);
        let on = !busy && phase != Phase::Storage && good_new(&self.new, digits);
        if wide(ui, primary(t!("Set passphrase")).spin(self.doing.is("pin")).on(on)) || enter && on {
            if self.new != self.again {
                d.warn(t!("The two passphrases are not the same"));
            } else {
                let new = self.new.clone();
                self.doing.flow(d, "pin", move |d| {
                    let done = d.run("", |a| a.set_up_pin(&new));
                    d.look();
                    done.is_some()
                });
            }
        }
        let st = d.status();
        if !st.board_options || st.screen || d.see(|s| s.board().is_none_or(|b| b.remote())) {
            return;
        }
        gap(ui, 10.0);
        let skipping = self.doing.is("skip");
        if wide(ui, quiet(if skipping { t!("Press BOOT on the board…") } else { t!("Skip: use without a passphrase") }).spin(skipping).on(!busy)) {
            self.doing.flow(d, "skip", |d| {
                let done = d.run("", |a| a.turn_off_pin(""));
                d.look();
                done.is_some()
            });
        }
        gap(ui, 8.0);
        hint(t!("Without a passphrase, anyone who holds your espvault can use it.")).center().show(ui);
    }
}

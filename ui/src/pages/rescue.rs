//! A board that only has its recovery left, over the pages: getting its
//! firmware back comes before anything else.

use super::setup::{heading, mark, middle, over, wide};
use crate::desk::{Desk, Doing};
use crate::icon;
use crate::kit::*;
use crate::theme::*;
use egui::{Context, Ui};
use espcrypt_core::app::{Rescue, RescueStep};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;

#[derive(Default)]
pub struct RescuePage {
    doing: Doing,
}

impl RescuePage {
    pub fn show(&mut self, ctx: &Context, d: &Desk, r: &Rescue) {
        let step = match r.step {
            RescueStep::Waiting => 0,
            RescueStep::Busy(_) => 1,
            RescueStep::Starting => 2,
            RescueStep::Failed(_) => 3,
        };
        over(ctx, "rescue", |ui, room| middle(ui, room, ("rescue step", step), |ui| self.step(ui, d, r)));
    }

    fn step(&self, ui: &mut Ui, d: &Desk, r: &Rescue) {
        match &r.step {
            RescueStep::Waiting => {
                mark(ui, icon::REFRESH);
                heading(ui, t!("Your espvault needs its firmware back"), t!("An update was broken off. Everything on it is still there: keys, passwords and settings stay."));
                self.start(ui, d, t!("Restore now"));
                gap(ui, 10.0);
                hint(t!("It also starts by itself in a moment.")).center().show(ui);
            }
            RescueStep::Busy(part) => {
                mark(ui, icon::DOWNLOAD);
                heading(ui, t!("Putting the firmware back"), t!("Leave the cable in. This takes about a minute."));
                meter(ui, (*part > 0.0).then_some(*part), 6.0, ACCENT);
                gap(ui, 10.0);
                hint(format!("{}%", (part * 100.0) as u32)).center().show(ui);
            }
            RescueStep::Starting => {
                mark(ui, icon::CHECK);
                heading(ui, t!("The firmware is back"), t!("Your espvault starts and connects by itself."));
                centered(ui, |ui| working(ui, t!("Looking for your espvault…")));
            }
            RescueStep::Failed(why) => {
                mark(ui, icon::USB);
                heading(ui, t!("That did not work yet"), t!("Your data is safe. Unplug the espvault, plug it in again without pressing anything on it, and try once more."));
                note(ui, Tone::Warn, &capital(&tr(why)));
                gap(ui, 18.0);
                self.start(ui, d, t!("Try again"));
            }
        }
        if matches!(r.step, RescueStep::Waiting | RescueStep::Failed(_)) {
            gap(ui, 10.0);
            if wide(ui, quiet(t!("Later")).on(!self.doing.on())) {
                d.app.rescue_later();
            }
        }
    }

    fn start(&self, ui: &mut Ui, d: &Desk, name: &str) {
        let busy = self.doing.on();
        if wide(ui, primary(name).spin(busy).on(!busy)) {
            // What went wrong is shown here.
            self.doing.flow(d, "restore", |d| d.app.restore_board().is_ok());
        }
    }
}

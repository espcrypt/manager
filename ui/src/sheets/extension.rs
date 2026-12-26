//! Loading the browser extension by hand, for as long as the store does not
//! have it.

use crate::desk::Desk;
use crate::flows::copy;
use crate::frame::command_key;
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::t;

pub struct ExtensionSheet(pub String);

impl Pane for ExtensionSheet {
    fn title(&self) -> String {
        t!("Add espcrypt to your browser").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        hint(t!("You do this once. It takes about a minute.")).show(ui);
        step(ui, 1, t!("Go to the extensions page"), false);
        if primary(t!("Open my browser")).icon(icon::EXTERNAL).show(ui) {
            d.flow(|d| {
                d.run_say("", t!("Address copied"), |a| a.open_extensions_page());
            });
        }
        hint(t!("Click the address bar, press {0}V and then Enter. The address chrome://extensions is already copied.", command_key())).show(ui);
        step(ui, 2, t!("Turn on Developer mode"), false);
        hint(t!("The switch is at the top right of that page. In Edge it is on the left.")).show(ui);
        step(ui, 3, t!("Load espcrypt"), false);
        if button(t!("Copy the folder")).icon(icon::COPY).show(ui) {
            copy(d, self.0.clone());
        }
        hint(if cfg!(target_os = "macos") {
            t!("Then click “Load unpacked” on the page. Press ⇧⌘G, then ⌘V and Enter, and click Select.")
        } else {
            t!("Then click “Load unpacked” on the page. Click the box at the bottom of the window, press Ctrl+V and click Select Folder.")
        })
        .show(ui);
        hint(t!("Done? The purple espcrypt icon is behind the puzzle piece at the top of your browser.")).show(ui);
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Done"))) {
            d.close_sheet();
        }
    }
}

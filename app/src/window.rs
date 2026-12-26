//! The window. In the background there is none at all: it is made again when
//! it is needed, and goes on where it was.

use crate::front::Window;
use eframe::egui;
use espcrypt_ui::{Desk, Screens, theme};
use parking_lot::Mutex;
use std::sync::Arc;

struct Shown {
    front: Arc<Window>,
    screens: Option<Screens>,
    /// Where the pages go when the window closes.
    kept: Arc<Mutex<Option<Screens>>>,
}

impl Drop for Shown {
    fn drop(&mut self) {
        self.front.closed();
        *self.kept.lock() = self.screens.take();
    }
}

impl eframe::App for Shown {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.front.is_minimized(ui.input(|i| i.viewport().minimized.unwrap_or(false)));
        if let Some(s) = &mut self.screens {
            s.show(ui);
        }
    }

    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        theme::BG.to_normalized_gamma_f32()
    }
}

pub fn icon() -> egui::IconData {
    let Some(i) = espcrypt_ui::png_image(include_bytes!("../../build/trayicon.png")) else { return Default::default() };
    let [width, height] = i.resolution().map(|n| n as u32);
    egui::IconData { rgba: i.pixels().iter().flat_map(|p| p.to_srgba_unmultiplied()).collect(), width, height }
}

fn options() -> eframe::NativeOptions {
    let viewport = egui::ViewportBuilder::default()
        .with_title("espcrypt")
        .with_app_id("espcrypt")
        .with_icon(icon())
        .with_inner_size(theme::SIZE)
        // One size: the pages are made for it.
        .with_resizable(false)
        .with_maximize_button(false)
        .with_drag_and_drop(true);
    eframe::NativeOptions { viewport: bare(viewport), centered: true, ..Default::default() }
}

/// Without the title bar of the system: the pages draw their own.
pub fn bare(viewport: egui::ViewportBuilder) -> egui::ViewportBuilder {
    if cfg!(target_os = "macos") {
        viewport.with_fullsize_content_view(true).with_titlebar_shown(false).with_title_shown(false).with_titlebar_buttons_shown(false)
    } else {
        viewport.with_decorations(false)
    }
}

/// Shows the window whenever it is wanted, until the program ends.
pub fn run(front: &Arc<Window>, desk: &Desk) {
    let kept = Arc::new(Mutex::new(None));
    #[cfg(target_os = "macos")]
    let mut had = false;
    loop {
        #[cfg(not(target_os = "macos"))]
        let wanted = front.wait();
        // There the menu bar and the Finder want an answer without a window too.
        #[cfg(target_os = "macos")]
        let wanted = crate::mac::wait(front, std::mem::replace(&mut had, true));
        if !wanted {
            return;
        }
        let (f, d, k) = (front.clone(), desk.clone(), kept.clone());
        let made: eframe::AppCreator<'_> = Box::new(move |c| {
            #[cfg(windows)]
            f.opened(&c.egui_ctx, crate::win::dress(c));
            #[cfg(not(windows))]
            f.opened(&c.egui_ctx, 0);
            #[cfg(target_os = "macos")]
            crate::mac::to_front();
            let screens = match k.lock().take() {
                Some(mut s) => {
                    Screens::enter(&mut s, &c.egui_ctx);
                    s
                }
                None => Screens::new(d, &c.egui_ctx),
            };
            Ok(Box::new(Shown { front: f, screens: Some(screens), kept: k }))
        });
        #[cfg(target_os = "macos")]
        let r = crate::mac::run(options(), made);
        #[cfg(not(target_os = "macos"))]
        let r = eframe::run_native("espcrypt", options(), made);
        if let Err(e) = r {
            front.closed();
            let text = espcrypt_core::t!("The window could not be opened: {0}\n\nespcrypt needs a graphics driver with OpenGL.", e);
            rfd::MessageDialog::new().set_level(rfd::MessageLevel::Error).set_title("espcrypt").set_description(text).show();
            return;
        }
        desk.refuse();
        if front.ending() || !desk.app.settings().run_in_background {
            return;
        }
    }
}

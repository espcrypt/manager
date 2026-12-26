//! What the app asks of its window.

use crate::tray::Icon;
use anyhow::{Context, Result, bail};
use eframe::egui;
use espcrypt_core::app::{Event, Files, Front};
use espcrypt_ui::Desk;
use parking_lot::{Condvar, Mutex};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering::SeqCst};

/// What the thread of the window has to do.
#[derive(Default)]
struct Want {
    window: bool,
    end: bool,
}

#[derive(Default)]
pub struct Window {
    desk: OnceLock<Desk>,
    icon: OnceLock<Icon>,
    want: Mutex<Want>,
    changed: Condvar,
    now: Mutex<Option<egui::Context>>,
    minimized: AtomicBool,
    /// The window for the system, 0 when there is none.
    pub handle: AtomicIsize,
    clipboard: Mutex<Option<arboard::Clipboard>>,
    screens: crate::screen::Windows,
}

impl Window {
    pub fn begin(&self, desk: Desk) {
        let _ = self.desk.set(desk);
    }

    pub fn icon(&self, icon: Icon) {
        let _ = self.icon.set(icon);
    }

    /// The program stops.
    pub fn end(&self) {
        if let Some(i) = self.icon.get() {
            i.remove();
        }
    }

    /// Asks for a window, without making it come to the front.
    pub fn wish(&self) {
        self.want.lock().window = true;
        self.changed.notify_all();
        #[cfg(target_os = "macos")]
        crate::mac::wake();
    }

    /// Whether there has to be a window now, without waiting. False: the program ends.
    #[cfg(target_os = "macos")]
    pub fn wanted(&self) -> Option<bool> {
        let mut w = self.want.lock();
        (std::mem::take(&mut w.window) || w.end).then_some(!w.end)
    }

    /// Waits until there has to be a window. False: the program ends.
    #[cfg(not(target_os = "macos"))]
    pub fn wait(&self) -> bool {
        let mut w = self.want.lock();
        while !w.window && !w.end {
            self.changed.wait(&mut w);
        }
        w.window = false;
        !w.end
    }

    pub fn ending(&self) -> bool {
        self.want.lock().end
    }

    pub fn opened(&self, ctx: &egui::Context, handle: isize) {
        self.handle.store(handle, SeqCst);
        self.minimized.store(false, SeqCst);
        *self.now.lock() = Some(ctx.clone());
    }

    pub fn closed(&self) {
        *self.now.lock() = None;
        self.handle.store(0, SeqCst);
        if let Some(d) = self.desk.get() {
            d.detach();
        }
    }

    pub fn is_minimized(&self, on: bool) {
        self.minimized.store(on, SeqCst);
    }

    fn command(&self, c: egui::ViewportCommand) {
        if let Some(ctx) = &*self.now.lock() {
            ctx.send_viewport_cmd(c);
            ctx.request_repaint();
        }
    }

    fn dialog(&self, f: Files) -> rfd::FileDialog {
        let mut d = rfd::FileDialog::new().set_title(&f.title).set_can_create_directories(true);
        if !f.folder.is_empty() {
            d = d.set_directory(&f.folder);
        }
        if !f.name.is_empty() {
            d = d.set_file_name(&f.name);
        }
        for (name, pattern) in &f.filters {
            let ends: Vec<&str> = pattern.split(';').map(|p| p.trim_start_matches("*.")).collect();
            d = d.add_filter(name, &ends);
        }
        #[cfg(windows)]
        if let Some(w) = crate::win::Parent::new(self.handle.load(SeqCst)) {
            d = d.set_parent(&w);
        }
        d
    }

    fn with_clipboard<T>(&self, f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>) -> Result<T> {
        let mut c = self.clipboard.lock();
        if c.is_none() {
            *c = Some(arboard::Clipboard::new().context("the clipboard cannot be used")?);
        }
        let Some(open) = c.as_mut() else { bail!("the clipboard cannot be used") };
        Ok(f(open)?)
    }
}

fn text(p: std::path::PathBuf) -> String {
    p.to_string_lossy().into_owned()
}

impl Front for Window {
    fn emit(&self, e: Event) {
        if let Some(d) = self.desk.get() {
            d.event(e);
        }
    }

    fn open_file(&self, f: Files) -> Result<Option<String>> {
        Ok(self.dialog(f).pick_file().map(text))
    }

    fn open_files(&self, f: Files) -> Result<Vec<String>> {
        Ok(self.dialog(f).pick_files().unwrap_or_default().into_iter().map(text).collect())
    }

    fn open_folder(&self, f: Files) -> Result<Option<String>> {
        Ok(self.dialog(f).pick_folder().map(text))
    }

    fn save_file(&self, f: Files) -> Result<Option<String>> {
        Ok(self.dialog(f).save_file().map(text))
    }

    fn ask(&self, title: &str, message: &str, buttons: &[&str]) -> usize {
        let Some(d) = self.desk.get() else { return buttons.len() - 1 };
        self.show();
        let yes = d.ask(espcrypt_ui::desk::ask(title, message, buttons[0]).careful(buttons[buttons.len() - 1]));
        if yes { 0 } else { buttons.len() - 1 }
    }

    fn clipboard(&self) -> Result<String> {
        match self.with_clipboard(|c| c.get_text()) {
            Err(e) if matches!(e.downcast_ref(), Some(arboard::Error::ContentNotAvailable)) => Ok(String::new()),
            r => r,
        }
    }

    fn set_clipboard(&self, text: &str, secret: bool) -> Result<()> {
        self.with_clipboard(|c| {
            if text.is_empty() {
                return c.clear();
            }
            let set = c.set();
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                if secret { set.exclude_from_cloud().exclude_from_history() } else { set }
            };
            #[cfg(target_os = "macos")]
            let set = {
                use arboard::SetExtApple;
                if secret { set.exclude_from_history() } else { set }
            };
            #[cfg(target_os = "linux")]
            let set = {
                use arboard::SetExtLinux;
                if secret { set.exclude_from_history() } else { set }
            };
            set.text(text)
        })
    }

    fn in_view(&self) -> bool {
        #[cfg(windows)]
        return crate::win::in_view(self.handle.load(SeqCst));
        #[cfg(target_os = "macos")]
        if crate::mac::hidden() {
            return false;
        }
        #[cfg(not(windows))]
        return self.now.lock().is_some() && !self.minimized.load(SeqCst);
    }

    fn show(&self) {
        if self.now.lock().is_none() {
            return self.wish();
        }
        #[cfg(target_os = "macos")]
        crate::mac::to_front();
        #[cfg(windows)]
        crate::win::to_front(self.handle.load(SeqCst));
        #[cfg(not(windows))]
        for c in [egui::ViewportCommand::Minimized(false), egui::ViewportCommand::Visible(true), egui::ViewportCommand::Focus] {
            self.command(c);
        }
    }

    fn close(&self) {
        // The program goes on; see window::run.
        self.command(egui::ViewportCommand::Close);
    }

    fn quit(&self) {
        self.want.lock().end = true;
        self.changed.notify_all();
        #[cfg(target_os = "macos")]
        crate::mac::wake();
        self.command(egui::ViewportCommand::Close);
    }

    fn screen(&self, id: &str, name: &str, path: &str) -> Result<()> {
        self.screens.show(id, name, path)
    }

    #[cfg(windows)]
    fn drag_out(&self, files: &[std::path::PathBuf], fetch: &(dyn Fn() -> Result<()> + Sync)) -> Result<bool> {
        crate::drag::out(self.handle.load(SeqCst), files, fetch)
    }

    fn notifications(&self) -> Result<()> {
        self.icon.get().context("there is no icon next to the clock")?.can_notify()
    }

    fn notify(&self, title: &str, body: &str, page: &'static str) -> Result<()> {
        self.icon.get().context("there is no icon next to the clock")?.notify(title, body, page)
    }
}

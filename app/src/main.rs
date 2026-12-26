//! The app: one window with the pages, and an icon next to the clock.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod drag;
mod front;
#[cfg(target_os = "macos")]
mod mac;
mod one;
mod screen;
mod tray;
mod window;
#[cfg(windows)]
mod win;

use espcrypt_core::app::{self, App, BACKGROUND};
use espcrypt_core::{apart, server};
use espcrypt_ui::Desk;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if let Some(code) = apart::run(&args) {
        std::process::exit(code);
    }
    if args.first().is_some_and(|a| a == screen::ARG) {
        std::process::exit(screen::run());
    }
    if let Some(origin) = app::browser_origin(&args) {
        return app::run_host(&origin);
    }
    // Before looking for another espcrypt: a right click on many files starts many.
    let Some(args) = app::from_menu(args) else { return };
    let first = match one::first(&args) {
        one::Start::First(f) => f,
        one::Start::Told => return,
    };
    let front = Arc::new(front::Window::default());
    let app = App::new(front.clone(), false);
    let desk = Desk::new(app.clone(), false, false);
    front.begin(desk.clone());
    if let Err(e) = server::guard() {
        app.log("warn", format!("Open vaults stay open when espcrypt stops by accident: {e:#}"));
    }
    let background = args.iter().any(|a| a == BACKGROUND);
    #[cfg(target_os = "macos")]
    mac::start(&front, &app, background);
    let icon = tray::start(&front, &app);
    front.icon(icon);
    if !background {
        front.wish();
    }
    app.open_args(&args);
    app.start();
    let (a, f) = (app.clone(), front.clone());
    first.listen(move |args| {
        if !a.open_args(&args) && !args.iter().any(|x| x == BACKGROUND) {
            use app::Front;
            f.show();
        }
    });
    window::run(&front, &desk);
    app.stop();
    front.end();
}

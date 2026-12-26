//! espcrypt in a terminal: commands, pages to walk through, and --web.

mod common;
mod settings;
mod tui;
mod wireless;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if let Some(code) = espcrypt_core::apart::run(&args) {
        std::process::exit(code);
    }
    if args.first().is_some_and(|a| a == "--web") { espcrypt_web::run(&args[1..]) } else { tui::run() }
}

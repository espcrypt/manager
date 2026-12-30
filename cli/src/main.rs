//! espcrypt in a terminal: commands, pages to walk through, and --web.

mod backups;
mod between;
mod board;
mod card;
mod certs;
mod codes;
mod common;
mod files;
mod filetypes;
mod firmware;
mod items;
mod keys;
mod link;
mod mirror;
mod passkeys;
mod passwords;
mod server;
mod settings;
mod ssh;
mod tui;
mod update;
mod vaults;
mod vm;
mod wireless;

use anyhow::{Result, bail};
use common::*;
use espcrypt_core::app::App;
use espcrypt_core::release::VERSION;
use espcrypt_core::webext::{self, Browser};
use std::io::IsTerminal;

const USAGE: &str = include_str!("help/usage.txt");

fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if let Some(code) = espcrypt_core::apart::run(&args) {
        std::process::exit(code);
    }
    if let Err(e) = start(&args) {
        end_report();
        say!("error: {}", App::plain(&e));
        if args.iter().any(|a| a == "--pause") && interactive() {
            ask!("Press Enter to close this window ");
            let _ = read_line();
        }
        std::process::exit(1);
    }
}

fn start(args: &[String]) -> Result<()> {
    match arg(args, 0) {
        "" if interactive() && std::io::stdout().is_terminal() => return tui::run(),
        "" => {
            server::print(USAGE);
            return Ok(());
        }
        "--web" | "web" => return espcrypt_web::run(&args[1..]),
        _ => {}
    }
    let mut words = take_flags(args);
    if words.is_empty() {
        words.push("status".into());
    }
    if let Some(done) = alone(&words) {
        return done;
    }
    let bs = boards()?;
    let done = with_boards(&bs, &words);
    close_all(&bs);
    done
}

/// Does a command on boards that are open already.
pub fn run_on(bs: &Boards, words: &[String]) -> Result<()> {
    let done = alone(words).unwrap_or_else(|| with_boards(bs, words));
    close_extra();
    done
}

/// The commands that find their own board, or need none.
fn alone(words: &[String]) -> Option<Result<()>> {
    let a = rest(words, 1);
    let print = |text: &str| {
        server::print(text);
        Ok(())
    };
    let cmd = arg(words, 0);
    if ["--help", "-h"].contains(&arg(a, 0)) {
        return Some(print(match cmd {
            "passwords" => passwords::USAGE,
            "server" => server::USAGE,
            "vm" => vm::USAGE,
            _ => USAGE,
        }));
    }
    Some(match cmd {
        "version" | "--version" | "-v" => print(&format!("espcrypt {VERSION}")),
        "help" | "--help" | "-h" => print(USAGE),
        "vaults" => vaults::list(),
        "paired" => wireless::paired(),
        "scan" => wireless::scan(),
        "agent" => ssh::agent_command(a),
        "pam" => passkeys::pam(a),
        "ssh-config" => ssh::config_command(a),
        "veracrypt" => vaults::veracrypt(),
        "filetypes" => filetypes::command(a),
        "ports" => firmware::ports(),
        "chip" => firmware::chip(a),
        "firmware" => firmware::releases(),
        "install" | "flash" => firmware::install(a),
        "settings" => settings::command(a),
        "passwords" if arg(a, 0) == "help" => print(passwords::USAGE),
        "self-update" => update::itself(a),
        "app-update" => update::app(),
        "extension" => extension(a),
        "backup" if arg(a, 0) == "show" => backups::show(&a[1..]),
        _ => return None,
    })
}

/// For the build of a release: writes the browser extension in a folder.
fn extension(a: &[String]) -> Result<()> {
    let (b, dir) = match (arg(a, 0), arg(a, 1)) {
        ("chrome", d) if !d.is_empty() => (Browser::Chrome, d),
        ("firefox", d) if !d.is_empty() => (Browser::Firefox, d),
        ("safari", d) if !d.is_empty() => (Browser::Safari, d),
        _ => bail!("use: espcrypt extension <chrome|firefox|safari> <folder>"),
    };
    // "0.0.161" makes version 0.5.2 of the extension 0.5.2.161.
    webext::write(b, if VERSION == "dev" { "" } else { VERSION }, dir.as_ref()).map(drop)
}

fn with_boards(bs: &Boards, words: &[String]) -> Result<()> {
    let a = rest(words, 1);
    let run = match arg(words, 0) {
        "status" => board::status,
        "info" => board::info,
        "unlock" => board::unlock,
        "lock" => board::lock,
        "setup" => board::setup,
        "passphrase" => board::passphrase_command,
        "wipe-code" => board::wipe_code,
        "confirm" => board::confirm,
        "reset" => board::reset,
        "health" => board::health,
        "led" => board::led,
        "usage" => board::usage,
        "secure-boot" => board::secure_boot,
        "passwords" => passwords::command,
        "codes" => codes::command,
        "keys" => items::keys,
        "keyfiles" => items::keyfiles,
        "ssh" => ssh::command,
        "ssh-new" => return ssh::new(bs, arg(a, 0), arg(a, 1), ""),
        "rsa" => keys::command,
        "cert" => certs::command,
        "codesign" => certs::codesign,
        "passkeys" => passkeys::command,
        "vault" => vaults::command,
        "open" => vaults::open,
        "close" => vaults::close,
        "encrypt" => files::encrypt,
        "decrypt" => files::decrypt,
        "wifi" => wireless::wifi,
        "ble" => wireless::ble,
        "pair" => wireless::pair,
        "unpair" => wireless::unpair,
        "vm" => vm::command,
        "server" => server::command,
        "card" => card::command,
        "mirror" => mirror::command,
        "sync" => mirror::sync,
        "backup" => backups::command,
        "restore" => backups::restore,
        "update" => firmware::update,
        cmd => bail!("unknown command {cmd:?} (espcrypt help)"),
    };
    run(a, bs)
}

//! The service that shows vaults as drives on Windows, without the rest of
//! espcrypt: so what runs with all rights stays small. The app and the command
//! have it packed in them, see core/build.rs.

#![windows_subsystem = "windows"]

use espcrypt_core::drive;

fn main() {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    std::process::exit(if drive::is_helper(&args) { drive::run_helper(&args) } else { 2 });
}

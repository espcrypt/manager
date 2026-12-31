//! What the app, the command line, the website and the browser extension have in
//! common: everything that needs no computer around it.

pub mod air;
pub mod asn1;
pub mod backup;
pub mod board;
pub mod certs;
pub mod csv;
pub mod errors;
pub mod firmware;
pub mod gocrypt;
pub mod health;
pub mod i18n;
pub mod keys;
pub mod link;
pub mod passkey;
pub mod passwords;
pub mod sealed;
pub mod server;
pub mod slots;
pub mod ssh_cert;
pub mod static_keys;
pub mod time;
pub mod util;
pub mod veracrypt;
pub mod zip;

pub use anyhow::{Context, Result, anyhow, bail};
pub use errors::Known;

/// Items of the board that are no keyfile: the secret of a server, the key for
/// loose files (see sealed), and the secret to receive files with.
pub const SERVER_APP: &str = "SERVER";
pub const FILES_APP: &str = "FILE";
pub const SEND_APP: &str = "SEND";

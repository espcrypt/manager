//! Everything espcrypt does, without a screen: shared by the app and the
//! command line.

pub mod apart;
pub mod app;
pub mod asn1;
pub mod away;
pub mod backup;
pub mod board;
pub mod certs;
pub mod config;
pub mod csv;
pub mod drive;
#[cfg(windows)]
pub mod elevate;
pub mod errors;
pub mod esp;
pub mod firmware;
pub mod gocrypt;
pub mod health;
pub mod http;
pub mod httpd;
pub mod i18n;
#[cfg(windows)]
pub mod iscsi;
pub mod keys;
pub mod link;
pub mod linuxsys;
pub mod machine;
#[cfg(target_os = "macos")]
pub mod nfs;
pub mod packed;
pub mod pam;
pub mod passkey;
pub mod passwords;
pub mod pipe;
pub mod proc;
pub mod quick_unlock;
#[cfg(windows)]
pub mod registry;
pub mod release;
pub mod sealed;
pub mod serial;
pub mod server;
pub mod sign;
pub mod slots;
pub mod ssh;
pub mod static_keys;
pub mod tailscale;
pub mod time;
pub mod tls;
pub mod util;
pub mod vault;
pub mod veracrypt;
pub mod webext;
pub mod zip;

// Only for what Cargo.toml says about them.
use {log as _, tracing as _};

pub use anyhow::{Context, Result, anyhow, bail};
pub use errors::Known;

//! Everything espcrypt does, without a screen: shared by the app and the
//! command line.

pub mod apart;
pub mod app;
pub mod away;
pub mod backup;
pub mod board;
pub mod config;
pub mod drive;
#[cfg(windows)]
pub mod elevate;
pub mod esp;
pub mod firmware;
pub mod gocrypt;
pub mod http;
pub mod httpd;
pub mod i18n;
#[cfg(windows)]
pub mod iscsi;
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
pub mod tls;
pub mod util;
pub mod vault;
pub mod veracrypt;
pub mod webext;

// Only for what Cargo.toml says about them.
use {log as _, tracing as _};

pub use anyhow::{Context, Result, anyhow, bail};
pub use errors::Known;
pub use espcrypt_shared::{asn1, certs, csv, errors, health, keys, link, t, time, zip};

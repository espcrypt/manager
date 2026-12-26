//! Everything espcrypt does, without a screen: shared by the app and the
//! command line.

pub mod asn1;
pub mod backup;
pub mod board;
pub mod config;
pub mod csv;
pub mod errors;
pub mod esp;
pub mod firmware;
pub mod http;
pub mod keys;
pub mod link;
pub mod linuxsys;
pub mod passkey;
pub mod passwords;
pub mod proc;
pub mod serial;
pub mod slots;
pub mod time;
pub mod util;
pub mod vault;
pub mod veracrypt;
pub mod zip;

pub use anyhow::{Context, Result, anyhow, bail};
pub use errors::Known;

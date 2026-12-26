//! Everything espcrypt does, without a screen: shared by the app and the
//! command line.

pub mod asn1;
pub mod board;
pub mod config;
pub mod errors;
pub mod esp;
pub mod firmware;
pub mod http;
pub mod keys;
pub mod passkey;
pub mod serial;
pub mod time;
pub mod util;

pub use anyhow::{Context, Result, anyhow, bail};
pub use errors::Known;

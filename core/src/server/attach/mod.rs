//! Shows a live vault to this computer as something that VeraCrypt can mount.
//! Windows reads it through iSCSI, Linux through a FUSE file and macOS through
//! a local NFS share.

#[cfg_attr(windows, path = "windows.rs")]
#[cfg_attr(target_os = "macos", path = "macos.rs")]
#[cfg_attr(target_os = "linux", path = "linux.rs")]
mod system;

#[cfg(windows)]
pub use system::mounted;
pub use system::{attach, drop_folder};

use anyhow::Result;
use std::path::PathBuf;

/// Every system has a live disk now; the name of the folder tells the process.
pub const PREFIX: &str = "espcrypt-live-";
pub const FILE: &str = "vault.hc";

/// What VeraCrypt mounts, and how to take it away again.
pub struct Attached {
    pub device: String,
    pub detach: Box<dyn FnOnce() -> Result<()> + Send>,
}

#[cfg(not(windows))]
pub fn mounted(_device: &str, _drive: &str) {}

fn folder() -> Result<PathBuf> {
    Ok(tempfile::Builder::new().prefix(&format!("{PREFIX}{}-", std::process::id())).tempdir()?.keep())
}

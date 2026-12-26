use anyhow::{Result, bail};
use std::path::Path;

pub const NAME: &str = "";

pub fn available() -> bool {
    false
}

pub fn seal(_path: &Path, _secret: &[u8]) -> Result<()> {
    bail!("not available on this system")
}

pub fn open(_path: &Path, _reason: &str) -> Result<Vec<u8>> {
    bail!("not available on this system")
}

//! Socket files, which Windows has too.

use anyhow::{Result, bail};
pub use socket2::Socket;
use socket2::{Domain, SockAddr, Type};
use std::path::Path;
use std::time::Duration;

pub fn listen(path: &Path) -> Result<Socket> {
    let s = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    s.bind(&SockAddr::unix(path)?)?;
    s.listen(8)?;
    Ok(s)
}

pub fn connect(path: &Path, within: Duration) -> Result<Socket> {
    if path.as_os_str().is_empty() {
        bail!("there is no socket");
    }
    let s = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    s.connect_timeout(&SockAddr::unix(path)?, within)?;
    // Windows gives back a socket that does not wait.
    s.set_nonblocking(false)?;
    Ok(s)
}

//! Where the pages are, who may be there, and that there is one of us.

use anyhow::{Context, Result, bail};
use espcrypt_core::{config, util};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

const PORT: u16 = 7773;
const GREETING: &[u8] = b"espcrypt-web";

/// Reads what follows --web: nothing, a port, or an address and a port.
pub fn read(s: &str) -> Result<SocketAddr> {
    let s = s.trim();
    let (host, port) = if s.is_empty() {
        ("127.0.0.1", PORT.to_string())
    } else if s.parse::<i64>().is_ok() {
        ("127.0.0.1", s.to_string())
    } else {
        let (host, port) = match s.strip_prefix('[') {
            Some(v6) => v6.split_once("]:"),
            None => s.split_once(':').filter(|p| !p.1.contains(':')),
        }
        .filter(|p| !p.0.is_empty())
        .with_context(|| format!("{s:?} is not an address: give a port (3000), or an address with a port (0.0.0.0:3000 for the whole network, [::]:3000 with IPv6)"))?;
        (host, port.to_string())
    };
    let host = if host == "localhost" { "127.0.0.1" } else { host };
    let ip: IpAddr = host.parse().ok().with_context(|| format!("{host:?} is not an IP address"))?;
    let port = port.parse().ok().filter(|p| *p > 0).with_context(|| format!("{port:?} is not a port: give a number from 1 to 65535"))?;
    Ok(SocketAddr::new(ip, port))
}

/// The addresses of this computer that lead to a server at this one.
pub fn hosts(at: IpAddr) -> Vec<IpAddr> {
    if !at.is_unspecified() {
        return vec![at];
    }
    let all = if_addrs::get_if_addrs().unwrap_or_default();
    all.iter().map(|i| i.ip()).filter(|ip| match ip {
        IpAddr::V4(v) => !v.is_link_local(),
        IpAddr::V6(v) => at.is_ipv6() && !v.is_unicast_link_local(),
    })
    .collect()
}

pub fn listen(at: SocketAddr) -> Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let open = || -> std::io::Result<TcpListener> {
        let s = Socket::new(Domain::for_address(at), Type::STREAM, Some(Protocol::TCP))?;
        if at.is_ipv6() {
            // Every address of this computer, also the old ones.
            s.set_only_v6(!at.ip().is_unspecified())?;
        }
        #[cfg(unix)]
        s.set_reuse_address(true)?;
        s.bind(&at.into())?;
        s.listen(128)?;
        Ok(s.into())
    };
    open().with_context(|| format!("port {} cannot be used, perhaps another program has it", at.port()))
}

/// Two would fight over the boards and the settings.
pub struct Only {
    file: PathBuf,
}

impl Drop for Only {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

/// The port in the file is held by the one that runs, so a crash leaves nothing
/// locked.
pub fn only_one() -> Result<Only> {
    let file = config::dir().join("web.lock");
    let port = std::fs::read_to_string(&file).ok().and_then(|p| p.trim().parse::<u16>().ok());
    if let Some(mut c) = port.and_then(|p| TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, p).into(), Duration::from_secs(1)).ok()) {
        let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
        let mut hello = [0; GREETING.len()];
        if c.read_exact(&mut hello).is_ok() && hello == GREETING {
            bail!("espcrypt --web already runs on this computer; stop that one first (Ctrl+C in its terminal)");
        }
    }
    std::fs::create_dir_all(config::dir())?;
    let app = File::options().create(true).truncate(false).write(true).open(config::dir().join("app.lock")).ok();
    if old_app() || app.as_ref().is_some_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))) {
        bail!("the espcrypt app is running and has the boards and the settings: quit it first (also in the tray), or use its own window");
    }
    // Only looked at: the app does not wait for this one.
    drop(app);
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    util::write_file(&file, l.local_addr()?.port().to_string().as_bytes())?;
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let _ = c.write_all(GREETING);
        }
    });
    Ok(Only { file })
}

/// An app from before it had a lock.
fn old_app() -> bool {
    let run = |name: &str, args: &[&str]| {
        let mut c = std::process::Command::new(name);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
        c.args(args).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()
    };
    if cfg!(windows) {
        let name = "espcrypt-app.exe";
        run("tasklist", &["/FI", &format!("IMAGENAME eq {name}"), "/NH"]).is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains(name))
    } else if cfg!(target_os = "macos") {
        run("pgrep", &["-f", "/(espcrypt|ESP Crypt).app/Contents/MacOS/"]).is_some_and(|o| o.status.success())
    } else {
        run("pgrep", &["-x", "espcrypt-app"]).is_some_and(|o| o.status.success())
    }
}

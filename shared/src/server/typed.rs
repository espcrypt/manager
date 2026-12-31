//! What somebody types about a server: where it is, who signs in, and the folder
//! for espcrypt.

use anyhow::{Result, bail};
use std::net::IpAddr;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Address {
    pub host: String,
    pub port: i64,
}

pub fn port_text(port: i64) -> String {
    if port == 22 || port == 0 { String::new() } else { format!(":{port}") }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            a if a.host.is_empty() || a.port == 22 || a.port == 0 => f.write_str(&a.host),
            a if a.host.contains(':') => write!(f, "[{}]:{}", a.host, a.port),
            a => write!(f, "{}:{}", a.host, a.port),
        }
    }
}

impl Address {
    pub fn new(host: &str, port: i64) -> Address {
        Address { host: host.into(), port }
    }

    pub fn same(&self, b: &Address) -> bool {
        self.host.eq_ignore_ascii_case(&b.host) && self.port == b.port
    }

    /// Checks an address that somebody typed; the port may be behind it. Gives
    /// what was before an @.
    pub fn clean(&mut self) -> Result<String> {
        let mut host = self.host.trim().to_string();
        let mut user = String::new();
        if let Some((u, h)) = host.clone().split_once('@') {
            (user, host) = (u.into(), h.into());
        }
        let with_port = host.matches(':').count() == 1 || host.starts_with('[') && !host.ends_with(']');
        if with_port && let Some((h, p)) = host.clone().rsplit_once(':') {
            self.port = p.parse().unwrap_or(-1);
            host = h.into();
        }
        self.host = host.trim_start_matches('[').trim_end_matches(']').into();
        let ok = |c: char| c.is_ascii_alphanumeric() || ".:_%-".contains(c);
        if self.host.is_empty() || !self.host.chars().all(ok) {
            bail!("type the address of the server: a name or an IP address");
        }
        if self.port == 0 {
            self.port = 22;
        }
        if !(1..=65535).contains(&self.port) {
            bail!("the port is a number from 1 to 65535");
        }
        Ok(user)
    }

    /// Whether it looks like one that only works inside a network at home. It
    /// only decides in which box of the form it is shown.
    pub fn inside(&self) -> bool {
        match self.host.split('%').next().unwrap_or_default().parse() {
            Ok(IpAddr::V4(ip)) => return ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            Ok(IpAddr::V6(ip)) => return ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
            Err(_) => {}
        }
        let host = self.host.trim_end_matches('.').to_lowercase();
        !host.contains('.') || [".local", ".lan", ".home", ".internal", ".home.arpa", ".fritz.box"].iter().any(|e| host.ends_with(e))
    }
}

pub fn check_user(user: &str) -> Result<()> {
    let name = user.strip_suffix('$').unwrap_or(user);
    let first = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !name.starts_with(first) || !name.chars().all(|c| first(c) || ".@\\-".contains(c)) {
        bail!("type the user name on the server");
    }
    Ok(())
}

pub fn check_folder(folder: &str) -> Result<()> {
    if folder.contains("..") || !folder.chars().all(|c| c.is_ascii_alphanumeric() || "._/@+ ~-".contains(c)) {
        bail!("use only letters, numbers, spaces and . _ - / in the folder name");
    }
    Ok(())
}

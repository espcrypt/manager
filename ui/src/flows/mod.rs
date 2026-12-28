//! What the buttons do. These run in a thread of their own and may ask the
//! user something in between.

pub mod copies;
pub mod files;
pub mod items;
pub mod machines;
pub mod servers;
pub mod vaults;

use crate::desk::Desk;
use espcrypt_core::server::View as Server;
use espcrypt_core::t;

/// The last part of a path, of any system.
pub fn name_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

pub fn folder_of(path: &str) -> &str {
    path.rfind(['/', '\\']).map_or("", |i| &path[..i.max(1)])
}

/// Opens a page in the browser.
pub fn browse(d: &Desk, url: &str) {
    d.open_url(url);
}

pub fn copy(d: &Desk, text: String) {
    d.flow(move |d| {
        d.run_say("", espcrypt_core::t!("Copied"), |a| a.copy(&text));
    });
}

fn address(host: &str, port: i64) -> String {
    if port == 22 || port == 0 { host.into() } else { format!("{host}:{port}") }
}

/// The address of a server that is in use, or else its first one.
pub fn server_address(s: &Server) -> String {
    if s.via == "outside" { address(&s.outside, s.outside_port) } else { address(&s.host, s.port) }
}

/// The addresses of a server that has two of them.
pub fn server_addresses(s: &Server) -> Option<[String; 2]> {
    (!s.outside.is_empty()).then(|| [address(&s.host, s.port), address(&s.outside, s.outside_port)])
}

/// A server in a list to choose from: its name with the address behind it.
pub fn server_title(s: &Server) -> String {
    if s.host.is_empty() || s.name == s.host { s.name.clone() } else { format!("{} ({})", s.name, server_address(s)) }
}

/// The page of a site.
pub fn site_url(url: &str) -> String {
    if url.is_empty() || url.contains("://") { url.into() } else { format!("https://{url}") }
}

/// Where the browser extension starts a new password for an account: it knows
/// the page of the site for that, and saves the new one.
pub fn change_url(id: i64, urls: &[String]) -> Option<String> {
    urls.iter().find_map(|u| {
        let u = site_url(u.trim());
        let (scheme, rest) = u.split_once("://")?;
        let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
        let good = matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") && !host.is_empty() && !host.contains(char::is_whitespace);
        good.then(|| format!("{}://{}/#espcrypt-change={id}", scheme.to_ascii_lowercase(), host.to_ascii_lowercase()))
    })
}

pub fn lock_board(d: &Desk) {
    d.flow(|d| {
        d.run_say("", t!("espvault locked"), |a| a.lock(""));
        d.changed();
    });
}

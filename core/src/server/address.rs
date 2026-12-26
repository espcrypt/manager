//! A server can have two addresses: the one inside its own network, and the one
//! that reaches it from outside. Many routers do not let a computer at home use
//! the outside address, and the inside one only means this server at home: in
//! another network it can be any computer. So both are tried every time, and
//! the one where this server itself answers, which its host key proves, is used.

use super::fail::{Fail, hasty, is};
use super::record::{fingerprint, line_of};
use super::setup::{SetupRequest, clean_request};
use super::ssh::{Target, wait};
use super::{Servers, ssh};
use crate::proc::Ctx;
use anyhow::{Result, anyhow, bail};
use std::net::IpAddr;
use std::time::Duration;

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

impl Target {
    pub fn at(&self) -> Address {
        Address::new(&self.host, self.port.into())
    }
}

/// Why none of two addresses gave this server.
pub fn explain_routes(routes: &[Target], mut errs: Vec<anyhow::Error>) -> anyhow::Error {
    let wrong: Vec<bool> = errs.iter().map(|e| is(e, Fail::HostKey)).collect();
    if wrong.iter().all(|w| *w) {
        return Fail::HostKey.into();
    }
    if let Some(i) = errs.iter().position(|e| hasty(e) || !is(e, Fail::HostKey) && !is(e, Fail::Offline)) {
        return errs.swap_remove(i);
    }
    if let Some(i) = wrong.iter().position(|w| *w) {
        return Fail::Offline.with(format_args!(" at {}, and {} shows another host key than the one you approved", routes[1 - i].at(), routes[i].at()));
    }
    Fail::Offline.with(format_args!(" at {} or {}. Check that the server is on, and your internet connection", routes[0].at(), routes[1].at()))
}

/// How long the other address gets once one of them answered.
const OTHER_ANSWER: Duration = Duration::from_secs(5);

/// Asks every route for its host key. It is ready at once when one of them
/// shows the key want.
fn ask_keys(ctx: &Ctx, routes: &[Target], want: &str) -> Result<Vec<Result<String>>> {
    wait(ctx, async {
        let mut out: Vec<Result<String>> = routes.iter().map(|t| Err(Fail::Offline.with(format_args!(" at {}", t.at())))).collect();
        let mut tasks = tokio::task::JoinSet::new();
        for (i, t) in routes.iter().cloned().enumerate() {
            tasks.spawn(async move { (i, t.probe().await) });
        }
        let mut end = None;
        loop {
            let next = async {
                match end {
                    Some(end) => tokio::time::timeout_at(end, tasks.join_next()).await.unwrap_or(None),
                    None => tasks.join_next().await,
                }
            };
            let Some(r) = next.await else { return Ok(out) };
            let (i, r) = r?;
            out[i] = r.and_then(|k| Ok(line_of(&k.to_bytes()?)));
            if let Ok(line) = &out[i] {
                if line == want {
                    return Ok(out);
                }
                end = Some(tokio::time::Instant::now() + OTHER_ANSWER);
            }
        }
    })
}

fn unanswered(t: &Target) -> String {
    format!("{} does not answer from this network, which is often normal. espcrypt keeps trying it by itself.", t.at())
}

fn other_computer(t: &Target) -> String {
    format!("Another computer answers at {} from this network, often the router. espcrypt skips it, and keeps trying by itself.", t.at())
}

/// Asks the addresses of r for the host key of the server. The second text is
/// about an address that could not be checked from here.
pub fn probe(ctx: &Ctx, r: &SetupRequest) -> Result<(String, String)> {
    let routes = r.target().routes();
    let mut got = ask_keys(ctx, &routes, &r.host_key)?;
    if !r.host_key.is_empty() && got.iter().any(|g| g.as_ref().is_ok_and(|l| *l == r.host_key)) {
        return Ok((r.host_key.clone(), String::new()));
    }
    if got.len() == 1 {
        return Ok((got.remove(0)?, String::new()));
    }
    let second = got.remove(1);
    match (got.remove(0), second) {
        (Err(a), Err(b)) => Err(explain_routes(&routes, vec![a, b])),
        (Err(_), Ok(line)) => Ok((line, unanswered(&routes[0]))),
        (Ok(line), Err(_)) => Ok((line, unanswered(&routes[1]))),
        (Ok(a), Ok(b)) if a != b => {
            let note = format!("This is the host key of {}. {}", routes[0].at(), other_computer(&routes[1]));
            Ok((a, note))
        }
        (Ok(line), _) => Ok((line, String::new())),
    }
}

impl Servers {
    /// Changes where a server is; outside may be empty. One of them has to be
    /// this server right now, the text is about the other one.
    pub fn set_addresses(&self, ctx: &Ctx, id: &str, inside: &Address, outside: &Address) -> Result<String> {
        let mut r = self.records.get(id)?;
        let mut q = SetupRequest {
            host: inside.host.clone(),
            port: inside.port,
            outside: outside.host.clone(),
            outside_port: outside.port,
            user: r.user.clone(),
            ..Default::default()
        };
        clean_request(&mut q)?;
        (r.host, r.port, r.outside, r.outside_port) = (q.host, q.port, q.outside, q.outside_port);
        let routes = r.target().routes();
        let mut got = ask_keys(ctx, &routes, "")?;
        if !got.iter().any(|g| g.as_ref().is_ok_and(|l| *l == r.host_key)) {
            if let Some((i, line)) = got.iter().enumerate().find_map(|(i, g)| Some((i, g.as_ref().ok()?))) {
                bail!("the server at {} has another host key ({}), so it is not the same server", routes[i].at(), fingerprint(line));
            }
            let mut errs: Vec<_> = got.drain(..).filter_map(Result::err).collect();
            return Err(if errs.len() == 1 { errs.remove(0) } else { explain_routes(&routes, errs) });
        }
        let mut note = String::new();
        for (t, g) in routes.iter().zip(&got) {
            match g {
                Err(_) => note = unanswered(t),
                Ok(line) if *line != r.host_key => note = other_computer(t),
                _ => {}
            }
        }
        self.records.save(&mut r)?;
        self.forget(&r.id);
        self.hooks.changed();
        Ok(note)
    }
}

/// Signs in, for as long as ctx goes on.
pub fn dial(ctx: &Ctx, t: &Target, auth: &ssh::Auth) -> Result<ssh::Client> {
    wait(ctx, async { ssh::dial(t, auth).await.map(|(c, _)| c) }).map_err(|e| if ctx.cancelled() { anyhow!("context canceled") } else { e })
}

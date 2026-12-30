//! What Tailscale says about this computer and the others on its tailnet.

use crate::board::TAILNET_PORT;
use crate::proc::{self, Ctx};
use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Missing,
    /// It is installed, but off or not signed in.
    Off,
    On,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Machine {
    pub name: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tailscale {
    pub state: State,
    pub own: Machine,
    pub others: Vec<Machine>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Said {
    backend_state: String,
    #[serde(rename = "Self")]
    own: Option<Node>,
    peer: Option<BTreeMap<String, Node>>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Node {
    host_name: String,
    #[serde(rename = "DNSName")]
    dns_name: String,
    #[serde(rename = "OS")]
    os: String,
    #[serde(rename = "TailscaleIPs")]
    ips: Option<Vec<String>>,
    online: bool,
}

impl Node {
    /// None without an address that a board can use.
    fn machine(self) -> Option<Machine> {
        let ip = self.ips?.into_iter().find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())?;
        // As it is shown in Tailscale; phones all call themselves localhost.
        let short = self.dns_name.split('.').next().unwrap_or_default().to_string();
        let name = if short.is_empty() { self.host_name } else { short };
        Some(Machine { name, ip, os: self.os, online: self.online })
    }
}

fn program() -> Option<PathBuf> {
    let usual: Vec<PathBuf> = if cfg!(windows) {
        ["ProgramFiles", "ProgramW6432"].iter().filter_map(std::env::var_os).map(|d| PathBuf::from(d).join("Tailscale").join("tailscale.exe")).collect()
    } else {
        ["/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale", "/opt/homebrew/bin/tailscale", "/usr/sbin/tailscale"]
            .iter()
            .map(PathBuf::from)
            .collect()
    };
    usual.into_iter().find(|p| p.is_file()).or_else(|| proc::find("tailscale"))
}

fn ask(ctx: &Ctx, args: &[&str]) -> Result<proc::Output> {
    let exe = program().ok_or_else(|| anyhow!("Tailscale is not installed on this computer"))?;
    let mut cmd = crate::util::hidden(exe);
    // The program of the Mac app is the app itself, unless it is told so.
    cmd.args(args).env("TAILSCALE_BE_CLI", "1");
    proc::run(&ctx.within(Duration::from_secs(15)), &mut cmd, None)
}

/// Reads what `tailscale status --json` says.
fn read(said: &str) -> Result<Tailscale> {
    let said: Said = serde_json::from_str(said).map_err(|e| anyhow!("Tailscale gave an answer that this app cannot read: {e}"))?;
    let own = said.own.and_then(Node::machine);
    let state = if said.backend_state == "Running" && own.is_some() { State::On } else { State::Off };
    let mut others: Vec<Machine> = said.peer.unwrap_or_default().into_values().filter_map(Node::machine).collect();
    others.sort_by_key(|m| (!m.online, m.name.to_lowercase()));
    Ok(Tailscale { state, own: own.unwrap_or_default(), others })
}

pub fn look(ctx: &Ctx) -> Result<Tailscale> {
    if program().is_none() {
        return Ok(Tailscale::default());
    }
    match ask(ctx, &["status", "--json"]) {
        Ok(said) if !said.out.trim().is_empty() => read(&said.out),
        // Its service does not run.
        _ => Ok(Tailscale { state: State::Off, ..Default::default() }),
    }
}

/// Whether Tailscale passes on what comes in for espcrypt on this computer.
pub fn passes_on(ctx: &Ctx) -> bool {
    ask(ctx, &["serve", "status", "--json"]).is_ok_and(|said| {
        let said: serde_json::Value = serde_json::from_str(&said.out).unwrap_or_default();
        said["TCP"][TAILNET_PORT.to_string()]["TCPForward"].as_str().is_some_and(|to| to.ends_with(&format!(":{TAILNET_PORT}")))
    })
}

/// Lets Tailscale pass that on, or not any more. Only machines on the same
/// tailnet get this far, and there the board still has to prove who it is.
pub fn pass_on(ctx: &Ctx, on: bool) -> Result<()> {
    let (port, to) = (format!("--tcp={TAILNET_PORT}"), format!("tcp://127.0.0.1:{TAILNET_PORT}"));
    let out = if on { ask(ctx, &["serve", "--bg", &port, &to])? } else { ask(ctx, &["serve", &port, "off"])? };
    if out.ok() || !on {
        return Ok(());
    }
    let said = out.both();
    if said.to_lowercase().contains("access denied") || said.contains("--operator") {
        bail!("Tailscale only lets root do this here. Run this once, and try again: sudo tailscale set --operator=$USER");
    }
    bail!("Tailscale does not let boards through to this app: {}", crate::util::cut(said.trim(), 300));
}

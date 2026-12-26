//! Administrator rights and packages on Linux.

use crate::proc::{self, Ctx};
use crate::util::hidden;
use anyhow::{Result, anyhow, bail};

#[derive(Debug, thiserror::Error, Clone, Copy)]
#[error("administrator password needed: run the action again and enter your password, or run it as root")]
pub struct NeedsPassword;

pub fn needs_password(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<NeedsPassword>())
}

pub fn asks_password(text: &str) -> bool {
    text.contains("password is required") || text.contains("a terminal is required")
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

pub fn has_admin() -> bool {
    is_root() || hidden("sudo").args(["-n", "true"]).output().is_ok_and(|o| o.status.success())
}

/// Runs a program as administrator, without asking for a password.
pub fn admin(ctx: &Ctx, env: &[(&str, &str)], name: &str, args: &[&str]) -> Result<String> {
    let mut cmd = if is_root() {
        let mut c = hidden(name);
        c.envs(env.iter().copied());
        c
    } else {
        if proc::find("sudo").is_none() {
            bail!("this needs root: run espcrypt as root or install sudo");
        }
        let mut c = hidden("sudo");
        c.args(["-n", "env"]).args(env.iter().map(|(k, v)| format!("{k}={v}"))).arg(name);
        c
    };
    let o = proc::run(ctx, cmd.args(args), None)?;
    if o.ok() {
        return Ok(o.both());
    }
    let text = o.both();
    if asks_password(&text) {
        return Err(NeedsPassword.into());
    }
    let short = name.rsplit('/').next().unwrap_or(name);
    if text.is_empty() {
        bail!("{short}: {}", o.status);
    }
    let lines: Vec<&str> = text.lines().collect();
    bail!("{short}: {}", lines[lines.len().saturating_sub(4)..].join("\n"))
}

/// Runs a script as administrator. When that takes a password, the desktop asks
/// for it in its own window, and the app never sees it.
pub fn ask(ctx: &Ctx, script: &str) -> Result<proc::Output> {
    let run = |name: &str, args: &[&str]| proc::run(ctx, hidden(name).args(args).args(["/bin/sh", "-c", script]), None);
    if is_root() {
        return run("/usr/bin/env", &[]);
    }
    if has_admin() {
        return run("sudo", &["-n"]);
    }
    let desktop = ["WAYLAND_DISPLAY", "DISPLAY"].iter().any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()));
    if !desktop || proc::find("pkexec").is_none() {
        bail!("this computer cannot ask for your password in a window. Run the command shown in a terminal");
    }
    let out = run("pkexec", &["--disable-internal-agent"])?;
    match out.status.code() {
        Some(126) => bail!("you did not give permission"),
        // The same number as a program that is not there, but sh always is.
        Some(127) if out.both().contains("uthoriz") || out.both().contains("agent") => {
            bail!("this computer cannot ask for your password in a window. Run the command shown in a terminal")
        }
        _ => Ok(out),
    }
}

#[derive(Clone, Debug, Default)]
pub struct OsRelease {
    pub id: String,
    pub version: String,
    pub like: String,
}

impl OsRelease {
    pub fn read() -> OsRelease {
        let mut r = OsRelease::default();
        for line in std::fs::read_to_string("/etc/os-release").unwrap_or_default().lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim_matches(['"', '\'']).to_string();
            match k {
                "ID" => r.id = v,
                "VERSION_ID" => r.version = v,
                "ID_LIKE" => r.like = v,
                _ => {}
            }
        }
        r
    }

    pub fn is(&self, id: &str) -> bool {
        self.id == id || self.like.split(' ').any(|l| l == id)
    }
}

pub struct PackageManager {
    pub name: &'static str,
    install: &'static [&'static str],
}

impl PackageManager {
    pub fn detect() -> Result<PackageManager> {
        [
            PackageManager { name: "apt-get", install: &["install", "-y", "-q"] },
            PackageManager { name: "dnf", install: &["install", "-y", "-q"] },
            PackageManager { name: "pacman", install: &["-S", "--needed", "--noconfirm"] },
            PackageManager { name: "zypper", install: &["--non-interactive", "install"] },
            PackageManager { name: "apk", install: &["add"] },
        ]
        .into_iter()
        .find(|p| proc::find(p.name).is_some())
        .ok_or_else(|| anyhow!("no supported package manager found (apt, dnf, pacman, zypper, apk)"))
    }

    pub fn install(&self, ctx: &Ctx, packages: &[&str]) -> Result<()> {
        let env: &[(&str, &str)] = if self.name == "apt-get" { &[("DEBIAN_FRONTEND", "noninteractive")] } else { &[] };
        if self.name == "apt-get" {
            let _ = admin(ctx, env, "apt-get", &["update", "-q"]);
        }
        admin(ctx, env, self.name, &[self.install, packages].concat()).map(drop)
    }
}

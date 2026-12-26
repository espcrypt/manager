//! Sets Git up to sign commits and tags with an SSH key that the espcrypt SSH
//! agent offers.

use crate::ssh::agent::socket_path;
use crate::util::{hidden, write_file};
use anyhow::{Result, anyhow, bail};
use serde::Serialize;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub git: bool,
    pub email: String,
    pub key: String,
    pub format: String,
    pub sign: bool,
    pub agent: String,
    pub env_set: bool,
    /// What to run so that programs find the agent.
    pub env_line: String,
}

fn there() -> bool {
    crate::proc::find("git").is_some()
}

fn get(key: &str) -> String {
    let out = hidden("git").args(["config", "--global", key]).output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

fn set(key: &str, value: &str) -> Result<()> {
    let out = hidden("git").args(["config", "--global", key, value]).output()?;
    if !out.status.success() {
        let why = [out.stdout, out.stderr].concat();
        bail!("git config {key}: {}", String::from_utf8_lossy(&why).trim());
    }
    Ok(())
}

pub fn status() -> Status {
    let agent = socket_path();
    let mut s = Status {
        env_line: if cfg!(windows) { format!("setx SSH_AUTH_SOCK {agent}") } else { format!("export SSH_AUTH_SOCK={agent}") },
        env_set: std::env::var("SSH_AUTH_SOCK").is_ok_and(|v| v == agent),
        agent,
        ..Default::default()
    };
    if there() {
        s.git = true;
        (s.email, s.key, s.format) = (get("user.email"), get("user.signingkey"), get("gpg.format"));
        s.sign = get("commit.gpgsign") == "true";
    }
    s
}

/// Makes Git sign with a key (an authorized_keys line) and trust it for email
/// in ~/.config/git/allowed_signers.
pub fn setup(authorized: &str, email: &str) -> Result<()> {
    if !there() {
        bail!("Git is not installed");
    }
    let email = email.trim();
    if !email.contains('@') || email.contains([' ', '\t', '"', '\n']) {
        bail!("give the e-mail address your commits use");
    }
    let mut words = authorized.split_whitespace();
    let (Some(kind), Some(key)) = (words.next(), words.next()) else { bail!("no public key") };
    let public = format!("{kind} {key}");
    let home = dirs::home_dir().ok_or_else(|| anyhow!("no home folder"))?;
    let signers = home.join(".config").join("git").join("allowed_signers");
    let mut text = match std::fs::read(&signers) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        r => r?,
    };
    let line = format!("{email} namespaces=\"git\" {public}\n");
    if memchr::memmem::find(&text, line.as_bytes()).is_none() {
        if !text.is_empty() && !text.ends_with(b"\n") {
            text.push(b'\n');
        }
        text.extend(line.bytes());
        write_file(&signers, &text)?;
    }
    set("user.email", email)?;
    set("gpg.format", "ssh")?;
    set("user.signingkey", &format!("key::{public}"))?;
    set("commit.gpgsign", "true")?;
    set("tag.gpgsign", "true")?;
    set("gpg.ssh.allowedSignersFile", &signers.to_string_lossy().replace('\\', "/"))?;
    // Windows' own OpenSSH reaches the agent's named pipe; the ssh-keygen that
    // comes with Git for Windows cannot.
    let own = "C:/Windows/System32/OpenSSH/ssh-keygen.exe";
    if cfg!(windows) && std::path::Path::new(own).exists() {
        set("gpg.ssh.program", own)?;
    }
    Ok(())
}

/// Turns commit and tag signing off (the rest stays, for verifying).
pub fn stop() -> Result<()> {
    set("commit.gpgsign", "false")?;
    set("tag.gpgsign", "false")
}

/// On Windows: points SSH_AUTH_SOCK at the agent for new programs.
pub fn set_agent_environment() -> Result<()> {
    if !cfg!(windows) {
        bail!("add the line to your shell profile (~/.profile or ~/.zshrc)");
    }
    let out = hidden("setx").args(["SSH_AUTH_SOCK", &socket_path()]).output()?;
    if !out.status.success() {
        bail!("setx: {}", String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).trim());
    }
    Ok(())
}

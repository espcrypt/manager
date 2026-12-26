//! Helps to set up pam-u2f, so the espvault (as a FIDO2 security key over USB)
//! unlocks sudo and the login screen on Linux and macOS. It registers the board
//! with pamu2fcfg, keeps ~/.config/Yubico/u2f_keys and tells which line goes in
//! which PAM file. It never edits files under /etc itself: a wrong PAM file can
//! lock you out of sudo.

use crate::proc::{Ctx, find, run};
use crate::util::write_file;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// What the setup helper shows.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub supported: bool,
    /// Where pamu2fcfg is (it comes with pam-u2f), when it is installed.
    pub tool: Option<PathBuf>,
    pub user: String,
    pub keys_file: PathBuf,
    pub registered: usize,
    /// The command that installs pam-u2f here.
    pub install: String,
    /// Where the line goes and the line itself.
    pub pam_file: String,
    pub pam_line: String,
    pub login_file: String,
    pub note: String,
}

/// The file that pam_u2f reads for this user.
pub fn keys_file() -> PathBuf {
    let dir = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()).map(PathBuf::from);
    dir.unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config")).join("Yubico").join("u2f_keys")
}

pub fn user_name() -> String {
    let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    var("USER").or_else(|| var("USERNAME")).or_else(|| var("LOGNAME")).unwrap_or_default()
}

fn linux_install() -> &'static str {
    let ways = [
        ("apt-get", "sudo apt install libpam-u2f pamu2fcfg"),
        ("dnf", "sudo dnf install pam-u2f pamu2fcfg"),
        ("pacman", "sudo pacman -S pam-u2f"),
        ("zypper", "sudo zypper install pam_u2f"),
    ];
    let way = ways.iter().find(|(tool, _)| find(tool).is_some());
    way.map_or("install pam-u2f (often called libpam-u2f) with your package manager", |(_, how)| how)
}

/// Finds pamu2fcfg, also where Homebrew puts it.
fn tool() -> Option<PathBuf> {
    let brew = ["/opt/homebrew/bin/pamu2fcfg", "/usr/local/bin/pamu2fcfg"];
    find("pamu2fcfg").or_else(|| brew.iter().map(PathBuf::from).find(|p| p.exists()))
}

fn need_tool() -> Result<PathBuf> {
    tool().ok_or_else(|| anyhow!("pamu2fcfg is not installed; install pam-u2f first"))
}

/// Looks what is there already.
pub fn status() -> Status {
    let (user, keys_file) = (user_name(), keys_file());
    let mut s = Status { tool: tool(), registered: count(&keys_file, &user), user, keys_file, ..Default::default() };
    s.supported = !cfg!(windows);
    if cfg!(target_os = "macos") {
        let lib = if cfg!(target_arch = "x86_64") { "/usr/local" } else { "/opt/homebrew" };
        s.install = "brew install pam-u2f".into();
        s.pam_file = "/etc/pam.d/sudo_local".into();
        s.pam_line = format!("auth sufficient {lib}/lib/pam/pam_u2f.so cue");
        s.note = "macOS 14 and later keep sudo_local through updates; copy /etc/pam.d/sudo_local.template if the file is not there yet. The macOS login screen does not use PAM for this, so only sudo (and Terminal prompts) take the espvault.".into();
    } else if cfg!(windows) {
        s.note = "Windows only signs in with a security key for work or school (Microsoft Entra) accounts, not for local accounts, so there is nothing to set up here. Passkeys on websites and in Windows Hello for sites work as they are.".into();
    } else {
        s.install = linux_install().into();
        s.pam_file = "/etc/pam.d/sudo".into();
        s.pam_line = "auth sufficient pam_u2f.so cue".into();
        s.login_file = "/etc/pam.d/gdm-password (GNOME) or /etc/pam.d/sddm (KDE), and /etc/pam.d/polkit-1 for admin prompts".into();
        s.note = "Put the line above the other auth lines (above @include common-auth on Debian and Ubuntu).".into();
    }
    s
}

/// How many credentials the file holds for a user.
fn count(file: &Path, name: &str) -> usize {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let own = text.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':').filter(|r| !r.is_empty()));
    own.map_or(0, |r| r.split(':').count())
}

/// Registers from a terminal, where pamu2fcfg can ask the PIN.
pub const TERMINAL_COMMAND: &str = "espcrypt pam register";

/// Makes a new credential on the espvault with pamu2fcfg (press BOOT when it
/// blinks) and adds it to the keys file. When the board has a passkey PIN,
/// pamu2fcfg asks it in a terminal, so the app then says to run it there.
pub fn register(ctx: &Ctx) -> Result<usize> {
    let ctx = ctx.within(Duration::from_secs(60));
    // -n: no user name, so the credential can be added to an existing line.
    let out = match run(&ctx, Command::new(need_tool()?).arg("-n"), None) {
        Err(_) if ctx.done() => bail!("no BOOT press in time; try again and press BOOT on the espvault when it blinks"),
        r => r?,
    };
    if out.ok() {
        return add(&keys_file(), &user_name(), &out.out);
    }
    let why = out.err.trim().to_string();
    let low = why.to_lowercase();
    if low.contains("pin") || low.contains("tty") {
        bail!("the espvault has a passkey PIN, which pamu2fcfg asks in a terminal; run the command shown below in a terminal ({why})");
    }
    let why = if why.is_empty() { out.status.to_string() } else { why };
    bail!("pamu2fcfg: {why} (is the espvault plugged in over USB?)")
}

/// The same in a terminal: pamu2fcfg asks the PIN there itself; only its output
/// (the credential) is kept.
pub fn register_here() -> Result<usize> {
    let mut cmd = Command::new(need_tool()?);
    let out = cmd.arg("-n").stdin(Stdio::inherit()).stderr(Stdio::inherit()).output().context("pamu2fcfg")?;
    if !out.status.success() {
        bail!("pamu2fcfg: {} (is the espvault plugged in over USB?)", out.status);
    }
    add(&keys_file(), &user_name(), &String::from_utf8_lossy(&out.stdout))
}

/// Puts the credential that pamu2fcfg printed (with or without the user name)
/// into a file, keeping the lines of other users. Gives how many credentials the
/// user has then.
fn add(file: &Path, name: &str, printed: &str) -> Result<usize> {
    let printed = printed.trim();
    let own = match printed.split_once(':') {
        Some((user, rest)) if !user.contains(',') => rest,
        _ => printed,
    };
    let own = own.trim_matches(':');
    if !own.contains(',') {
        bail!("pamu2fcfg gave no credential");
    }
    let text = match std::fs::read_to_string(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => r?,
    };
    let mine = format!("{name}:");
    let mut lines: Vec<String> = text.lines().filter(|l| !l.is_empty()).map(str::to_string).collect();
    match lines.iter_mut().find(|l| l.starts_with(&mine)) {
        Some(l) => *l = format!("{}:{own}", l.trim_end_matches(':')),
        None => lines.push(mine + own),
    }
    write_file(file, (lines.join("\n") + "\n").as_bytes())?;
    Ok(count(file, name))
}

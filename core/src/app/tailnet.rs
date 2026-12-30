//! Using a board that is somewhere else, through the Tailscale network of its
//! owner. The board calls: it signs in to one of the servers here with a key of
//! its own, which can do nothing there but go on to the machines that were
//! chosen. So nothing has to be open for the board, and it works on the hotspot
//! of a phone. That server cannot read what the board and this computer say.

use super::wireless::Air;
use super::*;
use crate::board::{self, Called, TAILNET_PORT};
use crate::server::{Conn, Record, run_script, ssh::Onward, wait};
use crate::tailscale::{self, State, Tailscale};
use crate::util::{b64, cut, unb64};
use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// As the firmware has it.
pub const MOST: usize = 16;
const NAME: usize = 40;

/// The server that the board goes through.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Door {
    pub name: String,
    pub user: String,
    /// Its Ed25519 key.
    pub host: String,
    pub at: Vec<String>,
}

/// Name, address on the tailnet, port and whether it has this app.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Far(pub String, pub String, pub u16, pub bool);

/// How the board is with it. `state` is off, open, gone, other, key, memory,
/// wifi or calling.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Reached {
    pub on: bool,
    pub key: Option<String>,
    pub door: Option<Door>,
    pub peers: Vec<Far>,
    pub state: String,
    pub ms: i64,
    /// Of each of the peers: how many milliseconds (or -1 without an answer,
    /// -2 when the server may not go there), and whether it uses the board now.
    pub there: Vec<(Option<i64>, bool)>,
}

/// A server that the board could go through.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Through {
    pub id: String,
    pub name: String,
    /// It has an address that works from everywhere.
    pub outside: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TailnetView {
    pub scale: Tailscale,
    pub servers: Vec<Through>,
    pub board: Reached,
    /// Boards can call this computer.
    pub hears: bool,
}

impl TailnetView {
    pub fn is_set(&self) -> bool {
        self.board.door.is_some()
    }

    /// This computer is one of those that the board calls.
    pub fn calls_here(&self) -> bool {
        self.board.peers.iter().any(|p| p.3 && p.1 == self.scale.own.ip)
    }
}

/// What somebody chose in the wizard.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TailnetChoice {
    pub server: String,
    /// The servers and computers next to this one, by their address.
    pub machines: Vec<Far>,
}

/// Tells whether a server is on the tailnet.
const ON_TAILNET: &str = r##"command -v tailscale >/dev/null 2>&1 || ip -4 addr 2>/dev/null | grep -q 'inet 100\.' && echo yes
:"##;

/// Tells the Ed25519 key of a server that this app knows by another one.
const HOST_KEY: &str = r##"cat /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null || ssh-keyscan -t ed25519 -p "$1" 127.0.0.1 2>/dev/null
:"##;

/// Puts the line for a board in, in place of the one that was there. The first
/// is the key itself, the second the line; without a line the board is out.
const LET_IN: &str = r##"umask 077
K=$HOME/.ssh/authorized_keys
mkdir -p "$HOME/.ssh" || exit 1
[ -L "$K" ] && K=$(readlink -f "$K")
[ -e "$K" ] || : > "$K"
cp -p "$K" "$K.espcrypt" || exit 1
grep -vF -- "$1" "$K" > "$K.espcrypt"
[ $? -le 1 ] || exit 1
# Nothing may listen here with it either; an old server does not know that word.
case $(ssh -V 2>&1) in OpenSSH_[1-6].* | OpenSSH_7.[0-7]*) L= ;; OpenSSH_*) L='permitlisten="127.0.0.1:1",' ;; esac
[ -z "$2" ] || printf 'restrict,%s%s\n' "$L" "$2" >> "$K.espcrypt" || exit 1
mv -f "$K.espcrypt" "$K" || exit 1
chmod go-w "$HOME" "$HOME/.ssh" "$K" 2>/dev/null
command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" >/dev/null 2>&1
:"##;

/// Whether the board can get there from everywhere, only in the network of
/// that server, or not at all: it is not on the tailnet itself.
fn reach(host: &str) -> Option<bool> {
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return Some(host.contains('.') && !host.trim_end_matches('.').to_lowercase().ends_with(".local"));
    };
    let std::net::IpAddr::V4(ip) = ip else { return None };
    let tailnet = ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64;
    (!tailnet && !ip.is_loopback()).then(|| !ip.is_private() && !ip.is_link_local())
}

/// Where a board finds a server: what works from everywhere goes first.
fn doors(host: &str, host_port: i64, outside: &str, outside_port: i64) -> Vec<(bool, String)> {
    let port = |port: i64| if port == 0 { 22 } else { port };
    let all = [(outside, outside_port), (host, host_port)];
    let mut at: Vec<_> = all.iter().filter(|a| !a.0.is_empty()).filter_map(|(host, p)| Some((reach(host)?, format!("{host}:{}", port(*p))))).collect();
    at.sort_by_key(|a| !a.0);
    at.dedup();
    at
}

/// The part of an SSH key line that is the key, when it is an Ed25519 one.
fn ed25519(line: &str) -> Option<[u8; 32]> {
    let mut parts = line.split_whitespace().skip_while(|p| *p != "ssh-ed25519");
    let raw = unb64(parts.nth(1)?).ok()?;
    let rest = raw.strip_prefix(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")?;
    rest.try_into().ok()
}

/// The key of a board as a server knows it.
fn blob(key: &str) -> Result<String> {
    let raw = unb64(key).ok().filter(|k| k.len() == 32).ok_or_else(|| anyhow!("the espvault gave no key for the server"))?;
    Ok(b64([b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), &raw].concat()))
}

/// It can go to those machines and do nothing else. The script puts "restrict"
/// before it. Some of the addresses come from the board, and this line decides
/// who gets in, so nothing else than an address gets into it.
fn line_for(key: &str, to: &[Far], board: &str) -> Result<String> {
    if to.is_empty() {
        return Ok(String::new());
    }
    let plain = |text: &str, signs: &[u8]| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || signs.contains(&b));
    if let Some(p) = to.iter().find(|p| !plain(&p.1, b".-")) {
        bail!("{} has an address that an espvault cannot use", p.0);
    }
    if !plain(board, b"") {
        bail!("the espvault gave no key for the server");
    }
    let open: Vec<String> = to.iter().map(|p| format!("permitopen=\"{}:{}\"", p.1, p.2)).collect();
    Ok(format!("port-forwarding,{},command=\"false\" ssh-ed25519 {key} espvault-{board}@espcrypt", open.join(",")))
}

/// How a board gets to a server, when that brings it further: this computer is
/// tried through it, the way the board will do it.
fn way_through(ctx: &crate::proc::Ctx, r: &Record, conn: &Arc<Conn>, own: &Far) -> Result<Door> {
    let at: Vec<_> = doors(&r.host, r.port, &r.outside, r.outside_port).into_iter().map(|d| d.1).collect();
    if at.is_empty() {
        bail!("{} only has an address on your tailnet; give it one that works from everywhere first", r.name);
    }
    let ask = |script: &str, args: &[&str]| run_script(ctx, conn, script, args).with_context(|| r.name.clone());
    let port = if r.port == 0 { 22 } else { r.port };
    let host = match ed25519(&r.host_key) {
        Some(host) => host,
        None => ask(HOST_KEY, &[&port.to_string()])?.lines().find_map(ed25519).ok_or_else(|| anyhow!("{} has no Ed25519 key, which an espvault needs to know it", r.name))?,
    };
    let client = conn.client(ctx).with_context(|| r.name.clone())?;
    match wait(ctx, client.onward(&own.1, own.2)).with_context(|| r.name.clone())? {
        Onward::Open => {}
        Onward::Forbidden => bail!("{} does not let anybody go on to other machines; set AllowTcpForwarding to yes in its sshd_config first", r.name),
        Onward::NoAnswer if ask(ON_TAILNET, &[])?.contains("yes") => bail!("{} cannot reach this computer through Tailscale; look whether it is on there", r.name),
        Onward::NoAnswer => bail!("{} is not on your tailnet: install Tailscale on it first", r.name),
    }
    Ok(Door { name: named(&r.name), user: r.user.clone(), host: b64(host), at })
}

fn named(name: &str) -> String {
    let clean: String = name.chars().filter(|c| !c.is_control()).collect();
    let short = cut(clean.trim(), NAME);
    if short.is_empty() { "?".into() } else { short.to_string() }
}

impl App {
    /// `looks`: the board measures how far everything is, for as long as this
    /// is asked.
    pub fn tailnet(&self, id: &str, looks: bool) -> Result<TailnetView> {
        let e = self.board(id)?;
        let board = e.device.command("tailnet", if looks { "look" } else { "" }, "", "", "").map_err(|e| {
            if crate::errors::says(&e, "unknown command") { anyhow!("update the firmware of this espvault first") } else { e }
        })?;
        Ok(TailnetView { board, ..self.tailnet_here()? })
    }

    /// What this computer has for it, without asking the board.
    pub fn tailnet_here(&self) -> Result<TailnetView> {
        let ctx = self.ctx.within(secs(20));
        let servers = self.servers.list().unwrap_or_default();
        let servers = servers.iter().map(|r| Through { id: r.id.clone(), name: r.name.clone(), outside: doors(&r.host, r.port, &r.outside, r.outside_port).first().is_some_and(|d| d.0) }).collect();
        Ok(TailnetView { scale: tailscale::look(&ctx)?, servers, hears: self.settings().tailnet, ..Default::default() })
    }

    /// Does all of it: the way for boards to this computer, the key of the
    /// board on the server, and the settings of the board, which asks on its
    /// screen whether that is right.
    pub fn set_tailnet(&self, id: &str, choice: TailnetChoice) -> Result<()> {
        let e = self.board(id)?;
        let ctx = self.ctx.within(secs(120));
        let scale = tailscale::look(&ctx)?;
        match scale.state {
            State::Missing => bail!("Tailscale is not installed on this computer"),
            State::Off => bail!("turn Tailscale on first, and sign in to it"),
            State::On => {}
        }
        self.progress("tailnet", 0, 4, "This computer");
        self.hear_boards(true)?;

        let host = crate::util::computer_name();
        let own = Far(named(host.trim_end_matches(".local")), scale.own.ip.clone(), TAILNET_PORT, true);
        let mut peers = vec![own.clone()];
        for m in choice.machines {
            if !peers.iter().any(|p| p.1 == m.1) {
                peers.push(Far(named(&m.0), m.1, m.2, m.3));
            }
        }
        // The other computers of this board stay in.
        let before: Reached = e.device.command("tailnet", "key", "", "", "")?;
        for p in before.peers.iter().filter(|p| p.3) {
            if !peers.iter().any(|have| have.1 == p.1) {
                peers.push(p.clone());
            }
        }
        if peers.len() > MOST {
            bail!("an espvault can reach {MOST} machines; choose fewer");
        }

        self.progress("tailnet", 1, 4, "The server");
        let (r, conn) = self.servers.open(&choice.server)?;
        let door = way_through(&ctx, &r, &conn, &own)?;
        let key = blob(before.key.as_deref().unwrap_or_default())?;
        let let_in = |line: &str| run_script(&ctx, &conn, LET_IN, &[&key, line]).with_context(|| r.name.clone());
        let_in(&line_for(&key, &peers, &e.serial)?)?;
        self.progress("tailnet", 2, 4, "The espvault: answer on its screen");
        let same = before.door.as_ref().is_some_and(|old| old.host == door.host && old.user == door.user);
        if let Err(no) = self.keep_tailnet(&e, &json!({ "on": true, "door": door, "peers": peers })) {
            // Then the server is as it was. With a broken connection nobody
            // knows what the answer was.
            if !e.device.link_broken() {
                let old = if same { line_for(&key, &before.peers, &e.serial).unwrap_or_default() } else { String::new() };
                if let Err(e) = let_in(&old) {
                    say!(self, "warn", "[Tailnet] The key of the espvault is still on the server: {e:#}");
                }
            }
            return Err(no);
        }
        self.progress("tailnet", 4, 4, "The espvault: answer on its screen");
        say!(self, "info", "[Tailnet] {} can call this computer through {}", e.label, door.name);
        if let Some(old) = before.door.filter(|_| !same) {
            self.go(move |a| a.let_board_out(&old, &key));
        }
        Ok(())
    }

    /// A server that a board does not go through any more has no use for its key.
    fn let_board_out(&self, door: &Door, key: &str) {
        let all = self.servers.list().unwrap_or_default();
        let Some(r) = all.iter().find(|r| named(&r.name) == door.name && r.user == door.user) else { return };
        let ctx = self.ctx.within(secs(60));
        if let Err(e) = self.servers.open(&r.id).and_then(|(_, conn)| run_script(&ctx, &conn, LET_IN, &[key, ""])) {
            say!(self, "warn", "[Tailnet] The key of the espvault is still on {}: {e:#}", r.name);
        }
    }

    fn keep_tailnet(&self, e: &Entry, change: &serde_json::Value) -> Result<Reached> {
        e.device.command("tailnet", "set", &change.to_string(), "", "")
    }

    /// Turns it on or off on the board; its settings stay. Without another
    /// board nobody calls this computer then, and Tailscale passes nothing on.
    pub fn switch_tailnet(&self, id: &str, on: bool) -> Result<()> {
        let e = self.board(id)?;
        self.keep_tailnet(&e, &json!({ "on": on }))?;
        if on {
            return self.hear_boards(true);
        }
        if self.settings().wireless.len() < 2 {
            let _ = self.hear_boards(false);
        }
        Ok(())
    }

    /// Whether boards can call this computer.
    pub fn hear_boards(&self, on: bool) -> Result<()> {
        let ctx = self.ctx.within(secs(30));
        if tailscale::passes_on(&ctx) != on {
            tailscale::pass_on(&ctx, on)?;
        }
        self.remember(|s| s.tailnet = on);
        Ok(())
    }

    /// Hears the boards that call, for as long as somebody wants that.
    pub(super) fn watch_tailnet(self: &Arc<Self>) {
        let mut told = false;
        while !self.ctx.done() {
            if !self.settings().tailnet {
                self.ctx.sleep(secs(2));
                continue;
            }
            let ctx = self.ctx.child();
            let r = std::thread::scope(|s| {
                s.spawn(|| {
                    while !ctx.done() && self.settings().tailnet {
                        ctx.sleep(secs(1));
                    }
                    ctx.cancel();
                });
                let r = board::listen_tailnet(&ctx, |c| self.wants_call(c), |id| self.take_call(id));
                ctx.cancel();
                r
            });
            // The app that ran before this one is still closing, or another
            // espcrypt on this computer hears them.
            if let Err(e) = &r {
                if !told {
                    say!(self, "warn", "[Tailnet] This app cannot hear boards that call: {e:#}");
                }
                self.ctx.sleep(secs(5));
            }
            told = r.is_err();
        }
    }

    fn wants_call(&self, c: &Called) -> bool {
        let Some(p) = self.pairing(&c.id) else { return false };
        match self.by_serial(&c.id) {
            // It comes back after its connection broke.
            Some(e) => e.transport() == "tailnet" && e.device.link_broken(),
            // On the same network there is a shorter way.
            None => p.last_ip.is_empty() || board::probe(&p.last_ip, Duration::from_millis(1500)).map_or(true, |b| !b.id.eq_ignore_ascii_case(&c.id)),
        }
    }

    fn take_call(&self, id: &str) {
        let Some(p) = self.pairing(id).filter(|_| self.by_serial(id).is_none()) else { return };
        // Why it did not work is in the list of what the app did.
        self.go(move |a| drop(a.connect_air(p, Air::Tailnet)));
    }
}

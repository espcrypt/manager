//! Boards over Wi-Fi: the pairings of this computer, and which board a command
//! is about.

use crate::common::*;
use crate::settings;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::board::{self, Device, Pairing, WifiBoard, WifiDialer};
use espcrypt_core::errors::{self, Known};
use espcrypt_core::{config, util};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Paired {
    #[serde(flatten)]
    pub pairing: Pairing,
    #[serde(rename = "lastIp")]
    pub last_ip: String,
    /// "app" or "cli".
    #[serde(skip)]
    pub from: &'static str,
}

/// The command line's own file next to the app's settings: the pairings made
/// with `espcrypt pair` and the last address of each board. The app rewrites
/// settings.json from memory, so this one is apart.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Own {
    pub pairings: BTreeMap<String, Paired>,
    pub hosts: BTreeMap<String, String>,
}

pub fn own_path() -> PathBuf {
    config::dir().join("cli.json")
}

impl Own {
    pub fn load() -> Own {
        std::fs::read(own_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        util::write_file(&own_path(), &serde_json::to_vec_pretty(self)?)
    }

    fn forget(&mut self, id: &str) {
        self.pairings.remove(id);
        self.hosts.remove(id);
    }
}

fn remember_host(id: &str, host: &str) {
    let id = id.to_uppercase();
    let mut own = Own::load();
    if !host.is_empty() && own.hosts.get(&id).is_none_or(|h| h != host) {
        own.hosts.insert(id, host.into());
        let _ = own.save();
    }
}

/// The app's pairings on this computer, then the command line's own on top,
/// each with the last address it answered at.
pub fn pairings() -> BTreeMap<String, Paired> {
    let app: BTreeMap<String, Paired> = settings::raw().remove("wireless").and_then(|w| serde_json::from_value(w).ok()).unwrap_or_default();
    let good = |p: &Paired| !p.pairing.key_id.is_empty() && !p.pairing.key.is_empty();
    let from = |k: String, p: Paired, from| (k.to_uppercase(), Paired { from, ..p });
    let mut out: BTreeMap<_, _> = app.into_iter().filter(|(_, p)| good(p)).map(|(k, p)| from(k, p, "app")).collect();
    let own = Own::load();
    out.extend(own.pairings.into_iter().map(|(k, p)| from(k, p, "cli")));
    for (k, ip) in own.hosts {
        if let Some(p) = out.get_mut(&k.to_uppercase()).filter(|_| !ip.is_empty()) {
            p.last_ip = ip;
        }
    }
    out
}

fn on_usb(bs: &Boards, id: &str) -> bool {
    bs.iter().any(|b| b.id().eq_ignore_ascii_case(id))
}

fn matches(id: &str, sel: &str) -> bool {
    id.to_uppercase().ends_with(&sel.to_uppercase())
}

/// Reaches a paired board over Wi-Fi; it closes when the command ends.
pub fn dial(p: &Paired, host: &str, name: &str) -> Result<Arc<Board>> {
    let dev = Device::over(Arc::new(WifiDialer::new(p.pairing.clone(), host)));
    let st = match dev.status() {
        Ok(st) => st,
        Err(e) => {
            dev.close();
            if errors::is(&e, Known::UnknownClient) || errors::is(&e, Known::BadHandshake) {
                bail!("{} no longer accepts this computer's pairing: run `espcrypt pair` with it on USB", p.pairing.device_id);
            }
            return Err(e);
        }
    };
    let at = dev.link.as_ref().map(|l| l.address()).unwrap_or_default();
    remember_host(&p.pairing.device_id, &at);
    let name = if name.is_empty() { String::new() } else { format!(" ({name})") };
    let b = Board::new(format!("Wi-Fi {at}{name}"), dev, st);
    keep_extra(&b);
    Ok(b)
}

/// Reaches the paired boards that are not on USB. With --host only the board at
/// that address; otherwise the ones that answer on the network, or at their
/// last address.
pub fn wireless_boards(usb: &Boards, sel: &str) -> Result<Vec<Arc<Board>>> {
    let pairs = pairings();
    let host = selection().host;
    if !host.is_empty() {
        let w = find_host(&host)?;
        let Some(p) = pairs.get(&w.id.to_uppercase()) else {
            bail!("{} at {} is not paired with this computer: run `espcrypt pair` with it on USB", w.id, w.ip);
        };
        return Ok(vec![dial(p, &w.ip, &w.host)?]);
    }
    let want: Vec<&Paired> = pairs.iter().filter(|(id, _)| !on_usb(usb, id) && matches(id, sel)).map(|(_, p)| p).collect();
    if want.is_empty() {
        return Ok(vec![]);
    }
    let found: HashMap<String, WifiBoard> = board::discover(DISCOVER).into_iter().map(|w| (w.id.to_uppercase(), w)).collect();
    let (mut out, mut last) = (Vec::new(), None);
    for p in want {
        let w = found.get(&p.pairing.device_id.to_uppercase());
        let host = w.map_or(&p.last_ip, |w| &w.ip);
        if host.is_empty() {
            continue;
        }
        match dial(p, host, w.map_or("", |w| &w.host)) {
            Ok(b) => out.push(b),
            Err(e) => last = Some(e),
        }
    }
    out.sort_by_key(|b| b.id());
    match last {
        Some(e) if out.is_empty() && !sel.is_empty() => Err(e),
        _ => Ok(out),
    }
}

const DISCOVER: Duration = Duration::from_millis(1500);

/// Turns --host into one board on the network: an IPv4 address or a name
/// (espcrypt-<id>.local; the .local may be left off) is asked directly,
/// anything else is matched against the IDs the boards announce.
fn find_host(h: &str) -> Result<WifiBoard> {
    let low = h.to_lowercase();
    let h = if low.starts_with("espcrypt-") && !low.contains('.') { format!("{h}.local") } else { h.to_string() };
    if h.contains('.') || h.parse::<std::net::IpAddr>().is_ok() {
        return board::probe(&h, Duration::from_secs(2));
    }
    let mut hits: Vec<WifiBoard> = board::discover(DISCOVER).into_iter().filter(|w| matches(&w.id, &h)).collect();
    match hits.len() {
        1 => Ok(hits.remove(0)),
        0 => bail!("no board {h:?} answers on this network (espcrypt scan lists them)"),
        n => {
            let ids: Vec<&str> = hits.iter().map(|w| w.id.as_str()).collect();
            bail!("{h:?} matches {n} boards: give more of the ID ({})", ids.join(", "))
        }
    }
}

/// Finds the board for a command: on USB first, then over Wi-Fi with a saved
/// pairing.
pub fn pick(bs: &Boards, sel: &str) -> Result<Arc<Board>> {
    let s = selection();
    let sel = or(sel, &s.board);
    if s.host.is_empty() {
        let r = pick_from(bs, sel);
        if r.is_ok() || !bs.is_empty() && sel.is_empty() {
            return r;
        }
    }
    let ws = wireless_boards(bs, sel)?;
    match &ws[..] {
        [b] => Ok(b.clone()),
        [_, ..] => bail!("{} boards answer over Wi-Fi: name one ({})", ws.len(), serials(&ws)),
        _ if !sel.is_empty() && !bs.is_empty() => bail!("no board {sel:?} on USB ({}) or over Wi-Fi", serials(bs)),
        _ if usb_busy() => bail!("the boards on USB are in use by the app, and no paired board answers over Wi-Fi: close the app, or use --host"),
        _ if pairings().is_empty() => bail!("no espvault on USB, and this computer is not paired with one: run `espcrypt pair` with the board on USB"),
        _ => bail!("no espvault on USB, and no paired board answers over Wi-Fi (is Wi-Fi on for the board? try --host <ip>)"),
    }
}

/// For what only works over USB: pairing and firmware updates.
pub fn pick_usb(bs: &Boards, sel: &str) -> Result<Arc<Board>> {
    if usb_busy() && bs.is_empty() {
        bail!("the boards are in use by espcrypt: close the app, or do this in the app");
    }
    pick_from(bs, or(sel, &selection().board))
}

pub fn unlocked_board(bs: &Boards, sel: &str) -> Result<Arc<Board>> {
    let b = pick(bs, sel)?;
    ensure_unlocked(&b)?;
    Ok(b)
}

/// The boards on USB and the paired ones that answer.
pub fn all_boards(bs: &Boards) -> Vec<Arc<Board>> {
    let ws = wireless_boards(bs, "").unwrap_or_default();
    bs.iter().cloned().chain(ws).collect()
}

// ---- Commands ----

/// Lists every board on the network, paired or not.
pub fn scan() -> Result<()> {
    let mut list = board::discover(Duration::from_secs(2));
    if list.is_empty() {
        out!("No board answers on this network. Is Wi-Fi on for the board, and is this computer on the same network?");
        return Ok(());
    }
    list.sort_by(|a, b| a.id.cmp(&b.id));
    let pairs = pairings();
    let row = |w: &WifiBoard| {
        let paired = yes_no(pairs.contains_key(&w.id.to_uppercase()));
        format!("{}\t{}\t{}\t{}\t{}\t{paired}", w.id, w.name, w.chip, w.ip, or(&w.host, "- (update the firmware)"))
    };
    table("BOARD\tNAME\tCHIP\tADDRESS\tHOST NAME\tPAIRED", &list.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

pub fn pair_label() -> String {
    let host = util::computer_name();
    let label = if host.is_empty() { "espcrypt cli".into() } else { format!("{} cli", host.trim_end_matches(".local")) };
    util::cut(&label, 31).into()
}

/// Pairs this computer with a board on USB, after a BOOT press.
pub fn pair_with(b: &Board) -> Result<()> {
    let mut own = Own::load();
    let id = b.id().to_uppercase();
    if let Some(old) = own.pairings.get(&id) {
        let _ = b.dev.tell("radio_unpair", &old.pairing.key_id, "");
    }
    let mut pairing: Pairing = b.dev.command("radio_pair", &pair_label(), "", "", "")?;
    if pairing.device_id.is_empty() {
        pairing.device_id = b.id();
    }
    own.pairings.insert(pairing.device_id.to_uppercase(), Paired { pairing, ..Default::default() });
    own.save()
}

fn unpair_on(b: &Board, key_id: &str) -> Result<()> {
    match b.dev.tell("radio_unpair", key_id, "") {
        Err(e) if !errors::says(&e, "unknown pairing") => Err(e),
        _ => Ok(()),
    }
}

/// Takes one paired computer off the board. This computer's own pairing goes
/// from the command line's file too.
pub fn remove_client(b: &Board, key_id: &str) -> Result<()> {
    if b.remote() {
        bail!("paired computers are removed over USB only: plug the board in");
    }
    unpair_on(b, key_id)?;
    let mut own = Own::load();
    let id = b.id().to_uppercase();
    if own.pairings.get(&id).is_some_and(|p| p.pairing.key_id == key_id) {
        own.forget(&id);
        own.save()?;
    }
    Ok(())
}

/// Drops the pairing that this command made with a board.
pub fn forget(id: &str) -> Result<()> {
    let mut own = Own::load();
    if own.pairings.contains_key(&id.to_uppercase()) {
        own.forget(&id.to_uppercase());
        own.save()?;
    }
    Ok(())
}

pub fn pair(a: &[String], bs: &Boards) -> Result<()> {
    let b = pick_usb(bs, arg(a, 0))?;
    say!("Press BOOT on {} to confirm (the LED blinks white, 30 s)...", b.label());
    pair_with(&b)?;
    out!("Paired with {} as {:?}; saved in {}.", b.label(), pair_label(), own_path().display());
    out!("Commands now reach it over Wi-Fi when it is not on USB. `espcrypt wifi on <network>` turns Wi-Fi on for the board if it is off.");
    Ok(())
}

pub fn unpair(a: &[String], bs: &Boards) -> Result<()> {
    let mut own = Own::load();
    let ids: Vec<String> = own.pairings.keys().filter(|id| matches(id, arg(a, 0))).cloned().collect();
    let id = match &ids[..] {
        [id] => id,
        [] => bail!("no pairing made by the command line for that board (pairings made in the app are removed there)"),
        _ => bail!("{} pairings: name one ({})", ids.len(), ids.join(", ")),
    };
    if let Some(b) = bs.iter().find(|b| b.id().eq_ignore_ascii_case(id)) {
        unpair_on(b, &own.pairings[id].pairing.key_id)?;
    }
    own.forget(id);
    own.save()?;
    out!("Removed the pairing with {id}");
    if !on_usb(bs, id) {
        out!("The board still lists it; plug it in and run `espcrypt wifi remove <computer>` to free the place.");
    }
    Ok(())
}

pub fn paired() -> Result<()> {
    let pairs = pairings();
    if pairs.is_empty() {
        out!("Not paired with any board: run `espcrypt pair` with one on USB.");
        return Ok(());
    }
    let row = |(id, p): (&String, &Paired)| format!("{id}\t{}\t{}\t{}", p.pairing.name, p.from, or(&p.last_ip, "-"));
    table("BOARD\tNAME\tPAIRED BY\tLAST ADDRESS", &pairs.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

/// The wireless settings of a board.
pub fn radio(b: &Board) -> Result<board::Radio> {
    if b.remote() {
        return b.dev.cached_status(Duration::from_secs(5))?.radio.ok_or_else(|| anyhow!("plug the board in to read its wireless settings"));
    }
    b.dev.radio().map_err(|e| if errors::says(&e, "unknown command") { anyhow!("this firmware has no Wi-Fi") } else { e })
}

pub fn set_radio(b: &Board, change: serde_json::Value) -> Result<()> {
    if b.remote() {
        bail!("wireless settings change over USB only: plug the board in");
    }
    b.dev.tell("radio_set", "", &change.to_string())
}

/// espcrypt wifi: the wireless settings of a board on USB.
pub fn wifi(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "on off name retry remove");
    let f = parse_flags(rest, "", "keep-password")?;
    if cmd.is_empty() {
        return status(f.arg(0), bs);
    }
    let b = pick_usb(bs, "")?;
    let change = match cmd {
        "remove" => return remove_computer(&b, &f.args.join(" ")),
        "name" => json!({"features": {}, "newName": true}),
        "off" => json!({"features": {"wifiMirror": false}}),
        "retry" => json!({"features": radio(&b)?.features}),
        _ => {
            let mut change = json!({"features": {"wifiMirror": true}});
            let ssid = f.args.join(" ");
            if ssid.is_empty() {
                if radio(&b)?.ssid.is_empty() {
                    bail!("name the network: espcrypt wifi on <network>");
                }
            } else {
                if !f.has("keep-password") {
                    let pw = secret(&format!("Password of {ssid} (empty keeps the saved one): "))?;
                    if !pw.is_empty() {
                        change["password"] = json!(*pw);
                    }
                }
                change["ssid"] = json!(ssid);
            }
            change
        }
    };
    say!("Press BOOT on {} if it blinks white...", b.label());
    set_radio(&b, change)?;
    out!("{} saved its wireless settings and restarts", b.label());
    Ok(())
}

fn status(sel: &str, bs: &Boards) -> Result<()> {
    let b = pick(bs, sel)?;
    let r = radio(&b)?;
    out!("{}: {}", b.label(), crate::board::radio_line(&r));
    if r.safe_mode {
        out!("Wireless is off after repeated crashes: `espcrypt wifi retry` turns it on again.");
    }
    if r.too_warm {
        out!("Wi-Fi is off for a while because the espvault got too warm. It comes back by itself.");
    }
    if !r.clients.is_empty() {
        let own = pairings().remove(&b.id().to_uppercase()).map(|p| p.pairing.key_id);
        let row = |c: &board::RadioClient| format!("{}\t{}{}", c.label, c.key_id, if own.as_ref() == Some(&c.key_id) { "  (this computer)" } else { "" });
        table("PAIRED COMPUTER\tID", &r.clients.iter().map(row).collect::<Vec<_>>());
    }
    Ok(())
}

fn remove_computer(b: &Board, name: &str) -> Result<()> {
    let r = radio(b)?;
    let Some(c) = r.clients.iter().find(|c| same(&c.key_id, name) || same(&c.label, name)) else {
        bail!("no paired computer {name:?} (espcrypt wifi lists them)");
    };
    sure_on(Some(b), &format!("{} can no longer reach this board over Wi-Fi.", c.label))?;
    remove_client(b, &c.key_id)?;
    out!("{} removed", c.label);
    Ok(())
}

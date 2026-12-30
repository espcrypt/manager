//! Boards over Wi-Fi and Bluetooth: the pairings of this computer, and which
//! board a command is about.

use crate::common::*;
use crate::settings;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::board::{self, BLUETOOTH, BleBoard, BleDialer, Device, Dialer, Pairing, WIFI, WifiBoard, WifiDialer};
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
    /// It used Bluetooth the last time.
    pub ble: bool,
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
    /// How each board was reached the last time: "wifi" or "ble".
    pub ways: BTreeMap<String, String>,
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
        self.ways.remove(id);
    }
}

/// Keeps how a board was reached, to look there first the next time.
fn remember(id: &str, way: &str, host: &str) {
    let id = id.to_uppercase();
    let mut own = Own::load();
    let mut new = own.ways.insert(id.clone(), way.into()).is_none_or(|w| w != way);
    if way == "wifi" && !host.is_empty() {
        new |= own.hosts.insert(id, host.into()).is_none_or(|h| h != host);
    }
    if new {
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
    for (k, way) in own.ways {
        if let Some(p) = out.get_mut(&k.to_uppercase()) {
            p.ble = way == "ble";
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
    dial_over(p, Arc::new(WifiDialer::new(p.pairing.clone(), host)), name)
}

fn dial_ble(p: &Paired) -> Result<Arc<Board>> {
    dial_over(p, Arc::new(BleDialer::new(p.pairing.clone())), "")
}

/// Reaches one paired board, wherever it is: first where it was the last time.
pub fn reach(p: &Paired, host: &str) -> Result<Arc<Board>> {
    let wifi = || if or(host, &p.last_ip).is_empty() { bail!("no address is known yet") } else { dial(p, or(host, &p.last_ip), "") };
    if host.is_empty() && p.ble { dial_ble(p).or_else(|e| wifi().map_err(|_| e)) } else { wifi() }
}

fn dial_over(p: &Paired, link: Arc<dyn Dialer>, name: &str) -> Result<Arc<Board>> {
    let dev = Device::over(link);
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
    remember(&p.pairing.device_id, dev.transport(), &at);
    let name = if name.is_empty() { String::new() } else { format!(" ({name})") };
    let port = if dev.transport() == "ble" { "Bluetooth".into() } else { format!("Wi-Fi {at}{name}") };
    let b = Board::new(port, dev, st);
    keep_extra(&b);
    Ok(b)
}

/// Reaches the paired boards that are not on USB. With --host only the board at
/// that address; otherwise the ones that answer on the network, at their last
/// address or over Bluetooth.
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
    // Nothing to look for on the network when all of them were on Bluetooth.
    let on_network = |all: &[&Paired]| -> HashMap<String, WifiBoard> {
        if all.iter().all(|p| p.ble) {
            return HashMap::new();
        }
        board::discover(DISCOVER).into_iter().map(|w| (w.id.to_uppercase(), w)).collect()
    };
    let found = on_network(&want);
    let (mut out, mut last, mut rest) = (Vec::new(), None, Vec::new());
    for p in want {
        let w = found.get(&p.pairing.device_id.to_uppercase());
        let host = w.map_or(&p.last_ip, |w| &w.ip);
        if w.is_none() && (p.ble || host.is_empty()) {
            rest.push(p);
            continue;
        }
        match dial(p, host, w.map_or("", |w| &w.host)) {
            Ok(b) => out.push(b),
            Err(e) => {
                last = Some(e);
                if w.is_none() {
                    rest.push(p);
                }
            }
        }
    }
    // One that is named or known to use Bluetooth is worth the longer search. On
    // a Mac that asks the user for permission first, so not for a guess there.
    rest.retain(|p| p.ble || !sel.is_empty() && !cfg!(target_os = "macos"));
    let mut moved = Vec::new();
    for (p, near) in near(rest, &mut last) {
        match near.then(|| dial_ble(p)) {
            Some(Ok(b)) => out.push(b),
            Some(Err(e)) => last = Some(e),
            None if found.is_empty() && p.ble => moved.push(p),
            None => {}
        }
    }
    // Those may be on Wi-Fi again since the last time.
    if !moved.is_empty() {
        for w in board::discover(DISCOVER) {
            if let Some(p) = moved.iter().find(|p| p.pairing.device_id.eq_ignore_ascii_case(&w.id)) {
                out.extend(dial(p, &w.ip, &w.host).ok());
            }
        }
    }
    out.sort_by_key(|b| b.id());
    match last {
        Some(e) if out.is_empty() && !sel.is_empty() => Err(e),
        _ => Ok(out),
    }
}

const DISCOVER: Duration = Duration::from_millis(1500);
/// A board calls out three times a second, but a radio that also does Wi-Fi
/// misses many of those.
const LISTEN: Duration = Duration::from_secs(6);

/// Which of these are within reach of Bluetooth.
fn near<'a>(want: Vec<&'a Paired>, last: &mut Option<anyhow::Error>) -> Vec<(&'a Paired, bool)> {
    if want.is_empty() {
        return vec![];
    }
    let mut found = 0;
    let is = |b: &BleBoard, p: &Paired| b.id.eq_ignore_ascii_case(&p.pairing.device_id);
    let all = board::search_ble(LISTEN, |b| {
        found += usize::from(want.iter().any(|p| is(b, p)));
        found == want.len()
    });
    let all = all.unwrap_or_else(|e| {
        *last = Some(e);
        vec![]
    });
    want.into_iter().map(|p| (p, all.iter().any(|b| is(b, p)))).collect()
}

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

/// Finds the board for a command: on USB first, then over the air with a saved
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
        [_, ..] => bail!("{} boards answer over the air: name one ({})", ws.len(), serials(&ws)),
        _ if !sel.is_empty() && !bs.is_empty() => bail!("no board {sel:?} on USB ({}) or over the air", serials(bs)),
        _ if usb_busy() => bail!("the boards on USB are in use by the app, and no paired board answers over the air: close the app, or use --host"),
        _ if pairings().is_empty() => bail!("no espvault on USB, and this computer is not paired with one: run `espcrypt pair` with the board on USB"),
        _ => bail!("no espvault on USB, and no paired board answers over Wi-Fi or Bluetooth (is one of them on for the board? try --host <ip>)"),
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

/// Lists every board on the network and within reach of Bluetooth, paired or
/// not.
pub fn scan() -> Result<()> {
    let near = std::thread::spawn(|| board::search_ble(LISTEN, |_| false));
    let mut list = board::discover(Duration::from_secs(2));
    let mut near = near.join().unwrap_or(Ok(vec![])).unwrap_or_else(|e| {
        say!("Bluetooth: {e:#}");
        vec![]
    });
    if list.is_empty() && near.is_empty() {
        out!("No board answers on this network or over Bluetooth. Is one of them on for the board? With Wi-Fi this computer has to be on the same network, with Bluetooth it has to be near.");
        return Ok(());
    }
    near.sort_by(|a, b| a.id.cmp(&b.id));
    list.sort_by(|a, b| a.id.cmp(&b.id));
    let pairs = pairings();
    let paired = |id: &str| yes_no(pairs.contains_key(&id.to_uppercase()));
    let row = |w: &WifiBoard| format!("{}\t{}\t{}\t{}\t{}\t{}", w.id, w.name, w.chip, w.ip, or(&w.host, "- (update the firmware)"), paired(&w.id));
    let close = |b: &BleBoard| format!("{}\t{}\t-\tBluetooth\t-\t{}", b.id, b.name, paired(&b.id));
    table("BOARD\tNAME\tCHIP\tADDRESS\tHOST NAME\tPAIRED", &list.iter().map(row).chain(near.iter().map(close)).collect::<Vec<_>>());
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
    let id = pairing.device_id.to_uppercase();
    if let Some(r) = b.dev.status().ok().and_then(|st| st.radio) {
        own.ways.insert(id.clone(), if r.on(BLUETOOTH) { "ble" } else { "wifi" }.into());
    }
    own.pairings.insert(id, Paired { pairing, ..Default::default() });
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
    let how = if b.st().screen { "Answer on the screen of" } else { "Press BOOT (the LED blinks white) on" };
    say!("{how} {} to confirm (30 s)...", b.label());
    pair_with(&b)?;
    out!("Paired with {} as {:?}; saved in {}.", b.label(), pair_label(), own_path().display());
    out!("Commands now reach it over the air when it is not on USB. `espcrypt wifi on <network>` or `espcrypt ble on` turns the radio of the board on if it is off.");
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
    let row = |(id, p): (&String, &Paired)| format!("{id}\t{}\t{}\t{}", p.pairing.name, p.from, if p.ble { "Bluetooth" } else { or(&p.last_ip, "-") });
    table("BOARD\tNAME\tPAIRED BY\tLAST SEEN AT", &pairs.iter().map(row).collect::<Vec<_>>());
    Ok(())
}

/// The wireless settings of a board.
pub fn radio(b: &Board) -> Result<board::Radio> {
    if b.remote() {
        return b.dev.cached_status(Duration::from_secs(5))?.radio.ok_or_else(|| anyhow!("plug the board in to read its wireless settings"));
    }
    b.dev.radio().map_err(|e| if errors::says(&e, "unknown command") { anyhow!("this firmware has no wireless") } else { e })
}

pub fn set_radio(b: &Board, change: serde_json::Value) -> Result<()> {
    if b.remote() {
        bail!("wireless settings change over USB only: plug the board in");
    }
    b.dev.tell("radio_set", "", &change.to_string())?;
    // Where the commands look for it from now on.
    let on = |f| change["features"][f].as_bool() == Some(true);
    if on(WIFI) || on(BLUETOOTH) {
        remember(&b.id(), if on(BLUETOOTH) { "ble" } else { "wifi" }, "");
    }
    Ok(())
}

/// espcrypt ble: a board on Bluetooth instead of Wi-Fi.
pub fn ble(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "on off");
    if cmd.is_empty() {
        return status(arg(rest, 0), bs);
    }
    let b = pick_usb(bs, "")?;
    let r = radio(&b)?;
    if !r.has_bluetooth() {
        bail!("this firmware has no Bluetooth: update it first (espcrypt update)");
    }
    if cmd == "off" && !r.on(BLUETOOTH) {
        bail!("Bluetooth is not on for {}", b.label());
    }
    if !b.st().screen {
        say!("Press BOOT on {} if it blinks white...", b.label());
    }
    set_radio(&b, json!({"features": r.only(if cmd == "on" { BLUETOOTH } else { "" })}))?;
    out!("{} saved its wireless settings and restarts", b.label());
    Ok(())
}

/// espcrypt wifi: the wireless settings of a board on USB.
pub fn wifi(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "on off name retry remove spare");
    let f = parse_flags(rest, "", "keep-password")?;
    if cmd.is_empty() {
        return status(f.arg(0), bs);
    }
    let b = pick_usb(bs, "")?;
    let change = match cmd {
        "remove" => return remove_computer(&b, &f.args.join(" ")),
        "name" => json!({"features": {}, "newName": true}),
        "off" => json!({"features": radio(&b)?.only("")}),
        "retry" => json!({"features": radio(&b)?.features}),
        "spare" => {
            if radio(&b)?.spare.is_none() {
                bail!("this firmware does not know a second network: update it first (espcrypt update)");
            }
            let ssid = f.args.join(" ");
            let password = if ssid.is_empty() { Default::default() } else { secret(&format!("Password of {ssid}: "))? };
            json!({"features": {}, "spare": {"ssid": ssid, "password": *password}})
        }
        _ => {
            let r = radio(&b)?;
            let mut change = json!({"features": r.only(WIFI)});
            let ssid = f.args.join(" ");
            if ssid.is_empty() {
                if r.ssid.is_empty() {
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
    if !b.st().screen {
        say!("Press BOOT on {} if it blinks white...", b.label());
    }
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
        out!("Wireless is off for a while because the espvault got too warm. It comes back by itself.");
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
    sure_on(Some(b), &format!("{} can no longer reach this board over the air.", c.label))?;
    remove_client(b, &c.key_id)?;
    out!("{} removed", c.label);
    Ok(())
}

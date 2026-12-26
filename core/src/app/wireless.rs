//! Boards over Wi-Fi: pairing with them, and finding them again.

use super::*;
use crate::board::{self, Device, Pairing, Radio, WifiBoard, WifiDialer, supported_chip};
use crate::errors::{Known, is, says};
use crate::util::cut;
use anyhow::{Context, anyhow, bail};
use std::collections::BTreeMap;

const PORT: &str = "wifi://";
const LOST_AFTER: Duration = secs(20);

/// What the page shows of a board and its radio.
#[derive(Clone)]
pub struct Wireless {
    pub board: Arc<Entry>,
    /// None on firmware without one.
    pub radio: Option<Radio>,
    /// The key of this computer on the board.
    pub paired: Option<String>,
    pub name: String,
    pub last_crash: String,
}

/// What to change; the rest stays as it is.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WirelessChange {
    pub features: BTreeMap<String, bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub new_name: bool,
}

/// Why the last search did not end with a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Problem {
    #[default]
    None,
    /// This computer keeps the app off the local network.
    Blocked,
    /// No board answered at all.
    Silent,
    Said(String),
}

/// The search for paired boards that are not connected.
#[derive(Clone, Debug, Default)]
pub struct Searching {
    pub now: bool,
    pub connecting: Vec<String>,
    pub waiting: Vec<String>,
    /// How many boards the app looks for by itself.
    pub paired: usize,
    pub problem: Problem,
}

#[derive(Default)]
pub(super) struct Search {
    now: bool,
    waiting: Vec<String>,
    problem: Problem,
    joins: BTreeMap<String, Join>,
}

#[derive(Default)]
struct Join {
    name: String,
    busy: bool,
    fails: u32,
    next: Option<Instant>,
    problem: String,
}

fn up(id: &str) -> String {
    id.to_uppercase()
}

impl App {
    pub(super) fn pairing(&self, serial: &str) -> Option<WirelessPairing> {
        self.settings.lock().wireless.get(&up(serial)).cloned()
    }

    fn save_pairing(&self, p: WirelessPairing) {
        self.remember(|s| drop(s.wireless.insert(up(&p.pairing.device_id), p)));
    }

    pub(super) fn forget_pairing(&self, serial: &str) {
        if self.pairing(serial).is_some() {
            self.remember(|s| drop(s.wireless.remove(&up(serial))));
        }
    }

    /// The key of this computer on a board, or nothing.
    pub(super) fn paired_as(&self, serial: &str) -> String {
        self.pairing(serial).map(|p| p.pairing.key_id).unwrap_or_default()
    }

    fn usb_board(&self, id: &str) -> Result<Arc<Entry>> {
        let e = self.board(id)?;
        if e.wifi() {
            bail!("wireless settings can only be changed over USB: plug the ESP32 in");
        }
        Ok(e)
    }

    pub fn wireless(&self, id: &str) -> Result<Wireless> {
        let e = self.board(id)?;
        let own = self.pairing(&e.serial);
        let name = own.as_ref().map(|p| p.pairing.name.clone()).unwrap_or_default();
        let st = e.status(5);
        let last_crash = st.as_ref().map(|s| s.last_crash.clone()).unwrap_or_default();
        let mut w = Wireless { paired: own.as_ref().map(|p| p.pairing.key_id.clone()), board: e.clone(), radio: None, name, last_crash };
        if e.wifi() {
            w.radio = st?.radio;
            return Ok(w);
        }
        let r = match e.device.radio() {
            Err(x) if says(&x, "unknown command") => return Ok(w),
            r => r?,
        };
        w.name = r.name.clone();
        if let Some(p) = own {
            if r.clients.iter().any(|c| c.key_id == p.pairing.key_id) {
                let mut now = p.clone();
                now.pairing.name = r.name.clone();
                now.wifi = r.features.get("wifiMirror").copied().unwrap_or_default();
                if !r.ip.is_empty() {
                    now.last_ip = r.ip.clone();
                }
                if now != p {
                    self.save_pairing(now);
                }
            } else {
                self.forget_pairing(&e.serial);
                w.paired = None;
            }
        }
        w.radio = r.supported.then_some(r);
        Ok(w)
    }

    /// The board restarts with the new settings.
    pub fn set_wireless(&self, id: &str, mut change: WirelessChange) -> Result<()> {
        let e = self.usb_board(id)?;
        change.ssid = change.ssid.map(|s| s.trim().into());
        say!(self, "info", "[Wireless] Saving settings on {}", e.label);
        e.device.tell("radio_set", "", &serde_json::to_string(&change)?)?;
        say!(self, "info", "[Wireless] {} saved its wireless settings and restarts", e.label);
        self.drop_board(&e);
        Ok(())
    }

    /// Pairs this computer with a board, so that it can use it over Wi-Fi.
    pub fn pair_wireless(&self, id: &str) -> Result<()> {
        let e = self.usb_board(id)?;
        let host = crate::util::computer_name();
        let label = if host.is_empty() { "espcrypt" } else { cut(host.trim_end_matches(".local"), 31) };
        if let Some(old) = self.pairing(&e.serial) {
            let _ = e.device.tell("radio_unpair", &old.pairing.key_id, "");
        }
        let p: Pairing = e.device.command("radio_pair", label, "", "", "")?;
        say!(self, "info", "[Wireless] This computer is paired with {} ({})", e.label, p.name);
        self.save_pairing(WirelessPairing { pairing: p, chip: e.chip.clone(), ..Default::default() });
        Ok(())
    }

    /// Ends the pairing of a computer, or of this one.
    pub fn unpair_wireless(&self, id: &str, key: Option<&str>) -> Result<()> {
        let e = self.board(id)?;
        let own = self.paired_as(&e.serial);
        let key = key.unwrap_or(&own);
        if !e.wifi() && !key.is_empty() {
            match e.device.tell("radio_unpair", key, "") {
                Err(x) if !says(&x, "unknown pairing") => return Err(x),
                _ => self.drop_board(&e),
            }
        }
        if own == key {
            self.forget_pairing(&e.serial);
        }
        Ok(())
    }

    // ---- Finding them ----

    /// Notices within about 12 seconds that a board on Wi-Fi lost its power or
    /// left the network, and closes its vaults.
    pub(super) fn watch_links(&self) {
        while self.ctx.sleep(board::LINK_CHECK_INTERVAL) {
            if self.rom_busy() {
                continue;
            }
            std::thread::scope(|s| {
                for e in self.entries().into_iter().filter(|e| e.wifi()) {
                    s.spawn(move || {
                        if e.device.link_lost() && !self.rom_busy() {
                            say!(self, "warn", "[Wireless] {} is gone from the network", e.label);
                            self.drop_board(&e);
                        }
                    });
                }
            });
        }
    }

    pub(super) fn watch_network(&self) {
        let mut fails = HashMap::new();
        while !self.ctx.done() {
            if !self.rom_busy() {
                self.drop_silent(&mut fails);
                self.look_on_network();
            }
            self.ctx.sleep(secs(2));
        }
    }

    fn drop_silent(&self, fails: &mut HashMap<String, u32>) {
        for e in self.entries().into_iter().filter(|e| e.wifi()) {
            // A board that has not answered for a long time is gone, even if a
            // command is still waiting on it (its status is then an old one).
            let age = e.device.last_status_at().map(|t| t.elapsed());
            if e.device.cached_status(secs(10)).is_ok() && age.is_none_or(|a| a <= 2 * LOST_AFTER) {
                fails.remove(&e.id);
                continue;
            }
            let age = e.device.last_status_at().map(|t| t.elapsed());
            if age.is_some_and(|a| a < LOST_AFTER || a < 3 * LOST_AFTER && e.device.link_alive()) {
                continue;
            }
            let n = fails.entry(e.id.clone()).or_insert(0);
            *n += 1;
            if *n >= 2 {
                fails.remove(&e.id);
                say!(self, "warn", "[Wireless] Lost {} (no answer for {} seconds)", e.label, LOST_AFTER.as_secs());
                self.drop_board(&e);
            }
        }
    }

    fn look_on_network(&self) {
        let s = self.settings();
        let pairings: Vec<WirelessPairing> = if s.auto_connect { s.wireless.into_values().collect() } else { vec![] };
        let missing: Vec<&WirelessPairing> = pairings.iter().filter(|p| self.by_serial(&p.pairing.device_id).is_none()).collect();
        self.searching(|s| s.waiting = missing.iter().map(|p| p.pairing.name.clone()).collect());
        if missing.is_empty() {
            return self.searching(|s| {
                s.now = false;
                if self.settings().auto_connect {
                    s.problem = Problem::None;
                }
            });
        }
        self.searching(|s| s.now = true);
        let found = Mutex::new(HashSet::new());
        let meet = |b: &WifiBoard| {
            if found.lock().insert(up(&b.id))
                && let Some(p) = missing.iter().find(|p| p.pairing.device_id.eq_ignore_ascii_case(&b.id))
            {
                self.join(p, &b.ip);
            }
        };
        std::thread::scope(|s| {
            for p in missing.iter().filter(|p| !p.last_ip.is_empty()) {
                let meet = &meet;
                s.spawn(move || {
                    if let Ok(b) = board::probe(&p.last_ip, Duration::from_millis(1200)) {
                        meet(&b);
                    }
                });
            }
            board::search(Duration::from_millis(1500), meet);
        });
        let found = found.into_inner();
        let any = missing.iter().any(|p| found.contains(&up(&p.pairing.device_id)));
        let blocked = found.is_empty() && network_blocked();
        self.searching(|s| {
            let before = std::mem::take(&mut s.problem);
            let said = missing.iter().filter_map(|p| s.joins.get(&up(&p.pairing.device_id))).find(|j| !j.busy && !j.problem.is_empty());
            s.problem = match said {
                _ if blocked => Problem::Blocked,
                _ if missing.len() == pairings.len() && !any => Problem::Silent,
                Some(j) => Problem::Said(j.problem.clone()),
                None => Problem::None,
            };
            if blocked && before != Problem::Blocked {
                say!(self, "warn", "[Wireless] This computer blocks the app from the local network");
            }
            s.now = false;
        });
    }

    fn searching(&self, f: impl FnOnce(&mut Search)) {
        f(&mut self.search.lock());
        self.emit(Event::Searching);
    }

    pub fn wireless_search(&self) -> Searching {
        let paired = Some(self.settings()).filter(|s| s.auto_connect).map_or(0, |s| s.wireless.len());
        let s = self.search.lock();
        let mut connecting: Vec<String> = s.joins.values().filter(|j| j.busy).map(|j| j.name.clone()).collect();
        connecting.sort();
        Searching { now: s.now, connecting, waiting: s.waiting.clone(), paired, problem: s.problem.clone() }
    }

    /// Connects to a paired board that was seen, without waiting for it. After a
    /// failure it gets some time first.
    fn join(&self, p: &WirelessPairing, ip: &str) {
        let id = up(&p.pairing.device_id);
        {
            let mut s = self.search.lock();
            let j = s.joins.entry(id.clone()).or_default();
            if j.busy || j.next.is_some_and(|t| Instant::now() < t) {
                return;
            }
            (j.name, j.busy) = (p.pairing.name.clone(), true);
        }
        self.emit(Event::Searching);
        let (p, ip) = (p.clone(), ip.to_string());
        self.go(move |a| {
            let done = a.connect_wifi(p, &ip);
            a.searching(|s| {
                let j = s.joins.entry(id).or_default();
                *j = Join { name: std::mem::take(&mut j.name), fails: j.fails, ..Default::default() };
                match done {
                    Ok(()) => (j.fails, s.problem) = (0, Problem::None),
                    Err(e) => {
                        j.fails += 1;
                        j.next = Some(Instant::now() + secs(60).min(secs(2 << j.fails.min(5))));
                        j.problem = crate::errors::text(&e);
                        s.problem = Problem::Said(j.problem.clone());
                    }
                }
            });
        });
    }

    fn connect_wifi(&self, mut p: WirelessPairing, ip: &str) -> Result<()> {
        let name = p.pairing.name.clone();
        let d = Device::over(format!("{PORT}{ip}"), Arc::new(WifiDialer::new(p.pairing.clone(), ip)));
        let st = d.status().and_then(|st| if supported_chip(&st.chip) { Ok(st) } else { bail!("it does not run espcrypt firmware") });
        let st = match st {
            Ok(st) => st,
            Err(e) => {
                d.close();
                say!(self, "warn", "[Wireless] {name} answered but did not connect: {e:#}");
                if is(&e, Known::UnknownClient) {
                    say!(self, "warn", "[Wireless] {name} no longer knows this computer; pair it again over USB");
                    self.forget_pairing(&p.pairing.device_id);
                }
                return Err(join_error(&name, e));
            }
        };
        let _one = self.switching.lock();
        if self.by_serial(&p.pairing.device_id).is_some() {
            d.close();
            return Ok(());
        }
        self.register(d, &st).inspect_err(|e| say!(self, "warn", "[Wireless] {name}: {e:#}")).context(name.clone())?;
        if p.last_ip != ip {
            p.last_ip = ip.into();
            self.save_pairing(p);
        }
        say!(self, "info", "[Wireless] Connected to {name} over Wi-Fi");
        Ok(())
    }
}

fn join_error(name: &str, e: anyhow::Error) -> anyhow::Error {
    use std::io::ErrorKind::{ConnectionRefused, TimedOut, WouldBlock};
    let kind = e.chain().find_map(|c| c.downcast_ref::<std::io::Error>()).map(|e| e.kind());
    if kind == Some(ConnectionRefused) || says(&e, "refused") {
        return anyhow!("{name} has no free place for this computer yet; it tries again by itself");
    }
    if matches!(kind, Some(TimedOut | WouldBlock)) || says(&e, "did not respond") {
        return anyhow!("{name} is on Wi-Fi, but its answers do not get through. Put it closer to the router, or plug it in by USB");
    }
    e.context(format!("{name} answered but did not connect"))
}

/// Whether the computer keeps this app from the local network.
fn network_blocked() -> bool {
    use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable, PermissionDenied};
    let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") else { return false };
    let to = (std::net::Ipv4Addr::new(224, 0, 0, 251), 5353);
    s.send_to(&[0; 12], to).is_err_and(|e| matches!(e.kind(), HostUnreachable | NetworkUnreachable | PermissionDenied))
}

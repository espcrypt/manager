//! Boards over Wi-Fi and Bluetooth: pairing with them, and finding them again.

use super::*;
use crate::board::{self, BleBoard, BleDialer, Device, Dialer, Pairing, Radio, TailDialer, WifiBoard, WifiDialer, supported_chip};
use crate::errors::{Known, is, says};
use crate::util::cut;
use anyhow::{Context, anyhow, bail};
use std::collections::BTreeMap;

const LOST_AFTER: Duration = secs(20);
/// A try to connect that takes longer than this hangs, and does not keep the
/// next one waiting.
const TRY_ENDS: Duration = secs(120);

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
    /// The network for when the first one is not there; without a name none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spare: Option<Network>,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub new_name: bool,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Network {
    pub ssid: String,
    pub password: String,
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
    /// None is within reach of Bluetooth.
    Far,
    Said(String),
}

/// How a board can be reached without a cable, and where.
#[derive(Clone)]
pub(super) enum Air {
    Wifi(String),
    Bluetooth,
    /// It called this computer.
    Tailnet,
}

/// The search for paired boards that are not connected.
#[derive(Clone, Debug, Default)]
pub struct Searching {
    pub now: bool,
    pub connecting: Vec<String>,
    pub waiting: Vec<String>,
    /// All of those use Bluetooth.
    pub ble: bool,
    /// Some use Bluetooth and some Wi-Fi.
    pub both: bool,
    /// How many boards the app looks for by itself.
    pub paired: usize,
    pub problem: Problem,
    /// That is about Bluetooth.
    pub on_ble: bool,
}

/// For so long after the start, and after a board went away, it is looked for on
/// Bluetooth all the time, and after that only now and then. There is one radio:
/// while a computer looks, others hardly get through, and a Mac then does not
/// let headphones connect.
const OFTEN: Duration = secs(30);

#[derive(Default)]
pub(super) struct Search {
    now: bool,
    waiting: Vec<String>,
    ble: bool,
    both: bool,
    /// Over Wi-Fi, and over Bluetooth.
    problem: Problem,
    ble_problem: Problem,
    /// By the ID of the board, and whether it goes over Bluetooth: one way
    /// never waits for the other.
    joins: BTreeMap<(String, bool), Join>,
}

#[derive(Default)]
struct Join {
    name: String,
    /// Since when it tries now.
    since: Option<Instant>,
    fails: u32,
    next: Option<Instant>,
    problem: String,
}

impl Join {
    fn busy(&self) -> bool {
        self.since.is_some_and(|t| t.elapsed() < TRY_ENDS)
    }
}

impl Search {
    /// What the last try to connect with one of these said.
    fn said(&self, missing: &[WirelessPairing], ble: bool) -> Problem {
        let joins = missing.iter().filter_map(|p| self.joins.get(&(up(&p.pairing.device_id), ble)));
        joins.filter(|j| !j.busy() && !j.problem.is_empty()).map(|j| Problem::Said(j.problem.clone())).next().unwrap_or_default()
    }
}

fn up(id: &str) -> String {
    id.to_uppercase()
}

impl App {
    pub(super) fn pairing(&self, serial: &str) -> Option<WirelessPairing> {
        self.settings.lock().wireless.get(&up(serial)).cloned()
    }

    /// Keeps what a board says about its radio: this computer looks for it there.
    pub(super) fn note_radio(&self, serial: &str, r: &Radio) {
        let Some(p) = self.pairing(serial) else { return };
        let mut now = p.clone();
        (now.wifi, now.ble, now.switches) = (r.on(board::WIFI), r.on(board::BLUETOOTH), r.button);
        if !r.name.is_empty() {
            now.pairing.name = r.name.clone();
        }
        if !r.ip.is_empty() {
            now.last_ip = r.ip.clone();
        }
        if now != p {
            self.save_pairing(now);
        }
    }

    /// Keeps the address that a board on USB got on Wi-Fi: once it is unplugged
    /// it is looked for there, also on a network that carries no broadcasts.
    pub(super) fn note_address(&self, serial: &str, r: &Radio) {
        if let Some(p) = self.pairing(serial).filter(|p| p.wifi && r.on(board::WIFI) && !r.ip.is_empty() && p.last_ip != r.ip) {
            self.save_pairing(WirelessPairing { last_ip: r.ip.clone(), ..p });
        }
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
        if e.remote() {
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
        if e.remote() {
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
                self.note_radio(&e.serial, &r);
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
        change.spare = change.spare.map(|n| Network { ssid: n.ssid.trim().into(), ..n });
        say!(self, "info", "[Wireless] Saving settings on {}", e.label);
        e.device.tell("radio_set", "", &serde_json::to_string(&change)?)?;
        // Known at once: the board may not come back over USB to tell it, and
        // then it would be looked for in the wrong place.
        if let Some(p) = self.pairing(&e.serial) {
            let on = |f, was| change.features.get(f).copied().unwrap_or(was);
            let now = WirelessPairing { wifi: on(board::WIFI, p.wifi), ble: on(board::BLUETOOTH, p.ble), ..p.clone() };
            if now != p {
                self.save_pairing(now);
            }
            // What went wrong with the old settings says nothing about these.
            self.search.lock().joins.retain(|(id, _), j| j.busy() || *id != up(&e.serial));
        }
        say!(self, "info", "[Wireless] {} saved its wireless settings and restarts", e.label);
        self.drop_board(&e);
        Ok(())
    }

    /// Pairs this computer with a board, so that it can use it over the air.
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
        if let Some(r) = e.status(5).ok().and_then(|st| st.radio) {
            self.note_radio(&e.serial, &r);
        }
        Ok(())
    }

    /// Pairs with a board through the code on its screen, without a cable. Every
    /// board that is near is tried: only the one that made the code knows it.
    pub fn pair_with_code(&self, code: &str) -> Result<()> {
        let code = board::pairing_code(code)?;
        let near = Mutex::new(Vec::<(String, String, Option<String>)>::new());
        let meet = |id: &str, name: &str, ip: Option<&str>| {
            let mut near = near.lock();
            if !near.iter().any(|(known, _, at)| known == id && at.is_some() == ip.is_some()) {
                near.push((id.into(), name.into(), ip.map(str::to_string)));
            }
        };
        let ble = std::thread::scope(|s| {
            let ble = s.spawn(|| {
                board::search_ble(secs(8), |b| {
                    meet(&b.id, &b.name, None);
                    self.ctx.done()
                })
            });
            board::search(secs(3), |b| meet(&b.id, &b.name, Some(&b.ip)));
            ble.join().unwrap_or_else(|_| Ok(vec![]))
        });
        let near = near.into_inner();
        if near.is_empty() {
            ble.context("no espvault found nearby")?;
            bail!("no espvault found nearby: turn on Wi-Fi or Bluetooth on it, and stay on the same network");
        }
        for (id, name, ip) in near {
            let old = self.pairing(&id);
            let new = WirelessPairing { pairing: Pairing::from_code(&code, &id, &name), ..Default::default() };
            // Kept first: connecting fills in the rest of it.
            self.save_pairing(new.clone());
            if self.connect_air(new, ip.map_or(Air::Bluetooth, Air::Wifi)).is_ok() {
                say!(self, "info", "[Wireless] This computer is paired with {name}");
                return Ok(());
            }
            match old {
                Some(old) => self.save_pairing(old),
                None => self.forget_pairing(&id),
            }
        }
        bail!("no espvault nearby knows this code: check it, or let the espvault make a new one")
    }

    /// Ends the pairing of a computer, or of this one.
    pub fn unpair_wireless(&self, id: &str, key: Option<&str>) -> Result<()> {
        let e = self.board(id)?;
        let own = self.paired_as(&e.serial);
        let key = key.unwrap_or(&own);
        if !e.remote() && !key.is_empty() {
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

    /// Notices that a board over the air lost its power or is out of reach (over
    /// Wi-Fi within about 12 seconds), and closes its vaults.
    pub(super) fn watch_links(self: &Arc<Self>) {
        // Apart, because one on Bluetooth may take a while to come back.
        self.go(|a| a.watch_links_over("ble"));
        self.go(|a| a.watch_links_over("tailnet"));
        self.watch_links_over("wifi");
    }

    fn watch_links_over(&self, transport: &str) {
        while self.ctx.sleep(board::LINK_CHECK_INTERVAL) {
            if self.rom_busy() {
                continue;
            }
            std::thread::scope(|s| {
                for e in self.entries().into_iter().filter(|e| e.transport() == transport) {
                    s.spawn(move || {
                        let broken = e.device.link_broken();
                        if broken {
                            // Shown now: looking for it again takes a while.
                            self.emit(Event::Boards);
                        }
                        if e.device.link_lost() && !self.rom_busy() {
                            let what = if e.device.restarted() { "has restarted" } else { "is out of reach" };
                            say!(self, "warn", "[Wireless] {} {what}", e.label);
                            self.drop_board(&e);
                        } else if broken {
                            self.emit(Event::Boards);
                        }
                    });
                }
            });
        }
    }

    pub(super) fn watch_network(self: &Arc<Self>) {
        self.go(|a| a.watch_bluetooth());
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
        for e in self.entries().into_iter().filter(|e| e.remote()) {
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
                // Closing its vaults can take minutes; the search goes on.
                self.go(move |a| a.drop_board(&e));
            }
        }
    }

    /// The boards the app looks for by itself, and which of them are not here.
    fn missing(&self) -> (Vec<WirelessPairing>, Vec<WirelessPairing>) {
        let s = self.settings();
        let all: Vec<WirelessPairing> = if s.auto_connect { s.wireless.into_values().collect() } else { vec![] };
        let missing = all.iter().filter(|p| self.by_serial(&p.pairing.device_id).is_none()).cloned().collect();
        (all, missing)
    }

    /// Looks for the paired boards on Bluetooth. Apart from the network, because
    /// this takes longer.
    fn watch_bluetooth(&self) {
        let gone = || -> HashSet<String> { self.missing().1.iter().map(|p| up(&p.pairing.device_id)).collect() };
        let mut known = gone();
        let (mut quick, mut seen) = (Instant::now(), true);
        for round in 0.. {
            if !self.rom_busy() {
                // Another computer may have set a board to Bluetooth, so now and
                // then all of them are looked for. On a Mac this first asks the
                // user for permission, so not for nothing there. A board that
                // changes with its button can be on it at any moment.
                let all = round % 3 == 2 && !cfg!(target_os = "macos");
                self.look_on_bluetooth(all, round % 2 == 1);
            }
            let looked = Instant::now();
            loop {
                if !self.ctx.sleep(secs(1)) {
                    return;
                }
                let now = gone();
                let new = !now.is_subset(&known);
                known = now;
                if new {
                    quick = Instant::now();
                }
                let before = std::mem::replace(&mut seen, self.in_view());
                // Somebody who comes back to the app may want one now.
                let pause = if quick.elapsed() < OFTEN || seen && !before {
                    secs(5)
                } else if seen {
                    secs(40)
                } else {
                    secs(60)
                };
                if new || looked.elapsed() >= pause {
                    break;
                }
            }
        }
    }

    fn look_on_bluetooth(&self, all: bool, switched: bool) {
        let mut missing = self.missing().1;
        let sure = missing.iter().any(|p| p.ble);
        missing.retain(|p| all || p.ble || switched && p.switches);
        if missing.is_empty() {
            return self.searching(|s| s.ble_problem = Problem::None);
        }
        let mut found = 0;
        let looked = board::search_ble(secs(5), |b: &BleBoard| {
            if let Some(p) = missing.iter().find(|p| p.pairing.device_id.eq_ignore_ascii_case(&b.id)) {
                found += 1;
                self.join(p, None);
            }
            found == missing.len() || self.ctx.done()
        });
        self.searching(|s| {
            s.ble_problem = match looked {
                _ if !sure => Problem::None,
                Err(e) => Problem::Said(crate::errors::text(&e)),
                Ok(_) if found == 0 => Problem::Far,
                Ok(_) => s.said(&missing, true),
            }
        });
    }

    fn look_on_network(&self) {
        let (pairings, missing) = self.missing();
        self.searching(|s| {
            s.waiting = missing.iter().map(|p| p.pairing.name.clone()).collect();
            let ble = missing.iter().filter(|p| p.ble).count();
            s.ble = ble > 0 && ble == missing.len();
            s.both = ble > 0 && !s.ble;
        });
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
                self.join(p, Some(&b.ip));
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
        // One on Bluetooth is not missed here.
        let here = |all: Vec<WirelessPairing>| -> Vec<WirelessPairing> { all.into_iter().filter(|p| !p.ble).collect() };
        let (pairings, missing) = (here(pairings), here(missing));
        let any = missing.iter().any(|p| found.contains(&up(&p.pairing.device_id)));
        let blocked = found.is_empty() && !missing.is_empty() && network_blocked();
        self.searching(|s| {
            let before = std::mem::take(&mut s.problem);
            s.problem = match () {
                _ if blocked => Problem::Blocked,
                _ if !missing.is_empty() && missing.len() == pairings.len() && !any => Problem::Silent,
                _ => s.said(&missing, false),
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
        let mut connecting: Vec<String> = s.joins.values().filter(|j| j.busy()).map(|j| j.name.clone()).collect();
        connecting.sort();
        connecting.dedup();
        // With boards on both, silence on Wi-Fi may not hide what is wrong with
        // Bluetooth.
        let on_ble = match (&s.problem, &s.ble_problem) {
            _ if s.ble => true,
            (Problem::None, _) | (_, Problem::Said(_)) => true,
            (Problem::Silent, _) => s.both,
            _ => false,
        };
        let problem = if on_ble { &s.ble_problem } else { &s.problem }.clone();
        Searching { now: s.now, connecting, waiting: s.waiting.clone(), ble: s.ble, both: s.both, paired, problem, on_ble }
    }

    /// Connects to a paired board that was seen on the network, or without an
    /// address on Bluetooth; does not wait for it. After a failure it gets some
    /// time first.
    fn join(&self, p: &WirelessPairing, ip: Option<&str>) {
        let ble = ip.is_none();
        let key = (up(&p.pairing.device_id), ble);
        let since = Instant::now();
        {
            let mut s = self.search.lock();
            let j = s.joins.entry(key.clone()).or_default();
            if j.busy() || j.next.is_some_and(|t| since < t) {
                return;
            }
            (j.name, j.since) = (p.pairing.name.clone(), Some(since));
        }
        self.emit(Event::Searching);
        let (p, air) = (p.clone(), ip.map_or(Air::Bluetooth, |ip| Air::Wifi(ip.into())));
        self.go(move |a| {
            let done = a.connect_air(p, air);
            a.searching(|s| {
                let j = s.joins.entry(key).or_default();
                // It hung, and another try has taken over.
                if j.since.is_some_and(|t| t != since) {
                    return;
                }
                *j = Join { name: std::mem::take(&mut j.name), fails: j.fails, ..Default::default() };
                let problem = if ble { &mut s.ble_problem } else { &mut s.problem };
                match done {
                    Ok(()) => (j.fails, *problem) = (0, Problem::None),
                    Err(e) => {
                        j.fails += 1;
                        j.next = Some(Instant::now() + secs(60).min(secs(2 << j.fails.min(5))));
                        j.problem = crate::errors::text(&e);
                        *problem = Problem::Said(j.problem.clone());
                    }
                }
            });
        });
    }

    pub(super) fn connect_air(&self, p: WirelessPairing, air: Air) -> Result<()> {
        let name = p.pairing.name.clone();
        let link: Arc<dyn Dialer> = match &air {
            Air::Wifi(ip) => Arc::new(WifiDialer::new(p.pairing.clone(), ip)),
            Air::Bluetooth => Arc::new(BleDialer::new(p.pairing.clone())),
            Air::Tailnet => Arc::new(TailDialer::new(p.pairing.clone())),
        };
        let d = Device::over(link);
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
                return Err(match air {
                    Air::Wifi(_) => join_error(&name, e),
                    Air::Bluetooth => e.context(format!("{name} is near but did not connect")),
                    Air::Tailnet => e.context(format!("{name} called but did not connect")),
                });
            }
        };
        let _one = self.switching.lock();
        if self.by_serial(&p.pairing.device_id).is_some() {
            d.close();
            return Ok(());
        }
        self.register(d, &st).inspect_err(|e| say!(self, "warn", "[Wireless] {name}: {e:#}")).context(name.clone())?;
        let mut now = p.clone();
        let way = board::way(match air {
            Air::Wifi(ip) => {
                (now.wifi, now.ble, now.last_ip) = (true, false, ip);
                "wifi"
            }
            Air::Bluetooth => {
                (now.wifi, now.ble) = (false, true);
                "ble"
            }
            Air::Tailnet => "tailnet",
        });
        now.switches = st.radio.as_ref().is_some_and(|r| r.button);
        if now != p {
            self.save_pairing(now);
        }
        say!(self, "info", "[Wireless] Connected to {name} over {way}");
        // Why a connection was lost before: a restart of the board, or the air.
        let radio = st.radio.unwrap_or_default();
        if !radio.ble_stats.is_empty() && way == "Bluetooth" {
            say!(self, "info", "[Wireless] {name} runs for {}s (last start: {}), signal {}, Bluetooth {:?}", st.uptime.round(), st.reset_reason, radio.rssi, radio.ble_stats);
        }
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

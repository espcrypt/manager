//! The espvaults that are here, over USB, Wi-Fi and Bluetooth, and the one that
//! is chosen.

use super::settings::Settings;
use super::*;
use crate::board::{Device, PinStatus, Status, supported_chip};
use crate::slots::Side;
use crate::{board, esp, vault};
use anyhow::{Context, anyhow, bail};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8};

pub struct Entry {
    /// "ESP32-S3:1C2904BD668C"
    pub id: String,
    pub label: String,
    /// "COM5", or "wifi://" with the address, or "ble://" with the ID.
    pub port: String,
    pub chip: String,
    pub serial: String,
    pub device: Arc<Device>,
    checking: AtomicBool,
    shown: AtomicU8,
}

impl Entry {
    pub fn new(device: Arc<Device>, st: &Status) -> Entry {
        let serial = if st.device_id.is_empty() { &st.serial } else { &st.device_id };
        let port = device.link.as_ref().map_or_else(|| device.port.clone(), |l| format!("{}://{}", l.transport(), l.address()));
        Entry {
            id: id_of(st, &port),
            label: format!("{} · {}", vault::kind(&st.chip), if serial.is_empty() { &port } else { serial }),
            port,
            chip: st.chip.clone(),
            serial: serial.clone(),
            device,
            checking: AtomicBool::new(false),
            shown: AtomicU8::new(0),
        }
    }

    /// How vaults know this board: its chip and serial number.
    pub fn key(&self) -> String {
        if self.serial.is_empty() { String::new() } else { format!("{} {}", self.chip, self.serial) }
    }

    /// "usb", "wifi" or "ble".
    pub fn transport(&self) -> &'static str {
        self.device.transport()
    }

    /// "USB", "Wi-Fi" or "Bluetooth".
    pub fn way(&self) -> &'static str {
        board::way(self.transport())
    }

    /// How somebody says yes to a dangerous step on the board itself.
    pub fn confirms(&self) -> &'static str {
        if self.device.last_status(secs(600)).is_some_and(|st| st.screen) {
            "answer on its screen"
        } else {
            "press BOOT on the board, then hold BOOT for 2 seconds"
        }
    }

    /// It is used over the air.
    pub fn remote(&self) -> bool {
        self.device.link.is_some()
    }

    /// How old its status may be before it is asked again: asking every 1.5 s
    /// keeps a link busy, and every other command waits behind it.
    fn fresh(&self, usb: u64) -> Duration {
        secs(match self.transport() {
            "usb" => usb,
            "wifi" => 5,
            _ => 15,
        })
    }

    /// How it is, for the pages. One missed status (the board busy with a long
    /// command) is no reason to show it as locked for a moment.
    fn said(&self, busy: bool) -> Option<Status> {
        let last = || self.device.last_status(secs(600));
        // Over Bluetooth it is known at once that a board is gone; what it said
        // before is then not how it is.
        let lost = !busy && self.device.link_broken();
        if busy { last() } else if lost { None } else { self.status(5).ok().or_else(last) }
    }

    /// The status, from no longer ago than usb seconds.
    pub fn status(&self, usb: u64) -> Result<Status> {
        self.device.cached_status(self.fresh(usb))
    }
}

fn id_of(st: &Status, port: &str) -> String {
    let up = |s: &str| s.trim().to_uppercase();
    let serial = if st.device_id.trim().is_empty() { up(&st.serial) } else { up(&st.device_id) };
    if serial.is_empty() { format!("port:{}", up(port)) } else { format!("{}:{serial}", up(&st.chip)) }
}

#[derive(Default)]
pub(super) struct Boards {
    pub list: BTreeMap<String, Arc<Entry>>,
    active: String,
    /// Ports of boards that the user disconnected.
    refused: HashSet<String>,
}

impl Boards {
    fn remove(&mut self, e: &Arc<Entry>) -> bool {
        if !self.list.get(&e.id).is_some_and(|x| Arc::ptr_eq(x, e)) {
            return false;
        }
        self.list.remove(&e.id);
        if self.active == e.id {
            self.active.clear();
        }
        true
    }

    /// The chosen one; without a choice one on USB rather than one on the air.
    fn active(&mut self) -> Option<Arc<Entry>> {
        if !self.list.contains_key(&self.active) {
            self.active = self.list.values().min_by_key(|e| e.remote()).map(|e| e.id.clone()).unwrap_or_default();
        }
        self.list.get(&self.active).cloned()
    }
}

/// A board on the pages.
#[derive(Clone)]
pub struct BoardView {
    pub board: Arc<Entry>,
    pub active: bool,
    pub unlocked: bool,
    /// It says how it is.
    pub answers: bool,
    /// Its part in the mirror.
    pub role: Option<Side>,
}

/// What the chosen board said last.
#[derive(Clone)]
pub struct Chosen {
    pub board: Arc<Entry>,
    /// Something else has it for itself now, such as an update.
    pub busy: bool,
    pub answers: bool,
    pub status: Status,
    pub pin: PinStatus,
    /// The firmware it runs, for updates.
    pub firmware: &'static str,
}

const CHOOSE: &str = "select a connected espvault";
const CONNECT: &str = "connect this espvault first";

impl App {
    pub fn entries(&self) -> Vec<Arc<Entry>> {
        self.boards.lock().list.values().cloned().collect()
    }

    pub fn entry(&self, id: &str) -> Option<Arc<Entry>> {
        self.boards.lock().list.get(id).cloned()
    }

    /// The board with this id, or the chosen one for none.
    pub fn board(&self, id: &str) -> Result<Arc<Entry>> {
        if id.is_empty() { self.active().context(CHOOSE) } else { self.entry(id).context(CONNECT) }
    }

    pub(super) fn by_serial(&self, serial: &str) -> Option<Arc<Entry>> {
        self.boards.lock().list.values().find(|e| e.serial.eq_ignore_ascii_case(serial)).cloned()
    }

    pub(super) fn by_port(&self, port: &str) -> Option<Arc<Entry>> {
        self.boards.lock().list.values().find(|e| e.port.eq_ignore_ascii_case(port)).cloned()
    }

    pub fn active(&self) -> Option<Arc<Entry>> {
        self.boards.lock().active()
    }

    pub(super) fn chosen_board(&self) -> Result<Arc<Entry>> {
        self.active().context(CHOOSE)
    }

    pub(super) fn is_active(&self, id: &str) -> bool {
        self.active().is_some_and(|e| e.id == id)
    }

    /// The chosen board, for things to keep on it.
    pub fn key_store(&self) -> Result<vault::Store> {
        let e = self.chosen_board()?;
        // A recent status is enough: asking afresh often failed over the air
        // while the board was busy.
        let st = e.status(5).with_context(|| format!("{} does not answer", e.label))?;
        if !st.storage_ready {
            bail!("Vault storage is not initialized");
        }
        Ok(vault::store(&e.device))
    }

    pub fn chosen(&self) -> Option<Chosen> {
        let board = self.active()?;
        let busy = self.rom_busy();
        let st = board.said(busy);
        let pin = PinStatus::from(st.as_ref());
        let answers = st.is_some();
        let status = st.unwrap_or_default();
        Some(Chosen { board, busy, answers, pin, firmware: fw::of(&status), status })
    }

    pub fn list_boards(&self) -> Vec<BoardView> {
        let active = self.active().map(|e| e.id.clone()).unwrap_or_default();
        let busy = self.rom_busy();
        let c = self.settings().mirror;
        let role = |id: &str| match () {
            _ if same_board(id, &c.main) => Some(Side::Main),
            _ if same_board(id, &c.backup) => Some(Side::Backup),
            _ => None,
        };
        let mut out: Vec<BoardView> = self
            .entries()
            .into_iter()
            .map(|e| {
                let st = e.said(busy);
                BoardView { active: e.id == active, unlocked: st.as_ref().is_some_and(|s| s.unlocked), answers: st.is_some(), role: role(&e.id), board: e }
            })
            .collect();
        out.sort_by(|a, b| (!a.active, &a.board.label).cmp(&(!b.active, &b.board.label)));
        out
    }

    pub fn connect(&self, port: &str) -> Result<()> {
        let _one = self.switching.lock();
        if port.trim().is_empty() {
            bail!("choose a serial port");
        }
        self.boards.lock().refused.remove(&port.to_uppercase());
        if self.by_port(port).is_some() {
            return Ok(());
        }
        let (d, st) = self.first_answer(port).inspect_err(|e| say!(self, "error", "Custom Vault connection failed: {e:#}"))?;
        if !supported_chip(&st.chip) {
            d.close();
            bail!("the connected board does not run espcrypt firmware");
        }
        self.register(d, &st)
    }

    /// Asks a board for its status. One with a screen and a battery turns itself
    /// off after a while, and is started again when somebody wants to use it.
    fn first_answer(&self, port: &str) -> Result<(Arc<Device>, Status)> {
        let ask = || {
            let d = Device::usb(port);
            match d.status() {
                Ok(st) => Ok((d, st)),
                Err(e) => {
                    d.close();
                    Err(e)
                }
            }
        };
        if !esp::list_ports()?.iter().any(|p| p.bridge && p.name.eq_ignore_ascii_case(port)) {
            return ask();
        }
        // The watch leaves the port alone meanwhile, but may be busy with it.
        let _rom = self.use_rom();
        let end = Instant::now() + secs(4);
        let mut r = ask();
        while r.as_ref().is_err_and(|e| e.to_string().contains("is in use")) && Instant::now() < end {
            self.ctx.sleep(Duration::from_millis(300));
            r = ask();
        }
        if r.as_ref().is_err_and(|e| e.to_string().contains("did not respond")) {
            esp::wake(port)?;
            self.ctx.sleep(secs(2));
            r = ask().or_else(|_| ask()).map_err(|_| anyhow!("ESP32 did not respond; touch its screen, or check that it has espcrypt firmware"));
        }
        r
    }

    /// Adds a board that answered. switching is held.
    pub(super) fn register(&self, d: Arc<Device>, st: &Status) -> Result<()> {
        let e = Arc::new(Entry::new(d.clone(), st));
        let mut gone = Vec::new();
        let first = {
            let mut b = self.boards.lock();
            // The same board must not be listed twice over the air (say, once
            // under an older ID).
            if e.remote() {
                let twice = |o: &Entry| o.id != e.id && o.remote() && (o.port.eq_ignore_ascii_case(&e.port) || !e.serial.is_empty() && o.serial.eq_ignore_ascii_case(&e.serial));
                gone.extend(b.list.values().filter(|o| twice(o)).cloned());
            }
            if let Some(old) = b.list.get(&e.id).cloned() {
                if !old.remote() || e.remote() {
                    drop(b);
                    d.close();
                    if old.port != e.port {
                        bail!("this espvault is already registered on {}", old.port);
                    }
                    return Ok(());
                }
                gone.push(old);
            }
            let was = b.active.clone();
            gone.iter().for_each(|o| {
                b.remove(o);
            });
            b.list.insert(e.id.clone(), e.clone());
            let first = !b.list.contains_key(&was);
            if first {
                b.active = e.id.clone();
            } else {
                b.active = was;
            }
            first
        };
        for o in gone {
            if !e.remote() {
                say!(self, "info", "{} is on USB again; using USB instead of {}", e.label, o.way());
            }
            o.device.retire();
        }
        if first && self.settings().active.is_empty() {
            self.remember(|s| s.active = e.id.clone());
        }
        self.remember_board(&e);
        if let Some(r) = st.radio.as_ref().filter(|_| !e.remote()) {
            self.note_radio(&e.serial, r);
        }
        say!(self, "info", "Registered {} on {}", e.label, e.port);
        self.emit(Event::Boards);
        if self.settings().notify_on_connect && !e.remote() {
            self.connected(&e);
        }
        Ok(())
    }

    /// Chooses a board.
    pub fn choose(&self, id: &str) -> Result<()> {
        let _one = self.switching.lock();
        let e = self.entry(id).context("select a registered espvault")?;
        if self.is_active(id) {
            return Ok(());
        }
        let st = e.device.cached_status(secs(5)).context("selected espvault is not responding")?;
        if !supported_chip(&st.chip) {
            bail!("selected port is no longer running espcrypt firmware");
        }
        self.boards.lock().active = id.into();
        self.remember(|s| s.active = id.into());
        say!(self, "info", "Active espvault is now {} on {}", e.label, e.port);
        self.emit(Event::Boards);
        Ok(())
    }

    /// Lets a board go because the user wants that; it does not come back by
    /// itself.
    pub fn disconnect(&self, id: &str) -> Result<()> {
        let e = self.entry(id);
        self.let_go(id)?;
        if let Some(e) = e {
            self.boards.lock().refused.insert(e.port.to_uppercase());
        }
        Ok(())
    }

    pub(super) fn let_go(&self, id: &str) -> Result<()> {
        let _one = self.switching.lock();
        let Some(e) = self.entry(id) else { return Ok(()) };
        if self.is_active(id) {
            self.lock_own_vaults(&e).context("close mounted vaults before disconnecting")?;
        } else {
            self.lock_vaults_of(&e.key()).with_context(|| format!("close the vaults that use {} before disconnecting", e.label))?;
        }
        e.device.leave_or_lock(&self.paired_as(&e.serial)).context("could not lock espvault")?;
        self.boards.lock().remove(&e);
        e.device.retire();
        say!(self, "info", "Disconnected {}", e.label);
        self.emit(Event::Boards);
        Ok(())
    }

    /// Takes a board that restarts or is gone off the list, and leaves its
    /// vaults alone.
    pub(super) fn take_off(&self, e: &Arc<Entry>) -> bool {
        let done = self.boards.lock().remove(e);
        if done {
            self.emit(Event::Boards);
        }
        done
    }

    /// A board that is gone, with its vaults.
    pub(super) fn drop_board(&self, e: &Arc<Entry>) {
        self.forget_passwords();
        if !self.boards.lock().remove(e) {
            return;
        }
        // First, so that nothing still waits on a board that is gone.
        e.device.retire();
        self.lock_on_removal(e);
        self.emit(Event::Boards);
    }

    pub fn prepare_storage(&self) -> Result<()> {
        self.chosen_board()?.device.initialize_storage()?;
        say!(self, "info", "espvault storage is ready");
        self.emit(Event::Boards);
        Ok(())
    }

    pub fn set_up_pin(&self, pin: &str) -> Result<()> {
        let e = self.chosen_board()?;
        let st = e.device.status()?;
        good_pin(pin, st.only_digits())?;
        if !st.storage_ready {
            bail!("initialize Vault storage first");
        }
        e.device.setup_pin(pin).inspect_err(|e| say!(self, "error", "Vault passphrase setup failed: {e:#}"))?;
        say!(self, "warn", "Custom Vault passphrase set; keyfile storage is initialized");
        self.emit(Event::Boards);
        Ok(())
    }

    /// Sets the code that has the chosen board erase itself, or removes it.
    pub fn set_wipe_code(&self, pin: &str, code: Option<&str>) -> Result<()> {
        let e = self.active().context("no espvault connected")?;
        let st = e.device.status()?;
        if let Some(code) = code {
            good_pin(code, st.only_digits())?;
        }
        e.device.set_wipe_code(pin, code)?;
        say!(self, "warn", "{}", if code.is_some() { "Wipe code set" } else { "Wipe code removed" });
        self.emit(Event::Boards);
        Ok(())
    }

    pub fn change_pin(&self, old: &str, new: &str) -> Result<()> {
        let e = self.active().context("no espvault connected")?;
        good_pin(new, e.device.status()?.only_digits())?;
        e.device.change_pin(old, new)?;
        crate::quick_unlock::forget(&e.serial);
        say!(self, "info", "Custom Vault passphrase changed");
        Ok(())
    }

    fn for_options(&self) -> Result<Arc<Entry>> {
        let e = self.chosen_board()?;
        let st = e.device.status()?;
        if !st.board_options {
            bail!("firmware {} cannot do this yet; update the firmware first", st.version);
        }
        if e.remote() {
            bail!("connect the espvault with USB for this");
        }
        Ok(e)
    }

    /// The board is used without a passphrase from now on. pin is the current one
    /// (nothing on a board that has none yet). The board asks for BOOT pressed
    /// and then held.
    pub fn turn_off_pin(&self, pin: &str) -> Result<()> {
        let e = self.for_options()?;
        say!(self, "info", "Turning the passphrase of {} off: {}", e.label, e.confirms());
        e.device.set_passphrase(false, pin, "")?;
        crate::quick_unlock::forget(&e.serial);
        say!(self, "warn", "{} now works without a passphrase", e.label);
        self.emit(Event::Boards);
        Ok(())
    }

    pub fn turn_on_pin(&self, new: &str) -> Result<()> {
        let e = self.for_options()?;
        good_pin(new, e.device.status()?.only_digits())?;
        say!(self, "info", "Setting a passphrase on {}: {}", e.label, e.confirms());
        e.device.set_passphrase(true, "", new)?;
        say!(self, "info", "{} has a passphrase again", e.label);
        self.emit(Event::Boards);
        Ok(())
    }

    /// Whether dangerous steps ask for BOOT.
    pub fn set_board_confirm(&self, on: bool) -> Result<()> {
        let e = self.for_options()?;
        if !on {
            say!(self, "info", "Turning the BOOT confirmation of {} off: {}", e.label, e.confirms());
        }
        e.device.set_board_confirm(on)?;
        if on {
            say!(self, "info", "{} asks for BOOT again before dangerous steps", e.label);
        } else {
            say!(self, "warn", "{} no longer asks for BOOT before dangerous steps", e.label);
        }
        self.emit(Event::Boards);
        Ok(())
    }

    pub fn led(&self) -> Result<board::LedSettings> {
        self.chosen_board()?.device.led_settings()
    }

    pub fn set_led(&self, levels: &BTreeMap<String, i64>) -> Result<board::LedSettings> {
        let e = self.chosen_board()?;
        if let Some((name, _)) = levels.iter().find(|(_, v)| !(0..=255).contains(*v)) {
            bail!("LED brightness for {name} is out of range");
        }
        let out = e.device.set_led_brightness(levels)?;
        say!(self, "info", "[LED] Brightness saved on {}", e.label);
        Ok(out)
    }
}

/// A board with a screen has a keyboard with only digits.
pub(super) fn good_pin(pin: &str, only_digits: bool) -> Result<()> {
    if only_digits && !pin.bytes().all(|b| b.is_ascii_digit()) {
        bail!("the passphrase of this espvault is 4 to 64 digits: its screen has no letters for it");
    }
    if !(4..=64).contains(&pin.len()) {
        bail!("Vault PIN or passphrase must be 4 to 64 bytes");
    }
    Ok(())
}

// ---- Boards that have been an espvault here ----
//
// By the serial number their USB port gives (the MAC, on native USB). One that
// is still starting, or restarts a few times right after it is plugged in, is
// then never shown as a new board that needs firmware.

/// Known once a board with a touch screen was here. Printers and many other
/// things have the same USB chip, and some of them restart when a program opens
/// their port. So without this only somebody can choose to connect one.
const BRIDGE: &str = "BRIDGE";

fn board_key(serial: &str) -> String {
    let s = serial.trim().to_uppercase();
    // "ESP32-C3:90DA72476A34"
    let s = s.rsplit_once(':').map(|(_, r)| r).filter(|r| r.len() > 2).unwrap_or(&s);
    s.replace([':', '-', ' '], "")
}

/// Whether two IDs name one board, whatever the case or the way the chip is
/// written.
pub(super) fn same_board(x: &str, y: &str) -> bool {
    let port = |s: &str| s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("port:"));
    let k = board_key(x);
    !x.is_empty() && !y.is_empty() && (x.eq_ignore_ascii_case(y) || !port(x) && !port(y) && k.len() >= 6 && k == board_key(y))
}

fn known_file() -> std::path::PathBuf {
    crate::config::dir().join("boards.json")
}

fn known_boards() -> Vec<String> {
    std::fs::read(known_file()).ok().and_then(|b| crate::util::from_json(&b).ok()).unwrap_or_default()
}

/// Whether a board with a touch screen was on this computer before.
pub fn touch_board_known() -> bool {
    known_boards().iter().any(|k| k == BRIDGE)
}

pub fn remember_touch_board() -> Result<()> {
    let mut known = known_boards();
    if !known.iter().any(|k| k == BRIDGE) {
        known.push(BRIDGE.into());
        crate::config::make()?;
        std::fs::write(known_file(), serde_json::to_vec_pretty(&known)?)?;
    }
    Ok(())
}

impl App {
    fn with_known<T>(&self, f: impl FnOnce(&mut HashSet<String>) -> T) -> T {
        let mut k = self.known.lock();
        f(k.get_or_insert_with(|| {
            let mut list = known_boards();
            let s: Settings = self.settings();
            list.extend([s.active, s.mirror.main, s.mirror.backup].into_iter().filter(|v| !v.to_lowercase().starts_with("port:")));
            list.iter().map(|v| board_key(v)).filter(|k| k.len() >= 6).collect()
        }))
    }

    fn remember_board(&self, e: &Entry) {
        if e.remote() {
            return;
        }
        let ports = esp::list_ports().unwrap_or_default();
        // A USB chip in between has no number of its own.
        let key = |p: &esp::PortInfo| if p.bridge { BRIDGE.into() } else { board_key(&p.serial) };
        let on_port = ports.iter().filter(|p| p.name.eq_ignore_ascii_case(&e.port)).map(key);
        let keys: Vec<String> = on_port.chain([board_key(&e.serial)]).filter(|k| k.len() >= 6).collect();
        self.with_known(|known| {
            let before = known.len();
            known.extend(keys);
            if known.len() > before
                && let Ok(b) = serde_json::to_vec_pretty(&known)
            {
                let _ = crate::config::make().and_then(|_| std::fs::write(known_file(), b));
            }
        });
    }

    pub(super) fn is_known(&self, usb_serial: &str) -> bool {
        let k = board_key(usb_serial);
        k.len() >= 6 && self.with_known(|known| known.contains(&k))
    }

    pub fn list_ports(&self) -> Result<Vec<esp::PortInfo>> {
        let mut ports = esp::list_ports()?;
        ports.iter_mut().for_each(|p| p.known = self.is_known(if p.bridge { BRIDGE } else { &p.serial }));
        Ok(ports)
    }
}

// ---- Noticing them ----

/// What the port watch remembers.
#[derive(Default)]
struct PortWatch {
    failed: HashMap<String, Instant>,
    /// How often something behind a common USB chip did not answer.
    strangers: HashMap<String, u32>,
    /// Ports where a board with a touch screen answered.
    screens: HashSet<String>,
    /// Boards that are plugged in but say nothing: since when, and how often
    /// they were restarted.
    silent: HashMap<String, (Instant, u64)>,
    /// Boards in their recovery.
    recovery: HashMap<String, Instant>,
    missing: HashMap<String, u32>,
}

impl App {
    /// Plugging in or unplugging a board shows within about two seconds.
    pub(super) fn watch_ports(&self) {
        let mut w = PortWatch::default();
        while !self.ctx.done() {
            if !self.rom_busy() {
                self.look_at_ports(&mut w);
            }
            self.ctx.sleep(secs(1));
        }
    }

    fn look_at_ports(&self, w: &mut PortWatch) {
        let Ok(ports) = esp::list_ports() else { return };
        let present: HashSet<String> = ports.iter().map(|p| p.name.to_uppercase()).collect();
        self.drop_unplugged(&present, &mut w.missing);
        w.silent.retain(|p, _| present.contains(p));
        w.strangers.retain(|p, _| present.contains(p));
        w.screens.retain(|p| present.contains(p));
        self.boards.lock().refused.retain(|p| present.contains(p));
        if !self.settings().auto_connect {
            return;
        }
        let mut answered = Vec::new();
        for p in ports.iter().filter(|p| p.usb_jtag || p.vault || p.bridge) {
            let port = p.name.to_uppercase();
            if self.boards.lock().refused.contains(&port) {
                continue;
            }
            if let Some(e) = self.by_port(&p.name) {
                // Turned off or without power, while its USB chip is still here.
                if p.bridge && e.device.silent() {
                    say!(self, "warn", "{} on {} no longer answers", e.label, e.port);
                    self.drop_board(&e);
                    continue;
                }
                w.failed.remove(&port);
                w.silent.remove(&port);
                if p.bridge {
                    w.strangers.remove(&port);
                    w.screens.insert(port);
                }
                continue;
            }
            // One that says nothing is soon left alone, unless it is a board that
            // turned itself off. On Windows a look does not restart anything.
            let tries = if p.bridge { w.strangers.get(&port).copied().unwrap_or(0) } else { 0 };
            if p.bridge && !w.screens.contains(&port) && (!self.is_known(BRIDGE) || tries >= 4 && !cfg!(windows)) {
                continue;
            }
            if w.failed.get(&port).is_some_and(|t| t.elapsed() < secs(if tries >= 4 { 15 } else { 4 })) {
                continue;
            }
            if self.rom_busy() {
                break;
            }
            let d = Device::usb(&p.name);
            match d.status() {
                Ok(st) if st.recovery => {
                    self.needs_rescue(&st);
                    if Self::long_in_recovery(&st, &mut w.recovery) {
                        self.restore_firmware(&d, &st);
                        w.recovery.remove(&st.device_id);
                    }
                    d.close();
                    w.failed.insert(port, Instant::now());
                }
                Ok(st) if supported_chip(&st.chip) => {
                    w.failed.remove(&port);
                    w.silent.remove(&port);
                    w.strangers.remove(&port);
                    answered.push((d, st));
                }
                other => {
                    d.close();
                    if p.bridge {
                        *w.strangers.entry(port.clone()).or_default() += 1;
                    }
                    if other.is_err() && p.usb_jtag && self.is_known(&p.serial) {
                        self.revive(&p.name, w);
                    }
                    w.failed.insert(port, Instant::now());
                }
            }
        }
        let preferred = self.settings().active;
        answered.sort_by_key(|(d, st)| id_of(st, &d.port) != preferred);
        for (d, st) in answered {
            if self.rom_busy() {
                d.close();
                continue;
            }
            let _one = self.switching.lock();
            if let Err(e) = self.register(d.clone(), &st) {
                say!(self, "warn", "Auto-connect on {} failed: {e:#}", d.port);
            }
            self.end_rescue(&st.device_id);
        }
        self.end_rescue("");
    }

    /// Restarts a board that is plugged in but says nothing, so that nobody has
    /// to pull it out or look for it under Firmware. An ESP32-C3 can start in the
    /// loader of the chip, where it waits for new firmware; that one is restarted
    /// at once. Any other gets time first: it may be busy.
    fn revive(&self, port: &str, w: &mut PortWatch) {
        let b = w.silent.entry(port.to_uppercase()).or_insert((Instant::now(), 0));
        let force = b.1 < 2 && b.0.elapsed() > secs((b.1 + 1) * 20);
        b.1 += u64::from(force);
        let _rom = self.use_rom();
        match esp::revive(port, force, &esp::quiet) {
            Ok(true) => say!(self, "info", "[ESP32] The espvault on {port} did not answer; it was restarted"),
            Ok(false) => {}
            Err(e) => say!(self, "warn", "[ESP32] The espvault on {port} does not answer, also not after a restart: {e:#}"),
        }
    }

    /// Whether a board has been in its recovery long enough to put its firmware
    /// back without being asked: an update broke off, or its firmware is
    /// damaged. The first sight of it is left alone, since another program may
    /// be updating it.
    fn long_in_recovery(st: &Status, seen: &mut HashMap<String, Instant>) -> bool {
        let first = seen.get(&st.device_id).map(Instant::elapsed).filter(|t| *t <= secs(600));
        if first.is_none() {
            seen.insert(st.device_id.clone(), Instant::now());
        }
        first.is_some_and(|t| t >= secs(20))
    }

    /// A port has to be missing twice in a row: a board that restarts drops off
    /// the bus for a moment.
    fn drop_unplugged(&self, present: &HashSet<String>, missing: &mut HashMap<String, u32>) {
        let mut gone = Vec::new();
        for e in self.entries().into_iter().filter(|e| !e.remote()) {
            let port = e.port.to_uppercase();
            if present.contains(&port) {
                missing.remove(&port);
                continue;
            }
            let n = missing.entry(port.clone()).or_default();
            *n += 1;
            if *n >= 2 {
                missing.remove(&port);
                self.boards.lock().remove(&e);
                gone.push(e);
            }
        }
        for e in &gone {
            self.lock_on_removal(e);
            e.device.retire();
            say!(self, "warn", "{} was unplugged from {}", e.label, e.port);
        }
        if !gone.is_empty() {
            self.emit(Event::Boards);
        }
    }

    /// Notices within 1.5 s that a board locked itself (a restart, sleep) or was
    /// unlocked elsewhere.
    pub(super) fn watch_status(&self) {
        while !self.ctx.done() {
            if !self.rom_busy() {
                for e in self.entries() {
                    if e.checking.swap(true, SeqCst) {
                        continue;
                    }
                    self.go(move |a| {
                        if let Ok(st) = e.status(1) {
                            if let Some(r) = st.radio.as_ref().filter(|_| !e.remote()) {
                                a.note_address(&e.serial, r);
                            }
                            a.show_lock(&e, &st);
                        }
                        a.keep_unlocked(&e);
                        e.checking.store(false, SeqCst);
                    });
                }
            }
            self.ctx.sleep(Duration::from_millis(1500));
        }
    }

    /// The pages hear it when a board was opened or locked in another way.
    pub(super) fn show_lock(&self, e: &Entry, st: &Status) {
        let now = 1 + u8::from(st.unlocked);
        let before = e.shown.swap(now, SeqCst);
        if before != 0 && before != now {
            self.emit(Event::Boards);
        }
    }

    /// Lets go of a board while it restarts, waits for it to come back and checks
    /// the result.
    pub(super) fn wait_restarted(&self, e: &Arc<Entry>, wait: Duration, check: impl FnOnce(&Status) -> Result<()>) -> Result<()> {
        self.take_off(e);
        e.device.close();
        self.ctx.sleep(secs(2));
        let end = Instant::now() + wait;
        while Instant::now() < end {
            if let Some(now) = self.entry(&e.id) {
                if let Ok(st) = now.device.status() {
                    self.emit(Event::Boards);
                    return check(&st);
                }
            } else if !self.settings().auto_connect {
                let _ = self.connect(&e.port);
            }
            if !self.ctx.sleep(secs(1)) {
                break;
            }
        }
        Err(anyhow!("the board did not come back; unplug it and plug it in again, then look at Firmware"))
    }
}

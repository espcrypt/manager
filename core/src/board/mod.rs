//! A board running espcrypt: over USB, or over Wi-Fi or Bluetooth in an
//! encrypted session.

mod ble;
mod cable;
mod card;
mod items;
mod keys;
mod more;
mod session;
mod status;
mod tailnet;
mod watch;
mod wifi;

pub use ble::{BleBoard, BleDialer, search_ble};
pub use card::*;
pub use items::*;
pub use keys::*;
pub use more::*;
pub use session::{Pairing, Session, pairing_code};
pub use status::*;
pub use tailnet::{Called, PORT as TAILNET_PORT, TailDialer, listen as listen_tailnet};
pub use watch::LINK_CHECK_INTERVAL;
pub use wifi::{WifiBoard, WifiDialer, discover, host_name, probe, resolve_mdns, search};

use crate::errors::{Known, text};
use crate::serial::{Port, WriteTimeout, busy};
use crate::util::{drop_nulls, sleep_ms};
use anyhow::{Result, anyhow, bail};
use parking_lot::{Mutex, MutexGuard};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 1 << 20;
const MAX_FIRMWARE: usize = 16 << 20;
pub const MAX_KEYFILE_BYTES: usize = 4096;

static REQUEST: AtomicU64 = AtomicU64::new(0);

const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// One line at a time to and from a board.
pub trait LineConn: Send {
    fn write_line(&mut self, line: &[u8]) -> Result<()>;
    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>>;
    /// Ends the connection from another thread.
    fn closer(&self) -> Box<dyn Fn() + Send + Sync>;
}

pub trait Dialer: Send + Sync {
    fn dial(&self) -> Result<Session>;
    fn transport(&self) -> &'static str;
    fn address(&self) -> String;
    /// The connection was made and is gone, as far as this knows.
    fn broken(&self) -> bool {
        false
    }
}

/// A transport as people know it.
pub fn way(transport: &str) -> &'static str {
    match transport {
        "wifi" => "Wi-Fi",
        "ble" => "Bluetooth",
        "tailnet" => "Tailnet",
        "screen" => "the screen",
        _ => "USB",
    }
}

type Closer = Box<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct Line {
    port: Option<Port>,
    sess: Option<Session>,
    retired: bool,
    /// When the last question went out, without the time to connect first.
    asked: Option<Instant>,
    /// When the last answer came over the air.
    heard: Option<Instant>,
    /// The number of the last piece that went over the cable.
    piece: u8,
}

#[derive(Clone, Default)]
struct Identity {
    serial: String,
    legacy: String,
}

#[derive(Default)]
struct Cache {
    last: Status,
    at: Option<Instant>,
    /// For how many seconds the board ran, and when it said so.
    ran: Option<(f64, Instant)>,
    who: Identity,
    /// How often in a row it did not say how it is.
    misses: u32,
    /// Counts what this computer changed on it, and whether that unlocked or
    /// locked it.
    turn: u64,
    made: Option<bool>,
    /// What is known may be from before such a change.
    again: bool,
}

/// The round trips of the last status calls, for the health overview.
#[derive(Default)]
struct LinkStats {
    times: Vec<Duration>,
    fails: usize,
    calls: usize,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct LinkQuality {
    pub average: Duration,
    pub worst: Duration,
    pub fails: usize,
    pub calls: usize,
}

pub struct Device {
    pub port: String,
    pub link: Option<Arc<dyn Dialer>>,
    line: Mutex<Line>,
    cache: Mutex<Cache>,
    stats: Mutex<LinkStats>,
    asking: AtomicBool,
    /// Set when the board is unplugged, so a command still waiting for its
    /// reply (an unlock can wait 95 s) stops at once.
    gone: AtomicBool,
    /// It restarted since it was connected over the air.
    restarted: AtomicBool,
    /// Ends the session over the air in use now.
    live: Mutex<Option<Closer>>,
    watch: Mutex<watch::Watch>,
}

#[derive(Default, Serialize)]
struct Request<'a> {
    id: u64,
    command: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pin: &'a str,
    #[serde(rename = "newPin", skip_serializing_if = "str::is_empty")]
    new_pin: &'a str,
    #[serde(rename = "objectId", skip_serializing_if = "crate::util::zero")]
    object: i64,
    #[serde(skip_serializing_if = "str::is_empty")]
    label: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    app: &'a str,
    #[serde(skip_serializing_if = "crate::util::no")]
    private: bool,
    #[serde(skip_serializing_if = "crate::util::zero")]
    size: i64,
    /// How long firmware is when it was packed for the way to the board.
    #[serde(skip_serializing_if = "crate::util::zero")]
    whole: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<usize>,
    #[serde(skip_serializing_if = "crate::util::zero")]
    rev: i64,
    #[serde(skip_serializing_if = "crate::util::zero")]
    time: i64,
    #[serde(skip_serializing_if = "crate::util::no")]
    peek: bool,
}

fn req(command: &str) -> Request<'_> {
    Request { command, ..Default::default() }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Response {
    id: u64,
    ok: bool,
    error: Option<String>,
    result: Value,
}

/// Why a command over USB failed, for what to do next.
enum Failed {
    /// The board said no.
    Board(anyhow::Error),
    /// The port went away under it; worth one more try.
    Stale(anyhow::Error),
    Other(anyhow::Error),
}

/// These only read, so they can be sent again when their answer got lost.
fn only_reads(command: &str) -> bool {
    matches!(command, "status" | "read" | "list" | "ssh_list" | "rsa_list" | "slot_list" | "radio_get" | "led_get" | "pw_read")
}

/// How many questions are on their way at once over a network.
const AHEAD: usize = 4;

/// What the board itself said when it did not do something.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
struct Refusal(String);

/// How long a command can take; what it is about counts for the memory card.
fn patience(q: &Request) -> Duration {
    match (q.command, q.label) {
        // Only a few sectors: a drive of this computer waits for it.
        ("card", "get" | "put" | "read" | "write" | "look") => secs(15),
        // All that is in a folder.
        ("card", "delete" | "move") => secs(180),
        _ => reply_timeout(q.command),
    }
}

fn reply_timeout(command: &str) -> Duration {
    match command {
        "status" => secs(3),
        "passkey_reset" | "radio_pair" | "radio_set" => secs(40),
        // A BOOT press, then re-encrypting with the new passphrase.
        "passphrase_mode" => secs(180),
        // The wait after wrong tries, a yes on the board, and three keys.
        "wipe_code" => secs(180),
        // Waits up to 30 s for a BOOT press, then burns or writes.
        "chip_key_burn" | "secure_boot_end" | "danger_confirm" | "rsa_export" | "confirm_mode" | "factory_reset" | "tailnet" => secs(90),
        "unlock" | "setup_pin" => secs(95),
        // With a wipe code that is made again too.
        "change_pin" => secs(150),
        // A 4096-bit key can take a few minutes on the slower chips.
        "rsa_generate" => secs(360),
        _ => secs(45),
    }
}

fn send(port: &mut Port, wire: &[u8], limit: Duration) -> Result<(), Failed> {
    port.write_all(wire, limit).map_err(|e| {
        if e.is::<WriteTimeout>() {
            return Failed::Other(anyhow!("the board does not read its serial port (is espcrypt firmware running?)"));
        }
        Failed::Stale(anyhow!("sending command to ESP32 failed: {e}"))
    })
}

/// None while the line is not the answer to this request.
fn match_response(line: &[u8], id: u64) -> Option<Result<Value>> {
    let mut r: Response = serde_json::from_slice(line).ok()?;
    if r.id != id {
        return None;
    }
    if r.ok {
        drop_nulls(&mut r.result);
        return Some(Ok(r.result));
    }
    Some(Err(match r.error.as_deref().unwrap_or("") {
        "" => anyhow!("device rejected the command"),
        "locked" => anyhow!("VAULT_LOCKED: unlock your espvault with its PIN"),
        e => anyhow!(Refusal(e.into())),
    }))
}

impl Device {
    pub fn usb(port: impl Into<String>) -> Arc<Device> {
        Device::new(port.into(), None)
    }

    pub fn over(link: Arc<dyn Dialer>) -> Arc<Device> {
        Device::new(String::new(), Some(link))
    }

    fn new(port: String, link: Option<Arc<dyn Dialer>>) -> Arc<Device> {
        Arc::new(Device {
            port,
            link,
            line: Mutex::default(),
            cache: Mutex::default(),
            stats: Mutex::default(),
            asking: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            restarted: AtomicBool::new(false),
            live: Mutex::new(None),
            watch: Mutex::default(),
        })
    }

    /// Never waits: the command that may be running stops on its own once it
    /// sees the board is gone, and the port is closed after it.
    pub fn retire(self: &Arc<Self>) {
        self.gone.store(true, SeqCst);
        if let Some(close) = self.live.lock().as_ref() {
            close();
        }
        if let Some(mut line) = self.line.try_lock() {
            line.retired = true;
            self.close_line(&mut line);
            return;
        }
        let d = self.clone();
        std::thread::spawn(move || {
            let mut line = d.line.lock();
            line.retired = true;
            d.close_line(&mut line);
        });
    }

    /// The connection was retired and is not used again.
    pub fn gone(&self) -> bool {
        self.gone.load(SeqCst)
    }

    pub fn close(&self) {
        self.close_line(&mut self.line.lock());
    }

    /// Closing the port of a board that hangs can block in the driver; it is
    /// not waited for longer than two seconds.
    fn close_line(&self, line: &mut Line) {
        let (port, sess) = (line.port.take(), line.sess.take());
        *self.live.lock() = None;
        if port.is_none() && sess.is_none() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(port);
            drop(sess);
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(secs(2));
    }

    /// The line to the board, but no longer than max: one stuck command must
    /// not hang every later one for ever.
    fn lock_within(&self, max: Duration) -> Option<MutexGuard<'_, Line>> {
        let end = Instant::now() + max;
        loop {
            if let Some(g) = self.line.try_lock_for(Duration::from_millis(10)) {
                return Some(g);
            }
            if self.gone() || Instant::now() > end {
                return None;
            }
        }
    }

    fn open_line<'a>(&self, line: &'a mut Line) -> Result<&'a mut Port> {
        if line.port.is_none() {
            let port = Port::open_at(&self.port, false, crate::esp::firmware_baud(&self.port)).map_err(|e| {
                if busy(&e) {
                    return anyhow!("{} is in use by another program; close it (or the other ESP tool) and try again", self.port);
                }
                anyhow!("opening ESP32 serial port failed: {e}")
            })?;
            line.port = Some(port);
        }
        Ok(line.port.as_mut().expect("just opened"))
    }

    fn call(&self, mut q: Request) -> Result<Value> {
        let mut line = self.my_turn(patience(&q))?;
        q.id = REQUEST.fetch_add(1, SeqCst) + 1;
        let out = self.call_line(&mut line, &q);
        let took = line.asked.take().map(|t| t.elapsed());
        drop(line);
        if q.command == "status" {
            let mut s = self.stats.lock();
            s.calls += 1;
            if out.is_err() {
                s.fails += 1;
            } else {
                s.times.extend(took);
                if s.times.len() > 12 {
                    s.times.remove(0);
                }
            }
        }
        if out.as_ref().is_err_and(|e| text(e).starts_with("VAULT_LOCKED")) {
            self.cache.lock().last.unlocked = false;
        }
        out
    }

    fn my_turn(&self, most: Duration) -> Result<MutexGuard<'_, Line>> {
        self.lock_within(most + secs(15)).ok_or_else(|| {
            if self.gone() {
                return anyhow!("the espvault was unplugged");
            }
            anyhow!("the espvault is still busy with an earlier command and does not answer; unplug it and plug it back in")
        })
    }

    /// Several questions in one go. Over a network the next ones leave before
    /// the answer to the first is there: the way there and back takes as long as
    /// what the board does for them, and it does them one by one in this order.
    /// Gives the answers up to the first that is an error.
    fn call_many(&self, all: Vec<Request>) -> Vec<Result<Value>> {
        let mut out: Vec<Result<Value>> = Vec::new();
        let mut line = match self.my_turn(secs(30)) {
            Ok(line) => line,
            Err(e) => return vec![Err(e)],
        };
        let mut all = all.into_iter().map(|q| Request { id: REQUEST.fetch_add(1, SeqCst) + 1, ..q });
        let network = || matches!(self.transport(), "wifi" | "tailnet");
        // A session that was quiet may be gone; the first question finds out.
        let mut warm = network() && line.sess.is_some() && line.heard.is_some_and(|t| t.elapsed() < secs(5));
        while !warm && let Some(q) = all.next() {
            let r = self.call_line(&mut line, &q);
            let bad = r.is_err();
            out.push(r);
            if bad {
                return out;
            }
            warm = network();
        }
        if let Err(e) = self.call_ahead(&mut line, all, &mut out) {
            self.close_line(&mut line);
            out.push(Err(e));
        }
        let end = out.iter().position(Result::is_err).map_or(out.len(), |i| i + 1);
        out.truncate(end);
        out
    }

    fn call_ahead<'q>(&self, line: &mut Line, mut all: impl Iterator<Item = Request<'q>>, out: &mut Vec<Result<Value>>) -> Result<()> {
        let mut waits = std::collections::VecDeque::new();
        loop {
            // After an error the rest is not worth asking; what is on its way
            // is still answered.
            while waits.len() < AHEAD && out.last().is_none_or(Result::is_ok) && let Some(q) = all.next() {
                if self.gone() {
                    bail!("the espvault is no longer connected");
                }
                let sess = line.sess.as_mut().ok_or_else(|| anyhow!("the connection was closed"))?;
                sess.write_line(&serde_json::to_vec(&q)?)?;
                waits.push_back((q.id, patience(&q)));
            }
            let Some((id, most)) = waits.pop_front() else { return Ok(()) };
            let end = Instant::now() + most;
            let answer = loop {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    bail!("ESP32 did not respond over {}", way(self.transport()));
                }
                let got = line.sess.as_mut().ok_or_else(|| anyhow!("the connection was closed"))?.read_line(left)?;
                self.watch.lock().alive();
                line.heard = Some(Instant::now());
                if let Some(answer) = match_response(&got, id) {
                    break answer;
                }
            };
            out.push(answer);
        }
    }

    fn ask<T: DeserializeOwned>(&self, q: Request) -> Result<T> {
        let v = self.call(q)?;
        Ok(serde_json::from_value(if v.is_null() { Value::Object(Default::default()) } else { v })?)
    }

    fn run(&self, q: Request) -> Result<()> {
        self.call(q).map(drop)
    }

    fn call_line(&self, line: &mut Line, q: &Request) -> Result<Value> {
        if line.retired || self.gone() {
            bail!("this ESP32 connection was closed");
        }
        if let Some(link) = &self.link {
            return self.call_remote(line, link.as_ref(), q);
        }
        if self.port.trim().is_empty() {
            bail!("choose an ESP32 serial port");
        }
        let mut again = true;
        loop {
            self.open_line(line)?;
            line.asked = Some(Instant::now());
            let port = line.port.as_mut().expect("just opened");
            match self.exchange(port, &mut line.piece, q) {
                Ok(v) => return Ok(v),
                Err(Failed::Board(e)) => return Err(e),
                Err(Failed::Stale(e)) => {
                    self.close_line(line);
                    if !again {
                        return Err(e);
                    }
                    again = false;
                }
                Err(Failed::Other(e)) => {
                    self.close_line(line);
                    return Err(e);
                }
            }
        }
    }

    fn exchange(&self, port: &mut Port, number: &mut u8, q: &Request) -> Result<Value, Failed> {
        let wire = serde_json::to_vec(q).map_err(|e| Failed::Board(e.into()))?;
        let limit = if q.command == "status" { secs(2) } else { secs(10) };
        let mut pending = Vec::new();
        // The status tells whether the board knows pieces.
        if q.command == "status" || !self.cache.lock().last.pieces {
            send(port, &[&wire, "\n".as_bytes()].concat(), limit)?;
        } else {
            for piece in cable::pieces(&wire, number) {
                if let Some(answer) = self.send_piece(port, &piece, &mut pending, q.id, limit)? {
                    return answer.map_err(Failed::Board);
                }
            }
        }
        let end = Instant::now() + patience(q);
        while Instant::now() < end {
            if let Some(answer) = self.next_line(port, &mut pending)?.and_then(|l| match_response(&l, q.id)) {
                return answer.map_err(Failed::Board);
            }
        }
        Err(Failed::Other(anyhow!("ESP32 did not respond; check that espcrypt firmware is running")))
    }

    /// Sends one until the board has it. It gives the answer to the whole
    /// question when that comes first.
    fn send_piece(&self, port: &mut Port, piece: &cable::Piece, pending: &mut Vec<u8>, id: u64, limit: Duration) -> Result<Option<Result<Value>>, Failed> {
        for _ in 0..cable::TRIES {
            send(port, &piece.wire, limit)?;
            let end = Instant::now() + cable::AGAIN_AFTER;
            while Instant::now() < end {
                let Some(line) = self.next_line(port, pending)? else { continue };
                match piece.said(&line) {
                    cable::Said::Has => return Ok(None),
                    cable::Said::Again => break,
                    cable::Said::Else => {}
                }
                if let Some(answer) = match_response(&line, id) {
                    return Ok(Some(answer));
                }
            }
        }
        Err(Failed::Other(anyhow!("ESP32 did not respond; check that espcrypt firmware is running")))
    }

    /// A line of the board, when there is one within a moment.
    fn next_line(&self, port: &mut Port, pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Failed> {
        if !pending.contains(&b'\n') {
            if self.gone() {
                return Err(Failed::Other(anyhow!("the espvault was unplugged")));
            }
            let mut buf = [0u8; 4096];
            match port.read(&mut buf, Duration::from_millis(100)) {
                Err(e) => return Err(Failed::Other(anyhow!("reading ESP32 response failed: {e}"))),
                Ok(0) => sleep_ms(5),
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
            if pending.len() > MAX_RESPONSE {
                return Err(Failed::Other(anyhow!("espcrypt response is too large")));
            }
        }
        let Some(at) = pending.iter().position(|b| *b == b'\n') else { return Ok(None) };
        let line = pending[..at].trim_ascii().to_vec();
        pending.drain(..=at);
        Ok(Some(line))
    }

    fn call_remote(&self, line: &mut Line, link: &dyn Dialer, q: &Request) -> Result<Value> {
        let wire = serde_json::to_vec(q)?;
        let mut first = true;
        'again: loop {
            if self.gone() {
                bail!("the espvault is no longer connected");
            }
            let fresh = line.sess.is_none();
            if fresh {
                let s = link.dial()?;
                *self.live.lock() = Some(s.closer());
                line.sess = Some(s);
            }
            let retry = std::mem::take(&mut first) && !fresh;
            line.asked = Some(Instant::now());
            let sess = line.sess.as_mut().expect("just made");
            if let Err(e) = sess.write_line(&wire) {
                self.close_line(line);
                if retry {
                    continue;
                }
                bail!("sending command over {} failed: {e:#}", way(link.transport()));
            }
            let sent = Instant::now();
            let end = sent + if q.command == "status" { secs(15) } else { patience(q) };
            loop {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    self.close_line(line);
                    bail!("ESP32 did not respond over {}", way(link.transport()));
                }
                let got = match line.sess.as_mut().expect("in use").read_line(left) {
                    Ok(l) => l,
                    Err(e) => {
                        self.close_line(line);
                        // The board ends a session that was quiet for
                        // long; the write into it still "succeeds". Nothing
                        // was read on its side, so send it once more. What
                        // only reads can always go again.
                        if retry && (sent.elapsed() < secs(2) || only_reads(q.command)) {
                            continue 'again;
                        }
                        if link.broken() || text(&e) == "EOF" {
                            bail!("the connection over {} was lost", way(link.transport()));
                        }
                        bail!("reading ESP32 response over {} failed: {e:#}", way(link.transport()));
                    }
                };
                self.watch.lock().alive();
                line.heard = Some(Instant::now());
                if let Some(answer) = match_response(&got, q.id) {
                    return answer;
                }
            }
        }
    }

    pub fn transport(&self) -> &'static str {
        self.link.as_ref().map_or("usb", |l| l.transport())
    }

    pub fn status(&self) -> Result<Status> {
        let sent = Instant::now();
        let turn = self.cache.lock().turn;
        let mut st: Status = self.ask(req("status")).inspect_err(|_| self.cache.lock().misses += 1)?;
        // At once: the clock below may have to wait for another command.
        if self.link.is_some() {
            let was = self.cache.lock().ran.replace((st.uptime, Instant::now()));
            if was.is_some_and(|was| Device::restarted_since(was, st.uptime, sent)) {
                self.restarted.store(true, SeqCst);
            }
        }
        // Before the clock: that can wait behind an unlock, and this would then
        // say after it that the board is locked.
        {
            let mut c = self.cache.lock();
            c.again = c.turn != turn;
            if let Some(open) = c.made.filter(|_| c.again) {
                st.unlocked = open;
            }
            (c.last, c.at, c.who, c.misses) = (st.clone(), Some(Instant::now()), identity_of(&st), 0);
        }
        if (st.totp || st.usage) && !st.clock_set {
            st.clock_set = self.run(Request { time: crate::util::unix_now(), ..req("set_time") }).is_ok();
            let mut c = self.cache.lock();
            c.last.clock_set |= st.clock_set;
            st.unlocked = c.last.unlocked;
        }
        Ok(st)
    }

    /// The status, but what the board last said rather than a long wait.
    pub fn cached_status(self: &Arc<Self>, max_age: Duration) -> Result<Status> {
        let (last, at, again) = {
            let c = self.cache.lock();
            (c.last.clone(), c.at, c.again)
        };
        let Some(at) = at else { return self.status() };
        // Busy with another command: an unlock takes a while on an ESP32-C3.
        if at.elapsed() < max_age && !again || self.line.is_locked() || self.asking.swap(true, SeqCst) {
            return Ok(last);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let d = self.clone();
        std::thread::spawn(move || {
            let st = d.status();
            d.asking.store(false, SeqCst);
            let _ = tx.send(st);
        });
        rx.recv_timeout(Duration::from_millis(700)).unwrap_or(Ok(last))
    }

    /// The last status the board gave, if it is no older than max_age.
    pub fn last_status(&self, max_age: Duration) -> Option<Status> {
        let c = self.cache.lock();
        c.at.is_some_and(|at| at.elapsed() < max_age).then(|| c.last.clone())
    }

    /// What the board said last, however long ago: for what it can do, which
    /// stays the same. Empty when it never said anything.
    pub fn known_status(&self) -> Status {
        self.cache.lock().last.clone()
    }

    pub fn last_status_at(&self) -> Option<Instant> {
        self.cache.lock().at
    }

    /// It was asked several times and said nothing, for some 20 seconds. The
    /// USB chip of a board with a screen stays there when the board is off.
    pub fn silent(&self) -> bool {
        self.cache.lock().misses >= 5
    }

    /// It has a screen that people answer its questions on.
    pub fn has_screen(&self) -> bool {
        self.last_status(secs(3600)).or_else(|| self.status().ok()).is_some_and(|st| st.screen)
    }

    fn set_unlocked(&self, on: bool) {
        let mut c = self.cache.lock();
        (c.turn, c.made) = (c.turn + 1, Some(on));
        if c.at.is_some() {
            c.last.unlocked = on;
        }
    }

    pub(crate) fn forget_status(&self) {
        let mut c = self.cache.lock();
        (c.turn, c.made, c.at) = (c.turn + 1, None, None);
    }

    /// Runs something after which the board has to be asked again.
    fn changes<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let out = f();
        self.forget_status();
        out
    }

    fn identity(&self) -> Identity {
        let who = self.cache.lock().who.clone();
        if !who.serial.is_empty() {
            return who;
        }
        self.status().map(|st| identity_of(&st)).unwrap_or_default()
    }

    pub fn serial(&self) -> String {
        match self.identity().serial {
            s if s.is_empty() => "ESP32".into(),
            s => s,
        }
    }

    pub fn legacy_serial(&self) -> String {
        self.identity().legacy
    }

    pub fn pin_status(&self) -> PinStatus {
        PinStatus::from(self.status().ok().as_ref())
    }

    pub fn pin_verified(self: &Arc<Self>) -> bool {
        // One answer that does not come, such as while it is busy with something
        // long, does not make it locked: its servers would be gone for a moment.
        let last = || self.last_status(secs(60)).filter(|_| !self.link_broken());
        PinStatus::from(self.cached_status(secs(3)).ok().or_else(last).as_ref()).verified
    }

    pub fn link_quality(&self) -> LinkQuality {
        let s = self.stats.lock();
        LinkQuality {
            average: s.times.iter().sum::<Duration>() / s.times.len().max(1) as u32,
            worst: s.times.iter().max().copied().unwrap_or_default(),
            fails: s.fails,
            calls: s.calls,
        }
    }

    /// Any command with the common fields.
    pub fn command<T: DeserializeOwned>(&self, command: &str, label: &str, data: &str, pin: &str, new_pin: &str) -> Result<T> {
        self.ask(Request { label, data: data.into(), pin, new_pin, ..req(command) })
    }

    /// Makes a passkey or signs in with one: a CTAP request and its answer, both
    /// in base64.
    pub fn use_passkey(&self, request: &str) -> Result<String> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Out {
            data: String,
        }
        self.command::<Out>("passkey_use", "", request, "", "").map(|o| o.data)
    }

    pub fn tell(&self, command: &str, label: &str, data: &str) -> Result<()> {
        self.run(Request { label, data: data.into(), ..req(command) })
    }

    /// Sends data in pieces of size, each with its offset.
    fn send_parts(&self, command: &str, data: &[u8], size: usize) -> Result<()> {
        for (i, part) in data.chunks(size).enumerate() {
            self.run(Request { offset: Some(i * size), data: crate::util::b64(part), ..req(command) })?;
        }
        Ok(())
    }

    /// Reads data the board sends in pieces, with its revision.
    fn read_parts(&self, command: &str, bad: &'static str) -> Result<(Vec<u8>, u32)> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Part {
            data: String,
            offset: usize,
            total: usize,
            rev: u32,
        }
        let (mut out, mut rev, mut again) = (Vec::<u8>::new(), 0, 3);
        loop {
            let p: Part = self.ask(Request { offset: Some(out.len()), ..req(command) })?;
            // Somebody changed it halfway: the parts would not fit together.
            if !out.is_empty() && p.rev != rev && again > 0 {
                (out, again) = (Vec::new(), again - 1);
                continue;
            }
            rev = p.rev;
            let b = crate::util::unb64(&p.data).map_err(|_| anyhow!(bad))?;
            if p.offset != out.len() || (b.is_empty() && out.len() < p.total) {
                bail!(bad);
            }
            out.extend(b);
            if out.len() >= p.total {
                return Ok((out, p.rev));
            }
        }
    }

    /// Reads a list in the parts the board sends it in. Firmware before
    /// 0.1.69 sends all of it at once.
    fn list_all<T: DeserializeOwned>(&self, command: &str, name: &str) -> Result<Vec<T>> {
        let (mut out, mut from) = (Vec::new(), 0);
        loop {
            let mut v = self.call(Request { offset: Some(from), ..req(command) })?;
            if let Some(items) = v.get_mut(name).map(Value::take)
                && !items.is_null()
            {
                out.extend(serde_json::from_value::<Vec<T>>(items)?);
            }
            match v.get("next").and_then(Value::as_u64) {
                Some(next) if next as usize > from => from = next as usize,
                _ => return Ok(out),
            }
        }
    }
}

/// An error of firmware that does not know a command, in words.
fn or_unknown(e: anyhow::Error, known: Known) -> anyhow::Error {
    if unknown_command(&e) { known.into() } else { e }
}

pub fn unknown_command(e: &anyhow::Error) -> bool {
    crate::errors::says(e, "unknown command")
}

fn identity_of(st: &Status) -> Identity {
    let legacy = if st.serial.is_empty() { String::new() } else { format!("{} {}", st.chip, st.serial) };
    let serial = if st.device_id.is_empty() { legacy.clone() } else { format!("{} {}", st.chip, st.device_id) };
    Identity { serial, legacy }
}

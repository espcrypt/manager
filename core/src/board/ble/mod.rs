//! Finding boards over Bluetooth LE and connecting to them. Bluetooth only
//! carries bytes: the session in them is the same as over Wi-Fi, so nobody
//! else can read it or pretend to be the board.

#[cfg(target_os = "linux")]
#[path = "bluez.rs"]
mod system;
#[cfg(not(target_os = "linux"))]
#[path = "plug.rs"]
mod system;

use super::*;
use anyhow::Context;
use std::sync::mpsc::{Receiver, RecvTimeoutError};

const SERVICE: &str = "6e5f0001-8b2a-4c3e-9a51-7a3c1d2e4f60";
/// From this computer to the board.
const RX: &str = "6e5f0002-8b2a-4c3e-9a51-7a3c1d2e4f60";
/// From the board to this computer.
const TX: &str = "6e5f0003-8b2a-4c3e-9a51-7a3c1d2e4f60";
/// Of no company: the board puts its ID behind it.
const COMPANY: u16 = 0xffff;

/// How long a board that is asked for may stay out of sight. It calls out three
/// times a second, but a computer that also uses Wi-Fi misses many of those.
const SEARCH: Duration = secs(12);
const CONNECT: Duration = secs(8);
const WRITE: Duration = secs(15);
/// The board has room for eight packets. So it has to answer in time that it
/// took them.
const UNANSWERED: usize = 6;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BleBoard {
    pub id: String,
    pub name: String,
}

/// The ID in what a board calls out.
fn board_id(company: u16, data: &[u8]) -> Option<String> {
    (company == COMPANY && data.len() == 6).then(|| hex::encode_upper(data))
}

/// A connection as the system gives it.
struct Link {
    /// What the board sends, until the connection is gone.
    from: Receiver<Vec<u8>>,
    /// Sends one packet, and waits for an answer when the flag says so.
    to: Box<dyn Fn(&[u8], bool) -> Result<()> + Send>,
    /// The most that fits in a packet now.
    size: Box<dyn Fn() -> usize + Send>,
    /// Ends the connection, without waiting for it.
    end: Arc<dyn Fn() + Send + Sync>,
}

/// The boards that have a connection, or one that is ending.
static OPEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Goes away when a connection has ended for the system too, and then says so:
/// the next check of the board does not have to wait for a command to fail.
struct Open(String, Arc<AtomicBool>);

impl Open {
    /// Waits for the connection before this one: ending it late would end the
    /// new one.
    fn new(id: &str, broken: &Arc<AtomicBool>) -> Open {
        for _ in 0..100 {
            if !OPEN.lock().iter().any(|o| o == id) {
                break;
            }
            sleep_ms(50);
        }
        OPEN.lock().push(id.into());
        Open(id.into(), broken.clone())
    }

    /// The connection is gone. Said before the system has cleaned it up: that
    /// can take seconds with a board that is no longer there.
    fn lost(&self) {
        self.1.store(true, SeqCst);
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.1.store(true, SeqCst);
        let mut all = OPEN.lock();
        if let Some(at) = all.iter().position(|o| *o == self.0) {
            all.swap_remove(at);
        }
    }
}

/// There is one radio, so searches and new connections take turns.
static RADIO: Mutex<()> = Mutex::new(());

/// Looks around for boards until the time is over or found says that it is
/// enough. On a Mac the system asks the user first, one time.
pub fn search_ble(time: Duration, mut found: impl FnMut(&BleBoard) -> bool + Send) -> Result<Vec<BleBoard>> {
    let _one = RADIO.lock();
    let mut all: Vec<BleBoard> = Vec::new();
    system::search(time, &mut |b| {
        match all.iter_mut().find(|k| k.id == b.id) {
            Some(known) if known.name.is_empty() => known.name = b.name,
            Some(_) => {}
            None => {
                all.push(b.clone());
                return found(&b);
            }
        }
        false
    })?;
    Ok(all)
}

struct Ble {
    link: Link,
    got: Vec<u8>,
    /// Packets since the last answer.
    sent: usize,
    broken: Arc<AtomicBool>,
    /// Keeps other processes of espcrypt off this board.
    _claim: std::fs::File,
}

impl LineConn for Ble {
    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let line = [line, b"\n"].concat();
        for part in line.chunks((self.link.size)().clamp(20, 244)) {
            self.sent += 1;
            let answer = self.sent >= UNANSWERED;
            if answer {
                self.sent = 0;
            }
            (self.link.to)(part, answer).inspect_err(|_| self.broken.store(true, SeqCst))?;
        }
        Ok(())
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let end = Instant::now() + timeout;
        let mut seen = 0;
        loop {
            if let Some(at) = self.got[seen..].iter().position(|c| *c == b'\n') {
                let rest = self.got.split_off(seen + at + 1);
                let line = std::mem::replace(&mut self.got, rest);
                self.sent = 0;
                return Ok(line.trim_ascii_end().to_vec());
            }
            seen = self.got.len();
            if seen > MAX_RESPONSE {
                bail!("espcrypt response is too large");
            }
            match self.link.from.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(b) => self.got.extend(b),
                Err(RecvTimeoutError::Timeout) => bail!("timeout"),
                Err(RecvTimeoutError::Disconnected) => {
                    self.broken.store(true, SeqCst);
                    bail!("EOF");
                }
            }
        }
    }

    fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        let end = self.link.end.clone();
        Box::new(move || end())
    }
}

impl Drop for Ble {
    fn drop(&mut self) {
        (self.link.end)();
    }
}

pub struct BleDialer {
    pub pairing: Pairing,
    broken: Arc<AtomicBool>,
}

impl BleDialer {
    pub fn new(pairing: Pairing) -> BleDialer {
        BleDialer { pairing, broken: Arc::default() }
    }

    /// The system gives all programs the same connection with a board, which
    /// would mix up their sessions.
    fn claim(&self) -> Result<std::fs::File> {
        let dir = crate::config::dir().join("bluetooth");
        std::fs::create_dir_all(&dir)?;
        let f = std::fs::File::create(dir.join(format!("{}.lock", crate::util::safe_file_name(&self.pairing.device_id))))?;
        f.try_lock().map_err(|_| anyhow!("{} is in use over Bluetooth by another espcrypt on this computer; close that first", self.pairing.name))?;
        Ok(f)
    }
}

impl Dialer for BleDialer {
    fn transport(&self) -> &'static str {
        "ble"
    }

    fn address(&self) -> String {
        self.pairing.device_id.clone()
    }

    fn dial(&self) -> Result<Session> {
        let claim = self.claim()?;
        let id = self.pairing.device_id.to_uppercase();
        let link = {
            let _one = RADIO.lock();
            system::connect(&id, Open::new(&id, &self.broken))?.with_context(|| format!("{} is not within reach of Bluetooth", self.pairing.name))?
        };
        self.broken.store(false, SeqCst);
        let conn = Ble { link, got: Vec::new(), sent: 0, broken: self.broken.clone(), _claim: claim };
        Session::handshake(Box::new(conn), &self.pairing, secs(10))
    }

    fn broken(&self) -> bool {
        self.broken.load(SeqCst)
    }
}

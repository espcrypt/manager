//! Boards that are somewhere else. Such a board calls this computer, through a
//! server of its owner that is on the same tailnet, and Tailscale passes that
//! call on to here. From then on it is the same paired session as over Wi-Fi.

use super::wifi::Tcp;
use super::*;
use crate::proc::Ctx;
use parking_lot::Condvar;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

/// On the tailnet, and on this computer itself, where only Tailscale and other
/// programs here can reach it.
pub const PORT: u16 = 7531;
/// A board calls again within this after its connection broke.
const CALLS_AGAIN: Duration = secs(6);
/// It does not wait longer than this for the first word.
const FRESH: Duration = secs(8);
/// So many calls are heard out at the same time.
const AT_ONCE: usize = 8;

struct Call(Tcp, Instant);

/// The last call of each board, until somebody takes it.
static CALLS: Mutex<BTreeMap<String, Call>> = Mutex::new(BTreeMap::new());
static CAME: Condvar = Condvar::new();

/// What a board says first. It proves who it is after this.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Called {
    hs: String,
    pub id: String,
}

/// Hears the boards that call, until ctx ends. `wanted` tells whether a board
/// may go on, and `came` that its call can be taken now.
pub fn listen(ctx: &Ctx, wanted: impl Fn(&Called) -> bool + Sync, came: impl Fn(&str) + Sync) -> Result<()> {
    let door = TcpListener::bind((Ipv4Addr::LOCALHOST, PORT))?;
    door.set_nonblocking(true)?;
    let busy = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        while !ctx.done() {
            let Ok((stream, _)) = door.accept() else {
                ctx.sleep(Duration::from_millis(200));
                continue;
            };
            if busy.fetch_add(1, SeqCst) >= AT_ONCE {
                busy.fetch_sub(1, SeqCst);
                continue;
            }
            let (busy, wanted, came) = (&busy, &wanted, &came);
            s.spawn(move || {
                if let Ok((id, call)) = hear(stream, wanted) {
                    CALLS.lock().insert(id.clone(), call);
                    CAME.notify_all();
                    came(&id);
                }
                busy.fetch_sub(1, SeqCst);
            });
        }
    });
    Ok(())
}

fn hear(stream: TcpStream, wanted: &impl Fn(&Called) -> bool) -> Result<(String, Call)> {
    stream.set_nonblocking(false)?;
    let mut line = Tcp::new(stream);
    let said: Called = serde_json::from_slice(&line.read_line(secs(5))?)?;
    if said.hs != "board" || !wanted(&said) {
        bail!("not one of ours");
    }
    Ok((said.id.to_uppercase(), Call(line, Instant::now())))
}

/// Notices that the connection is gone; a board that is only slow is not.
struct Noticed {
    line: Tcp,
    gone: Arc<AtomicBool>,
}

impl Noticed {
    fn note<T>(&self, r: Result<T>) -> Result<T> {
        use std::io::ErrorKind::{TimedOut, WouldBlock};
        r.inspect_err(|e| {
            let kind = e.downcast_ref::<std::io::Error>().map(|e| e.kind());
            if !matches!(kind, Some(TimedOut | WouldBlock)) && text(e) != "timeout" {
                self.gone.store(true, SeqCst);
            }
        })
    }
}

impl LineConn for Noticed {
    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let r = self.line.write_line(line);
        self.note(r)
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let r = self.line.read_line(timeout);
        self.note(r)
    }

    fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        self.line.closer()
    }
}

pub struct TailDialer {
    pairing: Pairing,
    gone: Arc<AtomicBool>,
}

impl TailDialer {
    pub fn new(pairing: Pairing) -> TailDialer {
        TailDialer { pairing, gone: Arc::default() }
    }

    fn take(&self) -> Option<Tcp> {
        let id = self.pairing.device_id.to_uppercase();
        let end = Instant::now() + CALLS_AGAIN;
        let mut calls = CALLS.lock();
        loop {
            if let Some(Call(line, _)) = calls.remove(&id).filter(|c| c.1.elapsed() < FRESH) {
                return Some(line);
            }
            if CAME.wait_until(&mut calls, end).timed_out() {
                return None;
            }
        }
    }
}

impl Dialer for TailDialer {
    fn transport(&self) -> &'static str {
        "tailnet"
    }

    fn address(&self) -> String {
        String::new()
    }

    /// Nobody can call a board that is somewhere else: this waits for its call.
    fn dial(&self) -> Result<Session> {
        let Some(line) = self.take() else { bail!("{} does not reach this computer now", self.pairing.name) };
        let line = Noticed { line, gone: self.gone.clone() };
        let s = Session::handshake(Box::new(line), &self.pairing, secs(15))?;
        self.gone.store(false, SeqCst);
        Ok(s)
    }

    fn broken(&self) -> bool {
        self.gone.load(SeqCst)
    }
}

//! Controls QEMU through its own input and output. There is no network port on
//! purpose: a machine with NAT reaches every port of this computer, and whoever
//! controls QEMU can read and write files here.
//!
//! One command at a time, and the next one only after the answer: on Windows
//! QEMU drops what comes in while it is still busy with the line before. The
//! very first command after qmp_capabilities got lost that way, which was
//! mostly the one to switch the machine off.

use super::socket;
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::{Condvar, Mutex};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BUSY: usize = 16;
const ANSWER: Duration = Duration::from_secs(3);

/// The last things a program said.
#[derive(Default)]
pub struct Tail(Mutex<Vec<u8>>);

impl Tail {
    pub fn add(&self, b: &[u8]) {
        let mut t = self.0.lock();
        t.extend(b);
        if t.len() > 8192 {
            let old = t.len() - 4096;
            t.drain(..old);
        }
    }

    /// Collects everything of r, until it ends.
    pub fn follow(self: &Arc<Self>, mut r: impl Read + Send + 'static) {
        let me = self.clone();
        std::thread::spawn(move || {
            let mut b = [0; 4096];
            while let Ok(n) = r.read(&mut b)
                && n > 0
            {
                me.add(&b[..n]);
            }
        });
    }

    /// Its last lines, or another text when it said nothing.
    pub fn last(&self, or: &str) -> String {
        let t = self.0.lock();
        let text = String::from_utf8_lossy(&t);
        let lines: Vec<&str> = text.trim().lines().collect();
        let last = lines[lines.len().saturating_sub(3)..].join(" ");
        if last.trim().is_empty() { or.into() } else { last.trim().into() }
    }
}

pub struct Monitor {
    /// Whoever holds it may ask; true once QEMU listens to commands.
    turn: Mutex<bool>,
    to: Mutex<Box<dyn Write + Send>>,
    now: Arc<(Mutex<Now>, Condvar)>,
}

#[derive(Default)]
struct Now {
    greeted: bool,
    /// It could not read the command.
    garbled: bool,
    gone: bool,
    last: i64,
    waiting: HashSet<i64>,
    answer: Option<(i64, Value)>,
}

fn silent() -> anyhow::Error {
    anyhow!("QEMU does not answer")
}

impl Monitor {
    /// What QEMU says besides answers goes to other.
    pub fn new(to: impl Write + Send + 'static, from: impl Read + Send + 'static, other: Option<Arc<Tail>>) -> Monitor {
        let now: Arc<(Mutex<Now>, Condvar)> = Arc::default();
        let n = now.clone();
        std::thread::spawn(move || hear(from, &n, other));
        Monitor { turn: Mutex::new(false), to: Mutex::new(Box::new(to)), now }
    }

    fn wait<T>(&self, till: Instant, mut f: impl FnMut(&mut Now) -> Option<T>) -> Result<T> {
        let mut n = self.now.0.lock();
        loop {
            if let Some(v) = f(&mut n) {
                return Ok(v);
            }
            if n.gone || self.now.1.wait_until(&mut n, till).timed_out() {
                return Err(silent());
            }
        }
    }

    fn send(&self, command: &str, arguments: Option<&Value>) -> Result<i64> {
        let mut n = self.now.0.lock();
        // Unanswered commands pile up when QEMU hangs; writing more would block.
        if n.gone || n.waiting.len() >= BUSY {
            return Err(silent());
        }
        n.last += 1;
        let id = n.last;
        n.waiting.insert(id);
        (n.garbled, n.answer) = (false, None);
        drop(n);
        let mut ask = json!({ "execute": command, "id": id });
        if let Some(a) = arguments {
            ask["arguments"] = a.clone();
        }
        let mut to = self.to.lock();
        let r = to.write_all(format!("{ask}\n").as_bytes()).and_then(|()| to.flush());
        r.map(|()| id).map_err(|e| {
            self.now.0.lock().waiting.remove(&id);
            e.into()
        })
    }

    /// Sends a command until QEMU understood it, and waits for the answer.
    fn exchange(&self, command: &str, arguments: Option<&Value>, till: Instant) -> Result<Value> {
        loop {
            let id = self.send(command, arguments)?;
            let answer = self.wait(till, |n| match n.answer.take_if(|a| a.0 == id) {
                Some((_, v)) => Some(Some(v)),
                None => std::mem::take(&mut n.garbled).then_some(None),
            })?;
            if let Some(a) = answer {
                // QEMU listens again a moment after its answer.
                std::thread::sleep(Duration::from_millis(5));
                return Ok(a);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn ask(&self, command: &str, arguments: Option<&Value>) -> Result<Value> {
        let till = Instant::now() + ANSWER;
        let mut ready = self.turn.try_lock_until(till).ok_or_else(silent)?;
        if !*ready {
            self.wait(till, |n| n.greeted.then_some(()))?;
            self.exchange("qmp_capabilities", None, till)?;
            *ready = true;
        }
        let mut a = self.exchange(command, arguments, till)?;
        if let Some(e) = a["error"]["desc"].as_str() {
            bail!("QEMU: {e}");
        }
        Ok(a["return"].take())
    }

    pub fn run(&self, command: &str) -> Result<()> {
        self.ask(command, None).map(drop)
    }

    /// The state QEMU says it is in; None when it does not answer.
    pub fn status(&self) -> Option<String> {
        self.ask("query-status", None).ok()?["status"].as_str().map(Into::into)
    }
}

fn hear(from: impl Read, now: &(Mutex<Now>, Condvar), other: Option<Arc<Tail>>) {
    let mut from = BufReader::new(from);
    let mut line = Vec::new();
    while from.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
        let mut n = now.0.lock();
        match serde_json::from_slice::<Value>(&line) {
            Ok(Value::Object(a)) => match a.get("id").and_then(Value::as_i64) {
                _ if a.contains_key("QMP") => n.greeted = true,
                Some(id) => {
                    if n.waiting.remove(&id) {
                        n.answer = Some((id, a.into()));
                    }
                }
                None => n.garbled |= a.contains_key("error"),
            },
            _ => {
                if let Some(o) = &other {
                    o.add(&line);
                }
            }
        }
        now.1.notify_all();
        line.clear();
    }
    let mut n = now.0.lock();
    n.gone = true;
    n.waiting.clear();
    now.1.notify_all();
}

/// Gives a command to a QEMU that this program did not start, through its
/// control socket.
pub fn run_at(path: &Path, command: &str) -> Result<()> {
    let c = socket::connect(path, Duration::from_secs(2)).map_err(|_| silent())?;
    let twin = c.try_clone().context("QEMU does not answer")?;
    let r = Monitor::new(twin.try_clone()?, twin, None).run(command);
    let _ = c.shutdown(std::net::Shutdown::Both);
    r
}

//! A very small web server on this computer only, for a machine that is being
//! set up and for programs of espcrypt that talk to each other.

use crate::util::end_now;
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

const LINE: u64 = 8 << 10;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    /// With small letters.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub struct Reply(pub u16, pub Vec<u8>);

impl From<u16> for Reply {
    fn from(code: u16) -> Reply {
        Reply(code, vec![])
    }
}

impl From<String> for Reply {
    fn from(s: String) -> Reply {
        Reply(200, s.into_bytes())
    }
}

/// Serves until this is dropped.
pub struct Served {
    pub port: u16,
    end: Arc<AtomicBool>,
}

fn read(c: &TcpStream, most: usize) -> Result<Request> {
    let mut r = BufReader::new(c);
    let mut line = || -> Result<String> {
        let mut s = String::new();
        r.by_ref().take(LINE).read_line(&mut s)?;
        if !s.ends_with('\n') {
            bail!("the request is cut off");
        }
        Ok(s.trim_end().into())
    };
    let first = line()?;
    let mut parts = first.split(' ');
    let (method, target) = (parts.next().unwrap_or_default().to_string(), parts.next().context("no address")?.to_string());
    let mut headers = HashMap::new();
    loop {
        let l = line()?;
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':')
            && headers.len() < 100
        {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let len = headers.get("content-length").and_then(|n| n.parse().ok()).unwrap_or(0usize);
    if headers.get("expect").is_some_and(|e| e.starts_with("100")) {
        (&*c).write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let mut body = vec![0; len.min(most)];
    r.read_exact(&mut body)?;
    // The rest is not of interest, but who sends it wants to get rid of it.
    std::io::copy(&mut r.take(len.saturating_sub(most) as u64), &mut std::io::sink())?;
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    Ok(Request { method, path: path.into(), query: query.into(), headers, body })
}

fn answer(mut c: &TcpStream, r: Reply) -> std::io::Result<()> {
    let head = format!("HTTP/1.1 {} -\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", r.0, r.1.len());
    c.write_all(&[head.as_bytes(), &r.1].concat())?;
    c.shutdown(std::net::Shutdown::Write)
}

/// Answers every request on l; a body is cut off after most bytes.
pub fn serve(l: TcpListener, most: usize, f: impl Fn(Request) -> Reply + Send + Sync + 'static) -> Result<Served> {
    let port = l.local_addr()?.port();
    let end = Arc::<AtomicBool>::default();
    let (stop, f) = (end.clone(), Arc::new(f));
    std::thread::spawn(move || {
        let open = Arc::<Mutex<usize>>::default();
        for c in l.incoming() {
            if stop.load(SeqCst) {
                return;
            }
            let Ok(c) = c else { continue };
            // Nobody asks for so much at once.
            if *open.lock() >= 64 {
                continue;
            }
            *open.lock() += 1;
            let (f, open) = (f.clone(), open.clone());
            std::thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = c.set_write_timeout(Some(Duration::from_secs(20)));
                if let Ok(q) = read(&c, most) {
                    let _ = answer(&c, f(q));
                }
                let _ = end_now(&c);
                *open.lock() -= 1;
            });
        }
    });
    Ok(Served { port, end })
}

impl Drop for Served {
    fn drop(&mut self) {
        self.end.store(true, SeqCst);
        // Wakes the thread that waits for the next connection.
        let _ = TcpStream::connect_timeout(&([127, 0, 0, 1], self.port).into(), Duration::from_millis(300));
    }
}

/// Asks something of a server on this computer. Its answer is small.
pub fn call(port: u16, method: &str, target: &str, bearer: &str, within: Duration) -> Result<Vec<u8>> {
    let c = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), within)?;
    c.set_read_timeout(Some(within))?;
    (&c).write_all(format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {bearer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())?;
    let mut all = Vec::new();
    (&c).take(64 << 10).read_to_end(&mut all)?;
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").context("no answer")?;
    let head = String::from_utf8_lossy(&all[..end]);
    let status = head.split(' ').nth(1).unwrap_or_default();
    if !status.starts_with('2') {
        bail!("{status}");
    }
    Ok(all.split_off(end + 4))
}

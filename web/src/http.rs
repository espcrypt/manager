//! The part of HTTP that a browser needs here. Every connection has one
//! request, or becomes a websocket.

use crate::wire::Wire;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::io::{self, Read};
use std::time::Duration;

const HEAD: usize = 32 << 10;

pub struct Request<'a> {
    pub method: String,
    pub path: String,
    query: String,
    headers: HashMap<String, String>,
    pub wire: &'a Wire,
    /// What came along with the head.
    early: Vec<u8>,
    left: u64,
}

fn plain(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |at: usize| b.get(at).and_then(|c| (*c as char).to_digit(16));
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 2;
            }
            (b'+', ..) => out.push(b' '),
            (c, ..) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl<'a> Request<'a> {
    pub fn read(wire: &'a Wire) -> Result<Request<'a>> {
        wire.patience(Duration::from_secs(10));
        let begun = std::time::Instant::now();
        let (mut all, mut part) = (Vec::new(), [0; 4096]);
        let end = loop {
            let n = wire.read(&mut part)?;
            if n == 0 {
                bail!("the request is cut off");
            }
            all.extend_from_slice(&part[..n]);
            if let Some(at) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                break at;
            }
            if all.len() > HEAD || begun.elapsed() > Duration::from_secs(10) {
                bail!("the request takes too long");
            }
        };
        let early = all.split_off(end + 4);
        let head = std::str::from_utf8(&all[..end])?;
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let (method, target) = (first.next().unwrap_or_default(), first.next().context("no address")?);
        let mut headers = HashMap::new();
        for l in lines {
            let (k, v) = l.split_once(':').context("not a header")?;
            // Two of these mean that somebody plays tricks.
            if headers.insert(k.to_ascii_lowercase(), v.trim().to_string()).is_some() && ["host", "origin", "content-length"].contains(&&*k.to_ascii_lowercase()) {
                bail!("a header is there twice");
            }
        }
        if headers.contains_key("transfer-encoding") {
            bail!("this way of sending is not used here");
        }
        let left = match headers.get("content-length") {
            Some(n) => n.parse()?,
            None => 0,
        };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if headers.get("expect").is_some_and(|e| e.starts_with("100")) {
            wire.write(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        // The body may take its time, but not stand still.
        wire.patience(Duration::from_secs(60));
        Ok(Request { method: method.into(), path: plain(path), query: query.into(), headers, wire, early, left })
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    pub fn ask(&self, name: &str) -> String {
        self.query.split('&').filter_map(|p| p.split_once('=')).find(|p| p.0 == name).map(|p| plain(p.1)).unwrap_or_default()
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.header("cookie").split(';').filter_map(|c| c.trim().split_once('=')).find(|c| c.0 == name).map(|c| c.1)
    }

    /// The whole body, when it is not larger than this.
    pub fn body(&mut self, most: u64) -> Result<Vec<u8>> {
        if self.left > most {
            bail!("too much at once");
        }
        let mut out = Vec::new();
        self.read_to_end(&mut out)?;
        Ok(out)
    }

    /// What was read already, for who takes the connection over.
    pub fn early(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.early)
    }

    pub fn answer(&self, r: Reply) -> io::Result<()> {
        self.wire.write(&r.head(r.body.len() as u64))?;
        self.wire.write(&r.body)
    }

    pub fn deny(&self, status: u16, text: &str) -> io::Result<()> {
        self.answer(Reply { status, kind: "text/plain; charset=utf-8", body: format!("{text}\n").into_bytes(), ..Default::default() })
    }
}

impl Read for Request<'_> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let most = to.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if most == 0 {
            return Ok(0);
        }
        let n = if self.early.is_empty() {
            self.wire.read(&mut to[..most])?
        } else {
            let n = most.min(self.early.len());
            to[..n].copy_from_slice(&self.early[..n]);
            self.early.drain(..n);
            n
        };
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

pub struct Reply {
    pub status: u16,
    pub kind: &'static str,
    pub extra: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Default for Reply {
    fn default() -> Reply {
        Reply { status: 200, kind: "", extra: Vec::new(), body: Vec::new() }
    }
}

impl Reply {
    pub fn json(v: &serde_json::Value) -> Reply {
        Reply { kind: "application/json", body: v.to_string().into_bytes(), ..Default::default() }
    }

    pub fn head(&self, size: u64) -> Vec<u8> {
        let mut h = format!("HTTP/1.1 {} -\r\n", self.status);
        let mut put = |k: &str, v: &str| h += &format!("{k}: {v}\r\n");
        for (k, v) in [
            ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Cache-Control", "no-store"),
            ("Connection", "close"),
        ] {
            put(k, v);
        }
        if !self.kind.is_empty() {
            put("Content-Type", self.kind);
        }
        for (k, v) in &self.extra {
            put(k, v);
        }
        if self.status != 204 {
            put("Content-Length", &size.to_string());
        }
        h += "\r\n";
        h.into_bytes()
    }
}

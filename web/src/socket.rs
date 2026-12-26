//! A websocket, on the side of the server. Messages are compressed, each with
//! what the ones before it had in mind.

use crate::http::Request;
use crate::wire::Wire;
use anyhow::{Result, bail};
use base64::Engine;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use parking_lot::Mutex;
use sha1::Digest;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

/// The largest message that a page sends: a text that is pasted.
const MOST: usize = 16 << 20;

pub enum Message {
    Text(String),
    Close,
}

pub struct Sender {
    wire: Arc<Wire>,
    pack: Mutex<Option<Compress>>,
    gone: AtomicBool,
}

pub struct Receiver {
    wire: Arc<Wire>,
    sender: Arc<Sender>,
    unpack: Option<Decompress>,
    early: Vec<u8>,
    at: usize,
}

/// What the page has to be told to go on as a websocket.
pub fn accept(q: &Request, protocol: &str) -> Result<(Vec<u8>, bool)> {
    let key = q.header("sec-websocket-key");
    if !q.header("upgrade").eq_ignore_ascii_case("websocket") || q.header("sec-websocket-version") != "13" || key.is_empty() {
        bail!("this is not a websocket");
    }
    let sum = sha1::Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
    let packed = q.header("sec-websocket-extensions").split(',').any(|e| e.split(';').next().is_some_and(|n| n.trim() == "permessage-deflate"));
    let mut head = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: {protocol}\r\nSec-WebSocket-Accept: {}\r\n", base64::prelude::BASE64_STANDARD.encode(sum));
    if packed {
        head += "Sec-WebSocket-Extensions: permessage-deflate\r\n";
    }
    Ok(((head + "\r\n").into_bytes(), packed))
}

pub fn open(wire: Arc<Wire>, packed: bool, early: Vec<u8>) -> (Arc<Sender>, Receiver) {
    let pack = packed.then(|| Compress::new(Compression::new(4), false));
    let sender = Arc::new(Sender { wire: wire.clone(), pack: Mutex::new(pack), gone: AtomicBool::new(false) });
    let receiver = Receiver { wire, sender: sender.clone(), unpack: packed.then(|| Decompress::new(false)), early, at: 0 };
    (sender, receiver)
}

impl Sender {
    pub fn text(&self, s: &str) {
        self.send(1, s.as_bytes());
    }

    pub fn binary(&self, b: &[u8]) {
        self.send(2, b);
    }

    pub fn ping(&self) {
        self.send(9, b"");
    }

    pub fn gone(&self) -> bool {
        self.gone.load(SeqCst)
    }

    pub fn close(&self) {
        self.send(8, &1000u16.to_be_bytes());
        self.end();
    }

    pub fn end(&self) {
        self.gone.store(true, SeqCst);
        self.wire.end();
    }

    fn send(&self, kind: u8, data: &[u8]) {
        if self.gone() {
            return;
        }
        // Held until it is out: the order counts for the compression.
        let mut pack = self.pack.lock();
        let small = match &mut *pack {
            Some(p) if kind < 8 => squeeze(p, data),
            _ => None,
        };
        let (first, data) = small.as_deref().map_or((0x80 | kind, data), |s| (0xc0 | kind, s));
        let mut out = Vec::with_capacity(data.len() + 10);
        out.push(first);
        match data.len() {
            n @ 0..126 => out.push(n as u8),
            n @ 126..0x10000 => {
                out.push(126);
                out.extend((n as u16).to_be_bytes());
            }
            n => {
                out.push(127);
                out.extend((n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(data);
        if self.wire.write(&out).is_err() {
            self.end();
        }
    }
}

fn squeeze(p: &mut Compress, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 + 64);
    let begun = p.total_in();
    loop {
        let from = (p.total_in() - begun) as usize;
        p.compress_vec(&data[from..], &mut out, FlushCompress::Sync).ok()?;
        // All is out when there is room left.
        if out.len() < out.capacity() {
            break;
        }
        out.reserve(out.capacity().max(4096));
    }
    out.truncate(out.len().checked_sub(4)?);
    Some(out)
}

fn swell(p: &mut Decompress, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 4 + 64);
    let begun = p.total_in();
    loop {
        let from = (p.total_in() - begun) as usize;
        let status = p.decompress_vec(&data[from..], &mut out, FlushDecompress::Sync)?;
        let all = (p.total_in() - begun) as usize == data.len();
        if status == Status::StreamEnd || all && out.len() < out.capacity() {
            return Ok(out);
        }
        if out.len() > MOST {
            bail!("too much at once");
        }
        if out.len() == out.capacity() {
            out.reserve(out.capacity());
        }
    }
}

impl Receiver {
    fn bytes(&mut self, to: &mut [u8]) -> Result<()> {
        let mut have = 0;
        while have < to.len() {
            if self.at < self.early.len() {
                let n = (to.len() - have).min(self.early.len() - self.at);
                to[have..have + n].copy_from_slice(&self.early[self.at..self.at + n]);
                (self.at, have) = (self.at + n, have + n);
                continue;
            }
            self.early.resize(16 << 10, 0);
            self.at = 0;
            let n = self.wire.read(&mut self.early);
            self.early.truncate(*n.as_ref().unwrap_or(&0));
            if n? == 0 {
                bail!("closed");
            }
        }
        Ok(())
    }

    pub fn next(&mut self) -> Result<Message> {
        let (mut all, mut packed, mut begun) = (Vec::new(), false, false);
        loop {
            let mut head = [0; 2];
            self.bytes(&mut head)?;
            let (last, kind) = (head[0] & 0x80 != 0, head[0] & 0x0f);
            if head[1] & 0x80 == 0 || head[0] & 0x30 != 0 {
                bail!("not as a browser does it");
            }
            let size = match head[1] & 0x7f {
                126 => {
                    let mut n = [0; 2];
                    self.bytes(&mut n)?;
                    u16::from_be_bytes(n) as u64
                }
                127 => {
                    let mut n = [0; 8];
                    self.bytes(&mut n)?;
                    u64::from_be_bytes(n)
                }
                n => n as u64,
            };
            if size > (MOST - all.len().min(MOST)) as u64 {
                bail!("too much at once");
            }
            let mut mask = [0; 4];
            self.bytes(&mut mask)?;
            let mut data = vec![0; size as usize];
            self.bytes(&mut data)?;
            data.iter_mut().zip(mask.iter().cycle()).for_each(|(b, m)| *b ^= m);
            match kind {
                8 => return Ok(Message::Close),
                9 => {
                    self.sender.send(10, &data);
                    continue;
                }
                10 => continue,
                0 if begun => {}
                1 if !begun => (begun, packed) = (true, head[0] & 0x40 != 0),
                _ => bail!("not as a page of ours does it"),
            }
            all.extend(data);
            if !last {
                continue;
            }
            if packed {
                let Some(p) = &mut self.unpack else { bail!("this was not agreed") };
                all.extend([0, 0, 0xff, 0xff]);
                all = swell(p, &all)?;
            }
            return Ok(Message::Text(String::from_utf8(all)?));
        }
    }
}

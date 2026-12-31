//! The espvault over Wi-Fi, without the app.

use anyhow::{Result, anyhow, bail};
use espcrypt_browser::wait::{now, secs, within};
use espcrypt_shared::air::{Cipher, Hello, Pairing};
use espcrypt_shared::board::{Request, match_response};
use espcrypt_shared::errors::{Known, is};
use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt;
use futures_util::lock::Mutex;
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::time::Duration;
use wasm_bindgen::prelude::*;
use web_sys::{MessageEvent, WebSocket};

/// A connection of which each message is a line.
struct Lines {
    ws: WebSocket,
    rx: mpsc::UnboundedReceiver<Result<String, &'static str>>,
    _hear: [Closure<dyn FnMut(MessageEvent)>; 1],
    _ends: [Closure<dyn FnMut()>; 3],
}

const CLOSED: &str = "The connection to the espvault closed";
const AWAY: &str = "Cannot reach the espvault over Wi-Fi";

impl Lines {
    async fn open(url: &str) -> Result<Lines> {
        let ws = WebSocket::new(url).map_err(|_| anyhow!("That is no address of an espvault"))?;
        let (tx, rx) = mpsc::unbounded();
        let (up, is_up) = oneshot::channel();
        let hear = Closure::new({
            let tx = tx.clone();
            move |e: MessageEvent| drop(tx.unbounded_send(Ok(e.data().as_string().unwrap_or_default())))
        });
        let up = RefCell::new(Some(up));
        let up = std::rc::Rc::new(up);
        let end = |ok: bool, why: &'static str| {
            let (up, tx) = (up.clone(), tx.clone());
            Closure::new(move || {
                if let Some(up) = up.take() {
                    let _ = up.send(ok);
                }
                if !ok {
                    let _ = tx.unbounded_send(Err(why));
                }
            })
        };
        let ends = [end(true, ""), end(false, AWAY), end(false, CLOSED)];
        ws.set_onmessage(Some(hear.as_ref().unchecked_ref()));
        ws.set_onopen(Some(ends[0].as_ref().unchecked_ref()));
        ws.set_onerror(Some(ends[1].as_ref().unchecked_ref()));
        ws.set_onclose(Some(ends[2].as_ref().unchecked_ref()));
        // Dropped halfway it closes too.
        let lines = Lines { ws, rx, _hear: [hear], _ends: ends };
        match within(secs(6), is_up).await {
            Some(Ok(true)) => Ok(lines),
            Some(_) => bail!(AWAY),
            None => bail!("The espvault did not answer over Wi-Fi"),
        }
    }

    fn write(&self, line: &[u8]) -> Result<()> {
        if self.ws.ready_state() != WebSocket::OPEN {
            bail!(CLOSED);
        }
        self.ws.send_with_str(std::str::from_utf8(line)?).map_err(|_| anyhow!(CLOSED))
    }

    async fn read(&mut self, limit: Duration) -> Result<Vec<u8>> {
        match within(limit, self.rx.next()).await {
            Some(Some(Ok(line))) => Ok(line.into_bytes()),
            Some(Some(Err(why))) => bail!(why),
            Some(None) => bail!(CLOSED),
            None => bail!("The espvault did not answer in time"),
        }
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        self.ws.set_onmessage(None);
        self.ws.set_onopen(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        let _ = self.ws.close();
    }
}

pub struct Wifi {
    /// None after something went wrong: the messages are numbered, so there is
    /// no going on.
    line: Mutex<Option<(Lines, Cipher)>>,
    id: Cell<u64>,
}

fn plain(e: anyhow::Error) -> anyhow::Error {
    if is(&e, Known::UnknownClient) {
        return anyhow!("The board does not know this browser any more. Pair it again over USB.");
    }
    e
}

impl Wifi {
    pub async fn open(host: &str, pairing: &Pairing) -> Result<Wifi> {
        let port = if host.contains(':') { "" } else { ":7531" };
        let mut lines = Lines::open(&format!("ws://{host}{port}/")).await?;
        let (hello, line) = Hello::new(pairing)?;
        lines.write(&line)?;
        let (cipher, line) = hello.answer(&lines.read(secs(8)).await?).map_err(plain)?;
        lines.write(&line)?;
        cipher.ready(&lines.read(secs(8)).await?)?;
        Ok(Wifi { line: Mutex::new(Some((lines, cipher))), id: Cell::new(now() as u64 & 0x3fff_ffff) })
    }

    /// One at a time: an answer that another command reads is lost.
    pub async fn call(&self, mut q: Request<'_>, limit: Duration) -> Result<Value> {
        let mut line = self.line.lock().await;
        self.id.set(self.id.get() + 1);
        q.id = self.id.get();
        // Taken out: when nobody waits for this any more it is closed.
        let Some((mut lines, mut cipher)) = line.take() else { bail!(CLOSED) };
        lines.write(&cipher.seal(&serde_json::to_vec(&q)?)?)?;
        let end = now() + limit.as_millis() as f64;
        loop {
            let left = Duration::from_millis((end - now()).max(1.0) as u64);
            let said = cipher.open(&lines.read(left).await?)?;
            if let Some(answer) = match_response(&said, q.id) {
                *line = Some((lines, cipher));
                return answer;
            }
        }
    }
}

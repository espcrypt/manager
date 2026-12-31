//! The USB port, without the app. Chrome gives no access to it in the background
//! of an extension. A hidden page of the extension has it, so that one owns the
//! port for all of them. In Firefox the background is a page itself.

use crate::api;
use crate::once::Once;
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_browser::board::Board;
use espcrypt_browser::port::{SerialPort, serial};
use espcrypt_browser::wait::sleep;
use espcrypt_shared::board::{Request, req};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

pub const NO_PORT: &str = "Set up the USB connection first: choose the espvault once in the list of the browser";

#[derive(Default)]
struct Port {
    board: RefCell<Option<Rc<Board>>>,
    opening: Once<Rc<Board>>,
    busy: Cell<u32>,
    /// Goes up with each command, so that an old wait knows it is too late.
    n: Cell<u32>,
}

thread_local! {
    static PORT: &'static Port = Box::leak(Box::default());
    /// This is the page that has the port.
    static HERE: Cell<bool> = const { Cell::new(false) };
}

/// The background has the port itself, in a browser without hidden pages.
pub fn own() {
    HERE.set(!api::has("offscreen"));
}

/// Those that were chosen in the list of the browser.
pub async fn known() -> Vec<SerialPort> {
    match serial() {
        Some(s) => s.known().await,
        None => Vec::new(),
    }
}

/// None when nothing was chosen.
pub async fn choose() -> Result<()> {
    let s = serial().context("This browser cannot talk to USB devices")?;
    s.choose().await.context("No device was chosen. Pick the espvault in the list of the browser.").map(drop)
}

/// The commands that this has use for, from what another page asked.
pub fn request<'a>(command: &'a str, p: &'a Value) -> Request<'a> {
    let n = |name: &str| p[name].as_i64().unwrap_or(0);
    Request {
        pin: api::text(&p["pin"]),
        label: api::text(&p["label"]),
        size: n("size"),
        rev: n("rev"),
        data: api::text(&p["data"]).into(),
        offset: p["offset"].as_u64().map(|n| n as usize),
        ..req(command)
    }
}

impl Port {
    async fn start() -> Result<Rc<Board>> {
        let mut why = anyhow!(NO_PORT);
        // More than one can have been chosen; the one that is there now answers.
        for port in known().await {
            let b = match Board::open(&port).await {
                Ok(b) => b,
                Err(e) => {
                    why = e;
                    continue;
                }
            };
            for n in 0..4 {
                match b.status().await {
                    Ok(_) => return Ok(b),
                    Err(e) => why = e,
                }
                // A screen board turns itself off; the lines of its port start it.
                if n == 1 && port.bridge() {
                    b.wake().await;
                }
                sleep(300).await;
            }
            b.close().await;
        }
        Err(why)
    }

    async fn open(&'static self) -> Result<Rc<Board>> {
        if let Some(b) = self.board.borrow().clone().filter(|b| !b.gone()) {
            return Ok(b);
        }
        self.opening.run(async {
            if let Some(old) = self.board.take() {
                old.close().await;
            }
            let b = Port::start().await?;
            *self.board.borrow_mut() = Some(b.clone());
            Ok(b)
        }).await
    }

    /// The port is given free soon after the last command, for the app.
    fn done(&'static self) {
        self.busy.set(self.busy.get() - 1);
        let mine = self.n.get();
        spawn_local(async move {
            sleep(4000).await;
            if self.n.get() == mine && self.busy.get() == 0
                && let Some(b) = self.board.take()
            {
                b.close().await;
            }
        });
    }
}

/// What another page of the extension asks of the port.
pub async fn port(message: &Value) -> Result<Value> {
    let p = PORT.with(|p| *p);
    p.n.set(p.n.get().wrapping_add(1));
    p.busy.set(p.busy.get() + 1);
    let out = async {
        let b = p.open().await?;
        match api::text(&message["command"]) {
            "" => Ok(Value::Null),
            command => b.call(request(command, &message["params"])).await,
        }
    };
    let out = out.await;
    p.done();
    out
}

async fn hidden_page() -> Result<()> {
    let url = api::url("usb.html");
    let there = api::ask("runtime.getContexts", json!([{ "contextTypes": ["OFFSCREEN_DOCUMENT"], "documentUrls": [url] }])).await?;
    if there.as_array().is_some_and(|a| !a.is_empty()) {
        return Ok(());
    }
    let page = json!({ "url": "usb.html", "reasons": ["WORKERS"], "justification": "Talks to the espvault over USB" });
    match api::ask("offscreen.createDocument", json!([page])).await {
        // Another page of the extension can be first.
        Err(e) if !e.to_string().to_lowercase().contains("single offscreen") => Err(e),
        _ => Ok(()),
    }
}

/// Asks the espvault something over USB. Without a command it only opens.
pub async fn ask(command: &str, params: Value) -> Result<Value> {
    let message = json!({ "target": "usb", "command": command, "params": params });
    if HERE.get() {
        return port(&message).await;
    }
    if api::has("offscreen") {
        hidden_page().await?;
    }
    let mut last = None;
    // The hidden page needs a moment before it listens.
    for _ in 0..40 {
        match api::ask("runtime.sendMessage", json!([message])).await {
            Ok(reply) if reply["ok"] == true => return Ok(reply["result"].clone()),
            Ok(reply) if reply["error"].is_string() => bail!("{}", api::text(&reply["error"])),
            Ok(_) => {}
            Err(e) => last = Some(e),
        }
        sleep(100).await;
    }
    Err(last.unwrap_or_else(|| anyhow!("The USB connection did not answer")))
}

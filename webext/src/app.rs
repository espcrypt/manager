//! The espvault through the espcrypt app, over the native messages of the
//! browser. The app has the USB port and the Wi-Fi session, and asks for the
//! fingerprint or the passphrase.

use crate::api;
use crate::state::{Code, State, View};
use anyhow::{Result, bail};
use espcrypt_browser::wait::{now, sleep, within};
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::Account;
use espcrypt_shared::util::{b64, unb64};
use futures_channel::oneshot;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::spawn_local;

const HOST: &str = "com.espcrypt.manager";

/// What the app, or the browser about the app, said when it did not do it.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{}", plain(.reason))]
pub struct Refused {
    reason: String,
    /// Safari gave up on the answer; the app can still be at it.
    lost: bool,
}

fn has(text: &str, parts: &[&str]) -> bool {
    let text = text.to_lowercase();
    parts.iter().any(|p| text.contains(p))
}

/// Chrome, and Firefox when it does not know the program or cannot find it.
fn no_app(text: &str) -> bool {
    has(text, &["host not found", "no such native application", "does not exist, or is not executable"])
}

fn forbidden(text: &str) -> bool {
    has(text, &["forbidden", "does not have permission to use native"])
}

/// What the browser says about the program of the app, in words that help.
fn plain(text: &str) -> String {
    if no_app(text) {
        "The espcrypt app is not on this computer, or was never started here. Start it once and try again.".into()
    } else if forbidden(text) {
        "The espcrypt app does not know this extension. Install it again from the settings of the app.".into()
    } else if has(text, &["host has exited", "failed to start", "error when communicating"]) {
        "The espcrypt app stopped. Start it and try again.".into()
    } else {
        text.into()
    }
}

#[derive(Default)]
struct Line {
    port: RefCell<Option<JsValue>>,
    waiting: RefCell<HashMap<u64, oneshot::Sender<Value>>>,
    n: Cell<u64>,
}

fn no(error: &str, lost: bool) -> Value {
    json!({ "ok": false, "error": error, "lost": lost })
}

impl Line {
    fn hear(&self, id: u64, reply: Value) {
        if let Some(w) = self.waiting.borrow_mut().remove(&id) {
            let _ = w.send(reply);
        }
    }

    fn drop_all(&self, why: &str) {
        for (_, w) in self.waiting.take() {
            let _ = w.send(no(why, false));
        }
    }

    /// Safari starts no program. It gives each question to the part of the app
    /// that is inside Safari.
    fn safari(self: &Rc<Self>, message: Value) {
        let me = self.clone();
        spawn_local(async move {
            let id = message["rid"].as_u64().unwrap_or(0);
            let reply = match api::ask("runtime.sendNativeMessage", json!([HOST, message])).await {
                Ok(r) if r["rid"] == id => r,
                Ok(_) => no("The espcrypt app gave no answer", true),
                Err(e) => no(&e.to_string(), true),
            };
            me.hear(id, reply);
        });
    }

    fn post(self: &Rc<Self>, message: Value) -> Result<()> {
        if api::safari() {
            self.safari(message);
            return Ok(());
        }
        let known = self.port.borrow().clone();
        let port = match known {
            Some(p) => p,
            None => self.connect()?,
        };
        if let Err(e) = on(&port, "postMessage", &api::js(&message)) {
            self.port.take();
            return Err(e);
        }
        Ok(())
    }

    fn connect(self: &Rc<Self>) -> Result<JsValue> {
        let port = api::begin("runtime.connectNative", &[HOST.into()])?;
        // They hold on to nothing: the connection can be dropped before the port.
        let me = Rc::downgrade(self);
        let hear = Closure::<dyn Fn(JsValue)>::new(move |m: JsValue| {
            let m = api::json(&m);
            if let (Some(me), Some(id)) = (me.upgrade(), m["rid"].as_u64()) {
                me.hear(id, m);
            }
        });
        let (me, mine) = (Rc::downgrade(self), port.clone());
        let gone = Closure::<dyn Fn()>::new(move || {
            // Firefox has the reason with the connection.
            let why = [api::value("runtime.lastError"), api::get(&mine, "error")];
            let why = why.iter().find_map(|e| api::get(e, "message").as_string());
            let Some(me) = me.upgrade() else { return };
            // Closed here, and maybe opened again.
            if me.port.borrow().as_ref() == Some(&mine) {
                me.port.take();
                me.drop_all(why.as_deref().unwrap_or("The espcrypt app is not running"));
            }
        });
        on(&api::get(&port, "onMessage"), "addListener", hear.as_ref())?;
        on(&api::get(&port, "onDisconnect"), "addListener", gone.as_ref())?;
        hear.forget();
        gone.forget();
        *self.port.borrow_mut() = Some(port.clone());
        Ok(port)
    }

    fn close(&self) {
        if let Some(p) = self.port.take()
            && let Ok(f) = api::get(&p, "disconnect").dyn_into::<js_sys::Function>()
        {
            let _ = f.call0(&p);
        }
        self.drop_all("The connection was closed");
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        self.close();
    }
}

fn on(o: &JsValue, name: &str, arg: &JsValue) -> Result<()> {
    let f = api::get(o, name).dyn_into::<js_sys::Function>();
    let Ok(f) = f else { bail!("The espcrypt app is not running") };
    f.call1(o, arg).map(drop).map_err(|e| anyhow::anyhow!(espcrypt_browser::wait::said(&e)))
}

#[derive(Default)]
pub struct App {
    line: Rc<Line>,
    last: RefCell<Option<State>>,
    saving: Cell<u32>,
}

impl App {
    pub fn alive(&self) -> bool {
        self.line.port.borrow().is_some()
    }

    async fn call(&self, op: &str, params: Value, ms: u64) -> Result<Value> {
        let id = self.line.n.get() + 1;
        self.line.n.set(id);
        let (tx, rx) = oneshot::channel();
        self.line.waiting.borrow_mut().insert(id, tx);
        let sent = self.line.post(json!({ "rid": id, "op": op, "params": params }));
        let reply = match sent {
            Ok(()) => within(Duration::from_millis(ms), rx).await,
            Err(e) => Some(Ok(no(&e.to_string(), false))),
        };
        self.line.waiting.borrow_mut().remove(&id);
        let Some(Ok(mut m)) = reply else { bail!("The espcrypt app did not answer") };
        if m["ok"] == true {
            return Ok(m["result"].take());
        }
        let reason = match api::text(&m["error"]) {
            "" => "The espcrypt app refused",
            e => e,
        };
        Err(Refused { reason: reason.into(), lost: m["lost"] == true }.into())
    }

    /// Whether the app is on this computer. When it is, it is the only way: it
    /// holds the USB port and the Wi-Fi session of the board. It is started when
    /// it does not run, which takes a while.
    pub async fn installed(&self) -> bool {
        let Err(e) = self.call("hello", json!({}), 25_000).await else { return true };
        let why = e.downcast_ref::<Refused>().map(|r| r.reason.clone()).unwrap_or_default();
        if !no_app(&why) && !forbidden(&why) && !has(&why, &["failed to start"]) {
            return true;
        }
        self.line.close();
        false
    }

    /// One connection does one thing at a time. While an account is written to
    /// the board the state has to wait, and is still what it was. The app hears
    /// which version this is, and says whether it has a newer one; an app of
    /// before that does neither.
    pub async fn state(&self) -> State {
        let last = self.last.borrow().clone();
        if let (1.., Some(last)) = (self.saving.get(), last) {
            return last;
        }
        let m = api::manifest();
        let version = if m["version_name"].is_string() { &m["version_name"] } else { &m["version"] };
        let st = match self.call("state", json!({ "version": version, "browser": api::browser_name() }), 8000).await {
            Ok(v) => State { mode: "manager".into(), ..State::from(v) },
            Err(e) => State::offline("manager", api::says(&e)),
        };
        *self.last.borrow_mut() = Some(st.clone());
        st
    }

    async fn write(&self, op: &str, params: Value) -> Result<Value> {
        self.saving.set(self.saving.get() + 1);
        let out = self.call(op, params, 60_000).await;
        self.saving.set(self.saving.get() - 1);
        out
    }

    /// What takes long, or waits for somebody, does not hold up the rest: it
    /// gets a connection of its own.
    async fn aside(&self, op: &str, params: Value, ms: u64) -> Result<Value> {
        App::default().call(op, params, ms).await
    }

    pub async fn unlock(&self, pin: &str, board: &str) -> Result<()> {
        self.aside("unlock", json!({ "pin": pin, "board": board }), 100_000).await.map(drop)
    }

    pub async fn choose(&self, board: &str) -> Result<()> {
        self.call("choose", json!({ "board": board }), 20_000).await.map(drop)
    }

    pub async fn show(&self) -> Result<()> {
        self.call("show", json!({}), 15_000).await.map(drop)
    }

    pub async fn approve(&self) -> Result<()> {
        let end = now() + 180_000.0;
        let Err(e) = self.aside("approve", json!({}), 180_000).await else { return Ok(()) };
        if !e.downcast_ref::<Refused>().is_some_and(|r| r.lost) {
            return Err(e);
        }
        // Safari can give up on an answer that takes long, while the app is
        // still asking. What came of it is in the state.
        loop {
            sleep(1500).await;
            let st = self.state().await;
            if st.open() {
                return Ok(());
            }
            if !st.asking || now() > end {
                return Err(e);
            }
        }
    }

    pub async fn lock(&self) -> Result<()> {
        self.aside("lock", json!({}), 60_000).await.map(drop)
    }

    pub async fn list(&self) -> Result<Vec<View>> {
        Ok(serde_json::from_value(self.call("list", json!({}), 15_000).await?)?)
    }

    pub async fn reveal(&self, id: i64) -> Result<Account> {
        let mut v = self.call("reveal", json!({ "id": id }), 30_000).await?;
        // What is not there at all is no reason to fail.
        espcrypt_shared::util::drop_nulls(&mut v);
        Ok(serde_json::from_value(v)?)
    }

    pub async fn save(&self, a: Account) -> Result<i64> {
        let id = a.id;
        let v = self.write("save", json!({ "account": a })).await?;
        Ok(v.as_i64().unwrap_or(id))
    }

    pub async fn remove(&self, id: i64) -> Result<()> {
        self.write("remove", json!({ "id": id })).await.map(drop)
    }

    pub async fn passkeys(&self) -> Result<Vec<Credential>> {
        let all = self.aside("passkeys", json!({}), 30_000).await?;
        Ok(all.as_array().into_iter().flatten().cloned().map(api::lenient).collect())
    }

    pub async fn passkey_count(&self, site: &str, ids: &[String]) -> Result<usize> {
        let n = self.aside("passkey-count", json!({ "site": site, "ids": ids }), 30_000).await?;
        Ok(n.as_u64().unwrap_or(0) as usize)
    }

    pub async fn passkey(&self, site: &str, question: &[u8]) -> Result<Vec<u8>> {
        let out = self.aside("passkey", json!({ "site": site, "data": b64(question) }), 60_000).await?;
        unb64(api::text(&out["data"]))
    }

    pub async fn random(&self, size: usize) -> Result<Vec<u8>> {
        unb64(api::text(&self.call("random", json!({ "size": size }), 15_000).await?))
    }

    pub async fn code(&self, id: i64) -> Result<Code> {
        let v = self.call("code", json!({ "id": id }), 30_000).await?;
        Ok(Code { id, ..serde_json::from_value(v)? })
    }

    /// The app copies it and takes it off the clipboard again after 30 seconds;
    /// a browser cannot. An older app does not know this yet.
    pub async fn copy(&self, id: i64, field: &str) -> Result<bool> {
        match self.call("copy", json!({ "id": id, "field": field }), 15_000).await {
            Ok(_) => Ok(true),
            Err(e) if has(&e.to_string(), &["unknown request"]) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn close(&self) {
        self.line.close();
    }
}

//! The background: the one connection for the pages of the extension and for all
//! websites, and what the browser tells.

use crate::api;
use crate::backend::Backend;
use crate::once::Once;
use crate::settings::Settings;
use crate::state::{Made, State};
use crate::{direct, swap, usb, websites, words};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_browser::wait::{now, sleep};
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::Account;
use js_sys::Function;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

type Keys = Once<Rc<Vec<Credential>>>;

/// The passkeys as they were, with what the espvault counted then.
struct Kept {
    rev: Value,
    at: f64,
    list: Rc<Vec<Credential>>,
}

/// Waits until somebody comes back to the browser, to open the panel again.
struct Back {
    window: i64,
    until: f64,
}

#[derive(Default)]
pub struct Background {
    backend: RefCell<Option<Rc<Backend>>>,
    /// The settings that it was made with.
    made: RefCell<Option<Settings>>,
    picking: Once<Rc<Backend>>,
    /// The last state, and when.
    seen: RefCell<Option<(State, f64)>>,
    looking: Once<State>,
    /// The question that is open in the app.
    approving: Once<()>,
    keys: RefCell<Option<Kept>>,
    reading: Keys,
    working: Cell<u32>,
    /// When a website last wanted something.
    pub asked: Cell<f64>,
    /// Until when an unlock in the panel is for a website.
    for_page: Cell<f64>,
    back: RefCell<Option<Back>>,
    /// The new version that is ready.
    waiting: RefCell<String>,
    restarting: Cell<bool>,
    told_at: Cell<f64>,
}

thread_local! { static BG: &'static Background = Box::leak(Box::default()) }

pub fn bg() -> &'static Background {
    BG.with(|b| *b)
}

/// Counts for as long as something is done for somebody.
struct Busy(&'static Background);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.working.set(self.0.working.get() - 1);
    }
}

// ---- the connection

impl Background {
    fn busy(&'static self) -> Busy {
        self.working.set(self.working.get() + 1);
        Busy(self)
    }

    pub async fn ready(&'static self) -> Result<Rc<Backend>> {
        // What a website may show does not change the connection.
        let s = Settings::read().await.connection();
        if self.made.borrow().as_ref() != Some(&s) {
            *self.made.borrow_mut() = Some(s.clone());
            self.drop_backend();
        }
        if let Some(b) = self.backend.borrow().clone() {
            return Ok(b);
        }
        let b = self.picking.run(async { Ok(Rc::new(Backend::pick(s).await)) }).await?;
        *self.backend.borrow_mut() = Some(b.clone());
        Ok(b)
    }

    fn drop_backend(&self) {
        let last = self.backend.take();
        self.seen.take();
        self.keys.take();
        if let Some(b) = last {
            b.close();
        }
    }

    /// Something changed, so what was known does not count any more.
    pub fn forget(&self) {
        self.seen.take();
        self.keys.take();
    }

    /// How it is with the espvault. A website asks at every field, so for that
    /// one what was known a moment ago is enough. The app that is not there is
    /// not looked for again at once either.
    pub async fn current(&'static self, recent: bool) -> State {
        if recent && let Some((st, at)) = self.seen.borrow().as_ref() {
            let long = if st.state == "offline" { 5000.0 } else { 1500.0 };
            if now() - at < long {
                return st.clone();
            }
        }
        self.looking.run(self.look()).await.unwrap_or_else(|e| State::offline("direct", api::says(&e)))
    }

    async fn look(&'static self) -> Result<State> {
        let b = self.ready().await?;
        let mut st = b.state().await;
        // The app can have been started, or the board plugged in, since the last
        // time.
        if st.state == "offline" && !b.alive() {
            self.drop_backend();
            let next = self.ready().await?;
            if !next.same_kind(&b) {
                st = next.state().await;
            }
        }
        if !st.open() {
            self.keys.take();
        }
        if !st.passkeys.is_empty() {
            websites::know_passkeys(true).await;
        }
        if st.extension.old {
            self.told();
        }
        *self.seen.borrow_mut() = Some((st.clone(), now()));
        Ok(st)
    }

    /// The app asks its question once, however often the button is clicked.
    pub async fn approve(&'static self) -> Result<()> {
        let out = self.approving.run(async { self.ready().await?.approve().await }).await;
        self.seen.take();
        out
    }

    /// The passkeys take a while to read and seldom change. The espvault counts
    /// that.
    pub async fn passkeys(&'static self) -> Result<Rc<Vec<Credential>>> {
        let rev = self.seen.borrow().as_ref().map(|(s, _)| s.passkey_rev.clone()).unwrap_or_default();
        if let Some(k) = self.keys.borrow().as_ref().filter(|k| k.rev == rev && now() - k.at < 300_000.0) {
            return Ok(k.list.clone());
        }
        let list = self.reading.run(async { Ok(Rc::new(self.ready().await?.passkeys().await?)) }).await?;
        *self.keys.borrow_mut() = Some(Kept { rev, at: now(), list: list.clone() });
        Ok(list)
    }
}

// ---- what the pages of the extension ask

fn arg<T: DeserializeOwned>(args: &Value, n: usize) -> Result<T> {
    serde_json::from_value(args[n].clone()).map_err(|_| anyhow!("Unknown request"))
}

impl Background {
    async fn page_asks(&'static self, op: &str, a: &Value) -> Result<Value> {
        let _busy = self.busy();
        let out = self.op(op, a).await;
        if matches!(op, "approve" | "unlock" | "lock" | "choose") {
            self.forget();
        }
        out
    }

    async fn op(&'static self, op: &str, a: &Value) -> Result<Value> {
        let done = |()| Value::Null;
        Ok(match op {
            "state" => {
                let st = self.current(false).await;
                json!(State { asking: self.approving.busy(), update: !self.waiting.borrow().is_empty(), ..st })
            }
            "approve" => {
                self.approve().await?;
                spawn_local(websites::check_typed());
                spawn_local(self.come_back(a[0].as_i64().unwrap_or(0)));
                Value::Null
            }
            // close: a website asked for it, so that is where somebody goes on.
            "unlock" => {
                self.ready().await?.unlock(api::text(&a[0]), api::text(&a[1])).await?;
                spawn_local(websites::check_typed());
                json!(now() < self.for_page.replace(0.0))
            }
            "lock" => self.ready().await?.lock().await.map(done)?,
            "choose" => self.ready().await?.choose(api::text(&a[0])).await.map(done)?,
            "show" => self.ready().await?.show().await.map(done)?,
            "list" => json!(self.ready().await?.list().await?),
            "reveal" => json!(self.ready().await?.reveal(arg(a, 0)?).await?),
            "codes" => json!(self.ready().await?.codes().await?),
            "copy" => json!(self.ready().await?.copy(arg(a, 0)?, api::text(&a[1])).await?),
            "fill" => websites::fill_tab(arg(a, 0)?, arg(a, 1)?, None).await.map(done)?,
            "used" => websites::usage().await["accounts"].take(),
            "save" => json!(self.ready().await?.save(arg::<Account>(a, 0)?).await?),
            "remove" => self.ready().await?.remove(arg(a, 0)?).await.map(done)?,
            "passkeys" => json!(*self.passkeys().await?),
            "change" => swap::start(arg(a, 0)?, None).await.map(done)?,
            "unfinished" => swap::unfinished().await,
            "settle" => swap::settle(arg(a, 0)?, arg(a, 1)?).await.map(done)?,
            "generate" => json!(self.generate(arg(a, 0)?, arg(a, 1)?, arg(a, 2)?).await?),
            "reset" => {
                direct::drop_cache().await;
                self.drop_backend();
                Value::Null
            }
            // The answer goes first: the page that asked closes with it.
            "restart" => {
                spawn_local(async {
                    sleep(100).await;
                    self.restart().await;
                });
                Value::Null
            }
            _ => bail!("Unknown request"),
        })
    }

    pub async fn generate(&'static self, length: usize, numbers: bool, symbols: bool) -> Result<Made> {
        words::password(&*self.ready().await?, length, numbers, symbols).await
    }
}

pub async fn asked(message: Value, sender: Value) -> Result<Value> {
    let bg = bg();
    match api::text(&message["target"]) {
        "backend" if api::own_page(&sender) => bg.page_asks(api::text(&message["op"]), &message["args"]).await,
        "usb" if api::own_page(&sender) => usb::port(&message).await,
        "" if sender["tab"].is_object() => {
            bg.asked.set(now());
            websites::asks(message, sender).await
        }
        _ => bail!("Unknown request"),
    }
}

// ---- the panel and the shortcut

async fn open_panel(tab: &Value) {
    if api::ask("action.openPopup", json!([{ "windowId": tab["windowId"] }])).await.is_err() {
        let url = api::url(&format!("popup.html?tab={}", tab["id"]));
        let _ = api::ask("windows.create", json!([{ "url": url, "type": "popup", "width": 396, "height": 600 }])).await;
    }
}

impl Background {
    /// Unlocks for a page. The app does it when it can; otherwise the panel asks
    /// for the passphrase and closes again. True: that is still to come.
    pub async fn open_for(&'static self, tab: &Value) -> Result<bool> {
        let st = self.current(false).await;
        if st.open() {
            return Ok(false);
        }
        if st.by_app() {
            return self.approve().await.map(|()| false);
        }
        self.for_page.set(now() + 180_000.0);
        open_panel(tab).await;
        Ok(true)
    }

    pub async fn panel(&'static self, tab: &Value) {
        open_panel(tab).await;
    }

    /// The panel closes when the app comes to the front with its question. It
    /// opens again when somebody comes back to the browser.
    async fn come_back(&'static self, window: i64) {
        if window == 0 || api::open_pages(&["POPUP"]).await > 0 {
            return;
        }
        let Ok(win) = api::ask("windows.get", json!([window])).await else { return };
        if win["focused"] == true {
            let _ = api::ask("action.openPopup", json!([{ "windowId": window }])).await;
        } else {
            *self.back.borrow_mut() = Some(Back { window, until: now() + 60_000.0 });
        }
    }

    fn focused(&'static self, window: i64) {
        // -1: the browser is not in front.
        if window == -1 {
            return;
        }
        if self.back.take().is_some_and(|b| b.window == window && now() < b.until) {
            // At once, for a browser that only takes it right after a click.
            let _ = api::begin("action.openPopup", &[api::js(&json!({ "windowId": window }))]);
        }
    }

    async fn command(&'static self, name: &str, tab: Value) -> Result<()> {
        if name != "fill-login" {
            return Ok(());
        }
        let tab = if tab["id"].is_i64() {
            tab
        } else {
            api::ask("tabs.query", json!([{ "active": true, "currentWindow": true }])).await?[0].take()
        };
        let Some(id) = tab["id"].as_i64() else { return Ok(()) };
        let fill = async {
            if self.current(false).await.locked() && self.open_for(&tab).await? {
                return Ok(());
            }
            let items = websites::found(api::text(&tab["url"])).await?;
            let Some(first) = items.first() else {
                open_panel(&tab).await;
                return Ok(());
            };
            let frames = websites::frames_of(id).await?;
            let only_code = frames.iter().any(|f| f.otp) && !frames.iter().any(|f| f.password);
            let best = items.iter().find(|i| if only_code { i.has_totp } else { i.has_password }).unwrap_or(first);
            websites::fill_tab(id, best.id, Some(frames)).await
        };
        let done: Result<()> = fill.await;
        if let Err(e) = done {
            websites::notice(id, &api::says(&e), Value::Null).await;
        }
        Ok(())
    }
}

// ---- a new version

// A copy out of a store is renewed by the browser: it has the new one ready and
// waits until this one stops, which the connection with the app never does. In
// the folder of the other copy the app writes a new version. Pages would then be
// new and this background old. Both ways all of it starts again.
const CHECK: &str = "check-version";
const AGAIN: &str = "try-again";
const MINUTE: f64 = 60_000.0;

fn name_of(m: &Value) -> String {
    format!("{} {}", api::text(&m["version"]), api::text(&m["version_name"]))
}

impl Background {
    async fn found(&self, name: String) {
        // Otherwise it was tried.
        if api::kept("local", "reloadedFor").await != name.as_str() {
            *self.waiting.borrow_mut() = name;
        }
    }

    async fn look_in_folder(&self) {
        let disk = api::file("manifest.json").await.unwrap_or_default();
        if disk["version"].is_string() && name_of(&disk) != name_of(&api::manifest()) {
            self.found(name_of(&disk)).await;
        }
    }

    /// Somebody is in the panel, saves something, or just clicked in a login
    /// field.
    async fn in_use(&self) -> bool {
        self.working.get() > 0
            || self.approving.busy()
            || now() - self.asked.get() < MINUTE / 3.0
            || websites::typed("pendingSave").await.is_some()
            || swap::any().await
            || api::open_pages(&["POPUP", "TAB"]).await > 0
    }

    async fn restart(&self) {
        let name = self.waiting.borrow().clone();
        if name.is_empty() || self.restarting.replace(true) {
            return;
        }
        let _ = api::keep("local", "reloadedFor", json!(name)).await;
        let _ = api::begin("runtime.reload", &[]);
    }

    async fn renew(&self) {
        if self.waiting.borrow().is_empty() {
            self.look_in_folder().await;
        }
        if self.waiting.borrow().is_empty() {
            return;
        }
        if self.in_use().await {
            let _ = api::ask("alarms.create", json!([AGAIN, { "delayInMinutes": 1 }])).await;
        } else {
            self.restart().await;
        }
    }

    /// The app has a newer one. It says so with every answer about the state.
    fn told(&'static self) {
        if !self.waiting.borrow().is_empty() || now() - self.told_at.get() < MINUTE {
            return;
        }
        self.told_at.set(now());
        spawn_local(self.renew());
        spawn_local(ask_store(30.0 * MINUTE));
    }
}

/// The browser looks in the store by itself a few times a day. It does not like
/// to be asked often. Only a copy of the store has an address for it.
async fn ask_store(every: f64) {
    if !api::manifest()["update_url"].is_string() || !api::has("runtime.requestUpdateCheck") {
        return;
    }
    let last = api::kept("local", "askedStore").await.as_f64().unwrap_or(0.0);
    if (now() - last).abs() < every {
        return;
    }
    let _ = api::keep("local", "askedStore", json!(now())).await;
    let _ = api::ask("runtime.requestUpdateCheck", json!([])).await;
}

/// The pages that are open do not get the scripts of a new version by
/// themselves.
async fn installed() {
    let open = json!([{ "url": ["http://*/*", "https://*/*"], "discarded": false }]);
    let tabs = api::ask("tabs.query", open).await.unwrap_or_default();
    for tab in tabs.as_array().into_iter().flatten() {
        let target = json!({ "tabId": tab["id"], "allFrames": true });
        spawn_local(async move {
            let scripts = json!([{ "target": target, "files": ["content.js", "passkeys.js"] }]);
            if api::ask("scripting.executeScript", scripts).await.is_ok() {
                let page = json!([{ "target": target, "files": ["page.js"], "world": "MAIN" }]);
                let _ = api::ask("scripting.executeScript", page).await;
            }
        });
    }
}

async fn alarm(name: &str) {
    match name {
        direct::WIPE => direct::drop_cache().await,
        websites::WIPE => websites::forget_typed().await,
        CHECK => {
            bg().renew().await;
            ask_store(240.0 * MINUTE).await;
        }
        AGAIN => bg().renew().await,
        _ => {}
    }
}

/// Something that the browser tells. about is the list of what comes with it.
pub fn heard(what: &str, mut about: Value) {
    let bg = bg();
    let id = about[0].as_i64().unwrap_or(0);
    let mut take = |n: usize| about[n].take();
    match what {
        "focused" => bg.focused(id),
        "removed" => spawn_local(async move { swap::end(id).await }),
        "updated" => {
            let url = take(1)["url"].take();
            if let Some(url) = url.as_str().map(str::to_string) {
                spawn_local(async move { swap::opened(id, &url).await });
            }
        }
        "command" => {
            let (name, tab) = (take(0), take(1));
            spawn_local(async move { drop(bg.command(api::text(&name), tab).await) });
        }
        "ready" => {
            let version = take(0)["version"].take();
            spawn_local(async move {
                bg.found(api::text(&version).into()).await;
                bg.renew().await;
            });
        }
        // Each page keeps a line open, so this hears it when the last one closes.
        "closed" => spawn_local(async move {
            sleep(500).await;
            bg.renew().await;
        }),
        "alarm" => {
            let name = take(0)["name"].take();
            spawn_local(async move { alarm(api::text(&name)).await });
        }
        "installed" => spawn_local(installed()),
        _ => {}
    }
}

pub fn start(fields: Function, change: Function) {
    api::set_looks(vec![fields, change]);
    usb::own();
    spawn_local(async {
        if api::ask("alarms.get", json!([CHECK])).await.is_ok_and(|a| a.is_null()) {
            let _ = api::ask("alarms.create", json!([CHECK, { "delayInMinutes": 5, "periodInMinutes": 15 }])).await;
        }
    });
}

/// The account with this number, without its secrets.
pub async fn account(id: i64) -> Result<crate::state::View> {
    let all = bg().ready().await?.list().await?;
    all.into_iter().find(|a| a.id == id).context("Account not found")
}

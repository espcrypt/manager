//! What the panel and the full page have in common.

mod forms;
mod kit;
pub mod page;
pub mod panel;
mod parts;
mod prefs;

use crate::api;
use crate::settings::Settings;
use crate::state::{Code, State, View};
use anyhow::{Result, anyhow, bail};
use espcrypt_browser::wait::{now, sleep};
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::Account;
use futures_channel::oneshot;
use leptos::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use wasm_bindgen_futures::spawn_local;

/// Asks the background.
pub async fn ask<T: DeserializeOwned>(op: &str, args: Value) -> Result<T> {
    let mut reply = api::ask("runtime.sendMessage", json!([{ "target": "backend", "op": op, "args": args }])).await.unwrap_or_default();
    if reply["ok"] != true {
        match api::text(&reply["error"]) {
            "" => bail!("The extension did not answer"),
            e => bail!("{e}"),
        }
    }
    serde_json::from_value(reply["result"].take()).map_err(|_| anyhow!("The extension did not understand the answer"))
}

pub async fn tell(op: &str, args: Value) -> Result<()> {
    ask::<Value>(op, args).await.map(drop)
}

/// A message at the bottom, for a moment.
#[derive(Clone)]
struct Toast {
    n: u32,
    text: String,
    bad: bool,
}

/// Something that is asked before it is done.
#[derive(Clone)]
struct Question {
    title: String,
    text: String,
    yes: &'static str,
}

/// What the page knows. Everything in it can be copied.
#[derive(Clone, Copy)]
pub struct Desk {
    pub state: RwSignal<Option<State>>,
    pub accounts: RwSignal<Vec<View>>,
    /// None while they are read.
    pub keys: RwSignal<Option<Vec<Credential>>>,
    pub query: RwSignal<String>,
    /// A form is open: nothing takes it away but its own buttons.
    pub editing: RwSignal<bool>,
    /// Something failed that leaves nothing to show.
    pub broken: RwSignal<String>,
    toast: RwSignal<Option<Toast>>,
    question: RwSignal<Option<Question>>,
    answer: StoredValue<RefCell<Option<oneshot::Sender<bool>>>, LocalStorage>,
    codes: RwSignal<HashMap<i64, (Code, f64)>>,
    /// The codes on the screen, and how often each is there.
    shown: StoredValue<HashMap<i64, u32>>,
    tick: RwSignal<u32>,
    round: StoredValue<u32>,
}

impl Desk {
    pub fn new() -> Desk {
        Desk {
            state: RwSignal::new(None),
            accounts: RwSignal::default(),
            keys: RwSignal::new(None),
            query: RwSignal::default(),
            editing: RwSignal::new(false),
            broken: RwSignal::default(),
            toast: RwSignal::new(None),
            question: RwSignal::new(None),
            answer: StoredValue::new_local(RefCell::new(None)),
            codes: RwSignal::default(),
            shown: StoredValue::new(HashMap::new()),
            tick: RwSignal::new(0),
            round: StoredValue::new(0),
        }
    }

    pub fn open(self) -> bool {
        self.state.with(|s| s.as_ref().is_some_and(State::open))
    }

    /// Does what a button asks. When it fails the espvault was often locked;
    /// then that is on the screen.
    pub fn act(self, f: impl Future<Output = Result<()>> + 'static) {
        spawn_local(async move {
            let Err(e) = f.await else { return };
            if let Ok(st) = ask::<State>("state", json!([])).await
                && !st.open()
                && !self.editing.get_untracked()
            {
                self.set(st).await;
            } else {
                self.say(api::says(&e), true);
            }
        });
    }

    pub fn say(self, text: impl Into<String>, bad: bool) {
        let n = self.toast.with_untracked(|t| t.as_ref().map_or(0, |t| t.n)) + 1;
        self.toast.set(Some(Toast { n, text: text.into(), bad }));
        spawn_local(async move {
            sleep(if bad { 4500 } else { 1800 }).await;
            self.toast.update(|t| drop(t.take_if(|t| t.n == n)));
        });
    }

    /// A question of the browser itself does not fit the panel.
    pub async fn confirmed(self, title: impl Into<String>, text: impl Into<String>, yes: &'static str) -> bool {
        let (tx, rx) = oneshot::channel();
        self.answer.with_value(|a| a.replace(Some(tx)));
        self.question.set(Some(Question { title: title.into(), text: text.into(), yes }));
        rx.await.unwrap_or(false)
    }

    pub fn answer(self, yes: bool) {
        self.question.set(None);
        if let Some(tx) = self.answer.with_value(RefCell::take) {
            let _ = tx.send(yes);
        }
    }

    pub fn asks(self) -> bool {
        self.question.with_untracked(Option::is_some)
    }

    /// The app takes what it copied off the clipboard again; the browser cannot.
    /// A field with a name is copied by the app, when that is there.
    pub fn copy(self, label: impl Into<String>, id: i64, field: &'static str) {
        let label = label.into();
        self.act(async move {
            if ask::<bool>("copy", json!([id, field])).await? {
                self.say(format!("{label} copied, for 30 seconds"), false);
                return Ok(());
            }
            let text = match field {
                "code" => self.code(id).await?,
                "password" => ask::<Account>("reveal", json!([id])).await?.password,
                "email" => self.account(id).map(|a| a.email).unwrap_or_default(),
                _ => self.account(id).map(|a| a.who().to_string()).unwrap_or_default(),
            };
            self.copy_text(&label, &text).await
        });
    }

    pub async fn copy_text(self, label: &str, text: &str) -> Result<()> {
        let c = api::get(&api::get(&js_sys::global(), "navigator"), "clipboard");
        let f: js_sys::Function = api::get(&c, "writeText").into();
        let done = f.call1(&c, &text.into()).map_err(|_| anyhow!("The browser did not copy it"))?;
        api::done(done).await?;
        self.say(format!("{label} copied"), false);
        Ok(())
    }

    pub fn account(self, id: i64) -> Option<View> {
        self.accounts.with_untracked(|all| all.iter().find(|a| a.id == id).cloned())
    }

    /// The tags that there are.
    pub fn tags(self) -> Vec<String> {
        let mut all: Vec<String> = self.accounts.with_untracked(|a| a.iter().map(|a| a.folder.clone()).filter(|f| !f.is_empty()).collect());
        all.sort_by_cached_key(|t| t.to_lowercase());
        all.dedup();
        all
    }
}

// ---- how it is with the espvault

impl Desk {
    pub async fn look(self) -> Result<()> {
        self.set(ask("state", json!([])).await?).await;
        Ok(())
    }

    async fn set(self, st: State) {
        let before = self.state.get_untracked();
        if before.as_ref().is_some_and(|b| b.board != st.board) {
            self.empty();
        }
        let open = st.open();
        if !before.is_some_and(|b| b.same(&st)) {
            self.state.set(Some(st));
        }
        if !open {
            if !self.editing.get_untracked() {
                self.empty();
                self.query.set(String::new());
            }
            return;
        }
        if let Err(e) = self.read().await {
            return self.say(api::says(&e), true);
        }
        // The passkeys take longer; the list does not wait for them.
        spawn_local(async move {
            let list = ask::<Vec<Credential>>("passkeys", json!([])).await;
            let now = self.keys.get_untracked();
            let next = list.ok().or_else(|| now.clone()).unwrap_or_default();
            if now.as_ref() != Some(&next) {
                self.keys.set(Some(next));
            }
        });
    }

    fn empty(self) {
        self.accounts.set(Vec::new());
        self.keys.set(None);
        self.codes.update(HashMap::clear);
    }

    pub async fn read(self) -> Result<()> {
        let list: Vec<View> = ask("list", json!([])).await?;
        if self.accounts.with_untracked(|a| *a != list) {
            self.accounts.set(list);
        }
        Ok(())
    }

    pub fn forget_codes(self) {
        self.codes.update(HashMap::clear);
    }

    /// What is waited for can happen in the app or by plugging it in.
    pub fn watch(self) {
        spawn_local(async move {
            loop {
                let open = self.state.with_untracked(|s| s.as_ref().is_some_and(State::open));
                let wait = if open { 5000 } else { 1500 };
                sleep(wait).await;
                let hidden = document().hidden();
                if hidden || self.state.with_untracked(Option::is_none) {
                    continue;
                }
                let Ok(st) = ask::<State>("state", json!([])).await else { continue };
                if !self.state.with_untracked(|s| s.as_ref().is_some_and(|s| s.same(&st))) {
                    self.set(st).await;
                }
            }
        });
        let seen = wasm_bindgen::closure::Closure::<dyn Fn()>::new(move || {
            if !document().hidden() {
                spawn_local(async move { drop(self.look().await) });
            }
        });
        let _ = document().add_event_listener_with_callback("visibilitychange", wasm_bindgen::JsCast::unchecked_ref(seen.as_ref()));
        seen.forget();
        // Each page keeps a line open: that tells the background that it is there.
        let _ = api::begin("runtime.connect", &[api::js(&json!({ "name": "page" }))]);
        self.run_codes();
    }
}

// ---- the codes on the screen

/// "123 456"
fn spaced(code: &str) -> String {
    match code.len() {
        6 | 8 if code.is_ascii() => format!("{} {}", &code[..code.len() / 2], &code[code.len() / 2..]),
        _ => code.into(),
    }
}

impl Desk {
    /// All codes at once, and again when the time of one is over.
    async fn read_codes(self) -> Result<()> {
        let mine = self.round.get_value() + 1;
        self.round.set_value(mine);
        let start = now();
        let list: Vec<Code> = ask("codes", json!([])).await?;
        if self.round.get_value() != mine {
            return Ok(());
        }
        let until = |c: &Code| {
            let span = c.period.max(1) as f64 * 1000.0;
            let turn = (start / span).floor();
            // Asked at the very end of its time: it can be the one before.
            if c.code.is_empty() || turn != (now() / span).floor() { now() + if c.code.is_empty() { 5000.0 } else { 0.0 } } else { (turn + 1.0) * span }
        };
        self.codes.set(list.into_iter().map(|c| (c.id, (c.clone(), until(&c)))).collect());
        Ok(())
    }

    fn fresh(self, id: i64) -> bool {
        self.codes.with_untracked(|c| c.get(&id).is_some_and(|(_, until)| now() < *until))
    }

    pub async fn code(self, id: i64) -> Result<String> {
        for _ in 0..2 {
            if !self.fresh(id) {
                self.read_codes().await?;
            }
        }
        let code = self.codes.with_untracked(|c| c.get(&id).map(|(c, _)| c.code.clone())).unwrap_or_default();
        if code.is_empty() {
            bail!("This secret gives no code");
        }
        Ok(code)
    }

    fn run_codes(self) {
        spawn_local(async move {
            loop {
                sleep(1010 - (now() % 1000.0) as u32).await;
                self.refresh_codes().await;
            }
        });
    }

    async fn refresh_codes(self) {
        let shown: Vec<i64> = self.shown.with_value(|s| s.keys().copied().collect());
        if shown.is_empty() || !self.state.with_untracked(|s| s.as_ref().is_some_and(State::open)) {
            return;
        }
        if shown.iter().any(|id| !self.fresh(*id)) {
            let _ = self.read_codes().await;
        }
        self.tick.update(|n| *n = n.wrapping_add(1));
    }

    /// A code comes on the screen.
    fn show_code(self, id: i64) {
        self.shown.update_value(|s| *s.entry(id).or_default() += 1);
        if !self.fresh(id) {
            spawn_local(async move {
                // All that come at the same time are asked for once.
                sleep(0).await;
                self.refresh_codes().await;
            });
        }
        on_cleanup(move || {
            self.shown.try_update_value(|s| {
                if let Some(n) = s.get_mut(&id) {
                    *n -= 1;
                    if *n == 0 {
                        s.remove(&id);
                    }
                }
            });
        });
    }

    /// The text of a code, and how much of its time is left: seconds and part.
    fn code_now(self, id: i64) -> Option<(String, f64, f64)> {
        self.tick.track();
        self.codes.with(|c| {
            let (c, until) = c.get(&id)?;
            let left = ((until - now()) / 1000.0).ceil().max(0.0);
            Some((if c.code.is_empty() { "—".into() } else { spaced(&c.code) }, left, if c.code.is_empty() { 0.0 } else { left / c.period.max(1) as f64 }))
        })
    }
}

/// The address of what somebody typed as a website.
fn link(url: &str) -> String {
    if crate::site::is_web(url) { url.into() } else { format!("https://{}", url.split_once("://").map_or(url, |(_, r)| r)) }
}

/// Goes to another page of the extension.
fn open_full(hash: &str) {
    let _ = api::begin("tabs.create", &[api::js(&json!({ "url": format!("{}{hash}", api::url("app.html")) }))]);
    let _ = window().close();
}

/// Changes a setting, and makes the connection again when that is what changed.
async fn choose(desk: Desk, connection: bool, f: impl FnOnce(&mut Settings)) -> Result<()> {
    Settings::change(f).await?;
    if connection {
        tell("reset", json!([])).await?;
        desk.look().await?;
    }
    Ok(())
}

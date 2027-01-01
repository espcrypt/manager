//! What the script in a website may ask, and what goes to it.

use crate::background::{account, bg};
use crate::passkey::{self, Question, id_for, id_of, is_ours, may_use};
use crate::settings::Settings;
use crate::site::{matches, same, site};
use crate::state::{State, View};
use crate::{api, swap};
use anyhow::{Result, anyhow, bail};
use espcrypt_browser::wait::{now, sleep, within};
use espcrypt_shared::passwords::Account;
use futures_util::lock::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::time::Duration;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;

// ---- what was used last

pub async fn usage() -> Value {
    let v = api::kept("local", "used").await;
    let part = |name: &str| if v[name].is_object() { v[name].clone() } else { json!({}) };
    json!({ "accounts": part("accounts"), "emails": part("emails") })
}

async fn touch(kind: &str, key: String) {
    let mut used = usage().await;
    used[kind][key] = json!(now());
    if let Some(m) = used[kind].as_object_mut()
        && m.len() > 500
    {
        let mut all: Vec<_> = std::mem::take(m).into_iter().collect();
        all.sort_by(|x, y| y.1.as_f64().unwrap_or(0.0).total_cmp(&x.1.as_f64().unwrap_or(0.0)));
        all.truncate(500);
        m.extend(all);
    }
    let _ = api::keep("local", "used", used).await;
}

fn when(used: &Value, key: &str) -> f64 {
    used[key].as_f64().unwrap_or(0.0)
}

/// The email addresses that somebody uses most.
fn top_emails(list: &[View], recent: &Value) -> Vec<String> {
    let mut found: HashMap<String, (String, u32, i64)> = HashMap::new();
    for a in list {
        let name = if a.username.contains('@') { &a.username } else { "" };
        for v in [a.email.as_str(), name].into_iter().filter(|v| !v.is_empty()) {
            let hit = found.entry(v.to_lowercase()).or_insert_with(|| (v.into(), 0, 0));
            hit.1 += 1;
            hit.2 = hit.2.max(a.updated);
        }
    }
    let mut all: Vec<_> = found.into_iter().collect();
    all.sort_by(|(k, x), (l, y)| when(recent, l).total_cmp(&when(recent, k)).then(y.1.cmp(&x.1)).then(y.2.cmp(&x.2)).then(k.cmp(l)));
    all.into_iter().take(3).map(|(_, e)| e.0).collect()
}

// ---- the logins of a site

/// Those of a page, the one that was used last first.
fn of_page(all: &[View], used: &Value, url: &str) -> Vec<View> {
    let mut items: Vec<View> = matches(all, url).into_iter().cloned().collect();
    items.sort_by(|x, y| when(used, &y.id.to_string()).total_cmp(&when(used, &x.id.to_string())));
    items
}

pub async fn found(url: &str) -> Result<Vec<View>> {
    if !bg().current(true).await.open() {
        return Ok(Vec::new());
    }
    let all = bg().ready().await?.list().await?;
    Ok(of_page(&all, &usage().await["accounts"], url))
}

async fn lookup(url: &str) -> Result<Value> {
    let st = bg().current(true).await;
    if !st.open() {
        return Ok(json!({ "state": st.state, "mode": st.mode, "quick": st.quick, "app": st.by_app(), "items": [] }));
    }
    let all = bg().ready().await?.list().await?;
    let used = usage().await;
    // A website gets the names, never a secret or a code.
    let item = |a: View| json!({ "id": a.id, "title": a.title, "username": a.username, "email": a.email, "hasPassword": a.has_password, "hasTotp": a.has_totp });
    let items: Vec<Value> = of_page(&all, &used["accounts"], url).into_iter().map(item).collect();
    Ok(json!({ "state": st.state, "mode": st.mode, "items": items, "emails": top_emails(&all, &used["emails"]) }))
}

async fn own(id: i64, url: &str) -> Result<()> {
    if !account(id).await.is_ok_and(|a| same(&a.urls, url)) {
        bail!("This account does not belong to this site");
    }
    Ok(())
}

/// The secret of an account, for a page of its own site.
pub async fn secret(id: i64, url: &str) -> Result<Value> {
    own(id, url).await?;
    let full = bg().ready().await?.reveal(id).await?;
    touch("accounts", id.to_string()).await;
    Ok(json!({ "username": full.login(), "email": full.email, "password": full.password }))
}

async fn code(id: i64) -> Result<String> {
    Ok(bg().ready().await?.code(id).await?.code)
}

// ---- filling in

/// A frame of a tab, with the fields the script in it sees.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Frame {
    pub frame_id: i64,
    document_id: Option<String>,
    pub url: String,
    pub password: bool,
    pub user: bool,
    pub otp: bool,
    pub login: bool,
    pub good: bool,
    /// The address of the page to change a password.
    pub link: Option<String>,
    /// What the site wants of a new password.
    pub form: Option<Value>,
}

impl Frame {
    /// A document stays what it was when the page goes on; an older browser only
    /// knows the frame, and then the script in it checks where it is.
    fn place(&self) -> Value {
        match &self.document_id {
            Some(d) => json!({ "documentId": d }),
            None => json!({ "frameId": self.frame_id }),
        }
    }

    pub async fn send(&self, tab: i64, mut message: Value) -> Option<Value> {
        message["origin"] = api::parsed(&self.url)?.origin().into();
        api::tell(tab, message, self.place()).await
    }
}

/// Looks in every frame of a tab with one of the functions of background.js.
pub async fn look(tab: i64, with: usize) -> Result<Vec<Frame>> {
    let how = api::js(&json!({ "target": { "tabId": tab, "allFrames": true } }));
    let _ = js_sys::Reflect::set(&how, &JsValue::from("func"), &api::look(with));
    let all = api::json(&api::call("scripting.executeScript", &[how]).await?);
    let frame = |f: &Value| {
        let mut v = f["result"].as_object()?.clone();
        v.insert("frameId".into(), f["frameId"].clone());
        v.insert("documentId".into(), f["documentId"].clone());
        let mut v = Value::Object(v);
        espcrypt_shared::util::drop_nulls(&mut v);
        // What the script says can be anything that counts as yes.
        for name in ["password", "user", "otp", "login", "good"] {
            let yes = !matches!(&v[name], Value::Null | Value::Bool(false)) && v[name] != 0 && v[name] != "";
            v[name] = yes.into();
        }
        if api::text(&v["link"]).is_empty() {
            v["link"] = Value::Null;
        }
        if !v["form"].is_object() {
            v["form"] = Value::Null;
        }
        serde_json::from_value(v).ok()
    };
    let mut out: Vec<Frame> = all.as_array().into_iter().flatten().filter_map(frame).collect();
    out.sort_by_key(|f| f.frame_id);
    Ok(out)
}

/// The frames of a tab. One that was open before the extension was there gets the
/// script first.
pub async fn frames_of(tab: i64) -> Result<Vec<Frame>> {
    let script = json!([{ "target": { "tabId": tab, "allFrames": true }, "files": ["content.js"] }]);
    let no = |_| anyhow!("The browser does not let an extension fill this page");
    api::ask("scripting.executeScript", script).await.map_err(no)?;
    look(tab, 0).await.map_err(no)
}

/// Fills an account in the page, or in the frame of the page that has the login.
/// Each frame has to be of the site of the account itself.
pub async fn fill_tab(tab: i64, id: i64, frames: Option<Vec<Frame>>) -> Result<()> {
    let a = account(id).await?;
    let mut frames = match frames {
        Some(f) => f,
        None => frames_of(tab).await?,
    };
    frames.retain(|f| same(&a.urls, &f.url));
    if frames.is_empty() {
        bail!("This page is of another site");
    }
    let has_login = a.has_password || !a.who().is_empty();
    let login = frames.iter().find(|f| f.password).or_else(|| frames.iter().find(|f| f.user)).filter(|_| has_login);
    let otp = frames.iter().find(|f| f.otp).filter(|_| a.has_totp);
    let mut done = None;
    if let Some(f) = login {
        done = f.send(tab, json!({ "type": "fill", "secret": secret(id, &f.url).await? })).await;
    }
    if let Some(f) = otp {
        done = f.send(tab, json!({ "type": "fill", "code": code(id).await? })).await.or(done);
    }
    if !done.is_some_and(|d| d["ok"] == true) {
        bail!("There is no login on this page");
    }
    Ok(())
}

pub async fn notice(tab: i64, text: &str, ico: Value) {
    api::tell(tab, json!({ "type": "notice", "text": text, "ico": ico }), json!({ "frameId": 0 })).await;
}

// ---- a login that was just typed: in memory until it is saved, for two minutes

pub const WIPE: &str = "wipe-typed";
const KEEP: f64 = 120_000.0;

thread_local! {
    /// Held while a login is kept. The page after it asks at once, and would get
    /// the login before this one, or none.
    static KEEPING: &'static Mutex<()> = Box::leak(Box::default());
}

fn keeping() -> &'static Mutex<()> {
    KEEPING.with(|k| *k)
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Typed {
    username: String,
    password: String,
    url: String,
    tab: i64,
    origin: String,
    at: f64,
}

pub async fn typed(name: &str) -> Option<Typed> {
    let t: Typed = serde_json::from_value(api::kept("session", name).await).ok()?;
    (now() - t.at < KEEP).then_some(t)
}

async fn keep_typed(name: &str, t: Typed) -> Result<()> {
    api::keep("session", name, json!(Typed { at: now(), ..t })).await?;
    api::alarm(WIPE, now() + KEEP).await;
    Ok(())
}

pub async fn forget_typed() {
    api::forget("session", &["pendingSave", "typedUser"]).await;
}

/// Many sites log in at one address and go on at another, so it is of the tab.
async fn typed_here(name: &str, url: &str, tab: i64) -> Option<Typed> {
    typed(name).await.filter(|t| t.tab == tab || site(&t.url) == site(url))
}

/// The page asks what to do with it, after it was unlocked too.
pub async fn check_typed() {
    if let Some(t) = typed("pendingSave").await {
        api::tell(t.tab, json!({ "type": "check" }), json!({ "frameId": 0 })).await;
    }
}

#[derive(Default, Serialize)]
struct Decision {
    /// "none", "locked", "same", "update" or "new".
    action: &'static str,
    title: String,
    username: String,
    app: bool,
    id: i64,
}

async fn decide(t: &Typed) -> Result<Decision> {
    let title = site(&t.url);
    let st = bg().current(true).await;
    if st.locked() {
        return Ok(Decision { action: "locked", app: st.by_app(), title, username: t.username.clone(), id: 0 });
    }
    if !st.open() {
        return Ok(Decision { action: "none", ..Default::default() });
    }
    let b = bg().ready().await?;
    let name = t.username.to_lowercase();
    let mut mine: Vec<View> = b.list().await?.into_iter().filter(|a| same(&a.urls, &t.url)).collect();
    if !name.is_empty() {
        mine.retain(|a| a.is(&name));
    }
    for a in mine.iter().take(5).filter(|a| a.has_password) {
        if b.reveal(a.id).await?.password == t.password {
            return Ok(Decision { action: "same", title: a.title.clone(), ..Default::default() });
        }
    }
    // Without a name it is only clear which login it is when there is one.
    if let Some(a) = mine.first().filter(|_| !name.is_empty() || mine.len() == 1) {
        let username = if t.username.is_empty() { a.who().into() } else { t.username.clone() };
        return Ok(Decision { action: "update", title: a.title.clone(), username, id: a.id, app: false });
    }
    Ok(Decision { action: "new", title, username: t.username.clone(), ..Default::default() })
}

async fn pending(url: &str, tab: i64) -> Result<Decision> {
    drop(keeping().lock().await);
    let Some(t) = typed_here("pendingSave", url, tab).await else {
        return Ok(Decision { action: "none", ..Default::default() });
    };
    let d = decide(&t).await?;
    if d.action == "same" {
        forget_typed().await;
    }
    Ok(d)
}

async fn save_login(url: &str, tab: i64) -> Result<Value> {
    drop(keeping().lock().await);
    let t = typed_here("pendingSave", url, tab).await.ok_or_else(|| anyhow!("This login was kept for two minutes and is gone"))?;
    let mut d = decide(&t).await?;
    if d.action == "locked" {
        if !d.app {
            bail!("Unlock espcrypt first");
        }
        bg().approve().await?;
        d = decide(&t).await?;
    }
    if matches!(d.action, "locked" | "none") {
        bail!("Your espvault is not connected or locked");
    }
    let b = bg().ready().await?;
    if d.action == "update" {
        b.save(Account { password: t.password.clone(), ..b.reveal(d.id).await? }).await?;
    } else if d.action == "new" {
        let (email, username) = if t.username.contains('@') { (t.username.clone(), String::new()) } else { (String::new(), t.username.clone()) };
        b.save(Account { title: d.title.clone(), urls: vec![t.origin.clone()], username, email, password: t.password.clone(), ..Default::default() }).await?;
    }
    forget_typed().await;
    Ok(json!({ "action": d.action, "title": d.title }))
}

async fn typed_password(message: &Value, url: &str, sender: &Value, tab: i64) -> Result<()> {
    let _mine = keeping().lock().await;
    let password = api::text(&message["password"]).to_string();
    // The new password of a change is on its way already.
    if swap::on_its_way(tab).await {
        return Ok(());
    }
    let s = Settings::read().await;
    if password.encode_utf16().count() < 4 || !s.ask || s.never.contains(&site(url)) {
        return Ok(());
    }
    let mut username = api::text(&message["username"]).to_string();
    if username.is_empty() {
        // Many sites ask for the name on the page before.
        username = typed_here("typedUser", url, tab).await.map(|t| t.username).unwrap_or_default();
    }
    let origin = api::parsed(url).map(|u| u.origin()).unwrap_or_default();
    keep_typed("pendingSave", Typed { username, password, url: url.into(), tab, origin, at: 0.0 }).await?;
    // The question is in the page itself, not in a small frame of it.
    if sender["frameId"].as_i64().unwrap_or(0) != 0 {
        spawn_local(async {
            sleep(1500).await;
            check_typed().await;
        });
    }
    Ok(())
}

// ---- passkeys

thread_local! {
    /// Whether an espvault with passkeys was ever seen here. Without one nobody
    /// is told that it is not connected, or takes long (passkeys.js).
    static KNOWN: Cell<Option<bool>> = const { Cell::new(None) };
    /// The sites of which somebody heard that there is none.
    static NONE: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

pub async fn know_passkeys(there: bool) -> bool {
    let known = match KNOWN.get() {
        Some(k) => k,
        None => api::kept("local", "passkeysKnown").await == true,
    };
    KNOWN.set(Some(known || there));
    if there && !known {
        let _ = api::keep("local", "passkeysKnown", true.into()).await;
    }
    known || there
}

/// The browser says which website it is, never the website itself.
fn origin_of(sender: &Value) -> String {
    match api::text(&sender["origin"]) {
        "" | "null" => api::parsed(api::text(&sender["url"])).map(|u| u.origin()).unwrap_or_default(),
        o => o.into(),
    }
}

/// What to show for the question of a website, or that it is for the browser. Of
/// a locked espvault only whether there is one.
async fn look_passkey(m: &Value, sender: &Value) -> Result<Value> {
    let native = json!({ "native": true });
    let rp = api::text(&m["rpId"]);
    let ids: Vec<String> = m["ids"].as_array().into_iter().flatten().filter_map(|i| i.as_str().map(Into::into)).collect();
    let create = m["what"] == "create";
    if !Settings::read().await.passkeys || !may_use(rp, &origin_of(sender)) {
        return Ok(native);
    }
    let wanted: Vec<String> = ids.iter().filter(|i| is_ours(i)).map(|i| id_of(i)).collect();
    // Those of another device: the browser finds that one.
    if !create && !ids.is_empty() && wanted.is_empty() {
        return Ok(native);
    }
    let st = bg().current(m["fresh"] != true).await;
    if st.state == "approval" {
        return Ok(json!({ "state": "approval", "site": rp }));
    }
    if st.state == "offline" && know_passkeys(false).await {
        let why = if st.error.is_empty() { "Your espvault is not connected" } else { &st.error };
        return Ok(json!({ "state": "offline", "site": rp, "why": why }));
    }
    if st.passkeys.is_empty() || !matches!(st.state.as_str(), "locked" | "unlocked") {
        return Ok(native);
    }
    let mut look = json!({ "state": st.state, "quick": st.quick.clone().unwrap_or_default(), "press": st.passkeys == "button", "screen": st.screen, "site": rp });
    let mine = async || -> Result<Vec<_>> {
        let all = bg().passkeys().await?;
        Ok(all.iter().filter(|c| c.rp_id == rp && (ids.is_empty() || wanted.contains(&c.id))).cloned().collect())
    };
    if create {
        // The espvault refuses a second one for the same account by itself, so
        // this is not waited for long.
        let have = st.open() && !wanted.is_empty() && within(Duration::from_millis(1500), mine()).await.is_some_and(|l| l.is_ok_and(|l| !l.is_empty()));
        look["have"] = have.into();
        return Ok(look);
    }
    // Once for each site: it is only there to know that espcrypt looked.
    let none = || {
        if m["asks"] != true || !NONE.with_borrow_mut(|n| n.insert(rp.into())) {
            return native.clone();
        }
        json!({ "native": true, "none": true, "site": rp })
    };
    if !st.open() {
        let there = bg().ready().await?.passkey_count(rp, &wanted).await? > 0;
        return Ok(if there { look } else { none() });
    }
    let mut found = mine().await?;
    if found.is_empty() {
        return Ok(none());
    }
    found.sort_by_key(|c| std::cmp::Reverse(c.created));
    let key = |c: &espcrypt_shared::passkey::Credential| {
        let name = [&c.user_name, &c.display_name].into_iter().find(|n| !n.is_empty()).map_or(rp, |n| n.as_str());
        let more = if !c.user_name.is_empty() && c.display_name != c.user_name { c.display_name.as_str() } else { "" };
        json!({ "id": id_for(&c.id), "name": name, "more": more })
    };
    look["keys"] = found.iter().map(key).collect();
    Ok(look)
}

async fn passkey_ready() -> Value {
    if !Settings::read().await.passkeys {
        return json!({ "ready": false });
    }
    // One that is away or busy for a moment still counts: the card says so.
    let st = within(Duration::from_millis(1500), bg().current(true)).await;
    let ready = match st.filter(|s: &State| s.state != "offline") {
        Some(s) => !s.passkeys.is_empty() && matches!(s.state.as_str(), "locked" | "unlocked"),
        None => know_passkeys(false).await,
    };
    json!({ "ready": ready })
}

async fn do_passkey(create: bool, q: Value, sender: &Value) -> Result<Value> {
    let (origin, q) = (origin_of(sender), Question::read(q));
    if !may_use(&q.rp_id, &origin) {
        return Ok(json!({ "native": true }));
    }
    let b = bg().ready().await?;
    if !create {
        return passkey::sign(&b, &origin, &q).await;
    }
    let out = passkey::make(&b, &origin, &q).await;
    bg().forget();
    out
}

// ---- all of it

pub async fn asks(mut m: Value, sender: Value) -> Result<Value> {
    let url = api::text(&sender["url"]);
    let tab = sender["tab"]["id"].as_i64().unwrap_or(0);
    let frame = sender["frameId"].as_i64().unwrap_or(0);
    let id = m["id"].as_i64().unwrap_or(0);
    let nothing = json!({});
    let kind = api::text(&m["type"]).to_string();
    match kind.as_str() {
        "lookup" if !Settings::read().await.menu => Ok(json!({ "state": "off", "items": [] })),
        "lookup" => lookup(url).await,
        "secret" => secret(id, url).await,
        "code" => {
            own(id, url).await?;
            Ok(json!({ "code": code(id).await? }))
        }
        "pending-user" => {
            let username: String = api::text(&m["username"]).chars().take(256).collect();
            if !username.is_empty() {
                let _mine = keeping().lock().await;
                keep_typed("typedUser", Typed { username, url: url.into(), tab, ..Default::default() }).await?;
            }
            Ok(nothing)
        }
        "pending-save" => typed_password(&m, url, &sender, tab).await.map(|()| nothing),
        "get-pending" => Ok(json!(pending(url, tab).await?)),
        "save-login" => save_login(url, tab).await,
        "dismiss-pending" => {
            if m["never"] == true
                && let Some(t) = typed_here("pendingSave", url, tab).await
            {
                Settings::change(|s| {
                    s.never.push(site(&t.url));
                    s.never.sort();
                    s.never.dedup();
                }).await?;
            }
            forget_typed().await;
            Ok(nothing)
        }
        "change-look" if frame != 0 => Ok(nothing),
        "change-look" => swap::look(&sender["tab"]).await,
        "change-step" => swap::step(&sender["tab"], api::text(&m["step"])).await.map(|()| nothing),
        "used-email" => {
            touch("emails", api::text(&m["email"]).to_lowercase()).await;
            Ok(nothing)
        }
        "generate" => Ok(json!(bg().generate(24, true, true).await?)),
        "unlock" => Ok(if bg().open_for(&sender["tab"]).await? { json!({ "waiting": true }) } else { nothing }),
        "passkey-look" => look_passkey(&m, &sender).await,
        "passkey-ready" => Ok(passkey_ready().await),
        "passkey-create" => do_passkey(true, m["q"].take(), &sender).await,
        "passkey-get" => do_passkey(false, m["q"].take(), &sender).await,
        // The site asks for a passkey before the page is there.
        "card" => {
            let script = json!([{ "target": { "tabId": tab, "frameIds": [frame] }, "files": ["content.js"], "injectImmediately": true }]);
            api::ask("scripting.executeScript", script).await.map(|_| nothing)
        }
        "popup" => {
            bg().panel(&sender["tab"]).await;
            Ok(nothing)
        }
        // Something to tell from a frame of the page.
        "notice" => {
            notice(tab, api::text(&m["text"]), m["ico"].clone()).await;
            Ok(nothing)
        }
        _ => bail!("Unknown request"),
    }
}


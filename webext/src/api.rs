//! What the browser has for an extension. Chrome, Edge and Brave are the base;
//! what is not the same in Firefox and Safari is here too.

use anyhow::{Result, anyhow};
use espcrypt_browser::wait::said;
use js_sys::{Array, Function, JSON, Promise, Reflect};
use serde_json::{Value, json};
use std::cell::RefCell;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

pub fn js(v: &Value) -> JsValue {
    JSON::parse(&v.to_string()).unwrap_or_default()
}

/// What cannot be in JSON, such as nothing at all, is null.
pub fn json(v: &JsValue) -> Value {
    let text = JSON::stringify(v).ok().and_then(|t| t.as_string());
    text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn get(o: &JsValue, name: &str) -> JsValue {
    if o.is_object() || o.is_function() { Reflect::get(o, &name.into()).unwrap_or_default() } else { JsValue::UNDEFINED }
}

fn walk(path: &str) -> (JsValue, JsValue) {
    let mut now = (JsValue::UNDEFINED, get(&js_sys::global(), "chrome"));
    for part in path.split('.') {
        let next = get(&now.1, part);
        now = (now.1, next);
    }
    now
}

pub fn has(path: &str) -> bool {
    !walk(path).1.is_undefined()
}

pub fn value(path: &str) -> JsValue {
    walk(path).1
}

/// Starts something at once, without waiting for what comes of it: some of it
/// only goes in the click itself.
pub fn begin(path: &str, args: &[JsValue]) -> Result<JsValue> {
    let (this, f) = walk(path);
    let f: Function = f.dyn_into().map_err(|_| anyhow!("this browser has no {path}"))?;
    let args: Array = args.iter().collect();
    f.apply(&this, &args).map_err(|e| anyhow!(said(&e)))
}

pub async fn done(v: JsValue) -> Result<JsValue> {
    match v.dyn_into::<Promise>() {
        Ok(p) => JsFuture::from(p).await.map_err(|e| anyhow!(said(&e))),
        Err(v) => Ok(v),
    }
}

pub async fn call(path: &str, args: &[JsValue]) -> Result<JsValue> {
    done(begin(path, args)?).await
}

/// Calls something with a list of arguments.
pub async fn ask(path: &str, args: Value) -> Result<Value> {
    let args: Vec<JsValue> = args.as_array().map(|a| a.iter().map(js).collect()).unwrap_or_default();
    Ok(json(&call(path, &args).await?))
}

/// Something that is kept: area is "local" or "session".
pub async fn kept(area: &str, name: &str) -> Value {
    let mut all = ask(&format!("storage.{area}.get"), json!([name])).await.unwrap_or_default();
    all[name].take()
}

pub async fn keep(area: &str, name: &str, v: Value) -> Result<()> {
    ask(&format!("storage.{area}.set"), json!([{ name: v }])).await.map(drop)
}

pub async fn forget(area: &str, names: &[&str]) {
    let _ = ask(&format!("storage.{area}.remove"), json!([names])).await;
}

/// Calls the alarm with this name at that time, in milliseconds since 1970.
pub async fn alarm(name: &str, at: f64) {
    let _ = ask("alarms.create", json!([name, { "when": at }])).await;
}

pub fn url(path: &str) -> String {
    begin("runtime.getURL", &[path.into()]).ok().and_then(|u| u.as_string()).unwrap_or_default()
}

pub fn safari() -> bool {
    url("").starts_with("safari-web-extension:")
}

pub fn firefox() -> bool {
    url("").starts_with("moz-extension:")
}

pub fn manifest() -> Value {
    begin("runtime.getManifest", &[]).map(|m| json(&m)).unwrap_or_default()
}

/// The tab that somebody looks at. There is not always one.
pub async fn this_tab() -> Value {
    let all = ask("tabs.query", serde_json::json!([{ "active": true, "currentWindow": true }])).await;
    all.ok().and_then(|a| a.get(0).cloned()).unwrap_or_default()
}

/// Whether a message is of a page of the extension itself, never of the script
/// inside a website. The browser fills in who sent it.
pub fn own_page(sender: &Value) -> bool {
    let root = url("");
    let origin = text(&sender["origin"]);
    let own = json(&value("runtime.id"));
    // Safari writes it in another way than the address above.
    let here = json(&get(&get(&js_sys::global(), "location"), "origin"));
    !root.is_empty()
        && own.is_string()
        && sender["id"] == own
        && text(&sender["url"]).starts_with(&root)
        && (origin.is_empty() || origin == "null" || here == origin)
}

/// How many panels and full pages are open: "POPUP", "TAB". Safari cannot tell
/// for all at once.
pub async fn open_pages(kinds: &[&str]) -> usize {
    if has("runtime.getContexts") {
        let all = ask("runtime.getContexts", json!([{ "contextTypes": kinds }])).await;
        return all.ok().and_then(|a| Some(a.as_array()?.len())).unwrap_or(0);
    }
    let one = |kind: &&str| {
        let views = begin("extension.getViews", &[js(&json!({ "type": kind.to_lowercase() }))]);
        views.ok().and_then(|v| get(&v, "length").as_f64()).unwrap_or(0.0) as usize
    };
    kinds.iter().map(one).sum()
}

/// The browser this is in, as the app names it. The app tells them apart only by
/// this: Chrome, Edge and Brave have the same extension.
pub fn browser_name() -> &'static str {
    if safari() || firefox() {
        return "";
    }
    let about = get(&get(&js_sys::global(), "navigator"), "userAgentData");
    let all = json(&get(&about, "brands"));
    let is = |name: &str| all.as_array().is_some_and(|a| a.iter().any(|b| b["brand"] == name));
    let names = [("Microsoft Edge", "Edge"), ("Brave", "Brave"), ("Opera", "Opera"), ("Google Chrome", "Chrome"), ("Chromium", "Chromium")];
    names.into_iter().find(|(n, _)| is(n)).map_or("", |(_, n)| n)
}

/// Firefox and Safari let somebody choose the websites an extension works on.
fn everywhere() -> JsValue {
    js(&json!({ "origins": ["http://*/*", "https://*/*"] }))
}

pub async fn every_site() -> bool {
    call("permissions.contains", &[everywhere()]).await.map_or(true, |v| v.is_truthy())
}

pub fn ask_every_site() -> Result<JsValue> {
    begin("permissions.request", &[everywhere()])
}

/// Sends something to the script in a page. None when there is none, or when it
/// says nothing.
pub async fn tell(tab: i64, message: Value, frame: Value) -> Option<Value> {
    ask("tabs.sendMessage", json!([tab, message, frame])).await.ok().filter(|v| !v.is_null())
}

/// Asks for an address without telling who asks. how: more of what fetch takes.
pub async fn fetch(url: &str, how: &JsValue) -> Result<JsValue> {
    let all = js_sys::global();
    let f: Function = get(&all, "fetch").dyn_into().map_err(|_| anyhow!("this browser has no fetch"))?;
    done(f.call2(&all, &url.into(), how).map_err(|e| anyhow!(said(&e)))?).await
}

/// A file of the extension, as it is in its folder now.
pub async fn file(name: &str) -> Result<Value> {
    let r = fetch(&url(name), &js(&json!({ "cache": "no-store" }))).await?;
    let text: Function = get(&r, "json").dyn_into().map_err(|_| anyhow!("no answer"))?;
    Ok(json(&done(text.call0(&r).map_err(|e| anyhow!(said(&e)))?).await?))
}

pub fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

/// The address of a page, taken apart as the browser does it.
pub fn parsed(address: &str) -> Option<web_sys::Url> {
    web_sys::Url::new(address).ok()
}

/// An error as a sentence.
pub fn says(e: &anyhow::Error) -> String {
    let text = e.to_string();
    let text = text.strip_prefix("VAULT_LOCKED:").unwrap_or(&text).trim();
    let mut rest = text.chars();
    rest.next().map(|c| c.to_uppercase().chain(rest).collect()).unwrap_or_else(|| "Something went wrong".into())
}

thread_local! { static LOCAL: RefCell<Vec<Function>> = const { RefCell::new(Vec::new()) } }

/// The functions that the browser runs in a page. They can only be made in
/// JavaScript.
pub fn set_looks(all: Vec<Function>) {
    LOCAL.set(all);
}

pub fn look(n: usize) -> JsValue {
    LOCAL.with_borrow(|l| l.get(n).cloned().map(JsValue::from).unwrap_or_default())
}

/// Reads what comes from elsewhere. A part that is not as expected does not take
/// the rest along.
pub fn lenient<T: Default + serde::de::DeserializeOwned>(mut v: Value) -> T {
    espcrypt_shared::util::drop_nulls(&mut v);
    if let Ok(t) = serde_json::from_value(v.clone()) {
        return t;
    }
    if let Some(all) = v.as_object_mut() {
        all.retain(|k, v| serde_json::from_value::<T>(serde_json::json!({ k: v })).is_ok());
    }
    serde_json::from_value(v).unwrap_or_default()
}

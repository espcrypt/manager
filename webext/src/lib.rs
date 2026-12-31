//! The browser extension: its background, its panel, its full page and the
//! hidden page that has the USB port. What works inside the websites is
//! JavaScript, next to the manifest: it has to be small and there at once.

mod api;
mod app;
mod backend;
mod background;
mod cbor;
mod direct;
mod once;
mod passkey;
mod settings;
mod site;
mod state;
mod swap;
mod ui;
mod usb;
mod websites;
mod wifi;
mod words;

use js_sys::Function;
use serde_json::Value;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|about| {
        web_sys::console::error_1(&about.to_string().into());
        // Nothing works after this, so it may not look as if it does.
        if let Some(body) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.body()) {
            // Where it was, for who gets to hear about it.
            let at = about.location().map(|l| format!(" ({}:{})", l.file().rsplit(['/', '\\']).next().unwrap_or(""), l.line())).unwrap_or_default();
            body.set_text_content(Some(&format!("Something went wrong in espcrypt{at}. Close this and open it again.")));
        }
    }));
}

/// The background. The two functions look at the fields of a page; the browser
/// runs them there.
#[wasm_bindgen]
pub fn background(fields: Function, change: Function) {
    background::start(fields, change);
}

/// Something happened in the browser. JavaScript hears it: the background has to
/// listen before this program is there.
#[wasm_bindgen]
pub fn heard(what: &str, about: JsValue) {
    background::heard(what, api::json(&about));
}

/// A message of a page of the extension, or of the script in a website.
#[wasm_bindgen]
pub async fn asked(message: JsValue, sender: JsValue) -> Result<JsValue, JsError> {
    reply(background::asked(api::json(&message), api::json(&sender)).await)
}

/// A message for the page that has the USB port.
#[wasm_bindgen]
pub async fn port(message: JsValue, sender: JsValue) -> Result<JsValue, JsError> {
    let sender = api::json(&sender);
    if !api::own_page(&sender) {
        return Err(JsError::new("not allowed"));
    }
    reply(usb::port(&api::json(&message)).await)
}

#[wasm_bindgen]
pub fn panel() {
    ui::panel::start();
}

#[wasm_bindgen]
pub fn page() {
    ui::page::start();
}

fn reply(r: anyhow::Result<Value>) -> Result<JsValue, JsError> {
    r.map(|v| api::js(&v)).map_err(|e| JsError::new(&api::says(&e)))
}

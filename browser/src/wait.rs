//! Time, which passes in a browser without anybody waiting for it.

use futures_util::future::{Either, select};
use gloo_timers::future::TimeoutFuture;
use std::future::Future;
use std::pin::pin;
use std::time::Duration;
use wasm_bindgen::JsValue;

pub const fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// In milliseconds since 1970.
pub fn now() -> f64 {
    js_sys::Date::now()
}

pub async fn sleep(ms: u32) {
    TimeoutFuture::new(ms).await;
}

/// None when it takes longer than that.
pub async fn within<T>(limit: Duration, f: impl Future<Output = T>) -> Option<T> {
    match select(pin!(f), pin!(sleep(limit.as_millis() as u32))).await {
        Either::Left((v, _)) => Some(v),
        Either::Right(_) => None,
    }
}

/// What the browser says about something that went wrong.
pub fn said(e: &JsValue) -> String {
    let text = js_sys::Reflect::get(e, &"message".into()).ok().and_then(|m| m.as_string());
    text.or_else(|| e.as_string()).unwrap_or_else(|| "the browser did not say why".into())
}

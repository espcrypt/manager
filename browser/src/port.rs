//! Web Serial: the USB ports that somebody let this page use.

use js_sys::{Array, Object, Promise, Reflect};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen]
extern "C" {
    #[derive(Clone)]
    pub type Serial;
    #[wasm_bindgen(method, js_name = requestPort)]
    fn request_port(this: &Serial, options: &JsValue) -> Promise;
    #[wasm_bindgen(method, js_name = getPorts)]
    fn get_ports(this: &Serial) -> Promise;
    #[wasm_bindgen(method, js_name = addEventListener)]
    fn listen(this: &Serial, name: &str, f: &js_sys::Function);

    #[derive(Clone, PartialEq)]
    pub type SerialPort;
    #[wasm_bindgen(method)]
    pub(crate) fn open(this: &SerialPort, options: &JsValue) -> Promise;
    #[wasm_bindgen(method)]
    pub(crate) fn close(this: &SerialPort) -> Promise;
    #[wasm_bindgen(method)]
    fn forget(this: &SerialPort) -> Promise;
    #[wasm_bindgen(method, js_name = getInfo)]
    fn info(this: &SerialPort) -> JsValue;
    #[wasm_bindgen(method, js_name = setSignals)]
    pub(crate) fn set_signals(this: &SerialPort, signals: &JsValue) -> Promise;
    #[wasm_bindgen(method, getter)]
    pub(crate) fn readable(this: &SerialPort) -> Option<Stream>;
    #[wasm_bindgen(method, getter)]
    pub(crate) fn writable(this: &SerialPort) -> Option<Stream>;

    pub(crate) type Stream;
    #[wasm_bindgen(method, catch, js_name = getReader)]
    pub(crate) fn reader(this: &Stream) -> Result<Reader, JsValue>;
    #[wasm_bindgen(method, catch, js_name = getWriter)]
    pub(crate) fn writer(this: &Stream) -> Result<Writer, JsValue>;

    #[derive(Clone)]
    pub(crate) type Reader;
    #[wasm_bindgen(method)]
    pub(crate) fn read(this: &Reader) -> Promise;
    #[wasm_bindgen(method)]
    pub(crate) fn cancel(this: &Reader) -> Promise;
    #[wasm_bindgen(method, js_name = releaseLock)]
    pub(crate) fn release(this: &Reader);

    pub(crate) type Writer;
    #[wasm_bindgen(method)]
    pub(crate) fn write(this: &Writer, bytes: &js_sys::Uint8Array) -> Promise;
    #[wasm_bindgen(method)]
    pub(crate) fn abort(this: &Writer) -> Promise;
    #[wasm_bindgen(method, js_name = releaseLock)]
    pub(crate) fn release(this: &Writer);
}

pub(crate) fn object(parts: &[(&str, JsValue)]) -> JsValue {
    let o = Object::new();
    for (k, v) in parts {
        let _ = Reflect::set(&o, &(*k).into(), v);
    }
    o.into()
}

fn field(o: &JsValue, name: &str) -> JsValue {
    Reflect::get(o, &name.into()).unwrap_or_default()
}

/// Espressif: the USB of the chip itself.
const NATIVE: u16 = 0x303A;
/// The USB chips that are between a computer and an ESP32: Silicon Labs, WCH and
/// FTDI.
const BRIDGES: [u16; 3] = [0x10C4, 0x1A86, 0x0403];

/// None in a browser that has no USB for pages.
pub fn serial() -> Option<Serial> {
    let s = field(&field(&js_sys::global(), "navigator"), "serial");
    (!s.is_undefined()).then(|| s.unchecked_into())
}

impl Serial {
    /// Has somebody choose a board. None when they did not.
    pub async fn choose(&self) -> Option<SerialPort> {
        let one = |id: &u16| object(&[("usbVendorId", (*id).into())]);
        let filters: Array = [NATIVE].iter().chain(&BRIDGES).map(one).collect();
        JsFuture::from(self.request_port(&object(&[("filters", filters.into())]))).await.ok().map(|p| p.unchecked_into())
    }

    /// Those that were chosen before and are plugged in.
    pub async fn known(&self) -> Vec<SerialPort> {
        let all = JsFuture::from(self.get_ports()).await.unwrap_or_default();
        let all = all.dyn_into::<Array>().unwrap_or_default();
        all.iter().map(|p| p.unchecked_into::<SerialPort>()).filter(|p| p.ids().is_some_and(|(v, _)| v == NATIVE || BRIDGES.contains(&v))).collect()
    }

    /// Calls it for as long as this page is there: true when something was
    /// plugged in, false when it went away.
    pub fn watch(&self, f: impl Fn(bool) + Clone + 'static) {
        for (name, on) in [("connect", true), ("disconnect", false)] {
            let f = f.clone();
            let c = Closure::<dyn Fn()>::new(move || f(on));
            self.listen(name, c.as_ref().unchecked_ref());
            c.forget();
        }
    }
}

impl SerialPort {
    fn ids(&self) -> Option<(u16, u16)> {
        let i = self.info();
        let id = |name| field(&i, name).as_f64().map(|n| n as u16);
        Some((id("usbVendorId")?, id("usbProductId")?))
    }

    /// There is a USB chip between the computer and the board: the port stays
    /// when the board restarts, and what goes over it needs a speed.
    pub fn bridge(&self) -> bool {
        self.ids().is_none_or(|(v, _)| v != NATIVE)
    }

    /// The USB that an ESP32 has before any firmware runs: its ROM loader, its
    /// recovery, or a board that has nothing yet.
    pub fn bare(&self) -> bool {
        self.ids() == Some((NATIVE, 0x1001))
    }

    /// This page can not use it any more, until it is chosen again.
    pub async fn forget_it(&self) {
        let _ = JsFuture::from(self.forget()).await;
    }
}

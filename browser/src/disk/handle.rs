//! The files and folders of this computer that somebody lets the page in on.

use crate::files::Source;
use crate::port::object;
use crate::wait::said;
use anyhow::{Result, anyhow, bail};
use js_sys::Uint8Array;
use std::collections::HashSet;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::File;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = showOpenFilePicker, catch)]
    pub async fn open_picker(options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = showDirectoryPicker, catch)]
    pub async fn folder_picker(options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = showSaveFilePicker, catch)]
    pub async fn save_picker(options: &JsValue) -> Result<JsValue, JsValue>;

    #[derive(Clone)]
    pub type Handle;
    #[wasm_bindgen(method, catch, js_name = getFile)]
    pub async fn file(this: &Handle) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = createWritable)]
    pub async fn writable(this: &Handle, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = requestPermission)]
    pub async fn ask(this: &Handle, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = isSameEntry)]
    pub async fn same(this: &Handle, other: &Handle) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    pub async fn remove(this: &Handle) -> Result<JsValue, JsValue>;

    // Of a folder.
    #[wasm_bindgen(method, getter)]
    pub fn name(this: &Handle) -> String;
    #[wasm_bindgen(method, catch, js_name = getDirectoryHandle)]
    pub async fn folder(this: &Handle, name: &str, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = getFileHandle)]
    pub async fn entry(this: &Handle, name: &str, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch, js_name = removeEntry)]
    pub async fn drop_entry(this: &Handle, name: &str, options: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    fn keys(this: &Handle) -> Result<js_sys::AsyncIterator, JsValue>;

    #[derive(Clone)]
    pub type Writer;
    #[wasm_bindgen(method, catch)]
    pub async fn write(this: &Writer, what: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    pub async fn truncate(this: &Writer, size: f64) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    pub async fn close(this: &Writer) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    pub async fn abort(this: &Writer) -> Result<JsValue, JsValue>;
}

pub fn is(e: &JsValue, name: &str) -> bool {
    js_sys::Reflect::get(e, &"name".into()).ok().and_then(|n| n.as_string()).as_deref() == Some(name)
}

/// Whether this browser lets a page write in files at all.
pub fn writes_here() -> bool {
    js_sys::Reflect::has(&js_sys::global(), &"showOpenFilePicker".into()).unwrap_or_default()
}

/// And whether it lets one in on a folder.
pub fn folders_here() -> bool {
    js_sys::Reflect::has(&js_sys::global(), &"showDirectoryPicker".into()).unwrap_or_default()
}

impl Handle {
    pub async fn now(&self) -> Result<File> {
        self.file().await.map(JsCast::unchecked_into).map_err(|e| anyhow!("the file could not be read: {}", said(&e)))
    }

    /// A new file with the same place, that nobody else can write at the same
    /// time. With keep it begins as it is now.
    pub async fn write_new(&self, keep: bool) -> Result<Writer> {
        let how = object(&[("keepExistingData", keep.into()), ("mode", "exclusive".into())]);
        match self.writable(&how).await {
            Ok(w) => Ok(w.unchecked_into()),
            Err(e) if is(&e, "NoModificationAllowedError") => bail!("another tab or program has this vault open; close it there first"),
            Err(e) if is(&e, "NotAllowedError") => bail!("the browser no longer lets this page change the file"),
            Err(e) => Err(no_room(&e)),
        }
    }

    /// Writes all of a file.
    pub async fn fill(&self, b: &[u8]) -> Result<()> {
        let w = self.write_new(false).await?;
        if let Err(e) = w.put(0, b).await {
            let _ = w.abort().await;
            return Err(e);
        }
        w.close().await.map(drop).map_err(|e| no_room(&e))
    }

    /// The names of everything in a folder.
    pub async fn names(&self) -> Result<HashSet<String>> {
        let wrong = |e: JsValue| anyhow!("the folder could not be read: {}", said(&e));
        let (all, mut out) = (self.keys().map_err(wrong)?, HashSet::new());
        loop {
            let next = JsFuture::from(all.next().map_err(wrong)?).await.map_err(wrong)?;
            let next: js_sys::IteratorNext = next.unchecked_into();
            if next.done() {
                return Ok(out);
            }
            out.extend(next.value().as_string());
        }
    }

    /// Whether the person lets this page write in it. The browser only asks
    /// right after a click.
    pub async fn may_write(&self) -> bool {
        let how = object(&[("mode", "readwrite".into())]);
        self.ask(&how).await.is_ok_and(|r| r.as_string().as_deref() == Some("granted"))
    }

    /// Deletes what the browser made when somebody chose a place. A file that
    /// was there before keeps what is in it.
    pub async fn drop_empty(&self) {
        if self.now().await.is_ok_and(|f| Source::size(&f) == 0) {
            let _ = self.remove().await;
        }
    }
}

impl Writer {
    pub async fn put(&self, at: u64, b: &[u8]) -> Result<()> {
        self.put_js(at, Uint8Array::from(b).into()).await
    }

    pub async fn put_js(&self, at: u64, b: JsValue) -> Result<()> {
        let what = object(&[("type", "write".into()), ("position", (at as f64).into()), ("data", b)]);
        self.write(&what).await.map(drop).map_err(|e| no_room(&e))
    }
}

pub fn no_room(e: &JsValue) -> anyhow::Error {
    if is(e, "QuotaExceededError") {
        return anyhow!("there is not enough free space on this computer; saving takes as much as the vault is large");
    }
    anyhow!("the file could not be saved: {}", said(e))
}

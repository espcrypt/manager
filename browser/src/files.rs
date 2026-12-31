//! Files of the computer: choosing them, reading them in parts and saving.

use crate::port::object;
use crate::wait::said;
use anyhow::{Result, anyhow, bail};
use futures_channel::oneshot;
use js_sys::{Array, Uint8Array};
use std::cell::RefCell;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Blob, BlobPropertyBag, DataTransfer, FileSystemDirectoryEntry, FileSystemEntry, FileSystemFileEntry, HtmlAnchorElement, HtmlInputElement, Url};

pub use web_sys::File;

pub type Later<T> = Pin<Box<dyn Future<Output = Result<T>>>>;

/// Something that can be read in parts: a file here, on the memory card, on a
/// server or in a vault.
pub trait Source {
    fn name(&self) -> String;
    fn size(&self) -> u64;
    /// Less than asked for only at the end.
    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>>;
    /// How much to ask for at a time.
    fn step(&self) -> usize {
        1 << 20
    }
    /// When it was changed last, in seconds since 1970; 0 when nobody knows.
    fn modified(&self) -> i64 {
        0
    }
    /// Most things are only read here.
    fn write(&self, _at: u64, _data: Vec<u8>) -> Later<()> {
        Box::pin(async { bail!("this is only read here") })
    }
    /// Has what was written stored before anything else is.
    fn flush(&self) -> Later<()> {
        Box::pin(async { Ok(()) })
    }
}

impl Source for File {
    fn name(&self) -> String {
        File::name(self)
    }

    fn size(&self) -> u64 {
        Blob::size(self) as u64
    }

    fn read(&self, from: u64, size: usize) -> Later<Vec<u8>> {
        let (f, end) = (self.clone(), (from + size as u64).min(Source::size(self)));
        Box::pin(async move { read_part(&f, from.min(end), end).await })
    }

    fn modified(&self) -> i64 {
        (self.last_modified() / 1000.0) as i64
    }
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = showSaveFilePicker, catch)]
    async fn save_picker(options: &JsValue) -> Result<JsValue, JsValue>;

    pub type Handle;
    #[wasm_bindgen(method, catch, js_name = createWritable)]
    async fn writable(this: &Handle) -> Result<JsValue, JsValue>;

    #[derive(Clone)]
    pub type Disk;
    #[wasm_bindgen(method, catch)]
    async fn write(this: &Disk, bytes: &Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn close(this: &Disk) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(method, catch)]
    async fn abort(this: &Disk) -> Result<JsValue, JsValue>;
}

fn document() -> web_sys::Document {
    web_sys::window().and_then(|w| w.document()).expect("a page")
}

/// A file or folder of this computer that has to come somewhere. A folder
/// comes before what is in it.
pub struct New {
    /// From where it was chosen or dropped, with the folders in between.
    pub path: String,
    /// None for a folder.
    pub file: Option<File>,
}

impl From<File> for New {
    fn from(f: File) -> New {
        New { path: f.name(), file: Some(f) }
    }
}

/// Has somebody choose files. Nothing when they did not.
pub async fn choose(accept: &str, many: bool) -> Vec<File> {
    ask(|input| {
        input.set_accept(accept);
        input.set_multiple(many);
    })
    .await
}

/// The same for a folder with all that is in it. The browser leaves out empty
/// folders.
pub async fn choose_folder() -> Vec<New> {
    let (mut out, mut known) = (Vec::new(), HashSet::new());
    for f in ask(|input| input.set_webkitdirectory(true)).await {
        let path = js_sys::Reflect::get(&f, &"webkitRelativePath".into()).ok().and_then(|p| p.as_string()).filter(|p| !p.is_empty()).unwrap_or_else(|| f.name());
        for (at, _) in path.match_indices('/') {
            if known.insert(path[..at].to_string()) {
                out.push(New { path: path[..at].into(), file: None });
            }
        }
        out.push(New { path, file: Some(f) });
    }
    out
}

/// What was dropped, with everything in the folders. This has to be called in
/// the event itself: the browser forgets it after that.
pub fn dropped(d: &DataTransfer) -> Later<Vec<New>> {
    let items = d.items();
    let mut open = Vec::new();
    for i in (0..items.length()).rev().filter_map(|i| items.get(i)).filter(|i| i.kind() == "file") {
        match i.webkit_get_as_entry() {
            Ok(Some(e)) => open.push((e.name(), Ok(e))),
            _ => open.extend(i.get_as_file().ok().flatten().map(|f| (f.name(), Err(f)))),
        }
    }
    Box::pin(async move {
        let mut out = Vec::new();
        while let Some((path, what)) = open.pop() {
            let e = match what {
                Err(f) => {
                    out.push(New { path, file: Some(f) });
                    continue;
                }
                Ok(e) => e,
            };
            if !e.is_directory() {
                let e: FileSystemFileEntry = e.unchecked_into();
                let f = answer(|yes, no| e.file_with_callback_and_callback(yes, no)).await?;
                out.push(New { path, file: Some(f.unchecked_into()) });
                continue;
            }
            let reader = e.unchecked_into::<FileSystemDirectoryEntry>().create_reader();
            let mut inside = Vec::new();
            loop {
                // It gives them a hundred at a time.
                let part: Array = answer(|yes, no| drop(reader.read_entries_with_callback_and_callback(yes, no))).await?.unchecked_into();
                if part.length() == 0 {
                    break;
                }
                inside.extend(part.iter().map(|e| e.unchecked_into::<FileSystemEntry>()).map(|e| (format!("{path}/{}", e.name()), Ok(e))));
            }
            out.push(New { path, file: None });
            open.extend(inside.into_iter().rev());
        }
        Ok(out)
    })
}

/// Waits for something that calls back with what it has, or with what is wrong.
async fn answer(ask: impl FnOnce(&js_sys::Function, &js_sys::Function)) -> Result<JsValue> {
    let mut ask = Some(ask);
    let got = js_sys::Promise::new(&mut |yes, no| {
        if let Some(a) = ask.take() {
            a(&yes, &no);
        }
    });
    JsFuture::from(got).await.map_err(|e| anyhow!("the file could not be read: {}", said(&e)))
}

async fn ask(how: impl FnOnce(&HtmlInputElement)) -> Vec<File> {
    let input: HtmlInputElement = document().create_element("input").expect("an input").unchecked_into();
    input.set_type("file");
    how(&input);
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Rc::new(RefCell::new(Some(tx)));
    let done = Closure::<dyn Fn()>::new(move || {
        if let Some(t) = tx.take() {
            let _ = t.send(());
        }
    });
    let f = done.as_ref().unchecked_ref();
    let _ = input.add_event_listener_with_callback("change", f);
    let _ = input.add_event_listener_with_callback("cancel", f);
    input.click();
    let _ = rx.await;
    input.files().map(|l| list(&l)).unwrap_or_default()
}

pub fn list(l: &web_sys::FileList) -> Vec<File> {
    (0..l.length()).filter_map(|i| l.get(i)).collect()
}

pub async fn read_part(f: &Blob, from: u64, to: u64) -> Result<Vec<u8>> {
    let part = f.slice_with_f64_and_f64(from as f64, to as f64).map_err(|e| anyhow!(said(&e)))?;
    let b = JsFuture::from(part.array_buffer()).await.map_err(|e| anyhow!("the file could not be read: {}", said(&e)))?;
    Ok(Uint8Array::new(&b).to_vec())
}

pub async fn read(f: &File, most: u64) -> Result<Vec<u8>> {
    if f.size() as u64 > most {
        bail!("the file is too large");
    }
    read_part(f, 0, f.size() as u64).await
}

/// Where a file goes that is made here.
pub enum Out {
    /// Straight to a file that was chosen, of any size.
    Disk(Disk),
    /// The browser keeps it until it is whole, and then downloads it.
    Memory(String, Vec<Uint8Array>),
}

impl Out {
    /// None when nobody chose a place for it. Has to come straight after a
    /// click, or the browser does not show the question.
    pub async fn choose(name: &str) -> Result<Option<Out>> {
        let has = js_sys::Reflect::has(&js_sys::global(), &"showSaveFilePicker".into()).unwrap_or_default();
        if !has {
            return Ok(Some(Out::Memory(name.into(), Vec::new())));
        }
        let handle = match save_picker(&object(&[("suggestedName", name.into())])).await {
            Ok(h) => h.unchecked_into::<Handle>(),
            Err(e) => {
                let kind = js_sys::Reflect::get(&e, &"name".into()).ok().and_then(|n| n.as_string()).unwrap_or_default();
                // No, or the click was too long ago: then it is a download.
                return Ok((kind != "AbortError").then(|| Out::Memory(name.into(), Vec::new())));
            }
        };
        let disk = handle.writable().await.map_err(|e| anyhow!("the file could not be saved: {}", said(&e)))?;
        Ok(Some(Out::Disk(disk.unchecked_into())))
    }

    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let bytes = Uint8Array::from(bytes);
        match self {
            Out::Disk(d) => d.write(&bytes).await.map(drop).map_err(|e| anyhow!("the file could not be saved: {}", said(&e))),
            Out::Memory(_, all) => {
                all.push(bytes);
                Ok(())
            }
        }
    }

    pub async fn finish(self) -> Result<()> {
        match self {
            Out::Disk(d) => d.close().await.map(drop).map_err(|e| anyhow!("the file could not be saved: {}", said(&e))),
            Out::Memory(name, all) => download(&name, &all.iter().collect::<Array>()),
        }
    }

    /// Nothing is left of it.
    pub async fn stop(self) {
        if let Out::Disk(d) = self {
            let _ = d.abort().await;
        }
    }
}

pub fn blob(parts: &Array, kind: &str) -> Result<Blob> {
    let how = BlobPropertyBag::new();
    how.set_type(kind);
    Blob::new_with_u8_array_sequence_and_options(parts, &how).map_err(|e| anyhow!(said(&e)))
}

fn download(name: &str, parts: &Array) -> Result<()> {
    let url = Url::create_object_url_with_blob(&blob(parts, "application/octet-stream")?).map_err(|e| anyhow!(said(&e)))?;
    let a: HtmlAnchorElement = document().create_element("a").expect("a link").unchecked_into();
    a.set_href(&url);
    a.set_download(name);
    a.click();
    // The download has its own hold on it by then.
    gloo_timers::callback::Timeout::new(60_000, move || drop(Url::revoke_object_url(&url))).forget();
    Ok(())
}

/// Saves a small file as a download.
pub fn save(name: &str, bytes: &[u8]) -> Result<()> {
    download(name, &Array::of1(&Uint8Array::from(bytes)))
}

pub async fn copy(text: &str) -> Result<()> {
    let w = web_sys::window().ok_or_else(|| anyhow!("no page"))?;
    JsFuture::from(w.navigator().clipboard().write_text(text)).await.map(drop).map_err(|e| anyhow!("copying failed: {}", said(&e)))
}

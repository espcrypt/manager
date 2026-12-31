//! An open port, with what came in and was not read yet.

use crate::port::{Reader, SerialPort, object};
use crate::wait::{said, secs, sleep, within};
use anyhow::{Result, anyhow, bail};
use futures_channel::oneshot;
use js_sys::{Reflect, Uint8Array};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};

pub struct Cable {
    pub port: SerialPort,
    rx: RefCell<Vec<u8>>,
    bell: RefCell<Option<oneshot::Sender<()>>>,
    reader: RefCell<Option<Reader>>,
    listening: Cell<bool>,
    open: Cell<bool>,
    gone: Cell<bool>,
}

pub const GONE: &str = "the espvault was unplugged";

impl Cable {
    pub async fn open(port: &SerialPort, baud: u32) -> Result<Rc<Cable>> {
        let c = Rc::new(Cable {
            port: port.clone(),
            rx: RefCell::default(),
            bell: RefCell::default(),
            reader: RefCell::default(),
            listening: Cell::new(false),
            open: Cell::new(false),
            gone: Cell::new(false),
        });
        c.start(baud).await?;
        Ok(c)
    }

    async fn start(self: &Rc<Self>, baud: u32) -> Result<()> {
        // The usual buffer is 255 bytes, and what does not fit is lost.
        let how = object(&[("baudRate", baud.into()), ("bufferSize", 65536.into())]);
        if let Err(e) = JsFuture::from(self.port.open(&how)).await {
            let name = Reflect::get(&e, &"name".into()).ok().and_then(|n| n.as_string()).unwrap_or_default();
            if matches!(name.as_str(), "NetworkError" | "InvalidStateError") {
                bail!("another program or page uses this espvault now; close it there and try again");
            }
            bail!("the espvault could not be opened: {}", said(&e));
        }
        self.open.set(true);
        self.listening.set(true);
        spawn_local(self.clone().listen());
        Ok(())
    }

    async fn listen(self: Rc<Self>) {
        // After noise on the line there is a new stream; without one the port is gone.
        while self.open.get()
            && let Some(stream) = self.port.readable()
        {
            let Ok(reader) = stream.reader() else { break };
            *self.reader.borrow_mut() = Some(reader.clone());
            while let Ok(got) = JsFuture::from(reader.read()).await {
                if let Ok(bytes) = Reflect::get(&got, &"value".into()).unwrap_or_default().dyn_into::<Uint8Array>() {
                    self.rx.borrow_mut().extend(bytes.to_vec());
                    self.ring();
                }
                if Reflect::get(&got, &"done".into()).is_ok_and(|d| d.is_truthy()) {
                    break;
                }
            }
            reader.release();
            self.reader.take();
            sleep(5).await;
        }
        self.gone.set(self.open.get());
        self.listening.set(false);
        self.ring();
    }

    fn ring(&self) {
        if let Some(b) = self.bell.take() {
            let _ = b.send(());
        }
    }

    pub fn gone(&self) -> bool {
        self.gone.get() || !self.open.get()
    }

    /// What came in, or nothing when nothing comes for that long.
    pub async fn read(&self, limit: Duration) -> Result<Vec<u8>> {
        if self.rx.borrow().is_empty() {
            if self.gone() {
                bail!(GONE);
            }
            let (tx, rx) = oneshot::channel();
            *self.bell.borrow_mut() = Some(tx);
            let _ = within(limit, rx).await;
        }
        Ok(self.rx.take())
    }

    pub fn forget_input(&self) {
        self.rx.borrow_mut().clear();
    }

    pub async fn write(&self, bytes: &[u8], limit: Duration) -> Result<()> {
        let stream = self.port.writable().filter(|_| !self.gone()).ok_or_else(|| anyhow!(GONE))?;
        let w = stream.writer().map_err(|e| anyhow!("sending to the espvault failed: {}", said(&e)))?;
        let sent = within(limit, JsFuture::from(w.write(&Uint8Array::from(bytes)))).await;
        if sent.is_none() {
            let _ = within(secs(1), JsFuture::from(w.abort())).await;
        }
        w.release();
        match sent {
            Some(Ok(_)) => Ok(()),
            Some(Err(_)) if self.gone() || self.port.writable().is_none() => bail!(GONE),
            Some(Err(e)) => bail!("sending to the espvault failed: {}", said(&e)),
            None => bail!("the espvault does not take what is sent; unplug it and plug it in again"),
        }
    }

    pub async fn dtr(&self, on: bool) {
        self.signal("dataTerminalReady", on).await;
    }

    pub async fn rts(&self, on: bool) {
        self.signal("requestToSend", on).await;
    }

    async fn signal(&self, name: &str, on: bool) {
        let _ = within(secs(1), JsFuture::from(self.port.set_signals(&object(&[(name, JsValue::from(on))])))).await;
    }

    pub async fn set_baud(self: &Rc<Self>, baud: u32) -> Result<()> {
        self.close().await;
        self.start(baud).await
    }

    pub async fn close(&self) {
        if !self.open.replace(false) {
            return;
        }
        let reader = self.reader.borrow().clone();
        if let Some(r) = reader {
            let _ = within(secs(1), JsFuture::from(r.cancel())).await;
        }
        for _ in 0..50 {
            if !self.listening.get() {
                break;
            }
            sleep(10).await;
        }
        let _ = within(secs(2), JsFuture::from(self.port.close())).await;
        self.rx.borrow_mut().clear();
        self.ring();
    }
}

//! A connection to a port of a server, over a WebSocket.

use crate::shared::server::Record;
use crate::wait::{secs, sleep, within};
use anyhow::{Result, anyhow, bail};
use futures_channel::{mpsc, oneshot};
use futures_util::StreamExt;
use js_sys::{ArrayBuffer, Uint8Array};
use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use wasm_bindgen::prelude::*;
use web_sys::{BinaryType, CloseEvent, MessageEvent, WebSocket};

/// The proxy takes no larger messages.
const PIECE: usize = 128 << 10;
/// So much may wait in the browser before more goes there.
const WAITING: u32 = 2 << 20;

/// How this page gets to a server: through the proxy at url. When that runs on a
/// server itself, only who has one of known gets to that one.
#[derive(Clone, Default)]
pub struct Way {
    pub url: String,
    pub known: Vec<Record>,
}

impl Way {
    fn proof(&self, question: &str, to: &str) -> String {
        let all: Vec<_> = self.known.iter().map(|r| r.proof(&format!("espcrypt proxy|{question}|{to}"))).collect();
        format!("proof {}", all.join(" "))
    }
}

/// Why the proxy does not connect to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("this is no address of a server")]
    Address,
    #[error("the name of this server was not found")]
    Name,
    #[error("this server is in a home or company network, and this page cannot get there. Use the app, or the address that the server has on the internet")]
    Private,
    #[error("no SSH server answers there. Check the address and the port, and that the server is on")]
    Server,
    #[error("too much goes through the connection of this page now; try again in a few minutes")]
    Busy,
}

pub fn refused(e: &anyhow::Error) -> Option<Refused> {
    e.downcast_ref().copied()
}

/// What SSH talks to. Writing never waits: SSH reads nothing while it writes,
/// so with a server that does the same both would wait for each other. How much
/// is on its way is limited by SSH itself.
pub struct Pipe {
    from: mpsc::UnboundedReceiver<Vec<u8>>,
    to: mpsc::UnboundedSender<Vec<u8>>,
    now: Vec<u8>,
    at: usize,
}

/// Ends a connection, also when something still waits for it.
pub struct Cut(mpsc::UnboundedSender<Vec<u8>>);

impl Drop for Cut {
    fn drop(&mut self) {
        self.0.close_channel();
    }
}

type Slot<T> = Rc<RefCell<Option<T>>>;

fn slot<T>(v: T) -> Slot<T> {
    Rc::new(RefCell::new(Some(v)))
}

impl Pipe {
    pub fn cut(&self) -> Cut {
        Cut(self.to.clone())
    }

    pub async fn open(way: &Way, host: &str, port: u16) -> Result<Pipe> {
        let ws = WebSocket::new(&way.url).map_err(|_| anyhow!("this browser could not open the connection"))?;
        ws.set_binary_type(BinaryType::Arraybuffer);
        let (tell, answer) = oneshot::channel::<String>();
        let (tx, from) = mpsc::unbounded();
        let (tell, tx) = (slot(tell), slot(tx));
        let say = move |s: String| {
            if let Some(t) = tell.take() {
                let _ = t.send(s);
            }
        };
        let (hello, w) = (format!("{host} {port}"), ws.clone());
        let (way, to, back) = (way.clone(), hello.clone(), ws.clone());
        let opened = Closure::<dyn Fn()>::new(move || drop(w.send_with_str(&hello)));
        let (s, t) = (say.clone(), tx.clone());
        let heard = Closure::<dyn Fn(MessageEvent)>::new(move |e: MessageEvent| match e.data().dyn_into::<ArrayBuffer>() {
            Ok(b) => {
                if let Some(t) = &*t.borrow() {
                    let _ = t.unbounded_send(Uint8Array::new(&b).to_vec());
                }
            }
            Err(text) => match text.as_string().unwrap_or_default() {
                t if t.starts_with("prove ") => drop(back.send_with_str(&way.proof(&t[6..], &to))),
                t => s(t),
            },
        });
        let closed = Closure::<dyn Fn(CloseEvent)>::new(move |_| {
            say(String::new());
            tx.take();
        });
        ws.set_onopen(Some(opened.as_ref().unchecked_ref()));
        ws.set_onmessage(Some(heard.as_ref().unchecked_ref()));
        ws.set_onclose(Some(closed.as_ref().unchecked_ref()));

        let (to, mut out) = mpsc::unbounded::<Vec<u8>>();
        let w = ws.clone();
        wasm_bindgen_futures::spawn_local(async move {
            // These have to be there for as long as the connection.
            let _here = (opened, heard, closed);
            while let Some(b) = out.next().await {
                while w.buffered_amount() > WAITING && w.ready_state() == WebSocket::OPEN {
                    sleep(4).await;
                }
                if w.send_with_u8_array(&b).is_err() {
                    break;
                }
            }
            w.set_onopen(None);
            w.set_onmessage(None);
            w.set_onclose(None);
            let _ = w.close();
        });
        let pipe = Pipe { from, to, now: Vec::new(), at: 0 };
        let said = within(secs(25), answer).await.and_then(|r| r.ok()).unwrap_or_default();
        Err(match said.as_str() {
            "ok" => return Ok(pipe),
            "address" => Refused::Address,
            "name" => Refused::Name,
            "private" => Refused::Private,
            "server" => Refused::Server,
            "busy" => Refused::Busy,
            _ => bail!("the connection of this page to servers does not answer now; try again later"),
        }
        .into())
    }
}

impl AsyncRead for Pipe {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context, b: &mut ReadBuf) -> Poll<io::Result<()>> {
        while self.at == self.now.len() {
            match ready!(self.from.poll_next_unpin(cx)) {
                Some(next) => (self.now, self.at) = (next, 0),
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = b.remaining().min(self.now.len() - self.at);
        b.put_slice(&self.now[self.at..][..n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context, b: &[u8]) -> Poll<io::Result<usize>> {
        let b = &b[..b.len().min(PIECE)];
        let sent = self.to.unbounded_send(b.to_vec());
        Poll::Ready(sent.map(|()| b.len()).map_err(|_| io::ErrorKind::ConnectionAborted.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        self.to.close_channel();
        Poll::Ready(Ok(()))
    }
}

//! How much a live vault or machine disk moves over the network, and how long
//! the way to its server is.

use super::ssh::{Client, runtime};
use parking_lot::Mutex;
use serde::Serialize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// What something has moved since it was opened. Speeds follow from two of
/// these.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Traffic {
    pub kind: String,
    pub server: String,
    pub id: String,
    pub read: i64,
    pub written: i64,
    /// Round trip to the server; 0 is not known.
    pub ms: f64,
    pub up: bool,
    /// Unix milliseconds.
    pub at: i64,
}

#[derive(Default)]
pub struct Moved {
    pub read: AtomicI64,
    pub written: AtomicI64,
}

impl Moved {
    pub fn both(&self) -> (i64, i64) {
        (self.read.load(Relaxed), self.written.load(Relaxed))
    }
}

/// Counts what goes through it.
pub struct Counted<S>(pub S, pub Arc<Moved>);

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context, b: &mut ReadBuf) -> Poll<std::io::Result<()>> {
        let had = b.filled().len();
        ready!(Pin::new(&mut self.0).poll_read(cx, b))?;
        self.1.read.fetch_add((b.filled().len() - had) as i64, Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    /// In pieces, so that a big block does not count all at once.
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context, b: &[u8]) -> Poll<std::io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_write(cx, &b[..b.len().min(32 << 10)]))?;
        self.1.written.fetch_add(n as i64, Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

const PING_EVERY: Duration = Duration::from_secs(2);

/// Measures the round trip to a server, only while someone asks for it.
#[derive(Clone, Default)]
pub struct Pinger(Arc<Mutex<Ping>>);

#[derive(Default)]
struct Ping {
    last: Duration,
    sent: Option<Instant>,
    done: Option<Instant>,
    busy: bool,
}

/// The last round trip to a server; starts a new one when it is time. A server
/// that is slow to answer shows the time waited so far.
pub fn round_trip(client: &Arc<Client>) -> f64 {
    let mut p = client.ping.0.lock();
    if !p.busy && p.done.is_none_or(|d| d.elapsed() > PING_EVERY) {
        (p.busy, p.sent) = (true, Some(Instant::now()));
        let c = client.clone();
        runtime().spawn(async move {
            let ok = c.ping().await;
            let mut p = c.ping.0.lock();
            (p.busy, p.done) = (false, Some(Instant::now()));
            p.last = p.sent.filter(|_| ok).map(|s| s.elapsed()).unwrap_or_default();
        });
    }
    let wait = p.sent.filter(|_| p.busy).map(|s| s.elapsed()).unwrap_or_default();
    let d = if wait > Duration::from_secs(1) { p.last.max(wait) } else { p.last };
    d.as_micros() as f64 / 1000.
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

//! Answers the browser. The pages control vaults and passwords, so everything
//! needs three things: a cookie, a token that only the page of this address
//! has, and an address and origin that are ours. Both come from the key in the
//! link that the terminal shows; it is a new one at every start.

use crate::browser::{Browser, Refused};
use crate::certificate::host_name;
use crate::files::token;
use crate::http::{Reply, Request};
use crate::socket;
use crate::wire::Wire;
use anyhow::Result;
use parking_lot::Mutex;
use rustls::ServerConfig;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const SESSION: Duration = Duration::from_secs(7 * 86400);
/// Wrong keys a minute from one address.
const TRIES: usize = 10;
const CONNECTIONS: usize = 256;

#[derive(Clone)]
struct Session {
    token: String,
    until: Instant,
}

pub struct Server {
    pub key: String,
    pub at: SocketAddr,
    tls: Option<Arc<ServerConfig>>,
    browser: Arc<Browser>,
    host: String,
    /// By cookie.
    sessions: Mutex<HashMap<String, Session>>,
    tries: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    open: AtomicUsize,
}

fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// The files of the page itself, by name.
fn own(at: &str) -> Option<Reply> {
    let (kind, body): (_, &[u8]) = match at {
        "/" => ("text/html; charset=utf-8", include_bytes!("page/index.html")),
        "/web.js" => ("text/javascript; charset=utf-8", include_bytes!("page/web.js")),
        "/web.css" => ("text/css; charset=utf-8", include_bytes!("page/web.css")),
        "/login" => ("text/html; charset=utf-8", include_bytes!("page/login.html")),
        "/login.js" => ("text/javascript; charset=utf-8", include_bytes!("page/login.js")),
        "/login.css" => ("text/css; charset=utf-8", include_bytes!("page/login.css")),
        "/icon.svg" => ("image/svg+xml", include_bytes!("page/icon.svg")),
        _ => return None,
    };
    Some(Reply { kind, body: body.into(), ..Default::default() })
}

struct Counted<'a>(&'a AtomicUsize);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

impl Server {
    pub fn new(at: SocketAddr, tls: Option<Arc<ServerConfig>>, browser: Arc<Browser>) -> Arc<Server> {
        Arc::new(Server {
            key: token(),
            at,
            tls,
            browser,
            host: host_name(),
            sessions: Mutex::default(),
            tries: Mutex::default(),
            open: AtomicUsize::new(0),
        })
    }

    pub fn start(self: &Arc<Self>, l: TcpListener) {
        let me = self.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                if me.browser.hub.ended() {
                    return;
                }
                let Ok(c) = c else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                if me.open.fetch_add(1, SeqCst) >= CONNECTIONS {
                    me.open.fetch_sub(1, SeqCst);
                    continue;
                }
                let me = me.clone();
                std::thread::spawn(move || {
                    let _one = Counted(&me.open);
                    let _ = me.serve(c);
                });
            }
        });
    }

    fn serve(&self, c: TcpStream) -> Result<()> {
        let from = c.peer_addr()?.ip().to_canonical();
        let wire = Arc::new(Wire::new(c, self.tls.as_ref())?);
        let mut q = match Request::read(&wire) {
            Ok(q) => q,
            Err(e) => {
                wire.end();
                return Err(e);
            }
        };
        if q.path == "/socket" {
            return self.socket(&wire, q);
        }
        self.answer(&mut q, from)?;
        wire.done();
        Ok(())
    }

    /// Browsers send cookies to every port of a computer: one name for each.
    fn cookie_name(&self) -> String {
        format!("{}espcrypt-{}", if self.tls.is_some() { "__Host-" } else { "" }, self.at.port())
    }

    /// Whether the address in the browser is one of this computer. A page of
    /// somebody else can let its own name point here (DNS rebinding), but that
    /// name then is in the request.
    fn ours(&self, host: &str) -> bool {
        let name = match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or_default(),
            None => host.split(':').next().unwrap_or_default(),
        };
        let name = name.trim_end_matches('.').to_lowercase();
        let ip = name.parse::<IpAddr>().ok();
        if self.at.ip().is_loopback() {
            return name == "localhost" || ip.is_some_and(|i| i.is_loopback());
        }
        ip.is_some() || name == "localhost" || !self.host.is_empty() && (name == self.host || name == format!("{}.local", self.host))
    }

    fn session(&self, q: &Request) -> Option<Session> {
        let given = q.cookie(&self.cookie_name())?;
        let all = self.sessions.lock();
        all.iter().find(|(c, _)| same(c, given)).map(|(_, s)| s.clone()).filter(|s| Instant::now() < s.until)
    }

    /// Why this request may not come in.
    fn stranger(&self, q: &Request) -> Option<&'static str> {
        const OTHER: &str = "this request comes from another site";
        let host = q.header("host");
        if !self.ours(host) {
            return Some("this address is not allowed; use the one that espcrypt shows");
        }
        let origin = q.header("origin");
        let get = q.method == "GET";
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        if !origin.is_empty() && origin != format!("{scheme}://{host}") || origin.is_empty() && !get {
            return Some(OTHER);
        }
        // Following a link to the start page is fine; it shows nothing yet.
        let link = get && q.header("sec-fetch-mode") == "navigate" && q.header("sec-fetch-dest") == "document";
        (matches!(q.header("sec-fetch-site"), "cross-site" | "same-site") && !link).then_some(OTHER)
    }

    fn answer(&self, q: &mut Request, from: IpAddr) -> Result<()> {
        if let Some(why) = self.stranger(q) {
            return Ok(q.deny(403, why)?);
        }
        let (path, get) = (q.path.clone(), q.method == "GET");
        if path == "/login" && q.method == "POST" {
            return self.login(q, from);
        }
        if let (true, "/login" | "/login.js" | "/login.css" | "/icon.svg") = (get, &*path) {
            return self.file(q, &path);
        }
        let Some(session) = self.session(q) else {
            return if get && path == "/" { self.file(q, "/login") } else { Ok(q.deny(401, "sign in first")?) };
        };
        let Some(what) = path.strip_prefix("/api/") else {
            return if get { self.file(q, &path) } else { Ok(q.deny(405, "not allowed")?) };
        };
        if !same(q.header("x-espcrypt"), &session.token) {
            return Ok(q.deny(401, "sign in first")?);
        }
        match (what, get) {
            ("download", true) => self.download(q),
            ("folder", true) => {
                let r = self.browser.folder(&q.ask("dialog"), &q.ask("path"));
                self.result(q, r)
            }
            ("answer", false) => {
                self.browser.hub.use_now();
                let Ok(raw) = q.body(1 << 20) else { return Ok(q.deny(400, "invalid request")?) };
                let r = self.browser.answer(&raw).map(|()| json!({}));
                self.result(q, r)
            }
            ("upload", false) => {
                let r = self.browser.files.clone().upload(&q.ask("name"), q);
                self.result(q, r.map(|p| json!({ "path": p })).map_err(|e| (500, format!("{e:#}"))))
            }
            _ => Ok(q.deny(404, "not found")?),
        }
    }

    fn file(&self, q: &Request, at: &str) -> Result<()> {
        Ok(match own(at) {
            Some(r) => q.answer(r)?,
            None => q.deny(404, "not found")?,
        })
    }

    fn result(&self, q: &Request, r: Result<Value, Refused>) -> Result<()> {
        Ok(match r {
            Ok(v) => q.answer(Reply::json(&v))?,
            Err((status, text)) => q.deny(status, &text)?,
        })
    }

    fn login(&self, q: &mut Request, from: IpAddr) -> Result<()> {
        // Somebody has a whole network of these.
        let from = match from {
            IpAddr::V6(v) if !v.is_loopback() => IpAddr::V6((u128::from(v) >> 64 << 64).into()),
            v4 => v4,
        };
        let many = {
            let mut t = self.tries.lock();
            t.retain(|_, l| {
                l.retain(|t| t.elapsed() < Duration::from_secs(60));
                !l.is_empty()
            });
            // Counted before it is looked at: many at once are no way around it.
            let l = t.entry(from).or_default();
            let many = l.len() >= TRIES;
            if !many {
                l.push(Instant::now());
            }
            many
        };
        if many {
            let body = b"too many wrong keys; wait a minute\n".to_vec();
            return Ok(q.answer(Reply { status: 429, kind: "text/plain; charset=utf-8", extra: vec![("Retry-After", "60".into())], body })?);
        }
        let given = q.body(4096).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        if !given.as_ref().and_then(|v| v["key"].as_str()).is_some_and(|k| same(k, &self.key)) {
            return Ok(q.deny(403, "this key is not right; every start of espcrypt --web has a new one")?);
        }
        if let Some(l) = self.tries.lock().get_mut(&from) {
            l.pop();
        }
        let (cookie, session) = (token(), Session { token: token(), until: Instant::now() + SESSION });
        let mut r = Reply::json(&json!({ "token": session.token }));
        let secure = if self.tls.is_some() { "; Secure" } else { "" };
        r.extra.push(("Set-Cookie", format!("{}={cookie}; Path=/; HttpOnly; SameSite=Strict{secure}", self.cookie_name())));
        {
            let mut all = self.sessions.lock();
            all.retain(|_, s| Instant::now() < s.until);
            all.insert(cookie, session);
        }
        self.browser.hub.use_now();
        Ok(q.answer(r)?)
    }

    fn download(&self, q: &Request) -> Result<()> {
        let files = &self.browser.files;
        let Some(p) = files.take(&q.ask("id")) else { return Ok(q.deny(404, "not found")?) };
        let send = || -> Result<()> {
            let mut f = std::fs::File::open(&p)?;
            let mut left = f.metadata()?.len();
            q.wire.write(&Reply { kind: "application/octet-stream", ..Default::default() }.head(left))?;
            let mut part = vec![0; 64 << 10];
            while left > 0 {
                let most = part.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                let n = f.read(&mut part[..most])?;
                if n == 0 {
                    anyhow::bail!("the file became shorter");
                }
                q.wire.write(&part[..n])?;
                left -= n as u64;
            }
            Ok(())
        };
        let r = send();
        files.taken(&p);
        r
    }

    /// The connection over which the pages go. A browser lets a page give no
    /// header with it, so the token is in the names of the protocols.
    fn socket(&self, wire: &Arc<Wire>, mut q: Request) -> Result<()> {
        let given = q.header("sec-websocket-protocol").split(',').map(str::trim).nth(1).unwrap_or_default();
        let session = self.session(&q).filter(|s| same(&s.token, given));
        let why = match (self.stranger(&q), &session) {
            (Some(why), _) => Some((403, why)),
            // Every browser says where such a connection comes from.
            _ if q.header("origin").is_empty() => Some((403, "this request comes from another site")),
            (_, None) => Some((401, "sign in first")),
            _ => None,
        };
        if let Some((status, why)) = why {
            q.deny(status, why)?;
            wire.done();
            return Ok(());
        }
        let Some(session) = session else { return Ok(()) };
        let (head, packed) = socket::accept(&q, "espcrypt")?;
        let early = q.early();
        wire.write(&head)?;
        // It answers our pings.
        wire.patience(Duration::from_secs(60));
        let (to, from) = socket::open(wire.clone(), packed, early);
        self.browser.hub.page(to, from, self.browser.open(), session.until);
        Ok(())
    }
}

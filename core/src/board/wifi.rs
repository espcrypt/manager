//! Finding boards on the network and connecting to them.

use super::*;
use crate::errors::is;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};

pub const WIFI_PORT: u16 = 7531;
/// A board that starts again does not end its connection, and whoever only
/// waits for its answer would never hear of it. So the system asks after some
/// silence, and then again and again; a board that is there answers that also
/// while it is busy.
const SILENT: Duration = secs(5);
const ASK_EVERY: Duration = secs(2);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WifiBoard {
    pub name: String,
    pub id: String,
    pub chip: String,
    pub port: u16,
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub host: String,
}

fn broadcasts() -> Vec<IpAddr> {
    let mut out = vec![IpAddr::V4(Ipv4Addr::BROADCAST)];
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(a) = &i.addr
            && !i.is_loopback()
        {
            let b = Ipv4Addr::from(u32::from(a.ip) | !u32::from(a.netmask));
            if b != a.ip {
                out.push(b.into());
            }
        }
    }
    out
}

/// Finds the boards on the local network two ways at once: the UDP broadcast
/// every firmware answers, and mDNS, which also gets through networks that
/// drop broadcasts.
pub fn discover(timeout: Duration) -> Vec<WifiBoard> {
    search(timeout, |_| {})
}

pub fn search(timeout: Duration, mut found: impl FnMut(&WifiBoard)) -> Vec<WifiBoard> {
    let mdns = std::thread::spawn(move || browse_mdns(timeout));
    let mut boards = ask(&broadcasts(), timeout, 0, &mut found).unwrap_or_default();
    for b in mdns.join().unwrap_or_default() {
        if let Some(known) = boards.iter_mut().find(|k| k.id == b.id) {
            if known.host.is_empty() {
                known.host = b.host;
            }
            continue;
        }
        found(&b);
        boards.push(b);
    }
    boards
}

fn bare(host: &str) -> String {
    host.trim_end_matches('.').to_lowercase()
}

/// Asks one address (IPv4 or a name such as name.local) which espvault
/// answers there.
pub fn probe(host: &str, timeout: Duration) -> Result<WifiBoard> {
    let mut at = host.to_string();
    if host.parse::<IpAddr>().is_err()
        && bare(host).ends_with(".local")
        && let Ok(ip) = resolve_mdns(host, timeout)
    {
        at = ip;
    }
    let addr = (at.as_str(), WIFI_PORT)
        .to_socket_addrs()
        .map_err(|e| anyhow!("cannot find {at}: {e}"))?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| anyhow!("cannot find {at}"))?;
    ask(&[addr.ip()], timeout, 1, &mut |_| {})?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no espvault answers at {at} (is Wi-Fi on for the board?)"))
}

/// Gathers UDP packets until the time is over or done says so; asks a second
/// time when it stays quiet, because Wi-Fi drops packets now and then.
fn gather(sock: &UdpSocket, timeout: Duration, send: impl Fn(), mut got: impl FnMut(&[u8], SocketAddr) -> bool) {
    send();
    let began = Instant::now();
    let mut again = Some(began + timeout / 3);
    let mut buf = [0u8; 2048];
    while began.elapsed() < timeout {
        let until = again.unwrap_or(began + timeout);
        let wait = until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let _ = sock.set_read_timeout(Some(wait));
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if got(&buf[..n], from) {
                    return;
                }
            }
            // Windows also reports here that nobody listened at an address.
            Err(_) if again.is_none() && began.elapsed() >= timeout => return,
            Err(e) if !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => sleep_ms(5),
            Err(_) => {}
        }
        if again.is_some_and(|t| Instant::now() >= t) {
            again = None;
            send();
        }
    }
}

fn ask(to: &[IpAddr], timeout: Duration, enough: usize, found: &mut dyn FnMut(&WifiBoard)) -> Result<Vec<WifiBoard>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let _ = sock.set_broadcast(true);
    let send = || {
        for ip in to {
            for q in [b"ESPCRYPT?\n", b"ESPVAULT?\n"] {
                let _ = sock.send_to(q, (*ip, WIFI_PORT));
            }
        }
    };
    let mut out: Vec<WifiBoard> = Vec::new();
    gather(&sock, timeout, send, |b, from| {
        let Ok(mut board) = crate::util::from_json::<WifiBoard>(b) else { return false };
        if board.id.is_empty() {
            return false;
        }
        board.ip = from.ip().to_string();
        if board.port == 0 {
            board.port = WIFI_PORT;
        }
        match out.iter_mut().find(|k| k.id == board.id) {
            Some(known) => *known = board,
            None => {
                found(&board);
                out.push(board);
            }
        }
        enough > 0 && out.len() >= enough
    });
    Ok(out)
}

// Boards on Wi-Fi answer mDNS as espcrypt-<id>.local and list themselves under
// _espcrypt._tcp.local. These queries come from an ordinary UDP port, so the
// boards answer straight back to it: no port 5353 needed here, and it works
// where the system has no mDNS resolver.
const SERVICE: &str = "_espcrypt._tcp.local";

enum Record {
    A(Ipv4Addr),
    Ptr(String),
    Srv(String, u16),
    Txt(HashMap<String, String>),
}

fn dns_query(name: &str, kind: u16) -> Vec<u8> {
    let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for part in name.split('.') {
        q.push(part.len() as u8);
        q.extend_from_slice(part.as_bytes());
    }
    q.extend([0, (kind >> 8) as u8, kind as u8, 0, 1]);
    q
}

fn dns_name(b: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut parts, mut end) = (Vec::new(), None);
    for _ in 0..64 {
        let n = usize::from(*b.get(at)?);
        if n & 0xc0 == 0xc0 {
            end = end.or(Some(at + 2));
            at = (n & 0x3f) << 8 | usize::from(*b.get(at + 1)?);
        } else if n == 0 {
            return Some((parts.join(".").to_lowercase(), end.unwrap_or(at + 1)));
        } else {
            parts.push(String::from_utf8_lossy(b.get(at + 1..at + 1 + n)?).into_owned());
            at += 1 + n;
        }
    }
    None
}

fn dns_records(b: &[u8]) -> Option<Vec<(String, Record)>> {
    let u16_at = |at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    if b.get(2)? & 0x80 == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..u16_at(4)? {
        at = dns_name(b, at)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..u32::from(u16_at(6)?) + u32::from(u16_at(8)?) + u32::from(u16_at(10)?) {
        let (owner, next) = dns_name(b, at)?;
        let (kind, len) = (u16_at(next)?, usize::from(u16_at(next + 8)?));
        let start = next + 10;
        let data = b.get(start..start + len)?;
        at = start + len;
        out.push((
            owner,
            match kind {
                1 => Record::A(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
                12 => Record::Ptr(dns_name(b, start)?.0),
                33 => Record::Srv(dns_name(b, start + 6)?.0, u16_at(start + 4)?),
                16 => {
                    let (mut kv, mut rest) = (HashMap::new(), data);
                    while let Some((n, more)) = rest.split_first() {
                        let part = more.get(..usize::from(*n))?;
                        if let Some((k, v)) = String::from_utf8_lossy(part).split_once('=') {
                            kv.insert(k.into(), v.into());
                        }
                        rest = &more[usize::from(*n)..];
                    }
                    Record::Txt(kv)
                }
                _ => continue,
            },
        ));
    }
    Some(out)
}

fn mdns(name: &str, kind: u16, timeout: Duration, mut got: impl FnMut(Vec<(String, Record)>) -> bool) -> Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let q = dns_query(name, kind);
    let send = || {
        let _ = sock.send_to(&q, "224.0.0.251:5353");
    };
    gather(&sock, timeout, send, |b, _| dns_records(b).is_some_and(&mut got));
    Ok(())
}

fn browse_mdns(timeout: Duration) -> Vec<WifiBoard> {
    let (mut addrs, mut srvs, mut txts) = (HashMap::new(), HashMap::new(), HashMap::new());
    let mut names: Vec<String> = Vec::new();
    let _ = mdns(SERVICE, 12, timeout, |records| {
        for (owner, r) in records {
            match r {
                Record::A(ip) => drop(addrs.insert(owner, ip)),
                Record::Srv(target, port) => drop(srvs.insert(owner, (target, port))),
                Record::Txt(kv) => drop(txts.insert(owner, kv)),
                Record::Ptr(name) if owner == SERVICE && !names.contains(&name) => names.push(name),
                Record::Ptr(_) => {}
            }
        }
        false
    });
    let mut out = Vec::new();
    for name in names {
        let Some((target, port)) = srvs.get(&name) else { continue };
        let Some(ip) = addrs.get(target) else { continue };
        let mut kv: HashMap<String, String> = txts.remove(&name).unwrap_or_default();
        let id = kv.remove("id").filter(|i| !i.is_empty()).unwrap_or_else(|| {
            name.strip_suffix(&format!(".{SERVICE}")).unwrap_or(&name).to_uppercase()
        });
        out.push(WifiBoard {
            name: kv.remove("name").unwrap_or_default(),
            chip: kv.remove("chip").unwrap_or_default(),
            id,
            port: *port,
            ip: ip.to_string(),
            host: target.clone(),
        });
    }
    out
}

/// Looks up name.local by asking the network directly.
pub fn resolve_mdns(host: &str, timeout: Duration) -> Result<String> {
    let name = bare(host);
    let mut ip = None;
    mdns(&name, 1, timeout, |records| {
        ip = records.into_iter().find_map(|(owner, r)| match r {
            Record::A(a) if owner == name => Some(a),
            _ => None,
        });
        ip.is_some()
    })?;
    ip.map(|a| a.to_string()).ok_or_else(|| anyhow!("no answer for {host}"))
}

/// The mDNS name a board answers to on Wi-Fi.
pub fn host_name(device_id: &str) -> String {
    format!("espcrypt-{}.local", device_id.to_lowercase())
}

pub(super) struct Tcp {
    r: BufReader<TcpStream>,
}

impl Tcp {
    pub fn new(c: TcpStream) -> Tcp {
        let _ = c.set_nodelay(true);
        Tcp { r: BufReader::with_capacity(64 * 1024, c) }
    }
}

impl LineConn for Tcp {
    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let s = self.r.get_mut();
        s.set_write_timeout(Some(secs(15)))?;
        s.write_all(&[line, b"\n"].concat())?;
        Ok(())
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let end = Instant::now() + timeout;
        let mut line = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bail!("timeout");
            }
            self.r.get_ref().set_read_timeout(Some(left))?;
            let b = self.r.fill_buf()?;
            if b.is_empty() {
                bail!("EOF");
            }
            let at = b.iter().position(|c| *c == b'\n');
            let n = at.map_or(b.len(), |a| a + 1);
            line.extend_from_slice(&b[..n]);
            self.r.consume(n);
            if line.len() > MAX_RESPONSE {
                bail!("espcrypt response is too large");
            }
            if at.is_some() {
                return Ok(line.trim_ascii_end().to_vec());
            }
        }
    }

    fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        let s = self.r.get_ref().try_clone().ok();
        Box::new(move || {
            if let Some(s) = &s {
                let _ = crate::util::end_now(s);
            }
        })
    }
}

pub struct WifiDialer {
    pub pairing: Pairing,
    host: Mutex<String>,
}

impl WifiDialer {
    pub fn new(pairing: Pairing, host: impl Into<String>) -> WifiDialer {
        WifiDialer { pairing, host: Mutex::new(host.into()) }
    }

    fn connect(&self, host: &str) -> Result<Session> {
        let addr = (host, WIFI_PORT).to_socket_addrs()?.next().ok_or_else(|| anyhow!("cannot find {host}"))?;
        let c = TcpStream::connect_timeout(&addr, secs(4))?;
        let alive = socket2::TcpKeepalive::new().with_time(SILENT).with_interval(ASK_EVERY);
        let _ = socket2::SockRef::from(&c).set_tcp_keepalive(&alive);
        Session::handshake(Box::new(Tcp::new(c)), &self.pairing, secs(10))
    }
}

impl Dialer for WifiDialer {
    fn transport(&self) -> &'static str {
        "wifi"
    }

    fn address(&self) -> String {
        self.host.lock().clone()
    }

    fn dial(&self) -> Result<Session> {
        let host = self.address();
        let mut failed = None;
        if !host.is_empty() {
            match self.connect(&host) {
                Ok(s) => return Ok(s),
                Err(e) if is(&e, Known::BadHandshake) || is(&e, Known::UnknownClient) => return Err(e),
                Err(e) => failed = Some(e),
            }
        }
        let Some(b) = discover(Duration::from_millis(1500)).into_iter().find(|b| b.id == self.pairing.device_id) else {
            bail!("{} is not on this network", self.pairing.name);
        };
        if b.ip == host
            && let Some(e) = failed
        {
            return Err(e);
        }
        let s = self.connect(&b.ip)?;
        *self.host.lock() = b.ip;
        Ok(s)
    }
}

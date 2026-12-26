//! Web addresses and links such as otpauth://.

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Link {
    pub scheme: String,
    /// Without a user or a port.
    pub host: String,
    pub path: String,
    pub query: Vec<(String, String)>,
}

pub fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Writes text so that it fits in a link.
pub fn escape(s: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
    s.bytes().map(|b| if plain(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

impl Link {
    pub fn parse(s: &str) -> Option<Link> {
        let (scheme, rest) = s.split_once("://")?;
        if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) {
            return None;
        }
        let rest = rest.split('#').next().unwrap_or(rest);
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let host = host.rsplit('@').next().unwrap_or(host);
        let host = match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(v6),
            None => host.split(':').next().unwrap_or(host),
        };
        let plus = |s: &str| unescape(&s.replace('+', " "));
        let pair = |p: &str| p.split_once('=').map_or((plus(p), String::new()), |(k, v)| (plus(k), plus(v)));
        Some(Link {
            scheme: scheme.to_lowercase(),
            host: unescape(host).to_lowercase(),
            path: unescape(path),
            query: query.split('&').filter(|p| !p.is_empty()).map(pair).collect(),
        })
    }

    pub fn get(&self, name: &str) -> &str {
        self.query.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v)
    }
}

//! Which account belongs to which website.

use crate::api;
use espcrypt_shared::passkey::Credential;
use std::cell::RefCell;
use std::collections::HashMap;

const SECOND_LEVEL: [&str; 15] = ["co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "gouv", "mil", "sch", "nom"];

/// Under these names everybody can have a site: a login for one is not for its
/// neighbours.
const SHARED: &str = "github.io gitlab.io codeberg.page sourceforge.io readthedocs.io vercel.app netlify.app pages.dev workers.dev \
web.app firebaseapp.com appspot.com run.app herokuapp.com onrender.com fly.dev up.railway.app deno.dev glitch.me repl.co replit.app surge.sh \
streamlit.app hf.space lovable.app bubbleapps.io webflow.io framer.app framer.website notion.site blogspot.com wordpress.com \
weebly.com wixsite.com tumblr.com myshopify.com neocities.org altervista.org azurewebsites.net azurestaticapps.net cloudapp.net \
cloudfront.net amazonaws.com ngrok.io ngrok.app ngrok-free.app ngrok-free.dev trycloudflare.com loca.lt ts.net duckdns.org ddns.net \
dyndns.org hopto.org zapto.org sytes.net no-ip.org myfritz.net synology.me myqnapcloud.com quickconnect.to uk.com us.com eu.com \
de.com co.com me.uk ltd.uk plc.uk id.au asn.au lg.jp ad.jp ed.jp gr.jp";

thread_local! { static HOSTS: RefCell<HashMap<String, String>> = RefCell::default() }

/// The name of a site, without www. Empty when it is none.
pub fn host_of(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Some(known) = HOSTS.with_borrow(|h| h.get(raw).cloned()) {
        return known;
    }
    let host = address(raw).map(|u| u.hostname().to_lowercase()).unwrap_or_default();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let host = host.strip_suffix('.').unwrap_or(host).to_string();
    HOSTS.with_borrow_mut(|h| {
        if h.len() > 4000 {
            h.clear();
        }
        h.insert(raw.into(), host.clone());
    });
    host
}

/// The address that somebody typed, maybe without https.
pub fn address(raw: &str) -> Option<web_sys::Url> {
    let raw = raw.trim();
    if raw.contains("://") { api::parsed(raw) } else { api::parsed(&format!("https://{raw}")) }
}

fn is_number(host: &str) -> bool {
    host.contains(':') || host.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The part of a name that somebody registered.
pub fn registrable(host: &str) -> String {
    let parts: Vec<&str> = host.split('.').collect();
    let n = parts.len();
    if is_number(host) || n <= 2 {
        return host.into();
    }
    let last = |k: usize| parts[n - k..].join(".");
    if let Some(k) = (2..=3).find(|k| *k < n && SHARED.split(' ').any(|s| s == last(*k))) {
        return last(k + 1);
    }
    last(if parts[n - 1].len() == 2 && SECOND_LEVEL.contains(&parts[n - 2]) { 3 } else { 2 })
}

/// The site of the page at this address.
pub fn site(url: &str) -> String {
    registrable(&host_of(url))
}

fn starts(text: &str, with: &str) -> bool {
    text.get(..with.len()).is_some_and(|t| t.eq_ignore_ascii_case(with))
}

pub fn is_web(url: &str) -> bool {
    starts(url, "http://") || starts(url, "https://")
}

/// How well an account fits a page: 3 the same host, 2 the same site, 0 not. A
/// login that was saved for https is not for the page without it: anybody on
/// the network can answer for that one.
pub fn score(urls: &[String], page: &str) -> u8 {
    let host = host_of(page);
    if host.is_empty() {
        return 0;
    }
    let plain = starts(page, "http:");
    let mut best = 0;
    for u in urls {
        let h = host_of(u);
        if h.is_empty() || (plain && starts(u.trim_start(), "https:")) {
            continue;
        }
        if h == host {
            return 3;
        }
        if registrable(&h) == registrable(&host) {
            best = 2;
        }
    }
    best
}

pub fn same(urls: &[String], page: &str) -> bool {
    score(urls, page) > 0
}

/// Those of a page, the best first.
pub fn matches<'a>(all: &'a [crate::state::View], page: &str) -> Vec<&'a crate::state::View> {
    let mut out: Vec<_> = all.iter().map(|a| (score(&a.urls, page), a)).filter(|(s, _)| *s > 0).collect();
    out.sort_by_cached_key(|(s, a)| (std::cmp::Reverse(*s), a.title.to_lowercase()));
    out.into_iter().map(|(_, a)| a).collect()
}

pub fn passkey_matches<'a>(keys: &'a [Credential], page: &str) -> Vec<&'a Credential> {
    let host = host_of(page);
    let fits = |c: &&Credential| {
        let rp = c.rp_id.to_lowercase();
        let rp = rp.strip_prefix("www.").unwrap_or(&rp);
        !rp.is_empty() && (host == rp || host.ends_with(&format!(".{rp}")) || rp.ends_with(&format!(".{host}")))
    };
    if host.is_empty() { Vec::new() } else { keys.iter().filter(fits).collect() }
}

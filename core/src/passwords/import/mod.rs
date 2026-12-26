//! Reading the exports of other password managers.

mod json;
mod table;
mod xml;

use super::*;
use crate::link::Link;
use crate::{slots, zip};
use std::collections::HashMap;

/// What was found in a file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Found {
    /// The program it is from.
    pub format: String,
    pub accounts: Vec<Account>,
    pub skipped: Vec<String>,
}

impl Found {
    fn new(format: &str) -> Found {
        Found { format: format.into(), ..Default::default() }
    }

    fn skip(&mut self, n: usize, what: &str) {
        if n > 0 {
            self.skipped.push(format!("{n} item{} that are not logins{what}", if n == 1 { "" } else { "s" }));
        }
    }
}

pub fn parse(data: &[u8]) -> Result<Found> {
    let text = slots::decode_text(data);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("this file is empty");
    }
    let found = if data.starts_with(b"PK\x03\x04") {
        archive(data)
    } else if trimmed.starts_with(['{', '[']) {
        json::parse(trimmed)
    } else if trimmed.starts_with('<') {
        xml::parse(trimmed)
    } else {
        table::parse(&text)
    };
    let mut out = match found {
        Ok(f) if !f.accounts.is_empty() => f,
        other => match (links(&text), other) {
            (Some(l), _) => l,
            (None, Err(e)) => return Err(e),
            (None, Ok(f)) => match f.skipped.first() {
                Some(why) => bail!("no logins were found in this {} file ({why})", f.format),
                None => bail!("no logins or one-time codes were found in this file"),
            },
        },
    };
    out.accounts = combine(out.accounts);
    for (i, a) in out.accounts.iter_mut().enumerate() {
        (a.id, a.updated) = (i as i64 + 1, 0);
    }
    Ok(out)
}

fn archive(data: &[u8]) -> Result<Found> {
    let mut files = zip::entries(data)?;
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out: Option<Found> = None;
    for f in files {
        let name = f.name.to_lowercase();
        let export = [".json", ".csv", ".data", ".xml"].iter().any(|e| name.ends_with(e)) && !name.contains("__macosx");
        if !export || f.size > 64 << 20 {
            continue;
        }
        let Some(more) = f.read().ok().and_then(|b| parse(&b).ok()) else { continue };
        match &mut out {
            None => out = Some(more),
            Some(o) => {
                o.accounts.extend(more.accounts);
                o.skipped.extend(more.skipped);
            }
        }
    }
    match out {
        Some(o) => Ok(o),
        None => bail!("no logins were found in this archive"),
    }
}

/// The site of an address, without www.
pub fn host(raw: &str) -> String {
    let raw = raw.trim();
    let whole = if raw.contains("://") { raw.to_string() } else { format!("https://{raw}") };
    let h = Link::parse(&whole).map(|l| l.host).unwrap_or_default();
    h.strip_prefix("www.").map(str::to_string).unwrap_or(h)
}

/// Joins what a file says about one account in two places.
fn combine(list: Vec<Account>) -> Vec<Account> {
    let mut out: Vec<Account> = Vec::new();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for mut a in list {
        if a.title.is_empty() {
            let site = a.urls.iter().map(|u| host(u)).find(|h| !h.is_empty());
            a.title = site.unwrap_or_else(|| a.login().into());
        }
        let key = (a.title.to_lowercase(), a.login().to_lowercase());
        let known = seen.get(&key).copied();
        if a.password.is_empty() && a.totp.is_some() {
            let empty = |x: &Account| x.totp.is_none();
            let place = known.filter(|i| empty(&out[*i])).or_else(|| out.iter().position(|x| empty(x) && same(&x.title, &a.title)));
            if let Some(i) = place {
                out[i].totp = a.totp;
                continue;
            }
        }
        if let Some(i) = known.filter(|i| out[*i].password == a.password) {
            out[i].totp = out[i].totp.take().or(a.totp);
            continue;
        }
        seen.insert(key, out.len());
        out.push(a);
    }
    out
}

/// A text that only has otpauth links.
fn links(text: &str) -> Option<Found> {
    let (items, skipped) = slots::parse_import(text.as_bytes()).ok()?;
    let account = |it: slots::ImportItem| {
        let mut a = Account { totp: Some(Totp { secret: it.secret, algorithm: it.algorithm, digits: it.digits, period: it.period }), ..Default::default() };
        match it.label.trim().split_once(':').filter(|(t, _)| !t.is_empty()) {
            Some((title, user)) => {
                a.title = title.trim().into();
                named(&mut a, user.trim());
            }
            None => a.title = it.label.trim().into(),
        }
        a
    };
    Some(Found { format: "One-time code links".into(), accounts: items.into_iter().map(account).collect(), skipped })
}

/// A login with an @ in it is an e-mail address.
fn named(a: &mut Account, user: &str) {
    *(if user.contains('@') { &mut a.email } else { &mut a.username }) = user.into();
}

/// A code from a link or a secret, with the title and login the link gives.
fn totp(value: &str) -> Option<(Totp, String, String)> {
    let value = value.trim();
    if value.to_lowercase().starts_with("otpauth://") {
        let l = Link::parse(&value.replace(' ', "%20"))?;
        if l.host != "totp" || l.get("secret").is_empty() {
            return None;
        }
        let or = |name: &str, usual: i64| l.get(name).trim().parse().unwrap_or(usual);
        let t = Totp { secret: l.get("secret").into(), algorithm: l.get("algorithm").to_uppercase(), digits: or("digits", 6), period: or("period", 30) };
        let label = l.path.trim_start_matches('/');
        let (site, user) = label.split_once(':').unwrap_or(("", label));
        return Some((t, first(l.get("issuer"), site.trim()).into(), user.trim().into()));
    }
    let letters = value.trim_end_matches('=');
    let base32 = letters.len() >= 8 && letters.chars().all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c) || c == ' ');
    base32.then(|| (Totp { secret: value.into(), algorithm: "SHA1".into(), digits: 6, period: 30 }, String::new(), String::new()))
}

/// The key of a 2FA code, as it is typed or as an otpauth link.
pub fn only_totp(value: &str) -> Option<Totp> {
    totp(value).map(|(t, ..)| t)
}

//! Finds otpauth links in any text: JSON, CSV (iCloud Keychain, 1Password,
//! Bitwarden, Aegis, 2FAS), HTML or a plain list.

use super::*;
use crate::csv;
use crate::link::Link;
use crate::util::cut;
use regex_lite::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportItem {
    pub label: String,
    pub secret: String,
    pub algorithm: String,
    pub digits: i64,
    pub period: i64,
}

// The label may contain spaces (some exports do not escape it), the rest not.
static URI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)otpauth://[a-z]+/[^?\r\n"<>]*\?[^\s"'<>]*"#).expect("a good pattern"));

/// Text in UTF-8 or UTF-16, without its mark.
pub fn decode_text(b: &[u8]) -> String {
    let units = |f: fn([u8; 2]) -> u16| b[2..].chunks_exact(2).map(|c| f([c[0], c[1]])).collect::<Vec<u16>>();
    match b {
        [0xff, 0xfe, ..] => String::from_utf16_lossy(&units(u16::from_le_bytes)),
        [0xfe, 0xff, ..] => String::from_utf16_lossy(&units(u16::from_be_bytes)),
        _ => String::from_utf8_lossy(b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b)).into_owned(),
    }
}

/// Every code in an export, and why the others cannot be used. CSV rows are
/// read field by field, so a link keeps its whole label and the title of the row
/// can name links without one.
pub fn parse_import(data: &[u8]) -> Result<(Vec<ImportItem>, Vec<String>)> {
    let mut text = decode_text(data);
    for (from, to) in [(r"\/", "/"), (r"\u0026", "&"), (r"\u003d", "="), (r"\u003D", "="), ("&amp;", "&")] {
        text = text.replace(from, to);
    }
    let mut links = from_rows(&text);
    if links.is_empty() {
        links = URI.find_iter(&text).map(|m| (m.as_str().to_string(), String::new())).collect();
    }
    let (mut items, mut skipped, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    for (uri, name) in links {
        let uri = uri.trim().trim_end_matches(['.', ',', ';', ')', ']', '}']);
        let one = parse_link(uri, &name);
        let key = one.as_ref().map_or_else(|_| uri.to_string(), |i| i.secret.clone());
        if seen.insert(key) {
            match one {
                Ok(i) => items.push(i),
                Err(why) => skipped.push(why),
            }
        }
    }
    if items.is_empty() {
        if !skipped.is_empty() {
            bail!("found {} otpauth link(s), but none can be used: {}", skipped.len(), skipped.join("; "));
        }
        if text.to_lowercase().contains("otpauth-migration://") {
            bail!("this is a Google Authenticator transfer code; export the accounts as otpauth links or from another app instead");
        }
        bail!("no otpauth:// links were found in this file");
    }
    Ok((items, skipped))
}

/// The links of a CSV export with a name for each row, or nothing when the
/// text is not CSV.
fn from_rows(text: &str) -> Vec<(String, String)> {
    if text.trim_start().starts_with(['{', '[', '<']) {
        return Vec::new();
    }
    for separator in [',', ';', '\t'] {
        let rows = csv::table(text, separator);
        let header: Vec<String> = rows.first().into_iter().flatten().map(|h| h.trim().to_lowercase()).collect();
        let mut out = Vec::new();
        for row in &rows {
            for f in row {
                let low = f.to_ascii_lowercase();
                if let Some(at) = low.find("otpauth://") {
                    let uri = f[at..].split(['\r', '\n', '"', '<', '>']).next().unwrap_or("");
                    out.push((uri.trim().to_string(), row_name(row, &header)));
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    Vec::new()
}

fn row_name(row: &[String], header: &[String]) -> String {
    let get = |names: &[&str]| {
        let value = |n: &&str| row.get(header.iter().position(|h| h == n)?).map(|v| v.trim());
        names.iter().filter_map(value).find(|v| !v.is_empty() && !v.to_lowercase().contains("otpauth://")).unwrap_or("").to_string()
    };
    let mut name = get(&["title", "name", "issuer", "account", "service"]);
    if name.is_empty() {
        let site = Link::parse(&get(&["url", "website", "login_uri", "uri"])).map(|l| l.host).unwrap_or_default();
        name = site.trim_start_matches("www.").into();
    }
    let user = get(&["username", "login_username", "login", "email", "user"]);
    if name.is_empty() {
        return user;
    }
    if user.is_empty() || name.contains(&user) { name } else { format!("{name}: {user}") }
}

/// Reads one link, or says why it cannot be used.
fn parse_link(uri: &str, fallback: &str) -> Result<ImportItem, String> {
    let l = Link::parse(&uri.replace(' ', "%20")).filter(|l| l.scheme == "otpauth");
    let l = l.ok_or("a link that is not a valid otpauth URI")?;
    let path = l.path.trim_start_matches('/').trim();
    let (issuer, account) = path.split_once(':').unwrap_or(("", path));
    let account = account.trim();
    let issuer = Some(l.get("issuer").trim()).filter(|i| !i.is_empty()).unwrap_or(issuer.trim());
    let label = if !issuer.is_empty() && !account.is_empty() && issuer.to_lowercase() != account.to_lowercase() {
        format!("{issuer}: {account}")
    } else {
        [account, issuer, fallback.trim(), "Imported account"].into_iter().find(|s| !s.is_empty()).unwrap_or("").into()
    };
    let label = cut(&label, 64).trim().to_string();
    if l.host != "totp" {
        return Err(format!("{label} ({} codes are not supported, only TOTP)", l.host.to_uppercase()));
    }
    let Some(secret) = normalize_secret(l.get("secret")) else { return Err(format!("{label} (missing or invalid secret)")) };
    let hash = Some(l.get("algorithm")).filter(|a| !a.is_empty()).unwrap_or("SHA1");
    let algorithm = algorithm(hash).ok_or_else(|| format!("{label} (algorithm {} is not supported)", hash.to_uppercase()))?;
    let number = |name: &str, usual: i64, range: std::ops::RangeInclusive<i64>| match l.get(name).trim() {
        "" => Ok(usual),
        v => v.parse().ok().filter(|n| range.contains(n)).ok_or(v),
    };
    let digits = number("digits", 6, 6..=8).map_err(|v| format!("{label} ({v} digits are not supported)"))?;
    let period = number("period", 30, 15..=120).map_err(|v| format!("{label} (a {v} second period is not supported)"))?;
    Ok(ImportItem { label, secret, algorithm, digits, period })
}

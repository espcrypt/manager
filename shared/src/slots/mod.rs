//! The password and TOTP slots of an espvault. A slot holds either a TOTP
//! secret or a fixed password; a BOOT press pattern on the board types it.

mod import;

pub use import::*;

use crate::util::{from_json, unb32};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};

/// Slots live in the firmware's own slot store or, on older boards, in the
/// encrypted container as data of this app (the name the firmware looks for).
pub const APP: &str = "TOTP";
pub const MAX: usize = 8;
pub const MAX_PASSWORD: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    pub version: i64,
    /// "password", or empty for a code.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub algorithm: String,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub digits: i64,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub period: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub enter: bool,
    pub boot_presses: i64,
    pub boot_hold_ms: i64,
}

fn algorithm(name: &str) -> Option<String> {
    let a = name.replace('-', "").to_uppercase();
    ["SHA1", "SHA256", "SHA512"].contains(&a.as_str()).then_some(a)
}

impl Record {
    pub fn is_password(&self) -> bool {
        self.kind == "password"
    }

    pub fn code(&self, now: i64) -> Result<(String, i64)> {
        if !(6..=8).contains(&self.digits) || !(15..=120).contains(&self.period) || algorithm(&self.algorithm).is_none() {
            bail!("this TOTP slot has invalid settings");
        }
        let secret = unb32(&self.secret).ok_or_else(|| anyhow!("this TOTP slot has an invalid secret"))?;
        Ok(make_totp(&secret, &self.algorithm, self.digits, self.period, now))
    }
}

/// Accepts Base32 in any case, with spaces, dashes or padding.
pub fn normalize_secret(secret: &str) -> Option<String> {
    let s: String = secret.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let s = s.trim_end_matches('=').to_uppercase();
    unb32(&s).filter(|b| (5..=64).contains(&b.len())).map(|_| s)
}

/// The code of now, and for how many seconds it still works.
pub fn make_totp(secret: &[u8], algorithm: &str, digits: i64, period: i64, now: i64) -> (String, i64) {
    use hmac::{Hmac, KeyInit, Mac};
    let period = period.max(1);
    let counter = (now / period).to_be_bytes();
    macro_rules! mac {
        ($h:ty) => {{
            let mut m = Hmac::<$h>::new_from_slice(secret).expect("any key length");
            m.update(&counter);
            m.finalize().into_bytes().to_vec()
        }};
    }
    let sum = match algorithm {
        "SHA256" => mac!(sha2::Sha256),
        "SHA512" => mac!(sha2::Sha512),
        _ => mac!(sha1::Sha1),
    };
    let at = usize::from(sum[sum.len() - 1] & 15);
    let n = u32::from_be_bytes(sum[at..at + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
    let digits = digits.clamp(1, 9) as u32;
    (format!("{:0w$}", n % 10u32.pow(digits), w = digits as usize), period - now % period)
}

/// A slot as the app sees it, from either store.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub label: String,
    pub record: Record,
}

/// One slot as a list shows it, with the code of now.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Slot {
    pub id: i64,
    pub label: String,
    pub kind: &'static str,
    pub code: String,
    pub remaining: i64,
    pub algorithm: String,
    pub digits: i64,
    pub period: i64,
    /// Of a password.
    pub length: usize,
    pub enter: bool,
    pub boot_presses: i64,
    pub boot_hold_ms: i64,
}

pub fn decode(data: &[u8]) -> Option<Record> {
    from_json::<Record>(data).ok().filter(|r| r.version == 1)
}

impl Slot {
    /// None when its code cannot be made.
    pub fn of(e: Entry, now: i64) -> Option<Slot> {
        let r = e.record;
        let slot = Slot { id: e.id, label: e.label, enter: r.enter, boot_presses: r.boot_presses, boot_hold_ms: r.boot_hold_ms, ..Default::default() };
        if r.is_password() {
            return Some(Slot { kind: "password", length: r.password.len(), ..slot });
        }
        let (code, remaining) = r.code(now).ok()?;
        Some(Slot { kind: "totp", code, remaining, algorithm: r.algorithm, digits: r.digits, period: r.period, ..slot })
    }
}

/// How a slot is written: a board with a screen has a list to tap on, so no
/// BOOT patterns, and room for as many as fit. Otherwise it checks how many
/// there are and that no other uses the same pattern. With replace it takes the
/// place of that one.
pub fn fits(all: &[Entry], replace: Option<i64>, r: &Record, screen: bool) -> Result<Record> {
    let r = if screen { Record { boot_presses: 1, boot_hold_ms: 0, ..r.clone() } } else { r.clone() };
    if !(1..=8).contains(&r.boot_presses) || !(0..=5000).contains(&r.boot_hold_ms) {
        bail!("the BOOT trigger must use 1 to 8 presses and a 0 to 5000 ms hold");
    }
    let others: Vec<&Entry> = all.iter().filter(|e| Some(e.id) != replace).collect();
    if let Some(e) = others.iter().filter(|_| !screen).find(|e| (e.record.boot_presses, e.record.boot_hold_ms) == (r.boot_presses, r.boot_hold_ms)) {
        bail!("slot {:?} already uses that BOOT pattern", e.label);
    }
    if replace.is_some() && others.len() == all.len() {
        bail!("slot not found");
    }
    if !screen && others.len() >= MAX {
        bail!("all {MAX} slots are in use; delete one first");
    }
    Ok(r)
}

/// Checks a code before it is stored.
pub fn totp(secret: &str, hash: &str, digits: i64, period: i64, presses: i64, hold_ms: i64) -> Result<Record> {
    if !(6..=8).contains(&digits) {
        bail!("TOTP codes must have 6, 7 or 8 digits");
    }
    if !(15..=120).contains(&period) {
        bail!("the TOTP period must be 15 to 120 seconds");
    }
    let algorithm = algorithm(hash).ok_or_else(|| anyhow!("choose SHA1, SHA256 or SHA512"))?;
    let secret =
        normalize_secret(secret).ok_or_else(|| anyhow!("enter a valid Base32 secret (8 to 103 characters, A–Z and 2–7)"))?;
    Ok(Record { version: 1, secret, algorithm, digits, period, boot_presses: presses, boot_hold_ms: hold_ms, ..Default::default() })
}

/// A fixed password. The board types it with the US keyboard layout, so only
/// printable ASCII is accepted.
pub fn password(password: &str, enter: bool, presses: i64, hold_ms: i64) -> Result<Record> {
    check_password(password)?;
    Ok(Record {
        version: 1,
        kind: "password".into(),
        password: password.into(),
        enter,
        boot_presses: presses,
        boot_hold_ms: hold_ms,
        ..Default::default()
    })
}

/// Changes the BOOT pattern and, for a password, the password (kept when empty)
/// and Enter. A TOTP secret cannot be changed; add the account again instead.
pub fn changed(mut r: Record, password: &str, enter: bool, presses: i64, hold_ms: i64) -> Result<Record> {
    if r.is_password() {
        if !password.is_empty() {
            check_password(password)?;
            r.password = password.into();
        }
        r.enter = enter;
    }
    (r.boot_presses, r.boot_hold_ms) = (presses, hold_ms);
    Ok(r)
}

pub fn check_label(label: &str) -> Result<String> {
    match label.trim() {
        l if (1..=64).contains(&l.len()) => Ok(l.into()),
        _ => bail!("the slot name must contain 1 to 64 characters"),
    }
}

pub fn check_password(p: &str) -> Result<()> {
    if !p.chars().all(|c| (' '..='~').contains(&c)) {
        bail!("the password can only contain letters A–Z, digits, spaces and the symbols on a US keyboard");
    }
    if p.is_empty() || p.len() > MAX_PASSWORD {
        bail!("the password must contain 1 to {MAX_PASSWORD} characters");
    }
    Ok(())
}

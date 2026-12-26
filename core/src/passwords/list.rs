//! What the app and the command line do with the logins: show them, take a
//! field out, import them, make a password.

use super::import::{Found, host};
use super::*;
use crate::slots;
use crate::util::{unix_now, unb32};

/// An account without its secrets.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub id: i64,
    pub title: String,
    pub username: String,
    pub email: String,
    pub folder: String,
    pub urls: Vec<String>,
    pub has_password: bool,
    pub has_notes: bool,
    pub fields: usize,
    pub has_totp: bool,
    pub code: String,
    pub remaining: i64,
    pub period: i64,
    pub updated: i64,
}

/// Every account, by title.
pub fn list(db: &Passwords, now: i64) -> Vec<View> {
    let view = |a: &Account| {
        let (code, remaining) = a.totp.as_ref().and_then(|t| code(t, now)).unwrap_or_default();
        View {
            id: a.id,
            title: a.title.clone(),
            username: a.username.clone(),
            email: a.email.clone(),
            folder: a.folder.clone(),
            urls: a.urls.clone(),
            has_password: !a.password.is_empty(),
            has_notes: !a.notes.is_empty(),
            fields: a.fields.len(),
            has_totp: a.totp.is_some(),
            code,
            remaining,
            period: a.totp.as_ref().map_or(0, |t| t.period),
            updated: a.updated,
        }
    };
    let mut out: Vec<View> = db.accounts.iter().map(view).collect();
    out.sort_by_key(|v| v.title.to_lowercase());
    out
}

/// The code of now, and for how many seconds it still works.
pub fn code(t: &Totp, now: i64) -> Option<(String, i64)> {
    let secret = unb32(&slots::normalize_secret(&t.secret)?)?;
    Some(slots::make_totp(&secret, &t.algorithm, t.digits, t.period, now))
}

/// Adds an account (id 0) or changes one. Gives its id.
pub fn put(db: &mut Passwords, a: Account) -> Result<i64> {
    if a.title.trim().is_empty() {
        bail!("give the account a name");
    }
    let (id, now) = (a.id, unix_now());
    if id == 0 {
        return Ok(db.add(a, now));
    }
    db.update(a, now).map(|()| id)
}

/// What to copy: "password", "username", "email" or "code".
pub fn field(a: &Account, field: &str) -> Result<String> {
    let value = match field {
        "password" => a.password.clone(),
        "username" => a.login().into(),
        "email" => first(&a.email, &a.username).into(),
        "code" => a.totp.as_ref().and_then(|t| code(t, unix_now())).unwrap_or_default().0,
        _ => String::new(),
    };
    if value.is_empty() {
        bail!("there is nothing to copy");
    }
    Ok(value)
}

/// What importing one account of a file would do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Would {
    New,
    /// It gives an account that is there a password or a code.
    Adds,
    Same,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub index: usize,
    pub title: String,
    pub username: String,
    pub email: String,
    pub url: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub status: Would,
}

pub fn preview(db: &Passwords, found: &Found) -> Vec<Row> {
    let row = |(index, a): (usize, &Account)| Row {
        index,
        title: a.title.clone(),
        username: a.username.clone(),
        email: a.email.clone(),
        url: a.urls.first().map(|u| host(u)).unwrap_or_default(),
        has_password: !a.password.is_empty(),
        has_totp: a.totp.is_some(),
        status: match db.matching(a) {
            None => Would::New,
            Some(cur) if cur.password.is_empty() && !a.password.is_empty() || cur.totp.is_none() && a.totp.is_some() => Would::Adds,
            Some(_) => Would::Same,
        },
    };
    found.accounts.iter().enumerate().map(row).collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub added: usize,
    pub merged: usize,
    pub duplicate: usize,
    /// How many accounts there are now.
    pub left: usize,
}

/// Puts the accounts at indexes into db; the caller saves it.
pub fn import(db: &mut Passwords, found: &Found, indexes: &[usize], passwords: bool, codes: bool) -> Summary {
    let (now, mut sum) = (unix_now(), Summary::default());
    for a in indexes.iter().filter_map(|i| found.accounts.get(*i)) {
        let mut a = a.clone();
        if !passwords {
            a.password.clear();
        }
        if !codes {
            a.totp = None;
        }
        if a.password.is_empty() && a.totp.is_none() && !(passwords && !a.login().is_empty()) {
            continue;
        }
        *match db.merge(a, now) {
            Merged::Added => &mut sum.added,
            Merged::Merged => &mut sum.merged,
            Merged::Duplicate => &mut sum.duplicate,
        } += 1;
    }
    sum.left = db.accounts.len();
    sum
}

const LETTERS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?@#$%&*+=";

/// Makes a password from the random numbers of an espvault. Outside 8 to 64
/// characters it is 24 long.
pub fn generate(random: impl Fn(usize) -> Result<Vec<u8>>, length: usize) -> Result<String> {
    let length = if (8..=64).contains(&length) { length } else { 24 };
    let limit = 256 - 256 % LETTERS.len();
    let mut out = String::new();
    for _ in 0..8 {
        let raw = zeroize::Zeroizing::new(random(96)?);
        out.extend(raw.iter().map(|b| usize::from(*b)).filter(|b| *b < limit).map(|b| char::from(LETTERS[b % LETTERS.len()])));
        if out.len() >= length {
            out.truncate(length);
            return Ok(out);
        }
    }
    bail!("the espvault did not return enough random data")
}

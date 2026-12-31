//! Looks passwords up in a public list of stolen ones (Have I Been Pwned). Only
//! the first five of the 40 characters of a hash leave the computer. About a
//! thousand stolen passwords share those, and the comparing is done here.

use super::*;
use anyhow::anyhow;
use sha1::Digest;
use std::collections::HashMap;

/// A password that is in a public list of stolen passwords.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Leak {
    pub id: i64,
    /// How often it is in there.
    pub count: i64,
    /// Of the account as it was checked: after a change this no longer says
    /// anything.
    pub updated: i64,
}

pub const URL: &str = "https://api.pwnedpasswords.com/range/";
const PREFIX: usize = 5;

/// The accounts whose hash starts the same, with the rest of it.
pub type Same<'a> = Vec<(String, &'a Account)>;

/// What to ask, each with the accounts it is about.
pub fn questions(accounts: &[Account]) -> HashMap<String, Same<'_>> {
    // The order of a HashMap is random, so it says nothing about the accounts.
    let mut hashes: HashMap<String, Same> = HashMap::new();
    for a in accounts.iter().filter(|a| !a.password.is_empty()) {
        let mut head = hex::encode_upper(sha1::Sha1::digest(&a.password));
        let tail = head.split_off(PREFIX);
        hashes.entry(head).or_default().push((tail, a));
    }
    hashes
}

/// The leaked ones among the accounts that were asked about.
pub fn hits(mine: &Same, found: &HashMap<String, i64>) -> Vec<Leak> {
    let hit = |(tail, a): &(String, &Account)| Some(Leak { id: a.id, count: *found.get(tail).filter(|n| **n > 0)?, updated: a.updated });
    mine.iter().filter_map(hit).collect()
}

/// Reads an answer. True with an error: trying again can help.
pub fn answer(status: u16, body: &[u8]) -> std::result::Result<HashMap<String, i64>, (bool, anyhow::Error)> {
    if status != 200 {
        return Err((status == 429 || status >= 500, anyhow!("the list of leaked passwords answered with {status}")));
    }
    let line = |l: &str| {
        let (tail, count) = l.trim().split_once(':')?;
        (tail.len() == 40 - PREFIX).then(|| Some((tail.to_uppercase(), count.parse().ok()?)))?
    };
    let found: HashMap<String, i64> = String::from_utf8_lossy(body).lines().filter_map(line).collect();
    // A page of a hotel network, for example: never call that "not leaked".
    if found.is_empty() {
        return Err((false, anyhow!("something else than the list of leaked passwords answered; check your internet connection")));
    }
    Ok(found)
}

//! Asks which passwords were stolen somewhere (Have I Been Pwned). Only the
//! first five of the 40 characters of a hash leave this computer. About a
//! thousand stolen passwords share those, and the comparing is done here.

use super::*;
use crate::http;
use crate::proc::Ctx;
use anyhow::anyhow;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::Duration;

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

const URL: &str = "https://api.pwnedpasswords.com/range/";
const PREFIX: usize = 5;

pub fn leaks(ctx: &Ctx, accounts: &[Account], progress: &(dyn Fn(usize, usize) + Sync)) -> Result<Vec<Leak>> {
    use sha1::Digest;
    // The order of a HashMap is random, so it says nothing about the accounts.
    let mut hashes: HashMap<String, Vec<(String, &Account)>> = HashMap::new();
    for a in accounts.iter().filter(|a| !a.password.is_empty()) {
        let mut head = hex::encode_upper(sha1::Sha1::digest(&a.password));
        let tail = head.split_off(PREFIX);
        hashes.entry(head).or_default().push((tail, a));
    }
    let total = hashes.len();
    progress(0, total);
    let ctx = ctx.child();
    let todo = Mutex::new(hashes.into_iter());
    let out = Mutex::new((Vec::new(), 0, None));
    std::thread::scope(|s| {
        for _ in 0..total.min(6) {
            s.spawn(|| {
                while let Some((head, mine)) = { todo.lock().next() } {
                    let found = lookup(&ctx, &head);
                    let mut out = out.lock();
                    match found {
                        Ok(found) => {
                            let hit = |(tail, a): &(String, &Account)| {
                                Some(Leak { id: a.id, count: *found.get(tail).filter(|n| **n > 0)?, updated: a.updated })
                            };
                            out.0.extend(mine.iter().filter_map(hit));
                            out.1 += 1;
                            progress(out.1, total);
                        }
                        Err(e) => {
                            out.2.get_or_insert(e);
                            ctx.cancel();
                            return;
                        }
                    }
                }
            });
        }
    });
    match out.into_inner() {
        (_, _, Some(e)) => Err(e),
        (leaks, ..) => Ok(leaks),
    }
}

fn lookup(ctx: &Ctx, head: &str) -> Result<HashMap<String, i64>> {
    let mut wait = 0;
    loop {
        ctx.sleep(Duration::from_secs(wait));
        ctx.check()?;
        wait += 2;
        match request(head) {
            Err((true, _)) if wait < 6 => {}
            other => return other.map_err(|(_, e)| e),
        }
    }
}

/// True with an error: trying again can help.
fn request(head: &str) -> std::result::Result<HashMap<String, i64>, (bool, anyhow::Error)> {
    // Padding fills the answer with made-up lines, so that its size tells nothing.
    let page = http::with_headers(&format!("{URL}{head}"), &[("Add-Padding", "true")], Duration::from_secs(20), 4 << 20);
    // Not the error itself: it holds the address, with the five characters.
    let (status, body) =
        page.map_err(|_| (true, anyhow!("the list of leaked passwords could not be reached; check your internet connection")))?;
    if status != 200 {
        return Err((status == 429 || status >= 500, anyhow!("the list of leaked passwords answered with {status}")));
    }
    let line = |l: &str| {
        let (tail, count) = l.trim().split_once(':')?;
        (tail.len() == 40 - PREFIX).then(|| Some((tail.to_uppercase(), count.parse().ok()?)))?
    };
    let found: HashMap<String, i64> = String::from_utf8_lossy(&body).lines().filter_map(line).collect();
    // A page of a hotel network, for example: never call that "not leaked".
    if found.is_empty() {
        return Err((false, anyhow!("something else than the list of leaked passwords answered; check your internet connection")));
    }
    Ok(found)
}

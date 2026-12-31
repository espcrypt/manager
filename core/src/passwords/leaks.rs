//! Asks which passwords were stolen somewhere; see the shared package for what
//! leaves this computer.

use super::Account;
use crate::http;
use crate::proc::Ctx;
use anyhow::{Result, anyhow};
pub use espcrypt_shared::passwords::leaks::*;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::Duration;

pub fn leaks(ctx: &Ctx, accounts: &[Account], progress: &(dyn Fn(usize, usize) + Sync)) -> Result<Vec<Leak>> {
    let hashes = questions(accounts);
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
                            out.0.extend(hits(&mine, &found));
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
    answer(status, &body)
}

//! A vault that is one file on this computer. A browser never lets a page write
//! in a file itself: the page gets a copy, and that takes the place of the file
//! when all of it is there. Before that the browser reads the whole copy, in
//! small pieces, to see whether it does any harm. With a vault of 50 GB that
//! takes minutes, also when only a folder was made.

use super::handle::{Handle, no_room};
use super::local::{Changed, Step};
use super::over::{LARGE, Over};
use crate::wait::said;
use anyhow::{Context, Result, anyhow};
use futures_util::lock::Mutex;
use std::cell::RefCell;
use web_sys::File;

/// So much goes in the file at once.
const PART: u64 = 1 << 20;
/// And so much of what stays the same, which the browser moves by itself.
const COPY: u64 = 32 << 20;

pub struct One {
    pub handle: Handle,
    /// As it was when it was opened, or when it was written last.
    pub now: RefCell<File>,
}

pub fn same(a: &File, b: &File) -> bool {
    a.last_modified() == b.last_modified() && a.size() == b.size()
}

/// On a Mac the browser makes a copy of a file in no time. Elsewhere it takes
/// twice as long over it as this page does.
fn copies_well() -> bool {
    web_sys::window().and_then(|w| w.navigator().user_agent().ok()).is_some_and(|a| a.contains("Mac OS X"))
}

impl One {
    pub async fn unchanged(&self) -> Result<()> {
        let now = self.handle.now().await?;
        if same(&now, &self.now.borrow()) { Ok(()) } else { Err(Changed.into()) }
    }

    /// Writes this in a copy of the file, and puts that in its place. swap is
    /// held while that happens, and done is called at the moment that the file
    /// is the new one.
    pub async fn store(&self, all: Over, told: &dyn Fn(Step), swap: &Mutex<()>, done: &dyn Fn()) -> Result<()> {
        told(Step::Copy(0.0));
        self.unchanged().await?;
        let (keep, old) = (copies_well(), self.now.borrow().clone());
        let size = old.size() as u64;
        let w = self.handle.write_new(keep).await?;
        let fill = async {
            let mut at = 0;
            while !keep && at < size {
                let to = (at + COPY).min(size);
                let part = old.slice_with_f64_and_f64(at as f64, to as f64).map_err(|e| anyhow!(said(&e)))?;
                w.put_js(at, part.into()).await?;
                told(Step::Copy(to as f64 / size as f64));
                at = to;
            }
            // Also when it was changed while it was copied.
            self.unchanged().await?;
            let (work, mut done, mut all) = (all.bytes().max(1), 0, all.0.into_iter().peekable());
            while let Some((at, p)) = all.next() {
                let mut from = 0;
                while from < p.len {
                    let to = (from + PART).min(p.len);
                    let mut b = p.read(from, to).await.context("what you changed is no longer all there")?;
                    // Small ones that follow each other go together.
                    while to == p.len
                        && (b.len() as u64) < PART
                        && let Some((_, next)) = all.next_if(|(a, n)| *a == at + from + b.len() as u64 && n.len <= LARGE as u64)
                    {
                        b.extend(next.read(0, next.len).await.context("what you changed is no longer all there")?);
                    }
                    w.put(at + from, &b).await?;
                    done += b.len() as u64;
                    told(Step::Write(done as f64 / work as f64));
                    from = to;
                }
            }
            self.unchanged().await
        };
        if let Err(e) = fill.await {
            let _ = w.abort().await;
            // That is why it could not be read, then.
            self.unchanged().await?;
            return Err(e);
        }
        told(Step::Check);
        let _swap = swap.lock().await;
        w.close().await.map_err(|e| no_room(&e))?;
        let now = self.handle.now().await?;
        self.now.replace(now);
        done();
        Ok(())
    }
}

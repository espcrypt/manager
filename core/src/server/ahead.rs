//! A small disk of a machine that does not wait for the server at each write,
//! such as the settings of its firmware. The one of x86 machines writes those in
//! thousands of small steps at every start, and waited for the server each time.
//!
//! The server gets the writes in the same order, a few seconds later at most.
//! So when this computer fails, it has these settings as they were a moment
//! before, never a mix. Saving waits until the disk of the server has them.

use super::door::{Behind, door};
use super::fail::{Fail, is};
use super::live::{LiveDisk, Log};
use super::nbd::refused;
use super::session::{Bridge, Dial};
use crate::proc::Ctx;
use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;

pub struct Ahead(Arc<LiveDisk>);

impl Ahead {
    pub fn open(ctx: &Ctx, name: &str, export: &str, size: i64, dial: Dial, log: Log) -> Result<Arc<Ahead>> {
        Ok(Arc::new(Ahead(LiveDisk::open(ctx, name, export, size, true, Box::new(move |_| dial()), log)?)))
    }

    /// A door for QEMU to this disk.
    pub fn door(self: &Arc<Self>, export: &str) -> Result<Bridge> {
        door(self.clone(), export)
    }

    /// Waits until the server has everything on its disk, and disconnects.
    pub fn close(&self) -> Result<()> {
        self.0.close()
    }
}

/// Waits for as long as the server is away, which QEMU would do too.
fn keep_trying(f: impl Fn() -> Result<()>) -> Result<()> {
    loop {
        match f() {
            Err(e) if refused(&e).is_none() && !is(&e, Fail::Lost) && !is(&e, Fail::Closed) => std::thread::sleep(Duration::from_millis(500)),
            r => return r,
        }
    }
}

impl Behind for Ahead {
    fn size(&self) -> u64 {
        self.0.size()
    }

    fn read(&self, out: &mut [u8], at: u64) -> Result<()> {
        self.0.read_at(out, at)
    }

    fn write(&self, data: &[u8], at: u64) -> Result<()> {
        keep_trying(|| self.0.write_at(data, at))
    }

    fn save(&self) -> Result<()> {
        keep_trying(|| self.0.finish())
    }
}

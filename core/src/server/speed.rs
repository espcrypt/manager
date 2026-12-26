//! How fast a server is, tried with a file and a disk of its own.

use super::fail::Fail;
use super::lease::{MACHINES, new_session};
use super::nbd::Nbd;
use super::record::{Record, new_id};
use super::sftp::random_name;
use super::ssh::{runtime, wait};
use super::{Conn, Servers};
use crate::proc::Ctx;
use crate::util;
use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FILE: u64 = 64 << 20;
const MOST_TIME: Duration = Duration::from_secs(6);
const BLOCK: usize = 256 << 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Speed {
    pub upload: f64,
    pub download: f64,
    pub disk_write: f64,
    pub disk_read: f64,
    /// Milliseconds for one small answer.
    pub latency: f64,
}

fn rate(bytes: u64, since: Instant) -> f64 {
    bytes as f64 / 1e6 / since.elapsed().as_secs_f64().max(1e-6)
}

/// The same block over and over, for a while.
struct Repeat<'a>(&'a [u8], u64, Instant);

impl Read for Repeat<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.1 >= FILE || self.2.elapsed() > MOST_TIME {
            return Ok(0);
        }
        let from = &self.0[self.1 as usize % self.0.len()..];
        let n = from.len().min(b.len());
        b[..n].copy_from_slice(&from[..n]);
        self.1 += n as u64;
        Ok(n)
    }
}

impl Servers {
    pub fn measure(&self, ctx: &Ctx, id: &str, say: &dyn Fn(&str)) -> Result<Speed> {
        let (r, conn) = self.open(id)?;
        self.measure_over(ctx, &r, &conn, say)
    }

    pub(super) fn measure_over(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, say: &dyn Fn(&str)) -> Result<Speed> {
        let mut out = Speed::default();
        say("Writing and reading a test file");
        let name = r.path(&[".espcrypt", "tmp", &random_name(8)]);
        let files = conn.files(ctx)?;
        let tried = (|| {
            let mut block = vec![0; 1 << 20];
            util::fill_random(&mut block);
            let written = || -> Result<u64> {
                let f = files.create(&name)?;
                let n = f.write_all(ctx, &mut Repeat(&block, 0, Instant::now()))?;
                f.close()?;
                Ok(n)
            };
            let start = Instant::now();
            let n = written().map_err(|e| e.context("a test file could not be written"))?;
            out.upload = rate(n, start);
            let start = Instant::now();
            let mut from = files.open(&name)?.stream(BLOCK);
            let mut got = 0;
            let mut b = vec![0; BLOCK];
            let end = loop {
                let want = &block[got as usize % block.len()..];
                let most = want.len().min(b.len());
                match from.read(&mut b[..most]) {
                    Ok(0) => break Ok(()),
                    Ok(k) if b[..k] != want[..k] => break Err(anyhow!("other bytes")),
                    Ok(k) => got += k as u64,
                    Err(e) => break Err(e.into()),
                }
                ctx.check()?;
            };
            if got != n || end.is_err() {
                let why = end.err().map(|e| format!(", {e:#}")).unwrap_or_default();
                bail!("the test file did not come back the same ({got} of {n} bytes{why})");
            }
            out.download = rate(n, start);
            Ok(())
        })();
        let _ = files.remove(&name);
        tried?;
        say("Opening a test disk through SSH");
        let (id, session) = (new_id(), new_session());
        self.make_image(ctx, conn, MACHINES, &id, "disk", FILE as i64)?;
        let tried = self.measure_disk(ctx, r, conn, &id, &session, &mut out);
        let _ = conn.help(&Ctx::new(), &["drop", MACHINES, &id, &session]);
        self.unhold(&session, true);
        tried.map(|()| out)
    }

    fn measure_disk(&self, ctx: &Ctx, r: &Record, conn: &Arc<Conn>, id: &str, session: &str, out: &mut Speed) -> Result<()> {
        let lease = self.acquire(ctx, r, conn, MACHINES, id, session, "", false)?;
        let [disk] = &lease.serve(ctx)?[..] else { bail!("the server did not open the test disk") };
        let pipe = conn.socket(ctx, &disk.socket).map_err(|e| {
            Fail::NoForward.with(format_args!(
                " ({e:#}). In /etc/ssh/sshd_config, AllowTcpForwarding and AllowStreamLocalForwarding must be yes or local and DisableForwarding must be no; then restart the SSH server"
            ))
        })?;
        let disk = Arc::new(wait(ctx, Nbd::open(pipe, session))?);
        let probe = util::random::<4096>();
        wait(ctx, async {
            disk.write(1 << 20, &probe).await?;
            disk.flush().await?;
            let start = Instant::now();
            let mut rounds = 0;
            while rounds < 200 && start.elapsed() < Duration::from_secs(2) {
                if disk.read(1 << 20, probe.len()).await? != probe {
                    bail!("the test disk did not give back what was written");
                }
                rounds += 1;
            }
            out.latency = start.elapsed().as_secs_f64() * 1000. / f64::from(rounds);
            Ok(())
        })?;
        let count = if out.upload < 20. { 32 } else { 256 };
        let start = Instant::now();
        disk.stream(true, BLOCK, count, 16)?;
        wait(ctx, disk.flush())?;
        out.disk_write = rate(count * BLOCK as u64, start);
        let start = Instant::now();
        disk.stream(false, BLOCK, count, 16)?;
        out.disk_read = rate(count * BLOCK as u64, start);
        runtime().block_on(disk.close());
        Ok(())
    }
}

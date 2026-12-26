//! Stopping work that takes long, and running other programs.

use anyhow::{Result, bail};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// Passed along with work that somebody can stop.
#[derive(Clone, Default)]
pub struct Ctx {
    stop: Vec<Arc<AtomicBool>>,
    until: Option<Instant>,
}

impl Ctx {
    /// Never stops by itself.
    pub fn new() -> Ctx {
        Ctx { stop: vec![Arc::default()], until: None }
    }

    /// Stops this one, and not where it was made from.
    pub fn child(&self) -> Ctx {
        let mut c = self.clone();
        c.stop.push(Arc::default());
        c
    }

    pub fn within(&self, t: Duration) -> Ctx {
        let mut c = self.child();
        let end = Instant::now() + t;
        c.until = Some(self.until.map_or(end, |u| u.min(end)));
        c
    }

    pub fn cancel(&self) {
        if let Some(s) = self.stop.last() {
            s.store(true, SeqCst);
        }
    }

    pub fn cancelled(&self) -> bool {
        self.stop.iter().any(|s| s.load(SeqCst))
    }

    pub fn done(&self) -> bool {
        self.cancelled() || self.until.is_some_and(|u| Instant::now() >= u)
    }

    pub fn check(&self) -> Result<()> {
        if self.cancelled() {
            bail!("context canceled");
        }
        if self.done() {
            bail!("context deadline exceeded");
        }
        Ok(())
    }

    /// Waits, but not when it was stopped. False when it was.
    pub fn sleep(&self, t: Duration) -> bool {
        let end = Instant::now() + t;
        while !self.done() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
        false
    }
}

pub struct Output {
    pub status: ExitStatus,
    pub out: String,
    pub err: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.status.success()
    }

    pub fn both(&self) -> String {
        format!("{}\n{}", self.err.trim(), self.out.trim()).trim().to_string()
    }

    pub fn crashed(&self) -> bool {
        #[cfg(unix)]
        if std::os::unix::process::ExitStatusExt::signal(&self.status).is_some() {
            return true;
        }
        self.err.contains("Library not loaded") || self.err.contains("dyld")
    }

    /// The output, or what went wrong.
    pub fn text(self) -> Result<String> {
        if self.ok() {
            return Ok(self.out.trim().to_string());
        }
        match self.both() {
            b if b.is_empty() => bail!("{}", self.status),
            b => bail!("{b}"),
        }
    }
}

fn all(f: &mut File) -> String {
    let mut b = Vec::new();
    let _ = f.rewind();
    let _ = f.read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}

/// Runs a program until it ends or ctx stops it. What it says goes to files and
/// not to pipes: a child it leaves running inherits them, and a pipe that
/// nobody reads any more would end that child the next time it says something.
pub fn run(ctx: &Ctx, cmd: &mut Command, stdin: Option<&[u8]>) -> Result<Output> {
    ctx.check()?;
    let (mut out, mut err) = (tempfile::tempfile()?, tempfile::tempfile()?);
    cmd.stdout(out.try_clone()?).stderr(err.try_clone()?);
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = cmd.spawn()?;
    if let (Some(b), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let b = zeroize::Zeroizing::new(b.to_vec());
        std::thread::spawn(move || pipe.write_all(&b));
    }
    let mut pause = 1;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if let Err(e) = ctx.check() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(pause));
        pause = (pause * 2).min(40);
    };
    Ok(Output { status, out: all(&mut out), err: all(&mut err) })
}

/// Like run, for a program that says a secret: nothing of it touches the disk.
pub fn run_secret(ctx: &Ctx, cmd: &mut Command, stdin: &[u8]) -> Result<Output> {
    fn all(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut b = zeroize::Zeroizing::new(Vec::new());
            let _ = r.read_to_end(&mut b);
            String::from_utf8_lossy(&b).into_owned()
        })
    }
    ctx.check()?;
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let (Some(mut to), Some(out), Some(err)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
        bail!("the program cannot be reached")
    };
    let (out, err) = (all(out), all(err));
    let _ = to.write_all(stdin);
    drop(to);
    while child.try_wait()?.is_none() {
        if let Err(e) = ctx.check() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let said = |t: std::thread::JoinHandle<String>| t.join().unwrap_or_default();
    Ok(Output { status: child.wait()?, out: said(out), err: said(err) })
}

/// Where a program is, or None.
pub fn find(name: &str) -> Option<std::path::PathBuf> {
    let mut dirs: Vec<_> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if cfg!(unix) {
        dirs.extend(["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin", "/opt/homebrew/bin"].map(Into::into));
    }
    let names: Vec<String> = if cfg!(windows) && !name.contains('.') {
        vec![format!("{name}.exe"), format!("{name}.cmd")]
    } else {
        vec![name.into()]
    };
    dirs.iter().flat_map(|d: &std::path::PathBuf| names.iter().map(|n| d.join(n))).find(|p| p.is_file())
}

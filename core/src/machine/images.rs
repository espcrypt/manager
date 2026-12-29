//! The disks of a machine on a server. In the first layout the data was
//! encrypted, but not the tables of the disk (see old_image). Now everything
//! is: qcow2 inside LUKS.

use super::manager::Hooks;
use super::monitor::Tail;
use super::qemu::{in_option, locate};
use super::running::SECOND;
use super::secrets::{Key, Secrets};
use super::uefi;
use crate::proc::Ctx;
use crate::server::{Bridge, Conn, Disk, Lease, MACHINES, Record, Servers, new_session};
use crate::util::hidden;
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, mpsc};
use std::time::Duration;

/// The total when only the part that is done is known, so not how many bytes.
pub const ONLY_PART: i64 = 100_000 << 10;

pub const OLD: i64 = 1;
pub const SAFE: i64 = 2;
/// The same as SAFE, but its system is being set up and a part of that is only
/// on the computer that does it. When that computer never brings the rest, the
/// disk has to be made again. An espcrypt that does not know this leaves such a
/// machine alone.
pub const HALF: i64 = 3;

const OLD_DISK: &str = "disk";
const OLD_VARS: &str = "vars";
pub const DISK: &str = "disk2";
pub const VARS: &str = "vars2";

pub(super) const VARS_SIZE: i64 = 80 << 20;
const LUKS_ROOM: i64 = 16 << 20;

pub(super) fn disk_size(disk_gb: i64) -> i64 {
    let disk = disk_gb << 30;
    disk + disk / 512 + (64 << 20)
}

pub fn keys(rec: &Record, id: &str) -> (String, String) {
    (hex::encode(*rec.derive(DISK, id)), hex::encode(*rec.derive(VARS, id)))
}

pub fn spec(b: &Bridge, secret: &str, token: &str, reconnect: u32) -> String {
    format!("driver=qcow2,file.driver=luks,file.key-secret={secret},{},file.file.reconnect-delay={reconnect}", b.options("file.file.", token))
}

pub fn file_spec(format: &str, name: &str) -> String {
    format!("driver={format},file.driver=file,file.filename={}", in_option(name))
}

/// How large the settings of the firmware are for these processors.
pub fn vars_for(arch: &str) -> Result<u64> {
    Ok(uefi::find(arch)?.vars.max(64 << 10))
}

/// Makes the room for the disks, which stay empty.
pub fn make(servers: &Servers, ctx: &Ctx, conn: &Arc<Conn>, id: &str, disk_gb: i64) -> Result<()> {
    servers.make_image(ctx, conn, MACHINES, id, DISK, disk_size(disk_gb))?;
    servers.make_image(ctx, conn, MACHINES, id, VARS, VARS_SIZE)
}

/// The disks of a machine, open for this program alone.
pub struct Images {
    pub hooks: Arc<dyn Hooks>,
    pub lease: Arc<Lease>,
    pub disk: Option<Bridge>,
    pub vars: Option<Bridge>,
    old: HashMap<String, Disk>,
    pub disk_key: String,
    pub vars_key: String,
    beat: Ctx,
}

/// Where the disks of a machine are read from, in the form of QEMU.
pub struct Source {
    pub disk: String,
    pub vars: String,
    pub disk_key: String,
    pub vars_key: String,
    open: Vec<Bridge>,
}

impl Images {
    pub fn open(servers: &Servers, hooks: Arc<dyn Hooks>, ctx: &Ctx, rec: &Record, conn: &Arc<Conn>, id: &str) -> Result<Images> {
        let lease = Arc::new(servers.acquire_here(ctx, rec, conn, MACHINES, id, &new_session(), "", false)?);
        let (disk_key, vars_key) = keys(rec, id);
        let mut x = Images { hooks, lease, disk: None, vars: None, old: HashMap::new(), disk_key, vars_key, beat: Ctx::new() };
        x.serve(ctx)?;
        let (lease, beat) = (x.lease.clone(), x.beat.clone());
        std::thread::spawn(move || {
            while beat.sleep(20 * SECOND) {
                let _ = lease.beat(&beat.within(20 * SECOND));
            }
        });
        Ok(x)
    }

    /// Connects the disks that the server has.
    pub fn serve(&mut self, ctx: &Ctx) -> Result<()> {
        (self.disk, self.vars) = (None, None);
        self.old.clear();
        for d in self.lease.serve(ctx)? {
            match d.name.as_str() {
                OLD_DISK | OLD_VARS => drop(self.old.insert(d.name.clone(), d)),
                DISK => self.disk = Some(self.lease.bridge(&d)?),
                VARS => self.vars = Some(self.lease.bridge(&d)?),
                _ => {}
            }
        }
        Ok(())
    }

    /// Both disks, which a machine needs.
    pub fn both(&self) -> Result<(&Bridge, &Bridge)> {
        self.disk.as_ref().zip(self.vars.as_ref()).context("the disk of this machine is not complete on the server")
    }

    fn token(&self) -> &str {
        &self.lease.session
    }

    fn spec(&self, b: &Bridge) -> String {
        spec(b, "ec", self.token(), 20)
    }

    /// Runs qemu-img, which gets the keys. With a stage it tells how far it is.
    pub fn tool(&self, ctx: &Ctx, keys: &[Key], stage: &str, args: &[&str]) -> Result<()> {
        ctx.check()?;
        let mut cmd = hidden(locate("qemu-img").context("qemu-img is not installed")?);
        let secrets = Secrets::new(keys)?;
        secrets.give(&mut cmd);
        let (first, rest) = args.split_first().context("nothing to do")?;
        cmd.arg(first).args(secrets.objects().flat_map(|o| ["--object".into(), o])).args(rest);
        let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let said = Arc::<Tail>::default();
        child.stderr.take().into_iter().for_each(|e| said.follow(e));
        let (tell, told) = mpsc::channel();
        if let Some(out) = child.stdout.take() {
            let said = said.clone();
            std::thread::spawn(move || {
                let mut line = Vec::new();
                for b in BufReader::new(out).bytes().map_while(Result::ok).chain([b'\n']) {
                    if b != b'\r' && b != b'\n' {
                        line.push(b);
                        continue;
                    }
                    let text = String::from_utf8_lossy(&line).trim().to_string();
                    line.clear();
                    match text.strip_prefix('(').and_then(|t| t.split('/').next()?.parse::<f64>().ok()) {
                        Some(done) => drop(tell.send(done)),
                        None if text.is_empty() => {}
                        None => said.add(format!("{text}\n").as_bytes()),
                    }
                }
            });
        }
        let status = loop {
            match told.recv_timeout(Duration::from_millis(50)) {
                Ok(done) if !stage.is_empty() => self.hooks.progress(stage, (done / 100. * ONLY_PART as f64) as i64, ONLY_PART),
                Ok(_) => {}
                Err(e) => {
                    if e == mpsc::RecvTimeoutError::Disconnected {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    if let Some(s) = child.try_wait()? {
                        break s;
                    }
                }
            }
            if ctx.done() {
                let _ = child.kill();
                let _ = child.wait();
                ctx.check()?;
            }
        };
        if !status.success() {
            // Its last words are still on their way.
            std::thread::sleep(Duration::from_millis(50));
            bail!("qemu-img: {}", said.last(&status.to_string()));
        }
        Ok(())
    }

    /// Makes empty encrypted disks in the room that is there.
    pub fn format(&self, ctx: &Ctx, disk_gb: i64, vars: u64) -> Result<()> {
        self.hooks.progress("Preparing the encrypted disk on the server", 0, 0);
        let dir = crate::util::temp_folder("ec")?;
        let empty = dir.path().join("empty").to_string_lossy().into_owned();
        let make = |b: &Bridge, key: &str, image: i64, size: i64| -> Result<()> {
            let run = |args: &[&str]| self.tool(ctx, &[("ec", key)], "", args);
            let (image, size) = ((image - LUKS_ROOM).to_string(), size.to_string());
            run(&["create", "-q", "-f", "luks", "-o", "key-secret=ec,iter-time=100", &b.url(self.token()), &image])?;
            run(&["create", "-q", "-f", "qcow2", &empty, &size])?;
            let to = format!("driver=luks,key-secret=ec,{}", b.options("file.", self.token()));
            run(&["convert", "-n", "-f", "raw", "--target-image-opts", &empty, &to])
        };
        let (d, v) = self.both()?;
        make(d, &self.disk_key, disk_size(disk_gb), disk_gb << 30)?;
        make(v, &self.vars_key, VARS_SIZE, vars as i64)
    }

    fn fill(&self, ctx: &Ctx, b: &Bridge, key: &str, stage: &str, format: &str, from: &str) -> Result<()> {
        let args = ["convert", "-p", "-n", "-W", "-m", "16", "-f", format, "--target-image-opts", from, &self.spec(b)];
        self.tool(ctx, &[("ec", key)], stage, &args)
    }

    /// Whether two disks hold the same.
    pub fn equal(&self, ctx: &Ctx, keys: &[Key], one: &str, two: &str) -> Result<()> {
        self.hooks.progress("Checking the copy", 0, 0);
        self.tool(ctx, keys, "Checking the copy", &["compare", "-p", "--image-opts", one, two]).context("the copy is not the same as the original")
    }

    /// Puts a system on the new disk, without a look at whether it is right:
    /// for a download, whose checksum is known.
    pub fn put_system(&self, ctx: &Ctx, file: &Path) -> Result<()> {
        self.fill(ctx, self.both()?.0, &self.disk_key, "Copying the system to the server", "qcow2", &file.to_string_lossy())
    }

    /// Copies the disk of a machine here to the new disk, and compares it.
    pub fn put_disk(&self, ctx: &Ctx, file: &Path) -> Result<()> {
        let (b, file) = (self.both()?.0, file.to_string_lossy());
        self.fill(ctx, b, &self.disk_key, "Copying the machine to the server", "qcow2", &file)?;
        self.equal(ctx, &[("ec", &self.disk_key)], &file_spec("qcow2", &file), &self.spec(b))
    }

    /// The settings of the firmware: those of file, or new ones.
    pub fn put_vars(&self, ctx: &Ctx, arch: &str, file: Option<&Path>) -> Result<()> {
        let (b, key) = (self.both()?.1, self.vars_key.as_str());
        if let Some(f) = file {
            let f = f.to_string_lossy();
            self.fill(ctx, b, key, "", "raw", &f)?;
            return self.equal(ctx, &[("ec", key)], &file_spec("raw", &f), &self.spec(b));
        }
        let dir = crate::util::temp_folder("ec")?;
        let (name, size) = (dir.path().join("vars"), vars_for(arch)?);
        if uefi::make_vars(arch, &name, size).is_err() {
            std::fs::write(&name, vec![0; size as usize])?;
        }
        self.fill(ctx, b, key, "", "raw", &name.to_string_lossy())
    }

    /// Lets the disks open with the keys of this server, after they came from
    /// another one with the keys disk and vars.
    pub fn new_keys(&self, ctx: &Ctx, disk: &str, vars: &str) -> Result<()> {
        let (d, v) = self.both()?;
        for (b, old, new) in [(d, disk, &self.disk_key), (v, vars, &self.vars_key)] {
            let keys = [("ec", old), ("ecnew", new.as_str())];
            let open = |with: &str| format!("driver=luks,key-secret={with},{}", b.options("file.", self.token()));
            self.tool(ctx, &keys, "", &["amend", "-q", "-o", "state=active,new-secret=ecnew,iter-time=100", "--image-opts", &open("ec")])?;
            self.tool(ctx, &keys, "", &["amend", "-q", "-o", "state=inactive,old-secret=ec", "--image-opts", &open("ecnew")])?;
        }
        Ok(())
    }

    /// Where the disks can be read from, in the layout that they have.
    pub fn source(&self, ctx: &Ctx, rec: &Record, id: &str, layout: i64) -> Result<Source> {
        if layout >= SAFE {
            let (d, v) = self.both()?;
            return Ok(Source { disk: self.spec(d), vars: self.spec(v), disk_key: self.disk_key.clone(), vars_key: self.vars_key.clone(), open: vec![] });
        }
        let mut open = Vec::new();
        let mut one = |name: &str| -> Result<String> {
            let d = self.old.get(name).context("the disk of this machine is not complete on the server")?;
            let b = self.lease.old_image(ctx, d)?;
            let s = format!("driver=qcow2,encrypt.format=luks,encrypt.key-secret=ec,{}", b.options("file.", self.token()));
            open.push(b);
            Ok(s)
        };
        let (disk, vars) = (one(OLD_DISK)?, one(OLD_VARS)?);
        let key = |name: &str| hex::encode(*rec.derive(name, id));
        Ok(Source { disk, vars, disk_key: key(OLD_DISK), vars_key: key(OLD_VARS), open })
    }

    /// Copies both disks of from to the new ones, and compares them.
    pub fn copy(&self, ctx: &Ctx, from: &Source) -> Result<()> {
        let (d, v) = self.both()?;
        for (to, key, from, at) in [(d, &self.disk_key, &from.disk, &from.disk_key), (v, &self.vars_key, &from.vars, &from.vars_key)] {
            // The two disks have a key of their own.
            let keys = [("ec", at.as_str()), ("ecnew", key.as_str())];
            let to = spec(to, "ecnew", self.token(), 20);
            let args = ["convert", "-p", "-n", "-W", "-m", "16", "--image-opts", "--target-image-opts", from, &to];
            self.tool(ctx, &keys, "Making the disk safer", &args)?;
            self.equal(ctx, &keys, from, &to)?;
        }
        Ok(())
    }
}

impl Source {
    /// Copies them to files here, and compares the disk.
    pub fn copy_to(&self, x: &Images, ctx: &Ctx, disk: &Path, vars: Option<&Path>) -> Result<()> {
        let (keys, disk) = ([("ec", self.disk_key.as_str())], disk.to_string_lossy());
        x.tool(ctx, &keys, "Copying the machine to this computer", &["convert", "-p", "-W", "-m", "16", "--image-opts", "-O", "qcow2", &self.disk, &disk])?;
        x.equal(ctx, &keys, &file_spec("qcow2", &disk), &self.disk)?;
        if let Some(v) = vars {
            x.tool(ctx, &[("ec", &self.vars_key)], "", &["convert", "--image-opts", "-O", "raw", &self.vars, &v.to_string_lossy()])?;
        }
        Ok(())
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        self.open.iter().for_each(Bridge::close);
    }
}

impl Drop for Images {
    fn drop(&mut self) {
        self.beat.cancel();
        for b in [self.disk.take(), self.vars.take()].into_iter().flatten() {
            b.close();
        }
        if let Err(e) = self.lease.release(&Ctx::new().within(30 * SECOND)) {
            self.hooks.log("warn", format!("[VM] The lock on the server could not be released: {e:#}"));
        }
    }
}

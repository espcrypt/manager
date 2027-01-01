//! The disk is one file on a local NFS share (see nfs), which macOS opens as a
//! disk image.
//!
//! A program that remembers a file in a vault, such as a list of recent files,
//! lets macOS write down how to get its disk back. For this disk that would be
//! the share, and macOS would keep saying that there is a problem with the
//! server 127.0.0.1 after the vault is closed. So once the disk is there, the
//! folder around the share is shut: the file cannot be found by its path then.

use super::{Ask, Log, file_system, folder, retry};
use crate::nfs::{Served, Share};
use crate::proc::{Ctx, run};
use crate::util;
use crate::veracrypt::Volume;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const FILE: &str = "vault.img";
/// Where the share is mounted, in a folder of its own.
const SHARE: &str = "share";

pub struct Held {
    /// The disk that macOS made of the file.
    disk: Option<String>,
    dir: PathBuf,
    share: Option<Served>,
}

/// Lets this user in the folder, or nobody.
fn let_in(dir: &Path, yes: bool) {
    let mode = if yes { 0o700 } else { 0 };
    let _ = std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode));
}

fn unmount(dir: &Path, force: bool) -> Result<()> {
    let mut cmd = Command::new("/sbin/umount");
    if force {
        cmd.arg("-f");
    }
    run(&Ctx::new().within(Duration::from_secs(10)), cmd.arg(dir), None)?.text().map(drop)
}

/// Mounts the share on dir.
fn mount(ctx: &Ctx, share: &Served, dir: &Path) -> Result<()> {
    // nobrowse keeps this inner share out of Finder; only the vault itself
    // shows. Blocks of 256 KB: macOS takes 32 KB by itself, and has everything
    // saved after every 256 blocks. Nobody else changes the file, so its size
    // and time need no new look before every read. A slow server gets 30
    // seconds to answer.
    let options = format!(
        "vers=3,tcp,port={0},mountport={0},rsize=262144,wsize=262144,nolocks,noresvport,soft,intr,dumbtimer,timeo=300,actimeo=3600,nobrowse",
        share.port
    );
    let from = format!("127.0.0.1:{}", share.path);
    let out = run(ctx, Command::new("/sbin/mount_nfs").args(["-o", &options, &from]).arg(dir), None)?;
    if out.ok() {
        return Ok(());
    }
    // A normal user may not mount; ask for the administrator once.
    let line = format!("/sbin/mount_nfs -o {options} {from} {}", dir.display());
    let script = format!("do shell script {line:?} with administrator privileges");
    let asked = run(ctx, Command::new("/usr/bin/osascript").args(["-e", &script]), None);
    if !asked.as_ref().is_ok_and(|o| o.ok()) {
        bail!("mounting the vault failed: {} {}", out.both(), asked.map_or_else(|e| e.to_string(), |o| o.both()));
    }
    Ok(())
}

/// Opens the file as a disk. Gives the name of that disk, and where its
/// contents are when they are mounted.
fn attach(ctx: &Ctx, file: &Path, read_only: bool, target: Option<&str>) -> Result<(String, String)> {
    let mut cmd = Command::new("/usr/bin/hdiutil");
    cmd.args(["attach", "-plist", "-noverify", "-noautofsck", "-noautoopen", "-imagekey", "diskimage-class=CRawDiskImage"]);
    if read_only {
        cmd.arg("-readonly");
    }
    match target {
        Some(t) => cmd.args(["-mountpoint", t]),
        None => cmd.arg("-nomount"),
    };
    let out = run(ctx, cmd.arg(file), None)?.text().context("macOS could not open the vault as a disk")?;
    // Every disk is a <dict> with a name and perhaps a mount point.
    let end = out.find("</plist>").map_or(out.len(), |i| i + 8);
    let start = out.find("<plist").unwrap_or(0);
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(&out[start.min(end)..end], options)?;
    let all = |key: &str| -> Vec<String> {
        let named = |n: &roxmltree::Node| n.has_tag_name("key") && n.text() == Some(key);
        let value = |n: roxmltree::Node| n.next_sibling_element()?.text().map(String::from);
        doc.descendants().filter(named).filter_map(value).collect()
    };
    // The whole disk has the shortest name.
    let disk = all("dev-entry").into_iter().min_by_key(|d| d.len()).context("macOS did not say which disk the vault is")?;
    Ok((disk, all("mount-point").into_iter().next().unwrap_or_default()))
}

/// Mounts exFAT in the way of before macOS 15. Its new one stops on a vault with
/// clusters of 4 KB that espcrypt made before 0.0.181.
fn attach_as_before(ctx: &Ctx, file: &Path, read_only: bool, target: &str) -> Result<(String, String)> {
    let (disk, _) = attach(ctx, file, read_only, None)?;
    let options = if read_only { "nodev,nosuid,noowners,rdonly" } else { "nodev,nosuid,noowners" };
    let mounted = run(ctx, Command::new("/sbin/mount").args(["-t", "exfat", "-o", options, &disk, target]), None).and_then(|o| o.text());
    match mounted {
        Ok(_) => Ok((disk, target.into())),
        Err(e) => {
            let _ = detach(&disk, true);
            Err(e)
        }
    }
}

fn detach(disk: &str, force: bool) -> Result<bool> {
    let mut cmd = Command::new("/usr/bin/hdiutil");
    cmd.args(["detach", disk]);
    if force {
        cmd.arg("-force");
    }
    let o = run(&Ctx::new().within(Duration::from_secs(60)), &mut cmd, None)?;
    // Busy is 16. Not there at all is fine: it was ejected.
    Ok(o.ok() || !Path::new(disk).exists())
}

fn make(ctx: &Ctx, disk: &str, kind: &str, name: &str) -> Result<()> {
    let name = if name.trim().is_empty() { "Vault" } else { name.trim() };
    let short: String = name.to_uppercase().chars().filter(|c| c.is_ascii_alphanumeric() || " -_".contains(*c)).take(11).collect();
    let (tool, name) = match kind {
        "APFS" => ("/sbin/newfs_apfs", name),
        "MacOsExt" => ("/sbin/newfs_hfs", name),
        "FAT" => ("/sbin/newfs_msdos", short.as_str()),
        _ => bail!("macOS cannot make the file system {kind:?}"),
    };
    run(ctx, Command::new(tool).args(["-v", name, disk]), None)?.text().map(drop).context("making the file system failed")
}

pub fn open(ctx: &Ctx, v: Volume, ask: &Ask, _: Log) -> Result<(String, Held)> {
    // SAFETY: these only tell who runs this.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    let read_only = v.read_only;
    let exfat = file_system(&v)? == Some("exfat");
    let share = Share { name: FILE.into(), size: v.size, disk: Arc::new(v), user, group, made: util::unix_now() as u32, read_only };
    let (share, dir) = (share.serve()?, folder()?);
    let inner = dir.join(SHARE);
    let mounted = std::fs::create_dir(&inner).map_err(Into::into).and_then(|()| mount(ctx, &share, &inner));
    let mut held = Held { disk: None, dir, share: Some(share) };
    let start = || {
        mounted?;
        let file = inner.join(FILE);
        if !ask.format.is_empty() {
            let (disk, _) = attach(ctx, &file, false, None)?;
            held.disk = Some(disk.clone());
            make(ctx, &disk, &ask.format, &ask.name)?;
            if !retry(9, || detach(&disk, false))? {
                bail!("macOS does not let go of the new vault");
            }
        }
        let (disk, at) = match attach(ctx, &file, read_only, Some(&ask.target)) {
            Err(e) if exfat => attach_as_before(ctx, &file, read_only, &ask.target).map_err(|_| e)?,
            r => r?,
        };
        held.disk = Some(disk);
        if at.is_empty() {
            bail!("macOS does not know the file system in this vault");
        }
        let_in(&held.dir, false);
        Ok(at)
    };
    match start() {
        Ok(at) => Ok((at, held)),
        Err(e) => {
            let _ = held.close("", true);
            Err(e)
        }
    }
}

impl Held {
    pub fn close(&mut self, _: &str, force: bool) -> Result<bool> {
        if let Some(d) = &self.disk {
            if !retry(3, || detach(d, false))? && !(force && detach(d, true)?) {
                if !force {
                    return Ok(false);
                }
                bail!("macOS does not let go of the vault");
            }
            self.disk = None;
        }
        if self.share.is_some() {
            let_in(&self.dir, true);
            let inner = self.dir.join(SHARE);
            let gone = retry(9, || Ok(unmount(&inner, false).is_ok()))? || unmount(&inner, true).is_ok();
            self.share = None;
            if gone {
                let _ = std::fs::remove_dir(&inner);
                let _ = std::fs::remove_dir(&self.dir);
            }
        }
        Ok(true)
    }
}

/// Takes away what an espcrypt that is gone left mounted there.
pub fn drop_folder(dir: &Path) {
    // The disk that macOS made of the file still waits for an answer.
    let info = run(&Ctx::new().within(Duration::from_secs(20)), Command::new("/usr/bin/hdiutil").arg("info"), None);
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let mut ours = false;
    for line in info.map(|o| o.out).unwrap_or_default().lines() {
        if line.starts_with("image-path") {
            ours = line.contains(&*name);
        } else if let Some(disk) = line.split_whitespace().next().filter(|d| ours && d.starts_with("/dev/disk")) {
            let _ = detach(disk, true);
            ours = false;
        }
    }
    let_in(dir, true);
    let _ = unmount(&dir.join(SHARE), true);
    // Up to 0.0.140 the share was on the folder itself.
    let _ = unmount(dir, true);
}

pub use super::is_mount_point as there;

/// Everything here works without a helper.
pub fn is_helper(_: &[String]) -> bool {
    false
}

pub fn run_helper(_: &[String]) -> i32 {
    1
}

pub fn remove_helper() -> Result<()> {
    Ok(())
}

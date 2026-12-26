use super::{Attached, FILE, folder};
use crate::nfs::Share;
use crate::proc::{Ctx, run};
use crate::server::live::LiveDisk;
use crate::util;
use anyhow::{Result, bail};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn unmount(dir: &Path, force: bool) -> Result<()> {
    let mut cmd = Command::new("/sbin/umount");
    if force {
        cmd.arg("-f");
    }
    run(&Ctx::new().within(Duration::from_secs(10)), cmd.arg(dir), None)?.text().map(drop)
}

/// Serves the live disk as one file on a local NFS share and mounts it.
pub fn attach(ctx: &Ctx, _id: &str, _name: &str, disk: &Arc<LiveDisk>, _log: impl Fn(String) + Send + Sync + 'static) -> Result<Attached> {
    // SAFETY: these only tell who runs this.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    let share = Share { name: FILE.into(), size: disk.size(), disk: disk.clone(), user, group, made: util::unix_now() as u32 }.serve()?;
    let dir = folder()?;
    // nobrowse keeps this inner share out of Finder; only the vault itself
    // shows. Blocks of 256 KB, which is what VeraCrypt asks for: macOS takes 32
    // KB by itself, and has everything saved on the server after every 256
    // blocks. Nobody else changes the file, so its size and time need no new
    // look before every read. A slow server gets 30 seconds to answer.
    let options = format!(
        "vers=3,tcp,port={0},mountport={0},rsize=262144,wsize=262144,nolocks,noresvport,soft,intr,dumbtimer,timeo=300,actimeo=3600,nobrowse",
        share.port
    );
    let out = run(ctx, Command::new("/sbin/mount_nfs").args(["-o", &options, "127.0.0.1:/"]).arg(&dir), None)?;
    if !out.ok() {
        // A normal user may not mount; ask for the administrator once.
        let line = format!("/sbin/mount_nfs -o {options} 127.0.0.1:/ {}", dir.display());
        let script = format!("do shell script {line:?} with administrator privileges");
        let asked = run(ctx, Command::new("/usr/bin/osascript").args(["-e", &script]), None);
        if !asked.as_ref().is_ok_and(|o| o.ok()) {
            let _ = std::fs::remove_dir(&dir);
            bail!("mounting the live disk failed: {} {}", out.both(), asked.map_or_else(|e| e.to_string(), |o| o.both()));
        }
    }
    let device = dir.join(FILE).to_string_lossy().into_owned();
    let detach = move || {
        let mut r = unmount(&dir, false);
        for _ in 0..9 {
            if r.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
            r = unmount(&dir, false);
        }
        let r = r.or_else(|_| unmount(&dir, true));
        drop(share);
        if r.is_ok() {
            let _ = std::fs::remove_dir(&dir);
        }
        r
    };
    Ok(Attached { device, detach: Box::new(detach) })
}

/// Takes away the mount of an espcrypt that is gone.
pub fn drop_folder(dir: &Path) {
    let _ = unmount(dir, true);
}

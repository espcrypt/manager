use super::{Attached, folder};
use crate::elevate;
use crate::iscsi::Target;
use crate::proc::Ctx;
use crate::server::live::LiveDisk;
use crate::server::new_session;
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Runs with administrator rights, once per vault: the iSCSI initiator of
/// Windows needs those. It signs in to our target, says which disk came, and
/// stays until the vault is closed or this process ends; then it signs out.
const SCRIPT: &str = include_str!("attach.ps1");

/// The folder of every disk that is connected now.
static ATTACHED: Mutex<Vec<(String, PathBuf)>> = Mutex::new(Vec::new());

/// Says on which drive letter the disk was mounted, so that it can be taken
/// away when this process is ended by force.
pub fn mounted(device: &str, letter: &str) {
    if let Some((_, dir)) = ATTACHED.lock().iter().find(|(d, _)| d == device) {
        let _ = std::fs::write(dir.join("letter"), letter.trim_end_matches(':'));
    }
}

pub fn drop_folder(_: &Path) {}

/// Offers the disk to Windows and connects it.
pub fn attach(ctx: &Ctx, id: &str, _name: &str, disk: &Arc<LiveDisk>, log: impl Fn(String) + Send + Sync + 'static) -> Result<Attached> {
    let mut serial = format!("ESPV{}", id.to_uppercase());
    serial.truncate(20);
    let iqn = format!("iqn.2026-12.nl.espcrypt:{}-{}", id.to_lowercase(), &new_session()[..8]);
    let target = Target { iqn: iqn.clone(), serial: serial.clone(), size: disk.size(), disk: disk.clone(), log: Box::new(log) }.serve()?;
    let dir = folder()?;
    let put = |name: &str, text: &str| std::fs::write(dir.join(name), text);
    let get = |name: &str| std::fs::read_to_string(dir.join(name)).map(|s| s.trim().to_string()).unwrap_or_default();
    let connect = || {
        put("attach.ps1", SCRIPT)?;
        let (script, folder) = (dir.join("attach.ps1"), dir.to_string_lossy());
        let (script, port, owner) = (script.to_string_lossy(), target.port.to_string(), std::process::id().to_string());
        #[rustfmt::skip]
        let args = [
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", &script, "-Dir", &folder,
            "-Port", &port, "-Iqn", &iqn, "-Serial", &serial, "-Owner", &owner,
        ];
        let Some(run) = elevate::start("powershell.exe", &args).context("Windows could not connect the vault")? else {
            bail!("opening a vault live needs administrator rights once per opening (the Windows iSCSI connection); the request was declined");
        };
        let start = Instant::now();
        loop {
            // Asked first, so that its last words are read after it ended.
            let ended = run.code().is_some();
            let (device, error) = (get("device"), get("error"));
            if !device.is_empty() {
                return Ok(device);
            }
            if !error.is_empty() {
                bail!("Windows could not connect the vault: {error}");
            }
            if ended {
                bail!("Windows could not connect the vault: PowerShell stopped at once");
            }
            if start.elapsed() > Duration::from_secs(120) || !ctx.sleep(Duration::from_millis(200)) {
                put("stop", "")?;
                bail!("Windows did not connect the vault in time");
            }
        }
    };
    let device = match connect() {
        Ok(d) => d,
        Err(e) => {
            drop(target);
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    ATTACHED.lock().push((device.clone(), dir.clone()));
    let mine = device.clone();
    let detach = move || {
        ATTACHED.lock().retain(|(d, _)| *d != mine);
        let _ = std::fs::write(dir.join("stop"), "");
        let start = Instant::now();
        while !dir.join("done").exists() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(200));
        }
        drop(target);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    };
    Ok(Attached { device, detach: Box::new(detach) })
}

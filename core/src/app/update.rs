//! Bringing the app itself to a newer version.

use super::*;
use crate::release::{self, VERSION};
use crate::{config, machine};
use anyhow::{Context, bail};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Update {
    pub latest: String,
    pub available: bool,
    pub notes: String,
    pub url: String,
}

/// The script that runs the installer leaves here how that went.
fn result_file() -> PathBuf {
    config::dir().join("update-result.txt")
}

impl App {
    pub fn check_for_update(&self) -> Result<Update> {
        let r = release::latest()?.unwrap_or_default();
        let u = Update { latest: r.version().into(), available: r.app().is_some() && release::newer(r.version()), notes: r.notes, url: r.url };
        *self.update.lock() = Some(u.clone());
        Ok(u)
    }

    /// What was last found.
    pub fn update(&self) -> Option<Update> {
        self.update.lock().clone()
    }

    pub(super) fn watch_updates(&self) {
        let mut wait = secs(15);
        while self.ctx.sleep(wait) {
            wait = secs(6 * 3600);
            if self.settings().no_auto_update {
                continue;
            }
            if let Ok(u) = self.check_for_update()
                && u.available
            {
                say!(self, "info", "[Update] espcrypt {} is available (this is {VERSION})", u.latest);
                self.emit(Event::Update);
            }
        }
    }

    pub fn install_update(&self) -> Result<()> {
        if self.web {
            bail!("stop espcrypt --web and run: espcrypt self-update");
        }
        let Some(_one) = self.updating.try_lock() else {
            bail!("an update is already being installed");
        };
        let r = release::latest()?.filter(|r| release::newer(r.version())).context("espcrypt is up to date")?;
        let Some(asset) = r.app() else {
            bail!("automatic updates are available on macOS and Windows; download the new version from the releases page");
        };
        let dir = tempfile::Builder::new().prefix("espcrypt-update-").tempdir()?;
        let file = dir.path().join(&asset.name);
        let text = format!("Downloading espcrypt {}…", r.version());
        asset.download(&self.ctx, &file, |n, all| self.progress("update", n, all, &text))?;
        say!(self, "info", "[Update] Downloaded {}; installing", asset.name);
        self.lock_all_vaults().context("close the open vaults first")?;
        if cfg!(windows) && machine::any_running() {
            bail!("shut down the machines that run from a server first: Windows cannot replace espcrypt while they run");
        }
        install(&self.ctx, &file, r.version())?;
        // The script needs it.
        let _ = dir.keep();
        say!(self, "info", "[Update] Installing; the app restarts when done");
        self.go(|a| {
            std::thread::sleep(Duration::from_millis(500));
            a.front.quit();
        });
        Ok(())
    }

    pub(super) fn report_update(&self) {
        // Version 0.0.135 and before wrote it in the letters of the computer.
        let Ok(left) = std::fs::read(result_file()) else { return };
        let _ = std::fs::remove_file(result_file());
        let left = String::from_utf8_lossy(&left);
        let left = left.trim_start_matches('\u{feff}').trim();
        let words: Vec<&str> = left.split_whitespace().collect();
        let (level, text) = match &words[..] {
            ["error", ..] => ("error", format!("The installer did not run: {}", &left[5..].trim())),
            ["exit", "0", v, ..] if release::newer(v) => {
                ("error", format!("espcrypt {v} was not put in place, because the app was still in use. Close your browser and try again"))
            }
            ["exit", "0", ..] => ("info", format!("espcrypt {VERSION} was installed")),
            _ => ("error", format!("The installer failed ({left}). Close your browser and try again")),
        };
        self.log(level, format!("[Update] {text}"));
    }
}

/// Starts what puts the new version in place once this one ended.
#[cfg(windows)]
fn install(_: &Ctx, setup: &Path, version: &str) -> Result<()> {
    // It becomes part of a script.
    if version.contains(|c: char| c != '.' && !c.is_ascii_digit()) {
        bail!("{version:?} is not a version");
    }
    let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "''"));
    let (pid, setup_, exe, result) = (std::process::id(), q(setup), q(&std::env::current_exe()?), q(&result_file()));
    let text = format!(
        "$ErrorActionPreference = 'Continue'
Wait-Process -Id {pid} -Timeout 60 -ErrorAction SilentlyContinue
try {{
  $p = Start-Process -FilePath {setup_} -ArgumentList '/S' -Wait -PassThru
  Set-Content -Encoding UTF8 -Path {result} -Value ('exit ' + $p.ExitCode + ' {version}')
}} catch {{
  Set-Content -Encoding UTF8 -Path {result} -Value ('error ' + $_.Exception.Message)
}}
Start-Process -FilePath {exe}
"
    );
    let script = setup.with_file_name("install.ps1");
    // With a mark that tells PowerShell it is UTF-8.
    std::fs::write(&script, format!("\u{feff}{text}"))?;
    crate::util::hidden("powershell.exe").args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"]).arg(script).spawn()?;
    Ok(())
}

#[cfg(not(windows))]
fn install(ctx: &Ctx, zip: &Path, _: &str) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let new = release::unpack_app(ctx, zip, zip.parent().context("no folder")?)?;
    let exe = std::env::current_exe()?;
    let old = exe.ancestors().nth(3).filter(|p| p.extension().is_some_and(|e| e == "app"));
    let old = old.context("updates work for the installed app, not for a development build")?;
    // Up to version 0.0.102 it was called ESP Crypt.
    let to = old.with_file_name("espcrypt.app");
    let script = r#"while kill -0 "$1" 2>/dev/null; do sleep 0.3; done
rm -rf "$2" "$4" && mv "$3" "$4" && xattr -dr com.apple.quarantine "$4" 2>/dev/null; open "$4""#;
    let mut c = std::process::Command::new("/bin/sh");
    c.args(["-c", script, "sh", &std::process::id().to_string()]).args([old, &new, &to]);
    // Else it ends together with this app.
    c.process_group(0).spawn()?;
    Ok(())
}

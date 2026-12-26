//! `espcrypt self-update` and `espcrypt app-update`.

use crate::common::*;
use crate::filetypes;
use anyhow::{Context, Result, bail};
use espcrypt_core::proc::Ctx;
use espcrypt_core::release::{self, Asset, Release, VERSION};
use espcrypt_core::util::hidden;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn latest() -> Result<Release> {
    release::latest()?.context("there is no release yet")
}

/// Whether there is something newer; a build of your own always takes it.
fn current(r: &Release) -> bool {
    VERSION != "dev" && !release::newer(r.version())
}

fn get(a: &Asset) -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::Builder::new().prefix("espcrypt-update-").tempdir()?;
    let file = dir.path().join(&a.name);
    let text = format!("Downloading {}…", a.name);
    let done = a.download(&Ctx::new().within(Duration::from_secs(600)), &file, |n, all| report(&text, n, all));
    end_report();
    done.map(|()| (dir, file))
}

pub fn itself(a: &[String]) -> Result<()> {
    let r = latest()?;
    if current(&r) {
        out!("espcrypt {VERSION} is up to date");
        return Ok(());
    }
    if sub(a, "check").0 == "check" {
        out!("espcrypt {} is available (this is {VERSION}); `espcrypt self-update` installs it", r.version());
        return Ok(());
    }
    let a = r.command().with_context(|| format!("release {} has no espcrypt for this computer", r.tag))?;
    let (dir, file) = get(a)?;
    let program = release::unpack_command(&file)?;
    let to = replace(&program)?;
    drop(dir);
    filetypes::renew(&to);
    out!("espcrypt {} installed in {}; start it again to use it", r.version(), to.display());
    Ok(())
}

/// Puts the new program where this one is: next to it first, then renamed over
/// it. On Windows the running file is moved aside for that.
fn replace(program: &[u8]) -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    // The plain form of the path, without \\?\ in front on Windows.
    let exe = if cfg!(windows) { exe } else { exe.canonicalize().unwrap_or(exe) };
    let beside = |end: &str| {
        let mut name = exe.file_name().unwrap_or_default().to_os_string();
        name.push(end);
        exe.with_file_name(name)
    };
    let new = if cfg!(windows) { exe.with_extension("new.exe") } else { beside(".new") };
    let put = || -> Result<()> {
        std::fs::write(&new, program).with_context(|| format!("cannot write next to {}: run this again as administrator (sudo)", exe.display()))?;
        #[cfg(unix)]
        std::fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        let said = hidden(&new).arg("version").output();
        if !said.is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"espcrypt")) {
            bail!("the downloaded espcrypt does not run on this computer");
        }
        if cfg!(windows) {
            let old = beside(".old");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&exe, &old)?;
            return std::fs::rename(&new, &exe).inspect_err(|_| drop(std::fs::rename(&old, &exe))).map_err(Into::into);
        }
        Ok(std::fs::rename(&new, &exe)?)
    };
    put().inspect_err(|_| drop(std::fs::remove_file(&new)))?;
    Ok(exe)
}

pub fn app() -> Result<()> {
    if release::APP.is_none() {
        bail!("the app updates itself on macOS and Windows; on Linux run the install script again");
    }
    let r = latest()?;
    let a = r.app().with_context(|| format!("release {} has no app for this computer", r.tag))?;
    sure_on(None, &format!("The espcrypt app is closed and replaced by version {}. Close your vaults first.", r.version()))?;
    let (dir, file) = get(a)?;
    let to = put_app(dir.path(), &file)?;
    out!("espcrypt app {} installed{to}", r.version());
    Ok(())
}

/// Its installer closes the app, after its open vaults are saved.
#[cfg(windows)]
fn put_app(_: &Path, file: &Path) -> Result<String> {
    let run = espcrypt_core::elevate::start(&file.to_string_lossy(), &["/S"])?.context("the installer was not allowed to run")?;
    match run.code() {
        Some(0) => Ok(String::new()),
        code => bail!("the installer failed ({})", code.map_or("no answer".into(), |c| c.to_string())),
    }
}

#[cfg(not(windows))]
fn put_app(dir: &Path, file: &Path) -> Result<String> {
    let new = release::unpack_app(&Ctx::new(), file, dir)?;
    let home = std::env::home_dir().unwrap_or_default().join("Applications/espcrypt.app");
    let places = [PathBuf::from("/Applications/espcrypt.app"), home, "/Applications/ESP Crypt.app".into()];
    let old = places.iter().find(|p| p.exists()).unwrap_or(&places[0]);
    for name in ["espcrypt", "ESP Crypt"] {
        let _ = hidden("pkill").args(["-f", &format!("/{name}.app/Contents/MacOS/")]).output();
    }
    std::thread::sleep(Duration::from_secs(1));
    let to = old.with_file_name("espcrypt.app");
    let run = |c: &mut std::process::Command| -> Result<()> {
        let o = c.output()?;
        if !o.status.success() {
            bail!("installing failed: {}", String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(())
    };
    if old.exists() {
        std::fs::remove_dir_all(old).with_context(|| format!("cannot replace {}", old.display()))?;
    }
    run(hidden("ditto").arg(new).arg(&to))?;
    let _ = hidden("xattr").args(["-dr", "com.apple.quarantine"]).arg(&to).output();
    let _ = hidden("open").arg(&to).spawn();
    Ok(format!(" in {}", to.display()))
}

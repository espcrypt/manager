//! The releases of this app on GitHub.

use crate::proc::{Ctx, run};
use crate::util::hidden;
use crate::{firmware, http, util};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Of this build. One that was not made by the release workflow is "dev".
pub const VERSION: &str = match option_env!("ESPCRYPT_VERSION") {
    Some(v) => v,
    None => "dev",
};

/// How the file with the app for this computer ends.
pub const APP: Option<&str> = if cfg!(windows) {
    Some("-windows-x64-setup.exe")
} else if cfg!(target_os = "macos") {
    Some("-macOS-universal.zip")
} else {
    None
};

/// The same for the command.
const COMMAND: &str = if cfg!(target_os = "macos") {
    "-macOS-universal.tar.gz"
} else if cfg!(windows) {
    if cfg!(target_arch = "aarch64") { "-windows-arm64.zip" } else { "-windows-x64.zip" }
} else if cfg!(target_arch = "aarch64") {
    "-linux-arm64.tar.gz"
} else if cfg!(target_arch = "arm") {
    "-linux-armv7.tar.gz"
} else {
    "-linux-x64.tar.gz"
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Release {
    #[serde(rename = "tag_name")]
    pub tag: String,
    #[serde(rename = "body")]
    pub notes: String,
    #[serde(rename = "html_url")]
    pub url: String,
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Asset {
    pub name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
    pub size: i64,
}

/// The newest one, or None before the first.
pub fn latest() -> Result<Option<Release>> {
    let headers = [("Accept", "application/vnd.github+json"), ("User-Agent", "espcrypt")];
    let url = "https://api.github.com/repos/espcrypt/manager/releases/latest";
    match http::with_headers(url, &headers, Duration::from_secs(15), 16 << 20).context("could not reach GitHub")? {
        (200, b) => Ok(Some(util::from_json(&b)?)),
        (404, _) => Ok(None),
        (n, _) => bail!("GitHub answered {n}"),
    }
}

/// Whether a version is newer than this one.
pub fn newer(v: &str) -> bool {
    VERSION != "dev" && firmware::newer(v, VERSION)
}

impl Release {
    pub fn version(&self) -> &str {
        self.tag.trim_start_matches('v')
    }

    pub fn find(&self, start: &str, end: &str) -> Option<&Asset> {
        let ours = |a: &&Asset| a.url.starts_with("https://github.com/espcrypt/manager/releases/download/");
        self.assets.iter().filter(ours).find(|a| a.name.starts_with(start) && a.name.ends_with(end))
    }

    /// The app for this computer.
    pub fn app(&self) -> Option<&Asset> {
        self.find("espcrypt-", APP?)
    }

    /// The command for this computer.
    pub fn command(&self) -> Option<&Asset> {
        self.find("espcrypt-cli-", COMMAND)
    }
}

impl Asset {
    pub fn download(&self, ctx: &Ctx, to: &Path, mut progress: impl FnMut(i64, i64)) -> Result<()> {
        http::download(ctx, &self.url, to, |n, all| progress(n, if self.size > 0 { self.size } else { all }))?;
        if self.size > 0 && std::fs::metadata(to)?.len() != self.size as u64 {
            bail!("download incomplete");
        }
        Ok(())
    }
}

/// Unpacks the app for a Mac.
pub fn unpack_app(ctx: &Ctx, zip: &Path, dir: &Path) -> Result<PathBuf> {
    let out = run(ctx, hidden("ditto").args(["-x", "-k"]).arg(zip).arg(dir), None)?;
    if !out.ok() {
        bail!("unpacking the update failed: {}", out.both());
    }
    let app = dir.join("espcrypt.app");
    if !app.exists() {
        bail!("the update does not contain the espcrypt app");
    }
    Ok(app)
}

/// Takes the program out of the archive of the command.
pub fn unpack_command(archive: &Path) -> Result<Vec<u8>> {
    const MOST: u64 = 200 << 20;
    let mut out = Vec::new();
    if cfg!(windows) {
        let data = std::fs::read(archive)?;
        let all = crate::zip::entries(&data)?;
        let e = all.iter().find(|e| util::base(&e.name) == "espcrypt.exe").context("the archive has no espcrypt.exe")?;
        return e.read();
    }
    let mut all = tar::Archive::new(flate2::read::GzDecoder::new(std::fs::File::open(archive)?));
    for e in all.entries()? {
        let mut e = e?;
        if e.header().entry_type().is_file() && e.path()?.file_name().is_some_and(|n| n == "espcrypt") {
            e.by_ref().take(MOST).read_to_end(&mut out)?;
            return Ok(out);
        }
    }
    bail!("the archive has no espcrypt")
}

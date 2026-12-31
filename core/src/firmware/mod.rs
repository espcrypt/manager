//! The signed espcrypt firmware releases: getting, checking and installing
//! them.

mod flash;

pub use espcrypt_shared::firmware::*;
pub use flash::*;

use crate::board::Status;
use crate::{config, http};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    dir: Option<(PathBuf, String)>,
    checked: Option<Instant>,
    failed: Option<String>,
}

static STATE: Mutex<State> = Mutex::new(State { dir: None, checked: None, failed: None });

fn cache_dir() -> PathBuf {
    config::dir().join("firmware")
}

/// The folder with the images of the newest release, and its tag. Without
/// internet it is the newest one from before.
pub fn dir() -> Result<(PathBuf, String)> {
    if let Some(d) = std::env::var_os("ESPCRYPT_FIRMWARE_DIR").filter(|d| !d.is_empty()) {
        return Ok((d.into(), "local".into()));
    }
    let mut s = STATE.lock();
    // A good check counts for 30 minutes; after a failed one the next call
    // tries again after 2 minutes.
    let wait = Duration::from_secs(if s.failed.is_some() { 120 } else { 1800 });
    if let (Some(d), Some(at)) = (&s.dir, s.checked)
        && at.elapsed() < wait
    {
        return Ok(d.clone());
    }
    s.checked = Some(Instant::now());
    // The API allows 60 requests per hour per address; the download links on
    // github.com have no such limit.
    let got = download_with_api().or_else(|e| download_without_api().map_err(|e2| anyhow!("{e:#}; without the API: {e2:#}")));
    match got {
        Ok(d) => {
            s.failed = None;
            s.dir = Some(d.clone());
            Ok(d)
        }
        Err(e) => {
            s.failed = Some(format!("{e:#}"));
            if s.dir.is_none() {
                s.dir = newest_cached();
            }
            s.dir.clone().ok_or_else(|| anyhow!("could not download the firmware from github.com/{REPO}: {e:#}"))
        }
    }
}

/// Why the last check for a newer release failed, if it did.
pub fn last_error() -> Option<String> {
    STATE.lock().failed.clone()
}

fn good_tag(tag: &str) -> Result<()> {
    let digits = tag.strip_prefix('v').unwrap_or("");
    if digits.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return Ok(());
    }
    bail!("unexpected release tag {tag:?}")
}

fn fetch(url: &str) -> Result<Vec<u8>> {
    http::get(url, Duration::from_secs(180), 16 << 20)
}

fn download_without_api() -> Result<(PathBuf, String)> {
    let to = http::redirect(&format!("https://github.com/{REPO}/releases/latest"), Duration::from_secs(30))?;
    let tag = to.rsplit_once("/tag/").ok_or_else(|| anyhow!("unexpected redirect {to:?}"))?.1.to_string();
    good_tag(&tag)?;
    let dir = cache_dir().join(&tag);
    if dir.join("SHA256SUMS").exists() {
        return Ok((dir, tag));
    }
    let base = format!("https://github.com/{REPO}/releases/download/{tag}/");
    let sums = fetch(&(base.clone() + "SHA256SUMS"))?;
    store(dir, tag, &sums, |name| fetch(&(base.clone() + name)))
}

/// A release on GitHub.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct GitHubRelease {
    #[serde(rename = "tag_name")]
    pub tag: String,
    pub body: String,
    pub html_url: String,
    pub draft: bool,
    pub prerelease: bool,
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Asset {
    pub name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
    pub size: u64,
}

fn download_with_api() -> Result<(PathBuf, String)> {
    let rel: GitHubRelease =
        http::get_json(&format!("https://api.github.com/repos/{REPO}/releases/latest"), Duration::from_secs(60))?;
    good_tag(&rel.tag)?;
    let dir = cache_dir().join(&rel.tag);
    if dir.join("SHA256SUMS").exists() {
        return Ok((dir, rel.tag));
    }
    let prefix = format!("https://github.com/{REPO}/releases/download/");
    let url = |name: &str| rel.assets.iter().find(|a| a.name == name && a.url.starts_with(&prefix)).map(|a| a.url.clone());
    let sums = fetch(&url("SHA256SUMS").ok_or_else(|| anyhow!("the release has no SHA256SUMS"))?)?;
    store(dir, rel.tag.clone(), &sums, |name| fetch(&url(name).ok_or_else(|| anyhow!("the release lacks {name}"))?))
}

/// Checks every image (SHA256SUMS and signature) and moves the complete
/// release into the cache only when all of them pass.
fn store(dir: PathBuf, tag: String, sums: &[u8], fetch: impl Fn(&str) -> Result<Vec<u8>>) -> Result<(PathBuf, String)> {
    let want = parse_sums(&String::from_utf8_lossy(sums));
    if want.is_empty() {
        bail!("SHA256SUMS is empty");
    }
    let tmp = cache_dir().join(format!(".download-{}", hex::encode(crate::util::random::<6>())));
    fs::create_dir_all(&tmp)?;
    let done = (|| {
        for (name, sum) in &want {
            let b = fetch(name)?;
            if hex::encode(Sha256::digest(&b)) != *sum {
                bail!("{name} does not match SHA256SUMS");
            }
            check_signature(name, &b)?;
            fs::write(tmp.join(name), b)?;
        }
        fs::write(tmp.join("SHA256SUMS"), sums)?;
        let _ = fs::remove_dir_all(&dir);
        Ok(fs::rename(&tmp, &dir)?)
    })();
    let _ = fs::remove_dir_all(&tmp);
    done.map(|()| (dir, tag))
}

fn newest_cached() -> Option<(PathBuf, String)> {
    let mut best: Option<(PathBuf, String)> = None;
    for e in fs::read_dir(cache_dir()).ok()?.flatten() {
        let tag = e.file_name().to_string_lossy().into_owned();
        if tag.starts_with('v') && e.path().join("SHA256SUMS").exists() && best.as_ref().is_none_or(|(_, b)| newer(&tag, b)) {
            best = Some((e.path(), tag));
        }
    }
    best
}

/// The update for a board, of the newest release.
pub fn update_for(st: &Status) -> Option<Vec<u8>> {
    let image = |wide| image(&st.chip, of(st), wide, "ota");
    image(st.wide()).or_else(|| image(false))
}

/// An image of the newest release; kind is "factory" or "ota".
pub fn image(chip: &str, firmware: &str, wide: bool, kind: &str) -> Option<Vec<u8>> {
    let (dir, _) = dir().ok()?;
    let name = file_name(chip, firmware, wide, kind)?;
    let b = fs::read(dir.join(&name)).ok()?;
    check_signature(&name, &b).ok()?;
    Some(b)
}

/// The secure boot bootloader for a chip of the newest release, checked
/// against SHA256SUMS and the release signing key.
pub fn secure_bootloader(chip: &str) -> Result<(Vec<u8>, String)> {
    if secure_boot_chip(chip).is_none() {
        bail!("there is no secure boot for the {chip} here");
    }
    let (dir, release) = dir()?;
    let name = chip_file(chip) + "-secure-bootloader.bin";
    let b = fs::read(dir.join(&name)).map_err(|_| anyhow!("release {release} has no secure boot bootloader for the {chip}"))?;
    check_signature(&name, &b)?;
    check_bootloader(&b, chip)?;
    Ok((b, release))
}

/// Every firmware in the newest release (or the newest one from before).
pub fn list() -> Result<Vec<Release>> {
    let (_, release) = dir()?;
    let mut out = Vec::new();
    for (fw, wide) in [(LITE, false), (FULL, false), (CYD, true), (CYD, false)] {
        for chip in ["ESP32", "ESP32-C3", "ESP32-C6", "ESP32-S3"] {
            let Some(factory) = image(chip, fw, wide, "factory") else { continue };
            let ota = image(chip, fw, wide, "ota");
            let (version, built) = app_description(factory.get(factory_app_offset(&factory)..).unwrap_or(&[]));
            out.push(Release {
                firmware: fw.into(),
                chip: chip.into(),
                version,
                built,
                size: factory.len(),
                release: release.clone(),
                bootable: factory_bootable(&factory) && ota.as_ref().is_none_or(|o| has_app_descriptor(o)),
                ota: ota.is_some(),
                wide,
            });
        }
    }
    Ok(out)
}

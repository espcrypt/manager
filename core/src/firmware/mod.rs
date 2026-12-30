//! The signed espcrypt firmware releases: getting, checking and installing
//! them.

mod flash;

pub use flash::*;

use crate::board::Status;
use crate::keys::PublicKey;
use crate::{config, http};
use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const REPO: &str = "espcrypt/firmware";
const SIGNING_KEY: &str = "f7e7305c8a6c183a6c964dcbf19de709212fa02e5b38bb04558983baa01f4e56";

pub const LITE: &str = "espcrypt lite";
pub const FULL: &str = "espcrypt";
/// For the ESP32 board with a touch screen.
pub const CYD: &str = "espcrypt cyd";
/// The old firmware with only passkeys.
pub const PASSKEY: &str = "passkey";

/// The name of a firmware as people see it.
pub fn display_name(fw: &str) -> &'static str {
    match fw {
        FULL | "vaultkey" => "espcrypt",
        CYD => "espcrypt CYD",
        PASSKEY => "legacy passkey",
        _ => "espcrypt lite",
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Release {
    pub firmware: String,
    pub chip: String,
    pub version: String,
    pub built: String,
    pub size: usize,
    pub release: String,
    pub ota: bool,
    /// False for images the ESP-IDF bootloader would refuse; the app never
    /// installs those.
    pub bootable: bool,
    /// For a board with a screen that has the layout with more room for it.
    pub wide: bool,
}

/// The release for a board. The firmware for boards with a screen only fits in
/// the layout with more room; one that does not have that yet first gets the
/// last version from before, which goes over to it.
pub fn release_for<'a>(list: &'a [Release], chip: &str, st: &Status) -> Option<&'a Release> {
    let own = |wide| list.iter().find(|r| r.chip == chip && r.firmware == of(st) && r.wide == wide);
    own(st.wide()).or_else(|| own(false))
}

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

fn chip_file(chip: &str) -> String {
    chip.trim().replace('-', "").to_lowercase()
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

fn parse_sums(text: &str) -> BTreeMap<String, String> {
    let line = |l: &str| {
        let (sum, name) = l.split_once(char::is_whitespace)?;
        let name = name.trim().trim_start_matches('*');
        let good = sum.len() == 64 && name.ends_with(".bin") && !name.contains(['/', '\\', ' ', ':']);
        good.then(|| (name.to_string(), sum.to_lowercase()))
    };
    text.lines().filter_map(line).collect()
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

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |x| u32::from_le_bytes(x.try_into().expect("4 bytes")))
}

fn verify_signature(img: &[u8]) -> Result<()> {
    let back = |b: &[u8]| b.iter().rev().copied().collect::<Vec<u8>>();
    let app = factory_app_offset(img);
    let mut off = 0x1000;
    while off + 1216 <= img.len() {
        let b = &img[off..];
        // Only where a signature can be: all of it before that is hashed then.
        let digest = || [0, app].into_iter().filter(|from| *from < off).map(|from| Sha256::digest(&img[from..off])).find(|d| d[..] == b[4..36]);
        if b[..2] == [0xE7, 0x02]
            && let Some(digest) = digest()
        {
            let n: Vec<u8> = back(&b[36..420]).into_iter().skip_while(|x| *x == 0).collect();
            if hex::encode(Sha256::digest(&n)) != SIGNING_KEY {
                bail!("the firmware is signed with an unknown key");
            }
            let e = le32(b, 420).to_be_bytes().into_iter().skip_while(|x| *x == 0).collect();
            if !(PublicKey::Rsa { n, e }).verify_pss(&digest, &back(&b[812..1196])) {
                bail!("the firmware signature is not valid");
            }
            return Ok(());
        }
        off += 0x1000;
    }
    bail!("the firmware is not signed")
}

pub fn check_signature(name: &str, b: &[u8]) -> Result<()> {
    verify_signature(b).with_context(|| name.to_string())
}

/// The update for a board, of the newest release.
pub fn update_for(st: &Status) -> Option<Vec<u8>> {
    let image = |wide| image(&st.chip, of(st), wide, "ota");
    image(st.wide()).or_else(|| image(false))
}

/// An image of the newest release; kind is "factory" or "ota".
pub fn image(chip: &str, firmware: &str, wide: bool, kind: &str) -> Option<Vec<u8>> {
    let (dir, _) = dir().ok()?;
    let asset = match firmware {
        LITE => "espcrypt-lite",
        FULL => "espcrypt",
        CYD if wide => "espcrypt-cyd-wide",
        CYD => "espcrypt-cyd",
        _ if wide => return None,
        other => other,
    };
    let name = format!("{}-{asset}-{kind}.bin", chip_file(chip));
    let b = fs::read(dir.join(&name)).ok()?;
    check_signature(&name, &b).ok()?;
    Some(b)
}

/// The chip id in the images of the chips that have a secure boot bootloader.
pub fn secure_boot_chip(chip: &str) -> Option<u8> {
    match chip {
        "ESP32-S3" => Some(9),
        "ESP32-C3" => Some(5),
        _ => None,
    }
}

/// The secure boot bootloader for a chip of the newest release, checked
/// against SHA256SUMS and the release signing key.
pub fn secure_bootloader(chip: &str) -> Result<(Vec<u8>, String)> {
    let id = secure_boot_chip(chip).ok_or_else(|| anyhow!("there is no secure boot for the {chip} here"))?;
    let (dir, release) = dir()?;
    let name = chip_file(chip) + "-secure-bootloader.bin";
    let b = fs::read(dir.join(&name)).map_err(|_| anyhow!("release {release} has no secure boot bootloader for the {chip}"))?;
    check_signature(&name, &b)?;
    if !(0x2000..=0x8000).contains(&b.len()) || !b.len().is_multiple_of(0x1000) || b[0] != 0xE9 || b[12] != id || b[13] != 0 {
        bail!("the secure boot bootloader in the release is not an {chip} bootloader");
    }
    Ok((b, release))
}

/// Whether an app image starts its first segment with the ESP-IDF app
/// descriptor. The ESP-IDF bootloader refuses apps without it.
pub fn has_app_descriptor(app: &[u8]) -> bool {
    le32(app, 32) == 0xABCD_5432
}

// These are in every firmware that knows data sealed with the chip, items kept
// one by one, and the layout with a recovery. A board that needs one of them
// refuses an update without it. The ESP32-C3 has its own for the chip key:
// older C3 firmware carries the first one, but cannot use a chip key.
const CHIP_KEY: &[u8] = b"espcrypt:chip-key-v1:ok!";
const CHIP_KEY_C3: &[u8] = b"espcrypt:chip-key-c3:ok!";
const LAYOUT: &[u8] = b"espcrypt:one-slot:v1:ok!";
/// For a board that has more room for firmware than those before.
const BIG: &[u8] = b"espcrypt:big-slot:v1:ok!";
/// No layout of before has more room for firmware than this.
pub const SMALL_SLOT: usize = 0x1C_0000;
const ITEM_STORE: &[u8] = b"espcrypt:item-store:ok!!";

pub const TOO_OLD_FOR_SEALED: &str = "this firmware is too old for this espvault: its data is sealed with its chip, and older firmware cannot read it. Install the newest version";

fn contains(b: &[u8], what: &[u8]) -> bool {
    memchr::memmem::find(b, what).is_some()
}

/// Whether this firmware can open what is on the board.
pub fn reads(st: &Status, app: &[u8]) -> Result<()> {
    if st.sealed() && !knows_chip_key(app) {
        bail!(TOO_OLD_FOR_SEALED);
    }
    if st.item_store && st.initialized && !contains(app, ITEM_STORE) {
        bail!("this firmware is too old for this espvault: it could not open the keys and keyfiles on it. Install the newest version");
    }
    let layout = if st.wide() { BIG } else { LAYOUT };
    if (st.recovery_updates || st.recovery) && !contains(app, layout) {
        bail!("this firmware is too old for this espvault: it does not know its storage. Install the newest version");
    }
    Ok(())
}

pub fn knows_chip_key(app: &[u8]) -> bool {
    let c3 = app.get(12..14) == Some(&[5, 0]);
    contains(app, if c3 { CHIP_KEY_C3 } else { CHIP_KEY })
}

pub fn factory_bootable(img: &[u8]) -> bool {
    img.get(factory_app_offset(img)..).is_some_and(has_app_descriptor)
}

pub fn not_bootable(what: &str) -> anyhow::Error {
    anyhow!("{what} has no ESP-IDF app descriptor, so the bootloader would refuse to start it and the board would stay in its bootloader. It was not installed; use a fixed firmware release")
}

/// The version of an app image and when it was made.
pub fn app_description(app: &[u8]) -> (String, String) {
    if !has_app_descriptor(app) || app.len() < 32 + 112 {
        return Default::default();
    }
    let field = |from: usize, to: usize| String::from_utf8_lossy(&app[32 + from..32 + to]).trim_end_matches('\0').to_string();
    (field(16, 48), format!("{} {}", field(96, 112), field(80, 96)).trim().to_string())
}

pub fn factory_app_offset(img: &[u8]) -> usize {
    for e in img.get(0x8000..0x9000.min(img.len())).unwrap_or(&[]).chunks_exact(32) {
        if e[..2] != [0xAA, 0x50] {
            break;
        }
        if e[2] == 0 && e[3] == 0x10 {
            return le32(e, 4) as usize;
        }
    }
    0x80000
}

/// Whether a factory image has the layout with more room for the firmware.
pub fn has_wide_table(img: &[u8]) -> bool {
    let table = img.get(0x8000..0x9000.min(img.len())).unwrap_or(&[]);
    table.chunks_exact(32).any(|e| e[..4] == [0xAA, 0x50, 0, 0x10] && le32(e, 8) as usize > SMALL_SLOT)
}

/// Whether version a is newer than b (v1.2.3 or 1.2.3).
pub fn newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| v.trim_start_matches('v').split('.').map(|p| p.parse().unwrap_or(0)).collect::<Vec<u64>>();
    let (mut a, mut b) = (parts(a), parts(b));
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    a > b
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

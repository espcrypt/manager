//! What a firmware image is: whether it is signed, for which chip, which version,
//! and whether a board can use it.

use crate::board::Status;
use crate::keys::PublicKey;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const SECTOR: usize = 0x1000;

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

pub fn chip_file(chip: &str) -> String {
    chip.trim().replace('-', "").to_lowercase()
}

/// How a release calls an image; kind is "factory" or "ota".
pub fn file_name(chip: &str, firmware: &str, wide: bool, kind: &str) -> Option<String> {
    let asset = match firmware {
        LITE => "espcrypt-lite",
        FULL => "espcrypt",
        CYD if wide => "espcrypt-cyd-wide",
        CYD => "espcrypt-cyd",
        _ if wide => return None,
        other => other,
    };
    Some(format!("{}-{asset}-{kind}.bin", chip_file(chip)))
}

pub fn parse_sums(text: &str) -> BTreeMap<String, String> {
    let line = |l: &str| {
        let (sum, name) = l.split_once(char::is_whitespace)?;
        let name = name.trim().trim_start_matches('*');
        let good = sum.len() == 64 && name.ends_with(".bin") && !name.contains(['/', '\\', ' ', ':']);
        good.then(|| (name.to_string(), sum.to_lowercase()))
    };
    text.lines().filter_map(line).collect()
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

/// The chip id in the images of the chips that have a secure boot bootloader.
pub fn secure_boot_chip(chip: &str) -> Option<u8> {
    match chip {
        "ESP32-S3" => Some(9),
        "ESP32-C3" => Some(5),
        _ => None,
    }
}

/// Whether this is the bootloader for the secure boot of a chip.
pub fn check_bootloader(b: &[u8], chip: &str) -> Result<()> {
    let id = secure_boot_chip(chip).ok_or_else(|| anyhow!("there is no secure boot for the {chip} here"))?;
    if !(0x2000..=0x8000).contains(&b.len()) || !b.len().is_multiple_of(SECTOR) || b[0] != 0xE9 || b[12] != id || b[13] != 0 {
        bail!("the secure boot bootloader in the release is not an {chip} bootloader");
    }
    Ok(())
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

/// The firmware a board runs, for updates.
pub fn of(st: &Status) -> &'static str {
    match st.firmware.as_str() {
        FULL | "vaultkey" => FULL,
        LITE | "vault" => LITE,
        CYD => CYD,
        _ if st.passkey => FULL,
        _ => LITE,
    }
}

/// The firmware that belongs on a chip.
pub fn default_for(chip: &str) -> &'static str {
    match chip {
        "ESP32-S3" => FULL,
        "ESP32" => CYD,
        _ => LITE,
    }
}
/// The data of a board lives in the NVS partition; an install that keeps it
/// leaves this range alone. It is the nvs entry of the partition table in
/// every factory image.
pub const NVS: std::ops::Range<usize> = 0x9000..0x70000;

/// Checks that an app image is for this chip ("" is any supported one).
pub fn check_image(data: &[u8], chip: &str) -> Result<()> {
    if data.len() < 32 || data[0] != 0xE9 {
        bail!("file is not an ESP firmware image (magic 0xE9 missing)");
    }
    let id = u16::from_le_bytes([data[12], data[13]]);
    let want = match chip {
        "ESP32" => Some(0),
        "ESP32-C3" => Some(5),
        "ESP32-S3" => Some(9),
        "ESP32-C6" => Some(13),
        _ => None,
    };
    if want.is_some_and(|want| id != want) {
        bail!("firmware image is for chip id {id}, but the connected device is {chip}");
    }
    if chip.is_empty() && ![0, 5, 9, 13].contains(&id) {
        bail!("firmware image is not for a supported ESP32, ESP32-C3, ESP32-C6 or ESP32-S3 (chip id {id})");
    }
    Ok(())
}

pub fn check_factory_image(data: &[u8], chip: &str) -> Result<()> {
    if data.get(0x8000..0x8002) != Some(&[0xAA, 0x50]) {
        bail!("choose the complete ESP-IDF merged factory image; OTA app images cannot be flashed at offset zero");
    }
    // The first ESP32 has its bootloader one sector further.
    check_image(if data[0] == 0xFF { &data[SECTOR..] } else { data }, chip)
}

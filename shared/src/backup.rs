//! The backup file of an espvault: making one, restoring all of it, or opening
//! it with its passphrase and restoring part of it.
//!
//! The espvault seals the file with the key of its passphrase
//! (PBKDF2-HMAC-SHA256, 200 000 rounds, AES-256-GCM). The passphrase of a backup
//! only opens the backup; a partial restore seals the chosen entries with the
//! passphrase of the espvault they go to.

use crate::board::Status;
use crate::time;
use crate::util::{b64, from_json, random, unb64, unix_now};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

const FORMAT: &str = "espcrypt-backup";
const SALT: usize = 16;
const NONCE: usize = 12;
const HEADER: usize = SALT + NONCE + 4;
const TAG: usize = 16;
/// The firmware refuses a backup that does not fit three times in its free
/// memory with 16 KB to spare; a little more is kept free here, as the free
/// memory moves (Wi-Fi).
const HEAP_MARGIN: i64 = 20 * 1024;

/// Opens an espvault that is used without a passphrase, and the backups made of
/// it (the same fixed text as in the firmware).
pub const NO_PASSPHRASE: &str = "espvault:no-passphrase:v1";

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct File {
    pub format: String,
    pub version: i64,
    pub chip: String,
    pub device_id: String,
    pub created: String,
    pub rev: u32,
    pub container: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub passkeys: String,
    #[serde(skip_serializing_if = "none")]
    pub passkey_rev: u32,
    /// The codes, sealed by the espvault with the container key.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub slots: String,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub slot_count: i64,
    /// The passwords in parts, each sealed with the container key.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub passwords: String,
    #[serde(skip_serializing_if = "nothing")]
    pub password_bytes: usize,
}

fn none(n: &u32) -> bool {
    *n == 0
}

fn nothing(n: &usize) -> bool {
    *n == 0
}

type Key = Zeroizing<[u8; 32]>;

fn key_of(passphrase: &str, salt: &[u8]) -> Key {
    let mut k = Key::default();
    espcrypt_ciphers::pbkdf2_sha256(passphrase.as_bytes(), salt, 200_000, &mut *k);
    k
}

fn seal(plain: &[u8], key: &Key, aad: &[u8]) -> (Vec<u8>, [u8; NONCE]) {
    let nonce = random::<NONCE>();
    let c = aes_gcm::Aes256Gcm::new(&(**key).into());
    (c.encrypt(&nonce.into(), Payload { msg: plain, aad }).expect("a small message"), nonce)
}

fn unseal(nonce: &[u8], sealed: &[u8], key: &Key, aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let nonce: [u8; NONCE] = nonce.try_into().ok()?;
    let c = aes_gcm::Aes256Gcm::new(&(**key).into());
    c.decrypt(&nonce.into(), Payload { msg: sealed, aad }).ok().map(Zeroizing::new)
}

fn open(sealed: &[u8], key: &Key) -> Result<Zeroizing<Vec<u8>>> {
    let n = sealed.get(HEADER - 4..HEADER).map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize);
    if n == 0 || HEADER + n + TAG != sealed.len() {
        bail!("the backup file is damaged");
    }
    unseal(&sealed[SALT..SALT + NONCE], &sealed[HEADER..], key, b"")
        .ok_or_else(|| anyhow!("wrong passphrase: use the one that was in use when the backup was made"))
}

/// Opens the passkeys or codes of a backup and seals them with another key. The
/// aad says which they are.
fn reseal(wrapped: &str, aad: &[u8], from: &Key, to: &Key) -> Result<String> {
    let raw = unb64(wrapped).ok().filter(|r| r.len() >= NONCE + TAG).ok_or_else(|| anyhow!("the backup file is damaged"))?;
    let plain = unseal(&raw[..NONCE], &raw[NONCE..], from, aad)
        .ok_or_else(|| anyhow!("the passkeys or slots in the backup do not open with its passphrase"))?;
    let (sealed, nonce) = seal(&plain, to, aad);
    Ok(b64([&nonce[..], &sealed].concat()))
}

fn reseal_passwords(joined: &str, from: &Key, to: &Key) -> Result<String> {
    let part = |(i, p): (usize, &str)| reseal(p, &[b"PWE1", &(i as u16).to_be_bytes()[..]].concat(), from, to);
    Ok(joined.split(',').enumerate().map(part).collect::<Result<Vec<_>>>()?.join(","))
}

impl File {
    /// What every backup has; the rest only leaves an unlocked board.
    pub fn new(st: &Status, container: Vec<u8>, rev: u32) -> File {
        File {
            format: FORMAT.into(),
            version: 1,
            chip: st.chip.clone(),
            device_id: st.device_id.clone(),
            created: time::rfc3339_local(unix_now()),
            rev,
            container: b64(container),
            ..Default::default()
        }
    }
}

/// A file name for a backup of today.
pub fn name(st: &Status) -> String {
    let chip = st.chip.replace('-', "").to_lowercase();
    format!("espcrypt-backup-{chip}-{}.espcrypt", time::date(unix_now()))
}

/// Reads a backup file and gives it with its sealed container.
pub fn parse(raw: &[u8]) -> Result<(File, Vec<u8>)> {
    let f: File = from_json(raw).unwrap_or_default();
    if f.format != FORMAT || f.container.is_empty() {
        bail!("this is not an espvault backup file");
    }
    let sealed = unb64(&f.container).ok().filter(|s| s.len() >= HEADER + TAG);
    Ok((f, sealed.ok_or_else(|| anyhow!("the backup file is damaged"))?))
}

/// What an espvault can take.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    pub bytes: i64,
    pub max_entries: usize,
    pub passkeys: bool,
    pub slots: bool,
    pub chip: String,
    /// The memory of the board is what limits it.
    pub memory: bool,
    /// The espvault has a passphrase of its own, which the restore keeps.
    pub has_pass: bool,
    /// It is used without a passphrase, so there is none to ask for.
    pub no_pass: bool,
}

/// Room in its container and the memory to open it (an ESP32-C3 has much less
/// than an S3).
pub fn budget(st: &Status) -> Budget {
    let or = |n: i64, usual: i64| if n > 0 { n } else { usual };
    let mut b = Budget {
        bytes: or(st.storage.max_container_bytes, 96 * 1024),
        max_entries: or(st.storage.max_objects, 16) as usize,
        passkeys: st.passkey,
        slots: st.totp,
        chip: st.chip.clone(),
        memory: false,
        has_pass: st.initialized,
        no_pass: st.no_passphrase,
    };
    // With an item store the board does not hold all of it in memory.
    if st.heap_free > 0 && !st.item_store {
        // The free memory of now also holds what is on the board while it is
        // unlocked; that goes when the backup replaces it.
        let free = st.heap_free + if st.unlocked { st.storage.container_bytes } else { 0 };
        let room = (free - HEAP_MARGIN) / 3;
        if room < b.bytes {
            (b.bytes, b.memory) = (room.max(0), true);
        }
    }
    b
}

/// The key that the espvault's own passphrase gives, and the salt to seal with.
pub struct Target {
    key: Key,
    salt: [u8; SALT],
}

impl Target {
    /// For an espvault that has nothing on it yet.
    pub fn fresh(pass: &str) -> Target {
        let salt = random();
        Target { key: key_of(pass, &salt), salt }
    }

    /// Checks the passphrase against what is on the espvault now, so a wrong one
    /// costs no attempt and replaces nothing.
    pub fn of(current: &[u8], pass: &str, label: &str) -> Result<Target> {
        let salt = current.first_chunk::<SALT>().filter(|_| current.len() >= HEADER + TAG);
        let salt = *salt.ok_or_else(|| anyhow!("could not read what is on the espvault now"))?;
        let key = key_of(pass, &salt);
        if open(current, &key).is_err() {
            bail!("that is not the passphrase of {label}");
        }
        Ok(Target { key, salt })
    }
}

/// Whether this can be the passphrase of an espvault.
pub fn check_passphrase(pass: &str) -> Result<()> {
    if !(4..=64).contains(&pass.len()) {
        bail!("the passphrase of the espvault must be 4 to 64 bytes");
    }
    Ok(())
}

pub fn kib(n: i64) -> String {
    format!("{:.1} KB", n as f64 / 1024.0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Keyfile,
    Ssh,
    Slot,
    Key,
    Server,
    Files,
    Other,
}

/// One entry of an opened backup.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Entry {
    pub index: usize,
    pub kind: Kind,
    pub label: String,
    pub bytes: usize,
}

fn describe(index: usize, raw: &str) -> Entry {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Item {
        kind: String,
        app: String,
        label: String,
        comment: String,
        id: i64,
    }
    let i: Item = from_json(raw.as_bytes()).unwrap_or_default();
    let kind = match i.app.to_uppercase().as_str() {
        _ if i.kind == "ssh" => Kind::Ssh,
        "TOTP" => Kind::Slot,
        "APIKEY" => Kind::Key,
        "SERVER" => Kind::Server,
        "FILE" => Kind::Files,
        _ if i.kind.is_empty() && i.id > 0 => Kind::Keyfile,
        _ => Kind::Other,
    };
    let label = [i.label, i.comment, format!("Entry {}", i.id)].into_iter().find(|l| !l.is_empty()).unwrap_or_default();
    Entry { index, kind, label, bytes: raw.len() + 1 }
}

/// A backup opened with its passphrase.
pub struct Opened {
    pub file: File,
    key: Key,
    entries: Vec<Zeroizing<String>>,
}

/// What a partial restore puts on an espvault.
#[derive(Default)]
pub struct Part {
    pub blob: Vec<u8>,
    pub rev: u32,
    pub passkeys: String,
    pub slots: String,
    pub passwords: String,
    pub password_bytes: usize,
}

/// Opens a backup with the passphrase that was in use when it was made.
pub fn decrypt(file: File, sealed: &[u8], pass: &str) -> Result<Opened> {
    let key = key_of(if pass.is_empty() { NO_PASSPHRASE } else { pass }, &sealed[..SALT]);
    let plain = open(sealed, &key)?;
    let entries: Vec<&RawValue> =
        serde_json::from_slice(&plain).map_err(|_| anyhow!("the backup opened, but its contents are not readable"))?;
    let entries = entries.iter().map(|e| Zeroizing::new(e.get().to_string())).collect();
    Ok(Opened { file, key, entries })
}

impl Opened {
    pub fn list(&self) -> Vec<Entry> {
        self.entries.iter().enumerate().map(|(i, e)| describe(i, e)).collect()
    }

    /// Whether these entries can go to an espvault, before anything is asked.
    pub fn check(&self, st: &Status, chosen: &[usize]) -> Result<()> {
        if chosen.is_empty() {
            bail!("choose at least one entry to restore");
        }
        let budget = budget(st);
        if chosen.len() > budget.max_entries {
            bail!("this espvault holds at most {} entries", budget.max_entries);
        }
        Ok(())
    }

    /// Seals the chosen entries (and the passkeys and codes, if asked) with the
    /// passphrase of the espvault they go to.
    pub fn build(&self, st: &Status, chosen: &[usize], passkeys: bool, slots: bool, to: &Target) -> Result<Part> {
        self.check(st, chosen)?;
        let budget = budget(st);
        let Target { key, salt } = to;
        let once = chosen.iter().enumerate().all(|(n, i)| !chosen[..n].contains(i));
        let entries: Option<Vec<&str>> = chosen.iter().map(|i| self.entries.get(*i).map(|e| e.as_str())).collect();
        let Some(entries) = entries.filter(|_| once) else { bail!("the chosen entries do not match the backup") };
        let plain = Zeroizing::new(format!("[{}]", entries.join(",")));
        let (sealed, nonce) = seal(plain.as_bytes(), key, b"");
        let blob = [&salt[..], &nonce, &(plain.len() as u32).to_le_bytes(), &sealed].concat();
        if blob.len() as i64 > budget.bytes {
            bail!("this selection takes {}; this espvault has room for {}", kib(blob.len() as i64), kib(budget.bytes));
        }
        let f = &self.file;
        let mut p = Part { blob, rev: f.rev + 1, ..Default::default() };
        if passkeys && !f.passkeys.is_empty() && st.passkey {
            p.passkeys = reseal(&f.passkeys, b"PKS1", &self.key, key)?;
        }
        if slots && !f.slots.is_empty() && st.totp {
            p.slots = reseal(&f.slots, b"SLT1", &self.key, key)?;
        }
        if slots && !f.passwords.is_empty() && st.password_store {
            p.passwords = reseal_passwords(&f.passwords, &self.key, key)?;
            p.password_bytes = f.password_bytes;
        }
        Ok(p)
    }
}

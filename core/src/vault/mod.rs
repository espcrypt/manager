//! The vaults of this computer: VeraCrypt volumes whose keyfile is on an
//! espvault, so that they open only with that espvault unlocked. Each is a folder
//! with its pieces, or one file (see parts).

mod drive;
mod expand;
mod fresh;
mod holder;
mod keyfile;
#[cfg(windows)]
mod many;
mod manager;
mod parts;
mod split;

pub use drive::{free_drive_letters, free_space};
pub use expand::copy_tree;
pub use holder::{HOLDER, Key, Ready, Why, run_holder};
pub use keyfile::{Home, KEYFILE_SIZES};
pub use manager::{Manager, not_on_card, still_mounted};
pub(crate) use parts::{cut, peek, remove as remove_files};
pub use parts::{Form, is_folder, whole};

use crate::board::{DataObject, Device};
use crate::proc::Ctx;
use crate::server::{Servers, vault_on_card};
use crate::util;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const EXT: &str = ".hc32";
pub const MACHINE_EXT: &str = ".vm32";
const LABEL: &str = "Vault: ";

pub use espcrypt_shared::{FILES_APP, SEND_APP, SERVER_APP};

/// How errors start that the screens do something with.
pub const DEVICE_MISSING: &str = "VAULT_DEVICE_MISSING";
pub const VAULT_LOCKED: &str = "VAULT_LOCKED";
pub const PASSWORD_REQUIRED: &str = "PASSWORD_REQUIRED";
pub const DEVICE_MISMATCH: &str = "VAULT_DEVICE_MISMATCH";
pub const DEVICE_LOCKED: &str = "VAULT_DEVICE_LOCKED";

/// What to do with a vault that was made by an espcrypt with a fault in it.
const EXPOSED: &str = "Versions 0.0.166 to 0.0.170 saved this vault so that who has the file can open it without your keyfile. Press Make safe with this vault in the list: it then gets a new key, and your files, keyfile and password stay the same.";

/// The same, for one on an SD card, which cannot get a new key there.
const EXPOSED_ON_CARD: &str = "Versions 0.0.166 to 0.0.170 saved this vault so that who has the file can open it without your keyfile. That is repaired now, but a copy from before still opens. Make a new vault, move your files to it and delete this one.";

/// Something still has files of the vault open.
#[derive(Debug, thiserror::Error)]
#[error("could not lock {0}: something still uses it (close open files and try again)")]
pub struct InUse(String);

pub fn in_use(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<InUse>())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub path: String,
    pub keyfile_id: i64,
    pub keyfile_fid: String,
    pub has_password: bool,
    pub created: String,
    pub device_serial: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hash: String,
    #[serde(skip_serializing_if = "util::zero")]
    pub pim: i64,
    /// Empty for a vault that was not made here, or by an older espcrypt.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub encryption: String,
    /// The file system that it gets when it opens for the first time.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub format: String,
    /// The keyfile that a change that was cut off was giving this vault.
    #[serde(skip_serializing_if = "util::zero")]
    pub next_keyfile_id: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_keyfile_fid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub letter: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mount_dir: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key_label: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server_item: String,
    /// Its key could be read by who had the file (see veracrypt::Bare).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exposed: bool,
    /// Somebody wants it to stay what it is, and not to be asked about the new
    /// version again.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stays: bool,
}

impl Vault {
    /// The name its keyfile was made with.
    pub fn label(&self) -> String {
        if self.key_label.is_empty() { format!("{LABEL}{}", self.name) } else { self.key_label.clone() }
    }

    pub fn uses_device(&self, serial: &str) -> bool {
        !serial.is_empty() && self.device_serial == serial
    }

    /// What of it still counts on another computer.
    pub fn portable(&self) -> Vault {
        let mut v = Vault { key_label: self.label(), ..self.clone() };
        for s in [&mut v.id, &mut v.path, &mut v.letter, &mut v.mount_dir, &mut v.server, &mut v.server_item] {
            s.clear();
        }
        v.stays = false;
        v
    }

    pub fn same_keyfile(&self, o: &Vault) -> bool {
        o.device_serial == self.device_serial
            && o.label() == self.label()
            && (o.keyfile_id == self.keyfile_id || !o.keyfile_fid.is_empty() && o.keyfile_fid == self.keyfile_fid)
    }

    /// The vault with its new keyfile in use.
    fn with_next(mut self, d: &Store) -> Vault {
        self.keyfile_id = std::mem::take(&mut self.next_keyfile_id);
        self.keyfile_fid = std::mem::take(&mut self.next_keyfile_fid);
        self.device_serial = d.serial();
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    #[serde(flatten)]
    pub vault: Vault,
    pub exists: bool,
    pub mounted: bool,
    pub mount_point: String,
    pub keyfile_on_device: bool,
    pub keyfile_checked: bool,
    pub key_ready: bool,
    pub own: bool,
    pub board: String,
    /// An espvault is connected, but not the one of this vault.
    pub other_board: bool,
    pub size: i64,
    pub form: Form,
}

impl View {
    /// Whether it can become a vault of the second version, which is what a new
    /// one is.
    pub fn is_old(&self) -> bool {
        let here = self.exists && self.server.is_empty() && vault_on_card(&self.path).is_none();
        here && self.form != Form::Folder && !util::ext(&self.path).eq_ignore_ascii_case(MACHINE_EXT)
    }

    /// And whether to ask about that. Who keeps a file with the name of
    /// VeraCrypt wants it to stay one.
    pub fn asks_new(&self) -> bool {
        self.is_old() && !self.stays && util::ext(&self.path).eq_ignore_ascii_case(EXT)
    }
}

impl std::ops::Deref for View {
    type Target = Vault;

    fn deref(&self) -> &Vault {
        &self.vault
    }
}

#[derive(Clone, Default)]
pub struct CreateRequest {
    pub name: String,
    pub path: String,
    pub size_mb: i64,
    pub password: Zeroizing<String>,
    pub encryption: String,
    pub hash: String,
    pub filesystem: String,
    pub pim: i64,
    pub full_format: bool,
    /// Not the folder that a vault is otherwise, but a file that VeraCrypt opens
    /// too. What does not end with EXT always is one.
    pub one_file: bool,
    /// The id of a vault whose keyfile this one uses too.
    pub keyfile_of: String,
    /// One of KEYFILE_SIZES; 0 for the usual one.
    pub keyfile_size: usize,
    /// For a file that only stays here until it is on a server: its empty part
    /// takes no room on this disk, and it is not opened.
    pub passing: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyfileChoice {
    pub id: i64,
    pub label: String,
}

pub enum Opened {
    Vault(Box<View>),
    /// More keyfiles could fit; somebody has to say which one.
    Choose(Vec<KeyfileChoice>),
}

/// Where keyfiles are: a board, or something that stands in for one.
pub trait KeyStore: Send + Sync {
    fn pin_verified(&self) -> bool;
    fn serial(&self) -> String;
    fn legacy_serial(&self) -> String {
        String::new()
    }
    fn new_keyfile_bytes(&self, size: usize) -> Result<Vec<u8>>;
    fn list(&self) -> Result<Vec<DataObject>>;
    fn create(&self, label: &str, app: &str, private: bool, content: &[u8]) -> Result<i64>;
    fn read(&self, id: i64) -> Result<Vec<u8>>;
    /// Reads only to show it, so the usage log of the board does not count it.
    fn peek(&self, id: i64) -> Result<Vec<u8>> {
        self.read(id)
    }
    fn delete(&self, id: i64) -> Result<()>;
    fn rename(&self, id: i64, label: &str) -> Result<()>;
}

pub type Store = Arc<dyn KeyStore>;

impl KeyStore for Arc<Device> {
    fn pin_verified(&self) -> bool {
        Device::pin_verified(self)
    }
    fn serial(&self) -> String {
        Device::serial(self)
    }
    fn legacy_serial(&self) -> String {
        Device::legacy_serial(self)
    }
    fn new_keyfile_bytes(&self, size: usize) -> Result<Vec<u8>> {
        Device::new_keyfile_bytes(self, size)
    }
    fn list(&self) -> Result<Vec<DataObject>> {
        self.list_data_objects()
    }
    fn create(&self, label: &str, app: &str, private: bool, content: &[u8]) -> Result<i64> {
        self.create_data_object(label, app, private, content)
    }
    fn read(&self, id: i64) -> Result<Vec<u8>> {
        self.read_data_object(id)
    }
    fn peek(&self, id: i64) -> Result<Vec<u8>> {
        self.peek_data_object(id)
    }
    fn delete(&self, id: i64) -> Result<()> {
        self.delete_data_object(id)
    }
    fn rename(&self, id: i64, label: &str) -> Result<()> {
        self.rename_data_object(id, label)
    }
}

pub fn store(d: &Arc<Device>) -> Store {
    Arc::new(d.clone())
}

/// What the vaults need from the program around them.
pub trait Hooks: Send + Sync {
    /// The espvault that is chosen.
    fn device(&self) -> Option<Store>;
    fn devices(&self) -> Vec<Store> {
        Vec::new()
    }
    fn progress(&self, _text: &str) {}
    /// Progress with a known total.
    fn step(&self, _done: i64, _total: i64, text: &str) {
        self.progress(text);
    }
    fn log(&self, _level: &str, _text: String) {}
    /// Something the user has to know, also when nobody looks at the app.
    fn notice(&self, _title: &str, _body: &str) {}
    /// Whether two boards are kept the same.
    fn same_data(&self, _a: &str, _b: &str) -> bool {
        false
    }
    fn changed(&self) {}
    fn before_lock(&self, _ctx: &Ctx, _id: &str) -> Result<()> {
        Ok(())
    }
    fn after_lock(&self, _ctx: &Ctx, _v: &Vault) -> Result<()> {
        Ok(())
    }
    fn after_open(&self, _v: &Vault) {}
    /// For vaults on the SD card of an espvault.
    fn servers(&self) -> Option<Arc<Servers>> {
        None
    }
    /// Why the keyfile of v must stay: a vault on a server uses it too.
    fn used_elsewhere(&self, _v: &Vault) -> Option<String> {
        None
    }
}

/// For when there is no board at all.
pub struct NoBoard;

impl Hooks for NoBoard {
    fn device(&self) -> Option<Store> {
        None
    }
}

/// Where a vault of a server is, for one that is open here.
pub fn live_path(server: &str, id: &str) -> String {
    format!("{LIVE}{server}/{id}")
}

const LIVE: &str = "server:";

/// Whether this is the path of a vault that has no file here. The last two are
/// from versions that opened vaults with VeraCrypt.
pub fn is_live(path: &str) -> bool {
    path.starts_with(LIVE) || path.starts_with(r"\Device\") || path.contains("espcrypt-live-")
}

pub fn default_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join("Documents").join("Vaults")
}

/// A name that every file system takes.
pub fn safe_name(s: &str) -> String {
    match s.trim().replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_") {
        s if s.is_empty() => "Vault".into(),
        s => s,
    }
}

/// Whether something with this name is a vault of the new version, and not a file
/// for VeraCrypt or a machine.
pub fn is_vault_name(path: &std::path::Path) -> bool {
    util::ext(&path.to_string_lossy()).eq_ignore_ascii_case(EXT)
}

pub fn default_path(name: &str) -> String {
    default_dir().join(safe_name(name) + EXT).to_string_lossy().into()
}

/// What people call a board with this chip. The ESP32 itself is only there on
/// the one with a touch screen, and reads too much like an ESP32-S3.
pub fn kind(chip: &str) -> &str {
    if chip == "ESP32" { "CYD" } else { chip }
}

/// How a board is called: its chip and the end of its number.
pub fn chip_label(serial: &str) -> String {
    match serial.trim().split_once(' ') {
        Some((chip, id)) => format!("{} · {}", kind(chip), id.get(id.len().saturating_sub(6)..).unwrap_or(id)),
        None => serial.into(),
    }
}

pub fn has_serial(d: &Store, serial: &str) -> bool {
    serial == d.serial() || !serial.is_empty() && serial == d.legacy_serial()
}

fn object_at(d: &Store, id: i64) -> Option<DataObject> {
    d.list().ok()?.into_iter().find(|o| o.id == id)
}

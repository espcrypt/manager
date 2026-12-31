//! Encrypts loose files and folders with a key on the espvault, without a vault
//! around them. How such a file is made is shared with the browser.

mod files;
mod live;

pub use espcrypt_shared::sealed::*;
pub use files::*;
pub use live::*;

use crate::board::Device;
use crate::util::random;
use crate::vault::{FILES_APP, Store};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

/// Reads the keys for files of an espvault: one, or more when two computers
/// made the first one at the same time.
pub fn keys(store: &Store) -> Result<Vec<Key>> {
    let mut out = Vec::new();
    for o in store.list()?.into_iter().filter(|o| o.app == FILES_APP) {
        out.extend(Key::new(store.read(o.id)?).ok());
    }
    Ok(out)
}

/// The key for new files. The first time it is made on the espvault, and from
/// then on it is in its backups.
pub fn key_to_encrypt(store: &Store) -> Result<Key> {
    if let Some(k) = keys(store)?.into_iter().next() {
        return Ok(k);
    }
    let mixed = new_key(&store.new_keyfile_bytes(32)?);
    store.create(LABEL, FILES_APP, true, &*mixed)?;
    // What the espvault really has is what counts.
    let all = keys(store)?;
    if !all.iter().any(|k| **k.raw == mixed[..]) {
        bail!("your espvault did not keep the key for files");
    }
    all.into_iter().next().ok_or_else(|| anyhow!("your espvault did not keep the key for files"))
}

/// Tells what is in a file.
pub fn about(k: &Key, path: &Path) -> Result<About> {
    Ok(k.open(File::open(path)?)?.0)
}

fn header(path: &Path) -> Result<Header> {
    Ok(Header::read(&mut File::open(path)?)?)
}

/// Tells which key a file needs, without that key.
pub fn key_id(path: &Path) -> Result<String> {
    Ok(header(path)?.id())
}

/// Picks the key that a file needs.
pub fn key_for<'a>(path: &Path, keys: &'a [Key]) -> Result<&'a Key> {
    let id = key_id(path)?;
    keys.iter().find(|k| k.id == id).ok_or_else(|| Bad::Other.into())
}

/// The id of the receive code that a file was made with; none for a file of an
/// espvault itself.
pub fn sent_to(path: &Path) -> Result<Option<String>> {
    Ok(header(path)?.sent_to().map(hex::encode))
}

/// Asks an espvault for the key of a file that was sent to it.
pub fn received_key(d: &Device, path: &Path) -> Result<Key> {
    let h = header(path)?;
    let raw = d.receive_key(h.sent_to().ok_or(Bad::Other)?, h.sender())?;
    h.received(raw)
}

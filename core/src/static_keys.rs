//! The static keys (API keys, tokens) of an espvault: data objects in the
//! vault of the board.

use crate::board::Usage;
use crate::slots;
use crate::vault::{FILES_APP, SEND_APP, SERVER_APP, Store};
use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use zeroize::Zeroizing;

pub const APP: &str = "APIKEY";
pub const MAX_VALUE: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Key {
    pub id: i64,
    pub label: String,
    pub size: i64,
    pub value: String,
    pub usage: Usage,
}

/// Tells keyfiles apart from the other data objects in the vault.
pub fn is_keyfile(app: &str) -> bool {
    ![APP, slots::APP, SERVER_APP, FILES_APP, SEND_APP].contains(&app)
}

pub fn list(d: &Store) -> Result<Vec<Key>> {
    let own = d.list()?.into_iter().filter(|o| o.app == APP);
    Ok(own.map(|o| Key { id: o.id, label: o.label, size: o.size, value: String::new(), usage: o.usage }).collect())
}

fn find(d: &Store, id: i64) -> Result<Key> {
    list(d)?.into_iter().find(|k| k.id == id).ok_or_else(|| anyhow!("key not found"))
}

/// Stores a value; an empty name gets "Key N". Gives the name used.
pub fn add(d: &Store, label: &str, value: &str) -> Result<String> {
    let (mut label, value) = (label.trim().to_string(), value.trim());
    if value.is_empty() || value.len() > MAX_VALUE {
        bail!("the value must contain 1 to {MAX_VALUE} characters");
    }
    if label.len() > 64 {
        bail!("the name can contain at most 64 characters");
    }
    if label.is_empty() {
        let keys = list(d)?;
        let free = (keys.len() + 1..).map(|n| format!("Key {n}")).find(|n| keys.iter().all(|k| k.label != *n));
        label = free.unwrap_or_default();
    }
    d.create(&label, APP, true, value.as_bytes())?;
    Ok(label)
}

fn text(data: Vec<u8>) -> String {
    String::from_utf8_lossy(&Zeroizing::new(data)).into_owned()
}

/// Every key with its value.
pub fn list_values(d: &Store) -> Result<Vec<Key>> {
    list(d)?.into_iter().map(|k| Ok(Key { value: text(d.peek(k.id)?), ..k })).collect()
}

/// Reads one key. Other data objects, such as keyfiles, are not read.
pub fn value(d: &Store, id: i64) -> Result<String> {
    find(d, id)?;
    d.read(id).map(text)
}

/// Removes one key and gives its name.
pub fn delete(d: &Store, id: i64) -> Result<String> {
    let k = find(d, id)?;
    d.delete(id).map(|()| k.label)
}

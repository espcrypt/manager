//! The static keys (API keys, tokens) of an espvault: data objects in the
//! vault of the board.

use crate::board::Usage;
use crate::vault::Store;
use anyhow::{Result, anyhow};
pub use espcrypt_shared::static_keys::*;
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Key {
    pub id: i64,
    pub label: String,
    pub size: i64,
    pub value: String,
    pub usage: Usage,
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
    let value = value.trim();
    let keys = list(d)?;
    let label = check_new(label, value, &keys.iter().map(|k| k.label.as_str()).collect::<Vec<_>>())?;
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

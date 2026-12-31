use super::Usage;
use serde::Deserialize;

/// Data on the board, such as a keyfile.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct DataObject {
    pub id: i64,
    pub fid: String,
    pub label: String,
    pub app: String,
    pub private: bool,
    pub size: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

/// One slot in the store outside the passphrase vault, which BOOT types
/// without unlocking.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct SlotEntry {
    pub id: i64,
    pub label: String,
    pub data: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Out {
    pub id: i64,
    pub data: String,
    pub count: i64,
    pub total: usize,
    pub rev: u32,
    pub slots: Vec<SlotEntry>,
}

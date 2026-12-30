//! What goes along in the program. build.rs packs it.

use std::collections::BTreeMap;
use std::io::{Read, Write};

macro_rules! packed {
    ($name:literal) => {
        $crate::packed::open(include_bytes!(concat!(env!("OUT_DIR"), "/", $name)))
    };
}
pub(crate) use packed;

pub fn open(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzma_rust2::LzmaReader::new_mem_limit(b, u32::MAX, None).and_then(|mut r| r.read_to_end(&mut out)).expect("packed in the build");
    out
}

/// Firmware as a board unpacks it: no header, and it remembers no more than
/// the last 8 KB.
pub fn small(image: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut how = lzma_rust2::LzmaOptions::with_preset(9);
    (how.dict_size, how.lc, how.lp, how.pb) = (8192, 0, 0, 0);
    let mut out = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &how, false)?;
    out.write_all(image)?;
    Ok(out.finish()?)
}

/// The drawings of the app.
pub fn marks() -> BTreeMap<String, Vec<u8>> {
    folder(&packed!("marks"))
}

/// The page of espcrypt --web.
pub fn page() -> BTreeMap<String, Vec<u8>> {
    folder(&packed!("page"))
}

/// All files of a folder by their names, with / between the parts.
pub fn folder(b: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in tar::Archive::new(b).entries().into_iter().flatten().flatten() {
        let (mut e, mut data) = (e, Vec::new());
        let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        e.read_to_end(&mut data).expect("packed in the build");
        out.insert(name, data);
    }
    out
}

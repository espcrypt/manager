//! The files that go along in the program. build.rs packs them.

use std::collections::BTreeMap;
use std::io::Read;

macro_rules! packed {
    ($name:literal) => {
        $crate::packed::files(include_bytes!(concat!(env!("OUT_DIR"), "/", $name)))
    };
}
pub(crate) use packed;

/// All files of a folder by their names, with / between the parts.
pub fn files(b: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut r = tar::Archive::new(flate2::read::GzDecoder::new(b));
    for e in r.entries().into_iter().flatten().flatten() {
        let (mut e, mut data) = (e, Vec::new());
        let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        e.read_to_end(&mut data).expect("packed in the build");
        out.insert(name, data);
    }
    out
}

//! Packs the files that go along in the program, which makes it smaller.

use flate2::{Compression, write::GzEncoder};
use std::{env, fs::File, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo says where"));
    for (name, dir) in [("extension", "../extension"), ("i18n", "i18n"), ("netkvm", "src/machine/netkvm-arm64")] {
        println!("cargo::rerun-if-changed={dir}");
        let to = File::create(out.join(name)).expect("a new file");
        let mut w = tar::Builder::new(GzEncoder::new(to, Compression::best()));
        w.mode(tar::HeaderMode::Deterministic);
        for f in walkdir::WalkDir::new(dir).sort_by_file_name() {
            let f = f.expect("a folder that can be read");
            if f.file_type().is_file() {
                let inside = f.path().strip_prefix(dir).expect("it is in there");
                w.append_path_with_name(f.path(), inside).expect("a file that can be read");
            }
        }
        w.into_inner().and_then(GzEncoder::finish).expect("room on the disk");
    }
}

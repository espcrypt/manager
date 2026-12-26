//! Packs what goes along in the program, which makes it smaller.

use flate2::{Compression, write::GzEncoder};
use std::collections::BTreeMap;
use std::{env, fs, fs::File, io::Write, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo says where"));
    let pack = |name: &str| GzEncoder::new(File::create(out.join(name)).expect("a new file"), Compression::best());

    for (name, dir) in [("extension", "../extension"), ("netkvm", "src/machine/netkvm-arm64")] {
        println!("cargo::rerun-if-changed={dir}");
        let mut w = tar::Builder::new(pack(name));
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

    // One table, so that every English text is in it only once.
    println!("cargo::rerun-if-changed=i18n");
    let mut texts = BTreeMap::<(&str, String), [String; 3]>::new();
    for kind in ["app", "screen"] {
        for (i, l) in ["nl", "de", "fr"].iter().enumerate() {
            let b = fs::read(format!("i18n/{kind}.{l}.json")).expect("the texts of a language");
            for (key, text) in serde_json::from_slice::<BTreeMap<String, String>>(&b).expect("good texts") {
                texts.entry((kind, key)).or_default()[i] = text;
            }
        }
    }
    let table = serde_json::to_vec(&texts.into_iter().collect::<Vec<_>>()).expect("only texts");
    pack("i18n").write_all(&table).expect("room on the disk");

    // The service for Windows is built first. Without it, as in a build to try
    // something, the program puts a copy of itself in place.
    println!("cargo::rerun-if-env-changed=ESPCRYPT_DISKS");
    match env::var_os("ESPCRYPT_DISKS") {
        Some(p) => {
            println!("cargo::rerun-if-changed={}", p.display());
            pack("disks").write_all(&fs::read(p).expect("the drive service")).expect("room on the disk");
        }
        None => drop(File::create(out.join("disks")).expect("a new file")),
    }
}

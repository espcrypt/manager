//! Packs what goes along in the program, which makes it smaller.

use lzma_rust2::{LzmaOptions, LzmaWriter};
use std::collections::BTreeMap;
use std::{env, fs, io::Write, path::PathBuf};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo says where"));
    let write = |name: &str, b: &[u8]| fs::write(out.join(name), b).expect("room on the disk");
    let pack = |name: &str, b: &[u8]| {
        // Texts and programs each have a way that suits them: the smallest wins.
        let ways = [(3, 0, 2), (3, 0, 0), (4, 0, 0), (2, 2, 2)].map(|(lc, lp, pb)| {
            let how = LzmaOptions { lc, lp, pb, dict_size: 1 << 20, nice_len: 273, depth_limit: 1000, ..LzmaOptions::with_preset(9) };
            let mut w = LzmaWriter::new_use_header(Vec::new(), &how, Some(b.len() as u64)).expect("a good way to pack");
            w.write_all(b).and_then(|_| w.finish()).expect("room in the memory")
        });
        write(name, ways.iter().min_by_key(|w| w.len()).expect("there are four"));
    };

    let folders =
        [("extension", "../extension"), ("netkvm", "src/machine/netkvm-arm64"), ("marks", "../ui/data"), ("page", "../web/src/page")];
    // The program of the extension is made apart from this one, for a browser.
    if !PathBuf::from("../extension/pkg").is_dir() {
        let how = "the browser extension has no program yet: run scripts/build-extension.sh first";
        assert!(env::var("PROFILE").as_deref() != Ok("release"), "{how}");
        println!("cargo::warning={how}");
    }
    for (name, dir) in folders {
        println!("cargo::rerun-if-changed={dir}");
        let mut w = tar::Builder::new(Vec::new());
        w.mode(tar::HeaderMode::Deterministic);
        for f in walkdir::WalkDir::new(dir).sort_by_file_name() {
            let f = f.expect("a folder that can be read");
            if f.file_type().is_file() {
                let inside = f.path().strip_prefix(dir).expect("it is in there");
                w.append_path_with_name(f.path(), inside).expect("a file that can be read");
            }
        }
        pack(name, &w.into_inner().expect("room in the memory"));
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
    pack("i18n", &table);

    // The service for Windows is built first. Without it, as in a build to try
    // something, the program puts a copy of itself in place.
    println!("cargo::rerun-if-env-changed=ESPCRYPT_DISKS");
    match env::var_os("ESPCRYPT_DISKS") {
        Some(p) => {
            println!("cargo::rerun-if-changed={}", p.display());
            pack("disks", &fs::read(p).expect("the drive service"));
        }
        None => write("disks", &[]),
    }
}

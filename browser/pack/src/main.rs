//! Makes what a browser can load of a crate: the program, the bit of JavaScript
//! that starts it, and its texts in every language.
//!
//!   espcrypt-pack <crate> <out> [--texts <folder>] [--own <folder>] [--web|--nomodules]
//!
//! It needs no tools of its own: only cargo, and the library of Rust for
//! wasm32-unknown-unknown (rustup target add wasm32-unknown-unknown).

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;
use wasm_bindgen_cli_support::Bindgen;

const TARGET: &str = "wasm32-unknown-unknown";
const LANGUAGES: [&str; 3] = ["nl", "de", "fr"];

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(krate), Some(out)) = (args.next(), args.next()) else { bail!("usage: espcrypt-pack <crate> <out> [--texts <folder>] [--own <folder>] [--nomodules]") };
    let (krate, out) = (PathBuf::from(krate), PathBuf::from(out));
    let (mut texts, mut own, mut modules) = (None, None, true);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--texts" => texts = args.next().map(PathBuf::from),
            "--own" => own = args.next().map(PathBuf::from),
            "--nomodules" => modules = false,
            other => bail!("what is {other}?"),
        }
    }
    if let Some(folder) = &texts {
        write_texts(&krate, own.as_deref(), folder)?;
    }
    let wasm = build(&krate)?;
    fs::create_dir_all(&out)?;
    let mut b = Bindgen::new();
    b.input_path(&wasm).typescript(false).remove_name_section(true).remove_producers_section(true);
    if modules { b.web(true)? } else { b.no_modules(true)? }.generate(&out)?;
    for f in fs::read_dir(&out)? {
        let f = f?;
        println!("{:>9}  {}", f.metadata()?.len(), f.path().display());
    }
    Ok(())
}

fn said(c: &mut Command) -> Result<String> {
    let o = c.output().with_context(|| format!("{:?} does not start", c.get_program()))?;
    ensure!(o.status.success(), "{:?}: {}", c.get_program(), String::from_utf8_lossy(&o.stderr));
    Ok(String::from_utf8(o.stdout)?.trim().into())
}

/// A Rust of the same version that has the library for the browser, when the
/// one that is used does not.
fn library() -> Result<Option<PathBuf>> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let has = |root: &Path| root.join("lib/rustlib").join(TARGET).is_dir();
    let own = PathBuf::from(said(Command::new(&rustc).args(["--print", "sysroot"]))?);
    if has(&own) {
        return Ok(None);
    }
    let version = said(Command::new(&rustc).arg("-V"))?;
    let home = std::env::var_os("RUSTUP_HOME").map(PathBuf::from).or_else(|| Some(std::env::home_dir()?.join(".rustup")));
    for t in home.iter().flat_map(|h| fs::read_dir(h.join("toolchains"))).flatten().flatten() {
        let root = t.path();
        let bin = root.join("bin").join(format!("rustc{}", std::env::consts::EXE_SUFFIX));
        if has(&root) && said(Command::new(bin).arg("-V")).is_ok_and(|v| v == version) {
            return Ok(Some(root));
        }
    }
    bail!("this needs the library for the browser: rustup target add {TARGET}")
}

/// Compiles it and gives the file.
fn build(krate: &Path) -> Result<PathBuf> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut c = Command::new(&cargo);
    c.args(["build", "--release", "--locked", "--target", TARGET, "--manifest-path"]).arg(krate.join("Cargo.toml"));
    if let Some(root) = library()? {
        let name = format!("rust-lld{}", std::env::consts::EXE_SUFFIX);
        let lld = WalkDir::new(root.join("lib/rustlib")).max_depth(3).into_iter().flatten().find(|e| e.file_name().to_string_lossy() == name);
        // Paths with a space in them only go in the encoded form.
        c.env("CARGO_ENCODED_RUSTFLAGS", format!("--sysroot={}", root.display()));
        c.env("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_LINKER", lld.context("that Rust has no rust-lld")?.path());
    }
    ensure!(c.status()?.success(), "it does not compile");
    let about = said(Command::new(&cargo).args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"]).arg(krate.join("Cargo.toml")))?;
    let about: Value = serde_json::from_str(&about)?;
    let target = about["target_directory"].as_str().context("no target folder")?;
    let name = about["packages"][0]["name"].as_str().context("no name")?.replace('-', "_");
    Ok(Path::new(target).join(TARGET).join("release").join(name + ".wasm"))
}

/// The texts in the t!("…") of a source file.
fn keys(source: &str, to: &mut BTreeSet<String>) -> Result<()> {
    for (at, _) in source.match_indices("t!(") {
        if source[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let rest = source[at + 3..].trim_start();
        let Some(rest) = rest.strip_prefix('"') else { continue };
        let mut end = None;
        let mut escaped = false;
        for (i, c) in rest.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let raw = &rest[..end.context("a text without an end")?];
        // The escapes that are used are those of JSON too.
        to.insert(serde_json::from_str(&format!("\"{raw}\"")).with_context(|| format!("cannot read {raw:?}"))?);
    }
    Ok(())
}

fn table(path: &Path) -> Result<Map<String, Value>> {
    serde_json::from_slice(&fs::read(path).with_context(|| path.display().to_string())?).with_context(|| path.display().to_string())
}

/// Of the texts of the app only those that are used, and what this says itself.
fn write_texts(krate: &Path, own: Option<&Path>, folder: &Path) -> Result<()> {
    let app = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/i18n");
    let mut used = BTreeSet::new();
    let mut sources = Vec::new();
    for root in [krate.join("src"), Path::new(env!("CARGO_MANIFEST_DIR")).join("../src")] {
        sources.extend(WalkDir::new(root).into_iter().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "rs")));
    }
    for f in sources {
        keys(&fs::read_to_string(f.path())?, &mut used).with_context(|| f.path().display().to_string())?;
    }
    fs::create_dir_all(folder)?;
    let mut missing = 0;
    for l in LANGUAGES {
        let mut all = table(&app.join(format!("screen.{l}.json")))?;
        let mut errors = table(&app.join(format!("app.{l}.json")))?;
        if let Some(own) = own {
            for (k, v) in table(&own.join(format!("{l}.json")))? {
                // What is not a text of the page itself is an error.
                if used.contains(&k) { &mut all } else { &mut errors }.insert(k, v);
            }
        }
        let mut out = Map::new();
        for k in &used {
            match all.remove(k) {
                Some(v) => drop(out.insert(k.clone(), v)),
                None => {
                    missing += 1;
                    eprintln!("no {l} text for {k:?}");
                }
            }
        }
        fs::write(folder.join(format!("screen.{l}.json")), serde_json::to_vec(&out)?)?;
        fs::write(folder.join(format!("app.{l}.json")), serde_json::to_vec(&errors)?)?;
    }
    println!("{} texts, {missing} missing", used.len());
    ensure!(missing == 0 || std::env::var_os("MISSING_OK").is_some(), "there are texts without a translation");
    Ok(())
}

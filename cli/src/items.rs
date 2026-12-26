//! Static keys and keyfiles.

use crate::common::*;
use crate::link::known_vaults;
use crate::wireless::unlocked_board;
use anyhow::{Result, bail};
use espcrypt_core::board::{DataObject, MAX_KEYFILE_BYTES};
use espcrypt_core::{static_keys, util, vault};
use zeroize::Zeroizing;

/// `rename <old> <new>` for anything kept in the vault.
pub fn rename(b: &Board, id: i64, rest: &[String]) -> Result<()> {
    let name = arg(rest, 1).trim();
    if name.is_empty() {
        bail!("give the old and the new name");
    }
    b.dev.rename_data_object(id, name)?;
    out!("Renamed to {name}");
    Ok(())
}

pub fn keys(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list show copy add rename delete");
    let listing = cmd.is_empty() || cmd == "list";
    let b = unlocked_board(bs, if listing { arg(rest, 0) } else { "" })?;
    let store = vault::store(&b.dev);
    if cmd == "add" {
        let value = secret("Value: ")?;
        out!("{} saved", static_keys::add(&store, &rest.join(" "), &value)?);
        return Ok(());
    }
    let list = static_keys::list(&store)?;
    if listing {
        if list.is_empty() {
            out!("No static keys yet (espcrypt keys add <name>).");
            return Ok(());
        }
        let row = |k: &static_keys::Key| format!("{}\t{}\t{} characters", k.id, k.label, k.size);
        table("ID\tNAME\tSIZE", &list.iter().map(row).collect::<Vec<_>>());
        return Ok(());
    }
    let k = find_named(&list, arg(rest, 0), "static key", |k| k.label.clone(), |k| k.id)?;
    match cmd {
        "show" => out!("{}", static_keys::value(&store, k.id)?),
        "copy" => copy_out(&Zeroizing::new(static_keys::value(&store, k.id)?), &k.label)?,
        "rename" => rename(&b, k.id, rest)?,
        _ => {
            sure_on(Some(&b), &format!("{} is erased from {} and cannot be read back.", k.label, b.label()))?;
            static_keys::delete(&store, k.id)?;
            out!("{} deleted", k.label);
        }
    }
    Ok(())
}

// ---- Keyfiles ----

const APP: &str = "VeraCrypt";

pub fn new_keyfile(b: &Board, label: &str, size: i64) -> Result<()> {
    let label = label.trim();
    if label.is_empty() {
        bail!("give the keyfile a name");
    }
    if !(32..=MAX_KEYFILE_BYTES as i64).contains(&size) {
        bail!("a keyfile made on the board has 32 to {MAX_KEYFILE_BYTES} bytes");
    }
    let data = Zeroizing::new(b.dev.new_keyfile_bytes(size as usize)?);
    b.dev.create_data_object(label, APP, true, &data).map(drop)
}

pub fn import_keyfile(b: &Board, path: &str, label: &str) -> Result<String> {
    let data = Zeroizing::new(read_file(path)?);
    if data.is_empty() || data.len() > MAX_KEYFILE_BYTES {
        bail!("a keyfile has 1 to {MAX_KEYFILE_BYTES} bytes");
    }
    let label = or(label.trim(), util::base(path));
    b.dev.create_data_object(label, APP, true, &data)?;
    Ok(label.into())
}

pub fn export_keyfile(b: &Board, id: i64, path: &str) -> Result<()> {
    if std::path::Path::new(path).exists() {
        bail!("{path} already exists");
    }
    write_private(path, &Zeroizing::new(b.dev.read_data_object(id)?))
}

fn file_name(label: &str) -> String {
    or(&label.trim().replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_"), "keyfile").into()
}

/// The names of the vaults that a keyfile opens.
pub fn vaults_with(views: &[vault::View], fid: &str) -> Vec<String> {
    views.iter().filter(|v| !fid.is_empty() && v.keyfile_fid == fid).map(|v| v.name.clone()).collect()
}

pub fn keyfiles(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list new import export rename delete");
    let f = parse_flags(rest, "size name", "")?;
    let listing = cmd.is_empty() || cmd == "list";
    let b = unlocked_board(bs, if listing { f.arg(0) } else { "" })?;
    match cmd {
        "new" => {
            let name = f.args.join(" ");
            new_keyfile(&b, &name, f.number("size", 64)?)?;
            out!("Keyfile {name} made on the board");
            return Ok(());
        }
        "import" => {
            if f.arg(0).is_empty() {
                bail!("usage: espcrypt keyfiles import <file> [--name <name>]");
            }
            out!("Keyfile {} imported", import_keyfile(&b, &typed_path(f.arg(0)), f.val("name"))?);
            return Ok(());
        }
        _ => {}
    }
    let files: Vec<DataObject> = b.dev.list_data_objects()?.into_iter().filter(|o| static_keys::is_keyfile(&o.app)).collect();
    let views = known_vaults();
    if listing {
        let row = |o: &DataObject| format!("{}\t{}\t{}\t{}\t{}", o.id, o.label, o.size, or(&vaults_with(&views, &o.fid).join(", "), "-"), ago(o.usage.last_used));
        table("ID\tLABEL\tSIZE\tOPENS\tLAST USED", &files.iter().map(row).collect::<Vec<_>>());
        return Ok(());
    }
    let o = find_named(&files, f.arg(0), "keyfile", |o| o.label.clone(), |o| o.id)?;
    match cmd {
        "export" => {
            let path = typed_path(or(f.arg(1), &format!("{}.key", file_name(&o.label))));
            export_keyfile(&b, o.id, &path)?;
            out!("Saved {path}");
            say!("Anyone with this file and the vault can open it: keep it safe.");
        }
        "rename" => rename(&b, o.id, &f.args)?,
        _ => {
            let mut msg = format!("Keyfile {} is erased from the board for ever. What it protects can never be opened again without a backup.", o.label);
            let used = vaults_with(&views, &o.fid);
            if !used.is_empty() {
                msg += &format!(" It opens: {}.", used.join(", "));
            }
            sure_on(Some(&b), &msg)?;
            b.dev.delete_data_object(o.id)?;
            out!("Keyfile {} deleted", o.label);
        }
    }
    Ok(())
}

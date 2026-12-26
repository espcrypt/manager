//! `espcrypt filetypes`: the file manager of Linux opens encrypted files with
//! this command, and has it in the menu of the right mouse button.

use crate::common::*;
use anyhow::{Context, Result, bail};
use espcrypt_core::proc::find;
use std::path::{Path, PathBuf};
use std::process::Command;

const MIME: &str = include_str!("help/mime.xml");
const NAME: &str = "Encrypt with espcrypt";

/// A program in the Exec line of a .desktop file.
fn quoted(p: &str) -> String {
    let mut out = String::from("\"");
    for c in p.chars() {
        match c {
            '\\' => out += r"\\\\",
            '"' => out += r#"\\""#,
            '`' => out += r"\\`",
            '$' => out += r"\\$",
            '%' => out += "%%",
            c => out.push(c),
        }
    }
    out + "\""
}

fn desktop(exe: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=espcrypt\nComment=Open encrypted vaults and virtual machines\nExec={} open --pause %f\nTerminal=true\nNoDisplay=true\nMimeType=application/x-espcrypt-vault;application/x-espcrypt-machine;application/x-espcrypt-file;\n",
        quoted(exe)
    )
}

/// One file for each file manager.
fn menus(data: &Path, exe: &str) -> Vec<(PathBuf, String)> {
    let sh = format!("'{}'", exe.replace('\'', r"'\''"));
    // A terminal shows the question for the passphrase.
    let script = include_str!("help/encrypt.sh").replace("ESPCRYPT", &sh);
    let run = data.join("espcrypt/encrypt.sh");
    let exec = quoted(&run.to_string_lossy());
    let nemo = format!(
        "[Nemo Action]\nName={NAME}\nComment=Only your espvault can open it\nExec={exec} %F\nIcon-Name=channel-secure-symbolic\nSelection=notnone\nExtensions=any;\nQuote=double\n"
    );
    let kde = format!(
        "[Desktop Entry]\nType=Service\nMimeType=application/octet-stream;inode/directory;\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\nActions=encrypt;\n\n[Desktop Action encrypt]\nName={NAME}\nIcon=document-encrypt\nExec={exec} %F\n"
    );
    vec![
        (run, script.clone()),
        (data.join("nautilus/scripts").join(NAME), script.clone()),
        (data.join("caja/scripts").join(NAME), script),
        (data.join("nemo/actions/espcrypt.nemo_action"), nemo),
        (data.join("kio/servicemenus/espcrypt.desktop"), kde),
    ]
}

fn dir() -> Result<PathBuf> {
    match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(d) => Ok(d.into()),
        None => Ok(std::env::home_dir().context("no home folder")?.join(".local/share")),
    }
}

/// A new version can have more kinds of files.
pub fn renew(exe: &Path) {
    if cfg!(target_os = "linux") && dir().is_ok_and(|d| d.join("applications/espcrypt.desktop").exists()) {
        let _ = Command::new(exe).args(["filetypes", "on"]).output();
    }
}

fn write(path: &Path, text: &str, mode: u32) -> Result<()> {
    std::fs::create_dir_all(path.parent().context("no folder")?)?;
    std::fs::write(path, text)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    let _ = mode;
    Ok(())
}

pub fn command(a: &[String]) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("on macOS and Windows the espcrypt app opens encrypted files by itself");
    }
    let data = dir()?;
    let on = arg(a, 0).is_empty() || on_off(arg(a, 0))?;
    let (mime, entry) = (data.join("mime/packages/espcrypt.xml"), data.join("applications/espcrypt.desktop"));
    if on {
        let exe = std::env::current_exe()?.to_string_lossy().into_owned();
        write(&mime, MIME, 0o644)?;
        write(&entry, &desktop(&exe), 0o644)?;
        for (path, text) in menus(&data, &exe) {
            write(&path, &text, 0o755)?;
        }
    } else {
        for path in menus(&data, "").into_iter().map(|m| m.0).chain([mime, entry]) {
            let _ = std::fs::remove_file(path);
        }
    }
    let run = |name: &str, args: &[&str]| {
        if let Some(p) = find(name) {
            let _ = Command::new(p).args(args).output();
        }
    };
    run("update-mime-database", &[&data.join("mime").to_string_lossy()]);
    run("update-desktop-database", &[&data.join("applications").to_string_lossy()]);
    if !on {
        out!("Your file manager no longer works with espcrypt");
        return Ok(());
    }
    for t in ["vault", "machine", "file"] {
        run("xdg-mime", &["default", "espcrypt.desktop", &format!("application/x-espcrypt-{t}")]);
    }
    out!("Your file manager now opens .hc32, .vm32 and .ef32 files with espcrypt, and has “{NAME}” in the menu of the right mouse button");
    Ok(())
}

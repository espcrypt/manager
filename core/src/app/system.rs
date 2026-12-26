//! What the app does in the system around it: starting when the user signs in,
//! the menu of the right mouse button, and files on the clipboard.

use super::*;
use crate::proc::run;
use crate::util::hidden;

impl App {
    /// Makes the system as the settings say. Only for the installed app.
    pub(super) fn settle_system(&self) {
        if self.web {
            return;
        }
        let s = self.settings();
        if let Err(e) = start_at_login(s.run_in_background && !s.no_start_at_login) {
            say!(self, "warn", "Could not update starting espcrypt at sign-in: {e:#}");
        }
        if let Err(e) = file_menu(!s.no_file_menu) {
            say!(self, "warn", "[Files] The menu of the right mouse button could not be changed: {e:#}");
        }
    }

    /// The close button of the window.
    pub fn close_window(&self) {
        if self.settings().run_in_background { self.front.close() } else { self.front.quit() }
    }

    pub fn quit(&self) {
        self.front.quit();
    }

    /// Escape on the first page: the window goes away when the app stays.
    pub fn hide_window(&self) {
        if self.settings().run_in_background {
            self.front.close();
        }
    }

    /// The files that were copied in the file manager.
    pub fn clipboard_files(&self) -> Vec<String> {
        let mut l = copied_files(&self.ctx.within(secs(4)));
        l.retain(|p| std::path::Path::new(p).exists());
        l
    }
}

#[cfg(windows)]
fn start_at_login(on: bool) -> Result<()> {
    use crate::registry::{Key, USER};
    if crate::release::VERSION == "dev" {
        return Ok(());
    }
    let k = Key::create(USER, r"Software\Microsoft\Windows\CurrentVersion\Run")?;
    let want = format!("\"{}\" {BACKGROUND}", std::env::current_exe()?.display());
    match (on, k.string("espcrypt")) {
        (true, now) if now != want => k.set("espcrypt", &want)?,
        (false, now) if !now.is_empty() => k.delete("espcrypt"),
        _ => {}
    }
    Ok(())
}

/// In the menu for any file or folder, and in that of an encrypted file.
#[cfg(windows)]
fn file_menu(on: bool) -> Result<()> {
    use crate::i18n::tr;
    use crate::registry::{Key, USER, delete_tree};
    if crate::release::VERSION == "dev" {
        return Ok(());
    }
    let exe = std::env::current_exe()?.display().to_string();
    let own = [crate::sealed::EXT, vault::EXT, vault::MACHINE_EXT].map(|e| format!("NOT System.FileExtension:=\"{e}\"")).join(" AND ");
    for (at, text, arg, only) in [
        ("*", "Encrypt with espcrypt", ENCRYPT_ARG, own.as_str()),
        ("Directory", "Encrypt with espcrypt", ENCRYPT_ARG, ""),
        (concat!("SystemFileAssociations\\", ".ef32"), "Decrypt with espcrypt", DECRYPT_ARG, ""),
    ] {
        let path = format!(r"Software\Classes\{at}\shell\espcrypt");
        if !on {
            delete_tree(USER, &path);
            continue;
        }
        let (k, c) = (Key::create(USER, &path)?, Key::create(USER, &format!(r"{path}\command"))?);
        k.set("MUIVerb", &tr(text))?;
        k.set("Icon", &format!("\"{exe}\",0"))?;
        // For any number of files, not only up to 15.
        k.set("MultiSelectModel", "Player")?;
        if !only.is_empty() {
            k.set("AppliesTo", only)?;
        }
        c.set("", &format!("\"{exe}\" {arg} \"%1\""))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn start_at_login(on: bool) -> Result<()> {
    use anyhow::Context;
    const LABEL: &str = "com.espcrypt.manager.autostart";
    let path = dirs::home_dir().context("no home folder")?.join(format!("Library/LaunchAgents/{LABEL}.plist"));
    if !on {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let exe = std::env::current_exe()?.display().to_string();
    if !exe.contains("/Applications/") {
        return Ok(());
    }
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let want = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{exe}</string>
		<string>{BACKGROUND}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
"#
    );
    if std::fs::read_to_string(&path).is_ok_and(|now| now == want) {
        return Ok(());
    }
    std::fs::create_dir_all(path.with_file_name(""))?;
    Ok(std::fs::write(path, want)?)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn start_at_login(_: bool) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn file_menu(_: bool) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn copied_files(ctx: &Ctx) -> Vec<String> {
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Format FileDropList | ForEach-Object { $_.FullName }";
    let out = run(ctx, hidden("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]), None);
    let text = out.and_then(|o| o.text()).unwrap_or_default();
    text.lines().map(|l| l.trim_start_matches('\u{feff}').trim().to_string()).filter(|l| !l.is_empty()).collect()
}

#[cfg(target_os = "macos")]
fn copied_files(ctx: &Ctx) -> Vec<String> {
    const SCRIPT: &str = "ObjC.import('AppKit')
const options = $.NSDictionary.dictionaryWithObjectForKey($.NSNumber.numberWithBool(true), $.NSPasteboardURLReadingFileURLsOnlyKey)
const urls = $.NSPasteboard.generalPasteboard.readObjectsForClassesOptions($.NSArray.arrayWithObject($.NSURL), options)
const out = []
if (urls && !urls.isNil()) for (let i = 0; i < urls.count; i++) out.push(ObjC.unwrap(urls.objectAtIndex(i).path))
JSON.stringify(out)";
    let out = run(ctx, hidden("/usr/bin/osascript").args(["-l", "JavaScript", "-e", SCRIPT]), None);
    out.and_then(|o| o.text()).ok().and_then(|t| serde_json::from_str(t.trim()).ok()).unwrap_or_default()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn copied_files(ctx: &Ctx) -> Vec<String> {
    let mut tools = [vec!["wl-paste", "--no-newline", "--type", "text/uri-list"], vec!["xclip", "-selection", "clipboard", "-o", "-t", "text/uri-list"]];
    if std::env::var_os("WAYLAND_DISPLAY").is_none() {
        tools.reverse();
    }
    for t in tools {
        let text = run(ctx, hidden(t[0]).args(&t[1..]), None).and_then(|o| o.text()).unwrap_or_default();
        let found: Vec<String> = text.lines().filter_map(|l| l.trim().strip_prefix("file://")).map(crate::link::unescape).collect();
        if !found.is_empty() {
            return found;
        }
    }
    vec![]
}

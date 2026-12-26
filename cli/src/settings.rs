//! The app's settings (settings.json, next to the vaults). The app reads them
//! at start and writes them back from memory, so they only change here while
//! the app is not running.

use crate::common::*;
use anyhow::{Result, anyhow, bail};
use espcrypt_core::app::MirrorConfig;
use espcrypt_core::board::Status;
use espcrypt_core::proc::{self, Ctx};
use espcrypt_core::{backup, config, quick_unlock, time, util, vault};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::LazyLock;

pub type Raw = Map<String, Value>;

pub struct Setting {
    pub name: &'static str,
    pub key: &'static str,
    pub label: String,
    /// What the app uses when the key is missing.
    default: bool,
    /// The key says what is turned off.
    invert: bool,
}

pub static SETTINGS: LazyLock<Vec<Setting>> = LazyLock::new(|| {
    let with = format!("Unlock with {}", quick_unlock::NAME);
    let all = [
        ("quick-unlock", "noQuickUnlock", with.as_str(), false, true),
        ("stay-unlocked", "stayUnlocked", "Stay unlocked, also after a restart", false, false),
        ("confirm-sign", "confirmSign", "Ask before every SSH signature", false, false),
        ("lock-on-remove", "lockOnRemove", "Close vaults when a board is unplugged or gone", true, false),
        ("lock-on-screen-lock", "lockOnScreenLock", "Lock when the screen is locked", false, false),
        ("lock-on-sleep", "lockOnSleep", "Lock when the computer goes to sleep", false, false),
        ("open-after-unlock", "openAfterUnlock", "Show the folder of an opened vault", true, false),
        ("agent-autostart", "agentAutostart", "Start the SSH agent with the app", false, false),
        ("auto-connect", "autoConnect", "Connect boards by itself", true, false),
        ("notify-on-connect", "notifyOnConnect", "Notify when a board connects", true, false),
        ("background", "runInBackground", "Keep the app in the background", true, false),
        ("start-at-login", "noStartAtLogin", "Start the app at sign-in", false, true),
        ("auto-update", "noAutoUpdate", "Look for app updates by itself", false, true),
        ("auto-backup", "autoBackup", "Save every unlocked board to a file once a day", false, false),
        ("right-click", "noFileMenu", "Show espcrypt in the right-click menu of files", false, true),
        ("browser-extension", "noBrowserExtension", "Work with the browser extension", false, true),
    ];
    let new = |(name, key, label, default, invert): (_, _, &str, _, _)| Setting { name, key, label: label.into(), default, invert };
    all.into_iter().filter(|s| s.0 != "quick-unlock" || !quick_unlock::NAME.is_empty()).map(new).collect()
});

impl Setting {
    fn raw(&self, all: &Raw) -> bool {
        all.get(self.key).and_then(Value::as_bool).unwrap_or(self.default)
    }

    pub fn is_on(&self, all: &Raw) -> bool {
        self.raw(all) != self.invert
    }

    pub fn set(&self, on: bool) -> Result<()> {
        set(self.key, on != self.invert)?;
        if self.key == "noQuickUnlock" && !on {
            quick_unlock::forget_all()?;
        }
        Ok(())
    }
}

pub fn path() -> PathBuf {
    config::dir().join("settings.json")
}

pub fn raw() -> Raw {
    std::fs::read(path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The value of a key as the app would read it.
pub fn on(key: &str) -> bool {
    SETTINGS.iter().any(|s| s.key == key && s.raw(&raw()))
}

pub fn value<T: DeserializeOwned + Default>(all: &Raw, key: &str) -> T {
    all.get(key).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

pub fn set(key: &str, value: impl Into<Value>) -> Result<()> {
    let mut all = raw();
    all.insert(key.into(), value.into());
    std::fs::create_dir_all(config::dir())?;
    util::write_file(&path(), &serde_json::to_vec_pretty(&all)?)
}

pub fn mirror() -> MirrorConfig {
    value(&raw(), "mirror")
}

pub fn set_mirror(c: &MirrorConfig) -> Result<()> {
    set("mirror", serde_json::to_value(c)?)
}

fn folder(all: &Raw) -> String {
    match value::<String>(all, "mountBase") {
        p if p.is_empty() => vault::default_dir().to_string_lossy().into_owned(),
        p => p,
    }
}

/// After how many minutes without a key or mouse everything locks; 0 is never.
fn lock_after(all: &Raw) -> String {
    match value::<i64>(all, "lockAfterMinutes") {
        ..=0 => "never".into(),
        1 => "1 minute".into(),
        n => format!("{n} minutes"),
    }
}

fn set_lock_after(s: &str) -> Result<()> {
    let n = match s.trim().to_lowercase().as_str() {
        "" | "off" | "never" => Some(0),
        s => s.parse::<i64>().ok(),
    };
    let n = n.filter(|n| (0..=24 * 60).contains(n)).ok_or_else(|| anyhow!("a number of minutes, or never"))?;
    set("lockAfterMinutes", n)
}

/// The folder of the daily backups, and how many of a board stay.
pub fn backup_folder(all: &Raw) -> (PathBuf, usize) {
    let folder = value::<String>(all, "backupFolder");
    let keep = usize::try_from(value::<i64>(all, "backupKeep")).ok().filter(|n| *n > 0).unwrap_or(backup::DAILY_KEEP);
    (if folder.is_empty() { backup::daily_folder() } else { folder.into() }, keep)
}

fn set_backup_keep(s: &str) -> Result<()> {
    let n = s.trim().parse::<i64>().ok().filter(|n| (1..=365).contains(n));
    set("backupKeep", n.ok_or_else(|| anyhow!("a number of backups, from 1 to 365"))?)
}

fn set_backup_folder(p: &str) -> Result<()> {
    if !p.is_empty() {
        std::fs::create_dir_all(p).map_err(|e| anyhow!("this folder cannot be used: {e}"))?;
    }
    set("backupFolder", p)
}

/// When a board was last saved to a file. Earlier versions of this command
/// wrote it down under another name than the app does.
pub fn last_backup(all: &Raw, st: &Status) -> String {
    let list: BTreeMap<String, String> = value(all, "backups");
    let names = [st.device_id.to_uppercase(), format!("{} {}", st.chip, st.device_id).to_uppercase()];
    let when = |n: &String| list.get(n).map(|t| (time::from_rfc3339(t), t.clone()));
    names.iter().filter_map(when).max().map_or(String::new(), |x| x.1)
}

/// Remembers when a board was saved, for its health and for the next daily
/// backup. The app keeps its own list while it runs.
pub fn note_backup(b: &Board) {
    if app_running() {
        return;
    }
    let mut list: BTreeMap<String, String> = value(&raw(), "backups");
    list.insert(b.id().to_uppercase(), time::rfc3339_local(util::unix_now()));
    let _ = set("backups", json!(list));
}

pub fn app_running() -> bool {
    let run = |program: &str, args: &[&str]| proc::run(&Ctx::new(), util::hidden(program).args(args), None);
    if cfg!(windows) {
        // espcrypt.exe is this command; the second is what the app was called
        // up to version 0.0.102.
        return ["espcrypt-app.exe", "ESP Crypt.exe"].iter().any(|name| {
            let out = run("tasklist", &["/FI", &format!("IMAGENAME eq {name}"), "/NH"]);
            out.is_ok_and(|o| o.out.to_lowercase().contains(&name.to_lowercase()))
        });
    }
    let args: &[&str] = if cfg!(target_os = "macos") { &["-f", "/(espcrypt|ESP Crypt).app/Contents/MacOS/"] } else { &["-x", "espcrypt-app"] };
    run("pgrep", args).is_ok_and(|o| o.ok())
}

pub fn app_closed() -> Result<()> {
    if app_running() {
        bail!("quit the espcrypt app first: it writes its own settings back");
    }
    Ok(())
}

pub fn command(a: &[String]) -> Result<()> {
    let name = arg(a, 0).to_lowercase();
    if a.is_empty() {
        list();
        return Ok(());
    }
    let new = a.get(1).map(String::as_str);
    if new.is_some() {
        app_closed()?;
    }
    let path = |p: &str| if p.is_empty() || p == "default" { String::new() } else { whole_path(p) };
    match name.as_str() {
        "folder" => match new {
            None => out!("{}", folder(&raw())),
            Some(p) => {
                set("mountBase", path(p))?;
                out!("Vaults open in {}", folder(&raw()));
            }
        },
        "lock-after" => {
            new.map_or(Ok(()), set_lock_after)?;
            out!("Lock when nobody used the computer for: {}", lock_after(&raw()));
        }
        "backup-folder" | "backup-keep" => {
            match new {
                None => {}
                Some(n) if name == "backup-keep" => set_backup_keep(n)?,
                Some(p) => set_backup_folder(&path(p))?,
            }
            let (dir, keep) = backup_folder(&raw());
            out!("Daily backups go to {}; the last {keep} of a board stay", dir.display());
        }
        _ => {
            let Some(s) = SETTINGS.iter().find(|s| s.name == name) else {
                let names: Vec<&str> = ["folder", "lock-after", "backup-folder", "backup-keep"].into_iter().chain(SETTINGS.iter().map(|s| s.name)).collect();
                bail!("no setting {:?} ({})", a[0], names.join(", "));
            };
            let on = match new {
                None => s.is_on(&raw()),
                Some(v) => {
                    let on = on_off(v)?;
                    s.set(on)?;
                    on
                }
            };
            out!("{}: {}", s.label, on_word(on));
        }
    }
    Ok(())
}

fn list() {
    let all = raw();
    let mut rows = vec![format!("folder\t{}\tWhere vaults open", folder(&all))];
    rows.extend(SETTINGS.iter().map(|s| format!("{}\t{}\t{}", s.name, on_word(s.is_on(&all)), s.label)));
    let (dir, keep) = backup_folder(&all);
    rows.push(format!("lock-after\t{}\tLock when nobody used the computer for this long", lock_after(&all)));
    rows.push(format!("backup-folder\t{}\tWhere daily backups go", dir.display()));
    rows.push(format!("backup-keep\t{keep}\tHow many daily backups of a board stay"));
    table("SETTING\tNOW\tWHAT", &rows);
}

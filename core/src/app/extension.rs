//! Putting the browser extension in a browser.

use super::*;
use crate::webext::{self, Browser, MANIFEST};
use crate::{config, util};
use anyhow::{Context, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug)]
pub struct BrowserKind {
    pub browser: Browser,
    pub name: &'static str,
    pub found: bool,
}

/// What is left to do in the browser. With a folder there is a page of its own
/// for it, which has buttons to copy what the steps need.
#[derive(Clone, Debug)]
pub enum Install {
    Steps(Vec<&'static str>),
    Folder(String),
}

/// The folder a browser loads the extension from.
fn folder(b: Browser) -> PathBuf {
    config::dir().join(if b == Browser::Chrome { "extension" } else { "extension-firefox" })
}

/// Writes that folder. A browser can have it open, so it is never without files,
/// and the manifest goes last: with that one the rest is there.
fn write(b: Browser) -> Result<PathBuf> {
    let (dir, mut files) = (folder(b), webext::files(b, "")?);
    let manifest = files.remove(MANIFEST);
    let put = |name: &str, data: &[u8]| -> Result<()> {
        let to = dir.join(name);
        if std::fs::read(&to).is_ok_and(|now| now == data) {
            return Ok(());
        }
        std::fs::create_dir_all(to.parent().unwrap_or(&dir))?;
        Ok(std::fs::write(to, data)?)
    };
    for (name, data) in &files {
        put(name, data)?;
    }
    put(MANIFEST, &manifest.context("the extension has no manifest")?)?;
    sweep(&dir, &dir, &files);
    Ok(dir)
}

/// Removes what an earlier version had and this one does not.
fn sweep(top: &Path, dir: &Path, files: &BTreeMap<String, Vec<u8>>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let (path, kind) = (e.path(), e.file_type());
        if kind.as_ref().is_ok_and(|k| k.is_dir()) {
            sweep(top, &path, files);
        } else if kind.is_ok_and(|k| k.is_file())
            && let Ok(rel) = path.strip_prefix(top)
            && let rel = rel.to_string_lossy().replace('\\', "/")
            && rel != MANIFEST
            && !files.contains_key(&rel)
        {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// A command that opens a page in the first browser of a kind that is here.
fn program(b: Browser, page: &str) -> Option<Command> {
    #[cfg(windows)]
    {
        use crate::registry::{COMPUTER, Key, USER};
        let names: &[&str] = match b {
            Browser::Chrome => &["chrome.exe", "brave.exe", "msedge.exe"],
            Browser::Firefox => &["firefox.exe"],
            Browser::Safari => &[],
        };
        let at = |name: &&str| {
            [USER, COMPUTER].into_iter().find_map(|root| {
                let k = Key::open(root, &format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}"))?;
                Some(PathBuf::from(k.string("").trim_matches('"'))).filter(|p| p.is_file())
            })
        };
        let mut c = Command::new(names.iter().find_map(at)?);
        c.arg(page);
        Some(c)
    }
    #[cfg(target_os = "macos")]
    {
        let names: &[&str] = match b {
            Browser::Chrome => &["Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"],
            Browser::Firefox => &["Firefox", "Firefox Developer Edition"],
            Browser::Safari => &["Safari"],
        };
        let name = names.iter().find(|n| Path::new(&format!("/Applications/{n}.app")).exists())?;
        let mut c = Command::new("open");
        c.args(["-a", name]).args((!page.is_empty()).then_some(page));
        Some(c)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let names: &[&str] = match b {
            Browser::Chrome => &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"],
            Browser::Firefox => &["firefox", "firefox-esr", "firefox-developer-edition"],
            Browser::Safari => &[],
        };
        let mut c = Command::new(names.iter().find_map(|n| crate::proc::find(n))?);
        c.arg(page);
        Some(c)
    }
}

/// The part of the app that is the extension in Safari.
fn safari_part() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok().filter(|_| cfg!(target_os = "macos"))?;
    Some(exe.parent()?.parent()?.join("PlugIns/espcrypt-safari.appex")).filter(|p| p.exists())
}

/// Asks the store whether the extension can be installed from there. The page of
/// the store looks the same for one that it does not have.
fn in_store() -> bool {
    let id = webext::STORE.trim_start_matches("chrome-extension://").trim_end_matches('/');
    let url = format!("https://clients2.google.com/service/update2/crx?response=updatecheck&prodversion=140.0&acceptformat=crx3&x=id%3D{id}%26uc");
    let Ok(b) = crate::http::get(&url, secs(6), 1 << 20) else { return false };
    let text = String::from_utf8_lossy(&b).into_owned();
    // <app appid="…" status="ok">
    text.split("<app ").skip(1).filter_map(|t| t.split('>').next()).any(|t| t.contains(&format!("appid=\"{id}\"")) && t.contains(" status=\"ok\""))
}

impl App {
    /// The browsers there is an extension for on this kind of computer.
    pub fn browsers(&self) -> Vec<BrowserKind> {
        let mut out = vec![
            BrowserKind { browser: Browser::Chrome, name: "Chrome, Edge or Brave", found: program(Browser::Chrome, "").is_some() },
            BrowserKind { browser: Browser::Firefox, name: "Firefox", found: program(Browser::Firefox, "").is_some() },
        ];
        if safari_part().is_some() {
            out.push(BrowserKind { browser: Browser::Safari, name: "Safari", found: true });
        }
        out
    }

    fn open_in(&self, b: Browser, page: &str) -> Result<()> {
        self.launch(program(b, page).context("this browser was not found on this computer")?);
        Ok(())
    }

    /// Does what this app can do to add the extension to a browser, and gives
    /// what is left to do there.
    pub fn install_extension(&self, b: Browser) -> Result<Install> {
        // A browser that is new here does not know the app yet.
        self.register_host();
        match b {
            Browser::Chrome if in_store() => {
                let id = webext::STORE.trim_start_matches("chrome-extension://").trim_end_matches('/');
                self.open_in(b, &format!("https://chromewebstore.google.com/detail/{id}"))?;
                Ok(Install::Steps(vec!["On the page that just opened in your browser, click Add to Chrome"]))
            }
            Browser::Chrome => Ok(Install::Folder(write(b)?.to_string_lossy().into())),
            Browser::Firefox => {
                self.reveal(&write(b)?.join(MANIFEST).to_string_lossy());
                let mut steps = vec![
                    "Type about:debugging in the address bar of Firefox. Under This Firefox, click Load Temporary Add-on",
                    "Pick the file manifest.json in the folder that just opened",
                    "Firefox takes it away again when it closes, so do this again then. Only Firefox Developer Edition, Nightly and ESR can keep it: the README of the extension says how",
                ];
                if self.open_in(b, "about:debugging#/runtime/this-firefox").is_err() {
                    steps.insert(0, "This browser was not found here. Open it yourself");
                }
                Ok(Install::Steps(steps))
            }
            Browser::Safari => {
                let Some(part) = safari_part() else {
                    bail!("this app has no part for Safari");
                };
                let mut steps = vec![
                    "In the settings of Safari, under Extensions, turn on espcrypt",
                    "Click Edit Websites there and allow it on all websites",
                ];
                // Apple gives a developer a team; without one Safari only takes it by hand.
                let about = crate::proc::run(&self.ctx, util::hidden("codesign").arg("-dv").arg(part), None).map(|o| o.both()).unwrap_or_default();
                if !about.contains("TeamIdentifier=") || about.contains("TeamIdentifier=not set") {
                    steps.splice(0..0, [
                        "In the settings of Safari, under Advanced, turn on Show features for web developers",
                        "Under Developer, turn on Allow unsigned extensions. Safari forgets this when it quits: this version is not signed with a certificate of Apple yet",
                    ]);
                }
                self.open_in(b, "")?;
                Ok(Install::Steps(steps))
            }
        }
    }

    /// Opens Chrome with the address of its extensions page on the clipboard: it
    /// does not go there when another program asks for it.
    pub fn open_extensions_page(&self) -> Result<()> {
        self.copy("chrome://extensions")?;
        self.open_in(Browser::Chrome, "about:blank")
    }

    /// Brings the folders that browsers load the extension from to this version.
    /// Chrome sees that by itself and starts the extension again.
    pub(super) fn refresh_extension(&self) {
        for b in [Browser::Chrome, Browser::Firefox] {
            // Without one it was never asked for.
            let Ok(now) = std::fs::read(folder(b).join(MANIFEST)) else { continue };
            // Only the one for Chrome has a mark of all files in its manifest.
            if b == Browser::Chrome && webext::files(b, "").is_ok_and(|f| f[MANIFEST] == now) {
                continue;
            }
            match write(b) {
                Err(e) => say!(self, "warn", "Could not update the browser extension: {e:#}"),
                Ok(_) if b == Browser::Chrome => {
                    say!(self, "info", "Browser extension updated; the browser takes it over within 15 minutes, or at its next start");
                }
                Ok(_) => {}
            }
        }
    }
}

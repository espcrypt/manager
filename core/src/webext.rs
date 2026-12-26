//! Makes the browser extension fit for each browser. The folder extension is
//! the one for Chrome, Edge and Brave; the others take the same files with a
//! manifest of their own.

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use sha2::Digest;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Firefox,
    Safari,
}

pub const FIREFOX_ID: &str = "extension@espcrypt.org";

/// What the app gets to hear from the extension that it puts in a folder.
pub const CHROME: &str = "chrome-extension://ahgbihcioafplcliaofcgbcdeaglopof/";
/// The one of the Chrome Web Store, which gives its own number.
pub const STORE: &str = "chrome-extension://ocfofjmiimibbdpkgjckoemlcnflpcgd/";
pub const FIREFOX: &str = "firefox:extension@espcrypt.org";
pub const SAFARI: &str = "safari:espcrypt";

/// The extensions that may talk to the app; nothing else may.
pub const ORIGINS: [&str; 4] = [CHROME, STORE, FIREFOX, SAFARI];

pub const MANIFEST: &str = "manifest.json";

/// Where a copy that Firefox keeps looks for a newer one. Without it Firefox
/// would ask Mozilla, which does not have this extension.
const UPDATES: &str = "https://github.com/espcrypt/manager/releases/latest/download/espcrypt-firefox-updates.json";

fn all() -> BTreeMap<String, Vec<u8>> {
    crate::packed::folder(&crate::packed::packed!("extension"))
}

/// The marks of sites, the names of their domains and other names for them.
/// The app shows the same ones as the extension.
pub fn brands() -> [Value; 3] {
    let js = all().remove("lib/brands.js").unwrap_or_default();
    let mut tables = std::str::from_utf8(&js).unwrap_or("").lines().filter_map(|l| serde_json::from_str(l.split_once(" = ")?.1).ok());
    std::array::from_fn(|_| tables.next().unwrap_or_default())
}

/// Every file of the extension for a browser by its name. An empty version keeps
/// the one in the manifest. For Chrome the manifest also has a mark of all
/// files: with it the extension that runs in the browser sees that the app wrote
/// a newer one.
pub fn files(b: Browser, version: &str) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = all();
    let mut sum = sha2::Sha256::new();
    for (name, data) in &out {
        sum.update(format!("{name} {}\n", data.len()));
        sum.update(data);
    }
    let mut m: Value = serde_json::from_slice(&out[MANIFEST]).context("the manifest of the extension")?;
    if !version.is_empty() {
        m["version"] = version.into();
    }
    match b {
        Browser::Chrome => {
            let version = m["version"].as_str().unwrap_or("").to_string();
            m["version_name"] = format!("{version} ({})", hex::encode(&sum.finalize()[..4])).into();
        }
        Browser::Firefox => firefox(&mut m)?,
        Browser::Safari => safari(&mut m)?,
    }
    if b != Browser::Chrome {
        // Only for the hidden page that Chrome needs for USB.
        out.remove("usb.html");
        out.remove("usb.js");
    }
    out.remove("README.md");
    let mut text = serde_json::to_vec_pretty(&m)?;
    text.push(b'\n');
    out.insert(MANIFEST.into(), text);
    Ok(out)
}

/// Writes the files in a folder. A browser can have it open, so it is never
/// without files, and the manifest goes last: with that one the rest is there.
pub fn write(b: Browser, version: &str, dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let all = files(b, version)?;
    let last = |name: &str| name == MANIFEST;
    for (name, data) in all.iter().filter(|f| !last(f.0)).chain(all.iter().filter(|f| last(f.0))) {
        let to = dir.join(name);
        if std::fs::read(&to).is_ok_and(|now| now == *data) {
            continue;
        }
        std::fs::create_dir_all(to.parent().unwrap_or(dir))?;
        std::fs::write(to, data)?;
    }
    Ok(all)
}

/// Makes the background a page. Firefox has no other kind, and in Safari it can
/// tell which panels are open.
fn as_page(m: &mut Value) -> Result<()> {
    let script = m["background"]["service_worker"].as_str().map(str::to_string);
    let script = script.ok_or_else(|| anyhow!("the manifest of the extension has no background"))?;
    m["background"] = json!({ "scripts": [script], "type": "module" });
    if let Some(p) = m["permissions"].as_array_mut() {
        p.retain(|p| p != "offscreen");
    }
    if let Some(m) = m.as_object_mut() {
        m.remove("key");
        m.remove("minimum_chrome_version");
    }
    Ok(())
}

fn key(m: &mut Value, command: &str, keys: &str, mac: &str) {
    m["commands"][command]["suggested_key"] = json!({ "default": keys, "mac": mac });
}

fn firefox(m: &mut Value) -> Result<()> {
    as_page(m)?;
    // Ctrl+Shift+E is the network page of its developer tools.
    key(m, "_execute_action", "Alt+Shift+E", "Alt+Shift+E");
    // Without this it turns the ws:// of the espvault into wss://.
    m["content_security_policy"] = json!({ "extension_pages": "script-src 'self'; object-src 'self'" });
    // What it reads and saves goes to the app and the espvault, which is outside
    // the browser. Firefox shows this at the install.
    m["browser_specific_settings"] = json!({ "gecko": {
        "id": FIREFOX_ID, "strict_min_version": "140.0", "update_url": UPDATES,
        "data_collection_permissions": { "required": ["authenticationInfo"] },
    }});
    Ok(())
}

fn safari(m: &mut Value) -> Result<()> {
    as_page(m)?;
    // Command+Shift+L is its sidebar.
    key(m, "fill-login", "Ctrl+Shift+F", "Command+Shift+F");
    m["browser_specific_settings"] = json!({ "safari": { "strict_min_version": "18.4" } });
    Ok(())
}

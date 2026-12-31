//! The language of the user, and where the program has its texts. See the shared
//! package for how a text is found.

pub use espcrypt_shared::i18n::*;

use std::collections::HashMap;

fn load(language: &str) -> Texts {
    let (mut app, mut screen) = (HashMap::new(), HashMap::new());
    let at = LANGUAGES.iter().position(|(k, _)| *k == language).unwrap_or(0);
    // English is not in the table: that is what the texts are in.
    let all: Vec<((String, String), [String; 3])> = serde_json::from_slice(&crate::packed::packed!("i18n")).unwrap_or_default();
    for ((kind, key), mut texts) in all {
        let text = at.checked_sub(1).map(|i| std::mem::take(&mut texts[i])).unwrap_or_default();
        if !text.is_empty() {
            if kind == "app" { &mut app } else { &mut screen }.insert(key, text);
        }
    }
    Texts::new(app, screen)
}

/// Sets the language, or that of the system when this one is not known. Gives
/// the language it became.
pub fn choose(language: &str) -> &'static str {
    let at = |l: &str| LANGUAGES.iter().position(|(k, _)| *k == l);
    let known = at(language).or_else(|| {
        system().iter().find_map(|l| at(l.to_lowercase().split(['-', '_', '.']).next().unwrap_or("")))
    });
    LOAD.get_or_init(|| load);
    set(known.unwrap_or(0));
    espcrypt_shared::i18n::language()
}

#[cfg(windows)]
fn system() -> Vec<String> {
    use windows_sys::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
    let (mut n, mut size) = (0, 0);
    let mut buf = Vec::new();
    unsafe {
        if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut n, std::ptr::null_mut(), &mut size) != 0 {
            buf.resize(size as usize, 0u16);
            GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut n, buf.as_mut_ptr(), &mut size);
        }
    }
    String::from_utf16_lossy(&buf).split('\0').filter(|l| !l.is_empty()).map(str::to_string).collect()
}

#[cfg(target_os = "macos")]
fn system() -> Vec<String> {
    // ( "nl-NL", "en-NL" ), a language on each line.
    let out = std::process::Command::new("/usr/bin/defaults").args(["read", "-g", "AppleLanguages"]).output();
    let out = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    out.split(|c| "()\", \n".contains(c)).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn system() -> Vec<String> {
    let var = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    match ["LC_ALL", "LC_MESSAGES", "LANG"].into_iter().find_map(var) {
        // The list of LANGUAGE counts, except when the C language is asked.
        Some(v) if v != "C" && v != "POSIX" => {
            var("LANGUAGE").unwrap_or_default().split(':').map(str::to_string).chain([v]).collect()
        }
        _ => Vec::new(),
    }
}

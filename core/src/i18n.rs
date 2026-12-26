//! What the app says in the language of the user. The app itself, its log and
//! its commands are in English; texts are translated where somebody reads them.
//! `t!` is for a text of the screen, `tr` for what comes from the app itself:
//! errors, progress and notes.

use parking_lot::Mutex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A language is always called by its own name.
pub const LANGUAGES: [(&str, &str); 4] = [("en", "English"), ("nl", "Nederlands"), ("de", "Deutsch"), ("fr", "Français")];

static TEXTS: [OnceLock<Texts>; 4] = [const { OnceLock::new() }; 4];
static NOW: AtomicUsize = AtomicUsize::new(0);

/// A text with places for words of somebody else.
struct Pattern {
    key: String,
    parts: Vec<Part>,
}

enum Part {
    Own(String),
    /// {0} stands for any words, {0#} for a number.
    Place(usize, bool),
}

#[derive(Default)]
struct Texts {
    app: HashMap<String, String>,
    screen: HashMap<String, String>,
    patterns: Vec<Pattern>,
    known: Mutex<HashMap<String, String>>,
}

/// Cuts a text at its places. {0!} is a text of the app too, {0|vault|vaults} a
/// word that goes with a number.
fn places(text: &str) -> impl Iterator<Item = (&str, Option<(usize, &str)>)> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let s = rest?;
        let mut from = 0;
        while let Some(at) = s[from..].find('{').map(|i| i + from) {
            let inside = s[at + 1..].split('}').next().unwrap_or("");
            let digits = inside.len() - inside.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            let more = &inside[digits..];
            let good = digits > 0 && at + 1 + inside.len() < s.len() && (matches!(more, "" | "#" | "!") || more.starts_with('|'));
            if good {
                rest = Some(&s[at + inside.len() + 2..]);
                return Some((&s[..at], Some((inside[..digits].parse().unwrap_or(0), more))));
            }
            from = at + 1;
        }
        rest = None;
        Some((s, None))
    })
}

impl Pattern {
    fn new(key: &str) -> Option<Pattern> {
        let mut parts = Vec::new();
        for (own, place) in places(key) {
            parts.push(Part::Own(own.into()));
            parts.extend(place.map(|(n, more)| Part::Place(n, more == "#")));
        }
        (parts.len() > 1).then(|| Pattern { key: key.into(), parts })
    }

    /// How many letters are its own.
    fn size(&self) -> usize {
        self.parts.iter().map(|p| if let Part::Own(s) = p { s.len() } else { 0 }).sum()
    }
}

/// Finds what is in the places, the shortest that fits.
fn matches<'a>(parts: &[Part], s: &'a str, found: &mut Vec<(usize, &'a str)>) -> bool {
    let (first, more) = match parts {
        [] => return s.is_empty(),
        [first, more @ ..] => (first, more),
    };
    match first {
        Part::Own(own) => s.strip_prefix(own.as_str()).is_some_and(|rest| matches(more, rest, found)),
        Part::Place(n, number) => {
            let ends = s.char_indices().map(|(i, c)| (i + c.len_utf8(), c));
            for (end, c) in ends {
                if *number && !c.is_ascii_digit() && !matches!(c, '.' | ',') {
                    return false;
                }
                found.push((*n, &s[..end]));
                if matches(more, &s[end..], found) {
                    return true;
                }
                found.pop();
            }
            false
        }
    }
}

/// Half a sentence in English is not a name to put in a translated one.
fn phrase(s: &str) -> bool {
    ["the ", "this ", "that ", "a ", "an ", "its ", "your ", "no "].iter().any(|p| s.starts_with(p))
}

fn fill(text: &str, arg: impl Fn(usize) -> String) -> String {
    let mut out = String::new();
    for (own, place) in places(text) {
        out += own;
        let Some((n, more)) = place else { continue };
        match more.strip_prefix('|').and_then(|w| w.split_once('|')) {
            Some((one, many)) => out += if matches!(arg(n).as_str(), "" | "1" | "false") { one } else { many },
            None if more == "!" => out += &tr(&arg(n)),
            None => out += &arg(n),
        }
    }
    out
}

impl Texts {
    fn load(language: &str) -> Texts {
        let mut t = Texts::default();
        let at = LANGUAGES.iter().position(|(k, _)| *k == language).unwrap_or(0);
        // English is not in the table: that is what the texts are in.
        let all: Vec<((String, String), [String; 3])> = serde_json::from_slice(&crate::packed::packed!("i18n")).unwrap_or_default();
        for ((kind, key), mut texts) in all {
            let text = at.checked_sub(1).map(|i| std::mem::take(&mut texts[i])).unwrap_or_default();
            if !text.is_empty() {
                if kind == "app" { &mut t.app } else { &mut t.screen }.insert(key, text);
            }
        }
        t.patterns = t.app.keys().filter_map(|k| Pattern::new(k)).collect();
        // The text with the most words of its own first.
        t.patterns.sort_by(|a, b| b.size().cmp(&a.size()).then_with(|| a.key.cmp(&b.key)));
        t
    }

    fn translate(&self, s: &str) -> String {
        if let Some(t) = self.app.get(s).or_else(|| self.screen.get(s)) {
            return t.clone();
        }
        for p in &self.patterns {
            let mut found = Vec::new();
            if !matches(&p.parts, s, &mut found) {
                continue;
            }
            let to = &self.app[&p.key];
            if found.iter().any(|(n, a)| phrase(a) && !to.contains(&format!("{{{n}!}}"))) {
                continue;
            }
            return fill(to, |n| found.iter().rev().find(|(i, _)| *i == n).map_or(String::new(), |(_, a)| a.to_string()));
        }
        // A few texts after each other, or an error with its cause.
        for between in [" · ", ". ", ": ", "; "] {
            let Some(at) = s.find(between).filter(|at| *at > 0) else { continue };
            // The dot belongs to the sentence before it.
            let cut = at + usize::from(between == ". ");
            let (first, rest) = (&s[..cut], &s[at + between.len()..]);
            let (a, b) = (tr(first), tr(rest));
            if a != first || b != rest {
                return format!("{a}{}{b}", &between[cut - at..]);
            }
        }
        s.into()
    }
}

fn texts() -> Option<&'static Texts> {
    let now = NOW.load(Ordering::Relaxed);
    (now > 0).then(|| TEXTS[now].get_or_init(|| Texts::load(LANGUAGES[now].0)))
}

/// Sets the language, or that of the system when this one is not known. Gives
/// the language it became.
pub fn choose(language: &str) -> &'static str {
    let at = |l: &str| LANGUAGES.iter().position(|(k, _)| *k == l);
    let known = at(language).or_else(|| {
        system().iter().find_map(|l| at(l.to_lowercase().split(['-', '_', '.']).next().unwrap_or("")))
    });
    NOW.store(known.unwrap_or(0), Ordering::Relaxed);
    self::language()
}

/// The language in use.
pub fn language() -> &'static str {
    LANGUAGES[NOW.load(Ordering::Relaxed)].0
}

/// A text of the app in the language of the user, or that text itself when it is
/// not known.
pub fn tr(s: &str) -> Cow<'_, str> {
    let Some(t) = texts().filter(|_| !s.is_empty()) else { return s.into() };
    if let Some(known) = t.known.lock().get(s) {
        return known.clone().into();
    }
    let out = t.translate(s);
    let mut known = t.known.lock();
    if known.len() > 2000 {
        known.clear();
    }
    known.insert(s.into(), out.clone());
    out.into()
}

/// A text of the screen.
pub fn screen(key: &'static str) -> &'static str {
    texts().and_then(|t| t.screen.get(key)).map_or(key, String::as_str)
}

pub fn screen_with(key: &'static str, args: &[&dyn Display]) -> String {
    fill(screen(key), |n| args.get(n).map_or(String::new(), |a| a.to_string()))
}

/// t!("Open") or t!("{0} of {1} files", done, total).
#[macro_export]
macro_rules! t {
    ($key:expr) => { $crate::i18n::screen($key) };
    ($key:expr, $($arg:expr),+ $(,)?) => { $crate::i18n::screen_with($key, &[$(&$arg),+]) };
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

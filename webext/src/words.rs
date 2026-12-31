//! Makes passwords, also for a site with rules of its own.

use crate::backend::Backend;
use crate::state::Made;
use anyhow::{Result, bail};
use js_sys::{Array, Reflect, RegExp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use wasm_bindgen::JsCast;

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const NUMBERS: &str = "23456789";
const SYMBOLS: &str = "-_.!?@#$%&*+=";

/// Every character of the set has the same chance. A password that good refuses
/// is thrown away as a whole.
async fn make(from: Option<&Backend>, set: &[u8], length: usize, good: &dyn Fn(&str, usize) -> bool) -> Result<String> {
    let limit = 256 - 256 % set.len();
    let mut bytes = Vec::new();
    for n in 0..1000 {
        let mut out = String::new();
        while out.len() < length {
            let Some(b) = bytes.pop() else {
                bytes = match from {
                    Some(b) => b.random(96).await?,
                    None => espcrypt_shared::util::random::<96>().to_vec(),
                };
                if bytes.is_empty() {
                    bail!("no random bytes");
                }
                continue;
            };
            if usize::from(b) < limit {
                out.push(set[usize::from(b) % set.len()].into());
            }
        }
        if good(&out, n) {
            return Ok(out);
        }
    }
    Ok(String::new())
}

/// The numbers are of the chip, or of the browser when it does not answer.
async fn draw(b: &Backend, set: &str, length: usize, good: &dyn Fn(&str, usize) -> bool) -> Result<Made> {
    if set.is_empty() || !set.is_ascii() || length == 0 {
        bail!("The rules of this site leave no safe password");
    }
    if let Ok(password) = make(Some(b), set.as_bytes(), length, good).await {
        return Ok(Made { password, source: "chip".into() });
    }
    Ok(Made { password: make(None, set.as_bytes(), length, good).await?, source: "browser".into() })
}

fn holds(text: &str, kind: &str) -> bool {
    text.chars().any(|c| kind.contains(c))
}

/// Many sites refuse a password that misses a kind of character.
pub async fn password(b: &Backend, length: usize, numbers: bool, symbols: bool) -> Result<Made> {
    let kinds: Vec<&str> = [(LOWER, true), (UPPER, true), (NUMBERS, numbers), (SYMBOLS, symbols)].into_iter().filter(|k| k.1).map(|k| k.0).collect();
    draw(b, &kinds.concat(), length.clamp(8, 128), &|text, _| kinds.iter().all(|k| holds(text, k))).await
}

fn class(name: &str) -> String {
    let common = || format!("{LOWER}{UPPER}{NUMBERS}-_.!@#$%*");
    match name.to_ascii_lowercase().as_str() {
        "lower" => LOWER.into(),
        "upper" => UPPER.into(),
        "digit" => NUMBERS.into(),
        "special" => "-~!@#$%^&*_+=`|(){}[:;\"'<>,.?]".into(),
        "ascii-printable" | "unicode" => common(),
        _ => String::new(),
    }
}

#[derive(Debug, Default, PartialEq)]
struct Rules {
    min: usize,
    max: usize,
    /// How often the same character can be there after each other.
    row: usize,
    required: Vec<String>,
    allowed: String,
}

/// Where the [ ] that starts here ends. A ] at its very end is one of its signs.
fn bracket(text: &str) -> Option<usize> {
    let end = text.find(']')? + 1;
    Some(if text[end..].starts_with(']') { end + 1 } else { end })
}

/// passwordrules="minlength: 8; maxlength: 20; required: lower; required: [-!#]"
fn rules(text: &str) -> Rules {
    let mut parts = vec![String::new()];
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let size = if c == '[' { bracket(rest).unwrap_or(1) } else { c.len_utf8() };
        if c == ';' {
            parts.push(String::new());
        } else if let Some(p) = parts.last_mut() {
            p.push_str(&rest[..size]);
        }
        rest = &rest[size..];
    }
    let mut out = Rules::default();
    for part in &parts {
        let Some((name, value)) = part.split_once(':') else { continue };
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
        let number = digits.parse().unwrap_or(0);
        match name.as_str() {
            "minlength" => out.min = out.min.max(number),
            "maxlength" => out.max = if out.max > 0 && number > 0 { out.max.min(number) } else { out.max.max(number) },
            "max-consecutive" => out.row = number,
            "required" | "allowed" => {
                let set = signs(value);
                if set.is_empty() {
                } else if name == "required" {
                    out.required.push(set);
                } else {
                    out.allowed += &set;
                }
            }
            _ => {}
        }
    }
    out
}

/// "lower, [-!#]" as the characters themselves.
fn signs(value: &str) -> String {
    let (mut out, mut word, mut rest) = (String::new(), String::new(), value);
    while let Some(c) = rest.chars().next() {
        if c == '['
            && let Some(end) = bracket(rest)
        {
            out += &class(&std::mem::take(&mut word));
            out += &rest[1..end - 1];
            rest = &rest[end..];
            continue;
        }
        if c.is_ascii_alphabetic() || c == '-' {
            word.push(c);
        } else {
            out += &class(&std::mem::take(&mut word));
        }
        rest = &rest[c.len_utf8()..];
    }
    out + &class(&word)
}

/// What to try when a site says nothing, and then when it refuses one: the signs
/// nearly every site takes, none, and shorter.
const TRIES: [(usize, &str); 5] = [(20, "!@#$%*-_"), (20, ""), (16, "!@#$%"), (12, "!@#$"), (12, "")];

/// The form of a site for a new password.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Form {
    pub rules: String,
    pub min: i64,
    pub max: i64,
    pub pattern: String,
}

fn typable(set: &str) -> String {
    let mut seen = BTreeSet::new();
    set.chars().filter(|c| c.is_ascii_graphic() && seen.insert(*c)).collect()
}

/// The pattern of a field, as the browser reads it. A wrong one counts for none.
fn pattern(text: &str) -> Option<RegExp> {
    if text.is_empty() {
        return None;
    }
    let make: js_sys::Function = Reflect::get(&js_sys::global(), &"RegExp".into()).ok()?.dyn_into().ok()?;
    let args = Array::of2(&format!("^(?:{text})$").into(), &"u".into());
    Reflect::construct(&make, &args).ok()?.dyn_into().ok()
}

fn in_row(text: &str, most: usize) -> bool {
    let b = text.as_bytes();
    most > 0 && b.windows(most + 1).any(|w| w.iter().all(|c| *c == w[0]))
}

pub async fn password_for(b: &Backend, form: &Form, tries: usize) -> Result<String> {
    let own = rules(&form.rules);
    let size = |n: i64| usize::try_from(n).unwrap_or(0);
    let most = [size(form.max), own.max, 128].into_iter().filter(|n| *n > 0).min().unwrap_or(128);
    let asked: Vec<String> = own.required.iter().map(|s| typable(s)).filter(|s| !s.is_empty()).collect();
    let fits = pattern(&form.pattern);
    let fit = |text: &str| fits.as_ref().is_none_or(|r| r.test(text));
    let mut first = String::new();
    for i in 0..TRIES.len() {
        let (usual, symbols) = TRIES[(tries + i) % TRIES.len()];
        let length = usual.max(size(form.min)).max(own.min).min(most);
        let needed: Vec<String> = if !asked.is_empty() || !own.allowed.is_empty() {
            asked.clone()
        } else {
            [LOWER, UPPER, NUMBERS, symbols].into_iter().filter(|s| !s.is_empty()).map(Into::into).collect()
        };
        let good = |text: &str, n: usize| needed.iter().all(|k| holds(text, k)) && !in_row(text, own.row) && (n > 40 || fit(text));
        let made = draw(b, &typable(&(needed.concat() + &own.allowed)), length, &good).await?.password;
        if made.len() < 6 {
            bail!("The rules of this site leave no safe password");
        }
        if fit(&made) {
            return Ok(made);
        }
        if first.is_empty() {
            first = made;
        }
    }
    // The pattern asks for something else; the site says what.
    Ok(first)
}

//! Looks for weak, reused and old passwords, without the network.

use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// How many bits of guessing a password needs to be good enough: about ten
/// random letters and digits.
const ENOUGH: f64 = 50.0;
/// After how many days without a change an account is old.
pub const OLD_DAYS: i64 = 365;

/// What is wrong with the password of one account.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Row {
    pub id: i64,
    pub title: String,
    pub username: String,
    /// Why the password is easy to guess.
    pub weak: Option<&'static str>,
    /// The other accounts with this password.
    pub same: Vec<String>,
    pub old: bool,
    /// The last change of the account, which need not be its password.
    pub updated: i64,
}

/// Every account with a password.
pub fn check(accounts: &[Account], now: i64) -> Vec<Row> {
    let accounts: Vec<&Account> = accounts.iter().filter(|a| !a.password.is_empty()).collect();
    let mut same: HashMap<&str, Vec<&Account>> = HashMap::new();
    for a in &accounts {
        same.entry(&a.password).or_default().push(a);
    }
    let row = |a: &&Account| Row {
        id: a.id,
        title: a.title.clone(),
        username: a.login().into(),
        weak: weak(&a.password, &[&a.title, &a.username, &a.email]),
        same: same[a.password.as_str()].iter().filter(|o| o.id != a.id).map(|o| o.title.clone()).collect(),
        old: a.updated > 0 && now - a.updated > OLD_DAYS * 86400,
        updated: a.updated,
    };
    let mut out: Vec<Row> = accounts.iter().map(row).collect();
    out.sort_by_key(|r| r.title.to_lowercase());
    out
}

/// Why a password is easy to guess. known are words an attacker tries first,
/// such as the name of the site.
pub fn weak(password: &str, known: &[&str]) -> Option<&'static str> {
    let (bits, why) = estimate(password, known);
    if bits >= ENOUGH {
        return None;
    }
    Some(why.unwrap_or(if password.chars().count() >= 12 { "too simple" } else { "too short" }))
}

/// Counts the bits it takes to guess a password. Pieces that everybody uses
/// (common words, 1234, qwerty, a year, aaaa) count for little.
fn estimate(password: &str, known: &[&str]) -> (f64, Option<&'static str>) {
    let raw: Vec<char> = password.chars().collect();
    let lower: Vec<char> = raw.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
    let plain = unleet(&lower);
    let words = names(known);
    let each = per_character(&raw);
    let (mut bits, mut why, mut i) = (0.0, None, 0);
    while i < raw.len() {
        let name = longest(&plain[i..], &words);
        let word = longest(&plain[i..], &COMMON);
        let row = run(&lower[i..]);
        if name > 0 {
            why = why.or(Some("has the name of the site or account in it"));
            (bits, i) = (bits + 4.0, i + name);
        } else if word > 0 {
            why = why.or(Some("has a common word in it"));
            (bits, i) = (bits + 9.0, i + word);
        } else if row >= 3 {
            why = why.or(Some("has a row like 1234, aaaa or qwerty in it"));
            (bits, i) = (bits + 5.0, i + row);
        } else if year(&raw[i..]) {
            (bits, i) = (bits + 6.0, i + 4);
        } else {
            // Letters up to the next thing that is not one: a word, or random.
            let mut n = 0;
            while raw.get(i + n).is_some_and(|c| c.is_alphabetic()) && (n == 0 || longest(&plain[i + n..], &COMMON) == 0) {
                n += 1;
            }
            let one = if n >= 4 && word_like(&raw[i..i + n]) { 2.5 } else { each };
            (bits, i) = (bits + one * n.max(1) as f64, i + n.max(1));
        }
    }
    (bits, why)
}

/// How much one random character of this password adds.
fn per_character(password: &[char]) -> f64 {
    let any = |f: fn(&char) -> bool, n: f64| if password.iter().any(f) { n } else { 0.0 };
    let size = any(char::is_ascii_lowercase, 26.0)
        + any(char::is_ascii_uppercase, 26.0)
        + any(char::is_ascii_digit, 10.0)
        + any(|c| !c.is_ascii_alphanumeric(), 20.0);
    size.max(1.0).log2()
}

/// Tells a word or a name from random letters: capitals only at the start or
/// everywhere, and vowels spread through it.
fn word_like(letters: &[char]) -> bool {
    let large = letters.iter().skip(1).filter(|c| c.is_uppercase()).count();
    let vowel = |c: &char| "aeiouy".contains(c.to_ascii_lowercase());
    if letters.split(vowel).any(|row| row.len() > 4) || large != 0 && large != letters.len() - 1 {
        return false;
    }
    let part = letters.iter().filter(|c| vowel(c)).count() as f64 / letters.len() as f64;
    (0.2..=0.75).contains(&part)
}

fn year(s: &[char]) -> bool {
    matches!(s, ['1', '9', a, b, ..] | ['2', '0', a, b, ..] if a.is_ascii_digit() && b.is_ascii_digit())
}

const ROWS: [&str; 8] =
    ["abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qwertz", "!@#$%^&*()"];

/// How many characters at the start are one row: 1234, 4321, aaaa, qwerty.
fn run(s: &[char]) -> usize {
    let mut best = s.iter().take_while(|c| **c == s[0]).count();
    for line in ROWS {
        let keys: Vec<char> = line.chars().collect();
        let back: Vec<char> = line.chars().rev().collect();
        for keys in [&keys, &back] {
            for at in 0..keys.len() {
                best = best.max(keys[at..].iter().zip(s).take_while(|(a, b)| a == b).count());
            }
        }
    }
    best
}

fn unleet(s: &[char]) -> Vec<char> {
    let plain = |c: &char| "@4301$5!7".chars().position(|x| x == *c).map_or(*c, |i| char::from(b"aaeoissit"[i]));
    s.iter().map(plain).collect()
}

fn plain(word: &str) -> String {
    unleet(&word.chars().collect::<Vec<_>>()).into_iter().collect()
}

/// Splits what the account is called into words of four letters or more.
fn names(known: &[&str]) -> HashSet<String> {
    let split = |s: &&str| s.to_lowercase().split(|c: char| !c.is_alphanumeric()).map(str::to_string).collect::<Vec<_>>();
    known.iter().flat_map(split).filter(|w| w.chars().count() >= 4).map(|w| plain(&w)).collect()
}

fn longest(s: &[char], words: &HashSet<String>) -> usize {
    (4..=s.len().min(24)).rev().find(|n| words.contains(&s[..*n].iter().collect::<String>())).unwrap_or(0)
}

/// The words that lists of stolen passwords are full of.
static COMMON: LazyLock<HashSet<String>> = LazyLock::new(|| {
    "password passwort wachtwoord motdepasse passe welcome welkom willkommen bienvenue
    admin administrator root user guest login letmein master secret geheim hello hallo bonjour iloveyou
    love liefde sunshine princess princesse prinses dragon monkey shadow football voetbal fussball soccer
    baseball basketball hockey superman batman spiderman pokemon starwars naruto minecraft fortnite roblox
    computer internet google facebook instagram twitter microsoft windows apple samsung android iphone
    summer winter spring autumn zomer herfst lente sommer printemps monday friday january february march
    april june july august september october november december januari februari maart juni juli augustus
    oktober qwerty azerty qwertz access freedom whatever trustno1 changeme default test tester testing
    demo temp temporary killer hunter ranger buster tigger ginger pepper cookie banana chocolate cheese
    flower butterfly angel jordan michael michelle jessica jennifer daniel thomas robert andrew charlie
    george matthew joshua ashley nicole hannah maggie bailey harley mustang ferrari porsche mercedes
    corvette yamaha arsenal chelsea liverpool barcelona juventus ajax feyenoord amsterdam rotterdam
    nederland holland belgie deutschland berlin france london america family familie mother father
    schatje lieverd poes hond kitty puppy tiger lion eagle phoenix diamond silver golden orange purple
    yellow black white green blue matrix ninja samurai wizard magic music guitar pass"
        .split_whitespace()
        .map(plain)
        .collect()
});

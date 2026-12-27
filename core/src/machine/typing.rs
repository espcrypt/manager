//! Signing in to a machine at its own keyboard, for one that espcrypt cannot
//! get into in another way. It uses a text screen of Linux next to the desktop.

use super::monitor::Monitor;
use super::socket;
use crate::proc::Ctx;
use crate::util::random;
use anyhow::{Context, Result, bail};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A text screen that Linux keeps free for signing in, also with a desktop.
const FREE: &str = "f6";
const HOLD: u64 = 15;

/// The keys of a letter on a US keyboard, and whether Shift goes with it.
fn key(c: char) -> Option<(String, bool)> {
    let named = |n: &str, shift| Some((n.to_string(), shift));
    match c {
        'a'..='z' | '0'..='9' => named(&c.to_string(), false),
        'A'..='Z' => named(&c.to_lowercase().to_string(), true),
        '\n' => named("ret", false),
        ' ' => named("spc", false),
        _ => {
            const PLAIN: [(char, char, &str); 11] = [
                ('-', '_', "minus"),
                ('=', '+', "equal"),
                ('[', '{', "bracket_left"),
                (']', '}', "bracket_right"),
                ('\\', '|', "backslash"),
                (';', ':', "semicolon"),
                ('\'', '"', "apostrophe"),
                ('`', '~', "grave_accent"),
                (',', '<', "comma"),
                ('.', '>', "dot"),
                ('/', '?', "slash"),
            ];
            if let Some(at) = ")!@#$%^&*(".find(c) {
                return named(&at.to_string(), true);
            }
            PLAIN.iter().find(|p| p.0 == c || p.1 == c).and_then(|p| named(p.2, p.1 == c))
        }
    }
}

/// Whether all of it is on a US keyboard.
pub fn can_type(text: &str) -> bool {
    text.chars().all(|c| key(c).is_some())
}

/// A picture of the screen, three bytes for each point.
#[derive(PartialEq)]
struct Picture {
    size: (usize, usize),
    points: Vec<u8>,
}

impl Picture {
    /// Reads what QEMU writes: P6, the width, the height and 255.
    fn read(b: &[u8]) -> Option<Picture> {
        let (mut at, mut words) = (0, Vec::new());
        while words.len() < 4 {
            let end = at + b.get(at..)?.iter().position(u8::is_ascii_whitespace)?;
            words.push(std::str::from_utf8(&b[at..end]).ok()?);
            at = end + 1;
        }
        let size = (words[1].parse().ok()?, words[2].parse().ok()?);
        let points = b[at..].to_vec();
        (words[0] == "P6" && points.len() == size.0 * size.1 * 3 && !points.is_empty()).then_some(Picture { size, points })
    }

    /// Mostly black with a few letters: no desktop looks like that, and one
    /// that QEMU cannot take a picture of has no letters.
    fn is_text(&self) -> bool {
        let lit = self.points.chunks_exact(3).filter(|p| p.iter().any(|c| *c > 48)).count();
        let part = lit as f64 / (self.points.len() / 3) as f64;
        (0.00005..0.12).contains(&part)
    }

    /// How much of it is the same, from 0 to 1.
    fn like(&self, other: &Picture) -> f64 {
        if self.size != other.size {
            return 0.0;
        }
        let same = self.points.chunks_exact(3).zip(other.points.chunks_exact(3)).filter(|(a, b)| a == b).count();
        same as f64 / (self.points.len() / 3) as f64
    }
}

pub struct Keyboard<'a> {
    ctx: &'a Ctx,
    to: Monitor,
    line: socket::Socket,
    dir: PathBuf,
}

impl Drop for Keyboard<'_> {
    fn drop(&mut self) {
        let _ = self.line.shutdown(std::net::Shutdown::Both);
    }
}

impl<'a> Keyboard<'a> {
    /// agent: the socket of the guest agent. The one to control QEMU is next to it.
    pub fn open(ctx: &'a Ctx, agent: &str) -> Option<Keyboard<'a>> {
        let dir = Path::new(agent).parent().filter(|_| !agent.is_empty())?;
        let line = socket::connect(&dir.join("c"), Duration::from_secs(2)).ok()?;
        let to = Monitor::new(line.try_clone().ok()?, line.try_clone().ok()?, None);
        Some(Keyboard { ctx, to, line, dir: dir.into() })
    }

    pub fn pause(&self, ms: u64) -> Result<()> {
        if self.ctx.sleep(Duration::from_millis(ms)) { Ok(()) } else { self.ctx.check() }
    }

    fn press(&self, keys: &[&str]) -> Result<()> {
        let keys: Vec<_> = keys.iter().map(|k| json!({ "type": "qcode", "data": k })).collect();
        self.to.ask("send-key", Some(&json!({ "keys": keys, "hold-time": HOLD })))?;
        // The next one only after this one was let go.
        self.pause(2 * HOLD)
    }

    pub fn write(&self, text: &str) -> Result<()> {
        for c in text.chars() {
            let (k, shift) = key(c).context("this is not on a US keyboard")?;
            if shift { self.press(&["shift", &k])? } else { self.press(&[&k])? }
        }
        Ok(())
    }

    fn picture(&self) -> Option<Picture> {
        let file = self.dir.join(format!("p{}", hex::encode(random::<6>())));
        let done = self.to.ask("screendump", Some(&json!({ "filename": file.to_string_lossy() })));
        let b = done.ok().and_then(|_| std::fs::read(&file).ok());
        let _ = std::fs::remove_file(&file);
        Picture::read(&b?)
    }

    fn screen(&self, key: &str) -> Result<()> {
        self.press(&["ctrl", "alt", key])?;
        self.pause(1500)
    }

    /// Signs in on a text screen, does this there and shows again what was on
    /// the screen before. None: there is no such screen. Nothing was typed then,
    /// so a password never ends up in a program that is open.
    pub fn signed_in<T>(&self, user: &str, password: &str, run: impl FnOnce(&Self) -> Result<T>) -> Result<Option<T>> {
        let Some(before) = self.picture() else { return Ok(None) };
        self.screen(FREE)?;
        // Somebody may be signed in there, or have typed half a name.
        let there = |p: Option<Picture>| p.is_some_and(|p| p.is_text());
        if !there(self.picture()) {
            self.back(&before)?;
            return Ok(None);
        }
        let work = || {
            self.press(&["ctrl", "c"])?;
            self.press(&["ctrl", "d"])?;
            self.pause(2500)?;
            if !there(self.picture()) {
                bail!("the screen of the machine changed while signing in");
            }
            self.write(user)?;
            self.press(&["ret"])?;
            self.pause(1500)?;
            self.write(password)?;
            self.press(&["ret"])?;
            self.pause(3000)?;
            run(self)
        };
        let done = work();
        self.back(&before)?;
        done.map(Some)
    }

    /// Looks for the screen that was there: nothing tells its number.
    fn back(&self, before: &Picture) -> Result<()> {
        let mut best = (0.0, "f1");
        for k in ["f1", "f2", "f7", "f3"] {
            self.screen(k)?;
            let like = self.picture().map_or(0.0, |p| p.like(before));
            if like > 0.97 {
                return Ok(());
            }
            if like > best.0 {
                best = (like, k);
            }
        }
        self.screen(best.1)
    }
}

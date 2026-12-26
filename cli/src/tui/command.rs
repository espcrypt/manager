//! With : every command of espcrypt works on the boards that are open here. The
//! pages use it for what takes a while or asks things, such as servers and
//! machines.

use super::input::{Field, Form};
use super::{Model, Outside, front};
use crate::common::{Board, end_report, select, selection, take_flags};
use anyhow::{Result, bail};
use espcrypt_core::app::App;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

/// Runs a command with the real terminal, and waits for the user after it.
pub fn outside(app: &Arc<App>, term: &front::Term, o: &Outside) {
    term.outside.store(true, SeqCst);
    // A command keeps the settings in their file, so the app reads them again.
    app.step_aside(true);
    println!("$ espcrypt {}", o.line);
    let kept = selection();
    if let Err(e) = run(app, o) {
        eprintln!("error: {}", App::plain(&e));
    }
    select(kept);
    end_report();
    front::read_line("\nPress Enter to go back ");
    app.step_aside(front::app_runs());
    term.outside.store(false, SeqCst);
}

fn run(app: &App, o: &Outside) -> Result<()> {
    let words = match &o.words {
        Some(w) => take_flags(w),
        None => {
            let words = take_flags(&split_words(&o.line)?);
            if let Some(page) = own_page(&words) {
                bail!("this terminal UI does that itself: {page}");
            }
            words
        }
    };
    if words.is_empty() {
        return Ok(());
    }
    let board = |e: Arc<espcrypt_core::app::Entry>| {
        let st = e.device.status().ok().or_else(|| e.device.last_status(Duration::from_secs(600)))?;
        Some(Board::new(&*e.port, e.device.clone(), st))
    };
    let boards: Vec<Arc<Board>> = app.entries().into_iter().filter_map(board).collect();
    crate::run_on(&boards, &words)
}

/// The page for what cannot run next to this, which has the boards and keeps
/// them unlocked or locked.
fn own_page(words: &[String]) -> Option<&'static str> {
    let word = |i: usize| words.get(i).map_or("", String::as_str);
    Some(match word(0) {
        "--web" | "web" => "quit it first, then run espcrypt --web",
        "agent" if !["status", "env"].contains(&word(1)) => "see SSH keys",
        "install" | "flash" | "chip" => "see Firmware",
        "update" | "lock" | "unlock" | "setup" | "passphrase" | "confirm" => "see Boards",
        "restore" => "see Backup",
        "mirror" | "sync" => "see Mirror",
        "self-update" => "see Settings",
        _ => return None,
    })
}

/// Splits a line like a shell does: "two words" and 'two words' are one word. A
/// backslash is just a character, for Windows paths.
fn split_words(line: &str) -> Result<Vec<String>> {
    let (mut out, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in line.chars() {
        match c {
            _ if quote == Some(c) => quote = None,
            _ if quote.is_some() => word.get_or_insert_default().push(c),
            '"' | '\'' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            ' ' | '\t' => out.extend(word.take()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        bail!("a quote is not closed");
    }
    out.extend(word);
    Ok(out)
}

/// Makes a name one word of a command.
pub fn quoted(s: &str) -> String {
    if s.contains('"') { format!("'{s}'") } else { format!("\"{s}\"") }
}

impl Model {
    /// Runs a command right away.
    pub fn run_line(&mut self, line: &str) {
        self.outside = Some(Outside { line: line.into(), words: None });
    }

    /// As run_line, for words that are not all shown, such as a password, or
    /// that only a page may run.
    pub fn run_words(&mut self, shown: &str, words: Vec<String>) {
        self.outside = Some(Outside { line: shown.into(), words: Some(words) });
    }

    /// Lets the user finish a command first. The | is where the typing goes on.
    pub fn ask_line(&mut self, line: &str) {
        let (before, after) = line.split_once('|').unwrap_or((line, ""));
        let mut field = Field::text("espcrypt", "help");
        field.input.around(before, after);
        let form = Form::new("Command", vec![field], |m, v| {
            let line = v[0].trim();
            if !line.is_empty() {
                m.run_line(line.strip_prefix("espcrypt ").unwrap_or(line));
            }
        });
        self.open(form.note("Any command of espcrypt; help shows them all. The boards that are open here are used."));
    }
}

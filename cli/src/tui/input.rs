//! What stands over the pages: forms, questions and texts.

use super::Model;
use super::style::{accent, muted, plain, selected};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use std::rc::Rc;
use unicode_width::UnicodeWidthChar;

/// One line that the user types in.
#[derive(Clone, Default)]
pub struct Input {
    text: Vec<char>,
    at: usize,
    pub hint: String,
    secret: bool,
}

impl Input {
    pub fn new(hint: impl Into<String>) -> Input {
        Input { hint: hint.into(), ..Default::default() }
    }

    pub fn value(&self) -> String {
        self.text.iter().collect()
    }

    pub fn set(&mut self, text: &str) {
        self.text = text.chars().collect();
        self.at = self.text.len();
    }

    /// Text with the cursor in it.
    pub fn around(&mut self, before: &str, after: &str) {
        self.set(&format!("{before}{after}"));
        self.at = before.chars().count();
    }

    /// Puts in text that was pasted.
    pub fn paste(&mut self, text: &str) {
        for c in text.trim_end_matches(['\r', '\n']).chars() {
            self.put(if c.is_control() { ' ' } else { c });
        }
    }

    fn put(&mut self, c: char) {
        self.text.insert(self.at, c);
        self.at += 1;
    }

    /// Where the word before the cursor starts.
    fn word(&self) -> usize {
        let end = self.text[..self.at].iter().rposition(|c| *c != ' ').map_or(0, |i| i + 1);
        self.text[..end].iter().rposition(|c| *c == ' ').map_or(0, |i| i + 1)
    }

    pub fn key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        // AltGr is Ctrl with Alt on Windows, and types.
        let command = ctrl != k.modifiers.contains(KeyModifiers::ALT);
        match k.code {
            KeyCode::Char('a') if ctrl && command => self.at = 0,
            KeyCode::Char('e') if ctrl && command => self.at = self.text.len(),
            KeyCode::Char('u') if ctrl && command => drop(self.text.drain(..std::mem::take(&mut self.at))),
            KeyCode::Char('k') if ctrl && command => self.text.truncate(self.at),
            KeyCode::Char('w') if ctrl && command => self.erase_word(),
            KeyCode::Backspace if command => self.erase_word(),
            KeyCode::Left if command => self.at = self.word(),
            KeyCode::Char(c) if !command => self.put(c),
            KeyCode::Backspace if self.at > 0 => {
                self.at -= 1;
                self.text.remove(self.at);
            }
            KeyCode::Delete if self.at < self.text.len() => drop(self.text.remove(self.at)),
            KeyCode::Left => self.at = self.at.saturating_sub(1),
            KeyCode::Right => self.at = (self.at + 1).min(self.text.len()),
            KeyCode::Home => self.at = 0,
            KeyCode::End => self.at = self.text.len(),
            _ => {}
        }
    }

    fn erase_word(&mut self) {
        let from = self.word();
        self.text.drain(from..self.at);
        self.at = from;
    }

    /// The line in n cells, with the cursor in sight.
    pub fn line(&self, n: usize, focus: bool) -> Line<'static> {
        let mut out = vec![Span::styled("› ", accent())];
        let cursor = accent().add_modifier(Modifier::REVERSED);
        let n = n.saturating_sub(3).max(1);
        if self.text.is_empty() {
            let hint: String = super::style::cut(&self.hint, n);
            let mut c = hint.chars();
            let first = c.next().unwrap_or(' ');
            out.push(Span::styled(first.to_string(), if focus { cursor } else { super::style::dim() }));
            out.push(Span::styled(c.collect::<String>(), super::style::dim()));
            return out.into();
        }
        let shown = |c: char| if self.secret { '•' } else { c };
        let width = |c: &char| shown(*c).width().unwrap_or(0);
        let mut from = 0;
        while self.text[from..self.at].iter().map(width).sum::<usize>() >= n {
            from += 1;
        }
        let mut room = n;
        for (i, c) in self.text.iter().enumerate().skip(from) {
            let Some(left) = room.checked_sub(width(c)) else { break };
            room = left;
            let style: Style = if focus && i == self.at { cursor } else { plain() };
            out.push(Span::styled(shown(*c).to_string(), style));
        }
        if focus && self.at == self.text.len() {
            out.push(Span::styled(" ", cursor));
        }
        out.into()
    }
}

type Shown = Rc<dyn Fn(&Form) -> bool>;

/// Something to type, or to choose from options.
#[derive(Clone, Default)]
pub struct Field {
    pub label: String,
    pub input: Input,
    pub options: Vec<String>,
    pub choice: usize,
    shown: Option<Shown>,
}

impl Field {
    pub fn text(label: impl Into<String>, hint: impl Into<String>) -> Field {
        Field { label: label.into(), input: Input::new(hint), ..Default::default() }
    }

    pub fn secret(label: impl Into<String>, hint: impl Into<String>) -> Field {
        let mut f = Field::text(label, hint);
        f.input.secret = true;
        f
    }

    pub fn choice<S: Into<String>>(label: impl Into<String>, options: impl IntoIterator<Item = S>) -> Field {
        Field { label: label.into(), options: options.into_iter().map(Into::into).collect(), ..Default::default() }
    }

    /// Yes comes first, so that is chosen.
    pub fn yes(label: impl Into<String>) -> Field {
        Field::choice(label, ["yes", "no"])
    }

    pub fn no(label: impl Into<String>) -> Field {
        Field::choice(label, ["no", "yes"])
    }

    pub fn with(mut self, value: &str) -> Field {
        self.input.set(value);
        self
    }

    /// Chooses an option, when it is there.
    pub fn at(mut self, option: &str) -> Field {
        self.choice = self.options.iter().position(|o| o == option).unwrap_or(self.choice);
        self
    }

    pub fn when(mut self, shown: impl Fn(&Form) -> bool + 'static) -> Field {
        self.shown = Some(Rc::new(shown));
        self
    }

    pub fn options_line(&self, focus: bool) -> Line<'static> {
        let mut out = vec![Span::raw("  ")];
        for (i, o) in self.options.iter().enumerate() {
            if i > 0 {
                out.push(" ".into());
            }
            out.push(match i == self.choice {
                true if focus => Span::styled(format!(" {o} "), selected()),
                true => Span::styled(format!("[{o}]"), accent()),
                false => Span::styled(format!(" {o} "), muted()),
            });
        }
        out.into()
    }
}

type Submit = Box<dyn FnOnce(&mut Model, Vec<String>)>;

pub struct Form {
    pub title: String,
    pub note: String,
    pub fields: Vec<Field>,
    pub focus: usize,
    submit: Submit,
    /// For whoever waits for an answer.
    cancel: Option<Box<dyn FnOnce()>>,
}

impl Form {
    pub fn new(title: impl Into<String>, fields: Vec<Field>, submit: impl FnOnce(&mut Model, Vec<String>) + 'static) -> Form {
        Form { title: title.into(), note: String::new(), fields, focus: 0, submit: Box::new(submit), cancel: None }
    }

    pub fn note(mut self, note: impl Into<String>) -> Form {
        self.note = note.into();
        self
    }

    pub fn or_else(mut self, cancel: impl FnOnce() + 'static) -> Form {
        self.cancel = Some(Box::new(cancel));
        self
    }

    pub fn visible(&self, i: usize) -> bool {
        self.fields[i].shown.as_ref().is_none_or(|f| f(self))
    }

    pub fn value(&self, i: usize) -> String {
        let f = &self.fields[i];
        f.options.get(f.choice).cloned().unwrap_or_else(|| f.input.value())
    }

    pub fn is(&self, i: usize, value: &str) -> bool {
        self.value(i) == value
    }

    /// The fields that fit in h lines, with the focus among them.
    pub fn window(&self, h: usize) -> (usize, usize) {
        let (mut first, mut last) = (self.focus, self.focus);
        let mut room = (h / 3).max(1) - 1;
        while room > 0 {
            let down = (last + 1..self.fields.len()).find(|i| self.visible(*i));
            let up = (0..first).rev().find(|i| self.visible(*i));
            if down.is_none() && up.is_none() {
                break;
            }
            if let Some(i) = down {
                last = i;
                room -= 1;
            }
            if let Some(i) = up.filter(|_| room > 0) {
                first = i;
                room -= 1;
            }
        }
        (first, last)
    }

    pub fn more_after(&self, i: usize) -> bool {
        (i + 1..self.fields.len()).any(|i| self.visible(i))
    }

    fn step(&mut self, by: usize) {
        for _ in 0..self.fields.len() {
            self.focus = (self.focus + by) % self.fields.len();
            if self.visible(self.focus) {
                break;
            }
        }
    }

    /// Turns the options of the field in focus. False when it has none.
    fn turn(&mut self, back: bool) -> bool {
        let f = &mut self.fields[self.focus];
        let n = f.options.len();
        if n == 0 {
            return false;
        }
        f.choice = (f.choice + if back { n - 1 } else { 1 }) % n;
        true
    }
}

pub struct Confirm {
    pub title: String,
    pub message: String,
    /// What has to be typed first.
    pub word: String,
    pub danger: bool,
    pub input: Input,
    yes: Box<dyn FnOnce(&mut Model)>,
    no: Option<Box<dyn FnOnce()>>,
}

impl Confirm {
    pub fn new(title: impl Into<String>, message: impl Into<String>, yes: impl FnOnce(&mut Model) + 'static) -> Confirm {
        Confirm {
            title: title.into(),
            message: message.into(),
            word: String::new(),
            danger: false,
            input: Input::default(),
            yes: Box::new(yes),
            no: None,
        }
    }

    pub fn danger(mut self) -> Confirm {
        self.danger = true;
        self
    }

    pub fn typed(mut self, word: &str) -> Confirm {
        (self.word, self.input) = (word.into(), Input::new(word));
        self.danger()
    }

    pub fn or_else(mut self, no: impl FnOnce() + 'static) -> Confirm {
        self.no = Some(Box::new(no));
        self
    }
}

pub struct Info {
    pub title: String,
    pub body: Vec<Line<'static>>,
    /// Goes away with everything else when nobody is there.
    pub secret: bool,
}

impl Info {
    pub fn new(title: impl Into<String>, body: &str) -> Info {
        Info { title: title.into(), body: body.lines().map(|l| Line::styled(l.to_string(), plain())).collect(), secret: false }
    }

    pub fn copy(&self) -> String {
        self.body.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
    }
}

/// What stands over the pages; one at a time.
#[derive(Default)]
pub enum Over {
    #[default]
    Nothing,
    Form(Form),
    Confirm(Confirm),
    Info(Info),
    Search(super::search::Search),
}

impl Model {
    pub fn open(&mut self, mut f: Form) {
        f.focus = (0..f.fields.len()).find(|i| f.visible(*i)).unwrap_or(0);
        self.over = Over::Form(f);
    }

    pub fn ask(&mut self, c: Confirm) {
        self.over = Over::Confirm(c);
    }

    pub fn info(&mut self, title: impl Into<String>, body: &str) {
        self.over = Over::Info(Info::new(title, body));
    }

    pub fn paste(&mut self, text: &str) {
        match &mut self.over {
            Over::Form(f) if f.fields[f.focus].options.is_empty() => f.fields[f.focus].input.paste(text),
            Over::Confirm(c) if !c.word.is_empty() => c.input.paste(text),
            Over::Search(s) => s.input.paste(text),
            _ => {}
        }
    }

    pub(super) fn key_form(&mut self, mut f: Form, k: KeyEvent) {
        let back = f.fields.len() - 1;
        match k.code {
            KeyCode::Esc => {
                if let Some(cancel) = f.cancel {
                    cancel();
                }
                return;
            }
            KeyCode::Tab | KeyCode::Down => f.step(1),
            KeyCode::BackTab | KeyCode::Up => f.step(back.max(1)),
            KeyCode::Left if f.turn(true) => {}
            KeyCode::Right if f.turn(false) => {}
            KeyCode::Enter if f.more_after(f.focus) => f.step(1),
            KeyCode::Enter => {
                let values = (0..f.fields.len()).map(|i| f.value(i)).collect();
                return (f.submit)(self, values);
            }
            _ if f.fields[f.focus].options.is_empty() => f.fields[f.focus].input.key(k),
            _ => {}
        }
        self.over = Over::Form(f);
    }

    pub(super) fn key_confirm(&mut self, mut c: Confirm, k: KeyEvent) {
        let free = c.word.is_empty();
        match k.code {
            KeyCode::Char('n') if free => return c.no.map_or((), |f| f()),
            KeyCode::Esc => return c.no.map_or((), |f| f()),
            KeyCode::Char('y') if free => return (c.yes)(self),
            KeyCode::Enter if free || c.input.value().trim() == c.word => return (c.yes)(self),
            KeyCode::Enter => self.fail(format!("Type {} to confirm", c.word)),
            _ if !free => c.input.key(k),
            _ => {}
        }
        self.over = Over::Confirm(c);
    }
}

//! The pages in browsers that are open now, and what comes from them. They all
//! show the same; the one that was used last gives it its size.

use crate::scene::{Has, Scene};
use crate::socket::{Message, Receiver, Sender};
use egui::{Event, Key, Modifiers, MouseWheelUnit, PointerButton, Pos2, TouchDeviceId, TouchId, TouchPhase, Vec2, pos2, vec2};
use parking_lot::{Condvar, Mutex};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// Browser pages at the same time.
const MOST: usize = 64;
/// Pictures on their way that the page did not draw yet.
const AHEAD: u64 = 2;

/// How large a page is, in points of the browser, and how many pixels one has.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Size {
    pub all: Vec2,
    pub dots: f32,
}

impl Size {
    /// In a small window everything is smaller, as the pages need some room.
    pub fn scale(self) -> f32 {
        (self.all.x / 860.0).min(self.all.y / 560.0).clamp(0.35, 1.0)
    }
}

struct Now {
    size: Option<Size>,
    language: String,
    seen: bool,
    focus: bool,
    full: bool,
    notes: VecDeque<String>,
    sent: u64,
    drawn: u64,
    has: Has,
}

pub struct Page {
    id: u64,
    now: Mutex<Now>,
    changed: Condvar,
    to: Arc<Sender>,
}

impl Page {
    fn tell(&self, note: String) {
        let mut n = self.now.lock();
        n.notes.push_back(note);
        // Too far behind: it connects again and gets everything afresh.
        if n.notes.len() > 512 {
            self.to.end();
        }
        self.changed.notify_all();
    }

    /// Sends what there is to send, until the page is gone.
    fn serve(&self, hub: &Hub) {
        while !self.to.gone() {
            let (notes, draw) = {
                let mut n = self.now.lock();
                let draw = n.seen && n.size.is_some() && n.sent - n.drawn < AHEAD && n.has.number < hub.number.load(SeqCst);
                if !draw && n.notes.is_empty() {
                    if self.changed.wait_for(&mut n, Duration::from_secs(20)).timed_out() {
                        drop(n);
                        self.to.ping();
                    }
                    continue;
                }
                n.sent += u64::from(draw);
                (std::mem::take(&mut n.notes), draw.then(|| std::mem::take(&mut n.has)))
            };
            notes.iter().for_each(|n| self.to.text(n));
            if let Some(mut has) = draw {
                let m = hub.scene.lock().send(&mut has);
                self.now.lock().has = has;
                self.to.binary(&m);
                hub.changed.notify_all();
            }
        }
    }
}

pub enum Input {
    Egui(Event),
    /// A key as the keyboard has it, for a machine: its place, what it types,
    /// and whether it goes down.
    Key { code: String, key: String, down: bool },
    /// What is on the clipboard, to type it into a machine.
    Clipboard(String),
    Dropped(Vec<String>),
    /// The last page went, or the user looks at something else.
    Away,
}

#[derive(Default)]
struct Pages {
    all: Vec<Arc<Page>>,
    last: u64,
    input: Vec<Input>,
    mods: Modifiers,
    /// When to draw, also when nothing comes in.
    at: Option<Instant>,
    /// Since when nobody is there.
    alone: Option<Instant>,
    /// A page came that knows nothing yet.
    fresh: bool,
    ended: bool,
}

pub struct Hub {
    pages: Mutex<Pages>,
    changed: Condvar,
    scene: Mutex<Scene>,
    number: AtomicU64,
    ids: AtomicU64,
    used: Mutex<Instant>,
}

/// What to draw for.
pub struct Turn {
    pub size: Size,
    pub language: String,
    pub focus: bool,
    pub full: bool,
    pub mods: Modifiers,
    pub input: Vec<Input>,
    pub fresh: bool,
}

impl Hub {
    pub fn new() -> Arc<Hub> {
        Arc::new(Hub {
            pages: Mutex::default(),
            changed: Condvar::new(),
            scene: Mutex::default(),
            number: AtomicU64::new(0),
            ids: AtomicU64::new(1),
            used: Mutex::new(Instant::now()),
        })
    }

    // ---- for the one that draws

    pub fn draw_after(&self, d: Duration) {
        let Some(at) = Instant::now().checked_add(d).filter(|_| d < Duration::from_secs(86400)) else { return };
        let mut p = self.pages.lock();
        if p.at.is_none_or(|old| at < old) {
            p.at = Some(at);
            self.changed.notify_all();
        }
    }

    /// Waits until there is something to draw and somebody who can take it.
    /// None: it is over.
    pub fn turn(&self) -> Option<Turn> {
        let mut p = self.pages.lock();
        loop {
            if p.ended {
                return None;
            }
            let due = p.at.map(|t| t.saturating_duration_since(Instant::now()));
            let mut wait = Duration::from_secs(1);
            if let Some(page) = p.current() {
                let n = page.now.lock();
                let free = n.sent - n.drawn < AHEAD && n.has.number == self.number.load(SeqCst) || n.sent == 0;
                if let (true, Some(size)) = (free, n.size) {
                    if !p.input.is_empty() || due.is_some_and(|d| d.is_zero()) {
                        let (language, focus, full) = (n.language.clone(), n.focus, n.full);
                        drop(n);
                        p.at = None;
                        let fresh = std::mem::take(&mut p.fresh);
                        return Some(Turn { size, language, focus, full, mods: p.mods, input: std::mem::take(&mut p.input), fresh });
                    }
                    wait = due.map_or(wait, |d| d.min(wait));
                }
            }
            self.changed.wait_for(&mut p, wait);
        }
    }

    pub fn show(&self, f: impl FnOnce(&mut Scene) -> bool) {
        {
            let mut s = self.scene.lock();
            if !f(&mut s) {
                return;
            }
            self.number.store(s.number, SeqCst);
        }
        for p in &self.pages.lock().all {
            let _n = p.now.lock();
            p.changed.notify_all();
        }
    }

    // ---- for everybody

    /// To every page.
    pub fn tell(&self, note: Value) {
        let note = note.to_string();
        self.pages.lock().all.iter().for_each(|p| p.tell(note.clone()));
    }

    /// To the page where the user is. False when there is none.
    pub fn tell_one(&self, note: Value) -> bool {
        let p = self.pages.lock();
        p.current().map(|c| c.tell(note.to_string())).is_some()
    }

    pub fn anybody(&self) -> bool {
        !self.pages.lock().all.is_empty()
    }

    pub fn in_view(&self) -> bool {
        self.pages.lock().all.iter().any(|p| p.now.lock().seen)
    }

    pub fn use_now(&self) {
        *self.used.lock() = Instant::now();
    }

    pub fn last_used(&self) -> Duration {
        self.used.lock().elapsed()
    }

    pub fn ended(&self) -> bool {
        self.pages.lock().ended
    }

    /// True once, when the last page has been gone for a while. One that is
    /// loaded again is back sooner.
    pub fn left(&self) -> bool {
        let mut p = self.pages.lock();
        let left = p.alone.is_some_and(|t| t.elapsed() > Duration::from_secs(5));
        if left {
            p.alone = None;
        }
        left
    }

    pub fn end(&self) {
        let all = {
            let mut p = self.pages.lock();
            p.ended = true;
            std::mem::take(&mut p.all)
        };
        self.changed.notify_all();
        for p in all {
            p.to.close();
            p.changed.notify_all();
        }
    }

    // ---- a page

    /// A page that is open, until it closes. first are the notes that it gets
    /// before all else.
    pub fn page(self: &Arc<Self>, to: Arc<Sender>, mut from: Receiver, first: Vec<Value>, until: Instant) {
        let now = Now {
            size: None,
            language: String::new(),
            seen: false,
            focus: false,
            full: false,
            notes: first.iter().map(Value::to_string).collect(),
            sent: 0,
            drawn: 0,
            has: Has::default(),
        };
        let page = Arc::new(Page { id: self.ids.fetch_add(1, SeqCst), now: Mutex::new(now), changed: Condvar::new(), to });
        {
            let mut p = self.pages.lock();
            if p.ended || p.all.len() >= MOST {
                return page.to.close();
            }
            (p.alone, p.fresh) = (None, true);
            p.all.push(page.clone());
        }
        let (me, hub) = (page.clone(), self.clone());
        std::thread::spawn(move || me.serve(&hub));
        while let Ok(Message::Text(t)) = from.next() {
            let Ok(Value::Array(l)) = serde_json::from_str(&t) else { break };
            if Instant::now() > until || self.heard(&page, &l).is_none() {
                break;
            }
        }
        page.to.close();
        page.changed.notify_all();
        let mut p = self.pages.lock();
        let used = p.last == page.id;
        p.all.retain(|x| x.id != page.id);
        if used {
            p.input.push(Input::Away);
            p.input.push(Input::Egui(Event::PointerGone));
        }
        if p.all.is_empty() {
            p.alone = Some(Instant::now());
        }
        drop(p);
        self.draw_after(Duration::ZERO);
    }

    /// One message of a page. None when it is not one of ours.
    fn heard(&self, page: &Arc<Page>, l: &[Value]) -> Option<()> {
        let what = l.first()?.as_str()?;
        let num = |i: usize| l.get(i).and_then(Value::as_f64).map(|v| v as f32).filter(|v| v.is_finite());
        let text = |i: usize| l.get(i).and_then(Value::as_str);
        let yes = |i: usize| l.get(i).and_then(Value::as_bool);
        let mut n = page.now.lock();
        match what {
            "drawn" => {
                n.drawn = l.get(1)?.as_u64()?.min(n.sent);
                page.changed.notify_all();
                drop(n);
                // Under the lock, or the one that waits could miss it.
                let _p = self.pages.lock();
                self.changed.notify_all();
                return Some(());
            }
            "size" => {
                let size = Size { all: vec2(num(1)?.clamp(100.0, 16000.0), num(2)?.clamp(100.0, 16000.0)), dots: num(3)?.clamp(0.25, 8.0) };
                n.size = Some(size);
                n.language = text(4)?.chars().take(20).collect();
                page.changed.notify_all();
                drop(n);
                self.draw_after(Duration::ZERO);
                return Some(());
            }
            "seen" => {
                n.seen = yes(1)?;
                page.changed.notify_all();
                drop(n);
                self.draw_after(Duration::ZERO);
                return Some(());
            }
            "full" => {
                n.full = yes(1)?;
                drop(n);
                self.draw_after(Duration::ZERO);
                return Some(());
            }
            "focus" => n.focus = yes(1)?,
            _ => {}
        }
        let size = n.size?;
        drop(n);
        let scale = size.scale();
        let at = |i: usize| Some(pos2(num(i)?, num(i + 1)?) / scale);
        let mods = |i: usize| {
            let m = l.get(i).and_then(Value::as_u64)?;
            let (ctrl, meta, mac) = (m & 2 != 0, m & 8 != 0, m & 16 != 0);
            Some(Modifiers { alt: m & 1 != 0, ctrl, shift: m & 4 != 0, mac_cmd: mac && meta, command: if mac { meta } else { ctrl } })
        };
        let mut new = Vec::new();
        let mut held = None;
        match what {
            "move" => new.push(Event::PointerMoved(at(1)?)),
            "gone" => new.push(Event::PointerGone),
            "button" => {
                let button = match num(3)? as i32 {
                    0 => PointerButton::Primary,
                    1 => PointerButton::Middle,
                    2 => PointerButton::Secondary,
                    3 => PointerButton::Extra1,
                    4 => PointerButton::Extra2,
                    _ => return Some(()),
                };
                let (pos, modifiers) = (at(1)?, mods(5)?);
                held = Some(modifiers);
                new.push(Event::PointerMoved(pos));
                new.push(Event::PointerButton { pos, button, pressed: yes(4)?, modifiers });
            }
            "wheel" => {
                let (unit, by) = match num(1)? as i32 {
                    0 => (MouseWheelUnit::Point, scale),
                    1 => (MouseWheelUnit::Line, 1.0),
                    _ => (MouseWheelUnit::Page, 1.0),
                };
                let modifiers = mods(4)?;
                held = Some(modifiers);
                new.push(Event::MouseWheel {
                    unit,
                    delta: -vec2(num(2)?, num(3)?) / by,
                    phase: TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                    modifiers,
                });
            }
            "touch" => {
                let phase = match text(2)? {
                    "start" => TouchPhase::Start,
                    "move" => TouchPhase::Move,
                    "end" => TouchPhase::End,
                    _ => TouchPhase::Cancel,
                };
                let (pos, first) = (at(3)?, yes(5)?);
                new.extend(touch(l.get(1)?.as_u64()?, phase, pos, first));
            }
            "key" => {
                let (key, code, down, modifiers) = (text(1)?, text(2)?, yes(3)?, mods(4)?);
                held = Some(modifiers);
                let place = Key::from_name(code);
                self.from(page, size, vec![Input::Key { code: code.into(), key: key.into(), down }], held);
                if let Some(key) = Key::from_name(key).or(place) {
                    new.push(Event::Key { key, physical_key: place, pressed: down, repeat: false, modifiers });
                }
            }
            "text" => new.push(Event::Text(text(1)?.into())),
            "paste" => new.push(Event::Paste(text(1)?.replace("\r\n", "\n"))),
            "copy" => new.push(Event::Copy),
            "cut" => new.push(Event::Cut),
            "ime" => new.push(Event::Ime(match text(1)? {
                "commit" => egui::ImeEvent::Commit(text(2)?.into()),
                _ => egui::ImeEvent::Preedit { text: text(2)?.into(), active_range_chars: None },
            })),
            "focus" => {
                let on = yes(1)?;
                new.push(Event::WindowFocused(on));
                if !on {
                    held = Some(Modifiers::NONE);
                    self.from(page, size, vec![Input::Away], held);
                }
            }
            "clipboard" => self.from(page, size, vec![Input::Clipboard(text(1)?.into())], held),
            "drop" => {
                let paths = l.get(1)?.as_array()?.iter().filter_map(|p| p.as_str().map(String::from)).collect();
                self.from(page, size, vec![Input::Dropped(paths)], held);
            }
            _ => return None,
        }
        if !matches!(what, "gone" | "focus") {
            self.use_now();
        }
        self.from(page, size, new.into_iter().map(Input::Egui).collect(), held);
        Some(())
    }

    fn from(&self, page: &Page, size: Size, new: Vec<Input>, held: Option<Modifiers>) {
        let mut p = self.pages.lock();
        if p.last != page.id {
            let passing = |i: &Input| matches!(i, Input::Egui(Event::PointerMoved(_) | Event::PointerGone | Event::WindowFocused(false)) | Input::Away);
            let old = p.current().filter(|c| c.id != page.id).and_then(|c| c.now.lock().size);
            if old.is_some() && new.iter().all(passing) {
                return;
            }
            p.last = page.id;
            p.at = Some(Instant::now());
            // Everything is somewhere else now, so this went to the wrong place.
            if old.is_some_and(|o| o != size) {
                self.changed.notify_all();
                return;
            }
        }
        p.mods = held.unwrap_or(p.mods);
        for i in new {
            // Only the last place of the mouse counts.
            if let (Input::Egui(Event::PointerMoved(_)), Some(Input::Egui(Event::PointerMoved(_)))) = (&i, p.input.last()) {
                p.input.pop();
            }
            p.input.push(i);
        }
        self.changed.notify_all();
    }
}

impl Pages {
    fn current(&self) -> Option<&Arc<Page>> {
        let seen = |p: &&Arc<Page>| {
            let n = p.now.lock();
            n.seen && n.size.is_some()
        };
        self.all.iter().find(|p| p.id == self.last && seen(p)).or_else(|| self.all.iter().rev().find(seen))
    }
}

/// The first finger is the mouse too.
fn touch(id: u64, phase: TouchPhase, pos: Pos2, first: bool) -> Vec<Event> {
    let mut l = vec![Event::Touch { device_id: TouchDeviceId(0), id: TouchId(id), phase, pos, force: None }];
    let press = |pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
    match phase {
        _ if !first => {}
        TouchPhase::Start => l.extend([Event::PointerMoved(pos), press(true)]),
        TouchPhase::Move => l.push(Event::PointerMoved(pos)),
        TouchPhase::End => l.extend([press(false), Event::PointerGone]),
        TouchPhase::Cancel => l.push(Event::PointerGone),
    }
    l
}

/// The words of the page itself, in the language in use.
pub fn words() -> Value {
    let all = [
        "Download to this device",
        "Choose from this device",
        "Or on the computer where espcrypt runs:",
        "On the computer where espcrypt runs:",
        "Up",
        "This computer",
        "Nothing here",
        "Name",
        "Save here",
        "Use this folder",
        "Choose",
        "Cancel",
        "Give only the name of the file",
        "There already is a {0} here. Choose another name.",
        "espcrypt does not answer; trying again",
        "Sending {0}…",
        "A folder cannot be dropped in a browser. Choose Upload folder instead.",
    ];
    let words: serde_json::Map<String, Value> = all.iter().map(|w| (w.to_string(), json!(espcrypt_core::i18n::tr(w)))).collect();
    json!({ "words": words, "language": espcrypt_core::i18n::language() })
}

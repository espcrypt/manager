//! Draws the pages, without a window, whenever something changed and somebody
//! can see it.

use crate::browser::Browser;
use crate::hub::{Hub, Input, Turn, words};
use crate::screen::{Screen, Want};
use egui::{Context, CursorIcon, OutputCommand, Pos2, RawInput, Rect, ViewportId, vec2};
use espcrypt_core::i18n;
use espcrypt_ui::{Desk, Screens};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// No more pictures a second than this many milliseconds allow.
const PACE: Duration = Duration::from_millis(15);

struct Look {
    hub: Arc<Hub>,
    browser: Arc<Browser>,
    desk: Desk,
    ctx: Context,
    screens: Screens,
    machine: Option<Screen>,
    begun: Instant,
    language: String,
    cursor: CursorIcon,
    ime: Option<[i32; 4]>,
    mods: egui::Modifiers,
}

/// Goes on until the hub ends.
pub fn run(browser: &Arc<Browser>, desk: &Desk, make: impl FnOnce(Desk, &Context) -> Screens) {
    let ctx = Context::default();
    let hub = browser.hub.clone();
    let wake = hub.clone();
    ctx.set_request_repaint_callback(move |r| wake.draw_after(r.delay));
    let mut me = Look {
        screens: make(desk.clone(), &ctx),
        browser: browser.clone(),
        desk: desk.clone(),
        machine: None,
        begun: Instant::now(),
        language: "-".into(),
        cursor: CursorIcon::Default,
        ime: None,
        mods: egui::Modifiers::NONE,
        hub,
        ctx,
    };
    while let Some(t) = me.hub.turn() {
        let from = Instant::now();
        me.draw(t);
        std::thread::sleep(PACE.saturating_sub(from.elapsed()));
    }
    desk.detach();
}

impl Look {
    /// The language of the settings, or else the one of the browser.
    fn speak(&mut self, theirs: &str) {
        let set = self.desk.app.settings().language;
        let want = if set.is_empty() { theirs.split(['-', '_']).next().unwrap_or_default().to_lowercase() } else { set };
        if want != self.language {
            if i18n::choose(&want) != want {
                i18n::choose("en");
            }
            self.language = want;
            self.hub.tell(words());
        }
    }

    fn draw(&mut self, t: Turn) {
        self.speak(&t.language);
        let asked = self.browser.machine.lock().take();
        if let Some(m) = asked {
            let wake = self.hub.clone();
            self.machine = Some(Screen::new(m, move || wake.draw_after(Duration::ZERO)));
            self.hub.tell(json!({ "machine": true }));
        }

        let mut events = Vec::with_capacity(t.input.len() + 1);
        if t.mods != self.mods {
            self.mods = t.mods;
            events.push(egui::Event::ModifiersChanged(t.mods));
        }
        for i in t.input {
            match (i, &mut self.machine) {
                (Input::Dropped(l), None) => {
                    let l: Vec<String> = l.into_iter().filter(|p| self.browser.files.own(p.as_ref())).collect();
                    if !l.is_empty() {
                        self.screens.drop_files(l);
                    }
                }
                (Input::Key { code, key, down }, Some(m)) => m.key(&code, &key, down),
                (Input::Clipboard(text), Some(m)) => m.type_text(&text),
                (Input::Away, Some(m)) => m.release(),
                (Input::Egui(e), m) => {
                    // The keys are for the machine, unless something is asked over it.
                    let keys = matches!(e, egui::Event::Key { .. } | egui::Event::Text(_) | egui::Event::Paste(_) | egui::Event::Copy | egui::Event::Cut | egui::Event::Ime(_));
                    if !keys || m.is_none() || asked_something(&self.desk) {
                        events.push(e);
                    }
                }
                _ => {}
            }
        }

        let scale = t.size.scale();
        let dots = t.size.dots * scale;
        // Whole pixels, so that the page can show them one to one.
        let pixels = [(t.size.all.x * t.size.dots).round(), (t.size.all.y * t.size.dots).round()];
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(pixels[0], pixels[1]) / dots)),
            max_texture_side: Some(8192),
            time: Some(self.begun.elapsed().as_secs_f64()),
            events,
            focused: t.focus,
            ..Default::default()
        };
        let window = input.viewports.entry(ViewportId::ROOT).or_default();
        (window.native_pixels_per_point, window.focused, window.fullscreen) = (Some(dots), Some(t.focus), Some(t.full));

        let (screens, desk) = (&mut self.screens, &self.desk);
        let machine = &mut self.machine;
        let out = self.ctx.run_ui(input, |ui| match machine {
            Some(m) if !asked_something(desk) => m.show(ui, t.full),
            _ => screens.show(ui),
        });
        if let Some(v) = out.viewport_output.get(&ViewportId::ROOT) {
            self.hub.draw_after(v.repaint_delay);
        }
        self.wants();

        let list = self.ctx.tessellate(out.shapes, out.pixels_per_point);
        self.hub.show(|s| s.set(pixels.map(|v| v as u32), out.pixels_per_point, &list, out.textures_delta));

        let p = out.platform_output;
        for c in p.commands {
            match c {
                OutputCommand::CopyText(s) => drop(self.browser.copy(&s)),
                OutputCommand::OpenUrl(u) => drop(self.hub.tell_one(json!({ "open": u.url }))),
                _ => {}
            }
        }
        if p.cursor_icon != self.cursor {
            self.cursor = p.cursor_icon;
            self.hub.tell(self.pointer());
        }
        // Where the cursor of a text is, for the window of an input method.
        let ime = p.ime.map(|i| {
            let r = i.cursor_rect * scale;
            [r.min.x, r.min.y, r.width(), r.height()].map(|v| v.round() as i32)
        });
        if ime != self.ime {
            self.ime = ime;
            self.hub.tell(json!({ "typing": ime }));
        }
        if t.fresh {
            self.greet();
        }
    }

    fn pointer(&self) -> serde_json::Value {
        json!({ "cursor": cursor(self.cursor) })
    }

    /// What a page that was just opened has to know too.
    fn greet(&self) {
        self.hub.tell(words());
        self.hub.tell(self.pointer());
        self.hub.tell(json!({ "typing": self.ime, "machine": self.machine.is_some() }));
    }

    fn wants(&mut self) {
        let Some(m) = &mut self.machine else { return };
        for w in std::mem::take(&mut m.wants) {
            match w {
                Want::Full(on) => drop(self.hub.tell_one(json!({ "full": on }))),
                Want::Clipboard => drop(self.hub.tell_one(json!({ "clipboard": true }))),
                Want::Close => {
                    m.release();
                    self.machine = None;
                    self.hub.tell(json!({ "machine": false, "full": false }));
                    self.ctx.request_repaint();
                    return;
                }
            }
        }
    }
}

/// Then the pages show, also over a machine.
fn asked_something(d: &Desk) -> bool {
    d.see(|s| !s.questions.is_empty() || s.unlock.is_some())
}

/// What CSS calls it.
fn cursor(c: CursorIcon) -> &'static str {
    use CursorIcon::*;
    match c {
        Default => "default",
        None => "none",
        ContextMenu => "context-menu",
        Help => "help",
        PointingHand => "pointer",
        Progress => "progress",
        Wait => "wait",
        Cell => "cell",
        Crosshair => "crosshair",
        Text => "text",
        VerticalText => "vertical-text",
        Alias => "alias",
        Copy => "copy",
        Move => "move",
        NoDrop => "no-drop",
        NotAllowed => "not-allowed",
        Grab => "grab",
        Grabbing => "grabbing",
        AllScroll => "all-scroll",
        ResizeHorizontal => "ew-resize",
        ResizeNeSw => "nesw-resize",
        ResizeNwSe => "nwse-resize",
        ResizeVertical => "ns-resize",
        ResizeEast => "e-resize",
        ResizeSouthEast => "se-resize",
        ResizeSouth => "s-resize",
        ResizeSouthWest => "sw-resize",
        ResizeWest => "w-resize",
        ResizeNorthWest => "nw-resize",
        ResizeNorth => "n-resize",
        ResizeNorthEast => "ne-resize",
        ResizeColumn => "col-resize",
        ResizeRow => "row-resize",
        ZoomIn => "zoom-in",
        ZoomOut => "zoom-out",
    }
}

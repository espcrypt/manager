//! The screen of a machine: what comes from it, and the mouse and keys back.

pub mod keys;
mod view;
mod vnc;

pub use view::View;
pub use vnc::Vnc;

use egui::{Color32, ColorImage};
use parking_lot::Mutex;
use std::sync::Arc;

/// Where the points of a picture are.
pub trait Source: Send + Sync {
    /// The points of this part, which is inside the picture.
    fn read(&self, part: Part) -> Vec<Color32>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Part {
    pub fn all([w, h]: [usize; 2]) -> Part {
        Part { x: 0, y: 0, w, h }
    }

    fn with(self, o: Part) -> Part {
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        Part { x, y, w: (self.x + self.w).max(o.x + o.w) - x, h: (self.y + self.h).max(o.y + o.h) - y }
    }

    fn inside(self, [w, h]: [usize; 2]) -> Option<Part> {
        let (x, y) = (self.x.min(w), self.y.min(h));
        let p = Part { x, y, w: self.w.min(w - x), h: self.h.min(h - y) };
        (p.w > 0 && p.h > 0).then_some(p)
    }
}

/// The mouse as the machine draws it.
pub struct Cursor {
    pub image: ColorImage,
    pub hot: [usize; 2],
}

#[derive(Default)]
struct Now {
    size: [usize; 2],
    source: Option<Arc<dyn Source>>,
    new: Option<Part>,
    /// The size or the source is another one, so everything is new.
    whole: bool,
    cursor: Option<Cursor>,
}

/// What a machine shows now. The one who brings it and the one who draws it are
/// different threads.
pub struct Picture {
    now: Mutex<Now>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl Picture {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Arc<Picture> {
        Arc::new(Picture { now: Mutex::default(), wake: Box::new(wake) })
    }

    pub fn show(&self, size: [usize; 2], source: Arc<dyn Source>) {
        {
            let mut n = self.now.lock();
            (n.size, n.source, n.new, n.whole) = (size, Some(source), None, true);
        }
        (self.wake)();
    }

    pub fn changed(&self, part: Part) {
        {
            let mut n = self.now.lock();
            let Some(part) = part.inside(n.size) else { return };
            n.new = Some(n.new.map_or(part, |p| p.with(part)));
        }
        (self.wake)();
    }

    pub fn cursor(&self, c: Cursor) {
        self.now.lock().cursor = Some(c);
        (self.wake)();
    }

    pub fn wake(&self) {
        (self.wake)();
    }

    pub fn size(&self) -> [usize; 2] {
        self.now.lock().size
    }
}

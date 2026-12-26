//! Text on the pages.

use crate::theme::*;
use egui::text::{LayoutJob, TextFormat, TextWrapping};
use egui::{Align, Color32, Galley, Response, Sense, Ui, vec2};
use std::sync::Arc;

/// A piece of text and how it looks.
#[derive(Clone)]
pub struct Words {
    text: String,
    size: f32,
    face: Face,
    color: Color32,
    /// The distance between lines, as a part of the size.
    apart: f32,
    lines: usize,
    align: Align,
    select: bool,
}

pub fn words(text: impl Into<String>) -> Words {
    Words { text: text.into(), size: 13.0, face: Face::Regular, color: TEXT, apart: 1.35, lines: 0, align: Align::Min, select: false }
}

/// The first line of a row.
pub fn title(text: impl Into<String>) -> Words {
    words(text).size(13.5).face(Face::Medium).color(INK).one()
}

/// The small line below it.
pub fn sub(text: impl Into<String>) -> Words {
    words(text).size(12.0).color(MUTE).one()
}

/// An explanation that may take more lines.
pub fn hint(text: impl Into<String>) -> Words {
    words(text).size(12.5).color(MUTE).apart(1.45)
}

pub fn label(text: impl Into<String>) -> Words {
    words(text).face(Face::Bold).color(INK)
}

/// A code or a password.
pub fn secret(text: impl Into<String>) -> Words {
    words(text).size(15.0).face(Face::Bold).color(ACCENT)
}

impl Words {
    pub fn size(self, size: f32) -> Words {
        Words { size, ..self }
    }

    pub fn face(self, face: Face) -> Words {
        Words { face, ..self }
    }

    pub fn medium(self) -> Words {
        self.face(Face::Medium)
    }

    pub fn bold(self) -> Words {
        self.face(Face::Bold)
    }

    pub fn mono(self) -> Words {
        self.face(Face::Mono)
    }

    pub fn color(self, color: Color32) -> Words {
        Words { color, ..self }
    }

    pub fn apart(self, apart: f32) -> Words {
        Words { apart, ..self }
    }

    /// One line; what does not fit becomes "…".
    pub fn one(self) -> Words {
        self.lines(1)
    }

    pub fn lines(self, lines: usize) -> Words {
        Words { lines, ..self }
    }

    pub fn center(self) -> Words {
        Words { align: Align::Center, ..self }
    }

    /// Can be selected and copied.
    pub fn select(self) -> Words {
        Words { select: true, ..self }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    fn job(&self, width: f32) -> LayoutJob {
        let format = TextFormat {
            line_height: Some((self.size * self.apart).round()),
            valign: Align::Center,
            ..TextFormat::simple(self.face.at(self.size), self.color)
        };
        let mut job = LayoutJob::single_section(self.text.clone(), format);
        job.wrap = TextWrapping { max_width: width, ..Default::default() };
        if self.lines > 0 {
            job.wrap.max_rows = self.lines;
            job.wrap.break_anywhere = self.lines == 1;
        }
        job.halign = self.align;
        job
    }

    pub fn galley(&self, ui: &Ui, width: f32) -> Arc<Galley> {
        ui.painter().layout_job(self.job(width))
    }

    /// How wide it is on one line.
    pub fn width(&self, ui: &Ui) -> f32 {
        self.galley(ui, f32::INFINITY).size().x
    }

    /// Puts it at a place, in the middle of that height.
    pub fn paint(&self, ui: &Ui, rect: egui::Rect) -> Arc<Galley> {
        let g = self.galley(ui, rect.width());
        let x = match self.align {
            Align::Min => rect.left(),
            Align::Center => rect.center().x,
            Align::Max => rect.right(),
        };
        ui.painter().galley(egui::pos2(x, rect.center().y - g.size().y / 2.0), g.clone(), self.color);
        g
    }

    /// Takes the whole width when it is in the middle, else only its own.
    pub fn show(&self, ui: &mut Ui) -> Response {
        let width = ui.available_width();
        if self.select {
            return ui.add(egui::Label::new(self.job(width)).selectable(true));
        }
        let g = self.galley(ui, width);
        let wide = if self.align == Align::Center && width.is_finite() { width } else { g.size().x };
        let (rect, r) = ui.allocate_exact_size(vec2(wide, g.size().y), Sense::hover());
        let x = if self.align == Align::Center { rect.center().x } else { rect.left() };
        let cut = g.elided;
        ui.painter().galley(egui::pos2(x, rect.top()), g, self.color);
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &self.text));
        if cut { r.on_hover_text(&self.text) } else { r }
    }
}

/// Numbers for people: 1.50 MB.
pub fn bytes(n: i64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    // What would round to 1024.00 is written in the next unit.
    while v >= 1023.995 && i < 5 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.2} {}", ["KB", "MB", "GB", "TB", "PB", "EB"][i])
}

/// "3 h ago"
pub fn ago(unix: i64) -> String {
    use espcrypt_core::t;
    let s = (espcrypt_core::util::unix_now() - unix).max(0);
    match s {
        ..60 => t!("just now").into(),
        60..3600 => t!("{0} min ago", s / 60),
        3600..172_800 => t!("{0} h ago", s / 3600),
        172_800..5_184_000 => t!("{0} days ago", s / 86400),
        _ => date(unix),
    }
}

pub fn date(unix: i64) -> String {
    let d = espcrypt_core::time::local(unix);
    let (y, m, d) = (d.year(), u8::from(d.month()), d.day());
    match espcrypt_core::i18n::language() {
        "nl" => format!("{d}-{m}-{y}"),
        "de" => format!("{d}.{m}.{y}"),
        "fr" => format!("{d:02}/{m:02}/{y}"),
        _ => format!("{y}-{m:02}-{d:02}"),
    }
}

/// The first letter as a capital.
pub fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect())
}

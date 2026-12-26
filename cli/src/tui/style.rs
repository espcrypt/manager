//! Colours, and small pieces of text with them.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const fn hex(c: u32) -> Color {
    Color::Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

pub const ACCENT: Color = hex(0x34d399);
pub const BORDER: Color = hex(0x3f3f3f);
pub const RED: Color = hex(0xfb7185);
const TEXT: Color = hex(0xe5e5e5);
const PANEL: Color = hex(0x262626);
const DARK: Color = hex(0x0a0a0a);
const YELLOW: Color = hex(0xfbbf24);
const STOPS: [Color; 8] =
    [hex(0x10b981), ACCENT, hex(0x6ee7b7), hex(0xa3e635), hex(0xd9f99d), hex(0xa3e635), hex(0x6ee7b7), ACCENT];

pub fn plain() -> Style {
    Style::new().fg(TEXT)
}

pub fn title() -> Style {
    plain().add_modifier(Modifier::BOLD)
}

pub fn muted() -> Style {
    Style::new().fg(hex(0x8a8a8a))
}

pub fn dim() -> Style {
    Style::new().fg(hex(0x5a5a5a))
}

pub fn ok() -> Style {
    Style::new().fg(ACCENT)
}

pub fn accent() -> Style {
    ok().add_modifier(Modifier::BOLD)
}

pub fn warn() -> Style {
    Style::new().fg(YELLOW)
}

pub fn err() -> Style {
    Style::new().fg(RED)
}

pub fn selected() -> Style {
    Style::new().fg(DARK).bg(ACCENT).add_modifier(Modifier::BOLD)
}

/// "#rrggbb" as a colour.
pub fn from_hex(s: &str) -> Color {
    u32::from_str_radix(s.trim_start_matches('#'), 16).map_or(ACCENT, hex)
}

fn on(text: String, bg: Color, fg: Color) -> Span<'static> {
    Span::styled(format!(" {text} "), Style::new().fg(fg).bg(bg))
}

pub fn pill(text: impl Into<String>, good: bool) -> Span<'static> {
    if good { on(text.into(), ACCENT, DARK) } else { on(text.into(), hex(0x404040), TEXT) }
}

pub fn warn_pill(text: impl Into<String>) -> Span<'static> {
    on(text.into(), YELLOW, DARK)
}

/// Letters whose colours move along with phase.
pub fn gradient(s: &str, phase: usize) -> Vec<Span<'static>> {
    let mut i = phase;
    let letter = |c: char| {
        let style = Style::new().fg(STOPS[i % STOPS.len()]).add_modifier(Modifier::BOLD);
        i += usize::from(c != ' ');
        Span::styled(c.to_string(), style)
    };
    s.chars().map(letter).collect()
}

/// A bar of width cells, filled for part of all.
pub fn bar(part: i64, all: i64, width: usize) -> Vec<Span<'static>> {
    let full = (part.clamp(0, all) as usize * width).checked_div(all.max(0) as usize).unwrap_or(0);
    let mix = |a: usize, b: usize, i: usize| ((a * (width - i) + b * i) / width.max(1)) as u8;
    let cell = |i: usize| {
        if i < full {
            Span::styled("█", Style::new().fg(Color::Rgb(mix(0x10, 0xa3, i), mix(0xb9, 0xe6, i), mix(0x81, 0x35, i))))
        } else {
            Span::styled("░", dim())
        }
    };
    (0..width).map(cell).collect()
}

/// Keys and what they do.
pub fn help(pairs: &[(&str, &str)]) -> Line<'static> {
    let mut out = Vec::new();
    for (i, (key, what)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push("  ".into());
        }
        out.push(on(key.to_string(), PANEL, TEXT));
        out.push(Span::styled(format!(" {what}"), muted()));
    }
    out.into()
}

/// What of a text fits in n cells.
pub fn cut(s: &str, n: usize) -> String {
    if s.width() <= n {
        return s.into();
    }
    let mut room = n.saturating_sub(1);
    let fits = |c: &char| {
        let w = c.width().unwrap_or(0);
        w <= room && {
            room -= w;
            true
        }
    };
    s.chars().take_while(fits).chain(['…']).collect()
}

/// As cut, for text in pieces.
pub fn cut_spans(spans: Vec<Span<'static>>, n: usize) -> Vec<Span<'static>> {
    if spans.iter().map(Span::width).sum::<usize>() <= n {
        return spans;
    }
    let (mut room, mut out) = (n, Vec::new());
    for s in spans {
        let w = s.width();
        if w >= room {
            // One cell stays for the dots, also when this piece just fits.
            let text = if w == room { cut(&format!("{}…", s.content), room) } else { cut(&s.content, room) };
            out.push(Span::styled(text, s.style));
            break;
        }
        room -= w;
        out.push(s);
    }
    out
}

/// Breaks a text at its spaces into lines of at most n cells. Spaces at the
/// start of a line and between words stay.
pub fn wrap(text: &str, n: usize) -> Vec<String> {
    let n = n.max(1);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut now = String::new();
        for word in line.split_inclusive(' ') {
            if now.width() + word.trim_end().width() > n && !now.trim().is_empty() {
                out.push(std::mem::take(&mut now).trim_end().into());
            }
            for c in word.chars() {
                if now.width() + c.width().unwrap_or(0) > n {
                    out.push(std::mem::take(&mut now));
                    if c == ' ' {
                        continue;
                    }
                }
                now.push(c);
            }
        }
        out.push(now.trim_end().into());
    }
    out
}

pub fn lines(text: &str, n: usize, style: Style) -> Vec<Line<'static>> {
    wrap(text, n).into_iter().map(|l| Line::styled(l, style)).collect()
}

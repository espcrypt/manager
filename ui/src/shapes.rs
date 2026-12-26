//! Pictures made of lines, as they are written in an SVG path. They are drawn
//! once for every size and kept as a texture.

use egui::{Color32, ColorImage, Context, Id, Pos2, Rect, TextureHandle, TextureOptions, Ui, Vec2, pos2, vec2};

type Lines = Vec<Vec<Pos2>>;

struct Reader<'a> {
    left: &'a [u8],
}

impl Reader<'_> {
    fn skip(&mut self) {
        while let [b' ' | b',' | b'\n' | b'\t' | b'\r', rest @ ..] = self.left {
            self.left = rest;
        }
    }

    fn command(&mut self) -> Option<u8> {
        self.skip();
        let c = *self.left.first()?;
        c.is_ascii_alphabetic().then(|| {
            self.left = &self.left[1..];
            c
        })
    }

    fn more(&mut self) -> bool {
        self.skip();
        self.left.first().is_some_and(|c| !c.is_ascii_alphabetic())
    }

    fn number(&mut self) -> f32 {
        self.skip();
        let (mut n, mut dot) = (0, false);
        while let Some(c) = self.left.get(n) {
            match c {
                b'-' | b'+' if n == 0 || matches!(self.left[n - 1], b'e' | b'E') => {}
                b'.' if !dot => dot = true,
                b'0'..=b'9' => {}
                b'e' | b'E' if n > 0 => dot = true,
                _ => break,
            }
            n += 1;
        }
        let (own, rest) = self.left.split_at(n);
        // Something that is no number may not keep the reader in its place.
        self.left = if n == 0 { &rest[rest.len().min(1)..] } else { rest };
        std::str::from_utf8(own).ok().and_then(|s| s.parse().ok()).unwrap_or(0.0)
    }

    /// The two flags of an arc may be stuck to what follows.
    fn flag(&mut self) -> bool {
        self.skip();
        let on = self.left.first() == Some(&b'1');
        self.left = &self.left[self.left.len().min(1)..];
        on
    }

    fn point(&mut self, from: Pos2) -> Pos2 {
        let (x, y) = (self.number(), self.number());
        from + vec2(x, y)
    }
}

/// The lines of a path; curves become short lines.
pub fn lines(path: &str) -> Lines {
    let mut r = Reader { left: path.as_bytes() };
    let mut out: Lines = Vec::new();
    let (mut at, mut start) = (Pos2::ZERO, Pos2::ZERO);
    // The handle of the curve before, which a smooth curve goes on with.
    let mut handle: Option<(u8, Pos2)> = None;
    let mut closed = true;
    while let Some(c) = r.command() {
        let kind = c.to_ascii_uppercase();
        if kind == b'Z' {
            if let Some(l) = out.last_mut() {
                l.push(start);
            }
            at = start;
            handle = None;
            closed = true;
            continue;
        }
        let mut first = true;
        while first || r.more() {
            let from = if c.is_ascii_lowercase() { at } else { Pos2::ZERO };
            if kind == b'M' && first {
                at = r.point(from);
                start = at;
                out.push(vec![at]);
                (first, closed, handle) = (false, false, None);
                continue;
            }
            first = false;
            if std::mem::take(&mut closed) {
                out.push(vec![at]);
            }
            let Some(line) = out.last_mut() else { break };
            let mirror = |kinds: &[u8]| handle.filter(|(k, _)| kinds.contains(k)).map_or(at, |(_, h)| at + (at - h));
            let mut next = None;
            match kind {
                b'M' | b'L' => at = r.point(from),
                b'H' => at.x = from.x + r.number(),
                b'V' => at.y = from.y + r.number(),
                b'C' | b'S' => {
                    let a = if kind == b'S' { mirror(b"CS") } else { r.point(from) };
                    let (b, to) = (r.point(from), r.point(from));
                    curve(line, [at, a, b, to]);
                    next = Some((kind, b));
                    at = to;
                }
                b'Q' | b'T' => {
                    let a = if kind == b'T' { mirror(b"QT") } else { r.point(from) };
                    let to = r.point(from);
                    curve(line, [at, at + (a - at) * (2.0 / 3.0), to + (a - to) * (2.0 / 3.0), to]);
                    next = Some((kind, a));
                    at = to;
                }
                b'A' => {
                    let size = vec2(r.number(), r.number());
                    let (turn, large, sweep) = (r.number(), r.flag(), r.flag());
                    let to = r.point(from);
                    arc(line, at, to, size, turn, large, sweep);
                    at = to;
                }
                _ => break,
            }
            handle = next;
            line.push(at);
        }
    }
    out
}

fn curve(line: &mut Vec<Pos2>, [a, b, c, d]: [Pos2; 4]) {
    let n = 12;
    for i in 1..n {
        let t = i as f32 / n as f32;
        let u = 1.0 - t;
        let at = a.to_vec2() * (u * u * u) + b.to_vec2() * (3.0 * u * u * t) + c.to_vec2() * (3.0 * u * t * t) + d.to_vec2() * (t * t * t);
        line.push(at.to_pos2());
    }
}

/// An arc between two points, the way SVG describes it.
fn arc(line: &mut Vec<Pos2>, from: Pos2, to: Pos2, size: Vec2, turn: f32, large: bool, sweep: bool) {
    let (mut rx, mut ry) = (size.x.abs(), size.y.abs());
    if rx == 0.0 || ry == 0.0 || from == to {
        return;
    }
    let (sin, cos) = turn.to_radians().sin_cos();
    let half = (from - to) / 2.0;
    let p = vec2(cos * half.x + sin * half.y, cos * half.y - sin * half.x);
    let grow = (p.x / rx).powi(2) + (p.y / ry).powi(2);
    if grow > 1.0 {
        rx *= grow.sqrt();
        ry *= grow.sqrt();
    }
    let below = (rx * p.y).powi(2) + (ry * p.x).powi(2);
    let mut k = (((rx * ry).powi(2) - below) / below).max(0.0).sqrt();
    if large == sweep {
        k = -k;
    }
    let c = vec2(k * rx * p.y / ry, -k * ry * p.x / rx);
    let middle = vec2(cos * c.x - sin * c.y, sin * c.x + cos * c.y) + (from.to_vec2() + to.to_vec2()) / 2.0;
    let angle = |v: Vec2| ((v.y - c.y) / ry).atan2((v.x - c.x) / rx);
    let (a, b) = (angle(p), angle(-p));
    let mut way = b - a;
    let full = std::f32::consts::TAU;
    if sweep && way < 0.0 {
        way += full;
    } else if !sweep && way > 0.0 {
        way -= full;
    }
    let n = (way.abs() / 0.2).ceil().max(2.0) as usize;
    for i in 1..n {
        let (s, c) = (a + way * i as f32 / n as f32).sin_cos();
        line.push((vec2(cos * rx * c - sin * ry * s, sin * rx * c + cos * ry * s) + middle).to_pos2());
    }
}

/// How much a line of this width covers each pixel. Its ends are round.
fn stroke(lines: &Lines, (w, h): (usize, usize), width: f32) -> Vec<u8> {
    let mut best = vec![f32::MAX; w * h];
    for line in lines {
        let one = [line[0], line[0]];
        let pairs: Vec<[Pos2; 2]> = if line.len() == 1 { vec![one] } else { line.windows(2).map(|p| [p[0], p[1]]).collect() };
        for [a, b] in pairs {
            let reach = width / 2.0 + 1.0;
            let (lo, hi) = (a.min(b) - vec2(reach, reach), a.max(b) + vec2(reach, reach));
            for y in (lo.y.max(0.0) as usize)..(hi.y.ceil().max(0.0) as usize).min(h) {
                for x in (lo.x.max(0.0) as usize)..(hi.x.ceil().max(0.0) as usize).min(w) {
                    let p = pos2(x as f32 + 0.5, y as f32 + 0.5);
                    let d = b - a;
                    let t = if d == Vec2::ZERO { 0.0 } else { ((p - a).dot(d) / d.length_sq()).clamp(0.0, 1.0) };
                    let far = (p - (a + d * t)).length();
                    best[y * w + x] = best[y * w + x].min(far);
                }
            }
        }
    }
    best.into_iter().map(|d| ((width / 2.0 + 0.5 - d).clamp(0.0, 1.0) * 255.0).round() as u8).collect()
}

/// How much what is inside the lines covers each pixel.
fn filled(lines: &Lines, (w, h): (usize, usize), even_odd: bool) -> Vec<u8> {
    const N: usize = 6;
    let mut sum = vec![0f32; w * h];
    for row in 0..h * N {
        let y = (row as f32 + 0.5) / N as f32;
        let mut cuts: Vec<(f32, i32)> = Vec::new();
        for line in lines {
            let last = line.last().copied().into_iter().chain(line.first().copied());
            let ends: Vec<Pos2> = last.collect();
            for p in line.windows(2).chain(std::iter::once(&ends[..])) {
                let (a, b) = (p[0], p[1]);
                if (a.y <= y) != (b.y <= y) {
                    cuts.push((a.x + (y - a.y) / (b.y - a.y) * (b.x - a.x), if a.y < b.y { 1 } else { -1 }));
                }
            }
        }
        cuts.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut wind = 0;
        for p in cuts.windows(2) {
            wind += p[0].1;
            if if even_odd { wind % 2 == 0 } else { wind == 0 } {
                continue;
            }
            let (from, to) = (p[0].0.clamp(0.0, w as f32), p[1].0.clamp(0.0, w as f32));
            for x in from as usize..(to.ceil() as usize).min(w) {
                let cover = (to.min(x as f32 + 1.0) - from.max(x as f32)).max(0.0);
                sum[row / N * w + x] += cover / N as f32;
            }
        }
    }
    sum.into_iter().map(|c| (c.min(1.0) * 255.0).round() as u8).collect()
}

/// How a path is drawn.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Pen {
    /// Lines of this width, in the size of the path.
    Line(f32),
    Fill,
    EvenOdd,
}

fn kept(ctx: &Context, id: Id, make: impl FnOnce() -> Option<ColorImage>) -> Option<TextureHandle> {
    if let Some(t) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return Some(t);
    }
    let t = ctx.load_texture("shape", make()?, TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, t.clone()));
    Some(t)
}

/// Draws a path from this view in rect, turned by quarters to the right.
#[allow(clippy::too_many_arguments)]
pub fn draw(ui: &Ui, name: (&'static str, &str), path: &str, view: Rect, pen: Pen, turn: u8, rect: Rect, color: Color32) {
    if !ui.is_rect_visible(rect) {
        return;
    }
    let ppp = ui.pixels_per_point();
    let size = (rect.size() * ppp).round();
    let px = (size.x as usize, size.y as usize);
    if px.0 == 0 || px.1 == 0 {
        return;
    }
    let id = Id::unique((name, px, turn));
    let image = || {
        let scale = (size.x / view.width()).min(size.y / view.height());
        let place = |p: Pos2| {
            let v = (p - view.center()) * scale;
            let v = (0..turn % 4).fold(v, |v, _| vec2(-v.y, v.x));
            (v + size / 2.0).to_pos2()
        };
        let lines: Lines = lines(path).into_iter().map(|l| l.into_iter().map(place).collect()).collect();
        let cover = match pen {
            Pen::Line(width) => stroke(&lines, px, width * scale),
            Pen::Fill => filled(&lines, px, false),
            Pen::EvenOdd => filled(&lines, px, true),
        };
        Some(ColorImage::new([px.0, px.1], cover.into_iter().map(Color32::from_white_alpha).collect()))
    };
    let Some(texture) = kept(ui.ctx(), id, image) else { return };
    // On whole pixels it stays sharp.
    let at = ((rect.min.to_vec2() * ppp).round() / ppp).to_pos2();
    let whole = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
    ui.painter().image(texture.id(), Rect::from_min_size(at, size / ppp), whole, color);
}

/// A picture with its own colours, made once.
pub fn picture(ui: &Ui, name: &str, make: impl FnOnce() -> Option<ColorImage>) -> Option<TextureHandle> {
    kept(ui.ctx(), Id::unique(("picture", name)), make)
}

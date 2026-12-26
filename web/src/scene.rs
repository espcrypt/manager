//! What the pages look like now, and how it goes to a browser: only what that
//! one does not have yet, in few bytes.

use egui::epaint::{ClippedPrimitive, ImageData, Primitive};
use egui::{Color32, Mesh, TextureFilter, TextureId, TextureWrapMode};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

struct Texture {
    size: [usize; 2],
    points: Vec<Color32>,
    /// 1 is smooth, 2 repeats, 4 repeats in a mirror.
    how: u8,
    /// The number of the scene in which it was made.
    made: u64,
    /// What changed since, and in which scene: from x, y to x, y.
    changed: Vec<(u64, [usize; 4])>,
}

#[derive(PartialEq)]
struct Piece {
    clip: [u32; 4],
    texture: u64,
    hash: u64,
    data: Arc<Vec<u8>>,
}

#[derive(Default)]
pub struct Scene {
    pub number: u64,
    size: [u32; 2],
    pieces: Vec<Piece>,
    textures: HashMap<u64, Texture>,
}

/// What a browser has.
#[derive(Default)]
pub struct Has {
    pub number: u64,
    pieces: Vec<u64>,
    /// By the scene in which it was made.
    textures: HashMap<u64, u64>,
}

fn id(t: TextureId) -> u64 {
    match t {
        TextureId::Managed(n) => n * 2,
        TextureId::User(n) => n * 2 + 1,
    }
}

fn put(out: &mut Vec<u8>, mut n: u64) {
    while n > 0x7f {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Numbers near zero are short, below it too.
fn step(out: &mut Vec<u8>, now: i64, before: &mut i64) {
    let d = now - *before;
    *before = now;
    put(out, ((d << 1) ^ (d >> 63)) as u64);
}

/// Points on the screen go in 1/32 of a pixel, places in a texture in 1/65536
/// of it. Each as how far it is from the one before, for that is what repeats.
fn pack(m: &Mesh, ppp: f32) -> Vec<u8> {
    let mut out = Vec::with_capacity(m.vertices.len() * 8 + m.indices.len());
    put(&mut out, m.vertices.len() as u64);
    put(&mut out, m.indices.len() as u64);
    let (mut x, mut y) = (0, 0);
    for v in &m.vertices {
        step(&mut out, (v.pos.x * ppp * 32.0).round() as i64, &mut x);
        step(&mut out, (v.pos.y * ppp * 32.0).round() as i64, &mut y);
    }
    (x, y) = (0, 0);
    for v in &m.vertices {
        step(&mut out, (v.uv.x * 65536.0).round() as i64, &mut x);
        step(&mut out, (v.uv.y * 65536.0).round() as i64, &mut y);
    }
    for run in m.vertices.chunk_by(|a, b| a.color == b.color) {
        put(&mut out, run.len() as u64);
        out.extend(run[0].color.to_array());
    }
    let mut n = 0;
    for i in &m.indices {
        step(&mut out, (*i).into(), &mut n);
    }
    out
}

impl Scene {
    /// Takes over a new picture. False when nothing is different.
    pub fn set(&mut self, size: [u32; 2], ppp: f32, list: &[ClippedPrimitive], mut new: egui::TexturesDelta) -> bool {
        let now = self.number + 1;
        let mut pieces = Vec::with_capacity(list.len());
        for p in list {
            let Primitive::Mesh(m) = &p.primitive else { continue };
            let edge = |v: f32, most: u32| (v * ppp).round().clamp(0.0, most as f32) as u32;
            let r = p.clip_rect;
            let clip = [edge(r.min.x, size[0]), edge(r.min.y, size[1]), edge(r.max.x, size[0]), edge(r.max.y, size[1])];
            if m.is_empty() || clip[0] >= clip[2] || clip[1] >= clip[3] {
                continue;
            }
            let data = pack(m, ppp);
            let mut h = DefaultHasher::new();
            data.hash(&mut h);
            pieces.push(Piece { clip, texture: id(m.texture_id), hash: h.finish(), data: Arc::new(data) });
        }
        if new.is_empty() && pieces == self.pieces && size == self.size {
            return false;
        }
        for (t, deltas) in new.set.drain() {
            for d in deltas {
                let ImageData::Color(img) = &d.image;
                let [w, h] = img.resolution();
                match (d.pos, self.textures.get_mut(&id(t))) {
                    (Some([x, y]), Some(t)) => {
                        for (row, line) in img.pixels().chunks_exact(w.max(1)).enumerate() {
                            let at = (y + row) * t.size[0] + x;
                            t.points[at..at + w].copy_from_slice(line);
                        }
                        t.changed.push((now, [x, y, x + w, y + h]));
                        if t.changed.len() > 64 {
                            // The oldest two become one.
                            let (_, a) = t.changed.remove(0);
                            t.changed[0].1 = both(a, t.changed[0].1);
                        }
                    }
                    (Some(_), None) => {}
                    (None, _) => {
                        let o = d.options;
                        let how = u8::from(o.magnification == TextureFilter::Linear)
                            | match o.wrap_mode {
                                TextureWrapMode::ClampToEdge => 0,
                                TextureWrapMode::Repeat => 2,
                                TextureWrapMode::MirroredRepeat => 4,
                            };
                        self.textures.insert(id(t), Texture { size: [w, h], points: img.pixels().to_vec(), how, made: now, changed: Vec::new() });
                    }
                }
            }
        }
        for t in new.free.drain() {
            self.textures.remove(&id(t));
        }
        (self.number, self.size, self.pieces) = (now, size, pieces);
        true
    }

    /// The message that brings a browser up to date.
    pub fn send(&self, to: &mut Has) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, self.size[0].into());
        put(&mut out, self.size[1].into());

        let gone: Vec<u64> = to.textures.keys().filter(|t| !self.textures.contains_key(t)).copied().collect();
        put(&mut out, gone.len() as u64);
        for t in gone {
            to.textures.remove(&t);
            put(&mut out, t);
        }
        let mut news = Vec::new();
        for (n, t) in &self.textures {
            if to.textures.insert(*n, t.made) != Some(t.made) {
                news.push((*n, t, [0, 0, t.size[0], t.size[1]], true));
            } else if let Some(r) = t.changed.iter().filter(|c| c.0 > to.number).map(|c| c.1).reduce(both) {
                news.push((*n, t, r, false));
            }
        }
        put(&mut out, news.len() as u64);
        for (n, t, r, whole) in news {
            put(&mut out, n);
            out.push(u8::from(whole) | t.how << 1);
            r.iter().for_each(|v| put(&mut out, *v as u64));
            t.points(r, &mut out);
        }

        put(&mut out, self.pieces.len() as u64);
        let had = std::mem::replace(&mut to.pieces, self.pieces.iter().map(|p| p.hash).collect());
        for (i, p) in self.pieces.iter().enumerate() {
            p.clip.iter().for_each(|v| put(&mut out, (*v).into()));
            put(&mut out, p.texture);
            // Mostly it is in the same place as before.
            let same = if had.get(i) == Some(&p.hash) { Some(i) } else { had.iter().position(|h| *h == p.hash) };
            put(&mut out, same.map_or(0, |i| i as u64 + 1));
            if same.is_none() {
                out.extend_from_slice(&p.data);
            }
        }
        to.number = self.number;
        out
    }
}

fn both(a: [usize; 4], b: [usize; 4]) -> [usize; 4] {
    [a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])]
}

impl Texture {
    /// Letters are white with only a strength, and pictures seldom let anything
    /// through: those need fewer bytes.
    fn points(&self, [x0, y0, x1, y1]: [usize; 4], out: &mut Vec<u8>) {
        let lines = || (y0..y1).flat_map(|y| &self.points[y * self.size[0] + x0..y * self.size[0] + x1]).map(|c| c.to_array());
        let grey = lines().all(|[r, g, b, a]| r == a && g == a && b == a);
        let full = lines().all(|c| c[3] == 255);
        let each = if grey { 1 } else if full { 3 } else { 4 };
        out.push(each as u8);
        lines().for_each(|c| out.extend_from_slice(&c[..each]));
    }
}

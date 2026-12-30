//! The icons of the pages, and the marks of well-known sites.

use crate::shapes::{Pen, draw, picture};
use crate::theme;
use egui::{Color32, Rect, Ui, Vec2, pos2, vec2};
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

/// A drawing of 24 by 24, all lines.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Icon(&'static str, &'static str);

macro_rules! icons {
    ($($name:ident $path:literal)*) => { $(pub const $name: Icon = Icon(stringify!($name), $path);)* };
}

icons! {
    MORE "M5 12h.01M12 12h.01M19 12h.01"
    CHEVRON "M9 6l6 6-6 6"
    BACK "M15 6l-6 6 6 6"
    SLIDERS "M4 7h9m4 0h3M4 17h3m4 0h9M13 4v6M7 14v6"
    GRID "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z"
    HOME "M4 11l8-7 8 7M6 9.5V20h4v-6h4v6h4V9.5"
    LOCK "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z"
    UNLOCK "M7 11V8a5 5 0 0 1 9.5-2.2M5 11h14v9H5z"
    CLOCK "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2"
    CODE "M8 8l-4 4 4 4m8-8l4 4-4 4M14 5l-4 14"
    TERMINAL "M4 17l6-5-6-5m8 12h8"
    VM "M3 5h18v11H3zM8 20h8M12 16v4M7 8.5h6v4.5H7z"
    KEY "M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2"
    CHIP "M7 7h10v10H7zM9 3v4m6-4v4M9 17v4m6-4v4M3 9h4m-4 6h4m10-6h4m-4 6h4"
    SHIELD "M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z"
    SYNC "M4 12a8 8 0 0 1 14-5.3L20 9M20 4v5h-5M20 12a8 8 0 0 1-14 5.3L4 15M4 20v-5h5"
    WIFI "M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19h.01"
    BLUETOOTH "M7 8l10 8-5 4V4l5 4L7 16"
    USB "M12 3v15m0 0a2 2 0 1 0 0 .01M9 6l3-3 3 3M7 10v3l5 3m5-8v5l-5 3"
    COG "M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M6 14v6"
    LIST "M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01"
    EXTERNAL "M14 4h6v6M20 4l-9 9M18 14v6H4V6h6"
    SEARCH "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zm5-2l4 4"
    COPY "M9 9h11v11H9zM5 15H4V4h11v1"
    CHECK "M5 12l5 5L20 7"
    X "M6 6l12 12M18 6L6 18"
    PLUS "M12 5v14M5 12h14"
    TRASH "M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3"
    EDIT "M4 20h4L19 9l-4-4L4 16zM13 7l4 4"
    DOWNLOAD "M12 4v11m0 0l-4-4m4 4l4-4M4 20h16"
    SEND "M21 3L10.5 13.5M21 3l-6.5 18-4-7.5L3 9.5z"
    UPLOAD "M12 15V4m0 0L8 8m4-4l4 4M4 20h16"
    UP "M12 19V5m0 0l-6 6m6-6l6 6"
    REFRESH "M4 4v6h6M20 20v-6h-6M5 14a8 8 0 0 0 14 3M19 10A8 8 0 0 0 5 7"
    FOLDER "M3 6h6l2 2h10v11H3z"
    FILE "M14 3H6v18h12V7zm0 0v4h4"
    EYEOFF "M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.5 6.6C3.6 8.500 2 12 2 12s3.500 7 10 7a9.800 9.800 0 0 0 5-1.400M9.900 9.900a3 3 0 0 0 4.200 4.200"
    EYE "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"
    POWER "M12 3v9M7 6.5a8 8 0 1 0 10 0"
    HIDE "M4 5h16v14H4zM12 13h5v3h-5z"
    BOLT "M13 3L5 13h6l-1 8 8-11h-6z"
    PLAY "M7 5v14l11-7z"
    STOP "M6 6h12v12H6z"
    WARNING "M12 4L2 20h20zm0 6v4m0 3h.01"
    INFO "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-10v5m0-8h.01"
    PASSWORD "M3 7h18v10H3zM7 12h.01M11 12h.01M15 12h.01"
    CARD "M6 3h9l4 4v14H6zM9 6v4m3-4v4m3-2v2"
    DISK "M4 5h16v14H4zM4 14h16M8 17h.01"
    SERVER "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01M12 7.5h5M12 16.5h5"
}

impl Icon {
    pub fn paint(self, ui: &Ui, rect: Rect, color: Color32) {
        self.turned(ui, rect, color, 0);
    }

    /// Turned by quarters to the right.
    pub fn turned(self, ui: &Ui, rect: Rect, color: Color32, turn: u8) {
        let view = Rect::from_min_max(pos2(0.0, 0.0), pos2(24.0, 24.0));
        let width = if self == MORE { 3.0 } else { 1.75 };
        draw(ui, ("icon", self.0), self.1, view, Pen::Line(width), turn, rect, color);
    }

    /// Takes room for itself.
    pub fn show(self, ui: &mut Ui, size: f32, color: Color32) {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        self.paint(ui, rect, color);
    }
}

static MARKS: LazyLock<BTreeMap<String, Vec<u8>>> = LazyLock::new(espcrypt_core::packed::marks);

/// The mark of espcrypt: a card with a padlock.
pub fn logo(ui: &mut Ui, height: f32, color: Color32) {
    let view = Rect::from_min_size(pos2(94.0, 58.0), vec2(353.0, 244.0));
    let (rect, _) = ui.allocate_exact_size(vec2(height * view.aspect_ratio(), height), egui::Sense::hover());
    draw(ui, ("logo", ""), std::str::from_utf8(&MARKS["logo.txt"]).unwrap_or(""), view, Pen::EvenOdd, 0, rect, color);
}

/// The marks of sites and of kinds of Linux, from Simple Icons, and which site
/// has which.
struct Brands {
    marks: HashMap<String, Option<(String, u32)>>,
    domains: HashMap<String, String>,
    names: HashMap<String, String>,
}

static BRANDS: LazyLock<Brands> = LazyLock::new(|| {
    let [brands, domains, names] = espcrypt_core::webext::brands();
    let texts = |v| serde_json::from_value(v).unwrap_or_default();
    let linux: serde_json::Value = serde_json::from_slice(&MARKS["linux.json"]).unwrap_or_default();
    let marks = [&brands, &linux].into_iter().flat_map(|v| v.as_object()).flatten().map(|(name, m)| {
        let path = m["p"].as_str().map(|p| (p.to_string(), u32::from_str_radix(m["c"].as_str().unwrap_or("b4a0ff"), 16).unwrap_or(0xb4a0ff)));
        (name.clone(), path)
    });
    Brands { marks: marks.collect(), domains: texts(domains), names: texts(names) }
});

/// These have more than one colour: 64 by 64 each, next to each other.
const PICTURES: [&str; 13] =
    ["digid", "ing", "bol", "datalix", "mcnode", "realdebrid", "simyo", "skrill", "toto", "versio", "blox", "deltanl", "torbox"];

/// The part of a host that somebody registered.
pub fn registered(host: &str) -> String {
    const SECOND: [&str; 7] = ["co", "com", "org", "net", "gov", "edu", "ac"];
    let parts: Vec<&str> = host.split('.').collect();
    let n = parts.len();
    if n <= 2 || host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return host.into();
    }
    let take = if parts[n - 1].len() == 2 && SECOND.contains(&parts[n - 2]) { 3 } else { 2 };
    parts[n - take..].join(".")
}

pub fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?.trim().to_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string()).filter(|h| !h.is_empty())
}

/// The mark that goes with an account: by its sites, or else by its name.
pub fn brand_for(urls: &[String], title: &str) -> Option<&'static str> {
    let b = &*BRANDS;
    let site = urls.iter().filter_map(|u| host(u)).find_map(|h| b.domains.get(&h).or_else(|| b.domains.get(&registered(&h))));
    let title = title.trim().to_lowercase();
    let first = title.split(|c: char| c.is_whitespace() || ":@(.-".contains(c)).next().unwrap_or("");
    site.or_else(|| b.names.get(&title)).or_else(|| b.names.get(first)).map(String::as_str)
}

pub fn brand(ui: &Ui, name: &str, rect: Rect) {
    let Some((name, mark)) = BRANDS.marks.get_key_value(name) else { return };
    let whole = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
    if let Some((path, colour)) = mark {
        let [_, r, g, b] = colour.to_be_bytes();
        let light = (0.2126 * r as f32 + 0.7152 * g as f32 + 0.0722 * b as f32) / 255.0;
        // Too dark for this background.
        let color = if light < 0.38 { Color32::from_rgb(0xe9, 0xe7, 0xf2) } else { Color32::from_rgb(r, g, b) };
        draw(ui, ("brand", name), path, Rect::from_min_size(pos2(0.0, 0.0), vec2(24.0, 24.0)), Pen::Fill, 0, rect, color);
    } else if let Some(i) = PICTURES.iter().position(|p| p == name) {
        let Some(t) = picture(ui, "brands", || crate::png_image(&MARKS["brands.png"])) else { return };
        let part = |n: usize| n as f32 / PICTURES.len() as f32;
        ui.painter().image(t.id(), rect, Rect::from_min_max(pos2(part(i), 0.0), pos2(part(i + 1), whole.max.y)), Color32::WHITE);
    }
}

/// The square with the icon of a row in it.
pub fn mark(ui: &mut Ui, icon: Icon, size: f32, back: Color32, color: Color32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    ui.painter().rect_filled(rect, if size > 40.0 { 12.0 } else { 8.0 }, back);
    icon.paint(ui, Rect::from_center_size(rect.center(), Vec2::splat(if size > 40.0 { size * 0.43 } else { 16.0 })), color);
    rect
}

pub fn accent_mark(ui: &mut Ui, icon: Icon, size: f32) -> Rect {
    mark(ui, icon, size, theme::part(theme::ACCENT, 12), theme::ACCENT)
}

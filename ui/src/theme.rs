//! Colours, letters and sizes of the pages.

use egui::epaint::text::{FallbackRequest, FontData, FontDefinitions, FontInsert, FontPriority, FontTweak, InsertFontFamily, VariationCoords};
use egui::{Color32, Context, CornerRadius, FontFamily, FontId, Stroke, Vec2, vec2};
use std::collections::HashMap;
use std::sync::Arc;

const fn rgb(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

/// White that lets through what is behind it.
pub const fn white(a: u8) -> Color32 {
    Color32::from_rgba_premultiplied(a, a, a, a)
}

pub const BG: Color32 = rgb(0x131318);
pub const RAIL: Color32 = rgb(0x0d0d10);
pub const SURFACE: Color32 = rgb(0x1b1b22);
pub const RAISED: Color32 = rgb(0x26262f);
pub const HOVER: Color32 = rgb(0x31313b);
pub const MENU: Color32 = rgb(0x22222a);
pub const FIELD: Color32 = rgb(0x0f0f13);
pub const LINE: Color32 = white(0x12);
pub const EDGE: Color32 = white(0x24);
pub const INK: Color32 = rgb(0xf4f4f7);
pub const TEXT: Color32 = rgb(0xd0d0d8);
pub const MUTE: Color32 = rgb(0x9696a3);
pub const FAINT: Color32 = rgb(0x6b6b78);
pub const ACCENT: Color32 = rgb(0xb4a0ff);
pub const ACCENT_HI: Color32 = rgb(0xc6b7ff);
pub const ON_ACCENT: Color32 = rgb(0x1c1336);
pub const WARN: Color32 = rgb(0xecaf45);
pub const BAD: Color32 = rgb(0xee6262);
pub const SLOW: Color32 = rgb(0xf0a94a);
pub const MID: Color32 = rgb(0x5cb8ff);
pub const FAST: Color32 = rgb(0x4fd694);

/// A colour for part of 100.
pub fn part(c: Color32, percent: u8) -> Color32 {
    c.gamma_multiply(percent as f32 / 100.0)
}

pub const BAR: f32 = 36.0;
pub const SIDE: f32 = 196.0;
pub const SIZE: Vec2 = vec2(1000.0, 720.0);

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Face {
    #[default]
    Regular,
    Medium,
    Bold,
    Mono,
}

impl Face {
    pub fn at(self, size: f32) -> FontId {
        let family = match self {
            Face::Regular => FontFamily::Proportional,
            Face::Medium => FontFamily::Name("medium".into()),
            Face::Bold => FontFamily::Name("bold".into()),
            Face::Mono => FontFamily::Monospace,
        };
        FontId::new(size, family)
    }
}

/// A font of the system: which file, which one in it, and its weight when one
/// file has them all.
struct Source {
    path: String,
    index: u32,
    axes: Vec<(&'static [u8; 4], f32)>,
}

#[cfg(any(windows, target_os = "macos"))]
fn source(path: impl Into<String>) -> Source {
    Source { path: path.into(), index: 0, axes: Vec::new() }
}

/// The letters for normal, medium and bold text and for code.
#[cfg(windows)]
fn sources() -> [Vec<Source>; 4] {
    let dir = format!("{}\\Fonts\\", std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()));
    let at = |n: &str| source(format!("{dir}{n}"));
    // The size between the fine and the large letters, the same as "Text".
    let own = |weight| Source { axes: vec![(b"wght", weight), (b"opsz", 10.5)], ..at("SegUIVar.ttf") };
    [
        vec![own(400.0), at("segoeui.ttf")],
        vec![own(500.0), at("seguisb.ttf")],
        vec![own(600.0), at("seguisb.ttf")],
        vec![at("CascadiaMono.ttf"), at("consola.ttf")],
    ]
}

#[cfg(target_os = "macos")]
fn sources() -> [Vec<Source>; 4] {
    let own = |weight| Source { axes: vec![(b"wght", weight), (b"opsz", 17.0)], ..source("/System/Library/Fonts/SFNS.ttf") };
    let plain = || source("/System/Library/Fonts/HelveticaNeue.ttc");
    [
        vec![own(400.0), plain()],
        vec![own(510.0), plain()],
        vec![own(590.0), plain()],
        vec![source("/System/Library/Fonts/SFNSMono.ttf"), source("/System/Library/Fonts/Menlo.ttc")],
    ]
}

#[cfg(all(unix, not(target_os = "macos")))]
fn sources() -> [Vec<Source>; 4] {
    let find = |what: &str| matched(what).into_iter().collect();
    [find("sans-serif"), find("sans-serif:weight=100"), find("sans-serif:weight=180"), find("monospace")]
}

/// What the system takes for a name, as told by fontconfig.
#[cfg(all(unix, not(target_os = "macos")))]
fn matched(what: &str) -> Option<Source> {
    let out = std::process::Command::new("fc-match").args(["-f", "%{file}\t%{index}", what]).output().ok()?;
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let (path, index) = out.split_once('\t')?;
    let number: u32 = index.trim().parse().unwrap_or(0);
    // The part above says which variation of the font it is.
    Some(Source { path: path.into(), index: number & 0xffff, axes: Vec::new() })
}

/// The files with the letters of other languages and signs, for text that the
/// font itself cannot show.
#[cfg(windows)]
fn others(_: char) -> Vec<Source> {
    let dir = format!("{}\\Fonts\\", std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()));
    ["segoeui.ttf", "seguisym.ttf", "msyh.ttc", "YuGothM.ttc", "malgun.ttf", "msjh.ttc", "Nirmala.ttc", "LeelawUI.ttf", "ebrima.ttf", "gadugi.ttf", "himalaya.ttf", "seguihis.ttf"]
        .map(|n| source(format!("{dir}{n}")))
        .into()
}

#[cfg(target_os = "macos")]
fn others(_: char) -> Vec<Source> {
    [
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/AppleSDGothicNeo.ttc",
        "/System/Library/Fonts/Apple Symbols.ttf",
        "/System/Library/Fonts/SFArabic.ttf",
        "/System/Library/Fonts/SFHebrew.ttf",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    ]
    .map(source)
    .into()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn others(c: char) -> Vec<Source> {
    matched(&format!(":charset={:x}", c as u32)).into_iter().collect()
}

/// A font file stays mapped for as long as the app runs, so it costs only the
/// parts that are really used.
#[derive(Default)]
struct Opened(HashMap<String, Option<&'static [u8]>>);

impl Opened {
    fn data(&mut self, s: &Source) -> Option<FontData> {
        let bytes = *self.0.entry(s.path.clone()).or_insert_with(|| {
            let file = std::fs::File::open(&s.path).ok()?;
            // The files of the system do not change while they are used.
            let map = unsafe { memmap2::Mmap::map(&file) }.ok()?;
            Some(&**Box::leak(Box::new(map)))
        });
        let coords = VariationCoords::new(s.axes.iter().map(|(tag, v)| (*tag, *v)));
        let data = FontData { index: s.index, ..FontData::from_static(bytes?) };
        Some(data.tweak(FontTweak { coords, ..Default::default() }))
    }
}

/// A computer without any font can still show the pages.
#[cfg(all(unix, not(target_os = "macos")))]
fn last(_: &mut Opened, face: Face) -> FontData {
    FontData::from_static(if face == Face::Mono { epaint_default_fonts::HACK_REGULAR } else { epaint_default_fonts::UBUNTU_LIGHT })
}

/// Windows and macOS always have a font, if not one of those that are asked for.
#[cfg(any(windows, target_os = "macos"))]
fn last(opened: &mut Opened, _: Face) -> FontData {
    let dir = if cfg!(windows) { std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()) + "\\Fonts" } else { "/System/Library/Fonts".into() };
    let all = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path().to_string_lossy().into_owned());
    let mut fonts = all.filter(|p| [".ttf", ".ttc", ".otf"].iter().any(|e| p.to_lowercase().ends_with(e)));
    fonts.find_map(|p| opened.data(&source(p))).expect("a font on this computer")
}

fn definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::empty();
    let mut opened = Opened::default();
    let faces = [Face::Regular, Face::Medium, Face::Bold, Face::Mono];
    for (face, sources) in faces.into_iter().zip(sources()) {
        let family = face.at(1.0).family;
        let data = sources.iter().find_map(|s| opened.data(s)).unwrap_or_else(|| last(&mut opened, face));
        let name = format!("{face:?}");
        fonts.font_data.insert(name.clone(), Arc::new(data));
        fonts.families.insert(family, vec![name]);
    }
    fonts
}

/// Finds a font for a letter that is not in the others.
fn spare(asked: &FallbackRequest<'_>) -> Option<FontInsert> {
    static OPENED: parking_lot::Mutex<Option<Opened>> = parking_lot::Mutex::new(None);
    let c = asked.cluster.chars().next()?;
    let mut opened = OPENED.lock();
    let opened = opened.get_or_insert_default();
    others(c).into_iter().find_map(|s| {
        let data = opened.data(&s)?;
        crate::glyphs::has(data.font.as_ref().as_ref(), data.index, c).then(|| {
            let family = InsertFontFamily { family: asked.family.clone(), priority: FontPriority::Lowest };
            FontInsert::new(&format!("{}#{}", s.path, s.index), data, vec![family])
        })
    })
}

/// Makes this context look like espcrypt.
pub fn apply(ctx: &Context) {
    ctx.set_fonts(definitions());
    ctx.set_font_providers(vec![Arc::new(spare)]);
    ctx.set_theme(egui::Theme::Dark);
    ctx.options_mut(|o| {
        o.zoom_with_keyboard = false;
        // Every widget here gets an id of its own by its place.
        o.warn_on_id_clash = false;
    });
    ctx.all_styles_mut(|s| {
        for (style, font) in s.text_styles.iter_mut() {
            *font = if *style == egui::TextStyle::Monospace { Face::Mono.at(12.0) } else { Face::Regular.at(13.0) };
        }
        s.interaction.selectable_labels = false;
        s.interaction.tooltip_delay = 0.5;
        s.spacing.item_spacing = Vec2::ZERO;
        s.spacing.button_padding = vec2(12.0, 0.0);
        s.spacing.interact_size = vec2(0.0, 0.0);
        s.spacing.scroll.bar_width = 4.0;
        s.spacing.scroll.floating = true;
        s.spacing.scroll.floating_width = 4.0;
        s.spacing.scroll.floating_allocated_width = 0.0;
        s.spacing.scroll.bar_outer_margin = 3.0;
        s.spacing.scroll.foreground_color = false;
        s.spacing.scroll.dormant_background_opacity = 0.0;
        s.spacing.scroll.active_background_opacity = 0.0;
        s.spacing.scroll.interact_background_opacity = 0.0;
        s.spacing.scroll.dormant_handle_opacity = 1.0;
        s.spacing.scroll.active_handle_opacity = 1.0;
        s.spacing.scroll.interact_handle_opacity = 1.0;
        s.spacing.scroll.fade.strength = 0.0;
        let v = &mut s.visuals;
        v.override_text_color = None;
        v.panel_fill = BG;
        v.window_fill = MENU;
        v.window_stroke = Stroke::new(1.0, EDGE);
        v.menu_corner_radius = CornerRadius::same(10);
        v.window_corner_radius = CornerRadius::same(10);
        v.popup_shadow = egui::Shadow { offset: [0, 10], blur: 24, spread: 0, color: Color32::from_black_alpha(150) };
        v.extreme_bg_color = FIELD;
        v.text_edit_bg_color = Some(FIELD);
        v.selection.bg_fill = part(ACCENT, 38);
        v.selection.stroke = Stroke::new(1.0, INK);
        v.hyperlink_color = ACCENT;
        v.text_cursor.stroke = Stroke::new(1.5, ACCENT);
        v.interact_cursor = None;
        v.disabled_alpha = 0.4;
        for (w, grey) in [
            (&mut v.widgets.noninteractive, 0x1f),
            (&mut v.widgets.inactive, 0x1f),
            (&mut v.widgets.hovered, 0x3d),
            (&mut v.widgets.active, 0x3d),
            (&mut v.widgets.open, 0x1f),
        ] {
            // The handle of a scroll bar takes these.
            w.bg_fill = white(grey);
            w.weak_bg_fill = RAISED;
            w.bg_stroke = Stroke::NONE;
            w.fg_stroke = Stroke::new(1.0, TEXT);
            w.corner_radius = CornerRadius::same(8);
            w.expansion = 0.0;
        }
    });
}

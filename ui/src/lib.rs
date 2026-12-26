//! The pages of espcrypt. They only need an egui context: the app shows them in
//! a window, `espcrypt --web` in a browser.

pub mod desk;
pub mod flows;
pub mod frame;
mod glyphs;
pub mod icon;
pub mod jobs;
pub mod kit;
pub mod live;
pub mod pages;
pub mod pane;
pub mod screen;
mod shapes;
pub mod sheets;
pub mod theme;
mod unlock;

pub use desk::Desk;
pub use frame::Screens;

/// A PNG as a picture for the screen.
pub fn png_image(png: &[u8]) -> Option<egui::ColorImage> {
    let mut reader = png::Decoder::new(std::io::Cursor::new(png)).read_info().ok()?;
    let mut out = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut out).ok()?;
    let size = [info.width as usize, info.height as usize];
    match info.color_type {
        png::ColorType::Rgba => Some(egui::ColorImage::from_rgba_unmultiplied(size, &out[..size[0] * size[1] * 4])),
        png::ColorType::Rgb => Some(egui::ColorImage::from_rgb(size, &out[..size[0] * size[1] * 3])),
        _ => None,
    }
}

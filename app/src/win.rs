//! What only Windows has around a window.

use raw_window_handle::{DisplayHandle, HandleError, HasDisplayHandle, HasWindowHandle, RawWindowHandle, Win32WindowHandle, WindowHandle};
use std::num::NonZeroIsize;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::{DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute};
use windows_sys::Win32::UI::WindowsAndMessaging as w;

pub fn handle_of(from: &impl HasWindowHandle) -> isize {
    match from.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

/// Gives a window without a title bar the round corners of the others, and
/// tells which one it is.
pub fn dress(from: &impl HasWindowHandle) -> isize {
    let h = handle_of(from);
    let round = DWMWCP_ROUND;
    // SAFETY: the value lives until after the call and has the size that is given.
    unsafe { DwmSetWindowAttribute(h as HWND, DWMWA_WINDOW_CORNER_PREFERENCE as u32, (&raw const round).cast(), size_of_val(&round) as u32) };
    h
}

pub fn in_view(h: isize) -> bool {
    // SAFETY: a window that is gone is not visible.
    h != 0 && unsafe { w::IsWindowVisible(h as HWND) != 0 && w::IsIconic(h as HWND) == 0 }
}

pub fn to_front(h: isize) {
    // SAFETY: calls on a window that is gone do nothing.
    unsafe {
        let h = h as HWND;
        w::ShowWindow(h, if w::IsIconic(h) != 0 { w::SW_RESTORE } else { w::SW_SHOW });
        w::SetForegroundWindow(h);
    }
}

/// Lets the espcrypt that runs come to the front: only who the user just
/// started may do that.
pub fn let_others_show() {
    // SAFETY: a plain call.
    unsafe { w::AllowSetForegroundWindow(w::ASFW_ANY) };
}

/// The window that a dialog belongs to.
pub struct Parent(Win32WindowHandle);

impl Parent {
    pub fn new(h: isize) -> Option<Parent> {
        NonZeroIsize::new(h).map(|h| Parent(Win32WindowHandle::new(h)))
    }
}

impl HasWindowHandle for Parent {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        // SAFETY: Windows checks the handle at every use.
        Ok(unsafe { WindowHandle::borrow_raw(RawWindowHandle::Win32(self.0)) })
    }
}

impl HasDisplayHandle for Parent {
    fn display_handle(&self) -> Result<DisplayHandle<'_>, HandleError> {
        Ok(DisplayHandle::windows())
    }
}

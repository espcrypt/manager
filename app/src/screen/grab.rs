//! While its window fills the screen, a machine gets every key, also the ones
//! that Windows keeps for itself: the Windows key, Alt+Tab, Ctrl+Esc. Other
//! remote screens do it the same way. Outside full screen nothing is caught.

use super::keyboard::Keys;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse as k;
use windows_sys::Win32::UI::WindowsAndMessaging as w;

struct Catcher {
    window: isize,
    keys: Arc<Keys>,
    out: Sender<(u16, u32, bool)>,
}

/// There is one window with a machine in this process.
static NOW: Mutex<Option<Catcher>> = Mutex::new(None);

/// Catches the keys for as long as it lives.
pub struct Grab(u32);

impl Grab {
    pub fn new(window: isize, keys: Arc<Keys>) -> Grab {
        // Sending can wait for the machine, and Windows drops a slow catcher.
        let (out, rx) = channel();
        let to = keys.clone();
        std::thread::spawn(move || {
            for (scan, typed, down) in rx {
                to.press(scan, typed, down);
            }
            to.release();
        });
        *NOW.lock() = Some(Catcher { window, keys, out });
        let (tx, ready) = channel();
        std::thread::spawn(move || {
            // SAFETY: the function stays for as long as the program, and the
            // messages are for this thread.
            unsafe {
                let hook = w::SetWindowsHookExW(w::WH_KEYBOARD_LL, Some(caught), GetModuleHandleW(std::ptr::null()), 0);
                let mut m = w::MSG::default();
                // This makes the queue, so that the end can be told.
                w::PeekMessageW(&mut m, std::ptr::null_mut(), 0, 0, w::PM_NOREMOVE);
                let _ = tx.send(GetCurrentThreadId());
                while w::GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {}
                if !hook.is_null() {
                    w::UnhookWindowsHookEx(hook);
                }
            }
        });
        Grab(ready.recv().unwrap_or(0))
    }
}

impl Drop for Grab {
    fn drop(&mut self) {
        *NOW.lock() = None;
        // SAFETY: a message to the thread of this one.
        unsafe { w::PostThreadMessageW(self.0, w::WM_QUIT, 0, 0) };
    }
}

unsafe extern "system" fn caught(code: i32, message: WPARAM, info: LPARAM) -> LRESULT {
    if code == w::HC_ACTION as i32 {
        // SAFETY: Windows gives this for every key.
        let i = unsafe { &*(info as *const w::KBDLLHOOKSTRUCT) };
        if NOW.lock().as_ref().is_some_and(|c| c.take(i)) {
            return 1;
        }
    }
    // SAFETY: what Windows gave goes on unchanged.
    unsafe { w::CallNextHookEx(std::ptr::null_mut(), code, message, info) }
}

impl Catcher {
    /// Whether the machine takes this key.
    fn take(&self, i: &w::KBDLLHOOKSTRUCT) -> bool {
        // SAFETY: a plain call.
        if unsafe { w::GetForegroundWindow() } as isize != self.window {
            self.keys.release();
            return false;
        }
        let key = i.vkCode as u16;
        let (down, long) = (i.flags & w::LLKHF_UP == 0, i.flags & w::LLKHF_EXTENDED != 0);
        let scan = match (key, i.scanCode) {
            // These have a light on this computer too.
            (k::VK_CAPITAL | k::VK_NUMLOCK | k::VK_SCROLL, _) => return false,
            // Sound and media, and what is not a key.
            (k::VK_BROWSER_BACK..=k::VK_LAUNCH_APP2 | k::VK_PACKET, _) | (_, 0) => return false,
            // The Ctrl that Windows adds to AltGr.
            (_, 0x100..) => return true,
            (k::VK_PAUSE, _) => 0xe046,
            (k::VK_SNAPSHOT, _) => 0x54,
            (_, s) if long && key != k::VK_RSHIFT => 0xe000 | s as u16,
            (_, s) => s as u16,
        };
        let typed = match key {
            k::VK_NUMPAD0..=k::VK_NUMPAD9 => 0xffb0 + u32::from(key - k::VK_NUMPAD0),
            k::VK_DECIMAL => 0xffae,
            _ => 0,
        };
        self.out.send((scan, typed, down)).is_ok()
    }
}

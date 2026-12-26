use super::{Do, Item, Tray};
use anyhow::{Context, Result, bail};
use espcrypt_core::util::wide;
use parking_lot::Mutex;
use std::sync::{Arc, OnceLock, mpsc};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_LARGE_ICON, NIIF_USER, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging as w;

const CALL: u32 = w::WM_APP + 1;
const KEY_SELECT: u32 = w::WM_USER + 1;

struct Inner {
    window: isize,
    /// Where a click on the last notification leads.
    page: Mutex<&'static str>,
}

/// The icon belongs to a window that nobody sees, with a thread of its own.
#[derive(Clone)]
pub struct Icon(Arc<Inner>);

struct Own {
    tray: Arc<Tray>,
    icon: OnceLock<Icon>,
    /// Explorer was started again: the icon has to come back.
    back: u32,
}

static OWN: OnceLock<Own> = OnceLock::new();

fn data(window: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: size_of::<NOTIFYICONDATAW>() as u32, hWnd: window, uID: 1, ..Default::default() }
}

/// Puts a text in a field of a fixed size, that ends with a zero.
fn put<const N: usize>(to: &mut [u16; N], text: &str) {
    let mut at = 0;
    for c in text.chars() {
        let mut two = [0; 2];
        let part = c.encode_utf16(&mut two);
        if at + part.len() >= N {
            break;
        }
        to[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    to[at] = 0;
}

fn picture(size: i32) -> w::HICON {
    // SAFETY: icon 1 is in this program; without it the answer is null.
    unsafe { w::LoadImageW(GetModuleHandleW(std::ptr::null()), 1 as _, w::IMAGE_ICON, size, size, w::LR_SHARED) }
}

fn add(window: HWND) -> bool {
    let mut d = data(window);
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    d.uCallbackMessage = CALL;
    put(&mut d.szTip, "espcrypt");
    // SAFETY: the data is complete and lives until after the calls.
    unsafe {
        d.hIcon = picture(w::GetSystemMetrics(w::SM_CXSMICON));
        if Shell_NotifyIconW(NIM_ADD, &d) == 0 {
            return false;
        }
        d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &d) != 0
    }
}

impl Icon {
    pub fn new(tray: Arc<Tray>) -> Icon {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // SAFETY: the texts live until after the calls, and the window is
            // only used by this thread, or with messages.
            unsafe {
                let back = w::RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
                let _ = OWN.set(Own { tray, icon: OnceLock::new(), back });
                let name = wide("espcryptTray");
                let class = w::WNDCLASSW { lpfnWndProc: Some(called), lpszClassName: name.as_ptr(), hInstance: GetModuleHandleW(std::ptr::null()), ..Default::default() };
                w::RegisterClassW(&class);
                // Not a message-only window: those do not hear that Explorer is back.
                let h = w::CreateWindowExW(w::WS_EX_TOOLWINDOW, name.as_ptr(), name.as_ptr(), w::WS_POPUP, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), class.hInstance, std::ptr::null());
                let icon = Icon(Arc::new(Inner { window: h as isize, page: Mutex::new("") }));
                if let Some(o) = OWN.get() {
                    let _ = o.icon.set(icon.clone());
                }
                let _ = tx.send(icon);
                // At sign-in the taskbar may not be there yet.
                if !add(h) {
                    w::SetTimer(h, 1, 2000, None);
                }
                let mut m = w::MSG::default();
                while w::GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
                    w::TranslateMessage(&m);
                    w::DispatchMessageW(&m);
                }
            }
        });
        rx.recv().unwrap_or_else(|_| Icon(Arc::new(Inner { window: 0, page: Mutex::new("") })))
    }

    /// The menu is made when it opens.
    pub fn refresh(&self) {}

    pub fn remove(&self) {
        // SAFETY: the data is complete.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &data(self.0.window as HWND)) };
    }

    pub fn can_notify(&self) -> Result<()> {
        if self.0.window == 0 {
            bail!("there is no icon next to the clock");
        }
        Ok(())
    }

    pub fn notify(&self, title: &str, body: &str, page: &'static str) -> Result<()> {
        self.can_notify()?;
        let mut d = data(self.0.window as HWND);
        d.uFlags = NIF_INFO;
        d.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
        put(&mut d.szInfoTitle, title);
        // Without a text Windows shows nothing.
        put(&mut d.szInfo, if body.is_empty() { " " } else { body });
        *self.0.page.lock() = page;
        // SAFETY: the data is complete and lives until after the call.
        let ok = unsafe {
            d.hBalloonIcon = picture(w::GetSystemMetrics(w::SM_CXICON));
            Shell_NotifyIconW(NIM_MODIFY, &d) != 0
        };
        ok.then_some(()).context("Windows did not take the notification")
    }
}

fn fill(menu: w::HMENU, items: &[Item], acts: &mut Vec<Do>) {
    for i in items {
        let mut entry = |text: &str, flags: u32, act: Option<&Do>| {
            let id = act.map_or(0, |a| {
                acts.push(a.clone());
                acts.len()
            });
            // An & in a name would underline the next letter.
            let text = wide(text.replace('&', "&&"));
            // SAFETY: the text lives until after the call.
            unsafe { w::AppendMenuW(menu, w::MF_STRING | flags, id, text.as_ptr()) };
        };
        match i {
            // SAFETY: a line needs no text.
            Item::Line => unsafe {
                w::AppendMenuW(menu, w::MF_SEPARATOR, 0, std::ptr::null());
            },
            Item::Text(s) => entry(s, w::MF_GRAYED, None),
            Item::Press(s, act) => entry(s, 0, Some(act)),
            Item::Tick(s, on, act) => entry(s, if *on { w::MF_CHECKED } else { 0 }, Some(act)),
            Item::More(s, inner) => {
                // SAFETY: the inner menu is ended together with the outer one.
                let sub = unsafe { w::CreatePopupMenu() };
                fill(sub, inner, acts);
                let text = wide(s.replace('&', "&&"));
                // SAFETY: the text lives until after the call.
                unsafe { w::AppendMenuW(menu, w::MF_POPUP, sub as usize, text.as_ptr()) };
            }
        }
    }
}

fn open_menu(window: HWND, own: &Own) {
    let mut acts = Vec::new();
    // SAFETY: the menu is ended after it was used.
    let id = unsafe {
        let menu = w::CreatePopupMenu();
        fill(menu, &own.tray.menu(), &mut acts);
        let mut at = POINT::default();
        w::GetCursorPos(&mut at);
        // Otherwise the menu stays when the user clicks somewhere else.
        w::SetForegroundWindow(window);
        let id = w::TrackPopupMenu(menu, w::TPM_RETURNCMD | w::TPM_NONOTIFY | w::TPM_RIGHTBUTTON, at.x, at.y, 0, window, std::ptr::null());
        w::PostMessageW(window, w::WM_NULL, 0, 0);
        w::DestroyMenu(menu);
        id
    };
    if let Some(act) = usize::try_from(id).ok().and_then(|i| acts.get(i.checked_sub(1)?)) {
        own.tray.act(act.clone());
    }
}

unsafe extern "system" fn called(h: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if let Some(own) = OWN.get() {
        match message {
            CALL => {
                match lp as u32 & 0xffff {
                    NIN_SELECT | KEY_SELECT => own.tray.act(Do::Open),
                    w::WM_CONTEXTMENU => open_menu(h, own),
                    NIN_BALLOONUSERCLICK => {
                        let page = own.icon.get().map_or("", |i| *i.0.page.lock());
                        let t = own.tray.clone();
                        std::thread::spawn(move || t.clicked(page));
                    }
                    _ => {}
                }
                return 0;
            }
            w::WM_TIMER => {
                if add(h) {
                    // SAFETY: the timer of this window.
                    unsafe { w::KillTimer(h, 1) };
                }
                return 0;
            }
            // The user signs out: open vaults have to be closed in time.
            w::WM_ENDSESSION if wp != 0 => {
                own.tray.app.stop();
                return 0;
            }
            m if m == own.back && m != 0 => {
                add(h);
            }
            _ => {}
        }
    }
    // SAFETY: what Windows gave goes on unchanged.
    unsafe { w::DefWindowProcW(h, message, wp, lp) }
}

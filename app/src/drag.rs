//! Dragging files out of the window, to the Explorer or another program. They
//! point at empty places in a folder for temporary files; only when they are
//! let go there, the files themselves are fetched.

use anyhow::{Result, bail};
use espcrypt_core::util::wide;
use std::ffi::c_void;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS, E_NOINTERFACE, GlobalFree, HWND, POINT, S_OK};
use windows_sys::Win32::System::Com::{DVASPECT_CONTENT, FORMATETC, STGMEDIUM, STGMEDIUM_0, TYMED_HGLOBAL};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::{CF_HDROP, DROPEFFECT_COPY, DoDragDrop, OleInitialize, OleUninitialize};
use windows_sys::Win32::System::SystemServices::MK_LBUTTON;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LBUTTON};
use windows_sys::Win32::UI::Shell::{DROPFILES, SHCreateDataObject};
use windows_sys::Win32::UI::WindowsAndMessaging::{GA_ROOT, GetAncestor, GetCursorPos, GetWindowThreadProcessId, PostMessageW, WM_LBUTTONUP, WindowFromPoint};
use windows_sys::core::{GUID, HRESULT};

const UNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
const SOURCE: GUID = GUID::from_u128(0x00000121_0000_0000_c000_000000000046);
const DATA: GUID = GUID::from_u128(0x0000010e_0000_0000_c000_000000000046);

#[repr(C)]
struct Table {
    query: unsafe extern "system" fn(*mut Source, *const GUID, *mut *mut c_void) -> HRESULT,
    add: unsafe extern "system" fn(*mut Source) -> u32,
    release: unsafe extern "system" fn(*mut Source) -> u32,
    go_on: unsafe extern "system" fn(*mut Source, i32, u32) -> HRESULT,
    feedback: unsafe extern "system" fn(*mut Source, u32) -> HRESULT,
}

static TABLE: Table = Table { query, add: count, release: count, go_on, feedback };

/// An IDropSource. It lives on the stack: the drag is over when the call ends.
#[repr(C)]
struct Source<'a> {
    table: &'static Table,
    fetch: &'a (dyn Fn() -> Result<()> + Sync),
    done: Option<Result<()>>,
}

unsafe extern "system" fn query(this: *mut Source, want: *const GUID, out: *mut *mut c_void) -> HRESULT {
    let same = |a: &GUID, b: &GUID| (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4);
    // SAFETY: Windows gives pointers that it made itself.
    unsafe {
        let ours = same(&*want, &UNKNOWN) || same(&*want, &SOURCE);
        *out = if ours { this.cast() } else { std::ptr::null_mut() };
        if ours { S_OK } else { E_NOINTERFACE }
    }
}

unsafe extern "system" fn count(_: *mut Source) -> u32 {
    1
}

unsafe extern "system" fn go_on(this: *mut Source, escape: i32, keys: u32) -> HRESULT {
    // SAFETY: this is the source of the drag that goes on; plain calls.
    unsafe {
        if escape != 0 {
            return DRAGDROP_S_CANCEL;
        }
        if keys & MK_LBUTTON != 0 && GetAsyncKeyState(VK_LBUTTON as i32) < 0 {
            return S_OK;
        }
        if over_us() {
            return DRAGDROP_S_CANCEL;
        }
        let r = ((*this).fetch)();
        let ok = r.is_ok();
        (*this).done = Some(r);
        if ok { DRAGDROP_S_DROP } else { DRAGDROP_S_CANCEL }
    }
}

unsafe extern "system" fn feedback(_: *mut Source, _: u32) -> HRESULT {
    DRAGDROP_S_USEDEFAULTCURSORS
}

fn over_us() -> bool {
    let (mut at, mut pid) = (POINT::default(), 0);
    // SAFETY: plain calls; a window that is not there gives no process.
    unsafe {
        GetCursorPos(&mut at);
        GetWindowThreadProcessId(GetAncestor(WindowFromPoint(at), GA_ROOT), &mut pid);
        pid == GetCurrentProcessId()
    }
}

/// The names as the Explorer wants them.
fn names(files: &[PathBuf]) -> Result<*mut c_void> {
    let mut text: Vec<u16> = files.iter().flat_map(wide).collect();
    text.push(0);
    let head = size_of::<DROPFILES>();
    // SAFETY: the memory has room for the head and the text.
    unsafe {
        let h = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, head + text.len() * 2);
        let p = GlobalLock(h).cast::<u8>();
        if p.is_null() {
            GlobalFree(h);
            bail!("there is no memory for the drag");
        }
        p.cast::<DROPFILES>().write_unaligned(DROPFILES { pFiles: head as u32, fWide: 1, ..Default::default() });
        std::ptr::copy_nonoverlapping(text.as_ptr().cast::<u8>(), p.add(head), text.len() * 2);
        GlobalUnlock(h);
        Ok(h)
    }
}

type SetData = unsafe extern "system" fn(*mut c_void, *const FORMATETC, *const STGMEDIUM, i32) -> HRESULT;
type Release = unsafe extern "system" fn(*mut c_void) -> u32;

/// The function at this place in the table of an object.
///
/// # Safety
/// The object is alive, and has a function of this type there.
unsafe fn method<F: Copy>(object: *mut c_void, at: usize) -> F {
    // SAFETY: see above.
    unsafe { (*object.cast::<*const *const c_void>()).add(at).cast::<F>().read() }
}

/// Goes on with a drag for as long as the mouse button is down. True when the
/// files were let go over another program, and are there.
pub fn out(window: isize, files: &[PathBuf], fetch: &(dyn Fn() -> Result<()> + Sync)) -> Result<bool> {
    std::thread::scope(|s| s.spawn(|| drag(window, files, fetch)).join()).unwrap_or(Ok(false))
}

fn drag(window: isize, files: &[PathBuf], fetch: &(dyn Fn() -> Result<()> + Sync)) -> Result<bool> {
    let window = window as HWND;
    // SAFETY: everything that the calls get lives until after them, on this
    // thread, which has OLE until the end.
    unsafe {
        if OleInitialize(std::ptr::null()) < 0 {
            bail!("Windows could not start the drag");
        }
        // The button was pressed in the window, which belongs to another thread.
        let (me, other) = (GetCurrentThreadId(), GetWindowThreadProcessId(window, std::ptr::null_mut()));
        let shared = other != 0 && AttachThreadInput(me, other, 1) != 0;
        let mut data = std::ptr::null_mut();
        let made = SHCreateDataObject(std::ptr::null(), 0, std::ptr::null(), std::ptr::null_mut(), &DATA, &mut data);
        let mut source = Source { table: &TABLE, fetch, done: None };
        let started = if made == S_OK && !data.is_null() {
            let r = names(files).and_then(|h| {
                let kind = FORMATETC { cfFormat: CF_HDROP, dwAspect: DVASPECT_CONTENT, lindex: -1, tymed: TYMED_HGLOBAL as u32, ..Default::default() };
                let medium = STGMEDIUM { tymed: TYMED_HGLOBAL as u32, u: STGMEDIUM_0 { hGlobal: h }, pUnkForRelease: std::ptr::null_mut() };
                if method::<SetData>(data, 7)(data, &kind, &medium, 1) != S_OK {
                    GlobalFree(h);
                    bail!("Windows could not start the drag");
                }
                let mut effect = 0;
                DoDragDrop(data, (&raw mut source).cast(), DROPEFFECT_COPY, &mut effect);
                Ok(())
            });
            method::<Release>(data, 2)(data);
            r
        } else {
            Err(anyhow::anyhow!("Windows could not start the drag"))
        };
        if shared {
            AttachThreadInput(me, other, 0);
        }
        OleUninitialize();
        // The window never saw that the button went up.
        PostMessageW(window, WM_LBUTTONUP, 0, 0);
        started?;
        source.done.map_or(Ok(false), |r| r.map(|()| true))
    }
}

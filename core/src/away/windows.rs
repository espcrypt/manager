use std::ffi::c_void;
use std::time::Duration;
use windows_sys::Win32::System::Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification, PowerUnregisterSuspendResumeNotification};
use windows_sys::Win32::System::RemoteDesktop::{WTS_CURRENT_SESSION, WTSDisconnected, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND};

pub fn idle_time() -> Option<Duration> {
    let mut last = LASTINPUTINFO { cbSize: size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    // SAFETY: last is as big as it says.
    let ok = unsafe { GetLastInputInfo(&mut last) };
    // Both wrap around after 49 days; their difference does not.
    // SAFETY: takes nothing.
    (ok != 0).then(|| Duration::from_millis(unsafe { GetTickCount() }.wrapping_sub(last.dwTime).into()))
}

pub fn screen_locked() -> Option<bool> {
    let mut info: *mut u16 = std::ptr::null_mut();
    let mut size = 0;
    // SAFETY: both are places for the answer.
    let ok = unsafe { WTSQuerySessionInformationW(std::ptr::null_mut(), WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut info, &mut size) };
    if ok == 0 || info.is_null() {
        return None;
    }
    let answer = (size as usize >= size_of::<WTSINFOEXW>()).then(|| {
        // SAFETY: Windows gave this many bytes; the copy is not aligned.
        let i = unsafe { info.cast::<WTSINFOEXW>().read_unaligned() };
        if i.Level != 1 {
            return None;
        }
        // SAFETY: level 1 has this one.
        let i = unsafe { i.Data.WTSInfoExLevel1 };
        // A remote desktop that was closed, or another user signed in.
        if i.SessionState == WTSDisconnected {
            return Some(true);
        }
        match i.SessionFlags {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    });
    // SAFETY: it came from Windows and is not used again.
    unsafe { WTSFreeMemory(info.cast()) };
    answer.flatten()
}

type Call = Box<dyn Fn() + Send + Sync>;

/// Stops telling when it is dropped.
pub struct Stop {
    handle: *mut c_void,
    params: *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    f: *mut Call,
}

unsafe extern "system" fn told(f: *const c_void, kind: u32, _: *const c_void) -> u32 {
    if kind == PBT_APMSUSPEND {
        // SAFETY: it lives until the notification is taken back.
        unsafe { (*f.cast::<Call>())() };
    }
    0
}

pub fn on_sleep(f: Call) -> Option<Stop> {
    let f = Box::into_raw(Box::new(f));
    let params = Box::into_raw(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(told), Context: f.cast() }));
    let mut stop = Stop { handle: std::ptr::null_mut(), params, f };
    // SAFETY: both live until Stop is dropped.
    let code = unsafe { PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, params.cast(), &mut stop.handle) };
    (code == 0).then_some(stop)
}

impl Drop for Stop {
    fn drop(&mut self) {
        // SAFETY: made in on_sleep, and nothing calls them after this.
        unsafe {
            if !self.handle.is_null() {
                PowerUnregisterSuspendResumeNotification(self.handle as _);
            }
            drop(Box::from_raw(self.params));
            drop(Box::from_raw(self.f));
        }
    }
}

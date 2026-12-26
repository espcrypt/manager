use parking_lot::Mutex;
use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::Once;
use std::time::Duration;

type Ref = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDictionaryGetValue(d: Ref, key: Ref) -> Ref;
    fn CFStringCreateWithCString(a: Ref, s: *const c_char, encoding: u32) -> Ref;
    fn CFGetTypeID(v: Ref) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(v: Ref) -> u8;
    fn CFRelease(v: Ref);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGSessionCopyCurrentDictionary() -> Ref;
    fn CGEventSourceSecondsSinceLastEventType(state: i32, kind: u32) -> f64;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(context: *mut c_void, port: *mut *mut c_void, f: extern "C" fn(*mut c_void, u32, u32, *mut c_void), notifier: *mut u32) -> u32;
    fn IOAllowPowerChange(port: u32, id: isize) -> c_int;
    fn IONotificationPortSetDispatchQueue(port: *mut c_void, queue: *mut c_void);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attributes: *const c_void) -> *mut c_void;
}

pub fn idle_time() -> Option<Duration> {
    // SAFETY: only numbers; the last is for any kind of input.
    let s = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
    (s >= 0.0).then(|| Duration::from_secs_f64(s))
}

pub fn screen_locked() -> Option<bool> {
    // SAFETY: what is made here is released here, and only read as what it is.
    unsafe {
        let d = CGSessionCopyCurrentDictionary();
        if d.is_null() {
            return None;
        }
        let get = |key: &str| {
            let key = CString::new(key).unwrap_or_default();
            let k = CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), 0x0800_0100);
            let v = CFDictionaryGetValue(d, k);
            let on = (!v.is_null() && CFGetTypeID(v) == CFBooleanGetTypeID()).then(|| CFBooleanGetValue(v) != 0);
            CFRelease(k);
            on
        };
        // The last is that another user is at the screen now.
        let locked = get("CGSSessionScreenIsLocked") == Some(true) || get("kCGSSessionOnConsoleKey") == Some(false);
        CFRelease(d);
        Some(locked)
    }
}

type Call = Box<dyn Fn() + Send + Sync>;

static CALL: Mutex<Option<Call>> = Mutex::new(None);
static PORT: Mutex<u32> = Mutex::new(0);

extern "C" fn told(_: *mut c_void, _: u32, kind: u32, id: *mut c_void) {
    const CAN_SLEEP: u32 = 0xe000_0270;
    const WILL_SLEEP: u32 = 0xe000_0280;
    if kind == WILL_SLEEP
        && let Some(f) = CALL.lock().as_ref()
    {
        f();
    }
    // Without this answer the Mac waits half a minute before it sleeps.
    if kind == WILL_SLEEP || kind == CAN_SLEEP {
        // SAFETY: the port was made for this.
        unsafe { IOAllowPowerChange(*PORT.lock(), id as isize) };
    }
}

pub struct Stop;

pub fn on_sleep(f: Call) -> Option<Stop> {
    static ONCE: Once = Once::new();
    *CALL.lock() = Some(f);
    // SAFETY: both places are for the answer; the queue lives as long as the program.
    ONCE.call_once(|| unsafe {
        let (mut port, mut notifier) = (std::ptr::null_mut(), 0);
        let power = IORegisterForSystemPower(std::ptr::null_mut(), &mut port, told, &mut notifier);
        if power != 0 {
            *PORT.lock() = power;
            IONotificationPortSetDispatchQueue(port, dispatch_queue_create(c"espcrypt.sleep".as_ptr(), std::ptr::null()));
        }
    });
    Some(Stop)
}

impl Drop for Stop {
    fn drop(&mut self) {
        *CALL.lock() = None;
    }
}

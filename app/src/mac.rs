//! What macOS asks of an app: its menu, files from the Finder, and an event
//! loop that goes on while there is no window.

use crate::front::Window;
use eframe::{AppCreator, NativeOptions, UserEvent};
use espcrypt_core::app::{App, Front};
use espcrypt_core::t;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool, Imp, NSObject, NSObjectProtocol, Sel};
use objc2::{ClassType, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationTerminateReply, NSMenu, NSMenuItem, NSPasteboard, NSPasteboardURLReadingFileURLsOnlyKey, NSRegisterServicesProvider,
};
use objc2_foundation::{NSArray, NSDictionary, NSNumber, NSString, NSURL};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::platform::macos::EventLoopBuilderExtMacOS;
use winit::platform::run_on_demand::EventLoopExtRunOnDemand;
use winit::window::WindowId;

struct Known {
    front: Arc<Window>,
    app: Arc<App>,
}

static KNOWN: OnceLock<Known> = OnceLock::new();
static WAKE: Mutex<Option<EventLoopProxy<UserEvent>>> = Mutex::new(None);

thread_local! {
    /// There can be only one in a program, so every window uses this one.
    static EVENTS: RefCell<Option<EventLoop<UserEvent>>> = const { RefCell::new(None) };
    static MENU: RefCell<Option<Retained<Target>>> = const { RefCell::new(None) };
}

define_class!(
    // SAFETY: NSObject asks nothing of what is built on it.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "EspcryptMenu"]
    struct Target;

    unsafe impl NSObjectProtocol for Target {}

    impl Target {
        #[unsafe(method(espcryptShow:))]
        fn show(&self, _: Option<&AnyObject>) {
            if let Some(k) = KNOWN.get() {
                k.front.show();
            }
        }

        #[unsafe(method(espcryptQuit:))]
        fn quit(&self, _: Option<&AnyObject>) {
            if let Some(k) = KNOWN.get() {
                k.front.quit();
            }
        }

        /// "Encrypt with espcrypt" in the Finder; see NSServices in Info.plist.
        #[unsafe(method(encryptFiles:userData:error:))]
        fn encrypt(&self, board: &NSPasteboard, _data: Option<&NSString>, _error: *mut *mut NSString) {
            let yes = NSNumber::new_bool(true);
            // SAFETY: the option takes a yes or no, and the answer has only NSURLs.
            let urls = unsafe {
                let options = NSDictionary::from_slices::<NSString>(&[NSPasteboardURLReadingFileURLsOnlyKey], &[yes.as_ref() as &AnyObject]);
                board.readObjectsForClasses_options(&NSArray::from_slice(&[NSURL::class()]), Some(&options))
            };
            let paths: Vec<String> = urls.iter().flat_map(|l| l.iter()).filter_map(|u| Some(u.downcast_ref::<NSURL>()?.path()?.to_string())).collect();
            if let Some(k) = KNOWN.get()
                && !paths.is_empty()
            {
                std::thread::spawn(move || k.app.encrypt_later(paths));
            }
        }
    }
);

extern "C-unwind" fn open_urls(_: &AnyObject, _: Sel, _app: &AnyObject, urls: &NSArray<NSURL>) {
    let paths: Vec<String> = urls.iter().filter(|u| u.isFileURL()).filter_map(|u| Some(u.path()?.to_string())).collect();
    if let Some(k) = KNOWN.get() {
        std::thread::spawn(move || paths.iter().for_each(|p| k.app.open_from_os(p)));
    }
}

/// A click on the icon in the Dock.
extern "C-unwind" fn reopen(_: &AnyObject, _: Sel, _app: &AnyObject, windows: Bool) -> Bool {
    if let Some(k) = KNOWN.get()
        && !windows.as_bool()
    {
        k.front.show();
    }
    Bool::YES
}

/// Quit in the Dock, and signing out: the program ends right after this.
extern "C-unwind" fn terminate(_: &AnyObject, _: Sel, _app: &AnyObject) -> NSApplicationTerminateReply {
    if let Some(k) = KNOWN.get() {
        k.app.stop();
        k.front.end();
    }
    NSApplicationTerminateReply::TerminateNow
}

/// winit has a delegate of its own that knows nothing of files, and needs it to
/// stay. So it learns the rest here.
fn teach(app: &NSApplication) {
    let Some(delegate) = app.delegate() else { return };
    let object: &AnyObject = delegate.as_ref();
    let class = std::ptr::from_ref::<AnyClass>(object.class()).cast_mut();
    // SAFETY: each function takes and gives what macOS says of that method, and
    // a method that is there already stays as it is.
    unsafe {
        let add = |name: Sel, call: Imp, types: &std::ffi::CStr| objc2::ffi::class_addMethod(class, name, call, types.as_ptr());
        type Two<T> = extern "C-unwind" fn(&AnyObject, Sel, &AnyObject, T);
        add(sel!(application:openURLs:), std::mem::transmute::<Two<&NSArray<NSURL>>, Imp>(open_urls), c"v@:@@");
        type Again = extern "C-unwind" fn(&AnyObject, Sel, &AnyObject, Bool) -> Bool;
        add(sel!(applicationShouldHandleReopen:hasVisibleWindows:), std::mem::transmute::<Again, Imp>(reopen), c"B@:@B");
        type End = extern "C-unwind" fn(&AnyObject, Sel, &AnyObject) -> NSApplicationTerminateReply;
        add(sel!(applicationShouldTerminate:), std::mem::transmute::<End, Imp>(terminate), c"Q@:@");
    }
    // AppKit looks once at what a delegate can do.
    app.setDelegate(None);
    app.setDelegate(Some(&delegate));
}

fn menu(mtm: MainThreadMarker, app: &NSApplication, target: &Target) {
    let bar = NSMenu::new(mtm);
    let add = |to: &NSMenu, text: &str, act: Sel, key: &str, own: bool| {
        // SAFETY: the object that hears it has a method with this name, and stays.
        unsafe {
            let i = NSMenuItem::initWithTitle_action_keyEquivalent(NSMenuItem::alloc(mtm), &NSString::from_str(text), Some(act), &NSString::from_str(key));
            if own {
                i.setTarget(Some(target));
            }
            to.addItem(&i);
        }
    };
    let sub = |title: &str| {
        let m = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(title));
        let i = NSMenuItem::new(mtm);
        i.setSubmenu(Some(&m));
        bar.addItem(&i);
        m
    };
    let own = sub("espcrypt");
    add(&own, t!("Show window"), sel!(espcryptShow:), "0", true);
    add(&own, t!("Hide espcrypt"), sel!(hide:), "h", false);
    own.addItem(&NSMenuItem::separatorItem(mtm));
    add(&own, t!("Quit espcrypt"), sel!(espcryptQuit:), "q", true);
    let window = sub(t!("Window"));
    add(&window, t!("Minimise"), sel!(performMiniaturize:), "m", false);
    app.setMainMenu(Some(&bar));
    app.setWindowsMenu(Some(&window));
}

/// Has to be called before anything else shows itself.
pub fn start(front: &Arc<Window>, app: &Arc<App>, background: bool) {
    let _ = KNOWN.set(Known { front: front.clone(), app: app.clone() });
    let Some(mtm) = MainThreadMarker::new() else { return };
    let events = EventLoop::with_user_event().with_default_menu(false).with_activate_ignoring_other_apps(!background).build();
    let events = match events {
        Ok(e) => e,
        Err(e) => return app.log("error", format!("The window could not be prepared: {e}")),
    };
    *WAKE.lock() = Some(events.create_proxy());
    EVENTS.set(Some(events));
    let ns = NSApplication::sharedApplication(mtm);
    teach(&ns);
    // SAFETY: init of NSObject takes nothing.
    let target: Retained<Target> = unsafe { msg_send![Target::alloc(mtm), init] };
    menu(mtm, &ns, &target);
    // SAFETY: it has the method that Info.plist names, and stays in MENU.
    unsafe { NSRegisterServicesProvider(Some(&target), &NSString::from_str("espcrypt")) };
    MENU.set(Some(target));
}

/// Makes the event loop look again at what is wanted.
pub fn wake() {
    if let Some(p) = &*WAKE.lock() {
        let _ = p.send_event(UserEvent::RequestRepaint { viewport_id: eframe::egui::ViewportId::ROOT, when: Instant::now(), cumulative_pass_nr: 0 });
    }
}

/// Brings the app to the front, also when it was hidden.
pub fn to_front() {
    dispatch2::DispatchQueue::main().exec_async(|| {
        if let Some(mtm) = MainThreadMarker::new() {
            let app = NSApplication::sharedApplication(mtm);
            app.unhide(None);
            #[allow(deprecated, reason = "the new one is not in macOS 13 and before")]
            app.activateIgnoringOtherApps(true);
        }
    });
}

pub fn hidden() -> bool {
    objc2_app_kit::NSRunningApplication::currentApplication().isHidden()
}

/// The app without a window.
struct Waiter<'a> {
    front: &'a Window,
    wanted: Option<bool>,
}

impl ApplicationHandler<UserEvent> for Waiter<'_> {
    fn resumed(&mut self, _: &ActiveEventLoop) {}

    fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}

    fn about_to_wait(&mut self, l: &ActiveEventLoop) {
        l.set_control_flow(ControlFlow::Wait);
        if self.wanted.is_none() {
            self.wanted = self.front.wanted();
        }
        if self.wanted.is_some() {
            l.exit();
        }
    }
}

/// Waits until there has to be a window. False: the program ends.
pub fn wait(front: &Window, had_window: bool) -> bool {
    if let Some(on) = front.wanted() {
        return on;
    }
    if had_window && let Some(mtm) = MainThreadMarker::new() {
        // The program that was used before gets the keyboard back.
        NSApplication::sharedApplication(mtm).hide(None);
    }
    let mut w = Waiter { front, wanted: None };
    let r = EVENTS.with_borrow_mut(|e| e.as_mut().map(|e| e.run_app_on_demand(&mut w)));
    matches!(r, Some(Ok(()))) && w.wanted.unwrap_or(false)
}

/// Like eframe::run_native, with the event loop that is there already.
pub fn run(options: NativeOptions, made: AppCreator<'_>) -> Result<(), String> {
    EVENTS.with_borrow_mut(|e| {
        let e = e.as_mut().ok_or("there is no event loop")?;
        // The app that eframe gives keeps its errors to itself.
        let error = Arc::new(Mutex::new(Some("OpenGL".to_string())));
        let came = error.clone();
        let made: AppCreator<'_> = Box::new(move |c| {
            *came.lock() = None;
            made(c)
        });
        let mut app = eframe::create_native("espcrypt", options, made, e);
        e.run_app_on_demand(&mut app).map_err(|e| e.to_string())?;
        error.lock().take().map_or(Ok(()), Err)
    })
}

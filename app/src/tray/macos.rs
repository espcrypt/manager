use super::{Do, Item, Tray};
use anyhow::{Result, bail};
use block2::{DynBlock, RcBlock};
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{NSControlStateValueOn, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength};
use objc2_foundation::{NSBundle, NSData, NSError, NSSize, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification, UNNotificationPresentationOptions, UNNotificationRequest, UNNotificationResponse,
    UNUserNotificationCenter, UNUserNotificationCenterDelegate,
};
use parking_lot::Mutex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, mpsc};
use std::time::Duration;

struct Inner {
    /// Where a click on each notification leads.
    pages: Mutex<HashMap<String, &'static str>>,
    count: AtomicU64,
}

#[derive(Clone)]
pub struct Icon(Arc<Inner>);

struct Menu {
    tray: Arc<Tray>,
    acts: RefCell<Vec<Do>>,
}

struct Clicks {
    tray: Arc<Tray>,
    inner: Arc<Inner>,
}

thread_local! {
    /// AppKit wants all of it on the main thread.
    static ITEM: RefCell<Option<(Retained<NSStatusItem>, Retained<Target>)>> = const { RefCell::new(None) };
}

define_class!(
    // SAFETY: NSObject asks nothing of what is built on it.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "EspcryptTray"]
    #[ivars = Menu]
    struct Target;

    unsafe impl NSObjectProtocol for Target {}

    unsafe impl NSMenuDelegate for Target {
        /// The menu is made when it opens.
        #[unsafe(method(menuNeedsUpdate:))]
        fn update(&self, menu: &NSMenu) {
            menu.removeAllItems();
            let mut acts = Vec::new();
            self.fill(menu, &self.ivars().tray.menu(), &mut acts);
            self.ivars().acts.replace(acts);
        }
    }

    impl Target {
        #[unsafe(method(espcryptPressed:))]
        fn pressed(&self, item: &NSMenuItem) {
            let act = usize::try_from(item.tag()).ok().and_then(|i| self.ivars().acts.borrow().get(i).cloned());
            if let Some(act) = act {
                self.ivars().tray.act(act);
            }
        }
    }
);

impl Target {
    fn fill(&self, menu: &NSMenu, items: &[Item], acts: &mut Vec<Do>) {
        let mtm = self.mtm();
        menu.setAutoenablesItems(false);
        let mut entry = |text: &str, act: Option<&Do>| {
            let (none, text) = (NSString::new(), NSString::from_str(text));
            // SAFETY: this object has the method, and stays as long as the menu.
            let i = unsafe {
                let i = NSMenuItem::initWithTitle_action_keyEquivalent(NSMenuItem::alloc(mtm), &text, act.map(|_| sel!(espcryptPressed:)), &none);
                i.setTarget(Some(self));
                i
            };
            i.setEnabled(act.is_some());
            if let Some(a) = act {
                i.setTag(acts.len() as isize);
                acts.push(a.clone());
            }
            menu.addItem(&i);
            i
        };
        for i in items {
            match i {
                Item::Line => menu.addItem(&NSMenuItem::separatorItem(mtm)),
                Item::Text(s) => drop(entry(s, None)),
                Item::Press(s, act) => drop(entry(s, Some(act))),
                Item::Tick(s, on, act) => {
                    let i = entry(s, Some(act));
                    if *on {
                        i.setState(NSControlStateValueOn);
                    }
                }
                Item::More(s, _) => {
                    let i = entry(s, None);
                    i.setEnabled(true);
                }
            }
        }
        // After the loop: the inner menus number their items further.
        let more = items.iter().enumerate().filter_map(|(n, i)| if let Item::More(_, l) = i { Some((n, l)) } else { None });
        for (n, inner) in more {
            let sub = NSMenu::new(mtm);
            self.fill(&sub, inner, acts);
            if let Some(i) = menu.itemAtIndex(n as isize) {
                i.setSubmenu(Some(&sub));
            }
        }
    }
}

define_class!(
    // SAFETY: NSObject asks nothing of what is built on it.
    #[unsafe(super(NSObject))]
    #[name = "EspcryptNotifications"]
    #[ivars = Clicks]
    struct Heard;

    unsafe impl NSObjectProtocol for Heard {}

    unsafe impl UNUserNotificationCenterDelegate for Heard {
        /// Without this nothing shows while the app is in front.
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn present(&self, _: &UNUserNotificationCenter, _: &UNNotification, done: &DynBlock<dyn Fn(UNNotificationPresentationOptions)>) {
            done.call((UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List,));
        }

        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn clicked(&self, _: &UNUserNotificationCenter, r: &UNNotificationResponse, done: &DynBlock<dyn Fn()>) {
            let own = self.ivars();
            let page = own.inner.pages.lock().remove(&r.notification().request().identifier().to_string()).unwrap_or("");
            let t = own.tray.clone();
            std::thread::spawn(move || t.clicked(page));
            done.call(());
        }
    }
);

/// macOS ends a program that asks for notifications without being an app.
fn bundled() -> bool {
    NSBundle::mainBundle().bundleIdentifier().is_some()
}

fn add(tray: Arc<Tray>) {
    let Some(mtm) = MainThreadMarker::new() else { return };
    let target = Target::alloc(mtm).set_ivars(Menu { tray, acts: RefCell::default() });
    // SAFETY: init of NSObject takes nothing.
    let target: Retained<Target> = unsafe { msg_send![super(target), init] };
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    if let Some(b) = item.button(mtm)
        && let Some(i) = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(include_bytes!("../../../build/trayicon.png")))
    {
        i.setSize(NSSize::new(16.0, 16.0));
        b.setImage(Some(&i));
    }
    let menu = NSMenu::new(mtm);
    menu.setDelegate(Some(ProtocolObject::from_ref(&*target)));
    item.setMenu(Some(&menu));
    ITEM.set(Some((item, target)));
}

impl Icon {
    pub fn new(tray: Arc<Tray>) -> Icon {
        let inner = Arc::new(Inner { pages: Mutex::default(), count: AtomicU64::new(0) });
        if bundled() {
            let heard = Heard::alloc().set_ivars(Clicks { tray: tray.clone(), inner: inner.clone() });
            // SAFETY: init of NSObject takes nothing.
            let heard: Retained<Heard> = unsafe { msg_send![super(heard), init] };
            UNUserNotificationCenter::currentNotificationCenter().setDelegate(Some(ProtocolObject::from_ref(&*heard)));
            // macOS does not keep it, and it is needed until the end.
            std::mem::forget(heard);
        }
        // The icon can only come when the app runs.
        DispatchQueue::main().exec_async(move || add(tray));
        Icon(inner)
    }

    /// The menu is made when it opens.
    pub fn refresh(&self) {}

    pub fn remove(&self) {
        if MainThreadMarker::new().is_some()
            && let Some((item, _)) = ITEM.take()
        {
            NSStatusBar::systemStatusBar().removeStatusItem(&item);
        }
    }

    /// macOS asks the user the first time, and remembers the answer.
    pub fn can_notify(&self) -> Result<()> {
        if !bundled() {
            bail!("notifications work only in the installed app");
        }
        let (tx, rx) = mpsc::channel();
        let answer = RcBlock::new(move |yes: Bool, _: *mut NSError| {
            let _ = tx.send(yes.as_bool());
        });
        let what = UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound;
        UNUserNotificationCenter::currentNotificationCenter().requestAuthorizationWithOptions_completionHandler(what, &answer);
        // The question needs the main thread, so that one cannot wait for it.
        let long = if MainThreadMarker::new().is_some() { 1 } else { 120 };
        match rx.recv_timeout(Duration::from_secs(long)) {
            Ok(true) => Ok(()),
            _ => bail!("notifications are not allowed: turn them on in System Settings > Notifications"),
        }
    }

    pub fn notify(&self, title: &str, body: &str, page: &'static str) -> Result<()> {
        self.can_notify()?;
        let id = format!("espcrypt-{}-{}", std::process::id(), self.0.count.fetch_add(1, SeqCst));
        self.0.pages.lock().insert(id.clone(), page);
        let c = UNMutableNotificationContent::new();
        c.setTitle(&NSString::from_str(title));
        c.setBody(&NSString::from_str(body));
        let r = UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(&id), &c, None);
        UNUserNotificationCenter::currentNotificationCenter().addNotificationRequest_withCompletionHandler(&r, None);
        Ok(())
    }
}

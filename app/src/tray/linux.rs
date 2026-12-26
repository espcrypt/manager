use super::{Do, Item, Tray};
use anyhow::{Context, Result, anyhow};
use espcrypt_core::t;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{CheckmarkItem, MenuItem, StandardItem, SubMenu};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::Value;

struct Inner {
    tray: Arc<Tray>,
    icon: Option<Handle<Shown>>,
    bus: Option<Connection>,
    /// Where a click on each notification leads.
    pages: Arc<Mutex<HashMap<u32, &'static str>>>,
}

#[derive(Clone)]
pub struct Icon(Arc<Inner>);

/// The icon as the desktop asks for it. The menu is made elsewhere: the desktop
/// has to get its answer at once.
struct Shown {
    tray: Arc<Tray>,
    items: Vec<Item>,
}

impl ksni::Tray for Shown {
    fn id(&self) -> String {
        "espcrypt".into()
    }

    fn title(&self) -> String {
        "espcrypt".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let i = crate::window::icon();
        let data = i.rgba.chunks_exact(4).flat_map(|p| [p[3], p[0], p[1], p[2]]).collect();
        vec![ksni::Icon { width: i.width as i32, height: i.height as i32, data }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "espcrypt".into(), ..Default::default() }
    }

    fn activate(&mut self, _: i32, _: i32) {
        self.tray.act(Do::Open);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        entries(&self.items)
    }
}

/// An underscore in a name would underline the next letter.
fn label(s: &str) -> String {
    s.replace('_', "__")
}

fn entries(items: &[Item]) -> Vec<MenuItem<Shown>> {
    let press = |act: &Do| -> Box<dyn Fn(&mut Shown) + Send> {
        let act = act.clone();
        Box::new(move |s| s.tray.act(act.clone()))
    };
    let one = |i: &Item| match i {
        Item::Line => MenuItem::Separator,
        Item::Text(s) => StandardItem { label: label(s), enabled: false, ..Default::default() }.into(),
        Item::Press(s, act) => StandardItem { label: label(s), activate: press(act), ..Default::default() }.into(),
        Item::Tick(s, on, act) => CheckmarkItem { label: label(s), checked: *on, activate: press(act), ..Default::default() }.into(),
        Item::More(s, inner) => SubMenu { label: label(s), submenu: entries(inner), ..Default::default() }.into(),
    };
    items.iter().map(one).collect()
}

fn notifications(bus: &Connection) -> zbus::Result<Proxy<'static>> {
    Proxy::new(bus, "org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications")
}

/// Hears which notification was clicked.
fn listen(bus: Connection, tray: Arc<Tray>, pages: Arc<Mutex<HashMap<u32, &'static str>>>) -> zbus::Result<()> {
    for m in notifications(&bus)?.receive_all_signals()? {
        let head = m.header();
        match head.member().map(|n| n.as_str()) {
            Some("ActionInvoked") => {
                if let Ok((id, _)) = m.body().deserialize::<(u32, String)>()
                    && let Some(page) = pages.lock().get(&id).copied()
                {
                    let t = tray.clone();
                    std::thread::spawn(move || t.clicked(page));
                }
            }
            Some("NotificationClosed") => {
                if let Ok((id, _)) = m.body().deserialize::<(u32, u32)>() {
                    pages.lock().remove(&id);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl Icon {
    pub fn new(tray: Arc<Tray>) -> Icon {
        let log = |what: &str, e: &dyn std::fmt::Display| tray.app.log("debug", format!("{what}: {e}"));
        let shown = Shown { tray: tray.clone(), items: tray.menu() };
        // The desktop may start later than espcrypt, or have no place for icons.
        let icon = shown.assume_sni_available(true).spawn().map_err(|e| log("There is no icon next to the clock", &e)).ok();
        let bus = Connection::session().map_err(|e| log("Notifications unavailable", &e)).ok();
        let pages = Arc::new(Mutex::default());
        if let Some(b) = &bus {
            let (b, t, p) = (b.clone(), tray.clone(), pages.clone());
            std::thread::spawn(move || listen(b, t, p));
        }
        Icon(Arc::new(Inner { tray, icon, bus, pages }))
    }

    pub fn refresh(&self) {
        if let Some(i) = &self.0.icon {
            let items = self.0.tray.menu();
            i.update(|s| s.items = items);
        }
    }

    pub fn remove(&self) {
        if let Some(i) = &self.0.icon {
            i.shutdown().wait();
        }
    }

    fn proxy(&self) -> Result<Proxy<'static>> {
        let bus = self.0.bus.as_ref().ok_or_else(|| anyhow!("this session has no D-Bus"))?;
        notifications(bus).context("this desktop shows no notifications")
    }

    fn abilities(&self) -> Result<Vec<String>> {
        self.proxy()?.call("GetCapabilities", &()).context("this desktop shows no notifications")
    }

    pub fn can_notify(&self) -> Result<()> {
        self.abilities().map(drop)
    }

    pub fn notify(&self, title: &str, body: &str, page: &'static str) -> Result<()> {
        // Some desktops read the text as a kind of HTML.
        let body = if self.abilities()?.iter().any(|a| a == "body-markup") {
            body.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        } else {
            body.into()
        };
        let i = crate::window::icon();
        let (w, h) = (i.width as i32, i.height as i32);
        let hints = HashMap::from([("desktop-entry", Value::from("espcrypt")), ("image-data", Value::from((w, h, w * 4, true, 8, 4, i.rgba)))]);
        let actions = ["default", t!("Open espcrypt")];
        // Held until the answer is in: a click can come right after it.
        let mut pages = self.0.pages.lock();
        let id: u32 = self.proxy()?.call("Notify", &("espcrypt", 0u32, "", title, body, &actions[..], hints, -1i32))?;
        pages.insert(id, page);
        Ok(())
    }
}

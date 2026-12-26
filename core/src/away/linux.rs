use crate::proc::Ctx;
use parking_lot::Mutex;
use std::time::{Duration, Instant};
use zbus::blocking::{Connection, Proxy, connection::Builder};
use zbus::zvariant::{OwnedFd, OwnedObjectPath};

const LOGIN: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";

#[derive(Default)]
struct Buses {
    system: Option<Connection>,
    session: Option<Connection>,
    own: Option<OwnedObjectPath>,
    tried: Option<Instant>,
}

static BUSES: Mutex<Buses> = Mutex::new(Buses { system: None, session: None, own: None, tried: None });

/// Opens the buses, and again when one is missing (at most every minute).
fn connect() -> (Option<Connection>, Option<Connection>, Option<OwnedObjectPath>) {
    let mut b = BUSES.lock();
    if (b.system.is_none() || b.session.is_none()) && b.tried.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
        b.tried = Some(Instant::now());
        let short = |x: zbus::Result<Builder>| x.ok()?.method_timeout(Duration::from_secs(2)).build().ok();
        if b.system.is_none() {
            b.system = short(Builder::system());
            b.own = b.system.as_ref().and_then(own_session);
        }
        // Without this address there is no desktop to ask.
        if b.session.is_none() && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            b.session = short(Builder::session());
        }
    }
    (b.system.clone(), b.session.clone(), b.own.clone())
}

/// A bus that ended is opened again later.
fn lost(e: &zbus::Error, session: bool) {
    if matches!(e, zbus::Error::InputOutput(_)) {
        let mut b = BUSES.lock();
        if session { b.session = None } else { b.system = None }
    }
}

/// The login session of this program; the app, which the desktop may start
/// outside of it, uses the one that has the screen of this user.
fn own_session(c: &Connection) -> Option<OwnedObjectPath> {
    let manager = Proxy::new(c, LOGIN, "/org/freedesktop/login1", MANAGER).ok()?;
    if let Ok(p) = manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &std::process::id()) {
        return Some(p);
    }
    // SAFETY: always works.
    let user: OwnedObjectPath = manager.call("GetUser", &unsafe { libc::getuid() }).ok()?;
    let user = Proxy::new(c, LOGIN, user, "org.freedesktop.login1.User").ok()?;
    let (_, path): (String, OwnedObjectPath) = user.get_property("Display").ok()?;
    (path.as_str() != "/").then_some(path)
}

pub fn screen_locked() -> Option<bool> {
    let (system, session, own) = connect();
    let mut known = None;
    if let Some(c) = &session {
        // Desktops that do not tell the login service. A black screen that is
        // not locked counts too there: it is one when nobody is looking.
        for name in ["org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver", "org.cinnamon.ScreenSaver", "org.mate.ScreenSaver", "org.xfce.ScreenSaver"] {
            let mut paths = vec![format!("/{}", name.replace('.', "/"))];
            match name {
                "org.freedesktop.ScreenSaver" => paths.push("/ScreenSaver".into()),
                "org.mate.ScreenSaver" | "org.xfce.ScreenSaver" => paths.push("/".into()),
                _ => {}
            }
            for path in paths {
                match ask::<bool>(c, name, &path, name, "GetActive") {
                    Ok(true) => return Some(true),
                    Ok(false) => {
                        known = Some(false);
                        break;
                    }
                    Err(e) => lost(&e, true),
                }
            }
        }
    }
    if let (Some(c), Some(own)) = (&system, &own) {
        match Proxy::new(c, LOGIN, own, SESSION).and_then(|p| p.get_property::<bool>("LockedHint")) {
            Ok(on) => return Some(on),
            Err(e) => lost(&e, false),
        }
    }
    known
}

/// Asks a program that runs, and starts none.
fn ask<T: serde::de::DeserializeOwned + zbus::zvariant::Type>(c: &Connection, to: &str, path: &str, interface: &str, method: &str) -> zbus::Result<T> {
    let bus = zbus::blocking::fdo::DBusProxy::new(c)?;
    if !bus.name_has_owner(to.try_into()?)? {
        return Err(zbus::Error::InterfaceNotFound);
    }
    c.call_method(Some(to), path, Some(interface), method, &())?.body().deserialize()
}

pub fn idle_time() -> Option<Duration> {
    let (system, session, own) = connect();
    if let Some(c) = &session
        && let Ok(ms) = ask::<u64>(c, "org.gnome.Mutter.IdleMonitor", "/org/gnome/Mutter/IdleMonitor/Core", "org.gnome.Mutter.IdleMonitor", "GetIdletime")
    {
        return Some(Duration::from_millis(ms));
    }
    // The desktop says when it calls the session idle, a terminal when it was
    // last typed in.
    let (system, own) = (system?, own?);
    let p = Proxy::new(&system, LOGIN, own, SESSION).ok()?;
    if !p.get_property::<bool>("IdleHint").ok()? {
        return Some(Duration::ZERO);
    }
    let since: u64 = p.get_property("IdleSinceHint").ok()?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?;
    (since > 0).then(|| now.saturating_sub(Duration::from_micros(since)))
}

type Call = Box<dyn Fn() + Send + Sync>;

pub struct Stop(Ctx);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub fn on_sleep(f: Call) -> Option<Stop> {
    let c = Connection::system().ok()?;
    let stop = Ctx::new();
    let ended = stop.clone();
    std::thread::spawn(move || -> zbus::Result<()> {
        let manager = Proxy::new(&c, LOGIN, "/org/freedesktop/login1", MANAGER)?;
        // While this is held the computer waits for us, 5 seconds at most.
        let hold = || manager.call::<_, _, OwnedFd>("Inhibit", &("sleep", "espcrypt", "Locks the espvault", "delay")).ok();
        let mut delay = hold();
        for s in manager.receive_signal("PrepareForSleep")? {
            if ended.done() {
                break;
            }
            if s.body().deserialize::<bool>()? {
                f();
                delay = None;
            } else if delay.is_none() {
                delay = hold();
            }
        }
        drop(delay);
        Ok(())
    });
    Some(Stop(stop))
}

//! Bluetooth of Linux: BlueZ, over D-Bus.

use super::*;
use std::collections::HashMap;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::sync::mpsc::channel;
use zbus::blocking::{Connection, Proxy, connection::Builder};
use zbus::zvariant::{OwnedFd, OwnedObjectPath, OwnedValue, Value as Any};

type Fields = HashMap<String, OwnedValue>;
type Objects = HashMap<OwnedObjectPath, HashMap<String, Fields>>;

const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";
const PART: &str = "org.bluez.GattCharacteristic1";

fn bus() -> Result<Connection> {
    static BUS: Mutex<Option<Connection>> = Mutex::new(None);
    let mut bus = BUS.lock();
    if bus.is_none() {
        *bus = Some(Builder::system()?.method_timeout(WRITE).build().context("this computer has no Bluetooth")?);
    }
    Ok(bus.clone().expect("just made"))
}

fn at<'a>(bus: &Connection, path: &'a str, interface: &'a str) -> zbus::Result<Proxy<'a>> {
    Proxy::new(bus, "org.bluez", path, interface)
}

fn objects(bus: &Connection) -> Result<Objects> {
    at(bus, "/", "org.freedesktop.DBus.ObjectManager")
        .and_then(|p| p.call("GetManagedObjects", &()))
        .context("this computer has no Bluetooth")
}

fn field<T: TryFrom<OwnedValue>>(f: &Fields, name: &str) -> Option<T> {
    T::try_from(f.get(name)?.try_clone().ok()?).ok()
}

/// The radio that is on.
fn adapter(bus: &Connection) -> Result<String> {
    let all: Vec<_> = objects(bus)?.into_iter().filter_map(|(path, o)| Some((path, o.get(ADAPTER).map(|f| field(f, "Powered"))?))).collect();
    if all.is_empty() {
        bail!("this computer has no Bluetooth");
    }
    let on = all.into_iter().find(|(_, on)| *on == Some(true)).context("Bluetooth is off on this computer")?;
    Ok(on.0.to_string())
}

/// Goes through the boards that call out, until f says that it is enough.
fn look(bus: &Connection, time: Duration, f: &mut dyn FnMut(BleBoard, &str) -> bool) -> Result<()> {
    let radio = adapter(bus)?;
    let radio = at(bus, &radio, ADAPTER)?;
    let only = HashMap::from([
        ("UUIDs", Any::from(vec![SERVICE])),
        ("Transport", Any::from("le")),
        // Tells of a board every time it is heard.
        ("DuplicateData", Any::from(true)),
    ]);
    let _: () = radio.call("SetDiscoveryFilter", &(only,))?;
    let _: () = radio.call("StartDiscovery", &()).context("this computer cannot look for Bluetooth devices")?;
    let end = Instant::now() + time;
    let mut done = Ok(());
    'search: while Instant::now() < end {
        sleep_ms(250);
        let all = match objects(bus) {
            Ok(all) => all,
            Err(e) => {
                done = Err(e);
                break;
            }
        };
        for (path, o) in &all {
            // It only has a strength when it was heard in this search.
            let Some(d) = o.get(DEVICE).filter(|d| d.contains_key("RSSI")) else { continue };
            let said: HashMap<u16, OwnedValue> = field(d, "ManufacturerData").unwrap_or_default();
            let data = |v: &OwnedValue| Vec::<u8>::try_from(v.try_clone().ok()?).ok();
            let Some(id) = said.iter().find_map(|(c, v)| board_id(*c, &data(v)?)) else { continue };
            if f(BleBoard { id, name: field(d, "Name").unwrap_or_default() }, path) {
                break 'search;
            }
        }
    }
    let _: zbus::Result<()> = radio.call("StopDiscovery", &());
    done
}

pub fn search(time: Duration, f: &mut (dyn FnMut(BleBoard) -> bool + Send)) -> Result<()> {
    look(&bus()?, time, &mut |b, _| f(b))
}

pub fn connect(board: &str, open: Open) -> Result<Option<Link>> {
    let bus = bus()?;
    let mut found = None;
    look(&bus, SEARCH, &mut |b, path| {
        let yes = b.id == board;
        if yes {
            found = Some(path.to_string());
        }
        yes
    })?;
    let Some(path) = found else { return Ok(None) };
    let made = tie(&bus, &path, open);
    if made.is_err() {
        hang_up(&bus, &path);
    }
    made.map(Some)
}

fn hang_up(bus: &Connection, path: &str) {
    let _: zbus::Result<()> = at(bus, path, DEVICE).and_then(|p| p.call("Disconnect", &()));
}

fn tie(bus: &Connection, path: &str, open: Open) -> Result<Link> {
    let _: () = at(bus, path, DEVICE)?.call("Connect", &())?;
    let end = Instant::now() + CONNECT;
    let all = loop {
        let all = objects(bus)?;
        let ready = all.iter().find(|(p, _)| p.as_str() == path).and_then(|(_, o)| field(o.get(DEVICE)?, "ServicesResolved"));
        if ready == Some(true) {
            break all;
        }
        if Instant::now() > end {
            bail!("the board does not say what it has");
        }
        sleep_ms(100);
    };
    let inside = format!("{path}/");
    let part = |uuid: &str| {
        let is = |o: &HashMap<String, Fields>| o.get(PART).and_then(|f| field::<String>(f, "UUID")).is_some_and(|u| u.eq_ignore_ascii_case(uuid));
        all.iter().find(|(p, o)| p.starts_with(&inside) && is(o)).map(|(p, _)| p.to_string()).context("this board has no espcrypt connection")
    };
    let (rx, tx) = (part(RX)?, part(TX)?);
    let nothing: HashMap<&str, Any> = HashMap::new();
    // Every packet from the board is one read from this.
    let (notes, mtu): (OwnedFd, u16) = at(bus, &tx, PART)?.call("AcquireNotify", &(nothing,))?;
    let mut notes = std::fs::File::from(std::os::fd::OwnedFd::from(notes));
    // SAFETY: notes is open; it is only set to wait for what comes.
    unsafe {
        let how = libc::fcntl(notes.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(notes.as_raw_fd(), libc::F_SETFL, how & !libc::O_NONBLOCK);
    }
    let stop = notes.try_clone()?;
    let (give, from) = channel();
    let (line, path) = (bus.clone(), path.to_string());
    std::thread::spawn(move || {
        let mut b = [0; 600];
        while let Ok(n) = notes.read(&mut b)
            && n > 0
            && give.send(b[..n].to_vec()).is_ok()
        {}
        // Whoever reads hears it now, and does not wait for the rest.
        drop(give);
        open.lost();
        hang_up(&line, &path);
        drop(open);
    });
    let line = bus.clone();
    let to = move |b: &[u8], answer: bool| {
        let how = HashMap::from([("type", Any::from(if answer { "request" } else { "command" }))]);
        let _: () = at(&line, &rx, PART)?.call("WriteValue", &(b, how))?;
        Ok(())
    };
    let end = move || {
        // SAFETY: stop is open; the thread that reads then sees the end.
        unsafe { libc::shutdown(stop.as_raw_fd(), libc::SHUT_RDWR) };
    };
    Ok(Link { from, to: Box::new(to), size: Box::new(move || usize::from(mtu).saturating_sub(3)), end: Arc::new(end) })
}

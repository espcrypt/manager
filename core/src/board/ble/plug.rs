//! Bluetooth of Windows and macOS.

use super::*;
use crate::server::runtime;
use btleplug::api::{Central, CentralEvent, CentralState, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures_util::StreamExt;
use tokio::sync::Notify;
use tokio::time::{Instant as Then, sleep, timeout, timeout_at};
use uuid::Uuid;

fn id(s: &str) -> Uuid {
    Uuid::parse_str(s).expect("a good ID")
}

/// The radio of this computer, and the program's own place at it. Kept: on a
/// Mac every new one makes the system start over.
static ADAPTER: Mutex<Option<Adapter>> = Mutex::new(None);

/// Runs this on the threads for the network, and waits for it, but no longer than
/// most: there is one radio, and everything else waits for it. From a thread of
/// its own, because the one that asks may be one of those.
fn wait<T: Send>(most: Duration, f: impl Future<Output = Result<T>> + Send) -> Result<T> {
    let f = async { timeout(most, f).await.unwrap_or_else(|_| Err(anyhow!("Bluetooth of this computer does not answer"))) };
    std::thread::scope(|s| s.spawn(|| runtime().block_on(f)).join()).unwrap_or_else(|_| Err(anyhow!("Bluetooth stopped")))
}

async fn ready() -> Result<Adapter> {
    let known = ADAPTER.lock().clone();
    let a = match known {
        Some(a) => a,
        None => {
            let mut all = Manager::new().await?.adapters().await?;
            // With two of them, the one that is on.
            let mut on = 0;
            for (i, a) in all.iter().enumerate() {
                if a.adapter_state().await.is_ok_and(|s| s == CentralState::PoweredOn) {
                    on = i;
                    break;
                }
            }
            if all.is_empty() {
                bail!("this computer has no Bluetooth");
            }
            all.swap_remove(on)
        }
    };
    let mut state = a.adapter_state().await?;
    // A Mac needs a moment, and also says this for as long as the user did not
    // allow it.
    for _ in 0..20 {
        if state != CentralState::Unknown {
            break;
        }
        sleep(Duration::from_millis(100)).await;
        state = a.adapter_state().await?;
    }
    match state {
        CentralState::PoweredOn => {}
        CentralState::PoweredOff => bail!("Bluetooth is off on this computer"),
        CentralState::Unknown => bail!("espcrypt may not use Bluetooth on this computer; allow it in the system settings"),
    }
    *ADAPTER.lock() = Some(a.clone());
    Ok(a)
}

/// Starts over the next time when something went wrong: the radio may have been
/// taken out of the computer.
fn fresh<T>(r: Result<T>) -> Result<T> {
    if r.is_err() {
        *ADAPTER.lock() = None;
    }
    r
}

/// Goes through the boards that call out, until f says that it is enough.
async fn look(a: &Adapter, time: Duration, mut f: impl FnMut(BleBoard, Peripheral) -> bool + Send) -> Result<()> {
    let mut events = a.events().await?;
    a.start_scan(ScanFilter { services: vec![id(SERVICE)] }).await?;
    let end = Then::now() + time;
    while let Ok(Some(e)) = timeout_at(end, events.next()).await {
        let (CentralEvent::DeviceDiscovered(at) | CentralEvent::DeviceUpdated(at) | CentralEvent::ManufacturerDataAdvertisement { id: at, .. }) = e else {
            continue;
        };
        let Ok(p) = a.peripheral(&at).await else { continue };
        let Ok(Some(said)) = p.properties().await else { continue };
        let Some(board) = said.manufacturer_data.iter().find_map(|(c, d)| board_id(*c, d)) else { continue };
        if f(BleBoard { id: board, name: said.local_name.unwrap_or_default() }, p) {
            break;
        }
    }
    let _ = a.stop_scan().await;
    Ok(())
}

pub fn search(time: Duration, f: &mut (dyn FnMut(BleBoard) -> bool + Send)) -> Result<()> {
    fresh(wait(time + secs(60), async { look(&ready().await?, time, |b, _| f(b)).await }))
}

pub fn connect(board: &str, open: Open) -> Result<Option<Link>> {
    fresh(wait(SEARCH + 6 * CONNECT, async {
        let a = ready().await?;
        let mut found = None;
        let ours = |b: BleBoard, p| {
            let yes = b.id == board;
            if yes {
                found = Some(p);
            }
            yes
        };
        look(&a, SEARCH, ours).await?;
        let Some(p) = found else { return Ok(None) };
        let made = tie(&a, &p, open).await;
        if made.is_err() {
            let _ = timeout(CONNECT, p.disconnect()).await;
        }
        made.map(Some)
    }))
}

async fn tie(a: &Adapter, p: &Peripheral, open: Open) -> Result<Link> {
    p.connect_with_timeout(CONNECT).await?;
    let mut events = a.events().await?;
    p.discover_services_with_timeout(CONNECT).await?;
    let all = p.characteristics();
    let part = |s| all.iter().find(|c| c.uuid == id(s)).cloned().context("this board has no espcrypt connection");
    let (rx, tx) = (part(RX)?, part(TX)?);
    let mut notes = p.notifications().await?;
    timeout(CONNECT, p.subscribe(&tx)).await??;
    if !p.is_connected().await? {
        bail!("the connection was lost at once");
    }
    let (give, from) = std::sync::mpsc::channel();
    let stop = Arc::new(Notify::new());
    let (stopped, it) = (stop.clone(), p.clone());
    runtime().spawn(async move {
        loop {
            tokio::select! {
                biased;
                n = notes.next() => match n {
                    Some(n) => if n.uuid == tx.uuid && give.send(n.value).is_err() {
                        break;
                    },
                    None => break,
                },
                e = events.next() => match e {
                    Some(CentralEvent::DeviceDisconnected(who)) if who == it.id() => break,
                    Some(_) => {}
                    None => break,
                },
                () = stopped.notified() => break,
            }
        }
        // Whoever reads hears it now, and does not wait for the rest.
        drop(give);
        open.lost();
        // Shorter than the next connection waits for this one.
        let _ = timeout(Duration::from_secs(4), it.disconnect()).await;
        drop(open);
    });
    let (it, sizes) = (p.clone(), p.clone());
    let to = move |b: &[u8], answer: bool| {
        let how = if answer { WriteType::WithResponse } else { WriteType::WithoutResponse };
        wait(WRITE, async { Ok(it.write(&rx, b, how).await?) })
    };
    let size = move || usize::from(sizes.mtu()).saturating_sub(3);
    Ok(Link { from, to: Box::new(to), size: Box::new(size), end: Arc::new(move || stop.notify_one()) })
}

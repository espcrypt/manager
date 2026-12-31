//! The espvault without the app: over Wi-Fi or USB, with what was read from it
//! in memory for a few minutes.

use crate::api;
use crate::once::Once;
use crate::settings::Settings;
use crate::state::{Code, State, View};
use crate::{usb, wifi::Wifi};
use anyhow::{Result, anyhow, bail, ensure};
use espcrypt_browser::wait::{now, secs};
use espcrypt_shared::air::Pairing;
use espcrypt_shared::board::{Request, reply_timeout, req, unknown_command};
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::{self, Account, Passwords};
use espcrypt_shared::util::{b64, unb64, unix_now};
use futures_util::lock::Mutex;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

/// The alarm that wipes what was read, also when nothing asks for it any more.
pub const WIPE: &str = "wipe-cache";
/// How much goes over at a time.
const PART: usize = 6144;

/// What was read, and until when it may be used.
type Memo = Option<(Rc<Passwords>, f64)>;
thread_local! { static MEMO: RefCell<Memo> = const { RefCell::new(None) } }

async fn keep(db: Passwords, minutes: u32) -> Result<Rc<Passwords>> {
    let until = now() + f64::from(minutes) * 60_000.0;
    let mut copy = db.clone();
    let db = Rc::new(db);
    MEMO.set(Some((db.clone(), until)));
    api::keep("session", "cache", json!({ "db": b64(copy.encode()?), "until": until, "rev": copy.rev })).await?;
    api::alarm(WIPE, until).await;
    Ok(db)
}

pub async fn drop_cache() {
    MEMO.set(None);
    api::forget("session", &["cache"]).await;
}

async fn cached() -> Option<Rc<Passwords>> {
    if MEMO.with_borrow(Option::is_none) {
        let v = api::kept("session", "cache").await;
        let db = v["db"].as_str().and_then(|s| Passwords::decode(&unb64(s).ok()?).ok());
        if let Some(db) = db {
            let db = Passwords { rev: v["rev"].as_u64().unwrap_or(0) as u32, ..db };
            MEMO.set(Some((Rc::new(db), v["until"].as_f64().unwrap_or(0.0))));
        }
    }
    let (db, until) = MEMO.with_borrow(Clone::clone)?;
    if now() > until {
        drop_cache().await;
        return None;
    }
    Some(db)
}

#[derive(Clone)]
enum Link {
    Wifi(Rc<Wifi>),
    Usb,
}

pub struct Direct {
    settings: Settings,
    link: RefCell<Option<Link>>,
    opening: Once<Link>,
    turn: Mutex<()>,
}

fn params(q: &Request) -> Value {
    serde_json::to_value(q).unwrap_or_default()
}

async fn over_wifi(s: &Settings) -> Result<Link> {
    let pairing = s.pairing.as_ref().filter(|_| !s.host.is_empty());
    let pairing = pairing.ok_or_else(|| anyhow!("Pair this browser with your espvault first"))?;
    Ok(Link::Wifi(Rc::new(Wifi::open(&s.host, pairing).await?)))
}

async fn open(s: Settings) -> Result<Link> {
    if s.link != "usb" {
        return over_wifi(&s).await;
    }
    match usb::ask("", Value::Null).await {
        Ok(_) => Ok(Link::Usb),
        Err(e) if e.to_string() == usb::NO_PORT => Err(e),
        Err(_) if s.pairing.is_some() && !s.host.is_empty() => over_wifi(&s).await,
        Err(e) if e.to_string().to_lowercase().contains("another program") => {
            bail!("The USB port is in use by another program. Close that one, or start the espcrypt app: then the extension uses the app.")
        }
        Err(e) => Err(e),
    }
}

impl Direct {
    pub fn new(settings: Settings) -> Direct {
        Direct { settings, link: RefCell::default(), opening: Once::default(), turn: Mutex::new(()) }
    }

    /// Commands that come together wait for the same connection.
    async fn link(&self) -> Result<Link> {
        if let Some(l) = self.link.borrow().clone() {
            return Ok(l);
        }
        let l = self.opening.run(open(self.settings.clone())).await?;
        *self.link.borrow_mut() = Some(l.clone());
        Ok(l)
    }

    pub fn close(&self) {
        self.link.take();
    }

    async fn call(&self, q: impl Fn() -> Request<'static>, limit: Duration) -> Result<Value> {
        self.ask(q().command, params(&q()), limit).await
    }

    async fn ask(&self, command: &str, p: Value, limit: Duration) -> Result<Value> {
        for again in [true, false] {
            let link = self.link().await?;
            let e = match &link {
                Link::Usb => return usb::ask(command, p).await,
                Link::Wifi(w) => match w.call(wire(command, &p), limit).await {
                    Ok(v) => return Ok(v),
                    Err(e) => e,
                },
            };
            // What the espvault itself said is an answer; the rest is of a
            // connection that can be made again.
            if e.is::<espcrypt_shared::board::Refusal>() || e.to_string().starts_with("VAULT_LOCKED") {
                return Err(e);
            }
            self.close();
            if !again || command.starts_with("pw_write") {
                return Err(e);
            }
        }
        bail!("The espvault did not answer")
    }

    pub async fn state(&self) -> State {
        let st = match self.call(|| req("status"), secs(6)).await {
            Ok(st) => st,
            Err(e) => return State::offline("direct", api::says(&e)),
        };
        let is = |name: &str| st[name] == true;
        let id = if st["deviceId"].is_string() { &st["deviceId"] } else { &st["serial"] };
        let state = if !is("initialized") || !is("storageReady") {
            "setup"
        } else if is("unlocked") {
            "unlocked"
        } else {
            "locked"
        };
        State {
            mode: "direct".into(),
            state: state.into(),
            name: format!("{} · {}", api::text(&st["chip"]), api::text(id)),
            version: api::text(&st["version"]).into(),
            via: if matches!(*self.link.borrow(), Some(Link::Usb)) { "USB" } else { "Wi-Fi" }.into(),
            quick: Some(String::new()),
            passkeys: api::text(&st["passkeyUse"]).into(),
            passkey_rev: st["passkeyRev"].clone(),
            screen: is("screen"),
            ..Default::default()
        }
    }

    pub async fn unlock(&self, pin: &str) -> Result<()> {
        self.ask("unlock", json!({ "pin": pin }), reply_timeout("unlock")).await?;
        let _turn = self.turn.lock().await;
        self.refresh().await.map(drop)
    }

    pub async fn lock(&self) {
        drop_cache().await;
        let _ = self.call(|| req("lock"), secs(20)).await;
    }

    /// A save of another computer in the middle would mix two versions: then it
    /// starts again.
    async fn read(&self) -> Result<Passwords> {
        for _ in 0..4 {
            if let Some(db) = self.read_once().await? {
                return Ok(db);
            }
        }
        bail!("Another computer is saving passwords; try again in a moment")
    }

    async fn read_once(&self) -> Result<Option<Passwords>> {
        let (mut data, mut rev) = (Vec::new(), None);
        loop {
            let part = self.ask("pw_read", json!({ "offset": data.len() }), secs(20)).await;
            let part = part.map_err(|e| {
                if unknown_command(&e) { anyhow!("Update the firmware of this espvault to keep passwords on it") } else { e }
            })?;
            let now = part["rev"].as_u64().unwrap_or(0) as u32;
            if rev.is_some_and(|r| r != now) {
                return Ok(None);
            }
            rev = Some(now);
            let bytes = unb64(api::text(&part["data"]))?;
            let empty = bytes.is_empty();
            data.extend(bytes);
            if data.len() as u64 >= part["total"].as_u64().unwrap_or(0) {
                return Ok(Some(Passwords { rev: now, ..Passwords::decode(&data)? }));
            }
            ensure!(!empty, "Invalid password data from the espvault");
        }
    }

    /// The board refuses it when they changed since they were read.
    async fn write(&self, db: &mut Passwords) -> Result<()> {
        let data = db.encode()?;
        self.ask("pw_write_begin", json!({ "size": data.len(), "rev": db.rev }), secs(20)).await?;
        for (n, part) in data.chunks(PART).enumerate() {
            self.ask("pw_write", json!({ "offset": n * PART, "data": b64(part) }), secs(20)).await?;
        }
        let end = self.ask("pw_write_end", json!({}), secs(30)).await?;
        db.rev = end["rev"].as_u64().unwrap_or(0) as u32;
        Ok(())
    }

    async fn refresh(&self) -> Result<Rc<Passwords>> {
        keep(self.read().await?, self.settings.auto_lock).await
    }

    /// Together with a save, or with another reader, there is one read.
    async fn db(&self) -> Result<Rc<Passwords>> {
        if let Some(db) = cached().await {
            return Ok(db);
        }
        let _turn = self.turn.lock().await;
        match cached().await {
            Some(db) => Ok(db),
            None => self.refresh().await,
        }
    }

    /// Reads what is on the board now, so that nothing another computer saved is
    /// lost.
    async fn change<T>(&self, edit: impl FnOnce(&mut Passwords) -> Result<T>) -> Result<T> {
        let _turn = self.turn.lock().await;
        drop_cache().await;
        let mut db = self.read().await?;
        let out = edit(&mut db)?;
        self.write(&mut db).await?;
        keep(db, self.settings.auto_lock).await?;
        Ok(out)
    }

    pub async fn list(&self) -> Result<Vec<View>> {
        let all = passwords::list(&*self.db().await?, unix_now());
        Ok(serde_json::from_value(serde_json::to_value(all)?)?)
    }

    pub async fn reveal(&self, id: i64) -> Result<Account> {
        self.db().await?.find(id).cloned()
    }

    pub async fn code(&self, id: i64) -> Result<Code> {
        let a = self.reveal(id).await?;
        let t = a.totp.ok_or_else(|| anyhow!("This account has no one-time code"))?;
        let (code, remaining) = passwords::code(&t, unix_now()).ok_or_else(|| anyhow!("This secret gives no code"))?;
        Ok(Code { id, code, remaining, period: t.period })
    }

    pub async fn save(&self, a: Account) -> Result<i64> {
        self.change(|db| passwords::put(db, a)).await
    }

    pub async fn remove(&self, id: i64) -> Result<()> {
        self.change(|db| db.delete(id)).await
    }

    pub async fn passkeys(&self) -> Result<Vec<Credential>> {
        let out = self.call(|| req("passkey_list"), secs(10)).await?;
        Ok(out["credentials"].as_array().into_iter().flatten().cloned().map(api::lenient).collect())
    }

    pub async fn passkey(&self, question: &[u8]) -> Result<Vec<u8>> {
        let out = self.ask("passkey_use", json!({ "data": b64(question) }), secs(45)).await?;
        unb64(api::text(&out["data"]))
    }

    pub async fn random(&self, size: usize) -> Result<Vec<u8>> {
        let out = self.ask("random", json!({ "size": size }), secs(10)).await?;
        unb64(api::text(&out["data"]))
    }

    /// Only over USB: somebody says yes on the espvault.
    pub async fn pair(&self, name: &str) -> Result<Pairing> {
        let out = self.ask("radio_pair", json!({ "label": name }), secs(40)).await?;
        Ok(serde_json::from_value(out)?)
    }
}

/// The question as it goes over the air.
fn wire<'a>(command: &'a str, p: &'a Value) -> Request<'a> {
    usb::request(command, p)
}

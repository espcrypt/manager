//! The browser extension asks the app for passwords.
//!
//! A browser starts this program for the extension (see run_host), which passes
//! what it asks on to the app over a port of this computer. The app has its port
//! and a secret word in a file that only this user can read.

use super::*;
use crate::config;
use crate::passwords::{self as logins, Account};
use crate::util::{b64, random};
use crate::webext::{Browser, CHROME, FIREFOX, FIREFOX_ID, ORIGINS, SAFARI, STORE};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use subtle::ConstantTimeEq;

/// How long a browser may go on after the user allowed it.
const ALLOWED: Duration = secs(15 * 60);
/// The longest message that a browser takes from a program.
const MAX: usize = 1 << 20;
const HOST: &str = "com.espcrypt.manager";
/// Starts the app without its window.
pub const BACKGROUND: &str = "--background";

#[derive(Default)]
pub(super) struct Browsers {
    /// Until when each one may, by the origin of its extension.
    allowed: HashMap<String, Instant>,
    /// The one that the question on the screen is about.
    asking: String,
}

/// Where the app listens, in a file for run_host.
#[derive(Serialize, Deserialize)]
struct Door {
    port: u16,
    token: String,
}

#[derive(Deserialize)]
#[serde(default)]
struct Letter<'a> {
    token: String,
    origin: String,
    #[serde(borrow)]
    req: Option<&'a RawValue>,
}

impl Default for Letter<'_> {
    fn default() -> Self {
        Letter { token: String::new(), origin: String::new(), req: None }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Ask {
    rid: Value,
    op: String,
    params: Option<Params>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Params {
    id: i64,
    field: String,
    account: Account,
}

fn door_file() -> PathBuf {
    config::dir().join("bridge.json")
}

fn name_of(origin: &str) -> &'static str {
    match origin {
        FIREFOX => "Firefox",
        SAFARI => "Safari",
        // Chrome, Edge and Brave have the same extension.
        _ => "the browser",
    }
}

impl App {
    pub(super) fn open_door(&self) {
        if self.settings().no_browser_extension {
            return App::close_door();
        }
        let token = hex::encode(random::<24>());
        let open = || -> Result<TcpListener> {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let door = Door { port: l.local_addr()?.port(), token: token.clone() };
            std::fs::create_dir_all(config::dir())?;
            crate::util::write_file(&door_file(), &serde_json::to_vec(&door)?)?;
            Ok(l)
        };
        let l = match open() {
            Ok(l) => l,
            Err(e) => return say!(self, "warn", "Browser extension bridge could not start: {e:#}"),
        };
        self.register_host();
        self.refresh_extension();
        self.go(move |a| {
            for c in l.incoming().flatten() {
                let token = token.clone();
                a.go(move |a| drop(a.serve_browser(&c, &token)));
            }
        });
    }

    pub(super) fn close_door() {
        let _ = std::fs::remove_file(door_file());
    }

    fn serve_browser(&self, c: &TcpStream, token: &str) -> Result<()> {
        let mut r = BufReader::new(c);
        loop {
            let mut line = Vec::new();
            r.by_ref().take(2 * MAX as u64).read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Ok(());
            }
            let l: Letter = serde_json::from_slice(&line)?;
            let ask: Option<Ask> = l.req.and_then(|r| crate::util::from_json(r.get().as_bytes()).ok());
            let known = bool::from(l.token.as_bytes().ct_eq(token.as_bytes()));
            let rid = ask.as_ref().map_or(Value::Null, |a| a.rid.clone());
            let answer = match ask {
                _ if !known => Err(anyhow::anyhow!("not allowed")),
                _ if !ORIGINS.contains(&l.origin.as_str()) => Err(anyhow::anyhow!("this browser extension is not the espcrypt extension")),
                None => Err(anyhow::anyhow!("invalid request")),
                Some(ask) => self.answer_browser(&l.origin, ask),
            };
            let mut out = serde_json::to_vec(&match answer {
                Ok(result) => json!({ "rid": rid, "ok": true, "result": result }),
                Err(e) => json!({ "rid": rid, "ok": false, "error": crate::errors::text(&e) }),
            })?;
            out.push(b'\n');
            (&mut &*c).write_all(&out)?;
        }
    }

    /// What one browser may, another one asks for itself.
    fn browser_may(&self, origin: &str) -> bool {
        self.browsers.lock().allowed.get(origin).is_some_and(|until| Instant::now() < *until)
    }

    pub(super) fn revoke_browsers(&self) {
        self.browsers.lock().allowed.clear();
    }

    fn is_open(&self) -> bool {
        self.active().is_some_and(|e| e.device.pin_verified())
    }

    fn browser_state(&self, origin: &str) -> Value {
        let Some(e) = self.active() else {
            return json!({ "state": "offline", "error": "No espvault is connected to the espcrypt app" });
        };
        let state = match () {
            _ if !e.device.pin_verified() => "locked",
            _ if !self.browser_may(origin) => "approval",
            _ => return json!({ "state": "unlocked", "name": e.label }),
        };
        json!({ "state": state, "name": e.label, "asking": self.browsers.lock().asking == origin })
    }

    /// Asks the user whether a browser may use the passwords for a while.
    fn allow_browser(&self, origin: &str) -> Result<()> {
        {
            let mut b = self.browsers.lock();
            if !b.asking.is_empty() {
                bail!("the espcrypt app is already asking");
            }
            b.asking = origin.into();
        }
        let done = self.ask_for_browser(origin);
        let mut b = self.browsers.lock();
        b.asking.clear();
        done?;
        b.allowed.insert(origin.into(), Instant::now() + ALLOWED);
        drop(b);
        say!(self, "info", "Browser extension approved for {} minutes", ALLOWED.as_secs() / 60);
        Ok(())
    }

    fn ask_for_browser(&self, origin: &str) -> Result<()> {
        let e = self.active().context("no espvault is connected to the espcrypt app")?;
        self.show("");
        if !self.is_open() {
            self.emit(Event::Unlock { board: e.id.clone(), why: String::new() });
        }
        let end = Instant::now() + secs(120);
        while !self.is_open() {
            if Instant::now() > end || !self.ctx.sleep(secs(1)) {
                bail!("the espvault was not unlocked in time");
            }
        }
        let text = format!("The espcrypt extension in {} asks to use your passwords for 15 minutes. Allow it only if you just opened it yourself.", name_of(origin));
        let tr = crate::i18n::tr;
        if self.front.ask(&tr("Allow the browser extension?"), &tr(&text), &[&tr("Allow"), &tr("Deny")]) != 0 {
            bail!("denied in the espcrypt app");
        }
        Ok(())
    }

    fn answer_browser(&self, origin: &str, ask: Ask) -> Result<Value> {
        match ask.op.as_str() {
            "hello" => return Ok(json!({ "app": "espcrypt" })),
            "state" => return Ok(self.browser_state(origin)),
            "approve" => return self.allow_browser(origin).map(|()| Value::Null),
            "lock" => {
                self.revoke_browsers();
                if let Some(e) = self.active() {
                    self.lock(&e.id)?;
                }
                return Ok(Value::Null);
            }
            _ => {}
        }
        if !self.is_open() {
            bail!("the espvault is locked");
        }
        if !self.browser_may(origin) {
            bail!("approve the browser extension in the espcrypt app first");
        }
        let p = ask.params.unwrap_or_default();
        Ok(match ask.op.as_str() {
            "list" => json!(self.accounts()?),
            "reveal" => {
                let a = self.account(p.id)?;
                say!(self, "info", "Browser extension read {:?}", a.title);
                json!(a)
            }
            "code" => {
                let t = self.account(p.id)?.totp.context("this account has no one-time code")?;
                let (code, remaining) = logins::code(&t, crate::util::unix_now()).context("this secret is not valid")?;
                json!({ "code": code, "remaining": remaining, "period": t.period })
            }
            // The browser cannot take it off the clipboard again; the app does.
            "copy" => json!(self.copy_account(p.id, &p.field)?),
            "save" => json!(self.save_account(p.account)?),
            "remove" => json!(self.delete_account(p.id)?),
            "passkeys" => json!(self.passkeys_for_browser()?),
            "random" => json!(b64(self.key_store()?.new_keyfile_bytes(96)?)),
            _ => bail!("unknown request"),
        })
    }

    fn passkeys_for_browser(&self) -> Result<Vec<crate::passkey::Credential>> {
        let Some(e) = self.active() else { return Ok(vec![]) };
        // The board itself, without asking every USB port for its passkeys.
        if e.status(15).is_ok_and(|s| s.passkey) {
            return self.passkeys(&e.port);
        }
        let mut good: Vec<_> = self.passkey_boards().into_iter().filter(|b| b.error.is_empty()).collect();
        good.sort_by_key(|b| b.at != e.port);
        good.first().map_or(Ok(vec![]), |b| self.passkeys(&b.at))
    }

    // ---- How a browser finds this program ----

    /// Tells the browsers of this user where the app is. Safari needs none of it:
    /// the app carries the extension along for that one.
    pub(super) fn register_host(&self) {
        if let Err(e) = register() {
            say!(self, "warn", "The browser extension cannot reach this app: {e:#}");
        }
    }
}

/// What a browser reads to find this program.
fn manifest(b: Browser) -> Result<Vec<u8>> {
    let mut m = json!({ "name": HOST, "description": "espcrypt", "path": std::env::current_exe()?, "type": "stdio" });
    match b {
        Browser::Firefox => m["allowed_extensions"] = json!([FIREFOX_ID]),
        _ => m["allowed_origins"] = json!([CHROME, STORE]),
    }
    Ok(serde_json::to_vec_pretty(&m)?)
}

#[cfg(windows)]
fn register() -> Result<()> {
    use crate::registry::{Key, USER};
    const CHROMES: &[&str] = &[r"Google\Chrome", r"Microsoft\Edge", r"BraveSoftware\Brave-Browser", "Chromium"];
    for (b, end, browsers) in [(Browser::Chrome, ".json", CHROMES), (Browser::Firefox, ".firefox.json", &["Mozilla"])] {
        let file = config::dir().join(format!("{HOST}{end}"));
        std::fs::write(&file, manifest(b)?)?;
        for name in browsers {
            // Only for browsers that were ever used here.
            if Key::open(USER, &format!(r"Software\{name}")).is_some() {
                Key::create(USER, &format!(r"Software\{name}\NativeMessagingHosts\{HOST}"))?.set("", &file.to_string_lossy())?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn register() -> Result<()> {
    let home = dirs::home_dir().context("no home folder")?;
    let mac = cfg!(target_os = "macos");
    let base = home.join(if mac { "Library/Application Support" } else { ".config" });
    // Where a browser looks, and the folders that show that it was used here.
    let mut places: Vec<(Browser, PathBuf, Vec<PathBuf>)> = Vec::new();
    if mac {
        places.push((Browser::Firefox, base.join("Mozilla/NativeMessagingHosts"), vec![base.join("Firefox"), base.join("Mozilla")]));
    } else {
        // A new Firefox keeps its files with the settings of the other programs.
        for d in [home.join(".mozilla"), base.join("mozilla")] {
            places.push((Browser::Firefox, d.join("native-messaging-hosts"), vec![d]));
        }
    }
    let chromes = if mac {
        ["Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser"]
    } else {
        ["google-chrome", "chromium", "microsoft-edge", "BraveSoftware/Brave-Browser"]
    };
    for d in chromes.map(|n| base.join(n)) {
        places.push((Browser::Chrome, d.join("NativeMessagingHosts"), vec![d]));
    }
    for (b, dir, seen) in places {
        if seen.iter().any(|d| d.exists()) {
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join(format!("{HOST}.json")), manifest(b)?)?;
        }
    }
    Ok(())
}

// ---- The program that a browser starts ----

/// The extension that a browser started this program for. Chrome gives its
/// address, Firefox its own manifest and the id.
pub fn browser_origin(args: &[String]) -> Option<String> {
    if let Some(a) = args.iter().find(|a| a.starts_with("chrome-extension://")) {
        return Some(a.clone());
    }
    args.windows(2).any(|w| w[0].ends_with(".json") && w[1] == FIREFOX_ID).then(|| FIREFOX.into())
}

/// The connection of run_host with the app.
struct Line {
    to: TcpStream,
    from: BufReader<TcpStream>,
    token: String,
}

impl Line {
    /// Starts the app when it is not running.
    fn open() -> Result<Line> {
        let dial = || -> Result<Line> {
            let door: Door = serde_json::from_slice(&std::fs::read(door_file())?)?;
            let to = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, door.port).into(), secs(1))?;
            to.set_read_timeout(Some(secs(300)))?;
            to.set_write_timeout(Some(secs(300)))?;
            Ok(Line { from: BufReader::new(to.try_clone()?), to, token: door.token })
        };
        let mut last = dial();
        if last.is_err() {
            start_app();
        }
        for _ in 0..40 {
            if last.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
            last = dial();
        }
        last
    }

    fn ask(&mut self, origin: &str, body: &RawValue) -> Result<Vec<u8>> {
        let mut out = serde_json::to_vec(&json!({ "token": self.token, "origin": origin, "req": body }))?;
        out.push(b'\n');
        self.to.write_all(&out)?;
        let mut line = Vec::new();
        self.from.read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            bail!("closed");
        }
        Ok(line)
    }
}

fn start_app() {
    let Ok(exe) = std::env::current_exe() else { return };
    let text = exe.to_string_lossy();
    if let Some(i) = text.find(".app/").filter(|_| cfg!(target_os = "macos")) {
        let done = std::process::Command::new("open").args(["-g", &text[..i + 4], "--args", BACKGROUND]).status();
        if done.is_ok_and(|s| s.success()) {
            return;
        }
    }
    // Firefox ends everything that belongs to it, and not every browser lets go
    // of what this program starts.
    let mut c = std::process::Command::new(&exe);
    c.arg(BACKGROUND);
    if apart(&mut c).spawn().is_err() {
        let _ = std::process::Command::new(&exe).arg(BACKGROUND).spawn();
    }
}

fn apart(c: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(windows_sys::Win32::System::Threading::CREATE_BREAKAWAY_FROM_JOB)
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0)
    }
}

/// Passes on what the extension asks, until the browser closes it.
pub fn run_host(origin: &str) {
    let (mut stdin, mut stdout) = (std::io::stdin().lock(), std::io::stdout().lock());
    let mut line: Option<Line> = None;
    loop {
        let mut n = [0; 4];
        if stdin.read_exact(&mut n).is_err() {
            return;
        }
        let n = u32::from_le_bytes(n) as usize;
        let mut body = vec![0; n];
        if n == 0 || n > MAX || stdin.read_exact(&mut body).is_err() {
            return;
        }
        let ask: Ask = crate::util::from_json(&body).unwrap_or_default();
        let fail = |text: &str| json!({ "rid": ask.rid, "ok": false, "error": text }).to_string().into_bytes();
        let mut out = match serde_json::from_slice::<Box<RawValue>>(&body) {
            Err(_) => fail("invalid request"),
            Ok(body) => {
                // The app can have been started again since the last question. One
                // that changes nothing is asked again then.
                let again = line.is_some() && ["hello", "state", "list"].contains(&ask.op.as_str());
                let mut out = Vec::new();
                for _ in 0..1 + usize::from(again) {
                    if line.is_none() {
                        line = Line::open().ok();
                    }
                    let Some(l) = &mut line else {
                        out = fail("The espcrypt app is not running and could not be started");
                        break;
                    };
                    match l.ask(origin, &body) {
                        Ok(o) => {
                            out = o;
                            break;
                        }
                        Err(_) => (line, out) = (None, fail("The espcrypt app closed the connection")),
                    }
                }
                out
            }
        };
        if out.len() > MAX {
            out = fail("This is too much for the browser at once; use the espcrypt app");
        }
        let sent = stdout.write_all(&(out.len() as u32).to_le_bytes()).and_then(|()| stdout.write_all(&out)).and_then(|()| stdout.flush());
        if sent.is_err() {
            return;
        }
    }
}

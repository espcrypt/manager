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

/// The longest message that a browser takes from a program.
const MAX: usize = 1 << 20;
const HOST: &str = "com.espcrypt.manager";
/// Starts the app without its window.
pub const BACKGROUND: &str = "--background";

#[derive(Default)]
pub(super) struct Browsers {
    /// The one that the question on the screen is about.
    asking: String,
    /// The account that the board allowed last, and when: its code comes right
    /// after its password.
    allowed: Option<(i64, Instant)>,
    /// Which extension each browser had, the last time that it asked something.
    copies: Vec<BrowserCopy>,
}

/// The extension in a browser, as it says itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserCopy {
    pub browser: String,
    pub origin: String,
    /// Empty for one of before 0.5.2, which does not say it.
    pub version: String,
}

fn copies_file() -> PathBuf {
    config::dir().join("extensions.json")
}

/// The browsers that have the same extension, by the name that it gives.
const NAMES: [&str; 5] = ["Chrome", "Edge", "Brave", "Opera", "Chromium"];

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
    /// A board to go on with, or that is unlocked.
    board: String,
    pin: String,
    /// The website of a passkey, and what goes to the board for it.
    site: String,
    data: String,
    /// Only these passkeys, when there are any.
    ids: Vec<String>,
    /// Which extension asks, and in which browser.
    version: String,
    browser: String,
}

fn door_file() -> PathBuf {
    config::dir().join("bridge.json")
}

fn name_of(origin: &str) -> &'static str {
    match origin {
        FIREFOX => "Firefox",
        SAFARI => "Safari",
        // They have the same extension.
        _ => "Chrome, Edge or Brave",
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
            crate::util::write_file(&door_file(), &serde_json::to_vec(&door)?)?;
            Ok(l)
        };
        let l = match open() {
            Ok(l) => l,
            Err(e) => return say!(self, "warn", "Browser extension bridge could not start: {e:#}"),
        };
        self.register_host();
        self.refresh_extension();
        self.browsers.lock().copies = std::fs::read(copies_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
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

    /// The user allowed it once, and did not take that back.
    fn browser_may(&self, origin: &str) -> bool {
        self.settings.lock().browsers.iter().any(|b| b == origin)
    }

    /// The browsers that may use this app, by name.
    pub fn trusted_browsers(&self) -> Vec<&'static str> {
        let mut out: Vec<_> = self.settings.lock().browsers.iter().map(|b| name_of(b)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// One of them has to ask again.
    pub fn forget_browser(&self, name: &str) -> Result<()> {
        self.change(|s| s.browsers.retain(|b| name_of(b) != name))?;
        self.keep_copies(|all| all.retain(|c| name_of(&c.origin) != name));
        say!(self, "info", "The browser extension in {name} may no longer use this app");
        Ok(())
    }

    /// The extensions of the browsers with this name, see trusted_browsers.
    pub fn browser_copies(&self, name: &str) -> Vec<BrowserCopy> {
        self.browsers.lock().copies.iter().filter(|c| name_of(&c.origin) == name).cloned().collect()
    }

    fn keep_copies(&self, change: impl FnOnce(&mut Vec<BrowserCopy>)) {
        let mut b = self.browsers.lock();
        change(&mut b.copies);
        if let Err(e) = serde_json::to_vec(&b.copies).map_err(Into::into).and_then(|t| crate::util::write_file(&copies_file(), &t)) {
            say!(self, "warn", "Could not save which browser extensions there are: {e:#}");
        }
    }

    /// Remembers which extension a browser has.
    fn note_copy(&self, origin: &str, p: Params) {
        let all = name_of(origin);
        let browser = if NAMES.contains(&p.browser.as_str()) { p.browser } else { all.into() };
        let now = BrowserCopy { browser, origin: origin.into(), version: p.version };
        if self.browsers.lock().copies.contains(&now) {
            return;
        }
        // One without a name of its browser is an old one. This can be the same
        // browser with the new one; otherwise it soon asks again.
        self.keep_copies(|list| {
            list.retain(|c| c.browser != now.browser && c.browser != all);
            list.push(now);
        });
    }

    /// Writes the extension in the folder of this app, for a browser that got an
    /// old one from the store.
    pub fn extension_in_folder(&self) -> Result<Install> {
        let dir = config::dir().join("extension");
        crate::webext::write(Browser::Chrome, "", &dir)?;
        Ok(Install::Folder(dir.to_string_lossy().into()))
    }

    /// What the extension shows about the app and the boards, and whether there
    /// is a newer extension.
    fn browser_state(&self, origin: &str, p: Params) -> Value {
        let extension = json!({ "version": crate::webext::version(), "old": crate::webext::is_old(origin, &p.version) });
        let mut state = self.boards_state(origin);
        state["extension"] = extension;
        if self.browser_may(origin) {
            self.note_copy(origin, p);
        }
        state
    }

    fn boards_state(&self, origin: &str) -> Value {
        let asking = self.browsers.lock().asking == origin;
        if !self.browser_may(origin) {
            return json!({ "state": "approval", "app": crate::release::VERSION, "asking": asking });
        }
        let Some(e) = self.active() else {
            return json!({ "state": "offline", "app": crate::release::VERSION, "error": "No espvault is connected to the espcrypt app" });
        };
        let open = e.device.pin_verified();
        // One that is slow or busy for a while still has its passkeys.
        let st = e.device.known_status();
        let state = match () {
            _ if open => "unlocked",
            _ if st.storage_ready && !st.initialized => "setup",
            _ => "locked",
        };
        let all = self.entries();
        let others: Vec<_> = all
            .iter()
            .filter(|o| o.id != e.id)
            .map(|o| json!({ "id": o.id, "name": o.label, "via": o.way(), "open": o.device.last_status(secs(600)).is_some_and(|s| s.unlocked) }))
            .collect();
        json!({
            "state": state, "app": crate::release::VERSION, "asking": asking, "board": e.id, "name": e.label, "via": e.way(),
            "others": others, "unlocking": self.is_unlocking(&e.id),
            // What unlocks it without typing, when there is something.
            "quick": if self.quick_for(&e) { crate::quick_unlock::NAME } else { "" },
            "passkeys": st.passkey_use, "passkeyRev": st.passkey_rev, "screen": st.screen,
        })
    }

    fn quick_for(&self, e: &Entry) -> bool {
        // Looking for the file first: the other question takes a while.
        !self.settings.lock().no_quick_unlock && crate::quick_unlock::saved(&e.serial) && crate::quick_unlock::available()
    }

    /// Does all that is needed before a browser can go on: the user allows it,
    /// once, and unlocks the board.
    fn let_browser_in(&self, origin: &str) -> Result<()> {
        {
            let mut b = self.browsers.lock();
            if !b.asking.is_empty() {
                bail!("the espcrypt app is already asking");
            }
            b.asking = origin.into();
        }
        let done = self.trust_browser(origin).and_then(|()| self.open_for_browser());
        self.browsers.lock().asking.clear();
        done
    }

    fn trust_browser(&self, origin: &str) -> Result<()> {
        if self.browser_may(origin) {
            return Ok(());
        }
        self.show("");
        let name = name_of(origin);
        let text = format!("The espcrypt extension in {name} asks to use your passwords and passkeys, and to lock and unlock your espvault. It is asked once; Settings has a list to take it back. Allow it only if you just opened it yourself.");
        let tr = crate::i18n::tr;
        if self.front.ask(&tr("Allow the browser extension?"), &tr(&text), &[&tr("Allow"), &tr("Deny")]) != 0 {
            bail!("denied in the espcrypt app");
        }
        if let Some(e) = self.active() {
            self.allowed_on(&e, "extension", name)?;
        }
        self.change(|s| s.browsers.push(origin.into()))?;
        say!(self, "info", "The browser extension in {name} may use this app from now on");
        Ok(())
    }

    fn open_for_browser(&self) -> Result<()> {
        let Some(e) = self.active() else { return Ok(()) };
        if e.device.pin_verified() {
            return Ok(());
        }
        if self.quick_for(&e) {
            return self.quick_unlock(&e.id);
        }
        self.show("");
        self.emit(Event::Unlock { board: e.id.clone(), why: String::new() });
        let end = Instant::now() + secs(120);
        while !e.device.pin_verified() {
            if Instant::now() > end || !self.ctx.sleep(secs(1)) {
                bail!("the espvault was not unlocked in time");
            }
        }
        Ok(())
    }

    fn answer_browser(&self, origin: &str, ask: Ask) -> Result<Value> {
        match ask.op.as_str() {
            "hello" => return Ok(json!({ "app": "espcrypt" })),
            "state" => return Ok(self.browser_state(origin, ask.params.unwrap_or_default())),
            "approve" => return self.let_browser_in(origin).map(|()| Value::Null),
            _ => {}
        }
        if !self.browser_may(origin) {
            bail!("approve the browser extension in the espcrypt app first");
        }
        let p = ask.params.unwrap_or_default();
        // What also works while it is locked.
        match ask.op.as_str() {
            "unlock" => {
                let pin = zeroize::Zeroizing::new(p.pin);
                return self.unlock(&p.board, &pin, false).map(|()| Value::Null);
            }
            "lock" => {
                if let Some(e) = self.active() {
                    self.lock(&e.id)?;
                }
                return Ok(Value::Null);
            }
            "choose" => return self.choose(&p.board).map(|()| Value::Null),
            "show" => {
                self.show("");
                return Ok(Value::Null);
            }
            // A number, so that a page is not asked to unlock for nothing.
            "passkey-count" => {
                let all = self.passkeys_for_browser()?;
                return Ok(json!(all.iter().filter(|c| c.rp_id == p.site && (p.ids.is_empty() || p.ids.contains(&c.id))).count()));
            }
            _ => {}
        }
        if !self.active().is_some_and(|e| e.device.pin_verified()) {
            bail!("the espvault is locked");
        }
        Ok(match ask.op.as_str() {
            "list" => json!(self.accounts()?),
            "reveal" => {
                let a = self.account(p.id)?;
                self.fill_allowed(&a)?;
                say!(self, "info", "Browser extension read {:?}", a.title);
                json!(a)
            }
            "code" => {
                let a = self.account(p.id)?;
                self.fill_allowed(&a)?;
                let t = a.totp.context("this account has no one-time code")?;
                let (code, remaining) = logins::code(&t, crate::util::unix_now()).context("this secret is not valid")?;
                json!({ "code": code, "remaining": remaining, "period": t.period })
            }
            // The browser cannot take it off the clipboard again; the app does.
            "copy" => {
                self.fill_allowed(&self.account(p.id)?)?;
                json!(self.copy_account(p.id, &p.field)?)
            }
            "save" => json!(self.save_account(p.account)?),
            "remove" => json!(self.delete_account(p.id)?),
            "passkeys" => json!(self.passkeys_for_browser()?),
            "passkey" => {
                let e = self.chosen_board()?;
                let out = e.device.use_passkey(&p.data)?;
                say!(self, "info", "Browser extension used the passkeys for {:?}", p.site);
                json!({ "data": out })
            }
            "random" => json!(b64(self.key_store()?.new_keyfile_bytes(96)?)),
            _ => bail!("unknown request"),
        })
    }

    /// A board with a screen asks before a password goes to the browser.
    fn fill_allowed(&self, a: &Account) -> Result<()> {
        if self.browsers.lock().allowed.is_some_and(|(id, at)| id == a.id && at.elapsed() < secs(60)) {
            return Ok(());
        }
        let e = self.chosen_board()?;
        self.allowed_on(&e, "fill", &a.title)?;
        self.browsers.lock().allowed = Some((a.id, Instant::now()));
        Ok(())
    }

    fn passkeys_for_browser(&self) -> Result<Vec<crate::passkey::Credential>> {
        let Some(e) = self.active() else { return Ok(vec![]) };
        // The board itself, without asking every USB port for its passkeys.
        if e.device.known_status().passkey {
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

/// Windows lets a window come to the front only for a program that the user just
/// used, such as this browser. It passes that on to the app.
fn let_app_show() {
    #[cfg(windows)]
    // SAFETY: a plain call.
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
        AllowSetForegroundWindow(ASFW_ANY);
    }
}

/// What the browser asked, and the text of it as it goes to the app.
struct Asked {
    ask: Ask,
    body: Vec<u8>,
}

/// These say only how it is, and never wait for the board.
fn is_quick(op: &str) -> bool {
    ["hello", "state"].contains(&op)
}

/// Whether this is an extension of before 0.5.2 out of the store. The browser has
/// a newer one ready but waits until this one stops, which it does not do for as
/// long as it has a connection. From 0.5.2 on it starts again by itself.
fn holds_on(origin: &str, ask: &Ask) -> bool {
    origin == STORE && ask.op == "state" && ask.params.as_ref().is_none_or(|p| p.version.is_empty())
}

/// How many questions are not answered yet, and when the last one came.
type Work = Arc<Mutex<(usize, Instant)>>;

/// Ends the connection of an old extension when nothing was asked for a while.
/// The extension makes a new one with its next question, and without one the
/// browser stops it and puts the new version in its place.
fn let_go(work: Work) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(secs(5));
            // Kept until the end, so that no question comes in between.
            let now = work.lock();
            if now.0 == 0 && now.1.elapsed() > secs(20) {
                std::process::exit(0);
            }
        }
    });
}

/// Passes on what the extension asks, until the browser closes it. How it is
/// has a line of its own to the app: a board that takes long over something, or
/// is gone in the middle of it, does not keep the panel waiting.
pub fn run_host(origin: &str) {
    let work: Work = Arc::new(Mutex::new((0, Instant::now())));
    let mut letting_go = false;
    let lane = || {
        let (tx, rx) = std::sync::mpsc::channel::<Asked>();
        let (origin, work) = (origin.to_string(), work.clone());
        std::thread::spawn(move || {
            let mut line = None;
            for q in rx {
                if !give(&pass_on(&mut line, &origin, &q)) {
                    std::process::exit(0);
                }
                work.lock().0 -= 1;
            }
        });
        tx
    };
    let (quick, rest) = (lane(), lane());
    let mut stdin = std::io::stdin().lock();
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
        if ["approve", "show"].contains(&ask.op.as_str()) {
            let_app_show();
        }
        if !letting_go && holds_on(origin, &ask) {
            letting_go = true;
            let_go(work.clone());
        }
        {
            let mut now = work.lock();
            *now = (now.0 + 1, Instant::now());
        }
        let lane = if is_quick(&ask.op) { &quick } else { &rest };
        if lane.send(Asked { ask, body }).is_err() {
            return;
        }
    }
}

/// Gives the browser an answer. False when it is gone.
fn give(out: &[u8]) -> bool {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&(out.len() as u32).to_le_bytes()).and_then(|()| stdout.write_all(out)).and_then(|()| stdout.flush()).is_ok()
}

fn pass_on(line: &mut Option<Line>, origin: &str, q: &Asked) -> Vec<u8> {
    let fail = |text: &str| json!({ "rid": q.ask.rid, "ok": false, "error": text }).to_string().into_bytes();
    let Ok(body) = serde_json::from_slice::<Box<RawValue>>(&q.body) else { return fail("invalid request") };
    // The app can have been started again since the last question. One that
    // changes nothing is asked again then.
    let again = line.is_some() && (is_quick(&q.ask.op) || q.ask.op == "list");
    for _ in 0..1 + usize::from(again) {
        if line.is_none() {
            *line = Line::open().ok();
        }
        let Some(l) = line else { return fail("The espcrypt app is not running and could not be started") };
        match l.ask(origin, &body) {
            Ok(out) if out.len() > MAX => return fail("This is too much for the browser at once; use the espcrypt app"),
            Ok(out) => return out,
            Err(_) => *line = None,
        }
    }
    fail("The espcrypt app closed the connection")
}

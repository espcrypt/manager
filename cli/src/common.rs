//! What every command uses: the boards, flags, questions and output. The pages
//! of the terminal use it too.

use anyhow::{Result, anyhow, bail};
use espcrypt_core::app::touch_board_known;
use espcrypt_core::board::{Device, Status, supported_chip};
use espcrypt_core::proc::Ctx;
use espcrypt_core::{esp, quick_unlock, time, util};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Prints a line; a reader that went away (| head) is no reason to stop.
macro_rules! out {
    ($($x:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stdout(), $($x)*); }};
}
macro_rules! say {
    ($($x:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stderr(), $($x)*); }};
}
/// Asks something, so the line stays open.
macro_rules! ask {
    ($($x:tt)*) => {{ use std::io::Write; let mut e = std::io::stderr(); let _ = write!(e, $($x)*); let _ = e.flush(); }};
}
pub(crate) use {ask, out, say};

// ---- Boards ----

pub struct Board {
    pub port: String,
    pub dev: Arc<Device>,
    st: Mutex<Status>,
}

/// The boards a command can use.
pub type Boards = [Arc<Board>];

impl Board {
    pub fn new(port: impl Into<String>, dev: Arc<Device>, st: Status) -> Arc<Board> {
        Arc::new(Board { port: port.into(), dev, st: Mutex::new(st) })
    }

    /// As it was last read.
    pub fn st(&self) -> Status {
        self.st.lock().clone()
    }

    pub fn change(&self, f: impl FnOnce(&mut Status)) {
        f(&mut self.st.lock());
    }

    pub fn id(&self) -> String {
        self.st.lock().device_id.clone()
    }

    pub fn label(&self) -> String {
        label(&self.st.lock())
    }

    pub fn unlocked(&self) -> bool {
        self.st.lock().unlocked
    }

    /// Whether it is used over the air.
    pub fn remote(&self) -> bool {
        self.dev.link.is_some()
    }
}

pub fn label(st: &Status) -> String {
    format!("{} · {}", st.chip, st.device_id)
}

/// Set by --host, --board and --yes: the board to use over Wi-Fi (an IPv4
/// address, its mDNS name or its ID), which board a command is about, and
/// erase or replace without asking.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub host: String,
    pub board: String,
    pub yes: bool,
}

static SELECTION: Mutex<Selection> = Mutex::new(Selection { host: String::new(), board: String::new(), yes: false });
/// Boards were on USB, but the app holds their ports.
static USB_BUSY: AtomicBool = AtomicBool::new(false);
/// The boards reached over the air, closed when the command ends.
static EXTRA: Mutex<Vec<Arc<Board>>> = Mutex::new(Vec::new());

pub fn selection() -> Selection {
    SELECTION.lock().clone()
}

pub fn select(s: Selection) {
    *SELECTION.lock() = s;
}

pub fn usb_busy() -> bool {
    USB_BUSY.load(SeqCst)
}

pub fn keep_extra(b: &Arc<Board>) {
    EXTRA.lock().push(b.clone());
}

pub fn close_extra() {
    let all = std::mem::take(&mut *EXTRA.lock());
    all.iter().for_each(|b| b.dev.close());
}

pub fn boards() -> Result<Vec<Arc<Board>>> {
    let (mut out, mut busy) = (Vec::new(), false);
    // Other things have the USB chip of a board with a touch screen too: only
    // when such a board was here before, or when somebody names the port.
    let (known, named) = (touch_board_known(), selection().board);
    let may = |p: &esp::PortInfo| p.usb_jtag || p.vault || p.bridge && (known || p.name.eq_ignore_ascii_case(&named));
    for p in esp::list_ports()?.into_iter().filter(may) {
        let dev = Device::usb(&p.name);
        match dev.status() {
            Ok(st) if supported_chip(&st.chip) && !st.recovery => out.push(Board::new(p.name, dev, st)),
            r => {
                dev.close();
                busy |= r.is_err_and(|e| format!("{e:#}").contains("in use"));
            }
        }
    }
    USB_BUSY.store(out.is_empty() && busy, SeqCst);
    out.sort_by_key(|b| b.id());
    Ok(out)
}

pub fn close_all(bs: &Boards) {
    bs.iter().for_each(|b| b.dev.close());
    close_extra();
}

pub fn pick_from(bs: &Boards, sel: &str) -> Result<Arc<Board>> {
    if bs.is_empty() {
        bail!("no espvault on USB");
    }
    if sel.is_empty() {
        if bs.len() > 1 {
            bail!("{} boards connected: name one ({})", bs.len(), serials(bs));
        }
        return Ok(bs[0].clone());
    }
    let sel = sel.to_uppercase();
    let is = |b: &&Arc<Board>| b.id().to_uppercase().ends_with(&sel) || b.port.eq_ignore_ascii_case(&sel);
    bs.iter().find(is).cloned().ok_or_else(|| anyhow!("no board {sel:?} (connected: {})", serials(bs)))
}

/// The end of an ID, enough to tell boards apart.
pub fn short(id: &str) -> &str {
    id.get(id.len().saturating_sub(6)..).unwrap_or(id)
}

pub fn serials(bs: &Boards) -> String {
    bs.iter().map(|b| short(&b.id()).to_string()).collect::<Vec<_>>().join(", ")
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

pub fn passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    secret_or(prompt, "ESPCRYPT_PASSPHRASE")
}

/// Asks for the passphrase of a board and unlocks it with that. One from the
/// environment can be for more boards, so it never counts as the wipe code.
pub fn unlock_asked(b: &Board) -> Result<(Zeroizing<String>, Duration)> {
    let typed = env("ESPCRYPT_PASSPHRASE").is_empty();
    let pin = passphrase(&format!("Passphrase for {}: ", b.label()))?;
    let start = Instant::now();
    if typed { b.dev.unlock_typed(&pin)? } else { b.dev.unlock(&pin)? }
    Ok((pin, start.elapsed()))
}

pub fn wrong_passphrase(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("incorrect passphrase")
}

/// The passphrase of this board is kept behind Touch ID or Windows Hello, by
/// the app or by the command line.
pub fn quick_saved(id: &str) -> bool {
    !quick_unlock::NAME.is_empty() && !crate::settings::on("noQuickUnlock") && quick_unlock::saved(id)
}

/// Unlocks a board with the passphrase kept behind Touch ID or Windows Hello
/// and gives it.
pub fn quick_open(b: &Board) -> Result<Zeroizing<String>> {
    let pin = quick_unlock::open(&b.id(), "unlock your espvault")?;
    if let Err(e) = b.dev.unlock(&pin) {
        if wrong_passphrase(&e) {
            quick_unlock::forget(&b.id());
            bail!("the passphrase of this espvault has changed; type it once");
        }
        return Err(e);
    }
    b.change(|s| s.unlocked = true);
    Ok(pin)
}

pub fn ensure_unlocked(b: &Board) -> Result<()> {
    let st = b.st();
    if st.unlocked {
        return Ok(());
    }
    if !st.initialized {
        bail!("this board has no passphrase yet: run `espcrypt setup`");
    }
    if env("ESPCRYPT_PASSPHRASE").is_empty() && interactive() && quick_saved(&st.device_id) {
        match quick_open(b) {
            Ok(_) => {
                say!("Unlocked with {}", quick_unlock::NAME);
                return Ok(());
            }
            Err(e) if e.is::<quick_unlock::Cancelled>() => {}
            Err(e) => say!("{}: {e:#}", quick_unlock::NAME),
        }
    }
    let (_, took) = unlock_asked(b)?;
    say!("Unlocked in {:.1} s", took.as_secs_f64());
    b.change(|s| s.unlocked = true);
    Ok(())
}

// ---- Flags ----

#[derive(Clone, Debug, Default)]
pub struct Flags {
    pub args: Vec<String>,
    val: HashMap<String, String>,
}

impl Flags {
    pub fn has(&self, name: &str) -> bool {
        self.val.contains_key(name)
    }

    /// The value of a flag, or nothing.
    pub fn val(&self, name: &str) -> &str {
        self.val.get(name).map_or("", String::as_str)
    }

    pub fn get<'a>(&'a self, name: &str, other: &'a str) -> &'a str {
        or(self.val(name), other)
    }

    /// A whole-number flag, or other when it is not set.
    pub fn number(&self, name: &str, other: i64) -> Result<i64> {
        match self.val.get(name) {
            None => Ok(other),
            Some(v) => v.parse().map_err(|_| anyhow!("--{name} needs a whole number")),
        }
    }

    /// Whether there is no flag at all.
    pub fn is_empty(&self) -> bool {
        self.val.is_empty()
    }

    pub fn arg(&self, i: usize) -> &str {
        arg(&self.args, i)
    }
}

pub fn or<'a>(s: &'a str, other: &'a str) -> &'a str {
    if s.is_empty() { other } else { s }
}

/// The same but for capitals.
pub fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

pub fn arg(a: &[String], i: usize) -> &str {
    a.get(i).map_or("", String::as_str)
}

/// The arguments from i on.
pub fn rest(a: &[String], i: usize) -> &[String] {
    a.get(i..).unwrap_or_default()
}

/// Splits arguments from flags. values take a value (--size 1GB or
/// --size=1GB), switches do not; anything else that looks like a flag is
/// refused.
pub fn parse_flags(a: &[String], values: &str, switches: &str) -> Result<Flags> {
    let is_in = |list: &str, name: &str| list.split_whitespace().any(|v| v == name);
    let mut f = Flags::default();
    let mut all = a.iter();
    while let Some(x) = all.next() {
        let Some(flag) = x.strip_prefix("--").filter(|f| !f.is_empty()) else {
            f.args.push(x.clone());
            continue;
        };
        let (name, given) = flag.split_once('=').map_or((flag, None), |(n, v)| (n, Some(v)));
        let value = match given {
            _ if is_in(values, name) => match given {
                Some(v) => v.to_string(),
                None => all.next().ok_or_else(|| anyhow!("--{name} needs a value"))?.clone(),
            },
            None if is_in(switches, name) => "yes".into(),
            _ => bail!("unknown flag --{name} (espcrypt help)"),
        };
        f.val.insert(name.into(), value);
    }
    Ok(f)
}

/// Removes the flags every command has from the arguments: --host/-H
/// (ESPCRYPT_HOST works too), --board/-b and --yes/-y.
pub fn take_flags(args: &[String]) -> Vec<String> {
    let mut sel = selection();
    sel.host = env("ESPCRYPT_HOST");
    let mut out = Vec::new();
    let mut all = args.iter();
    while let Some(a) = all.next() {
        match a.as_str() {
            "--host" | "-H" => sel.host = all.next().cloned().unwrap_or(sel.host),
            "--board" | "-b" => sel.board = all.next().cloned().unwrap_or(sel.board),
            "--yes" | "-y" => sel.yes = true,
            x => match (x.strip_prefix("--host="), x.strip_prefix("--board=")) {
                (Some(h), _) => sel.host = h.into(),
                (_, Some(b)) => sel.board = b.into(),
                _ => out.push(a.clone()),
            },
        }
    }
    select(sel);
    out
}

pub fn on_off(s: &str) -> Result<bool> {
    match s.to_lowercase().as_str() {
        "on" | "yes" | "true" | "1" => Ok(true),
        "off" | "no" | "false" | "0" => Ok(false),
        _ => bail!("say on or off, not {s:?}"),
    }
}

pub fn on_word(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// How long ago something was.
pub fn ago(at: i64) -> String {
    if at <= 0 {
        return "-".into();
    }
    let min = (util::unix_now() - at).max(0) / 60;
    match min {
        0 => "just now".into(),
        ..60 => format!("{min} min ago"),
        ..2880 => format!("{} h ago", min / 60),
        ..86400 => format!("{} days ago", min / 1440),
        _ => time::date(at),
    }
}

pub fn yes_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

// ---- Questions ----

pub fn interactive() -> bool {
    std::io::stdin().is_terminal()
}

pub fn read_line() -> Result<String> {
    let mut s = String::new();
    match std::io::stdin().read_line(&mut s) {
        Ok(n) if n > 0 => Ok(s.trim_end_matches(['\r', '\n']).to_string()),
        _ => bail!("no answer"),
    }
}

/// Asks for something that must not show on the screen. Without a terminal it
/// is the next line of the input, so it can be piped in.
pub fn secret(prompt: &str) -> Result<Zeroizing<String>> {
    if !interactive() {
        return read_line().map(Zeroizing::new);
    }
    ask!("{prompt}");
    Ok(Zeroizing::new(rpassword::read_password()?))
}

/// As secret, unless it is in an environment variable.
pub fn secret_or(prompt: &str, name: &str) -> Result<Zeroizing<String>> {
    match env(name) {
        s if s.is_empty() => secret(prompt),
        s => Ok(Zeroizing::new(s)),
    }
}

/// Asks twice, unless the value is in the environment (name) or piped in.
pub fn new_secret(prompt: &str, name: &str) -> Result<Zeroizing<String>> {
    let have = if name.is_empty() { String::new() } else { env(name) };
    if !have.is_empty() {
        return Ok(Zeroizing::new(have));
    }
    let s = secret(prompt)?;
    if interactive() && *secret("Again: ")? != *s {
        bail!("the two are not the same");
    }
    Ok(s)
}

/// A yes to a question that ends with [y/N].
pub fn yes(question: &str) -> bool {
    ask!("{question}");
    read_line().is_ok_and(|s| ["y", "yes"].contains(&s.trim().to_lowercase().as_str()))
}

/// Lets an erase, an export or a replace go on. On a board whose firmware has
/// it, BOOT is pressed and then held for 2 seconds on the board itself;
/// otherwise (or without a board) it asks yes or no. --yes skips the question,
/// never the board.
pub fn sure_on(b: Option<&Board>, message: &str) -> Result<()> {
    if let Some(b) = b.filter(|b| b.st().danger_confirm) {
        let how = if b.st().screen { "answer on the screen of the board" } else { "press BOOT on the board, then hold BOOT for 2 seconds" };
        say!("{message}\nTo go on: {how} (30 seconds; Ctrl+C stops)…");
        return b.dev.danger_confirm().map_err(|e| anyhow!("stopped; nothing was changed ({e:#})"));
    }
    if selection().yes {
        return Ok(());
    }
    if !interactive() {
        bail!("{message} Add --yes to go on");
    }
    if !yes(&format!("{message}\nGo on? [y/N] ")) {
        bail!("stopped; nothing was changed");
    }
    Ok(())
}

// ---- Output ----

/// Prints rows under a header, with tabs between the columns.
pub fn table(header: &str, rows: &[String]) {
    let rows: Vec<Vec<&str>> = std::iter::once(header).chain(rows.iter().map(String::as_str)).map(|r| r.split('\t').collect()).collect();
    let mut wide = Vec::new();
    for r in &rows {
        for (i, c) in r[..r.len() - 1].iter().enumerate() {
            if wide.len() == i {
                wide.push(0);
            }
            wide[i] = c.chars().count().max(wide[i]);
        }
    }
    for r in &rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            line += c;
            if i + 1 < r.len() {
                line.extend(std::iter::repeat_n(' ', wide[i] + 2 - c.chars().count()));
            }
        }
        out!("{line}");
    }
}

/// Finds one item by its name, its number or the start of its name.
pub fn find_named<T: Clone>(list: &[T], name: &str, what: &str, label: impl Fn(&T) -> String, id: impl Fn(&T) -> i64) -> Result<T> {
    if name.trim().is_empty() {
        bail!("name the {what}");
    }
    let low = name.to_lowercase();
    let mut fits: Vec<&T> = list.iter().filter(|x| label(x).to_lowercase() == low).collect();
    if fits.is_empty() {
        if let Some(x) = list.iter().find(|x| id(x).to_string() == name) {
            return Ok(x.clone());
        }
        fits = list.iter().filter(|x| label(x).to_lowercase().starts_with(&low)).collect();
    }
    match fits[..] {
        [x] => Ok(x.clone()),
        [] => bail!("no {what} {name:?}"),
        _ => bail!("{name:?} fits {} {what}s: use the number", fits.len()),
    }
}

static LAST: Mutex<Last> = Mutex::new(Last { text: String::new(), pct: 0, open: false });

struct Last {
    text: String,
    pct: i64,
    open: bool,
}

/// Shows how far a long task is.
pub fn report(text: &str, done: i64, total: i64) {
    let mut last = LAST.lock();
    let pct = if total > 0 { done * 100 / total } else { 0 };
    if text == last.text && pct == last.pct {
        return;
    }
    let mut e = std::io::stderr();
    let tty = e.is_terminal();
    if text != last.text {
        end_line(&mut last);
        if !tty || total <= 0 {
            let _ = writeln!(e, "{text}");
        }
    }
    if tty && total > 0 {
        let _ = write!(e, "\r{text} {pct:3}%");
        let _ = e.flush();
        last.open = true;
    }
    (last.text, last.pct) = (text.into(), pct);
}

fn end_line(last: &mut Last) {
    if std::mem::take(&mut last.open) {
        say!("");
    }
}

/// Ends the line of the last report, so something else can be printed.
pub fn end_report() {
    end_line(&mut LAST.lock());
}

// ---- Ctrl+C ----

static STOPS: Mutex<Vec<Ctx>> = Mutex::new(Vec::new());

/// Ctrl+C ends ctx instead of the program, for as long as this is there.
pub struct Stop {
    pub ctx: Ctx,
}

pub fn on_interrupt() -> Stop {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = ctrlc::set_handler(|| {
            let last = STOPS.lock().last().cloned();
            match last {
                Some(c) => c.cancel(),
                None => std::process::exit(130),
            }
        });
    });
    let ctx = Ctx::new();
    STOPS.lock().push(ctx.clone());
    Stop { ctx }
}

impl Drop for Stop {
    fn drop(&mut self) {
        STOPS.lock().pop();
    }
}

/// For a second Ctrl+C.
pub fn next_interrupt() -> Ctx {
    let ctx = Ctx::new();
    if let Some(last) = STOPS.lock().last_mut() {
        *last = ctx.clone();
    }
    ctx
}

// ---- Clipboard, files and programs ----

pub fn copy_text(s: &str) -> Result<()> {
    #[cfg(windows)]
    arboard::Clipboard::new()?.set_text(s)?;
    #[cfg(not(windows))]
    {
        let mut c = clipboard(true).stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        c.stdin.take().ok_or_else(|| anyhow!("no input"))?.write_all(s.as_bytes())?;
        if !c.wait()?.success() {
            bail!("the clipboard program failed");
        }
    }
    Ok(())
}

pub fn read_text() -> Result<String> {
    #[cfg(windows)]
    let s = arboard::Clipboard::new()?.get_text()?;
    #[cfg(not(windows))]
    let s = String::from_utf8_lossy(&clipboard(false).output()?.stdout).into_owned();
    Ok(s.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(windows))]
fn clipboard(write: bool) -> Command {
    if cfg!(target_os = "macos") {
        return Command::new(if write { "pbcopy" } else { "pbpaste" });
    }
    let wayland = espcrypt_core::proc::find("wl-copy").is_some() && !env("WAYLAND_DISPLAY").is_empty();
    let (name, args): (_, &[&str]) = match (wayland, write) {
        (true, true) => ("wl-copy", &[]),
        (true, false) => ("wl-paste", &["-n"]),
        (false, true) => ("xclip", &["-selection", "clipboard"]),
        (false, false) => ("xclip", &["-selection", "clipboard", "-o"]),
    };
    let mut c = Command::new(name);
    c.args(args);
    c
}

/// Puts a secret on the clipboard and takes it off again after 30 seconds, like
/// the app.
pub fn copy_out(value: &str, what: &str) -> Result<()> {
    copy_text(value).map_err(|e| e.context("could not copy"))?;
    say!("{what} copied; it is cleared from the clipboard in 30 s");
    std::thread::sleep(Duration::from_secs(30));
    if read_text().is_ok_and(|now| now == value) {
        copy_text("")?;
    }
    Ok(())
}

fn start(c: &mut Command) {
    let _ = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

/// Opens a file or folder in its own program.
pub fn open_path(p: &str) {
    if p.is_empty() {
        return;
    }
    if cfg!(target_os = "macos") {
        start(Command::new("open").arg(p));
    } else if cfg!(windows) {
        // X: alone is the folder it was last in.
        let drive = p.len() <= 3 && p.is_char_boundary(1);
        start(util::hidden("explorer.exe").arg(if drive { format!("{}:\\", &p[..1]) } else { p.into() }));
    } else if !env("DISPLAY").is_empty() || !env("WAYLAND_DISPLAY").is_empty() {
        start(Command::new("xdg-open").arg(p));
    }
}

/// What a user typed or dragged into the terminal, as a path.
pub fn typed_path(p: &str) -> String {
    let p = p.trim().trim_matches(['"', '\'']);
    let p = if cfg!(windows) { p.to_string() } else { p.replace("\\ ", " ") };
    match (p.strip_prefix('~'), std::env::home_dir()) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            home.join(rest.trim_start_matches(['/', '\\'])).to_string_lossy().into_owned()
        }
        _ => p,
    }
}

/// The whole path of something that was typed.
pub fn whole_path(p: &str) -> String {
    let p = typed_path(p);
    std::path::absolute(&p).map_or(p, |a| a.to_string_lossy().into_owned())
}

pub fn read_file(p: &str) -> Result<Vec<u8>> {
    let p = typed_path(p);
    std::fs::read(&p).map_err(|e| anyhow!("{p}: {e}"))
}

/// Writes a file that only this user can read.
pub fn write_private(path: &str, data: &[u8]) -> Result<()> {
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let done = open.open(path).and_then(|mut f| f.write_all(data));
    done.map_err(|e| anyhow!("{path}: {e}"))
}

/// Splits "codes add GitHub" into "add" and the rest. The first word is only
/// taken when it is one of names; otherwise it is a board.
pub fn sub<'a, 'n>(a: &'a [String], names: &'n str) -> (&'n str, &'a [String]) {
    let first = arg(a, 0);
    match names.split_whitespace().find(|n| n.eq_ignore_ascii_case(first)) {
        Some(n) => (n, &a[1..]),
        None => ("", a),
    }
}

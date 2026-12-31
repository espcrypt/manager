//! Loose files that are encrypted without a vault.

use crate::common::*;
use crate::wireless::{all_boards, unlocked_board};
use anyhow::{Result, bail};
use espcrypt_core::proc::Ctx;
use espcrypt_core::sealed::{self, Bad, Desk, Key, OpenFile, State, Watcher};
use espcrypt_core::util::{base, process_alive, unix_now};
use espcrypt_core::{config, time, vault};
use std::io::IsTerminal;
use std::path::Path;
use std::sync::Arc;

/// How far one file is, on a line that goes away again.
fn bar(text: String) -> impl FnMut(u64, u64) {
    let shown = interactive() && std::io::stderr().is_terminal();
    move |done, total| {
        if shown && total > 0 {
            ask!("\r{text} {:3}%", done * 100 / total);
        }
    }
}

fn clear_bar() {
    if interactive() && std::io::stderr().is_terminal() {
        ask!("\r\x1b[K");
    }
}

pub fn encrypt(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "board", "remove pause")?;
    if f.args.is_empty() {
        bail!("usage: espcrypt encrypt <file or folder>... [--remove]");
    }
    let b = unlocked_board(bs, f.val("board"))?;
    let k = sealed::key_to_encrypt(&vault::store(&b.dev))?;
    let stop = on_interrupt();
    let mut failed = None;
    for name in &f.args {
        let path = typed_path(name);
        let done = sealed::encrypt(&stop.ctx, &k, Path::new(&path), Some(&mut bar(format!("Encrypting {}", base(&path)))));
        clear_bar();
        match done {
            Err(e) => {
                say!("{name}: {e:#}");
                failed = Some("not everything was encrypted");
            }
            Ok(s) => {
                out!("{}", s.path.display());
                if f.has("remove")
                    && let Err(e) = s.remove_source()
                {
                    say!("{name} is still there: {e:#}");
                    failed = Some("not every original was deleted");
                }
            }
        }
    }
    failed.map_or(Ok(()), |why| bail!(why))
}

/// Finds the board that a file needs, and unlocks it when needed.
fn key_for(path: &str, bs: &Boards) -> Result<Key> {
    let path = Path::new(path);
    let sent = sealed::sent_to(path)?.is_some();
    let all = all_boards(bs);
    if all.is_empty() {
        bail!("connect your espvault first");
    }
    // Boards that are unlocked first, so that no passphrase is asked for
    // nothing.
    let (open, locked): (Vec<_>, Vec<_>) = all.iter().partition(|b| b.unlocked());
    let mut last = Bad::Other.into();
    for b in open.into_iter().chain(locked) {
        let key = ensure_unlocked(b).and_then(|()| {
            if sent {
                return sealed::received_key(&b.dev, path);
            }
            let mut keys = sealed::keys(&vault::store(&b.dev))?;
            let id = sealed::key_for(path, &keys)?.id.clone();
            let at = keys.iter().position(|k| k.id == id).unwrap_or(0);
            Ok(keys.swap_remove(at))
        });
        match key {
            Ok(k) => return Ok(k),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub fn decrypt(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "to", "remove pause")?;
    if f.args.is_empty() {
        bail!("usage: espcrypt decrypt <file{}>... [--to <folder>] [--remove]", sealed::EXT);
    }
    let stop = on_interrupt();
    let mut failed = false;
    for name in &f.args {
        let path = whole_path(name);
        let file = Path::new(&path);
        let to = if f.has("to") { whole_path(f.val("to")) } else { String::new() };
        let dir = if to.is_empty() { file.parent().unwrap_or(Path::new("")) } else { Path::new(&to) };
        let one = || -> Result<()> {
            let k = key_for(&path, bs)?;
            if !to.is_empty() {
                std::fs::create_dir_all(dir)?;
            }
            let done = sealed::decrypt(&stop.ctx, &k, file, dir, Some(&mut bar(format!("Decrypting {}", base(&path)))));
            clear_bar();
            out!("{}", done?.display());
            if f.has("remove") {
                std::fs::remove_file(file)?;
            }
            Ok(())
        };
        if let Err(e) = one() {
            say!("{name}: {e:#}");
            failed = true;
        }
    }
    if failed {
        bail!("not everything was decrypted");
    }
    Ok(())
}

struct Tell;

impl Watcher for Tell {
    fn changed(&self, f: &OpenFile) {
        if !f.message.is_empty() {
            say!("{}", f.message);
        } else if f.state == State::Saved {
            say!("{} saved, encrypted", &time::second(unix_now())[11..]);
        }
    }

    fn log(&self, _: &str, _: String) {}

    fn running(&self, pid: u32) -> bool {
        process_alive(pid)
    }
}

/// Opens an encrypted file in its own program until Enter. Every change is
/// saved encrypted meanwhile.
pub fn open(path: &str, bs: &Boards) -> Result<()> {
    let k = key_for(path, bs)?;
    let about = sealed::about(&k, Path::new(path))?;
    if about.folder {
        bail!("this is a folder: espcrypt decrypt {}", base(path));
    }
    if !interactive() {
        bail!("opening a file needs a terminal; use espcrypt decrypt");
    }
    let desk = Desk::new(config::dir().join("open-files"), Arc::new(Tell));
    let mut keys = Vec::new();
    for b in bs.iter().filter(|b| b.dev.pin_verified()) {
        keys.extend(sealed::keys(&vault::store(&b.dev)).unwrap_or_default());
    }
    desk.recover(&keys);
    let stop = on_interrupt();
    let o = desk.open(&Ctx::new(), &k, Path::new(path), Some(&mut bar(format!("Opening {}", base(path)))));
    clear_bar();
    let o = o?;
    open_path(&o.local.to_string_lossy());
    out!("{} is open: {}", o.name, o.local.display());
    say!("Every change is saved encrypted. Press Enter when you are done; then the readable copy is removed.");
    let mut now = stop.ctx.clone();
    loop {
        wait_enter(&now);
        let Err(e) = desk.close(&o.id) else { break };
        let text = format!("{e:#}");
        let first = text.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
        say!("{first}{}. Press Enter to try again.", text.chars().skip(1).collect::<String>());
        now = next_interrupt();
    }
    out!("Closed");
    Ok(())
}

/// Waits for Enter or for Ctrl+C.
pub fn wait_enter(stop: &Ctx) {
    let entered = Ctx::new();
    let tell = entered.clone();
    std::thread::spawn(move || {
        let _ = read_line();
        tell.cancel();
    });
    while !stop.done() && entered.sleep(std::time::Duration::from_millis(100)) {}
}

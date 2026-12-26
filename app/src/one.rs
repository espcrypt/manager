//! There is one espcrypt at a time. Another start gives its arguments to the
//! one that runs, and ends.

use espcrypt_core::{config, util};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;
use subtle::ConstantTimeEq;

#[derive(Serialize, Deserialize)]
struct Door {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct Letter {
    token: String,
    args: Vec<String>,
}

pub enum Start {
    First(First),
    /// The one that runs does the rest.
    Told,
}

/// Holds the place for as long as the program runs.
pub struct First {
    _lock: Option<File>,
    door: Option<(TcpListener, String)>,
}

fn door_file() -> PathBuf {
    config::dir().join("app.json")
}

pub fn first(args: &[String]) -> Start {
    let _ = std::fs::create_dir_all(config::dir());
    let file = File::options().create(true).truncate(false).write(true).open(config::dir().join("app.lock"));
    // Without a place for files there is nothing to look at; better two than none.
    let Ok(lock) = file else { return Start::First(First { _lock: None, door: None }) };
    // The other one may be on its way out, or not listen yet.
    for _ in 0..100 {
        match lock.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {
                if tell(args).is_some() {
                    return Start::Told;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => return Start::First(First { _lock: Some(lock), door: open() }),
        }
    }
    Start::Told
}

fn open() -> Option<(TcpListener, String)> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    let token = hex::encode(util::random::<24>());
    let door = Door { port: l.local_addr().ok()?.port(), token: token.clone() };
    util::write_file(&door_file(), &serde_json::to_vec(&door).ok()?).ok()?;
    Some((l, token))
}

fn tell(args: &[String]) -> Option<()> {
    let door: Door = serde_json::from_slice(&std::fs::read(door_file()).ok()?).ok()?;
    let mut c = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, door.port).into(), Duration::from_secs(1)).ok()?;
    c.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    #[cfg(windows)]
    crate::win::let_others_show();
    // Files are named from the folder in which this one was started.
    let args = args.iter().map(|a| match std::path::absolute(a) {
        Ok(p) if !a.starts_with('-') && p.exists() => p.to_string_lossy().into_owned(),
        _ => a.clone(),
    });
    let mut line = serde_json::to_vec(&Letter { token: door.token, args: args.collect() }).ok()?;
    line.push(b'\n');
    c.write_all(&line).ok()?;
    let mut got = [0];
    c.read_exact(&mut got).ok()
}

impl First {
    pub fn listen(&self, told: impl Fn(Vec<String>) + Send + 'static) {
        let Some((l, token)) = &self.door else { return };
        let (Ok(l), token) = (l.try_clone(), token.clone()) else { return };
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let mut line = Vec::new();
                if BufReader::new((&c).take(1 << 20)).read_until(b'\n', &mut line).is_err() {
                    continue;
                }
                let Ok(letter) = serde_json::from_slice::<Letter>(&line) else { continue };
                if bool::from(letter.token.as_bytes().ct_eq(token.as_bytes())) {
                    let _ = c.write_all(b"1");
                    told(letter.args);
                }
            }
        });
    }
}

impl Drop for First {
    fn drop(&mut self) {
        if self.door.is_some() {
            let _ = std::fs::remove_file(door_file());
        }
    }
}

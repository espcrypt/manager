//! The agent that ssh and git ask for the keys on an espvault.

use crate::keys::{PublicKey, Signer, SshReader, SshWriter};
use crate::pipe;
use anyhow::{Result, anyhow};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
pub const CONFIG_PATH: &str = "//./pipe/espcrypt-ssh-agent";
#[cfg(unix)]
pub const CONFIG_PATH: &str = "~/.ssh/espcrypt-agent.sock";

#[cfg(windows)]
pub fn socket_path() -> String {
    r"\\.\pipe\espcrypt-ssh-agent".into()
}

#[cfg(unix)]
pub fn socket_path() -> String {
    dirs::home_dir().unwrap_or_default().join(".ssh/espcrypt-agent.sock").to_string_lossy().into_owned()
}

pub struct Key {
    pub comment: String,
    pub signer: Arc<dyn Signer>,
}

/// What the agent serves.
pub trait Backend: Send + Sync + 'static {
    fn keys(&self) -> Result<Vec<Key>>;
    /// Whether a program may use this key now.
    fn approve(&self, comment: &str, key: &PublicKey) -> Result<()>;
    fn signed(&self, comment: &str);
}

const FAILURE: u8 = 5;

/// Answers one message.
fn answer(b: &dyn Backend, message: &[u8]) -> Option<Vec<u8>> {
    let mut r = SshReader(message);
    match r.u8().ok()? {
        // Which keys are there?
        11 => {
            let keys = b.keys().ok()?;
            let mut w = SshWriter(vec![12]);
            w.u32(keys.len() as u32);
            for k in keys {
                w.bytes(&k.signer.public().ssh_wire()).text(&k.comment);
            }
            Some(w.0)
        }
        // Sign this.
        13 => {
            let (wire, data, flags) = (r.bytes().ok()?, r.bytes().ok()?, r.u32().ok()?);
            let key = b.keys().ok()?.into_iter().find(|k| k.signer.public().ssh_wire() == wire)?;
            b.approve(&key.comment, &key.signer.public()).ok()?;
            let rsa = match flags {
                f if f & 4 != 0 => "rsa-sha2-512",
                f if f & 2 != 0 => "rsa-sha2-256",
                _ => "ssh-rsa",
            };
            let sig = key.signer.sign_ssh(data, rsa).ok()?;
            b.signed(&key.comment);
            let mut w = SshWriter(vec![14]);
            w.bytes(&sig);
            Some(w.0)
        }
        // The rest would change the keys, and they only change in the app.
        _ => None,
    }
}

fn serve(b: &dyn Backend, mut c: pipe::Conn) -> std::io::Result<()> {
    loop {
        let mut size = [0; 4];
        c.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        if size == 0 || size > 16 << 20 {
            return Ok(());
        }
        let mut message = vec![0; size];
        c.read_exact(&mut message)?;
        let out = answer(b, &message).unwrap_or_else(|| vec![FAILURE]);
        c.write_all(&[&(out.len() as u32).to_be_bytes()[..], &out].concat())?;
    }
}

/// A running agent. It stops when this is dropped.
pub struct Agent {
    listener: Arc<pipe::Listener>,
    pub path: String,
}

impl Agent {
    pub fn start(b: Arc<dyn Backend>) -> Result<Agent> {
        Agent::start_at(b, &socket_path())
    }

    pub fn start_at(b: Arc<dyn Backend>, path: &str) -> Result<Agent> {
        let listener = Arc::new(pipe::Listener::bind(path)?);
        let l = listener.clone();
        std::thread::Builder::new()
            .name("ssh agent".into())
            .spawn(move || {
                while let Some(c) = l.accept() {
                    let b = b.clone();
                    std::thread::spawn(move || serve(&*b, c));
                }
            })
            .map_err(|e| anyhow!(e))?;
        Ok(Agent { listener, path: path.into() })
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.listener.close();
    }
}

/// Whether an espcrypt agent, of the app or of another command line, already
/// listens.
pub fn answers() -> bool {
    pipe::connect(&socket_path(), Duration::from_secs(1)).is_ok()
}

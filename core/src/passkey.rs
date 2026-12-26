//! The passkeys on a board, through the board itself or, with the old firmware
//! that has only passkeys, over its own serial port.

use crate::board::{Device, Storage, Usage};
use crate::serial::{Port, busy};
use crate::util::{b64, from_json};
use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Status {
    pub firmware: String,
    pub version: String,
    pub chip: String,
    pub device_id: String,
    pub ready: bool,
    pub pin_set: bool,
    pub pin_retries: i64,
    pub credentials: i64,
    pub max_credentials: i64,
    pub touch: String,
    pub rgb_led: bool,
    pub rename: bool,
    pub usage: bool,
    pub extensions: Vec<String>,
    pub credential_bytes: i64,
    pub storage: Storage,
    /// Passkeys together with a vault on one board.
    pub combined: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Credential {
    pub id: String,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
    pub created: i64,
    /// credProtect: 1 none, 2 not found without the PIN unless the site names
    /// it, 3 only with the PIN.
    pub protect: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

pub enum Passkeys {
    Board(Arc<Device>),
    Port(String),
}

impl Passkeys {
    fn call<T: DeserializeOwned>(&self, command: &str, label: &str, data: &str, pin: &str, new_pin: &str, wait: u64) -> Result<T> {
        match self {
            Passkeys::Board(d) => d.command(command, label, data, pin, new_pin),
            Passkeys::Port(p) => {
                let q = json!({"id": 1, "command": command, "label": label, "data": data, "pin": pin, "newPin": new_pin});
                let v = over_port(p, q, Duration::from_secs(wait))?;
                Ok(serde_json::from_value(if v.is_null() { json!({}) } else { v })?)
            }
        }
    }

    fn run(&self, command: &str, label: &str, data: &str, pin: &str, new_pin: &str, wait: u64) -> Result<()> {
        self.call::<Value>(command, label, data, pin, new_pin, wait).map(drop)
    }

    pub fn status(&self) -> Result<Status> {
        let mut st: Status = self.call("passkey_status", "", "", "", "", 3)?;
        if st.firmware.is_empty() {
            (st.firmware, st.combined) = ("vault+passkey".into(), true);
        }
        Ok(st)
    }

    pub fn list(&self) -> Result<Vec<Credential>> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Out {
            credentials: Vec<Credential>,
        }
        self.call::<Out>("passkey_list", "", "", "", "", 10).map(|o| o.credentials)
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        self.run("passkey_rename", name, id, "", "", 5)
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        self.run("passkey_delete", "", id, "", "", 5)
    }

    pub fn set_touch(&self, mode: &str) -> Result<()> {
        self.run("passkey_set_touch", mode, "", "", "", 5)
    }

    pub fn set_pin(&self, pin: &str) -> Result<()> {
        self.run("passkey_set_pin", "", "", pin, "", 10)
    }

    pub fn change_pin(&self, pin: &str, new_pin: &str) -> Result<()> {
        self.run("passkey_change_pin", "", "", pin, new_pin, 10)
    }

    pub fn reset(&self) -> Result<()> {
        self.run("passkey_reset", "", "", "", "", 35)
    }

    pub fn wink(&self) -> Result<()> {
        self.run("passkey_wink", "", "", "", "", 3)
    }

    /// Restarts the old firmware into the download mode of its chip.
    pub fn reboot_to_download(&self) -> Result<()> {
        self.run("download", "", "", "", "", 3)
    }

    pub fn update_firmware(&self, image: &[u8], mut progress: impl FnMut(usize, usize)) -> Result<()> {
        let Passkeys::Port(port) = self else { bail!("use the active Vault firmware updater for a combined device") };
        if image.len() < 32 || image.len() > 1 << 20 {
            bail!("firmware image size is invalid");
        }
        let send = |q: Value| over_port(port, q, Duration::from_secs(5));
        send(json!({"id": 1, "command": "ota_begin", "size": image.len()}))?;
        let mut done = 0;
        let sent = (|| {
            for part in image.chunks(4096) {
                send(json!({"id": 1, "command": "ota_write", "data": b64(part)}))?;
                done += part.len();
                progress(done, image.len());
            }
            send(json!({"id": 1, "command": "ota_end"}))
        })();
        if sent.is_err() {
            let _ = send(json!({"id": 1, "command": "ota_abort"}));
        }
        sent.map(drop)
    }
}

fn over_port(name: &str, mut q: Value, timeout: Duration) -> Result<Value> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Response {
        id: i64,
        ok: bool,
        error: String,
        result: Value,
    }
    let mut p = Port::open(name, true).map_err(|e| {
        if busy(&e) { anyhow!("{name} is in use by another program") } else { anyhow!("opening {name} failed: {e}") }
    })?;
    let id = i64::from(u32::from_le_bytes(crate::util::random())) | 1;
    q["id"] = id.into();
    if let Some(m) = q.as_object_mut() {
        m.retain(|_, v| v.as_str() != Some(""));
    }
    let wire = serde_json::to_string(&q)? + "\n";
    p.write_all(wire.as_bytes(), Duration::from_secs(3)).map_err(|e| anyhow!("sending to the passkey device failed: {e:#}"))?;
    let end = Instant::now() + timeout;
    let (mut buf, mut pending) = ([0u8; 4096], Vec::new());
    while Instant::now() < end {
        let read = p.read(&mut buf, Duration::from_millis(100));
        pending.extend_from_slice(&buf[..*read.as_ref().unwrap_or(&0)]);
        while let Some(at) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=at).collect();
            let Ok(r) = from_json::<Response>(line.trim_ascii()) else { continue };
            if r.id != id {
                continue;
            }
            if r.ok {
                return Ok(r.result);
            }
            bail!("{}", if r.error.is_empty() { "the passkey device refused the command" } else { &r.error });
        }
        if pending.len() > 1 << 16 {
            bail!("passkey device response is too large");
        }
        if let Err(e) = read {
            if q["command"] == "download" {
                return Ok(Value::Null); // it restarted
            }
            bail!("reading from the passkey device failed: {e}");
        }
    }
    bail!("the passkey device did not respond")
}

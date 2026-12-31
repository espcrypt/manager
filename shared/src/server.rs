//! What an espvault knows of a server: where it is, its host key, which SSH key
//! signs in, and the secret that everything on it is sealed with.

pub mod crypt;
pub mod path;
pub mod scripts;
pub mod typed;

use crate::util::{self, b64, unb64};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VERSION: i64 = 1;
pub const SECRET: usize = 32;
const MOST_LABEL: usize = 64;
pub const DEFAULT_FOLDER: &str = "espcrypt";

/// The folders on a server: of vaults that are one folder with encrypted files,
/// of VeraCrypt vaults, and of virtual machines.
pub const VAULTS: &str = "vaults";
pub const CONTAINERS: &str = "containers";
pub const MACHINES: &str = "machines";
/// In the folder of each of those.
pub const CONFIG: &str = "config.enc";
pub const DISK: &str = "disk.img";

/// The program on a server that says who has what open. Another version of it
/// gets another name, so that each side finds its own.
pub const HELPER_NAME: &str = "server-4.sh";

pub fn helper() -> String {
    include_str!("server/server.sh").replace("\r\n", "\n")
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    #[serde(rename = "v")]
    pub version: i64,
    pub rev: i64,
    pub id: String,
    /// The label of the object on the espvault.
    #[serde(skip)]
    pub name: String,
    pub host: String,
    pub port: i64,
    pub user: String,
    pub folder: String,
    pub host_key: String,
    pub key: String,
    pub secret: String,
    /// A second address, for when this computer is not in the network of the
    /// server. host is then the one inside.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub outside: String,
    #[serde(skip_serializing_if = "util::zero")]
    pub outside_port: i64,
}

/// The settings of a VeraCrypt vault on a server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContainerConfig {
    pub name: String,
    pub size: i64,
    pub created: i64,
    /// What the vault itself needs to open.
    pub meta: serde_json::Value,
}

/// The settings of a folder with encrypted files.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FolderConfig {
    pub name: String,
    pub created: i64,
}

/// The ids of servers, vaults and machines.
pub fn valid_id(id: &str) -> bool {
    (6..=32).contains(&id.len()) && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn new_id() -> String {
    hex::encode(util::random::<6>())
}

pub fn key_from_line(line: &str) -> Result<Vec<u8>> {
    let raw = line.split_whitespace().nth(1).and_then(|f| unb64(f).ok()).context("the saved key of this server is damaged")?;
    Ok(raw)
}

/// A public key as in authorized_keys, without a comment.
pub fn line_of(wire: &[u8]) -> String {
    let kind = crate::keys::SshReader(wire).text().unwrap_or_default();
    format!("{kind} {}", b64(wire))
}

pub fn fingerprint(line: &str) -> String {
    use sha2::Digest;
    key_from_line(line).map(|k| format!("SHA256:{}", util::b64_raw(sha2::Sha256::digest(k)))).unwrap_or_default()
}

pub fn clean_label(name: &str) -> String {
    let name: String = name.trim().chars().filter(|c| *c >= ' ' && *c != '\x7f').collect();
    util::cut(name.trim(), MOST_LABEL).into()
}

impl Record {
    /// As it is on an espvault; None when it is damaged or from a newer version.
    pub fn read(name: String, data: &[u8]) -> Option<Record> {
        let r = Record { name, ..util::from_json(data).ok()? };
        (r.version <= VERSION && r.validate().is_ok()).then_some(r)
    }

    /// What goes on the espvault, one version further.
    pub fn next(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        (self.version, self.name) = (VERSION, clean_label(&self.name));
        self.rev += 1;
        if self.name.is_empty() {
            self.name = self.host.clone();
        }
        self.validate()?;
        Ok(Zeroizing::new(serde_json::to_vec(self)?))
    }

    pub fn address(&self) -> String {
        if self.port == 22 || self.port == 0 { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    /// The name with the address behind it.
    pub fn title(&self) -> String {
        if self.name == self.host { self.name.clone() } else { format!("{} ({})", self.name, self.host) }
    }

    pub fn path(&self, parts: &[&str]) -> String {
        path::join(&[&[self.folder.as_str()], parts].concat())
    }

    /// A key for one purpose; None when the secret is damaged.
    pub fn derive(&self, purpose: &str, id: &str) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0; 32]);
        let secret = Zeroizing::new(unb64(&self.secret).unwrap_or_default());
        let kdf = hkdf::Hkdf::<sha2::Sha256>::new(None, &secret);
        kdf.expand(format!("espcrypt server v1|{purpose}|{id}").as_bytes(), &mut *out).expect("32 bytes");
        out
    }

    pub fn mark(&self) -> String {
        hex::encode(&self.derive("mark", &self.id)[..16])
    }

    /// Proves with a question that is new each time that this espvault has this
    /// server, to a program on that server that knows its mark too.
    pub fn proof(&self, question: &str) -> String {
        use hmac::{KeyInit, Mac};
        let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.mark().as_bytes()).expect("any length");
        m.update(question.as_bytes());
        format!("{}:{}", self.id, hex::encode(m.finalize().into_bytes()))
    }

    /// The password of a folder with encrypted files.
    pub fn vault_password(&self, id: &str) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(&*self.derive("vault", id)))
    }

    /// Opens the settings of something on the server.
    pub fn open_config<T: serde::de::DeserializeOwned>(&self, kind: &str, id: &str, data: &[u8]) -> Result<T> {
        let plain = crypt::open(&*self.derive("config", id), &format!("{kind}|{id}"), data)
            .map_err(|_| anyhow!("these settings do not open with the key on your espvault"))?;
        util::from_json(&plain)
    }

    /// The name of the computer that has something open, sealed.
    pub fn seal_label(&self, id: &str, pc: &str) -> String {
        URL_SAFE_NO_PAD.encode(crypt::seal(&*self.derive("label", id), &format!("label|{id}"), pc.as_bytes()))
    }

    pub fn open_label(&self, id: &str, label: &str) -> String {
        let raw = URL_SAFE_NO_PAD.decode(label).unwrap_or_default();
        crypt::open(&*self.derive("label", id), &format!("label|{id}"), &raw).map(|p| String::from_utf8_lossy(&p).into()).unwrap_or_default()
    }

    pub fn validate(&self) -> Result<()> {
        let port = |p| (1..=65535).contains(&p);
        let ok = valid_id(&self.id)
            && ![&self.host, &self.user].iter().any(|s| s.is_empty())
            && self.folder.starts_with('/')
            && port(self.port)
            && (self.outside.is_empty() || port(self.outside_port))
            && unb64(&self.secret).is_ok_and(|s| s.len() == SECRET);
        if !ok {
            bail!("the server record on your espvault is damaged");
        }
        key_from_line(&self.host_key).map(drop)
    }
}

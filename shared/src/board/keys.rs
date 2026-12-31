use super::Usage;
use crate::keys::{Alg, PublicKey};
use crate::util::{b64, unb64};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    pub id: i64,
    pub label: String,
    pub private: bool,
    pub origin: String,
    pub public: PublicKey,
    /// The attached certificate (DER).
    pub cert: Option<Vec<u8>>,
    pub usage: Usage,
    /// The SSH agent offers this key.
    pub ssh: bool,
}

/// An SSH key on the board: one of the first ECDSA P-256 SSH keys, or (own is
/// set) a key from Keys & certificates marked for SSH, of any type.
#[derive(Clone, Debug, PartialEq)]
pub struct SshKey {
    pub id: i64,
    pub label: String,
    pub public: PublicKey,
    pub usage: Usage,
    pub key: Option<Key>,
}

impl SshKey {
    pub fn authorized(&self) -> String {
        format!("{} {}", self.public.openssh(""), self.label)
    }
}

/// The SSH key types a board makes, with the RSA sizes.
pub const SSH_ALGS: [(Alg, i64); 6] =
    [(Alg::Ed25519, 0), (Alg::P256, 0), (Alg::P384, 0), (Alg::Rsa, 2048), (Alg::Rsa, 3072), (Alg::Rsa, 4096)];

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Wire {
    pub id: i64,
    pub label: String,
    #[serde(rename = "pub")]
    pub public: String,
    pub cert: String,
    pub private: bool,
    pub origin: String,
    pub ssh: bool,
    pub millis: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Signed {
    pub signature: String,
    pub r: String,
    pub s: String,
    #[serde(rename = "priv")]
    pub private: String,
}

pub fn spki(text: &str) -> Result<PublicKey> {
    PublicKey::from_spki(&unb64(text)?).context("invalid public key from the board")
}

pub fn first(text: &str) -> Result<PublicKey> {
    PublicKey::from_p256(&unb64(text)?).context("invalid public key from device")
}

impl TryFrom<Wire> for Key {
    type Error = anyhow::Error;

    fn try_from(w: Wire) -> Result<Key> {
        Ok(Key {
            public: spki(&w.public)?,
            cert: unb64(&w.cert).ok().filter(|c| !c.is_empty()),
            id: w.id,
            label: w.label,
            private: w.private,
            origin: w.origin,
            usage: w.usage,
            ssh: w.ssh,
        })
    }
}

impl SshKey {
    pub fn of(k: Key) -> SshKey {
        SshKey { id: k.id, label: k.label.clone(), public: k.public.clone(), usage: k.usage.clone(), key: Some(k) }
    }
}

/// The public part of an SSH key as the app remembers it, so a locked board
/// still offers its keys. pub is the first P-256 form; ssh is used for all.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshKeyRecord {
    pub id: i64,
    pub label: String,
    #[serde(rename = "pub", skip_serializing_if = "String::is_empty")]
    pub point: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssh: String,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub key: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub alg: String,
    #[serde(skip_serializing_if = "crate::util::zero")]
    pub bits: i64,
}

impl From<&SshKey> for SshKeyRecord {
    fn from(k: &SshKey) -> Self {
        let mut r = SshKeyRecord { id: k.id, label: k.label.clone(), ssh: b64(k.public.ssh_wire()), ..Default::default() };
        if k.key.is_some() {
            (r.key, r.alg, r.bits) = (true, k.public.alg().id().into(), k.public.bits());
        } else if let PublicKey::P256(p) = &k.public {
            r.point = b64(p);
        }
        r
    }
}

impl SshKeyRecord {
    pub fn key(&self) -> Option<SshKey> {
        let public = if self.ssh.is_empty() {
            first(&self.point).ok()?
        } else {
            PublicKey::from_ssh_wire(&unb64(&self.ssh).ok()?).ok()?
        };
        let key = self.key.then(|| Key {
            id: self.id,
            label: self.label.clone(),
            private: true,
            origin: String::new(),
            public: public.clone(),
            cert: None,
            usage: Usage::default(),
            ssh: true,
        });
        Some(SshKey { id: self.id, label: self.label.clone(), public, usage: Usage::default(), key })
    }
}

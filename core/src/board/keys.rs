//! Keys kept in the encrypted storage of a board: RSA, Ed25519, ECDSA P-256
//! and P-384, each optionally with a certificate. The private key stays on the
//! board unless it is exported with a BOOT confirmation.

use super::*;
use crate::keys::{Alg, Hash, PublicKey, Signer, certificate_key, public_of};
use crate::util::{b64, unb64};
use anyhow::Context;
use espcrypt_shared::board::keys::{Signed, Wire, first, spki};

impl Device {
    pub fn list_keys(&self) -> Result<Vec<Key>> {
        let wires: Vec<Wire> = self.list_all("rsa_list", "keys")?;
        wires.into_iter().map(Key::try_from).collect()
    }

    /// Makes a key on the board; bits only for RSA. Also gives how many
    /// milliseconds the board took.
    pub fn generate_key(&self, label: &str, alg: Alg, bits: i64) -> Result<(Key, i64)> {
        let q = Request { label, ..req("rsa_generate") };
        let w: Wire = self.ask(if alg == Alg::Rsa { Request { size: bits, ..q } } else { Request { app: alg.id(), ..q } })?;
        let public = spki(&w.public)?;
        if public.alg() != alg {
            bail!("asked for a {} key, the board made {} (update its firmware)", alg.name(bits), public.name());
        }
        let key = Key {
            id: w.id,
            label: label.into(),
            private: true,
            origin: "generated".into(),
            public,
            cert: None,
            usage: Usage::default(),
            ssh: false,
        };
        Ok((key, w.millis))
    }

    /// Stores a key given as DER, see keys::parse.
    pub fn import_key(&self, label: &str, der: &[u8]) -> Result<Key> {
        let w: Wire = self.ask(Request { label, data: b64(der), ..req("rsa_import") })?;
        Ok(Key {
            id: w.id,
            label: label.into(),
            private: false,
            origin: "imported".into(),
            public: spki(&w.public)?,
            cert: None,
            usage: Usage::default(),
            ssh: false,
        })
    }

    /// Lets the SSH agent offer a key or not. Only keys with their private key
    /// can be SSH keys.
    pub fn set_key_ssh(&self, id: i64, on: bool) -> Result<()> {
        self.run(Request { object: id, label: if on { "on" } else { "off" }, ..req("key_set_ssh") })
    }

    /// Attaches a certificate (DER) to a key, or removes it.
    pub fn set_certificate(&self, key: &Key, cert: Option<&[u8]>) -> Result<()> {
        if let Some(der) = cert {
            if certificate_key(der).context("not a certificate")? != key.public {
                bail!("this certificate belongs to another key");
            }
            if der.len() > 4096 {
                bail!("the certificate is larger than 4 KB");
            }
        }
        self.run(Request { object: key.id, data: cert.map(b64).unwrap_or_default(), ..req("key_set_cert") })
    }

    fn sign_raw(&self, key: &Key, data: &[u8], way: &str) -> Result<Vec<u8>> {
        unb64(&self.ask::<Signed>(Request { object: key.id, app: way, data: b64(data), ..req("rsa_sign") })?.signature)
    }

    /// Signs a digest on the board (RSA: PKCS#1 v1.5, ECDSA: DER) and checks
    /// it with the public key.
    pub fn sign_digest(&self, key: &Key, hash: Hash, digest: &[u8]) -> Result<Vec<u8>> {
        if key.public.alg() == Alg::Ed25519 {
            bail!("an Ed25519 key signs the message itself, not a digest");
        }
        if digest.len() != hash.size() {
            bail!("the digest does not match the hash");
        }
        let sig = self.sign_raw(key, digest, "")?;
        good(key.public.verify_digest(hash, digest, &sig), sig)
    }

    /// Signs a message with an Ed25519 key on the board (at most 8 KB).
    pub fn sign_message(&self, key: &Key, message: &[u8]) -> Result<Vec<u8>> {
        if key.public.alg() != Alg::Ed25519 {
            bail!("only Ed25519 keys sign whole messages");
        }
        let sig = self.sign_raw(key, message, "")?;
        good(key.public.verify_message(message, &sig), sig)
    }

    /// Signs a SHA-256 digest with RSA-PSS and a salt of 32 bytes, for the
    /// secure boot of ESP32 firmware.
    pub fn sign_pss(&self, key: &Key, digest: &[u8]) -> Result<Vec<u8>> {
        if key.public.alg() != Alg::Rsa {
            bail!("only an RSA key can sign this");
        }
        let sig = self.sign_raw(key, digest, "pss")?;
        good(key.public.verify_pss(digest, &sig), sig)
    }

    pub fn key_signer(self: &Arc<Self>, key: &Key) -> Arc<dyn Signer> {
        Arc::new(KeySigner { dev: self.clone(), key: key.clone() })
    }

    pub fn ssh_signer(self: &Arc<Self>, key: &SshKey) -> Arc<dyn Signer> {
        match &key.key {
            Some(k) => self.key_signer(k),
            None => Arc::new(FirstSigner { dev: self.clone(), id: key.id, public: key.public.clone() }),
        }
    }

    /// Fetches the private key (PKCS#8 DER) of a stored key. The board hands
    /// it out only after a BOOT confirmation. Wipe the result after use.
    pub fn export_private_key(&self, key: &Key) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if !key.private {
            bail!("only the public part of this key is stored");
        }
        let out: Signed = self.ask(Request { object: key.id, ..req("rsa_export") })?;
        let der = unb64(&out.private).map_err(|_| anyhow!("the board sent an unreadable key"))?;
        let der = zeroize::Zeroizing::new(der);
        if public_of(&der).ok().as_ref() != Some(&key.public) {
            bail!("the board sent a key that does not match its public key");
        }
        Ok(der)
    }

    /// Asks for a BOOT press followed by BOOT held for two seconds.
    pub fn danger_confirm(&self) -> Result<()> {
        self.run(req("danger_confirm"))
    }

    pub fn list_ssh_keys(&self) -> Result<Vec<SshKey>> {
        let mut out = Vec::new();
        for w in self.list_all::<Wire>("ssh_list", "keys")? {
            out.push(SshKey { id: w.id, public: first(&w.public)?, label: w.label, usage: w.usage, key: None });
        }
        for k in self.list_keys().unwrap_or_default() {
            if k.ssh && k.private {
                out.push(SshKey::of(k));
            }
        }
        Ok(out)
    }

    /// Makes an SSH key on the board. Boards before 0.1.59 make only the first
    /// kind, ECDSA P-256.
    pub fn new_ssh_key(self: &Arc<Self>, label: &str, alg: Option<Alg>, bits: i64) -> Result<SshKey> {
        let st = self.cached_status(secs(60)).unwrap_or_default();
        if st.ssh_key_types.is_empty() {
            if let Some(a) = alg.filter(|a| *a != Alg::P256) {
                bail!("this board's firmware makes only ECDSA P-256 SSH keys; update it for {}", a.name(bits));
            }
            let w: Wire = self.ask(Request { label, ..req("ssh_generate") })?;
            return Ok(SshKey { id: w.id, label: label.into(), public: first(&w.public)?, usage: w.usage, key: None });
        }
        let (mut k, _) = self.generate_key(label, alg.unwrap_or(Alg::Ed25519), bits)?;
        self.set_key_ssh(k.id, true)?;
        k.ssh = true;
        Ok(SshKey::of(k))
    }
}

fn good(ok: bool, sig: Vec<u8>) -> Result<Vec<u8>> {
    if ok { Ok(sig) } else { bail!("the board's signature does not verify") }
}

struct KeySigner {
    dev: Arc<Device>,
    key: Key,
}

impl Signer for KeySigner {
    fn public(&self) -> PublicKey {
        self.key.public.clone()
    }

    fn sign_digest(&self, hash: Hash, digest: &[u8]) -> Result<Vec<u8>> {
        self.dev.sign_digest(&self.key, hash, digest)
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.dev.sign_message(&self.key, message)
    }
}

struct FirstSigner {
    dev: Arc<Device>,
    id: i64,
    public: PublicKey,
}

impl Signer for FirstSigner {
    fn public(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign_digest(&self, hash: Hash, digest: &[u8]) -> Result<Vec<u8>> {
        if hash != Hash::Sha256 || digest.len() != 32 {
            bail!("espcrypt SSH keys sign SHA-256 digests only");
        }
        let out: Signed = self.dev.ask(Request { object: self.id, data: b64(digest), ..req("ssh_sign") })?;
        match (unb64(&out.r), unb64(&out.s)) {
            (Ok(r), Ok(s)) if r.len() == 32 && s.len() == 32 => {
                Ok(crate::asn1::seq(&[&crate::asn1::uint(&r), &crate::asn1::uint(&s)]))
            }
            _ => bail!("invalid signature from device"),
        }
    }

    fn sign_message(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("only Ed25519 keys sign whole messages")
    }
}

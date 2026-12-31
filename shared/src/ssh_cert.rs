//! Makes OpenSSH certificates signed by a key on the board, so the board can be
//! the certificate authority for users and hosts.

use crate::keys::{Alg, PublicKey, SshReader, SshWriter, Signer, authorized_key};
use crate::util::{b64, random, unix_now};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;

/// What to certify and for whom.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Request {
    /// The key to certify, as an authorized_keys line.
    pub public_key: String,
    /// A host certificate (principals are host names) instead of a user
    /// certificate (principals are user names).
    pub host: bool,
    pub principals: Vec<String>,
    pub days: i64,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Cert {
    pub serial: u64,
    pub key_id: String,
    pub principals: Vec<String>,
    pub after: i64,
    pub before: i64,
    /// The line for authorized_keys or a -cert.pub file.
    pub line: String,
}

/// What a certificate for each type of key is called.
fn cert_type(kind: &str) -> Option<String> {
    let known = [
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ];
    known.contains(&kind).then(|| format!("{}-cert-v01@openssh.com", kind.trim_end_matches("@openssh.com")))
}

const EXTENSIONS: [&str; 5] =
    ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"];

/// A certificate that the CA still has to sign.
pub struct Unsigned {
    cert: Cert,
    kind: String,
    comment: String,
    ca: PublicKey,
    body: SshWriter,
}

impl Unsigned {
    /// Certifies a public key for ca, the public part of the key that signs it.
    pub fn new(ca: &PublicKey, req: &Request) -> Result<Unsigned> {
        let (wire, comment) = authorized_key(&req.public_key)
            .map_err(|_| anyhow!("paste an SSH public key (a line that starts with ssh-ed25519, ecdsa-sha2- or ssh-rsa)"))?;
        let mut key = SshReader(&wire);
        let kind = key.text()?;
        if kind.contains("-cert-v01") {
            bail!("that is a certificate already; paste the public key itself");
        }
        let kind = cert_type(&kind)
            .ok_or_else(|| anyhow!("paste an SSH public key (a line that starts with ssh-ed25519, ecdsa-sha2- or ssh-rsa)"))?;
        let mut principals = Vec::new();
        for p in req.principals.iter().flat_map(|p| p.split([',', ' '])).filter(|p| !p.is_empty()) {
            if !p.chars().all(|c| c.is_ascii_alphanumeric() || "._@*-".contains(c)) {
                bail!("{p:?} is not a valid name");
            }
            principals.push(p.to_string());
        }
        if principals.is_empty() {
            bail!("give the {} name(s) the certificate is for", if req.host { "host" } else { "user" });
        }
        if !(1..=3650).contains(&req.days) {
            bail!("a certificate is valid for 1 to 3650 days");
        }
        let id = match req.key_id.trim() {
            "" if comment.is_empty() => principals.join(","),
            "" => comment.clone(),
            id => id.into(),
        };
        let (now, serial) = (unix_now(), u64::from_be_bytes(random()));
        let (after, before) = (now - 300, now + req.days * 86400);

        let mut names = SshWriter::default();
        for p in &principals {
            names.text(p);
        }
        let mut extensions = SshWriter::default();
        if !req.host {
            for e in EXTENSIONS {
                extensions.text(e).text("");
            }
        }
        let mut w = SshWriter::default();
        w.text(&kind).bytes(&random::<32>());
        w.0.extend(key.0);
        w.u64(serial).u32(if req.host { 2 } else { 1 }).text(&id).bytes(&names.0);
        w.u64(after as u64).u64(before as u64).bytes(b"").bytes(&extensions.0).bytes(b"");
        w.bytes(&ca.ssh_wire());
        Ok(Unsigned { cert: Cert { serial, key_id: id, principals, after, before, line: String::new() }, kind, comment, ca: ca.clone(), body: w })
    }

    /// What the CA signs.
    pub fn body(&self) -> &[u8] {
        &self.body.0
    }

    /// signature is a blob as SSH has them.
    pub fn finish(mut self, signature: &[u8]) -> Result<Cert> {
        if !self.ca.verify_ssh(&self.body.0, signature) {
            bail!("the certificate is not signed by the CA key");
        }
        self.body.bytes(signature);
        let mut line = format!("{} {}", self.kind, b64(&self.body.0));
        if !self.comment.is_empty() {
            line += &format!(" {}", self.comment);
        }
        Ok(Cert { line, ..self.cert })
    }
}

/// Certifies a public key with ca, the key on the board, and checks the result.
pub fn sign(ca: &dyn Signer, req: &Request) -> Result<Cert> {
    let u = Unsigned::new(&ca.public(), req)?;
    let signature = ca.sign_ssh(u.body(), if ca.public().alg() == Alg::Rsa { "rsa-sha2-512" } else { "" }).context("signing failed")?;
    u.finish(&signature)
}

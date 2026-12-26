//! The certificate for use over the network. It signs itself and is kept, so a
//! browser asks about it once; the user can compare the fingerprint.

use anyhow::{Context, Result, bail};
use espcrypt_core::certs::{self, Certificate};
use espcrypt_core::keys::{Hash, PublicKey, Signer};
use espcrypt_core::{asn1, config, util};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::Digest;
use std::sync::Arc;

struct Key(SigningKey);

impl Signer for Key {
    fn public(&self) -> PublicKey {
        PublicKey::from_p256(self.0.verifying_key().to_sec1_point(false).as_bytes()).expect("a key that was just made")
    }

    fn sign_digest(&self, _: Hash, digest: &[u8]) -> Result<Vec<u8>> {
        let s: Signature = self.0.sign_prehash(digest)?;
        Ok(s.to_der().as_bytes().to_vec())
    }

    fn sign_message(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("this key does not sign like that")
    }
}

pub fn host_name() -> String {
    let own = |k| std::env::var(k).ok().filter(|n| !n.is_empty());
    if cfg!(windows) {
        return own("COMPUTERNAME").unwrap_or_default().to_lowercase();
    }
    let said = std::process::Command::new("hostname").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    said.ok().filter(|n| !n.is_empty()).or_else(|| own("HOSTNAME")).unwrap_or_default().to_lowercase()
}

pub fn get() -> Result<(Arc<ServerConfig>, String)> {
    let file = config::dir().join("web.pem");
    let kept = match std::fs::read_to_string(&file) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("the certificate cannot be read"),
    };
    if let Some(r) = kept.and_then(|t| read(&t)) {
        return Ok(r);
    }
    let text = make()?;
    util::write_file(&file, text.as_bytes())?;
    read(&text).context("the certificate did not come out right")
}

fn read(text: &str) -> Option<(Arc<ServerConfig>, String)> {
    let blocks = asn1::pem_blocks(text);
    let cert = &blocks.iter().find(|b| b.kind == "CERTIFICATE")?.der;
    let key = &blocks.iter().find(|b| b.kind == "PRIVATE KEY")?.der;
    if Certificate::parse(cert).ok()?.not_after - util::unix_now() < 30 * 86400 {
        return None;
    }
    // The other one of rustls needs more than Rust to be built.
    #[allow(deprecated)]
    let ring = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(ring)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.to_vec())], PrivatePkcs8KeyDer::from(key.to_vec()).into())
        .ok()?;
    let print: Vec<String> = sha2::Sha256::digest(cert).iter().map(|b| format!("{b:02X}")).collect();
    Some((Arc::new(config), print.join(":")))
}

fn make() -> Result<String> {
    let key = Key(loop {
        // Nearly every number is a key.
        if let Ok(k) = SigningKey::from_slice(&util::random::<32>()) {
            break k;
        }
    });
    let name = host_name();
    let good = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    let ips: Vec<String> = if_addrs::get_if_addrs()?.iter().map(|i| i.ip().to_string()).collect();
    let r = certs::Request {
        common_name: format!("espcrypt on {name}"),
        dns: if good { format!("localhost, {name}, {name}.local") } else { "localhost".into() },
        ips: ips.join(", "),
        days: 800,
        usage: "server".into(),
        ..Default::default()
    };
    let cert = certs::self_signed(&key, &r)?.raw;
    Ok(asn1::pem("CERTIFICATE", &cert) + &asn1::pem("PRIVATE KEY", key.0.to_pkcs8_der()?.as_bytes()))
}

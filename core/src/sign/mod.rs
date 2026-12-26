//! Signing files with the keys of an espvault, in the way other programs
//! expect: PGP messages, Git commits, ESP32 firmware and Windows programs.

pub mod esp;
pub mod git;
pub mod pgp;
pub mod windows;

use crate::keys::{Alg, Hash, PublicKey};
use anyhow::{Result, bail};
use std::path::Path;

/// Checks a file against a signature as "Sign a file" makes it: RSA PKCS#1 v1.5
/// or ECDSA (DER) over SHA-256/384/512 of the file, or Ed25519 over the SHA-512
/// of the file.
pub fn verify_file(label: &str, key: &PublicKey, file: &Path, signature: &Path) -> Result<String> {
    let (data, sig) = (std::fs::read(file)?, std::fs::read(signature)?);
    if key.alg() == Alg::Ed25519 {
        if key.verify_message(&Hash::Sha512.of(&data), &sig) {
            return Ok(format!("Valid: signed with {label} (Ed25519 over SHA-512)"));
        }
    } else {
        for (hash, name) in [(Hash::Sha256, "SHA-256"), (Hash::Sha384, "SHA-384"), (Hash::Sha512, "SHA-512")] {
            if key.verify_digest(hash, &hash.of(&data), &sig) {
                return Ok(format!("Valid: signed with {label} ({name})"));
            }
        }
    }
    bail!("NOT valid: this signature was not made with {label} for this file")
}

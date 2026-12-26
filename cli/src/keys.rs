//! `espcrypt rsa`: the keys in Keys & certificates.

use crate::board::boot_hint;
use crate::common::*;
use crate::items::rename;
use crate::wireless::unlocked_board;
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::asn1;
use espcrypt_core::board::Key;
use espcrypt_core::certs::Certificate;
use espcrypt_core::errors::{Known, is};
use espcrypt_core::keys::{self, ALGS, Alg, Hash, Parsed};
use espcrypt_core::sign::{pgp, verify_file};
use espcrypt_core::time;
use espcrypt_core::util::stem;
use std::io::{Read, Write};
use std::time::Duration;
use zeroize::Zeroizing;

pub fn find(list: &[Key], name: &str) -> Result<Key> {
    find_named(list, name, "key", |k| k.label.clone(), |k| k.id)
}

pub fn comment(label: &str) -> String {
    label.trim().replace(' ', "-") + "@espcrypt"
}

pub fn certificate(k: &Key) -> Option<Certificate> {
    Certificate::parse(k.cert.as_ref()?).ok()
}

/// A file, or the standard input for "-" or nothing.
pub fn read_input(path: &str) -> Result<Vec<u8>> {
    if !["", "-"].contains(&path) {
        return read_file(path);
    }
    let mut all = Vec::new();
    std::io::stdin().read_to_end(&mut all)?;
    Ok(all)
}

pub fn write_file(path: &str, data: impl AsRef<[u8]>) -> Result<()> {
    let p = typed_path(path);
    std::fs::write(&p, data).map_err(|e| anyhow!("{p}: {e}"))
}

/// Prints text as it is.
pub fn print(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

/// The name and the key in a file; asks for its passphrase when it has one.
pub fn read_key(f: &Flags) -> Result<(String, Parsed)> {
    let path = f.arg(0);
    let data = Zeroizing::new(read_input(path)?);
    let name = f.get("name", if path == "-" { "" } else { stem(path) }).to_string();
    if name.trim().is_empty() {
        bail!("give the key a name with --name");
    }
    let key = match keys::parse(&data, f.val("passphrase")) {
        Err(e) if is(&e, Known::PassphraseNeeded) && path != "-" => keys::parse(&data, &secret("Passphrase of the key file: ")?),
        k => k,
    };
    Ok((name, key?))
}

pub fn private_key(b: &Board, k: &Key) -> Result<Zeroizing<Vec<u8>>> {
    say!("{}", boot_hint(b));
    b.dev.export_private_key(k)
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list new generate import public sign verify export-private pgp-public pgp-sign pgp-verify rename delete");
    let f = parse_flags(rest, "bits name passphrase out sig type", "openssh pem")?;
    let list = ["", "list"].contains(&cmd);
    let b = unlocked_board(bs, if list { f.arg(0) } else { "" })?;
    if let Ok(st) = b.dev.cached_status(Duration::from_secs(10))
        && !st.version.is_empty()
        && !st.rsa_keys
    {
        bail!("{} runs firmware {}, which has no keys yet (espcrypt update)", b.label(), st.version);
    }
    match cmd {
        "new" | "generate" => return generate(&b, &f),
        "import" => return import(&b, &f),
        _ => {}
    }
    let all = b.dev.list_keys()?;
    if list {
        show(&all);
        return Ok(());
    }
    if cmd == "pgp-verify" {
        let r = pgp::verify(&all, &String::from_utf8_lossy(&read_input(f.arg(0))?))?;
        if !r.valid {
            bail!("NOT valid: the message was changed, or the signature does not belong to {:?}", r.key);
        }
        say!("Valid signature by {:?} ({}), signed {}", r.key, r.fingerprint, r.signed);
        print(&r.message);
        return Ok(());
    }
    let k = find(&all, f.arg(0))?;
    let give = |text: &str| {
        if !f.has("out") {
            return Ok(print(text));
        }
        write_file(f.val("out"), text)?;
        out!("Saved as {}", f.val("out"));
        Ok(())
    };
    match cmd {
        "public" if f.has("openssh") => give(&(k.public.openssh(&comment(&k.label)) + "\n")),
        "public" => give(&k.public.pem()),
        "sign" => sign(&b, &k, &f),
        "verify" => {
            let file = f.arg(1);
            if file.is_empty() {
                bail!("usage: espcrypt rsa verify <name> <file> [--sig <file.sig>]");
            }
            let next = format!("{file}.sig");
            let sig = typed_path(f.get("sig", &next));
            out!("{}", verify_file(&k.label, &k.public, typed_path(file).as_ref(), sig.as_ref())?);
            Ok(())
        }
        "pgp-public" => {
            let key = pgp::public_key(&b.dev, &k)?;
            if !f.has("out") {
                say!("PGP fingerprint {}", key.fingerprint);
            }
            give(&key.armored)
        }
        "pgp-sign" => give(&pgp::sign(&b.dev, &k, &String::from_utf8_lossy(&read_input(f.arg(1))?))?),
        "export-private" => export(&b, &k, &f),
        "rename" => rename(&b, k.id, &f.args),
        _ => {
            let (label, board) = (&k.label, b.label());
            let what = if k.private {
                format!("The private key {label} is erased from {board}. Unless you kept a copy or a backup, it is gone.")
            } else {
                format!("The public key {label} is erased from {board}.")
            };
            sure_on(Some(&b), &what)?;
            b.dev.delete_data_object(k.id)?;
            out!("Key {label} deleted");
            Ok(())
        }
    }
}

fn show(all: &[Key]) {
    if all.is_empty() {
        out!("No keys (espcrypt rsa generate <name> [--type ed25519], espcrypt rsa import <file>)");
    }
    for k in all {
        let kind = if k.private { "private" } else { "public only" };
        let cert = certificate(k).map(|c| format!("  cert {} until {}", c.subject.common(), time::date(c.not_after))).unwrap_or_default();
        out!("{:<24} {:<12} {kind:<11} {:<9} {}{cert}", k.label, k.public.name(), k.origin, k.public.fingerprint());
    }
}

fn generate(b: &Board, f: &Flags) -> Result<()> {
    let name = f.args.join(" ");
    let name = name.trim();
    if name.is_empty() {
        bail!("usage: espcrypt rsa generate <name> [--type rsa|ed25519|p256|p384] [--bits 2048|3072|4096]");
    }
    let bits = f.number("bits", 2048)?;
    let want = f.get("type", "rsa").to_lowercase();
    let want = match want.as_str() {
        "p-256" | "ecdsa" => "p256",
        "p-384" => "p384",
        "ed" => "ed25519",
        w => w,
    };
    let alg = ALGS.into_iter().find(|a| a.id() == want).context("--type is rsa, ed25519, p256 or p384")?;
    let st = b.st();
    if alg == Alg::Rsa {
        say!("Making an RSA-{bits} key with the chip's RSA hardware…");
    } else if st.key_types.iter().any(|t| t == want) {
        say!("Making an {} key on the board…", alg.name(0));
    } else {
        bail!("firmware {} makes no {} keys yet (espcrypt update)", st.version, alg.name(0));
    }
    let (k, ms) = b.dev.generate_key(name, alg, bits)?;
    say!("Done in {:.1} s on the board", ms as f64 / 1000.0);
    print(&k.public.pem());
    Ok(())
}

fn import(b: &Board, f: &Flags) -> Result<()> {
    if f.arg(0).is_empty() {
        bail!("usage: espcrypt rsa import <file|-> [--name <name>] [--passphrase <p>]");
    }
    let (name, p) = read_key(f)?;
    let k = b.dev.import_key(&name, &p.der)?;
    let kind = if p.private { "private key" } else { "public key" };
    out!("{} {kind} {name:?} stored on {} ({})", k.public.name(), b.label(), k.public.fingerprint());
    if let Some(c) = p.cert.as_ref().filter(|_| b.st().certificates) {
        match b.dev.set_certificate(&k, Some(c)) {
            Ok(()) => out!("Its certificate is attached too"),
            Err(e) => say!("The certificate in the file was not attached: {e:#}"),
        }
    }
    Ok(())
}

fn sign(b: &Board, k: &Key, f: &Flags) -> Result<()> {
    let file = f.arg(1);
    if file.is_empty() {
        bail!("usage: espcrypt rsa sign <name> <file> [--out <file.sig>]");
    }
    let data = read_file(file)?;
    let digest = |h: Hash| b.dev.sign_digest(k, h, &h.of(&data));
    let (sig, how) = match k.public.alg() {
        Alg::Ed25519 => (b.dev.sign_message(k, &Hash::Sha512.of(&data)), "Ed25519 over SHA-512"),
        Alg::P384 => (digest(Hash::Sha384), "ECDSA, SHA-384"),
        Alg::P256 => (digest(Hash::Sha256), "ECDSA, SHA-256"),
        Alg::Rsa => (digest(Hash::Sha256), "SHA-256, PKCS#1 v1.5"),
    };
    let next = typed_path(file) + ".sig";
    let to = f.get("out", &next);
    write_file(to, sig?)?;
    out!("Signature ({how}) saved as {to}");
    Ok(())
}

fn export(b: &Board, k: &Key, f: &Flags) -> Result<()> {
    if !k.private {
        bail!("only the public part of this key is stored");
    }
    let to = f.val("out");
    if to.is_empty() {
        bail!("usage: espcrypt rsa export-private <name> --out <file> [--openssh]");
    }
    sure_on(None, &format!("The private key of {} is saved to {to} WITHOUT any protection: whoever gets that file can sign as you.", k.label))?;
    let der = private_key(b, k)?;
    let text = if f.has("openssh") { keys::openssh_private(&der, &comment(&k.label))? } else { Zeroizing::new(asn1::pem("PRIVATE KEY", &der)) };
    write_private(&typed_path(to), text.as_bytes())?;
    out!("Private key saved (unprotected) to {to}");
    Ok(())
}

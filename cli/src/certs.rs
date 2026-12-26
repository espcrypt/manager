//! `espcrypt cert` and `espcrypt codesign`.

use crate::common::*;
use crate::keys::{certificate, find, print, private_key, read_input};
use crate::wireless::unlocked_board;
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_core::asn1;
use espcrypt_core::board::Key;
use espcrypt_core::certs::{self, Certificate, pkcs12};
use espcrypt_core::sign::{esp, windows};
use espcrypt_core::time;
use espcrypt_core::util::safe_file_name;
use std::io::{Read, Write};
use std::time::Duration;
use zeroize::Zeroizing;

fn certificates(all: &[Key]) -> Vec<Certificate> {
    all.iter().filter_map(certificate).collect()
}

/// Saves something under --out or its own name; - prints it.
fn save(f: &Flags, name: &str, data: &[u8], private: bool) -> Result<()> {
    let to = f.get("out", name);
    if to == "-" {
        return Ok(std::io::stdout().write_all(data)?);
    }
    let path = typed_path(to);
    if private {
        write_private(&path, data)?;
    } else {
        std::fs::write(&path, data).map_err(|e| anyhow!("{path}: {e}"))?;
    }
    out!("Saved as {to}");
    Ok(())
}

fn own(k: &Key) -> Result<Certificate> {
    certificate(k).with_context(|| format!("{} has no certificate", k.label))
}

fn can_sign(k: &Key) -> Result<()> {
    if !k.private {
        bail!("only the public part of {} is stored, so it cannot sign", k.label);
    }
    Ok(())
}

fn attach(b: &Board, k: &Key, c: &Certificate, what: &str) -> Result<()> {
    b.dev.set_certificate(k, Some(&c.raw))?;
    out!("{what} for {:?} attached to {} (valid until {})", c.subject.common(), k.label, time::date(c.not_after));
    Ok(())
}

pub fn command(a: &[String], bs: &Boards) -> Result<()> {
    let (cmd, rest) = sub(a, "list show csr self-sign ca issue sign-csr import export remove p12 verify");
    let f = parse_flags(rest, "cn org unit country dns ip email days usage by out password", "ca der chain")?;
    let b = unlocked_board(bs, "")?;
    if let Ok(st) = b.dev.cached_status(Duration::from_secs(10))
        && !st.version.is_empty()
        && !st.certificates
    {
        bail!("{} runs firmware {}, which keeps no certificates yet (espcrypt update)", b.label(), st.version);
    }
    let all = b.dev.list_keys()?;
    let days = f.number("days", 0)?;
    let text = |name: &str| f.val(name).to_string();
    let mut r = certs::Request {
        common_name: text("cn"),
        organization: text("org"),
        unit: text("unit"),
        country: text("country"),
        dns: text("dns"),
        ips: text("ip"),
        emails: text("email"),
        days,
        ca: f.has("ca"),
        usage: text("usage"),
        ..Default::default()
    };
    match cmd {
        "" | "list" => return list(&all),
        "verify" => return verify(&all, f.arg(0)),
        _ => {}
    }
    let k = find(&all, f.arg(0))?;
    if r.common_name.is_empty() {
        r.common_name.clone_from(&k.label);
    }
    match cmd {
        "show" => {
            let v = certs::view(&own(&k)?);
            out!("Subject:   {}\nIssuer:    {}\nValid:     {} to {}", v.subject, v.issuer, v.not_before, v.not_after);
            out!("Names:     {}\nUse:       {}", v.names.join(", "), v.usage.join(", "));
            out!("Signature: {}\nSerial:    {}\nSHA-256:   {}", v.sig_alg, v.serial, v.fingerprint);
            Ok(())
        }
        "csr" => {
            can_sign(&k)?;
            let der = certs::request(&*b.dev.key_signer(&k), &r)?;
            save(&f, &(safe_file_name(&r.common_name) + ".csr"), asn1::pem("CERTIFICATE REQUEST", &der).as_bytes(), false)
        }
        "self-sign" | "ca" => {
            can_sign(&k)?;
            if cmd == "ca" {
                r.ca = true;
                r.days = if days == 0 { 3650 } else { days };
            }
            let c = certs::self_signed(&*b.dev.key_signer(&k), &r)?;
            attach(&b, &k, &c, if r.ca { "CA certificate" } else { "Self-signed certificate" })
        }
        "issue" => {
            let ca = if f.has("by") { find(&all, f.val("by"))? } else { bail!("name the CA key with --by <key>") };
            can_sign(&ca)?;
            let c = certs::issue(certificate(&ca).as_ref(), &*b.dev.key_signer(&ca), &k.public, &r)?;
            attach(&b, &k, &c, &format!("Certificate signed by {}", ca.label))
        }
        "sign-csr" => {
            can_sign(&k)?;
            if f.arg(1).is_empty() {
                bail!("usage: espcrypt cert sign-csr <CA key> <request.csr> [--days N] [--usage server|client|code|email] [--ca] [--out file.crt]");
            }
            let ca = certificate(&k);
            let (c, csr) = certs::sign_request(ca.as_ref(), &*b.dev.key_signer(&k), &read_file(f.arg(1))?, &r)?;
            let both = c.pem() + &ca.map(|c| c.pem()).unwrap_or_default();
            save(&f, &(safe_file_name(or(csr.subject.common(), "certificate")) + ".crt"), both.as_bytes(), false)
        }
        "import" => {
            if f.arg(1).is_empty() {
                bail!("usage: espcrypt cert import <key> <certificate file|->");
            }
            let found = certs::parse_all(&read_input(f.arg(1))?)?;
            let c = certs::find_for(&found, &k.public).with_context(|| format!("none of the certificates in the file belongs to {}", k.label))?;
            attach(&b, &k, c, "Certificate")
        }
        "export" => {
            let c = own(&k)?;
            if f.has("der") {
                return save(&f, &(safe_file_name(&k.label) + ".cer"), &c.raw, false);
            }
            let known = certificates(&all);
            let more = if f.has("chain") { certs::above(&c, &known) } else { vec![] };
            let text: String = std::iter::once(&c).chain(more).map(Certificate::pem).collect();
            if f.has("out") { save(&f, "", text.as_bytes(), false) } else { Ok(print(&text)) }
        }
        "remove" => {
            own(&k)?;
            sure_on(Some(&b), &format!("The certificate of {} is taken off the board; the key stays.", k.label))?;
            b.dev.set_certificate(&k, None)?;
            out!("Certificate removed from {}", k.label);
            Ok(())
        }
        _ => {
            let c = certificate(&k).context("a .p12 needs a certificate; make or import one first")?;
            if !k.private {
                bail!("only the public part of {} is stored", k.label);
            }
            let pass = match f.val("password") {
                "" => new_secret("Password for the .p12 file (at least 8 characters): ", "")?,
                p => Zeroizing::new(p.into()),
            };
            if pass.len() < 8 {
                bail!("use a password of at least 8 characters");
            }
            let known = certificates(&all);
            let der = private_key(&b, &k)?;
            save(&f, &(safe_file_name(&k.label) + ".p12"), &pkcs12::encode(&der, &c, &certs::above(&c, &known), &pass), true)
        }
    }
}

fn list(all: &[Key]) -> Result<()> {
    let mut none = true;
    for k in all {
        let Some(c) = certificate(k) else { continue };
        none = false;
        let v = certs::view(&c);
        let state = if v.expired { "EXPIRED".into() } else { format!("{} days left", v.days_left) };
        let mut kind = if v.self_signed { "self-signed".into() } else { format!("issued by {}", c.issuer.common()) };
        if v.is_ca {
            kind += ", CA";
        }
        out!("{:<24} {:<28} {kind:<28} {state}", k.label, v.common_name);
    }
    if none {
        out!("No certificates (espcrypt cert self-sign <key> --cn <name>, espcrypt cert csr <key> --cn <name>)");
    }
    Ok(())
}

fn verify(all: &[Key], path: &str) -> Result<()> {
    if path.is_empty() {
        bail!("usage: espcrypt cert verify <certificate file>");
    }
    let r = certs::verify(&certs::parse_all(&read_file(path)?)?, &certificates(all));
    if !r.valid {
        bail!("NOT valid: {}", r.problem);
    }
    out!("Valid: {}", r.subject);
    for (i, s) in r.chain.iter().enumerate() {
        out!("  {}. {s}", i + 1);
    }
    Ok(())
}

// ---- Programs and firmware ----

/// Whether these are ESP32 firmware files and not programs.
fn firmware(files: &[String]) -> Result<bool> {
    let mut n = 0;
    for p in files {
        let p = typed_path(p);
        let mut head = Vec::new();
        std::fs::File::open(&p).and_then(|f| f.take(0x9000).read_to_end(&mut head)).map_err(|e| anyhow!("{p}: {e}"))?;
        n += usize::from(esp::is(&head));
    }
    if n > 0 && n < files.len() {
        bail!("sign ESP32 firmware and programs apart from each other");
    }
    Ok(n > 0)
}

/// Signs every file, in place: the new one is written next to it first.
fn each(files: &[String], k: &Key, what: &str, sign: impl Fn(&[u8]) -> Result<(Vec<u8>, String)>) -> Result<()> {
    let mut failed = 0;
    for p in files {
        let p = typed_path(p);
        let one = || -> Result<String> {
            let mode = std::fs::metadata(&p)?.permissions();
            let (signed, note) = sign(&std::fs::read(&p)?)?;
            let next = format!("{p}.signing");
            let put = || -> std::io::Result<()> {
                std::fs::write(&next, signed)?;
                std::fs::set_permissions(&next, mode)?;
                std::fs::rename(&next, &p)
            };
            put().inspect_err(|_| drop(std::fs::remove_file(&next)))?;
            Ok(note)
        };
        match one() {
            Ok(note) => out!("{p}: signed with {}{note}", k.label),
            Err(e) => {
                failed += 1;
                say!("{p}: {e:#}");
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {} {what} not signed", files.len());
    }
    Ok(())
}

const REPLACED: &str = ", old signature replaced";

/// Tells of every file whether it is signed and was not changed since.
fn check(files: &[String]) -> Result<()> {
    if files.is_empty() {
        bail!("usage: espcrypt codesign check <program>");
    }
    for p in files {
        let data = read_file(p)?;
        let how = if esp::is(&data) {
            esp::check(&data).map(|k| k.map(|k| format!("; key digest {}", esp::key_digest(&k))))
        } else {
            windows::signed(&data).map(|s| s.then(String::new))
        };
        match how {
            Ok(Some(more)) => out!("{p}: signed, unchanged since{more}"),
            Ok(None) => out!("{p}: not signed"),
            Err(e) => out!("{p}: NOT valid: {e:#}"),
        }
    }
    Ok(())
}

pub fn codesign(a: &[String], bs: &Boards) -> Result<()> {
    let f = parse_flags(a, "tsa desc", "no-timestamp check")?;
    if f.has("check") || f.arg(0) == "check" {
        return check(rest(&f.args, usize::from(f.arg(0) == "check")));
    }
    let files = rest(&f.args, 1);
    if files.is_empty() {
        bail!("usage: espcrypt codesign <key> <program>... [--no-timestamp] [--tsa <url>] [--desc <text>]");
    }
    let b = unlocked_board(bs, "")?;
    let all = b.dev.list_keys()?;
    let k = find(&all, f.arg(0))?;
    if !k.private {
        bail!("only the public part of {} is stored", k.label);
    }
    if firmware(files)? {
        if !esp::suitable(&k.public) {
            bail!("secure boot needs an RSA key of 3072 bits");
        }
        let st = b.st();
        if !st.pss {
            bail!("the board runs firmware {}, which cannot sign ESP32 firmware yet; update it first (espcrypt update)", st.version);
        }
        return each(files, &k, "files", |data| {
            let (signed, r) = esp::sign(data, &k.public, |digest| b.dev.sign_pss(&k, digest))?;
            Ok((signed, if r.replaced { REPLACED.into() } else { String::new() }))
        });
    }
    let c = certificate(&k);
    let c = windows::check_certificate(c.as_ref())?;
    let known = certificates(&all);
    let chain: Vec<Certificate> = certs::above(c, &known).into_iter().cloned().collect();
    let tsa = if f.has("no-timestamp") { "" } else { f.get("tsa", windows::TIMESTAMP_URL) };
    let o = windows::Options { chain: &chain, timestamp_url: tsa, description: f.val("desc"), ..Default::default() };
    each(files, &k, "programs", |data| {
        let (signed, r) = windows::sign(data, Some(c), &*b.dev.key_signer(&k), &o)?;
        let time = if r.timestamped { ", timestamped" } else { "" };
        Ok((signed, format!("{time}{}", if r.replaced { REPLACED } else { "" })))
    })
}

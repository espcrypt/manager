//! Keys & certificates, and signing files, programs and firmware with them.

use super::agent::comment;
use super::*;
use crate::board::Key;
use crate::certs::{self, Certificate, pkcs12};
use crate::errors::{Known, is, says, text};
use crate::keys::{self, Alg, Hash, PublicKey};
use crate::sign::{self, esp, pgp, windows};
use crate::util::{base, safe_file_name, size_text, stem, write_file};
use anyhow::{Context, anyhow, bail};
use zeroize::Zeroizing;

/// What is in a key file or pasted text, before it is stored.
#[derive(Clone, Debug, Default)]
pub struct KeyFile {
    pub name: String,
    pub needs_passphrase: bool,
    pub private: bool,
    pub kind: String,
    pub has_cert: bool,
    pub error: String,
}

/// A key that can sign Windows programs, or why it cannot.
#[derive(Clone, Debug)]
pub struct ProgramKey {
    pub id: i64,
    pub label: String,
    pub kind: String,
    pub subject: String,
    pub issuer: String,
    pub until: String,
    pub self_signed: bool,
    pub problem: String,
}

/// A key that can sign ESP32 firmware.
#[derive(Clone, Debug)]
pub struct FirmwareKey {
    pub id: i64,
    pub label: String,
    /// What a board with secure boot keeps of this key.
    pub digest: String,
}

/// The outcome for one file.
#[derive(Clone, Debug, Default)]
pub struct SignedFile {
    pub name: String,
    pub path: String,
    pub ok: bool,
    pub message: String,
    pub timestamped: bool,
}

/// How the board answered a question before a dangerous step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmed {
    Yes,
    /// There is no board to ask, or it cannot: ask on the screen.
    NotHere,
}

const PUBLIC_ONLY: &str = "only the public part of this key is stored, so it cannot sign";
const NAME: &str = "give the key a name";

pub(super) fn old_firmware(e: anyhow::Error) -> anyhow::Error {
    if says(&e, "unknown command") {
        return anyhow!("this espvault's firmware has no RSA keys yet; update its firmware first");
    }
    e
}

fn describe(data: &[u8], name: &str) -> KeyFile {
    let name = name.to_string();
    match keys::parse(data, "") {
        Err(e) if is(&e, Known::PassphraseNeeded) => KeyFile { name, needs_passphrase: true, private: true, ..Default::default() },
        Err(e) => KeyFile { name, error: text(&e), ..Default::default() },
        Ok(p) => {
            let better = !p.comment.is_empty() && (name.is_empty() || name.ends_with(".pub"));
            let name = if better { p.comment.clone() } else { name };
            KeyFile { name, private: p.private, kind: p.public.name(), has_cert: p.cert.is_some(), ..Default::default() }
        }
    }
}

fn certificate(k: &Key) -> Option<Certificate> {
    Certificate::parse(k.cert.as_ref()?).ok()
}

fn certificates(keys: &[Key]) -> Vec<Certificate> {
    keys.iter().filter_map(certificate).collect()
}

/// For programs, whatever they call it.
fn cert_files(f: Files) -> Files {
    f.only("Certificates (*.crt, *.cer, *.pem, *.der)", "*.crt;*.cer;*.pem;*.der;*")
}

impl App {
    fn key_board(&self) -> Result<Arc<Entry>> {
        let e = self.chosen_board()?;
        if let Some(st) = e.device.last_status(secs(60)).filter(|s| !s.version.is_empty() && !s.rsa_keys) {
            bail!("{} runs firmware {}, which has no RSA keys yet; update its firmware first", e.label, st.version);
        }
        Ok(e)
    }

    pub fn keys(&self) -> Result<Vec<Key>> {
        self.key_board()?.device.list_keys().map_err(old_firmware)
    }

    pub(super) fn find_key(&self, id: i64) -> Result<(Arc<Entry>, Key)> {
        let e = self.key_board()?;
        let all = e.device.list_keys().map_err(old_firmware)?;
        Ok((e, all.into_iter().find(|k| k.id == id).context("that key is no longer on the board")?))
    }

    fn signing_key(&self, id: i64) -> Result<(Arc<Entry>, Key)> {
        let (e, k) = self.find_key(id)?;
        if !k.private {
            bail!(PUBLIC_ONLY);
        }
        Ok((e, k))
    }

    /// The kinds of keys that the chosen board makes; only RSA on older firmware.
    pub fn key_kinds(&self) -> Vec<Alg> {
        let st = self.active().and_then(|e| e.device.last_status(secs(60)));
        let l: Vec<Alg> = st.iter().flat_map(|s| &s.key_types).filter_map(|t| Alg::from_id(t)).collect();
        if l.is_empty() { vec![Alg::Rsa] } else { l }
    }

    /// bits is for RSA only.
    pub fn new_key(&self, label: &str, alg: Alg, bits: i64) -> Result<Key> {
        let label = label.trim();
        if label.is_empty() {
            bail!(NAME);
        }
        let e = self.key_board()?;
        if !self.key_kinds().contains(&alg) {
            bail!("this firmware makes no {} keys yet; update it first", alg.name(bits));
        }
        let start = Instant::now();
        let (k, ms) = e.device.generate_key(label, alg, bits).map_err(|x| {
            say!(self, "error", "Key generation failed: {x:#}");
            old_firmware(x)
        })?;
        let (board, all) = (ms as f64 / 1000.0, start.elapsed().as_secs_f64());
        say!(self, "info", "{} key {label:?} made on {} in {board:.1} s ({all:.1} s with the transfer)", k.public.name(), e.label);
        Ok(k)
    }

    /// Lets the user choose a key file and tells what is in it. The file stays
    /// here until it is stored.
    pub fn pick_key_file(&self) -> Result<KeyFile> {
        let all = "*.pem;*.der;*.key;*.pub;*.crt;*.cer;id_*;*";
        let path = self.pick(Files::new("Choose a key").only("Keys (*.pem, *.der, *.key, *.pub, id_*, *.crt)", all))?;
        let data = Zeroizing::new(std::fs::read(&path)?);
        if data.len() > 64 * 1024 {
            bail!("this file is too large to be a key");
        }
        let f = describe(&data, stem(&path));
        *self.picked_key.lock() = data;
        Ok(f)
    }

    pub fn describe_key(&self, pasted: &str) -> KeyFile {
        describe(pasted.as_bytes(), "")
    }

    pub fn forget_picked_key(&self) {
        *self.picked_key.lock() = Zeroizing::default();
    }

    /// Stores a pasted key, or the file that was picked.
    pub fn import_key(&self, label: &str, pasted: Option<&str>, passphrase: &str) -> Result<Key> {
        let label = label.trim();
        if label.is_empty() {
            bail!(NAME);
        }
        let data = pasted.map_or_else(|| self.picked_key.lock().clone(), |t| Zeroizing::new(t.as_bytes().to_vec()));
        if data.is_empty() {
            bail!("choose a key file first");
        }
        let p = keys::parse(&data, passphrase)?;
        let e = self.key_board()?;
        let mut k = e.device.import_key(label, &p.der).map_err(|x| {
            say!(self, "error", "Key import failed: {x:#}");
            old_firmware(x)
        })?;
        k.private = p.private;
        let kind = if p.private { "private" } else { "public" };
        say!(self, "info", "{} {kind} key {label:?} stored on {}", k.public.name(), e.label);
        if let Some(c) = &p.cert {
            match e.device.set_certificate(&k, Some(c)) {
                Err(x) => say!(self, "warn", "The certificate in the file was not attached: {x:#}"),
                Ok(()) => {
                    say!(self, "info", "Certificate attached to {label:?}");
                    k.cert = p.cert.clone();
                }
            }
        }
        if pasted.is_none() {
            self.forget_picked_key();
        }
        Ok(k)
    }

    pub fn rename_key(&self, id: i64, label: &str) -> Result<()> {
        if label.trim().is_empty() {
            bail!(NAME);
        }
        self.find_key(id)?.0.device.rename_data_object(id, label.trim())
    }

    pub fn delete_key(&self, id: i64) -> Result<()> {
        let (e, k) = self.find_key(id)?;
        e.device.delete_data_object(id)?;
        say!(self, "warn", "{} key {:?} deleted from {}", k.public.name(), k.label, e.label);
        Ok(())
    }

    /// Saves the public key as PEM, or as a line for OpenSSH.
    pub fn export_public(&self, id: i64, ssh: bool) -> Result<String> {
        let (_, k) = self.find_key(id)?;
        let (end, data) = if ssh { (".pub", k.public.openssh(&comment(&k.label)) + "\n") } else { (".pem", k.public.pem()) };
        self.save_as(Files::new("Export public key").named(safe_file_name(&k.label) + end), data.as_bytes())
    }

    /// Saves the private key, without a passphrase, as PKCS#8 or for OpenSSH. The
    /// file is chosen first; then the board asks for BOOT before it hands the
    /// key out.
    pub fn export_private(&self, id: i64, ssh: bool) -> Result<String> {
        let (e, k) = self.find_key(id)?;
        if !k.private {
            bail!("only the public part of this key is stored");
        }
        if let Some(st) = e.device.last_status(secs(60)).filter(|s| !s.version.is_empty() && !s.rsa_export) {
            bail!("firmware {} cannot export private keys yet; update its firmware first", st.version);
        }
        let end = match k.public.alg() {
            _ if !ssh => ".key.pem",
            Alg::Rsa => ".id_rsa",
            Alg::Ed25519 => ".id_ed25519",
            Alg::P256 | Alg::P384 => ".id_ecdsa",
        };
        let path = self.choose_new(Files::new("Export private key").named(safe_file_name(&k.label) + end))?;
        say!(self, "info", "Exporting the private key {:?}: press BOOT on the board, then hold BOOT for 2 seconds", k.label);
        let der = self.private_key(&e, &k)?;
        let out = if ssh { keys::openssh_private(&der, &comment(&k.label))? } else { Zeroizing::new(crate::asn1::pem("PRIVATE KEY", &der)) };
        write_file(path.as_ref(), out.as_bytes())?;
        say!(self, "warn", "Private key {:?} saved unencrypted to {path}", k.label);
        Ok(path)
    }

    fn private_key(&self, e: &Entry, k: &Key) -> Result<Zeroizing<Vec<u8>>> {
        e.device.export_private_key(k).map_err(|x| {
            if says(&x, "unknown command") { anyhow!("this firmware cannot export private keys yet; update it first") } else { x }
        })
    }

    /// Signs a file and saves the signature next to it as .sig: RSA PKCS#1 v1.5
    /// or ECDSA over SHA-256 (SHA-384 for P-384), Ed25519 over the SHA-512 of the
    /// file.
    pub fn sign_file(&self, id: i64) -> Result<String> {
        let (e, k) = self.signing_key(id)?;
        let path = self.pick(Files::new("Choose a file to sign").in_place())?;
        let data = std::fs::read(&path)?;
        let sig = match k.public.alg() {
            Alg::Ed25519 => e.device.sign_message(&k, &Hash::Sha512.of(&data)),
            Alg::P384 => e.device.sign_digest(&k, Hash::Sha384, &Hash::Sha384.of(&data)),
            _ => e.device.sign_digest(&k, Hash::Sha256, &Hash::Sha256.of(&data)),
        };
        let out = path.clone() + ".sig";
        write_file(out.as_ref(), &sig.map_err(old_firmware)?)?;
        let check = match k.public.alg() {
            Alg::Ed25519 => "Ed25519 over the SHA-512 of the file".into(),
            alg => {
                let hash = if alg == Alg::P384 { "sha384" } else { "sha256" };
                format!("check: openssl dgst -{hash} -verify key.pem -signature {} {}", base(&out), base(&path))
            }
        };
        say!(self, "info", "Signed {} with {:?} ({check})", base(&path), k.label);
        Ok(out)
    }

    /// Checks a file against its signature: the .sig next to it, or one that the
    /// user chooses.
    pub fn verify_file(&self, id: i64) -> Result<String> {
        let (_, k) = self.find_key(id)?;
        let file = self.pick(Files::new("Choose the signed file"))?;
        let next = file.clone() + ".sig";
        let sig = if std::path::Path::new(&next).exists() { next } else { self.pick(Files::new("Choose its signature (.sig)"))? };
        sign::verify_file(&k.label, &k.public, file.as_ref(), sig.as_ref())
    }

    /// Asks the chosen board for BOOT pressed and then held, before a dangerous
    /// step.
    pub fn confirm_on_board(&self) -> Result<Confirmed> {
        let Some((e, st)) = self.active().and_then(|e| Some((e.clone(), e.device.last_status(secs(60))?))) else { return Ok(Confirmed::NotHere) };
        if !st.danger_confirm {
            return Ok(Confirmed::NotHere);
        }
        if st.skip_confirm {
            return Ok(Confirmed::Yes);
        }
        say!(self, "info", "Waiting for the board: press BOOT, then hold BOOT for 2 seconds");
        match e.device.danger_confirm() {
            Err(x) if says(&x, "unknown command") => Ok(Confirmed::NotHere),
            r => r.map(|()| Confirmed::Yes),
        }
    }

    // ---- PGP ----

    pub fn pgp_key(&self, id: i64) -> Result<pgp::Key> {
        let (e, k) = self.find_key(id)?;
        pgp::public_key(&e.device, &k).map_err(old_firmware)
    }

    pub fn export_pgp_key(&self, id: i64) -> Result<String> {
        let (e, k) = self.find_key(id)?;
        let key = pgp::public_key(&e.device, &k).map_err(old_firmware)?;
        self.save_as(Files::new("Export PGP public key").named(safe_file_name(&k.label) + ".asc"), key.armored.as_bytes())
    }

    pub fn pgp_sign(&self, id: i64, message: &str) -> Result<String> {
        let (e, k) = self.find_key(id)?;
        pgp::sign(&e.device, &k, message).map_err(old_firmware)
    }

    pub fn pgp_verify(&self, message: &str) -> Result<pgp::Checked> {
        pgp::verify(&self.keys()?, message)
    }

    // ---- Certificates ----

    fn cert_board(&self, id: i64) -> Result<(Arc<Entry>, Key)> {
        let (e, k) = self.find_key(id)?;
        if let Some(st) = e.device.last_status(secs(60)).filter(|s| !s.version.is_empty() && !s.certificates) {
            bail!("firmware {} keeps no certificates yet; update its firmware first", st.version);
        }
        Ok((e, k))
    }

    fn attach(&self, e: &Entry, k: &Key, c: &Certificate) -> Result<certs::View> {
        e.device.set_certificate(k, Some(&c.raw)).map_err(old_firmware)?;
        Ok(certs::view(c))
    }

    /// Makes a certificate request and saves it, to hand to a CA.
    pub fn request_certificate(&self, id: i64, r: &certs::Request) -> Result<String> {
        let (e, k) = self.signing_key(id)?;
        let der = certs::request(&*e.device.key_signer(&k), r).map_err(old_firmware)?;
        let name = safe_file_name(&r.common_name) + ".csr";
        let path = self.save_as(Files::new("Save certificate request").named(name), crate::asn1::pem("CERTIFICATE REQUEST", &der).as_bytes())?;
        say!(self, "info", "Certificate request for {:?} made with key {:?}", r.common_name, k.label);
        Ok(path)
    }

    /// Makes a certificate for a key, signed by itself or by a CA key on this
    /// board, and attaches it.
    pub fn make_certificate(&self, id: i64, ca: Option<i64>, r: &certs::Request) -> Result<certs::View> {
        let (e, k) = self.cert_board(id)?;
        let c = match ca {
            None if !k.private => bail!(PUBLIC_ONLY),
            None => {
                let c = certs::self_signed(&*e.device.key_signer(&k), r).map_err(old_firmware)?;
                let kind = if r.ca { "CA certificate" } else { "Self-signed certificate" };
                say!(self, "info", "{kind} for {:?} made with key {:?}", r.common_name, k.label);
                c
            }
            Some(ca) => {
                let (_, ca) = self.signing_key(ca)?;
                let c = certs::issue(certificate(&ca).as_ref(), &*e.device.key_signer(&ca), &k.public, r).map_err(old_firmware)?;
                say!(self, "info", "Certificate for {:?} signed by CA {:?}, for key {:?}", r.common_name, ca.label, k.label);
                c
            }
        };
        self.attach(&e, &k, &c)
    }

    /// Lets the user pick a certificate request, signs it with a CA key and saves
    /// the certificate, with that of the CA after it.
    pub fn sign_request(&self, ca: i64, r: &certs::Request) -> Result<String> {
        let (e, ca) = self.signing_key(ca)?;
        let pick = Files::new("Choose a certificate request").only("Certificate requests (*.csr, *.pem, *.req)", "*.csr;*.pem;*.req;*.der;*");
        let data = std::fs::read(self.pick(pick)?)?;
        let own = certificate(&ca);
        let (c, _) = certs::sign_request(own.as_ref(), &*e.device.key_signer(&ca), &data, r).map_err(old_firmware)?;
        let name = Some(c.subject.common()).filter(|n| !n.is_empty()).unwrap_or("certificate");
        let both = c.pem() + &own.map(|o| o.pem()).unwrap_or_default();
        let path = self.save_as(cert_files(Files::new("Save the signed certificate").named(safe_file_name(name) + ".crt")), both.as_bytes())?;
        say!(self, "info", "Certificate request of {name:?} signed by CA {:?}", ca.label);
        Ok(path)
    }

    /// Attaches a certificate to its key, pasted or from a file.
    pub fn import_certificate(&self, id: i64, pasted: Option<&str>) -> Result<certs::View> {
        let data = match pasted {
            Some(t) => t.as_bytes().to_vec(),
            None => std::fs::read(self.pick(cert_files(Files::new("Choose the certificate")))?)?,
        };
        let (e, k) = self.cert_board(id)?;
        let all = certs::parse_all(&data)?;
        let c = certs::find_for(&all, &k.public).with_context(|| format!("none of the certificates here belongs to key {:?}", k.label))?;
        let v = self.attach(&e, &k, c)?;
        say!(self, "info", "Certificate {:?} attached to key {:?}", c.subject.common(), k.label);
        Ok(v)
    }

    /// The key stays.
    pub fn remove_certificate(&self, id: i64) -> Result<()> {
        let (e, k) = self.cert_board(id)?;
        e.device.set_certificate(&k, None).map_err(old_firmware)?;
        say!(self, "warn", "Certificate removed from key {:?}", k.label);
        Ok(())
    }

    /// Saves the certificate of a key as "pem", "der" or "chain", which has the CA
    /// certificates on the board above it too.
    pub fn export_certificate(&self, id: i64, format: &str) -> Result<String> {
        let (e, k) = self.find_key(id)?;
        let c = certificate(&k).context("this key has no certificate")?;
        let name = safe_file_name(Some(c.subject.common()).filter(|n| !n.trim().is_empty()).unwrap_or(&k.label));
        let (title, end, data) = match format {
            "der" => ("Export certificate", ".cer", c.raw.clone()),
            "chain" => {
                let known = certificates(&e.device.list_keys()?);
                let all: String = std::iter::once(&c).chain(certs::above(&c, &known)).map(Certificate::pem).collect();
                ("Export certificate chain", "-chain.pem", all.into_bytes())
            }
            _ => ("Export certificate", ".crt", c.pem().into_bytes()),
        };
        self.save_as(cert_files(Files::new(title).named(name + end)), &data)
    }

    /// Saves a key with its certificate and those above it as a .p12 file, which
    /// Windows, macOS, browsers and mail programs take.
    pub fn export_p12(&self, id: i64, password: &str) -> Result<String> {
        let (e, k) = self.find_key(id)?;
        let c = certificate(&k).context("a .p12 file needs a certificate; make or import one for this key first")?;
        if !k.private {
            bail!("only the public part of this key is stored");
        }
        if password.len() < 8 {
            bail!("give the .p12 file a password of at least 8 characters");
        }
        let name = safe_file_name(&k.label) + ".p12";
        let path = self.choose_new(Files::new("Export key and certificate (.p12)").named(name).only("PKCS#12 (*.p12, *.pfx)", "*.p12;*.pfx"))?;
        let known = certificates(&e.device.list_keys()?);
        say!(self, "info", "Exporting {:?} as .p12: press BOOT on the board, then hold BOOT for 2 seconds", k.label);
        let der = self.private_key(&e, &k)?;
        write_file(path.as_ref(), &pkcs12::encode(&der, &c, &certs::above(&c, &known), password))?;
        say!(self, "warn", "Key {:?} with its certificate saved to {} (protected with the password)", k.label, base(&path));
        Ok(path)
    }

    /// Checks a certificate file against the CA certificates on this espvault.
    pub fn verify_certificate(&self) -> Result<certs::Check> {
        let data = std::fs::read(self.pick(cert_files(Files::new("Choose a certificate to check")))?)?;
        Ok(certs::verify(&certs::parse_all(&data)?, &certificates(&self.keys()?)))
    }

    // ---- Programs and firmware ----

    /// The keys with a certificate, and whether each can sign Windows programs.
    pub fn program_keys(&self) -> Result<Vec<ProgramKey>> {
        let one = |k: Key| {
            let c = certificate(&k)?;
            let problem = match windows::check_certificate(Some(&c)) {
                _ if !k.private => "only the public key is stored".into(),
                Err(e) => text(&e),
                Ok(_) => String::new(),
            };
            Some(ProgramKey {
                id: k.id,
                kind: k.public.name(),
                subject: c.subject.common().into(),
                issuer: c.issuer.common().into(),
                until: time::date(c.not_after),
                self_signed: c.issuer.raw == c.subject.raw,
                label: k.label,
                problem,
            })
        };
        Ok(self.keys()?.into_iter().filter_map(one).collect())
    }

    fn sign_each(&self, k: &Key, paths: Vec<String>, max: u64, too_large: &str, sign: impl Fn(&[u8]) -> Result<(Vec<u8>, bool, bool)>) -> Vec<SignedFile> {
        let one = |path: &str| -> Result<(bool, bool)> {
            if std::fs::metadata(path)?.len() > max {
                bail!(too_large.to_string());
            }
            let (signed, replaced, timestamped) = sign(&std::fs::read(path)?)?;
            replace(path, &signed).context("could not replace the file (is the program running?)")?;
            Ok((replaced, timestamped))
        };
        let each = |path: String| {
            let mut f = SignedFile { name: base(&path).into(), ..Default::default() };
            match one(&path) {
                Ok((replaced, timestamped)) => {
                    (f.ok, f.timestamped) = (true, timestamped);
                    f.message = if replaced { "signed (the old signature was replaced)" } else { "signed" }.into();
                    say!(self, "info", "[Code signing] {} signed with {:?}{}", f.name, k.label, if timestamped { " (timestamped)" } else { "" });
                }
                Err(e) => {
                    f.message = text(&e);
                    say!(self, "error", "[Code signing] {}: {}", f.name, f.message);
                }
            }
            f.path = path;
            f
        };
        paths.into_iter().map(each).collect()
    }

    /// Lets the user pick Windows programs and signs them in place. Without a
    /// timestamp service they are signed without a timestamp.
    pub fn sign_programs(&self, id: i64, timestamp_url: &str, description: &str) -> Result<Vec<SignedFile>> {
        let (e, k) = self.signing_key(id)?;
        let c = certificate(&k);
        let c = windows::check_certificate(c.as_ref())?;
        let all = "*.exe;*.dll;*.sys;*.efi;*.ocx;*.scr;*.cpl;*.drv;*.mui";
        let pick = Files::new("Choose programs to sign").in_place().only("Windows programs (*.exe, *.dll, *.sys, *.efi, *.ocx, *.scr, *.cpl)", all);
        let paths = self.pick_many(pick)?;
        let known = certificates(&e.device.list_keys().map_err(old_firmware)?);
        let chain: Vec<Certificate> = certs::above(c, &known).into_iter().cloned().collect();
        let signer = e.device.key_signer(&k);
        let how = windows::Options { chain: &chain, timestamp_url: timestamp_url.trim(), description: description.trim(), url: "" };
        Ok(self.sign_each(&k, paths, 1 << 30, "larger than 1 GB", |b| {
            let (signed, o) = windows::sign(b, Some(c), &*signer, &how)?;
            Ok((signed, o.replaced, o.timestamped))
        }))
    }

    pub fn firmware_keys(&self) -> Result<Vec<FirmwareKey>> {
        let good = |k: &Key| k.private && esp::suitable(&k.public);
        Ok(self.keys()?.into_iter().filter(good).map(|k| FirmwareKey { id: k.id, digest: esp::key_digest(&k.public), label: k.label }).collect())
    }

    /// Lets the user pick ESP32 firmware and signs it in place, for secure boot.
    pub fn sign_firmware(&self, id: i64) -> Result<Vec<SignedFile>> {
        let (e, k) = self.signing_key(id)?;
        if !esp::suitable(&k.public) {
            bail!("secure boot needs an RSA key of 3072 bits");
        }
        if !e.device.status()?.pss {
            bail!("the firmware on your espvault cannot sign ESP32 firmware yet; update it first");
        }
        let paths = self.pick_many(Files::new("Choose ESP32 firmware to sign").in_place().only("ESP32 firmware (*.bin)", "*.bin"))?;
        let large = format!("larger than {}", size_text(esp::MAX_SIZE as i64));
        Ok(self.sign_each(&k, paths, esp::MAX_SIZE, &large, |b| {
            let (signed, o) = esp::sign(b, &k.public, |digest| e.device.sign_pss(&k, digest))?;
            Ok((signed, o.replaced, false))
        }))
    }

    /// Tells whether a program or firmware is signed and unchanged since.
    pub fn check_program(&self) -> Result<SignedFile> {
        let path = self.pick(Files::new("Choose a program to check"))?;
        let data = std::fs::read(&path)?;
        let (ok, message) = if esp::is(&data) { self.check_firmware(&data) } else { check_windows(&data)? };
        Ok(SignedFile { name: base(&path).into(), path, ok, message, timestamped: false })
    }

    fn check_firmware(&self, data: &[u8]) -> (bool, String) {
        let key: PublicKey = match esp::check(data) {
            Ok(None) => return (false, "not signed".into()),
            Err(e) => return (false, format!("NOT valid: {e:#}")),
            Ok(Some(k)) => k,
        };
        let digest = esp::key_digest(&key);
        (true, match self.firmware_keys() {
            Err(_) => "signed and unchanged since; unlock your espvault to see whether the key is yours".into(),
            Ok(l) => match l.into_iter().find(|k| k.digest == digest) {
                Some(k) => format!("signed and unchanged since, with your key {}", k.label),
                None => "signed and unchanged since, with a key that is not on your espvault".into(),
            },
        })
    }
}

fn check_windows(data: &[u8]) -> Result<(bool, String)> {
    let now = time::minute(crate::util::unix_now());
    Ok(match windows::signed(data) {
        Err(e) if says(&e, "changed after") => (false, format!("NOT valid: {e:#}")),
        Err(e) => return Err(e),
        Ok(false) => (false, "not signed".into()),
        Ok(true) => (
            true,
            format!("signed and unchanged since (checked {}); Windows checks who signed it under Properties > Digital Signatures", &now[11..]),
        ),
    })
}

/// Writes a file over another one, and keeps who may use it.
fn replace(path: &str, data: &[u8]) -> Result<()> {
    let part = format!("{path}.signing");
    let done = std::fs::write(&part, data)
        .and_then(|()| std::fs::set_permissions(&part, std::fs::metadata(path)?.permissions()))
        .and_then(|()| std::fs::rename(&part, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    Ok(done?)
}

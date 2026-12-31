//! An espvault on USB and everything it can be asked. The same as the Device of
//! the app, but without a thread that waits.

use crate::cable::Cable;
use crate::port::SerialPort;
use crate::wait::{now, secs, sleep, within};
use anyhow::{Context, Result, anyhow, bail};
use espcrypt_shared::board::keys::{Signed, Wire, first, spki};
use espcrypt_shared::board::{
    CardError, CardFile, CardSpace, DataObject, HardenState, Key, LedSettings, Out, Received, Request, SlotEntry, SshKey, Status, cable,
    card, has_led, match_response, on_off, or_unknown, patience, req, send_error, unknown_command,
};
use espcrypt_shared::errors::Known;
use espcrypt_shared::keys::{Alg, Hash, PublicKey, certificate_key, public_of, ssh_hash, ssh_signature};
use espcrypt_shared::passkey;
use espcrypt_shared::passwords::Passwords;
use espcrypt_shared::util::{b64, unb64, unix_now};
use futures_util::lock::Mutex;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_RESPONSE: usize = 1 << 20;
/// Of what goes over in parts.
const PART: usize = 6144;
const SILENT: &str = "ESP32 did not respond; check that espcrypt firmware is running";

/// What came of the line, and the number of the last piece on it.
#[derive(Default)]
struct Line {
    pending: Vec<u8>,
    piece: u8,
}

pub struct Board {
    pub cable: Rc<Cable>,
    line: Mutex<Line>,
    id: Cell<u64>,
    last: RefCell<Status>,
}

impl Board {
    /// Opens a port. What is behind it was not asked anything yet.
    pub async fn open(port: &SerialPort) -> Result<Rc<Board>> {
        let cable = Cable::open(port, if port.bridge() { 460_800 } else { 115_200 }).await?;
        // Not the numbers of a page that was here before: an answer to that one
        // can still come.
        let id = Cell::new(now() as u64 & 0x3fff_ffff);
        Ok(Rc::new(Board { cable, line: Mutex::default(), id, last: RefCell::default() }))
    }

    pub async fn close(&self) {
        self.cable.close().await;
    }

    pub fn gone(&self) -> bool {
        self.cable.gone()
    }

    /// It is at work on something.
    pub fn busy(&self) -> bool {
        self.line.try_lock().is_none()
    }

    pub fn last(&self) -> Status {
        self.last.borrow().clone()
    }

    /// Starts a board that turned itself off, or that does not answer. Only for
    /// one behind a USB chip: there the lines of the port go to its reset.
    pub async fn wake(&self) {
        self.cable.dtr(false).await;
        self.cable.rts(true).await;
        sleep(100).await;
        self.cable.rts(false).await;
    }

    async fn next_line(&self, line: &mut Line, limit: Duration) -> Result<Option<Vec<u8>>> {
        if !line.pending.contains(&b'\n') {
            line.pending.extend(self.cable.read(limit).await.map_err(|e| anyhow!("reading ESP32 response failed: {e}"))?);
            if line.pending.len() > MAX_RESPONSE {
                line.pending.clear();
                bail!("espcrypt response is too large");
            }
        }
        let Some(at) = line.pending.iter().position(|b| *b == b'\n') else { return Ok(None) };
        let out = line.pending[..at].trim_ascii().to_vec();
        line.pending.drain(..=at);
        Ok(Some(out))
    }

    pub async fn call(&self, mut q: Request<'_>) -> Result<Value> {
        let mut line = self.line.lock().await;
        self.id.set(self.id.get() + 1);
        q.id = self.id.get();
        let wire = Zeroizing::new(serde_json::to_vec(&q)?);
        let limit = if q.command == "status" { secs(2) } else { secs(10) };
        line.pending.clear();
        // The status tells whether the board knows pieces.
        if q.command == "status" || !self.last.borrow().pieces {
            self.cable.write(&Zeroizing::new([&wire[..], b"\n"].concat()), limit).await?;
        } else {
            for piece in cable::pieces(&wire, &mut line.piece) {
                if let Some(answer) = self.send_piece(&mut line, &piece, q.id, limit).await? {
                    return answer;
                }
            }
        }
        let end = now() + patience(&q).as_millis() as f64;
        while now() < end {
            if let Some(answer) = self.next_line(&mut line, secs(1)).await?.and_then(|l| match_response(&l, q.id)) {
                return answer;
            }
        }
        bail!(SILENT)
    }

    /// Sends one until the board has it. It gives the answer to the whole
    /// question when that comes first.
    async fn send_piece(&self, line: &mut Line, piece: &cable::Piece, id: u64, limit: Duration) -> Result<Option<Result<Value>>> {
        for _ in 0..cable::TRIES {
            self.cable.write(&piece.wire, limit).await?;
            let end = now() + cable::AGAIN_AFTER.as_millis() as f64;
            while now() < end {
                let left = Duration::from_millis((end - now()).max(1.0) as u64);
                let Some(l) = self.next_line(line, left).await? else { continue };
                match piece.said(&l) {
                    cable::Said::Has => return Ok(None),
                    cable::Said::Again => break,
                    cable::Said::Else => {}
                }
                if let Some(answer) = match_response(&l, id) {
                    return Ok(Some(answer));
                }
            }
        }
        bail!(SILENT)
    }

    /// Asks something of which the answer matters.
    pub async fn ask<T: DeserializeOwned>(&self, q: Request<'_>) -> Result<T> {
        let v = self.call(q).await?;
        Ok(serde_json::from_value(if v.is_null() { Value::Object(Default::default()) } else { v })?)
    }

    pub async fn run(&self, q: Request<'_>) -> Result<()> {
        self.call(q).await.map(drop)
    }

    pub async fn status(&self) -> Result<Status> {
        let mut st: Status = self.ask(req("status")).await?;
        if (st.totp || st.usage) && !st.clock_set && !st.recovery {
            st.clock_set = self.run(Request { time: unix_now(), ..req("set_time") }).await.is_ok();
        }
        *self.last.borrow_mut() = st.clone();
        Ok(st)
    }

    /// Reads data the board sends in pieces, with its revision.
    async fn read_parts(&self, command: &str, bad: &'static str) -> Result<(Zeroizing<Vec<u8>>, u32)> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Part {
            data: String,
            offset: usize,
            total: usize,
            rev: u32,
        }
        let (mut out, mut rev, mut again) = (Zeroizing::new(Vec::<u8>::new()), 0, 3);
        loop {
            let p: Part = self.ask(Request { offset: Some(out.len()), ..req(command) }).await?;
            // Somebody changed it halfway: the parts would not fit together.
            if !out.is_empty() && p.rev != rev && again > 0 {
                (out, again) = (Zeroizing::default(), again - 1);
                continue;
            }
            rev = p.rev;
            let b = Zeroizing::new(unb64(&p.data).map_err(|_| anyhow!(bad))?);
            if p.offset != out.len() || (b.is_empty() && out.len() < p.total) {
                bail!(bad);
            }
            out.extend_from_slice(&b);
            if out.len() >= p.total {
                return Ok((out, p.rev));
            }
        }
    }

    async fn send_parts(&self, command: &str, data: &[u8], progress: &dyn Fn(usize, usize)) -> Result<()> {
        for (i, part) in data.chunks(PART).enumerate() {
            self.run(Request { offset: Some(i * PART), data: b64(part), ..req(command) }).await?;
            progress((i * PART + part.len()).min(data.len()), data.len());
        }
        Ok(())
    }

    async fn list_all<T: DeserializeOwned>(&self, command: &str, name: &str) -> Result<Vec<T>> {
        let (mut out, mut from) = (Vec::new(), 0);
        loop {
            let mut v = self.call(Request { offset: Some(from), ..req(command) }).await?;
            if let Some(items) = v.get_mut(name).map(Value::take)
                && !items.is_null()
            {
                out.extend(serde_json::from_value::<Vec<T>>(items)?);
            }
            match v.get("next").and_then(Value::as_u64) {
                Some(next) if next as usize > from => from = next as usize,
                _ => return Ok(out),
            }
        }
    }
}

/// The passphrase, and what the board keeps.
impl Board {
    /// With what somebody typed just now. When that is the wipe code the board
    /// says that it is wrong, and erases itself.
    pub async fn unlock_typed(&self, pin: &str) -> Result<()> {
        self.run(Request { pin, label: "typed", ..req("unlock") }).await
    }

    pub async fn unlock(&self, pin: &str) -> Result<()> {
        self.run(Request { pin, ..req("unlock") }).await
    }

    pub async fn lock(&self) -> Result<()> {
        self.run(req("lock")).await
    }

    pub async fn setup_pin(&self, pin: &str) -> Result<()> {
        self.run(Request { pin, ..req("setup_pin") }).await
    }

    pub async fn change_pin(&self, pin: &str, new_pin: &str) -> Result<()> {
        self.run(Request { pin, new_pin, ..req("change_pin") }).await
    }

    pub async fn set_wipe_code(&self, pin: &str, code: Option<&str>) -> Result<()> {
        self.run(Request { label: on_off(code.is_some()), pin, new_pin: code.unwrap_or_default(), ..req("wipe_code") }).await
    }

    /// Turns the passphrase off (pin is the current one, empty on a board that
    /// was never set up) or on again.
    pub async fn set_passphrase(&self, on: bool, pin: &str, new_pin: &str) -> Result<()> {
        self.run(Request { label: on_off(on), pin, new_pin, ..req("passphrase_mode") }).await
    }

    pub async fn set_confirm(&self, on: bool) -> Result<()> {
        self.run(Request { label: on_off(on), ..req("confirm_mode") }).await
    }

    pub async fn random(&self, size: usize) -> Result<Zeroizing<Vec<u8>>> {
        let out: Out = self.ask(Request { size: size as i64, ..req("random") }).await?;
        Ok(Zeroizing::new(unb64(&out.data)?))
    }

    pub async fn objects(&self) -> Result<Vec<DataObject>> {
        self.list_all("list", "objects").await
    }

    pub async fn create(&self, label: &str, app: &str, private: bool, content: &[u8]) -> Result<i64> {
        Ok(self.ask::<Out>(Request { label, app, private, data: b64(content), ..req("create") }).await?.id)
    }

    /// peek: only to show it, which does not count as a use.
    pub async fn read(&self, id: i64, peek: bool) -> Result<Zeroizing<Vec<u8>>> {
        let out: Out = self.ask(Request { object: id, peek, ..req("read") }).await?;
        Ok(Zeroizing::new(unb64(&out.data)?))
    }

    /// Any item: a keyfile, a key, a password of an app.
    pub async fn delete(&self, id: i64) -> Result<()> {
        self.run(Request { object: id, ..req("delete") }).await
    }

    pub async fn rename(&self, id: i64, label: &str) -> Result<()> {
        self.run(Request { object: id, label, ..req("rename") }).await
    }

    pub async fn slots(&self) -> Result<Vec<SlotEntry>> {
        self.ask::<Out>(req("slot_list")).await.map(|o| o.slots).map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    /// id 0 adds a new one, another id replaces that slot.
    pub async fn write_slot(&self, id: i64, label: &str, content: &[u8]) -> Result<()> {
        let q = Request { object: id, label, data: b64(content), ..req("slot_write") };
        self.run(q).await.map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    pub async fn delete_slot(&self, id: i64) -> Result<()> {
        self.run(Request { object: id, ..req("slot_delete") }).await.map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    pub async fn passwords(&self) -> Result<Passwords> {
        let read = self.read_parts("pw_read", "invalid password data from the espvault").await;
        let (data, rev) = read.map_err(|e| or_unknown(e, Known::NoPasswordStore))?;
        Ok(Passwords { rev, ..Passwords::decode(&data)? })
    }

    /// The board refuses it when they changed since that revision. 0 is any.
    async fn password_begin(&self, size: usize, rev: u32) -> Result<()> {
        let q = Request { size: size as i64, rev: rev.into(), ..req("pw_write_begin") };
        self.run(q).await.map_err(|e| or_unknown(e, Known::NoPasswordStore))
    }

    pub async fn save_passwords(&self, db: &mut Passwords, progress: &dyn Fn(usize, usize)) -> Result<()> {
        let data = Zeroizing::new(db.encode()?);
        self.password_begin(data.len(), db.rev).await?;
        self.send_parts("pw_write", &data, progress).await?;
        db.rev = self.ask::<Out>(req("pw_write_end")).await?.rev;
        Ok(())
    }
}

/// Backups.
impl Board {
    pub async fn export_container(&self) -> Result<(Vec<u8>, u32)> {
        let (data, rev) = self.read_parts("backup_export", "invalid backup data from the espvault").await?;
        Ok((data.to_vec(), rev))
    }

    pub async fn import_container(&self, data: &[u8], rev: u32, progress: &dyn Fn(usize, usize)) -> Result<()> {
        self.run(Request { size: data.len() as i64, rev: rev.into(), ..req("backup_import_begin") }).await?;
        self.send_parts("backup_import_write", data, progress).await?;
        self.run(req("backup_import_end")).await
    }

    pub async fn export_passkeys(&self) -> Result<(String, u32)> {
        self.ask::<Out>(req("passkey_export")).await.map(|o| (o.data, o.rev))
    }

    pub async fn export_slots(&self) -> Result<(String, i64)> {
        self.ask::<Out>(req("slot_export")).await.map(|o| (o.data, o.count))
    }

    /// passkey_import or slot_import, with what an export gave.
    pub async fn import(&self, command: &str, data: &str) -> Result<()> {
        self.run(Request { data: data.into(), ..req(command) }).await
    }

    /// The passwords as the board seals them for a backup, and their size.
    pub async fn export_passwords(&self) -> Result<(String, usize)> {
        let mut parts = Vec::new();
        loop {
            let at = parts.len() * PART;
            let q = Request { label: "wrap", offset: Some(at), ..req("pw_read") };
            let p: Out = self.ask(q).await.map_err(|e| or_unknown(e, Known::NoPasswordStore))?;
            if p.total == 0 {
                return Ok(Default::default());
            }
            parts.push(p.data);
            if at + PART >= p.total {
                return Ok((parts.join(","), p.total));
            }
        }
    }

    pub async fn import_passwords(&self, joined: &str, total: usize) -> Result<()> {
        self.password_begin(total, 0).await?;
        for (i, part) in joined.split(',').enumerate() {
            self.run(Request { label: "wrap", offset: Some(i * PART), data: part.into(), ..req("pw_write") }).await?;
        }
        self.run(req("pw_write_end")).await
    }
}

fn good(ok: bool, sig: Vec<u8>) -> Result<Vec<u8>> {
    if ok { Ok(sig) } else { bail!("the board's signature does not verify") }
}

/// Keys and certificates.
impl Board {
    pub async fn keys(&self) -> Result<Vec<Key>> {
        let wires: Vec<Wire> = self.list_all("rsa_list", "keys").await?;
        wires.into_iter().map(Key::try_from).collect()
    }

    /// Makes a key on the board; bits only for RSA.
    pub async fn generate_key(&self, label: &str, alg: Alg, bits: i64) -> Result<Key> {
        let q = Request { label, ..req("rsa_generate") };
        let w: Wire = self.ask(if alg == Alg::Rsa { Request { size: bits, ..q } } else { Request { app: alg.id(), ..q } }).await?;
        let public = spki(&w.public)?;
        if public.alg() != alg {
            bail!("asked for a {} key, the board made {} (update its firmware)", alg.name(bits), public.name());
        }
        Ok(Key {
            id: w.id,
            label: label.into(),
            private: true,
            origin: "generated".into(),
            public,
            cert: None,
            usage: Default::default(),
            ssh: false,
        })
    }

    /// Stores a key given as DER, see keys::parse. Gives its number.
    pub async fn import_key(&self, label: &str, der: &[u8]) -> Result<Key> {
        let w: Wire = self.ask(Request { label, data: b64(der), ..req("rsa_import") }).await?;
        Ok(Key {
            id: w.id,
            label: label.into(),
            private: false,
            origin: "imported".into(),
            public: spki(&w.public)?,
            cert: None,
            usage: Default::default(),
            ssh: false,
        })
    }

    pub async fn set_key_ssh(&self, id: i64, on: bool) -> Result<()> {
        self.run(Request { object: id, label: on_off(on), ..req("key_set_ssh") }).await
    }

    /// Attaches a certificate (DER) to a key, or removes it.
    pub async fn set_certificate(&self, key: &Key, cert: Option<&[u8]>) -> Result<()> {
        if let Some(der) = cert {
            if certificate_key(der).context("not a certificate")? != key.public {
                bail!("this certificate belongs to another key");
            }
            if der.len() > 4096 {
                bail!("the certificate is larger than 4 KB");
            }
        }
        self.run(Request { object: key.id, data: cert.map(b64).unwrap_or_default(), ..req("key_set_cert") }).await
    }

    async fn sign_raw(&self, key: &Key, data: &[u8]) -> Result<Vec<u8>> {
        unb64(&self.ask::<Signed>(Request { object: key.id, data: b64(data), ..req("rsa_sign") }).await?.signature)
    }

    /// Signs a digest (RSA: PKCS#1 v1.5, ECDSA: DER) and checks it with the
    /// public key.
    pub async fn sign_digest(&self, key: &Key, hash: Hash, digest: &[u8]) -> Result<Vec<u8>> {
        if key.public.alg() == Alg::Ed25519 {
            bail!("an Ed25519 key signs the message itself, not a digest");
        }
        let sig = self.sign_raw(key, digest).await?;
        good(key.public.verify_digest(hash, digest, &sig), sig)
    }

    /// Signs a message with an Ed25519 key (at most 8 KB).
    pub async fn sign_message(&self, key: &Key, message: &[u8]) -> Result<Vec<u8>> {
        let sig = self.sign_raw(key, message).await?;
        good(key.public.verify_message(message, &sig), sig)
    }

    /// What Signer::sign does, for any kind of key.
    pub async fn sign(&self, key: &Key, hash: Hash, message: &[u8]) -> Result<Vec<u8>> {
        if key.public.alg() == Alg::Ed25519 {
            return self.sign_message(key, message).await;
        }
        self.sign_digest(key, hash, &hash.of(message)).await
    }

    /// The signature with an SSH key, of a message: with the hash that SSH uses.
    /// The signature blob SSH expects. rsa names the RSA way to sign.
    pub async fn sign_ssh(&self, key: &SshKey, data: &[u8], rsa: &str) -> Result<Vec<u8>> {
        let hash = ssh_hash(&key.public, rsa)?;
        let sig = match (&key.key, hash) {
            (Some(k), Some(h)) => self.sign_digest(k, h, &h.of(data)).await?,
            (Some(k), None) => self.sign_message(k, data).await?,
            // Of the first kind, which are all P-256.
            (None, _) => {
                let digest = Hash::Sha256.of(data);
                let out: Signed = self.ask(Request { object: key.id, data: b64(&digest), ..req("ssh_sign") }).await?;
                match (unb64(&out.r), unb64(&out.s)) {
                    (Ok(r), Ok(s)) if r.len() == 32 && s.len() == 32 => {
                        use espcrypt_shared::asn1::{seq, uint};
                        let sig = seq(&[&uint(&r), &uint(&s)]);
                        good(key.public.verify_digest(Hash::Sha256, &digest, &sig), sig)?
                    }
                    _ => bail!("invalid signature from device"),
                }
            }
        };
        ssh_signature(&key.public, rsa, &sig)
    }

    /// The private key (PKCS#8 DER). The board gives it only after a yes there.
    pub async fn export_private_key(&self, key: &Key) -> Result<Zeroizing<Vec<u8>>> {
        if !key.private {
            bail!("only the public part of this key is stored");
        }
        let out: Signed = self.ask(Request { object: key.id, ..req("rsa_export") }).await?;
        let der = Zeroizing::new(unb64(&out.private).map_err(|_| anyhow!("the board sent an unreadable key"))?);
        if public_of(&der).ok().as_ref() != Some(&key.public) {
            bail!("the board sent a key that does not match its public key");
        }
        Ok(der)
    }

    pub async fn danger_confirm(&self) -> Result<()> {
        self.run(req("danger_confirm")).await
    }

    pub async fn ssh_keys(&self) -> Result<Vec<SshKey>> {
        let mut out = Vec::new();
        for w in self.list_all::<Wire>("ssh_list", "keys").await? {
            out.push(SshKey { id: w.id, public: first(&w.public)?, label: w.label, usage: w.usage, key: None });
        }
        out.extend(self.keys().await.unwrap_or_default().into_iter().filter(|k| k.ssh && k.private).map(SshKey::of));
        Ok(out)
    }

    pub async fn new_ssh_key(&self, label: &str, alg: Alg, bits: i64) -> Result<()> {
        if self.last.borrow().ssh_key_types.is_empty() {
            if alg != Alg::P256 {
                bail!("this board's firmware makes only ECDSA P-256 SSH keys; update it for {}", alg.name(bits));
            }
            return self.run(Request { label, ..req("ssh_generate") }).await;
        }
        let k = self.generate_key(label, alg, bits).await?;
        self.set_key_ssh(k.id, true).await
    }

    /// A key pair for something that somebody will send: the id and the public
    /// half.
    pub async fn new_receive_code(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let o: Received = self.ask(req("send_key")).await.map_err(send_error)?;
        Ok((unb64(&o.id)?, unb64(&o.public)?))
    }

    /// The key of one file that was sent to this board.
    pub async fn receive_key(&self, id: &[u8], sender: &[u8]) -> Result<Vec<u8>> {
        let q = Request { data: b64([id, sender].concat()), ..req("send_key") };
        let o: Received = self.ask(q).await.map_err(send_error)?;
        unb64(&o.key)
    }
}

/// Passkeys.
impl Board {
    pub async fn passkey_status(&self) -> Result<passkey::Status> {
        self.ask(req("passkey_status")).await
    }

    pub async fn passkeys(&self) -> Result<Vec<passkey::Credential>> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct List {
            credentials: Vec<passkey::Credential>,
        }
        self.ask::<List>(req("passkey_list")).await.map(|l| l.credentials)
    }
}

/// The board itself.
impl Board {
    /// `begins` is called when the board takes it: it has room for it, and
    /// somebody said yes there.
    pub async fn update_firmware(&self, image: &[u8], progress: &dyn Fn(usize, usize)) -> Result<()> {
        self.run(Request { size: image.len() as i64, ..req("ota_begin") }).await?;
        for (i, part) in image.chunks(4096).enumerate() {
            if let Err(e) = self.run(Request { data: b64(part), ..req("ota_write") }).await {
                let _ = self.run(req("ota_abort")).await;
                return Err(e);
            }
            progress(i * 4096 + part.len(), image.len());
        }
        // It restarts at once; then there is no answer.
        match self.run(req("ota_end")).await {
            Err(e) if !self.gone() && e.is::<espcrypt_shared::board::Refusal>() => {
                let _ = self.run(req("ota_abort")).await;
                Err(e)
            }
            _ => Ok(()),
        }
    }

    pub async fn harden_state(&self) -> Result<HardenState> {
        self.ask(req("harden_check")).await
    }

    pub async fn install_secure_bootloader(&self, image: &[u8]) -> Result<()> {
        self.run(Request { size: image.len() as i64, ..req("secure_boot_begin") }).await?;
        for part in image.chunks(4096) {
            if let Err(e) = self.run(Request { data: b64(part), ..req("secure_boot_write") }).await {
                let _ = self.run(req("secure_boot_abort")).await;
                return Err(e);
            }
        }
        self.run(req("secure_boot_end")).await
    }

    pub async fn led(&self) -> Result<LedSettings> {
        if !has_led(&self.last.borrow().chip) {
            return Ok(LedSettings::default());
        }
        match self.ask(req("led_get")).await {
            Err(e) if unknown_command(&e) => Ok(LedSettings::default()),
            other => other,
        }
    }

    pub async fn set_led(&self, levels: &BTreeMap<String, i64>) -> Result<LedSettings> {
        self.ask(Request { data: serde_json::to_string(levels)?, ..req("led_set") }).await
    }

    /// For when nobody is at this computer any more: the board stays open only
    /// for another one that uses it.
    pub async fn leave(&self) {
        match within(secs(3), self.run(req("leave"))).await {
            Some(Err(e)) if unknown_command(&e) => drop(self.lock().await),
            _ => {}
        }
    }
}

/// The memory card of a board with a screen.
impl Board {
    async fn card(&self, q: Request<'_>) -> Result<Value> {
        self.call(q).await.map_err(card::said)
    }

    pub async fn card_space(&self) -> Result<CardSpace> {
        let v = self.card(card::about("space", "")).await?;
        let bytes = |name: &str| v[name].as_i64().unwrap_or_default() << 20;
        Ok(CardSpace { free: bytes("free"), total: bytes("total") })
    }

    pub async fn card_list(&self, folder: &str) -> Result<Vec<CardFile>> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Page {
            rows: Vec<card::Row>,
            next: usize,
        }
        let (mut out, mut from) = (Vec::new(), 0);
        loop {
            let page: Page = serde_json::from_value(self.card(Request { offset: Some(from), ..card::about("list", folder) }).await?)?;
            out.extend(page.rows.into_iter().map(card::row));
            if page.next <= from {
                return Ok(out);
            }
            from = page.next;
        }
    }

    pub async fn card_look(&self, path: &str) -> Result<Option<CardFile>> {
        let v = self.card(card::about("look", path)).await?;
        Ok(if v.is_null() { None } else { Some(card::row(serde_json::from_value(v)?)) })
    }

    /// Part of a file; after its end comes less.
    pub async fn card_read(&self, path: &str, from: u64, size: usize) -> Result<Vec<u8>> {
        let q = Request { offset: card::at(from)?, size: size.min(card::PIECE) as i64, ..card::about("read", path) };
        let v = self.card(q).await?;
        unb64(v.as_str().or_else(|| v["data"].as_str()).unwrap_or_default())
    }

    /// Puts bytes at the end of a file, which is `from` long now; at 0 it is
    /// made.
    pub async fn card_add(&self, path: &str, from: u64, bytes: &[u8]) -> Result<()> {
        for q in card::pieces("write", path, from, bytes)? {
            self.card(q).await?;
        }
        Ok(())
    }

    pub async fn card_do(&self, what: &str, path: &str, data: &str) -> Result<()> {
        self.card(Request { data: data.into(), ..card::about(what, path) }).await.map(drop)
    }
}

/// Whether there is just no card in it.
pub fn no_card(e: &anyhow::Error) -> bool {
    e.downcast_ref::<CardError>() == Some(&CardError::NoCard)
}

/// Whether two keys are the same one.
pub fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    a == b
}

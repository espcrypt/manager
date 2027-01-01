//! Loose files that are encrypted without a vault, and files from and to
//! somebody else with an espvault. See the module sealed.

use super::*;
use crate::errors::text;
use crate::sealed::{self, Code, Desk, Key, OpenFile, State};
use crate::util::{base, ext, files_like, from_json, same_path, unix_now, write_file};
use crate::vault::{DEVICE_LOCKED, VAULT_LOCKED, chip_label};
use anyhow::{Context, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub(super) struct SealedFiles {
    desk: Arc<Desk>,
    /// One change of the lists on disk at a time.
    disk: Mutex<()>,
    pending: Mutex<PendingFiles>,
    /// Which espvault a key was read from, this time.
    boards: Mutex<BTreeMap<String, String>>,
    /// Copies of last time with changes that are not saved.
    left: AtomicUsize,
    stop: Mutex<Ctx>,
}

/// What the file manager asked for and no page took yet.
#[derive(Clone, Debug, Default)]
pub struct PendingFiles {
    pub encrypt: Vec<String>,
    pub decrypt: Vec<String>,
    pub open: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SealedItem {
    pub path: String,
    pub name: String,
    #[serde(skip_serializing_if = "crate::util::no")]
    pub folder: bool,
    pub size: u64,
    pub key: String,
    pub added: i64,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct List {
    files: Vec<SealedItem>,
    /// The espvault of a key.
    boards: BTreeMap<String, String>,
}

impl List {
    fn drop(&mut self, path: &str) {
        self.files.retain(|f| !same_path(&f.path, path));
    }
}

/// An encrypted file that was made or opened here.
#[derive(Clone, Debug, Default)]
pub struct SealedFile {
    pub item: SealedItem,
    pub missing: bool,
    pub board: String,
    pub open: Option<OpenFile>,
}

#[derive(Clone, Debug, Default)]
pub struct FileToSeal {
    pub path: String,
    pub name: String,
    pub folder: bool,
    pub size: u64,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub struct FileDone {
    pub path: String,
    pub out: String,
    pub error: String,
    /// Why the file that should go is still there.
    pub kept: String,
}

pub enum OpenedFile {
    /// Somebody sent it, so nothing is opened yet.
    Received(Received),
    /// There is a whole folder in it.
    Folder,
    File(OpenFile),
}

/// Made here and given to somebody. Only the name is private, and that stays on
/// this computer.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReceiveCode {
    pub id: String,
    pub name: String,
    pub code: String,
    pub check: String,
    /// The espvault, as vaults know it.
    pub board: String,
    pub made: i64,
    pub used: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Received {
    pub path: String,
    /// Who got the code, when it was made here.
    pub from: Option<String>,
    pub about: sealed::About,
    pub save_in: String,
}

struct Watcher(Weak<App>);

impl sealed::Watcher for Watcher {
    fn changed(&self, o: &OpenFile) {
        let Some(a) = self.0.upgrade() else { return };
        if !o.message.is_empty() && o.state != State::InUse {
            a.notify(&o.name, &o.message, "files");
        }
        a.emit(Event::Files);
    }
    fn log(&self, level: &str, text: String) {
        Hooks(self.0.clone()).say(level, text);
    }
    fn running(&self, pid: u32) -> bool {
        crate::util::process_alive(pid)
    }
}

impl SealedFiles {
    pub fn new(app: Weak<App>) -> SealedFiles {
        SealedFiles {
            desk: Desk::new(crate::config::dir().join("open-files"), Arc::new(Watcher(app))),
            disk: Mutex::default(),
            pending: Mutex::default(),
            boards: Mutex::default(),
            left: AtomicUsize::new(0),
            stop: Mutex::new(Ctx::new()),
        }
    }

    pub fn any_open(&self) -> bool {
        !self.desk.list().is_empty()
    }
}

fn file(name: &str) -> PathBuf {
    crate::config::dir().join(name)
}

fn read_list() -> List {
    std::fs::read(file("files.json")).ok().and_then(|b| from_json(&b).ok()).unwrap_or_default()
}

fn read_codes() -> Result<Vec<ReceiveCode>> {
    match std::fs::read(file("receive.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e.into()),
        Ok(b) => from_json(&b),
    }
}

const CONNECT: &str = "connect your espvault first";
const CANNOT_RECEIVE: &str = "the firmware on your espvault cannot receive files yet; update it first";

fn many(what: &str, path: &str, i: usize, n: usize) -> String {
    let name = base(path);
    if n > 1 { format!("{what} {name} ({} of {n})…", i + 1) } else { format!("{what} {name}…") }
}

impl App {
    fn change_list(&self, f: impl FnOnce(&mut List)) {
        let _one = self.files.disk.lock();
        let mut l = read_list();
        let before = l.clone();
        f(&mut l);
        let extra = l.files.len().saturating_sub(500);
        l.files.drain(..extra);
        if l == before {
            return;
        }
        if let Err(e) = serde_json::to_vec(&l).map_err(Into::into).and_then(|b| write_file(&file("files.json"), &b)) {
            say!(self, "warn", "[Files] The list of files could not be saved: {e:#}");
        }
        self.emit(Event::Files);
    }

    fn note(&self, k: &Key, path: &str) {
        let Ok(about) = sealed::about(&k, path.as_ref()) else { return };
        self.change_list(|l| {
            l.drop(path);
            let name = base(path).into();
            l.files.push(SealedItem { path: path.into(), name, folder: about.folder, size: about.size, key: k.id.clone(), added: unix_now() });
        });
    }

    /// Notes which espvault has which keys, so that a file can tell later which
    /// one it needs.
    fn know_keys(&self, keys: &[Key], board: &str) {
        let known = {
            let mut b = self.files.boards.lock();
            keys.iter().fold(true, |all, k| b.insert(k.id.clone(), board.into()).is_some_and(|was| was == board) && all)
        };
        if !known {
            self.change_list(|l| l.boards.extend(keys.iter().map(|k| (k.id.clone(), board.to_string()))));
        }
    }

    /// The boards, first the one that is most likely the right one.
    fn boards_for(&self, key: &str) -> Vec<Arc<Entry>> {
        let mut l = self.entries();
        l.sort_by_key(|e| (key.is_empty() || e.key() != key, !self.is_active(&e.id)));
        l
    }

    fn need_unlocked(&self, e: &Entry, why: &str) -> anyhow::Error {
        if self.is_active(&e.id) {
            return anyhow!("{VAULT_LOCKED}: {why}");
        }
        let key = e.key();
        anyhow!("{DEVICE_LOCKED}[{key}]: unlock {}, {why}", chip_label(&key))
    }

    /// Finds the key of an encrypted file on the espvaults that are here.
    fn key_of(&self, path: &str) -> Result<Key> {
        if let Some(sent) = sealed::sent_to(path.as_ref())? {
            return self.received_key(&sent, path);
        }
        let id = sealed::key_id(path.as_ref())?;
        let owner = {
            let _one = self.files.disk.lock();
            read_list().boards.remove(&id).unwrap_or_default()
        };
        let boards = self.boards_for(&owner);
        if boards.is_empty() {
            bail!(CONNECT);
        }
        let (mut locked, mut failed) = (None, None);
        for e in boards {
            let st = match e.status(5) {
                Ok(st) => st,
                Err(x) => {
                    failed = Some(x.context(format!("{} does not answer", e.label)));
                    continue;
                }
            };
            if !st.storage_ready {
                continue;
            }
            if !st.unlocked {
                locked = locked.or(Some(e));
                continue;
            }
            match sealed::keys(&vault::store(&e.device)) {
                Ok(keys) => {
                    self.know_keys(&keys, &e.key());
                    if let Some(k) = keys.into_iter().find(|k| k.id == id) {
                        return Ok(k);
                    }
                }
                Err(x) => failed = Some(x),
            }
        }
        if let Some(e) = locked.filter(|e| owner.is_empty() || e.key() == owner) {
            return Err(self.need_unlocked(&e, "to open this file"));
        }
        if let Some(x) = failed {
            return Err(x);
        }
        if !owner.is_empty() {
            bail!("this file was encrypted with {}; connect that espvault, or put its backup on this one", chip_label(&owner));
        }
        bail!(sealed::Bad::Other)
    }

    fn key_to_encrypt(&self) -> Result<Key> {
        let e = self.active().context(CONNECT)?;
        let store = self.key_store()?;
        if !e.device.pin_verified() {
            return Err(self.need_unlocked(&e, "to encrypt files"));
        }
        let k = sealed::key_to_encrypt(&store)?;
        self.know_keys(std::slice::from_ref(&k), &e.key());
        Ok(k)
    }

    /// Those of the chosen board, and what is open. The newest first; what is
    /// open but not on the list before those.
    pub fn sealed_files(&self) -> Vec<SealedFile> {
        let l = {
            let _one = self.files.disk.lock();
            read_list()
        };
        let mut open = self.files.desk.list();
        let mut out: Vec<SealedFile> = (l.files.into_iter().rev())
            .map(|item| SealedFile {
                missing: !Path::new(&item.path).exists(),
                board: l.boards.get(&item.key).map(|b| chip_label(b)).unwrap_or_default(),
                open: open.iter().position(|o| same_path(&o.path.to_string_lossy(), &item.path)).map(|i| open.remove(i)),
                item,
            })
            .filter(|f| f.open.is_some() || l.boards.get(&f.item.key).is_none_or(|b| self.is_own(b)))
            .collect();
        // Saved somewhere else than it came from.
        for o in open {
            let path = o.path.to_string_lossy().into_owned();
            out.insert(0, SealedFile { item: SealedItem { name: base(&path).into(), path, ..Default::default() }, open: Some(o), ..Default::default() });
        }
        out
    }

    pub fn pick_to_seal(&self, folder: bool) -> Result<Vec<String>> {
        if folder {
            return Ok(vec![self.pick_folder(Files::new("Encrypt a folder").in_place())?]);
        }
        self.pick_many(Files::new("Encrypt files").in_place())
    }

    pub fn pick_sealed(&self) -> Result<String> {
        self.pick(Files::new("Open an encrypted file").in_place().only("Encrypted files (*.ef32)", "*.ef32"))
    }

    /// Tells what is about to be encrypted.
    pub fn look_at_files(&self, paths: &[String]) -> Vec<FileToSeal> {
        let look = |p: &String| {
            let f = FileToSeal { path: p.clone(), name: base(p).into(), ..Default::default() };
            match sealed::look(p.as_ref(), secs(3)) {
                Ok((folder, size)) => FileToSeal { folder, size, ..f },
                Err(e) => FileToSeal { error: text(&e), ..f },
            }
        };
        paths.iter().map(look).collect()
    }

    fn files_ctx(&self) -> Ctx {
        let c = self.ctx.child();
        *self.files.stop.lock() = c.clone();
        c
    }

    /// Stops encrypting or decrypting; what is not whole is removed.
    pub fn stop_files(&self) {
        self.files.stop.lock().cancel();
    }

    fn each_file(&self, paths: &[String], what: &str, tag: &str, mut f: impl FnMut(&Ctx, usize, &str, &mut FileDone, sealed::Progress) -> Result<()>) -> Vec<FileDone> {
        let ctx = self.files_ctx();
        let one = |(i, p): (usize, &String)| {
            let mut d = FileDone { path: p.clone(), ..Default::default() };
            let text_now = many(what, p, i, paths.len());
            self.progress("files", 0, 0, &text_now);
            if let Err(e) = f(&ctx, i, p, &mut d, &mut |n, t| self.progress("files", n as i64, t as i64, &text_now)) {
                if ctx.done() {
                    d.error = "Stopped".into();
                } else {
                    d.error = text(&e);
                    say!(self, "error", "[{tag}] {what} {p} failed: {e:#}");
                }
            }
            d
        };
        paths.iter().enumerate().map(one).collect()
    }

    /// Makes an encrypted file next to every file or folder. With remove the
    /// original goes, after the encrypted one was read back.
    pub fn encrypt_files(&self, paths: &[String], remove: bool) -> Result<Vec<FileDone>> {
        let k = self.key_to_encrypt()?;
        Ok(self.each_file(paths, "Encrypting", "Files", |ctx, _, p, d, tell| {
            let done = sealed::encrypt(ctx, &k, p.as_ref(), Some(tell))?;
            d.out = done.path.to_string_lossy().into();
            self.note(&k, &d.out);
            say!(self, "info", "[Files] Encrypted {p}");
            if remove && let Err(e) = done.remove_source() {
                d.kept = text(&e);
                say!(self, "warn", "[Files] The original of {p} is still there: {e:#}");
            }
            Ok(())
        }))
    }

    /// Puts what is in encrypted files next to them.
    pub fn decrypt_files(&self, paths: &[String], remove: bool) -> Result<Vec<FileDone>> {
        let mut keys = Vec::new();
        for p in paths {
            match self.key_of(p) {
                Err(e) if paths.len() == 1 || [VAULT_LOCKED, DEVICE_LOCKED].iter().any(|l| text(&e).starts_with(l)) => return Err(e),
                k => keys.push(Some(k)),
            }
        }
        Ok(self.each_file(paths, "Decrypting", "Files", |ctx, i, p, d, tell| {
            let k = keys[i].take().context("Stopped")??;
            self.close_sealed(p)?;
            let out = sealed::decrypt(ctx, &k, p.as_ref(), folder_of(p), Some(tell))?;
            if sealed::sent_to(p.as_ref()).is_ok_and(|s| s.is_some()) {
                from_elsewhere(&out);
            }
            d.out = out.to_string_lossy().into();
            say!(self, "info", "[Files] Decrypted {p}");
            if remove {
                match std::fs::remove_file(p) {
                    Ok(()) => self.forget_sealed(p),
                    Err(e) => d.kept = e.to_string(),
                }
            }
            Ok(())
        }))
    }

    /// Opens an encrypted file in its own program. Changes are saved encrypted by
    /// themselves, until it is closed or the espvault locks.
    pub fn open_sealed(&self, path: &str) -> Result<OpenedFile> {
        if sealed::sent_to(path.as_ref())?.is_some() {
            return Ok(OpenedFile::Received(self.look_at_received(path)?));
        }
        let k = self.key_of(path)?;
        let about = sealed::about(&k, path.as_ref())?;
        self.note(&k, path);
        if about.folder || self.web {
            return Ok(OpenedFile::Folder);
        }
        let text = format!("Opening {}…", about.name);
        self.progress("files", 0, 0, &text);
        let o = self.files.desk.open(&self.files_ctx(), &k, path.as_ref(), Some(&mut |n, t| self.progress("files", n as i64, t as i64, &text)))?;
        self.open_path(&o.local.to_string_lossy());
        Ok(OpenedFile::File(o))
    }

    fn close_sealed(&self, path: &str) -> Result<()> {
        let open = self.files.desk.list().into_iter().find(|o| same_path(&o.path.to_string_lossy(), path));
        open.map_or(Ok(()), |o| self.files.desk.close(&o.id))
    }

    /// Saves the last changes and removes the readable copy.
    pub fn close_sealed_file(&self, id: &str) -> Result<()> {
        self.files.desk.close(id)
    }

    pub fn close_all_sealed(&self) -> Result<()> {
        let (left, _) = self.files.desk.close_keys(&[]);
        if !left.is_empty() {
            bail!("{} is still open in a program; close it there first", left.join(", "));
        }
        Ok(())
    }

    pub fn forget_sealed(&self, path: &str) {
        self.change_list(|l| l.drop(path));
    }

    pub fn delete_sealed(&self, path: &str) -> Result<()> {
        sealed::key_id(path.as_ref())?;
        self.close_sealed(path)?;
        std::fs::remove_file(path)?;
        say!(self, "info", "[Files] Deleted {path}");
        self.forget_sealed(path);
        Ok(())
    }

    /// Gives a page what the file manager asked for.
    pub fn take_pending(&self) -> PendingFiles {
        std::mem::take(&mut self.files.pending.lock())
    }

    pub(super) fn ask_for_files(&self, p: PendingFiles) {
        let mut now = self.files.pending.lock();
        now.encrypt.extend(p.encrypt);
        now.decrypt.extend(p.decrypt);
        now.open.extend(p.open);
        drop(now);
        self.front.show();
        self.emit(Event::Pending);
    }

    /// Files that were dropped on the icon of the app.
    pub fn encrypt_later(&self, paths: Vec<String>) {
        self.ask_for_files(PendingFiles { encrypt: paths, ..Default::default() });
    }

    /// Opens files that were double-clicked. With the espvault unlocked only the
    /// file itself comes up, not the window of espcrypt.
    pub(super) fn open_sealed_from_os(&self, paths: Vec<String>) {
        self.go(move |a| {
            let small = |p: &String| std::fs::metadata(p).is_ok_and(|m| m.len() < 64 << 20);
            if let [one] = &paths[..]
                && small(one)
                && let Ok(OpenedFile::File(_)) = a.open_sealed(one)
            {
                return;
            }
            a.ask_for_files(PendingFiles { open: paths, ..Default::default() });
        });
    }

    /// Closes the open files of an espvault that locks, or all of them.
    pub(super) fn close_files(&self, board: &str, ending: bool) {
        if !self.files.any_open() {
            return;
        }
        if ending {
            return self.files.desk.close_all();
        }
        let ids: Vec<String> = self.files.boards.lock().iter().filter(|(_, b)| *b == board).map(|(id, _)| id.clone()).collect();
        if !board.is_empty() && ids.is_empty() {
            return;
        }
        let (left, fresh) = self.files.desk.close_keys(&ids);
        if fresh {
            self.notify(&format!("{} is still open", left.join(", ")), "Close it in its program. After that the readable copy goes away by itself.", "files");
        }
    }

    pub(super) fn sweep_files(&self) {
        let n = self.files.desk.sweep();
        self.files.left.store(n, SeqCst);
        if n > 0 {
            say!(self, "warn", "[Files] {n} file(s) from last time have changes that are not saved yet; that happens when you unlock your espvault");
            for e in self.entries() {
                self.recover_files(&e);
            }
        }
    }

    /// Saves the changes that a crash left, now that a board is unlocked.
    pub(super) fn recover_files(&self, e: &Entry) {
        if self.files.left.load(SeqCst) == 0 || !e.device.pin_verified() {
            return;
        }
        let keys = sealed::keys(&vault::store(&e.device)).unwrap_or_default();
        if !keys.is_empty() {
            self.files.desk.recover(&keys);
            self.files.left.store(self.files.desk.sweep(), SeqCst);
        }
    }

    // ---- From and to somebody else ----

    fn change_codes(&self, f: impl FnOnce(&mut Vec<ReceiveCode>)) -> Result<()> {
        let _one = self.files.disk.lock();
        let mut l = read_codes().context("the list of receive codes cannot be read")?;
        f(&mut l);
        write_file(&file("receive.json"), &serde_json::to_vec(&l)?)?;
        self.emit(Event::Receive);
        Ok(())
    }

    /// The newest first.
    pub fn receive_codes(&self) -> Result<Vec<ReceiveCode>> {
        let _one = self.files.disk.lock();
        let mut l = read_codes()?;
        // Without codes of a kind that is not used any more.
        l.retain(|c| Code::read(&c.code).is_ok());
        l.sort_by_key(|c| std::cmp::Reverse(c.made));
        Ok(l)
    }

    fn receive_code(&self, id: &str) -> Option<ReceiveCode> {
        self.receive_codes().ok()?.into_iter().find(|c| c.id == id)
    }

    /// Has the espvault make a new key pair and gives its public half as a code
    /// for one person.
    pub fn make_receive_code(&self, name: &str) -> Result<ReceiveCode> {
        let e = self.active().context(CONNECT)?;
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            bail!("type who will send you something");
        }
        let st = e.status(5)?;
        if !st.send {
            bail!(CANNOT_RECEIVE);
        }
        if !st.unlocked {
            return Err(self.need_unlocked(&e, "to make a receive code"));
        }
        let (id, public) = e.device.new_receive_code()?;
        let c = Code::new(&id, &public)?;
        let made = ReceiveCode { id: c.id(), name: name.into(), code: c.to_string(), check: c.check(), board: e.key(), made: unix_now(), used: 0 };
        self.change_codes(|l| l.push(made.clone()))?;
        say!(self, "info", "[Send] Made a receive code");
        Ok(made)
    }

    /// Takes a code off the list. What was sent with it can still be opened, but
    /// the app cannot tell any more who it is from.
    pub fn forget_receive_code(&self, id: &str) -> Result<()> {
        self.change_codes(|l| l.retain(|c| c.id != id))
    }

    /// Puts a receive code in a text file, for where it is too long to paste.
    pub fn save_receive_code(&self, id: &str) -> Result<String> {
        let c = self.receive_code(id).context("this receive code is not on the list any more")?;
        self.save_as(Files::new("Save the receive code").named("espcrypt receive code.txt").only(TEXT_FILES, "*.txt"), format!("{}\r\n", c.code).as_bytes())
    }

    pub fn open_receive_code(&self) -> Result<String> {
        let path = self.pick(Files::new("Open a receive code").only(TEXT_FILES, "*.txt"))?;
        Ok(Code::read(&String::from_utf8_lossy(&std::fs::read(path)?))?.to_string())
    }

    /// The check words of a receive code, and whether it was made on this
    /// computer.
    pub fn check_receive_code(&self, code: &str) -> Result<(String, bool)> {
        let c = Code::read(code)?;
        Ok((c.check(), self.receive_code(&c.id()).is_some()))
    }

    /// Makes a file next to each one that only the owner of the code can open.
    /// The originals stay as they are.
    pub fn send_files(&self, code: &str, paths: &[String]) -> Result<Vec<FileDone>> {
        let c = Code::read(code)?;
        Ok(self.each_file(paths, "Encrypting", "Send", |ctx, _, p, d, tell| {
            d.out = sealed::encrypt(ctx, &c.key()?, p.as_ref(), Some(tell))?.path.to_string_lossy().into();
            say!(self, "info", "[Send] Encrypted {p} for somebody else");
            Ok(())
        }))
    }

    /// Asks the espvaults that are here for the key of something that was sent
    /// with a receive code.
    fn received_key(&self, id: &str, path: &str) -> Result<Key> {
        let owner = self.receive_code(id).map(|c| c.board).unwrap_or_default();
        let boards = self.boards_for(&owner);
        let mine = |e: &Entry| !owner.is_empty() && e.key() == owner;
        let have = boards.first().context(CONNECT)?;
        let have = mine(have);
        let (mut locked, mut failed) = (None, None);
        for e in boards {
            let st = match e.status(5) {
                Ok(st) => st,
                Err(x) => {
                    failed = Some(x.context(format!("{} does not answer", e.label)));
                    continue;
                }
            };
            if !st.storage_ready {
                continue;
            }
            if !st.send {
                failed = failed.or(Some(anyhow!(CANNOT_RECEIVE)));
                continue;
            }
            if !st.unlocked {
                locked = locked.or(Some(e));
                continue;
            }
            match sealed::received_key(&e.device, path.as_ref()) {
                Ok(k) => return Ok(k),
                Err(x) if failed.is_none() || mine(&e) => failed = Some(x),
                Err(_) => {}
            }
        }
        if let Some(e) = locked.filter(|e| owner.is_empty() || mine(e)) {
            return Err(self.need_unlocked(&e, "to open what you received"));
        }
        if !owner.is_empty() && !have {
            bail!("the receive code for this was made with {}; connect that espvault, or put its backup on this one", chip_label(&owner));
        }
        Err(failed.unwrap_or(sealed::Bad::Sent.into()))
    }

    /// Tells what is in a file that somebody sent, without saving it.
    pub fn look_at_received(&self, path: &str) -> Result<Received> {
        let id = sealed::sent_to(path.as_ref())?.context("this file was not sent to you: it was encrypted with an espvault itself")?;
        let about = sealed::about(&self.key_of(path)?, path.as_ref())?;
        let from = self.receive_code(&id).map(|c| c.name);
        if from.is_some() {
            let _ = self.change_codes(|l| l.iter_mut().filter(|c| c.id == id).for_each(|c| c.used = unix_now()));
        }
        let downloads = dirs::download_dir().filter(|d| d.is_dir());
        let save_in = downloads.unwrap_or_else(|| folder_of(path).into()).to_string_lossy().into();
        Ok(Received { path: path.into(), from, about, save_in })
    }

    pub fn pick_save_folder(&self, now: &str) -> Result<String> {
        self.pick_folder(Files::new("Where to save it").at(now).in_place())
    }

    /// Puts what somebody sent in a folder, readable.
    pub fn save_received(&self, path: &str, dir: &str) -> Result<String> {
        let k = self.key_of(path)?;
        let ctx = self.files_ctx();
        let text = many("Decrypting", path, 0, 1);
        self.progress("files", 0, 0, &text);
        let out = match sealed::decrypt(&ctx, &k, path.as_ref(), dir.as_ref(), Some(&mut |n, t| self.progress("files", n as i64, t as i64, &text))) {
            Err(_) if ctx.done() => return Err(Cancelled.into()),
            Err(e) => {
                say!(self, "error", "[Send] Opening {path} failed: {e:#}");
                return Err(e);
            }
            Ok(out) => out,
        };
        from_elsewhere(&out);
        say!(self, "info", "[Send] Saved {}", out.display());
        Ok(out.to_string_lossy().into())
    }
}

const TEXT_FILES: &str = "Text files (*.txt)";

fn folder_of(path: &str) -> &Path {
    Path::new(path).parent().unwrap_or(Path::new("."))
}

/// Has Windows warn before it starts a program from somebody else, as it does
/// for a download.
fn from_elsewhere(path: &Path) {
    #[cfg(windows)]
    for f in walkdir::WalkDir::new(path).into_iter().flatten().filter(|f| f.file_type().is_file()) {
        let was = f.metadata().ok().and_then(|m| m.modified().ok());
        let mut stream = f.path().as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        if std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n").is_ok()
            && let Some(at) = was
        {
            crate::util::set_modified(f.path(), crate::util::unix(at));
        }
    }
    #[cfg(not(windows))]
    let _ = path;
}

// ---- The right click in the file manager ----

pub const ENCRYPT_ARG: &str = "--encrypt";
pub const DECRYPT_ARG: &str = "--decrypt";

#[derive(Serialize, Deserialize)]
struct Handed {
    kind: String,
    paths: Vec<String>,
}

fn hand_dir() -> PathBuf {
    file("to-encrypt")
}

/// Takes the arguments of a right click. The program goes on with what this
/// gives; without anything, another start of the same click does the work.
pub fn from_menu(args: Vec<String>) -> Option<Vec<String>> {
    match args.first().map(String::as_str) {
        Some(ENCRYPT_ARG | DECRYPT_ARG) if args.len() > 1 => hand_in(&args[0], &args[1..]).then(|| args[..1].to_vec()),
        _ => Some(args),
    }
}

fn absolute(p: &str) -> String {
    std::path::absolute(p).map_or(p.into(), |p| p.to_string_lossy().into())
}

/// Collects the files of one right click: the file manager starts espcrypt once
/// for each. The first one waits for the others and goes on with all of them.
fn hand_in(kind: &str, paths: &[String]) -> bool {
    let dir = hand_dir();
    let data = serde_json::to_vec(&Handed { kind: kind.into(), paths: paths.iter().map(|p| absolute(p)).collect() }).unwrap_or_default();
    // In the order in which they came.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let name = format!("{now}-{}", hex::encode(crate::util::random::<4>()));
    if std::fs::create_dir_all(&dir).is_err() || write_file(&dir.join(name + ".json"), &data).is_err() {
        return true;
    }
    let first = dir.join("first");
    let age = std::fs::metadata(&first).ok().and_then(|m| m.modified().ok()?.elapsed().ok());
    if age.is_some_and(|a| a > secs(10)) {
        let _ = std::fs::remove_file(&first);
    }
    if std::fs::File::create_new(&first).is_err() {
        return false;
    }
    let (mut last, mut same) = (usize::MAX, 0);
    while same < 3 {
        let n = files_like(&dir, "", ".json").len();
        same = if n == last { same + 1 } else { 0 };
        last = n;
        std::thread::sleep(Duration::from_millis(120));
    }
    let _ = std::fs::remove_file(&first);
    true
}

fn take_handed_in() -> PendingFiles {
    let mut out = PendingFiles::default();
    let mut list = files_like(&hand_dir(), "", ".json");
    list.sort();
    for f in list {
        let Ok(b) = std::fs::read(&f) else { continue };
        let _ = std::fs::remove_file(&f);
        let Ok(h) = from_json::<Handed>(&b) else { continue };
        if h.kind == DECRYPT_ARG { &mut out.decrypt } else { &mut out.encrypt }.extend(h.paths);
    }
    out
}

impl App {
    /// Does what the program was started for. False when that was only to show
    /// its window.
    pub fn open_args(&self, args: &[String]) -> bool {
        if matches!(args.first().map(String::as_str), Some(ENCRYPT_ARG | DECRYPT_ARG)) {
            self.ask_for_files(take_handed_in());
            return true;
        }
        let kind = |a: &String, l: &[&str]| l.iter().any(|x| ext(a).eq_ignore_ascii_case(x));
        if let Some(v) = args.iter().find(|a| kind(a, &[vault::EXT, vault::MACHINE_EXT, ".hc"])) {
            self.open_from_os(v);
            return true;
        }
        let sealed: Vec<String> = args.iter().filter(|a| kind(a, &[sealed::EXT])).map(|p| absolute(p)).collect();
        let any = !sealed.is_empty();
        if any {
            self.open_sealed_from_os(sealed);
        }
        any
    }

    /// Opens a file that the computer handed over.
    pub fn open_from_os(&self, path: &str) {
        let path = vault::whole(&absolute(path));
        if ext(&path).eq_ignore_ascii_case(sealed::EXT) {
            return self.open_sealed_from_os(vec![path]);
        }
        if !ext(&path).eq_ignore_ascii_case(vault::MACHINE_EXT)
            && let Some(v) = self.vaults.find_by_path(&path).and_then(|v| self.vaults.get(&v.id).ok())
            && v.mounted
        {
            return self.open_path(&v.mount_point);
        }
        *self.pending_vault.lock() = path;
        self.front.show();
        self.emit(Event::OpenVault);
    }

    /// The vault or machine that was double-clicked.
    pub fn take_vault_to_open(&self) -> Option<String> {
        Some(std::mem::take(&mut *self.pending_vault.lock())).filter(|p| !p.is_empty())
    }
}

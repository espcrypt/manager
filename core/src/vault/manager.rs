use super::drive::*;
use super::keyfile::read_back;
use super::*;
use crate::errors::text;
use crate::linuxsys::needs_password;
use crate::drive::{self, Ask, Held, NotSaved, Open};
use crate::server::{LiveDisk, Servers, card_of, vault_on_card};
use crate::util::{base, clean_path, ext, same_path, size_text, stem};
use crate::veracrypt::{self, CreateOptions, Disk, FILESYSTEMS, Header, Secret, bad_header};
use crate::{config, time};
use anyhow::{Context, anyhow, bail};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct Manager {
    pub(super) hooks: Arc<dyn Hooks>,
    file: PathBuf,
    one: Mutex<()>,
    /// The vaults on SD cards that are open now, by id.
    cards: Mutex<HashMap<String, Arc<Held>>>,
}

pub(super) struct Keyfile {
    id: i64,
    fid: String,
    label: String,
    serial: String,
    data: Zeroizing<Vec<u8>>,
}

/// Tells how far something is until it is dropped.
pub(super) struct Watch(Arc<AtomicBool>, Option<JoinHandle<()>>);

impl Watch {
    /// Runs look twice a second for as long as it says true.
    pub fn new(mut look: impl FnMut() -> bool + Send + 'static) -> Watch {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let t = std::thread::spawn(move || {
            loop {
                std::thread::park_timeout(Duration::from_millis(500));
                if s.load(SeqCst) || !look() {
                    return;
                }
            }
        });
        Watch(stop, Some(t))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
        if let Some(t) = self.1.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

fn id_for(path: &str) -> String {
    use sha1::Digest;
    hex::encode(&sha1::Sha1::digest(clean_path(path))[..6])
}

macro_rules! log {
    ($m:expr, $level:literal, $($x:tt)*) => { $m.hooks.log($level, format!($($x)*)) };
}
pub(super) use log;

impl Manager {
    pub fn new(hooks: Arc<dyn Hooks>) -> Manager {
        let m = Manager { hooks, file: config::dir().join("vaults.json"), one: Mutex::new(()), cards: Mutex::default() };
        if !m.file.exists() {
            m.migrate();
        }
        m
    }

    /// Takes over the list of versions from before this folder.
    fn migrate(&self) {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Old {
            vaults: Vec<Vault>,
        }
        let legacy = dirs::config_dir().unwrap_or_default().join(concat!("PicoHSM", " Manager"));
        let read = |p: PathBuf| fs::read(p).unwrap_or_default();
        let mut old: Vec<Vault> = util::from_json(&read(legacy.join("vaults.json"))).unwrap_or_default();
        for dir in [config::dir(), &legacy] {
            if old.is_empty() {
                old = util::from_json::<Old>(&read(dir.join("settings.json"))).unwrap_or_default().vaults;
            }
        }
        if !old.is_empty() {
            let _ = self.edit(|vs| *vs = old);
        }
    }

    pub fn registry(&self) -> Vec<Vault> {
        let _one = self.one.lock();
        self.load()
    }

    fn load(&self) -> Vec<Vault> {
        fs::read(&self.file).ok().and_then(|b| util::from_json(&b).ok()).unwrap_or_default()
    }

    fn edit(&self, f: impl FnOnce(&mut Vec<Vault>)) -> Result<()> {
        let out = {
            let _one = self.one.lock();
            let mut vs = self.load();
            f(&mut vs);
            util::write_file(&self.file, &serde_json::to_vec_pretty(&vs)?)
        };
        self.hooks.changed();
        out
    }

    pub fn update(&self, id: &str, f: impl Fn(&mut Vault)) -> Result<()> {
        self.edit(|vs| vs.iter_mut().filter(|v| v.id == id).for_each(f))
    }

    /// Adds a vault, in the place of the one with the same file.
    fn put(&self, v: &Vault) -> Result<()> {
        self.edit(|vs| {
            vs.retain(|o| o.id != v.id && !same_path(&o.path, &v.path));
            vs.push(v.clone());
        })
    }

    pub fn find(&self, id: &str) -> Result<Vault> {
        self.registry().into_iter().find(|v| v.id == id).ok_or_else(|| anyhow!("vault not found"))
    }

    pub fn find_by_path(&self, path: &str) -> Option<Vault> {
        let path = parts::whole(path);
        self.registry().into_iter().find(|v| same_path(&v.path, &path))
    }

    fn fresh_id(&self, path: &str) -> String {
        let (mut id, vs) = (id_for(path), self.registry());
        let mut n = 2;
        while vs.iter().any(|v| v.id == id && !same_path(&v.path, path)) {
            id = id_for(&format!("{}#{n}", clean_path(path)));
            n += 1;
        }
        id
    }

    pub(super) fn progress(&self, text: &str) {
        self.hooks.progress(text);
    }

    // The boards.

    fn device(&self) -> Result<Store> {
        self.hooks.device().ok_or_else(|| anyhow!("{DEVICE_MISSING}: connect your espvault to use vaults"))
    }

    fn unlocked_device(&self) -> Result<Store> {
        let d = self.device()?;
        if !d.pin_verified() {
            bail!("{VAULT_LOCKED}: unlock your espvault with its passphrase");
        }
        Ok(d)
    }

    fn matches(&self, d: &Store, serial: &str) -> bool {
        has_serial(d, serial) || !serial.is_empty() && self.hooks.same_data(serial, &d.serial())
    }

    /// The connected board with exactly this serial, not a partner.
    fn own_device(&self, serial: &str) -> Option<Store> {
        if serial.is_empty() {
            return None;
        }
        self.hooks.devices().into_iter().chain(self.hooks.device()).find(|d| has_serial(d, serial))
    }

    /// That board, or the chosen one when it holds the same.
    fn own_board(&self, v: &Vault) -> Option<Store> {
        let partner = || self.hooks.device().filter(|d| !v.device_serial.is_empty() && self.matches(d, &v.device_serial));
        self.own_device(&v.device_serial).or_else(partner)
    }

    /// The unlocked espvault that holds this vault's keyfile: the board it was
    /// made on when that one is connected, otherwise the chosen one (a mirror
    /// holds the same keyfile).
    pub(super) fn key_device(&self, v: &Vault) -> Result<Store> {
        // Locked, ask for the passphrase of the own board rather than trusting
        // that a mirror partner has the same keyfile under the same number.
        if let Some(own) = self.own_device(&v.device_serial) {
            if own.pin_verified() {
                return Ok(own);
            }
            if self.device().is_ok_and(|d| has_serial(&d, &v.device_serial)) {
                bail!("{VAULT_LOCKED}: unlock your espvault with its passphrase");
            }
            bail!("{DEVICE_LOCKED}[{}]: {:?} uses the keyfile on {}; unlock that espvault", v.device_serial, v.name, chip_label(&v.device_serial));
        }
        let d = self.unlocked_device()?;
        if self.is_strange(&d, v) && copies_on(&d, v).0.is_empty() {
            return Err(self.not_here(&d, v));
        }
        Ok(d)
    }

    /// Whether d is neither the espvault of the vault nor its mirror.
    fn is_strange(&self, d: &Store, v: &Vault) -> bool {
        !v.device_serial.is_empty() && !self.matches(d, &v.device_serial)
    }

    fn not_here(&self, d: &Store, v: &Vault) -> anyhow::Error {
        let (here, there) = (chip_label(&d.serial()), chip_label(&v.device_serial));
        anyhow!("{DEVICE_MISMATCH}: the keyfile of {:?} is not on {here}; connect {there}, or import that keyfile on this espvault too", v.name)
    }

    pub fn ready(&self, v: &Vault) -> Result<()> {
        self.key_device(v).map(drop)
    }

    pub fn read_keyfile(&self, v: &Vault) -> Result<Zeroizing<Vec<u8>>> {
        let d = self.key_device(v)?;
        let id = self.keyfile_id_on(&d, v)?;
        let kf = d.read(id).context("the keyfile for this vault is not on this espvault")?;
        log!(self, "info", "[Vault] {:?}: keyfile {id} read from {}", v.name, chip_label(&d.serial()));
        Ok(Zeroizing::new(kf))
    }

    /// Finds the vault's keyfile on d. On another board (a mirror partner) the
    /// same id can hold another keyfile when the two were not in sync, and
    /// then the vault only does not open. On its own board a sync can have put
    /// another one there too. So look at the name it was made with.
    pub(super) fn keyfile_id_on(&self, d: &Store, v: &Vault) -> Result<i64> {
        if self.is_strange(d, v) {
            let (copies, named) = copies_on(d, v);
            return copies.first().filter(|_| named > 0).map(|o| o.id).ok_or_else(|| self.not_here(d, v));
        }
        let Ok(objs) = d.list() else { return Ok(v.keyfile_id) };
        let want = v.label();
        let at_id = objs.iter().find(|o| o.id == v.keyfile_id);
        let own = v.device_serial.is_empty() || has_serial(d, &v.device_serial);
        // A keyfile that somebody named otherwise is still the one, but on
        // another espvault only when none there has the name.
        let renamed = at_id.is_some_and(|o| !o.label.starts_with(LABEL));
        if at_id.is_some_and(|o| o.label == want) || renamed && own {
            return Ok(v.keyfile_id);
        }
        let here = chip_label(&d.serial());
        if let Some(o) = objs.iter().find(|o| o.label == want) {
            let there = chip_label(&v.device_serial);
            log!(self, "info", "[Vault] {:?}: keyfile {} on {here} (it is keyfile {} on {there})", v.name, o.id, v.keyfile_id);
            return Ok(o.id);
        }
        if renamed {
            return Ok(v.keyfile_id);
        }
        let held = at_id.map_or("nothing".into(), |o| format!("{:?}", o.label));
        let (name, id) = (&v.name, v.keyfile_id);
        if own {
            bail!("the keyfile of {name:?} is no longer on {here}: keyfile {id} there is {held}, and no keyfile is named {want:?} (a mirror sync may have replaced it; check Backup & sync for a copy from before)");
        }
        bail!(
            "{DEVICE_MISMATCH}: the keyfile of {name:?} is not on {here} (keyfile {id} there is {held}; the two boards are not in sync); connect {}",
            chip_label(&v.device_serial)
        )
    }

    // The list.

    /// Tells of a vault whether it belongs to the chosen espvault: that one, or
    /// its mirror, made it, or it has the keyfile. Without one they all do.
    pub fn of_chosen(&self) -> impl Fn(&Vault) -> bool + '_ {
        let chosen = self.hooks.device();
        let objs = chosen.as_ref().and_then(|d| d.list().ok()).unwrap_or_default();
        move |v| {
            let made = |d: &Store| v.device_serial.is_empty() || self.matches(d, &v.device_serial);
            chosen.as_ref().is_none_or(made) || objs.iter().any(|o| maybe_keyfile(o) && named_for(o, v))
        }
    }

    pub fn list(&self) -> Vec<View> {
        let registered = self.registry();
        if registered.is_empty() {
            return Vec::new();
        }
        let open = drive::all();
        let active = self.hooks.device();
        let objs = active.as_ref().and_then(|d| d.list().ok());
        let view = |v: Vault| {
            let near = v.device_serial.is_empty() || active.as_ref().is_some_and(|d| self.matches(d, &v.device_serial));
            let on_device = objs.as_ref().is_some_and(|l| l.iter().any(|o| if near { o.fid == v.keyfile_fid } else { maybe_keyfile(o) && named_for(o, &v) }));
            let matches = near || on_device;
            let own = self.own_board(&v);
            let file = parts::look(&v.path);
            let mount_point = open.iter().find(|o| same_path(&o.path, &v.path)).map(mount_point).unwrap_or_default();
            View {
                exists: file.is_some() || is_live(&v.path) || vault_on_card(&v.path).is_some(),
                size: file.map_or(0, |f| f.0 as i64),
                form: file.map(|f| f.1).unwrap_or_default(),
                mounted: !mount_point.is_empty(),
                mount_point,
                keyfile_on_device: matches && on_device,
                keyfile_checked: matches && objs.is_some(),
                key_ready: own.as_ref().or(active.as_ref().filter(|_| matches)).is_some_and(|d| d.pin_verified()),
                own: active.is_none() || matches,
                board: chip_label(&v.device_serial),
                other_board: own.is_none() && active.is_some() && !matches,
                vault: v,
            }
        };
        registered.into_iter().map(view).collect()
    }

    pub fn get(&self, id: &str) -> Result<View> {
        self.list().into_iter().find(|v| v.id == id).ok_or_else(|| anyhow!("vault not found"))
    }

    // Making one.

    pub fn create(&self, ctx: &Ctx, mut r: CreateRequest) -> Result<View> {
        let source = if r.keyfile_of.is_empty() { None } else { Some(self.find(&r.keyfile_of)?) };
        let d = match &source {
            Some(v) => self.key_device(v)?,
            None => self.unlocked_device()?,
        };
        r.name = r.name.trim().into();
        if r.name.is_empty() {
            bail!("give your vault a name");
        }
        if r.size_mb < 5 {
            bail!("a vault must be at least 5 MB");
        }
        if r.path.is_empty() {
            r.path = default_path(&r.name);
        }
        if ext(&r.path).is_empty() {
            r.path += EXT;
        }
        let card = vault_on_card(&r.path).is_some();
        let folder = !card && !r.passing && !r.one_file && is_vault_name(r.path.as_ref());
        let path = PathBuf::from(&r.path);
        if path.exists() {
            bail!("{} already exists; choose another name", base(&r.path));
        }
        let dir = path.parent().unwrap_or(Path::new("."));
        if !card {
            let _ = fs::create_dir_all(dir);
        }
        let or = |s: String, usual: &str| if s.is_empty() { usual.to_string() } else { s };
        r.encryption = or(r.encryption, "AES");
        r.hash = or(r.hash, "sha512");
        r.filesystem = or(r.filesystem, "exFAT");
        if !FILESYSTEMS.iter().any(|f| *f == r.filesystem) {
            bail!("a vault cannot get the file system {:?} on this computer", r.filesystem);
        }
        // A larger copy keeps what the vault has.
        if source.is_none() {
            veracrypt::allowed(&r.password, r.pim, &r.hash)?;
        }
        let key = self.keyfile_for(&d, &r.name, source.as_ref(), r.keyfile_size)?;
        let made = || -> Result<()> {
            if source.is_none() {
                // Without it nothing opens the vault.
                read_back(&d, key.id, &key.data)?;
            }
            let size = (r.size_mb as u64) << 20;
            let what = format!("Creating the vault of {}…", size_text(size as i64));
            self.progress(&what);
            let o = CreateOptions {
                path: path.clone(),
                name: r.name.clone(),
                size,
                secret: Secret { password: r.password.clone(), keyfiles: vec![key.data.clone()], pim: r.pim },
                encryption: r.encryption.clone(),
                hash: r.hash.clone(),
                filesystem: r.filesystem.clone(),
                // Windows would fill the file with zeros instead.
                fill: !card && r.full_format || !card && !folder && cfg!(windows) && !(r.passing && can_sparse(dir)),
            };
            let mut told = Instant::now();
            let tell = |done| {
                if told.elapsed() > Duration::from_millis(500) {
                    told = Instant::now();
                    self.hooks.step((done >> 20) as i64, r.size_mb, &what);
                }
            };
            let made = if card {
                self.card_servers()?.make_on_card(ctx, &r.path, &o, tell)
            } else if folder {
                parts::create(ctx, &o, tell)
            } else {
                veracrypt::create(ctx, &o, tell)
            };
            made.inspect_err(|e| log!(self, "error", "[Vault] Create failed: {}", text(e)))
        };
        if let Err(e) = made() {
            if source.is_none() {
                let _ = d.delete(key.id);
            }
            return Err(e);
        }
        let later = !["exFAT", "none"].contains(&r.filesystem.as_str());
        let v = Vault {
            id: self.fresh_id(&r.path),
            name: r.name,
            path: r.path,
            keyfile_id: key.id,
            keyfile_fid: key.fid,
            key_label: key.label,
            hash: r.hash,
            pim: r.pim,
            encryption: r.encryption,
            format: if later { r.filesystem } else { String::new() },
            has_password: !r.password.is_empty(),
            created: time::minute(util::unix_now()),
            device_serial: key.serial,
            stays: r.one_file,
            ..Default::default()
        };
        self.put(&v)?;
        log!(self, "info", "[Vault] {:?} created at {} (keyfile {} on the espvault)", v.name, v.path, v.keyfile_fid);
        if r.passing {
            return self.get(&v.id);
        }
        let open = self.unlock(ctx, &v.id, &r.password);
        if open.is_err() && later {
            // Without its file system it is of no use.
            let _ = self.remove(&v.path);
            if source.is_none() {
                let _ = self.drop_keyfile(&v);
            }
            let _ = self.forget(&v.id);
        }
        open
    }

    fn keyfile_for(&self, d: &Store, name: &str, source: Option<&Vault>, size: usize) -> Result<Keyfile> {
        if let Some(s) = source {
            let data = d.read(self.keyfile_id_on(d, s)?).context("reading the keyfile from your espvault failed")?;
            let (label, serial) = (s.label(), s.device_serial.clone());
            return Ok(Keyfile { id: s.keyfile_id, fid: s.keyfile_fid.clone(), label, serial, data: Zeroizing::new(data) });
        }
        self.progress("Generating a keyfile on your espvault…");
        let data = Zeroizing::new(d.new_keyfile_bytes(keyfile::size(size)?)?);
        let label = format!("{LABEL}{name}");
        let id = d.create(&label, "VeraCrypt", true, &data).context("storing the keyfile on your espvault failed")?;
        let (fid, label) = object_at(d, id).map_or((String::new(), label), |o| (o.fid, o.label));
        Ok(Keyfile { id, fid, label, serial: d.serial(), data })
    }

    // Opening and closing.

    pub fn unlock(&self, ctx: &Ctx, id: &str, password: &str) -> Result<View> {
        self.open(ctx, id, password, false)
    }

    pub(super) fn open(&self, ctx: &Ctx, id: &str, password: &str, read_only: bool) -> Result<View> {
        let mut v = self.find(id)?;
        self.key_device(&v)?;
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        if let Some(o) = drive::find(&v.path) {
            log!(self, "info", "[Vault] {:?} was already unlocked at {}", v.name, o.target);
            let _ = self.update(id, |x| note_target(x, &o.target));
            return self.get(id);
        }
        if vault_on_card(&v.path).is_some() {
            return self.open_on_card(ctx, v, password, read_only);
        }
        if !Path::new(&v.path).exists() {
            bail!("vault file not found: {}", v.path);
        }
        v = self.settle(&v, password, || parts::peek(&v.path))?;
        if v.next_keyfile_id != 0 && v.server.is_empty() {
            // Finish a new keyfile that was cut off. When this does not work,
            // the vault may still open below.
            match self.home_of(&v).map(|home| self.rekey(&v, &home, password, 0)) {
                Ok(Ok((n, _))) => v = n,
                Ok(Err(e)) => log!(self, "warn", "[Vault] The new keyfile of {:?} is not finished: {}", v.name, text(&e)),
                Err(_) => {}
            }
        }
        let key = self.key(&v, password, read_only)?;
        self.progress(&format!("Unlocking {}…", v.name));
        let (hooks, name) = (self.hooks.clone(), v.name.clone());
        let log = move |t| hooks.log("warn", format!("[Vault] {name:?}: {t}"));
        let ready = holder::start(ctx, &v.path, &key, log).map_err(|e| self.explain(&v, e))?;
        self.opened(id, &ready)
    }

    fn card_servers(&self) -> Result<Arc<Servers>> {
        self.hooks.servers().context("a vault on an SD card opens in the app of espcrypt, while that runs")
    }

    /// The app itself holds a vault on a card, as it has the espvault.
    fn open_on_card(&self, ctx: &Ctx, mut v: Vault, password: &str, read_only: bool) -> Result<View> {
        let servers = self.card_servers()?;
        self.progress(&format!("Unlocking {}…", v.name));
        let disk = servers.open_on_card(ctx, &v.path)?;
        disk.get_ready();
        let mut open = || {
            v = self.settle(&v, password, || Ok((disk.size(), Box::new(Through(disk.clone())))))?;
            let key = self.key(&v, password, read_only)?;
            let (hooks, name) = (self.hooks.clone(), v.name.clone());
            let log = Arc::new(move |t| hooks.log("warn", format!("[Vault] {name:?}: {t}")));
            key.open(ctx, disk.clone(), disk.size(), &v.path, log)
        };
        let (held, ready) = match open() {
            Ok(r) => r,
            Err(e) => {
                let _ = disk.close();
                return Err(self.explain(&v, e));
            }
        };
        let (hooks, name) = (self.hooks.clone(), v.name.clone());
        held.at_close(move || disk.close().inspect_err(|e| hooks.log("error", format!("[Vault] not everything of {name:?} is on the SD card: {}", text(e)))));
        self.cards.lock().insert(v.id.clone(), held);
        self.opened(&v.id, &ready)
    }

    /// Closes the vaults on SD cards, also when something still uses them: they
    /// are gone with this process.
    pub fn close_cards(&self) {
        let all = std::mem::take(&mut *self.cards.lock());
        for c in all.into_values() {
            let _ = c.close(true);
        }
    }

    /// Deletes the file of a vault.
    fn remove(&self, path: &str) -> Result<()> {
        if vault_on_card(path).is_some() {
            return self.card_servers()?.delete_on_card(&Ctx::new().within(Duration::from_secs(60)), path);
        }
        match parts::remove(Path::new(path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// The vault as it opens here. When its own espvault is not connected, the
    /// chosen one can have the same keyfile: copied to it, or from a backup.
    /// That one gave it another number and maybe another name, so the vault
    /// itself tells which one fits. From then on it belongs to this espvault.
    pub fn settle(&self, v: &Vault, password: &str, disk: impl FnOnce() -> Result<(u64, Box<dyn Disk>)>) -> Result<Vault> {
        let Some(d) = self.not_its_board(v) else { return Ok(v.clone()) };
        self.progress(&format!("Reading the keyfile of {}…", v.name));
        let (size, disk) = disk()?;
        let (copies, named) = copies_on(&d, v);
        for o in copies {
            let keyfile = Zeroizing::new(d.read(o.id)?);
            let s = Secret { password: password.to_string().into(), keyfiles: vec![keyfile], pim: v.pim };
            match Header::open(&*disk, size, &s, &v.hash, &v.encryption) {
                Err(e) if bad_header(&e) => continue,
                opened => drop(opened?),
            }
            let serial = d.serial();
            // A name that somebody gave it says nothing of this vault, and what
            // deletes the vault then leaves it alone.
            let key_label = if o.label.starts_with(LABEL) { o.label } else { v.label() };
            let mut v = Vault { device_serial: serial.clone(), keyfile_id: o.id, keyfile_fid: o.fid, key_label, ..v.clone() };
            (v.next_keyfile_id, v.next_keyfile_fid) = Default::default();
            // The one on a server says the same to every computer.
            if v.server.is_empty() {
                self.update(&v.id, |x| *x = v.clone())?;
                log!(self, "info", "[Vault] {:?} now belongs to {}", v.name, chip_label(&serial));
            }
            return Ok(v);
        }
        if named > 0 && v.has_password {
            bail!("could not unlock: wrong password?");
        }
        Err(self.not_here(&d, v))
    }

    /// What opens a vault, with the keyfile from its espvault.
    pub fn key(&self, v: &Vault, password: &str, read_only: bool) -> Result<Key> {
        if v.has_password && password.is_empty() {
            bail!("{PASSWORD_REQUIRED}: this vault also has a password");
        }
        self.progress(&format!("Reading the keyfile of {}…", v.name));
        drive::get_ready();
        let secret = |k| Secret { password: password.to_string().into(), keyfiles: vec![k], pim: v.pim };
        let mut secrets = vec![secret(self.read_keyfile(v)?)];
        if v.next_keyfile_id != 0 {
            let next = Vault { keyfile_id: v.next_keyfile_id, keyfile_fid: v.next_keyfile_fid.clone(), ..v.clone() };
            secrets.extend(self.read_keyfile(&next).ok().map(secret));
        }
        let target = if cfg!(windows) { free_drive_letters().concat() } else { free_mount_dir(&v.name) };
        if target.is_empty() {
            bail!("no drive letter is free");
        }
        let ask = Ask { name: v.name.clone(), target, format: v.format.clone() };
        Ok(Key { secrets, hash: v.hash.clone(), encryption: v.encryption.clone(), read_only, ask })
    }

    /// Says why a vault did not open.
    pub fn explain(&self, v: &Vault, e: anyhow::Error) -> anyhow::Error {
        log!(self, "error", "[Vault] Unlock of {:?} failed: {}", v.name, text(&e));
        if needs_password(&e) {
            return e;
        }
        if v.has_password && bad_header(&e) {
            return anyhow!("could not unlock: wrong password?");
        }
        if self.not_its_board(v).is_some() {
            return anyhow!("{DEVICE_MISMATCH}: {:?} belongs to {}; connect that espvault", v.name, chip_label(&v.device_serial));
        }
        e.context("could not unlock")
    }

    /// Notes that a vault is open now, and describes it. Asking the espvault for
    /// everything again would only keep people waiting.
    pub fn opened(&self, id: &str, r: &Ready) -> Result<View> {
        let v = self.find(id)?;
        self.update(id, |x| {
            note_target(x, &r.target);
            x.format.clear();
            x.exposed |= r.bare;
            if r.which > 0 {
                (x.keyfile_id, x.keyfile_fid) = (v.next_keyfile_id, v.next_keyfile_fid.clone());
                (x.next_keyfile_id, x.next_keyfile_fid) = (0, String::new());
            }
        })?;
        let v = self.find(id)?;
        self.hooks.after_open(&v);
        if r.bare {
            let (title, text) = match vault_on_card(&v.path) {
                Some(_) => (format!("Make {} again", v.name), EXPOSED_ON_CARD),
                None => (format!("Make {} safe", v.name), EXPOSED),
            };
            self.hooks.notice(&title, text);
        }
        log!(self, "info", "[Vault] {:?} unlocked at {}", v.name, r.target);
        let file = parts::look(&v.path);
        Ok(View {
            exists: true,
            mounted: true,
            mount_point: shown(&r.target),
            keyfile_on_device: true,
            keyfile_checked: true,
            key_ready: true,
            own: true,
            board: chip_label(&v.device_serial),
            size: file.map_or(0, |f| f.0 as i64),
            form: file.map(|f| f.1).unwrap_or_default(),
            other_board: false,
            vault: v,
        })
    }

    /// Closes a vault. With force also when something still has it open: what
    /// a program has not saved yet is lost, so only on the user's word.
    pub fn lock(&self, ctx: &Ctx, id: &str, force: bool) -> Result<()> {
        // Without asking the espvault, which can be busy or gone.
        let v = self.find(id)?;
        if !still_mounted(&v) {
            return Ok(());
        }
        self.hooks.before_lock(ctx, id)?;
        if let Some(o) = drive::find(&v.path) {
            self.progress(&format!("Locking {}…", v.name));
            let closed = o.close(force).map_err(|e| {
                let what = if e.is::<NotSaved>() { "{} is locked, but what was saved in it last did not reach the SD card" } else { "could not lock {}" };
                e.context(what.replace("{}", &v.name))
            });
            if !closed? {
                return Err(InUse(v.name.clone()).into());
            }
            self.cards.lock().remove(id);
        }
        if !v.letter.is_empty() || !v.mount_dir.is_empty() {
            let _ = self.update(id, |x| (x.letter, x.mount_dir) = Default::default());
        }
        log!(self, "info", "[Vault] {:?} locked", v.name);
        self.hooks.after_lock(ctx, &v)
    }

    /// Closes the open ones that which picks, all at the same time. Gives how
    /// many there were.
    fn lock_where(&self, ctx: &Ctx, which: impl Fn(&Vault) -> bool) -> (usize, Result<()>) {
        let now = drive::all();
        let is_open = |v: &Vault| now.iter().any(|o| same_path(&o.path, &v.path));
        let open: Vec<Vault> = self.registry().into_iter().filter(|v| is_open(v) && which(v)).collect();
        let errs: Vec<String> = std::thread::scope(|s| {
            let all: Vec<_> = open.iter().map(|v| s.spawn(|| self.lock(ctx, &v.id, false).err().map(|e| text(&e)))).collect();
            all.into_iter().filter_map(|t| t.join().ok().flatten()).collect()
        });
        (open.len(), if errs.is_empty() { Ok(()) } else { Err(anyhow!(errs.join("; "))) })
    }

    pub fn lock_all(&self, ctx: &Ctx) -> (usize, Result<()>) {
        self.lock_where(ctx, |_| true)
    }

    pub fn lock_for_device(&self, ctx: &Ctx, serial: &str) -> (usize, Result<()>) {
        self.lock_where(ctx, |v| v.uses_device(serial) || on_card_of(v, serial))
    }

    /// Closes the vaults of a board that is gone: its own, and those of its sync
    /// partner that were opened with it because the partner is not here.
    pub fn lock_for_lost(&self, ctx: &Ctx, serial: &str) -> (usize, Result<()>) {
        self.lock_where(ctx, |v| {
            let s = &v.device_serial;
            v.uses_device(serial)
                || on_card_of(v, serial)
                || !s.is_empty() && !serial.is_empty() && self.hooks.same_data(s, serial) && self.own_device(s).is_none()
        })
    }

    // Changing the list.

    pub fn adopt(&self, v: Vault) -> Result<Vault> {
        let v = Vault { id: self.fresh_id(&v.path), letter: String::new(), mount_dir: String::new(), ..v };
        self.put(&v)?;
        Ok(v)
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<()> {
        self.update(id, |v| (v.key_label, v.name) = (v.label(), name.trim().into()))
    }

    pub fn move_file(&self, id: &str, path: &str) -> Result<()> {
        let v = self.get(id)?;
        if v.mounted {
            bail!("lock {} first", v.name);
        }
        not_on_card(&v)?;
        if v.form == parts::Form::Text {
            bail!("transfer this vault to the new version first");
        }
        if fs::symlink_metadata(path).is_ok() {
            bail!("{} already exists", base(path));
        }
        parts::rename(v.path.as_ref(), path.as_ref())?;
        self.update(id, |x| x.path = path.into()).inspect_err(|_| drop(fs::rename(path, &v.path)))
    }

    pub fn forget(&self, id: &str) -> Result<()> {
        self.edit(|vs| vs.retain(|v| v.id != id))
    }

    /// Deletes a vault with its file and keyfile. Gives what was left behind.
    pub fn destroy(&self, ctx: &Ctx, id: &str) -> Result<Option<String>> {
        let v = self.find(id)?;
        self.lock(ctx, id, false)?;
        self.remove(&v.path)?;
        let left = self.drop_keyfile(&v);
        match &left {
            None => log!(self, "info", "[Vault] {:?} and its keyfile were deleted", v.name),
            Some(left) => log!(self, "info", "[Vault] {:?} was deleted; {left}", v.name),
        }
        self.forget(id)?;
        Ok(left)
    }

    // The password.

    pub fn change_password(&self, ctx: &Ctx, id: &str, old: &str, new: &str) -> Result<()> {
        let v = self.get(id)?;
        not_on_card(&v)?;
        self.key_device(&v)?;
        self.lock(ctx, id, false)?;
        if let Err(e) = self.home_of(&v).and_then(|home| self.change_header(&v, &home, old, new)) {
            if v.mounted {
                let _ = self.unlock(ctx, id, old);
            }
            return Err(e);
        }
        self.update(id, |x| x.has_password = !new.is_empty())?;
        if v.mounted {
            self.unlock(ctx, id, new)?;
        }
        Ok(())
    }

    // A file from somewhere.

    /// Opens a vault file. keyfile says which keyfile, when that is known.
    pub fn open_file(&self, ctx: &Ctx, path: &str, password: &str, keyfile: Option<i64>, has_password: bool) -> Result<Opened> {
        if vault_on_card(path).is_none() && !Path::new(path).exists() {
            bail!("file not found: {path}");
        }
        // Who opens the index means the folder that it is in.
        let path = &parts::whole(path);
        if Path::new(path).is_dir() && !parts::is_folder(path) {
            bail!("there is no vault in this folder");
        }
        if let Some(v) = self.find_by_path(path) {
            return Ok(Opened::Vault(Box::new(self.unlock(ctx, &v.id, password)?)));
        }
        let boards = self.unlocked_boards()?;
        let with = |d: &Store, id: i64| self.open_with(ctx, d, path, password, id, has_password);
        if let Some(id) = keyfile {
            return with(&boards[0], id);
        }
        let (mut fits, choices) = keyfiles_for(&boards[..1], path);
        if fits.is_empty() && boards.len() > 1 {
            fits = keyfiles_for(&boards[1..], path).0;
        }
        let mut last = None;
        for (d, id) in fits {
            match with(&d, id) {
                Err(e) if !ctx.done() && !needs_password(&e) => last = Some(e),
                other => return other,
            }
        }
        if let Some(e) = last {
            return Err(e);
        }
        match choices.as_slice() {
            [] => bail!("there is no keyfile on this espvault that could open this file"),
            [one] => with(&boards[0], one.id),
            _ => Ok(Opened::Choose(choices)),
        }
    }

    fn open_with(&self, ctx: &Ctx, d: &Store, path: &str, password: &str, keyfile: i64, has_password: bool) -> Result<Opened> {
        let o = object_at(d, keyfile).ok_or_else(|| anyhow!("that keyfile is not on the espvault"))?;
        let v = Vault {
            id: self.fresh_id(path),
            name: stem(path).into(),
            path: path.into(),
            keyfile_id: keyfile,
            keyfile_fid: o.fid,
            key_label: o.label,
            has_password: has_password || !password.is_empty(),
            created: time::minute(util::unix_now()),
            device_serial: d.serial(),
            ..Default::default()
        };
        self.put(&v)?;
        match self.unlock(ctx, &v.id, password) {
            Ok(view) => Ok(Opened::Vault(Box::new(view))),
            Err(e) => {
                let _ = self.forget(&v.id);
                Err(e)
            }
        }
    }

    /// The unlocked boards, the chosen one first.
    fn unlocked_boards(&self) -> Result<Vec<Store>> {
        let active = self.unlocked_device();
        let serial = active.as_ref().map(|d| d.serial()).unwrap_or_default();
        let others = self.hooks.devices().into_iter().filter(|d| d.pin_verified() && d.serial() != serial);
        let out: Vec<Store> = active.as_ref().ok().cloned().into_iter().chain(others).collect();
        if out.is_empty() { active.map(|d| vec![d]) } else { Ok(out) }
    }

    // The keyfile.

    /// The chosen espvault when the one of the vault is not connected. It can
    /// still have the keyfile, from a restored backup, but its keyfile with the
    /// same number can also be of something else.
    fn not_its_board(&self, v: &Vault) -> Option<Store> {
        if v.device_serial.is_empty() || self.own_board(v).is_some() { None } else { self.hooks.device() }
    }

    pub(super) fn used_by(&self, v: &Vault) -> Option<String> {
        let other = |o: &Vault| {
            let same_item = !v.server.is_empty() && o.server == v.server && o.server_item == v.server_item;
            o.id != v.id && !same_item && v.same_keyfile(o)
        };
        let here = self.registry().into_iter().find(other).map(|o| format!("because {:?} uses it too", o.name));
        here.or_else(|| self.hooks.used_elsewhere(v))
    }

    /// Deletes the keyfile of a vault that is gone. Gives why, when it stays.
    pub fn drop_keyfile(&self, v: &Vault) -> Option<String> {
        if let Some(why) = self.used_by(v) {
            return Some(format!("its keyfile stays, {why}"));
        }
        let board = if v.device_serial.is_empty() { "its espvault".into() } else { chip_label(&v.device_serial) };
        let stays = |why: &str| Some(format!("its keyfile stays on {board}, which {why}"));
        let Some(d) = self.own_board(v) else { return stays("is not connected") };
        if !d.pin_verified() {
            return stays("is locked");
        }
        let Ok(objs) = d.list() else { return stays("did not answer") };
        let mine: Vec<&DataObject> = objs.iter().filter(|o| o.label == v.label()).collect();
        if v.next_keyfile_id != 0 && v.next_keyfile_id != v.keyfile_id && mine.iter().any(|o| o.id == v.next_keyfile_id) {
            let _ = d.delete(v.next_keyfile_id);
        }
        // Its mirror can have it under another number. On its own board another
        // number is the keyfile of another vault with the same name.
        let other = || match mine.iter().filter(|o| o.id != v.next_keyfile_id).collect::<Vec<_>>()[..] {
            [one] if !v.device_serial.is_empty() && !has_serial(&d, &v.device_serial) => Some(one),
            _ => None,
        };
        let Some(o) = mine.iter().find(|o| o.id == v.keyfile_id).or_else(other) else {
            return Some(format!("its keyfile was not found on {board}"));
        };
        d.delete(o.id).err().map(|_| format!("its keyfile could not be removed from {board}"))
    }

    pub fn log(&self, level: &str, text: String) {
        self.hooks.log(level, text);
    }
}

/// Its file is on the SD card of this board, wherever its keyfile is.
fn on_card_of(v: &Vault, serial: &str) -> bool {
    vault_on_card(&v.path).and_then(|(place, _)| card_of(place)).is_some_and(|s| s == serial)
}

/// What changes the file of a vault works on one of this computer.
pub fn not_on_card(v: &Vault) -> Result<()> {
    if vault_on_card(&v.path).is_some() {
        bail!("this does not work for a vault on an SD card; make a new vault and copy the files");
    }
    Ok(())
}

struct Through(Arc<LiveDisk>);

impl Disk for Through {
    fn read_at(&self, b: &mut [u8], at: u64) -> Result<()> {
        self.0.read_at(b, at)
    }
    fn write_at(&self, b: &[u8], at: u64) -> Result<()> {
        self.0.write_at(b, at)
    }
    fn flush(&self) -> Result<()> {
        self.0.flush()
    }
}

/// How the place of a drive is shown.
fn shown(target: &str) -> String {
    if cfg!(windows) { format!("{target}:") } else { target.into() }
}

fn mount_point(o: &Open) -> String {
    shown(&o.target)
}

fn note_target(v: &mut Vault, target: &str) {
    *(if cfg!(windows) { &mut v.letter } else { &mut v.mount_dir }) = target.into();
}

/// Whether the drive of an open vault is there.
pub fn still_mounted(v: &Vault) -> bool {
    drive::find(&v.path).is_some()
}

fn maybe_keyfile(o: &DataObject) -> bool {
    o.private && !["TOTP", "APIKEY", SERVER_APP, FILES_APP, SEND_APP].contains(&o.app.as_str())
}

/// A name without what the app puts before it, and as a file would have it.
fn bare(name: &str) -> String {
    let name = safe_name(&util::safe_file_name(name)).to_lowercase();
    let first = safe_name(LABEL).to_lowercase();
    name.strip_prefix(&first).unwrap_or(&name).trim().into()
}

fn named_for(o: &DataObject, v: &Vault) -> bool {
    [&v.label(), &v.name, stem(&v.path)].iter().any(|n| !n.is_empty() && bare(n) == bare(&o.label))
}

/// The keyfiles on another espvault that can be the one of this vault, and how
/// many of them have its name. Those come first, the newest before the others.
fn copies_on(d: &Store, v: &Vault) -> (Vec<DataObject>, usize) {
    const MOST: usize = 12;
    let mut all: Vec<DataObject> = d.list().unwrap_or_default().into_iter().filter(maybe_keyfile).collect();
    // The ones that were made for another vault are not it.
    all.retain(|o| named_for(o, v) || !o.label.starts_with(LABEL));
    all.sort_by_key(|o| (!named_for(o, v), -o.id));
    all.truncate(MOST);
    let named = all.iter().filter(|o| named_for(o, v)).count();
    (all, named)
}

/// The keyfiles that fit a file by their name, and all that could.
fn keyfiles_for(boards: &[Store], path: &str) -> (Vec<(Store, i64)>, Vec<KeyfileChoice>) {
    static COPY: std::sync::LazyLock<regex_lite::Regex> = std::sync::LazyLock::new(|| {
        regex_lite::Regex::new(r"(?i)([ _-]*\(\d+\)|[ _-]+(copy|kopie)([ _-]*\(?\d+\)?)?|[ _-]+\d+)$").expect("a good pattern")
    });
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    let machine = same(ext(path), MACHINE_EXT);
    let listed: Vec<(&Store, Vec<DataObject>)> =
        boards.iter().map(|d| (d, d.list().unwrap_or_default().into_iter().filter(maybe_keyfile).collect())).collect();
    let mut names = vec![stem(path).to_string(), COPY.replace(stem(path), "").into_owned()];
    names.dedup();
    let mut fits = Vec::new();
    for name in &names {
        for (d, objs) in &listed {
            for o in objs {
                let title = o.label.strip_prefix(LABEL).unwrap_or(&o.label);
                let safe = safe_name(title);
                let named = [&o.label, title, &safe].iter().any(|l| same(l, name) || same(l, base(path)));
                if named || machine && same(&safe, &format!("VM {name}")) {
                    fits.push(((*d).clone(), o.id));
                }
            }
        }
    }
    let first = listed.into_iter().next().map(|(_, o)| o).unwrap_or_default();
    let choices: Vec<KeyfileChoice> = first.into_iter().map(|o| KeyfileChoice { id: o.id, label: o.label }).collect();
    let machines: Vec<KeyfileChoice> = choices.iter().filter(|c| c.label.starts_with("Vault: VM ")).cloned().collect();
    (fits, if machine && !machines.is_empty() { machines } else { choices })
}

fn mount_root() -> PathBuf {
    if crate::linuxsys::is_root() && cfg!(target_os = "linux") {
        return "/mnt/espcrypt".into();
    }
    util::real_path(&dirs::home_dir().unwrap_or_default()).join("Vaults")
}

fn free_mount_dir(name: &str) -> String {
    let root = mount_root();
    let _ = util::private_folder(&root);
    let name = safe_name(name);
    for i in 1..100 {
        let p = root.join(if i == 1 { name.clone() } else { format!("{name} {i}") });
        let free = match fs::read_dir(&p) {
            Ok(mut d) => d.next().is_none(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
        if free {
            return p.to_string_lossy().into();
        }
    }
    String::new()
}

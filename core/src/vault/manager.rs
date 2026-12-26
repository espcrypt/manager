use super::drive::*;
use super::*;
use crate::errors::text;
use crate::linuxsys::needs_password;
use crate::util::{base, clean_path, ext, real_path, same_path, size_text, stem};
use crate::veracrypt::{self, BadHeader, ChangeOptions, CreateOptions, MountOptions, MountedVolume, TempKeyfiles, bad_header};
use crate::{config, time};
use anyhow::{Context, anyhow, bail};
use parking_lot::Mutex;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::thread::JoinHandle;
use std::time::Duration;

pub struct Manager {
    pub(super) hooks: Arc<dyn Hooks>,
    file: PathBuf,
    one: Mutex<()>,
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

/// A vault of a server that is open live has no file here.
fn live(path: &str) -> bool {
    path.starts_with(r"\Device\")
}

pub(super) fn other_cipher() -> anyhow::Error {
    anyhow!("this does not work for a vault with another encryption than AES, or with this hash; on a Mac or Linux computer it does")
}

macro_rules! log {
    ($m:expr, $level:literal, $($x:tt)*) => { $m.hooks.log($level, format!($($x)*)) };
}
pub(super) use log;

impl Manager {
    pub fn new(hooks: Arc<dyn Hooks>) -> Manager {
        let m = Manager { hooks, file: config::dir().join("vaults.json"), one: Mutex::new(()) };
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
        self.registry().into_iter().find(|v| same_path(&v.path, path))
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
        // A board with a restored backup holds the same keyfile under the same
        // id. VeraCrypt refuses a wrong one, so this only saves a false "wrong
        // espvault".
        let holds = || !v.keyfile_fid.is_empty() && object_at(&d, v.keyfile_id).is_some_and(|o| o.fid == v.keyfile_fid);
        if !v.device_serial.is_empty() && !self.matches(&d, &v.device_serial) && !holds() {
            bail!("{DEVICE_MISMATCH}: this vault belongs to {}; select that espvault", v.device_serial);
        }
        Ok(d)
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
    /// VeraCrypt then only says "wrong keyfile". On its own board a sync can
    /// have put another one there too. So look at the name it was made with.
    pub(super) fn keyfile_id_on(&self, d: &Store, v: &Vault) -> Result<i64> {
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

    pub fn list(&self) -> Vec<View> {
        let registered = self.registry();
        if registered.is_empty() {
            return Vec::new();
        }
        let mounted = if cfg!(windows) {
            Vec::new()
        } else {
            veracrypt::list(&Ctx::new().within(Duration::from_secs(15)), &veracrypt::detect()).unwrap_or_default()
        };
        let active = self.hooks.device();
        let objs = active.as_ref().and_then(|d| d.list().ok());
        let view = |v: Vault| {
            let on_device = objs.as_ref().is_some_and(|l| l.iter().any(|o| o.fid == v.keyfile_fid));
            let matches =
                v.device_serial.is_empty() || active.as_ref().is_some_and(|d| self.matches(d, &v.device_serial) || on_device);
            let own = self.own_board(&v);
            let meta = fs::metadata(&v.path).ok();
            let mount_point = mount_point_of(&v, &mounted).unwrap_or_default();
            View {
                exists: meta.is_some() || live(&v.path),
                size: meta.map_or(0, |m| m.len() as i64),
                mounted: !mount_point.is_empty(),
                mount_point,
                keyfile_on_device: matches && on_device,
                keyfile_checked: matches && objs.is_some(),
                key_ready: own.as_ref().is_some_and(|d| d.pin_verified()),
                own: active.is_none() || matches,
                board: chip_label(&v.device_serial),
                other_board: own.is_none() && active.is_some() && !v.device_serial.is_empty(),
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
        let info = veracrypt::detect();
        if !info.installed {
            bail!("VeraCrypt is not installed yet");
        }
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
        let path = PathBuf::from(&r.path);
        if path.exists() {
            bail!("{} already exists; choose another name", base(&r.path));
        }
        let dir = path.parent().unwrap_or(Path::new("."));
        let _ = fs::create_dir_all(dir);
        let or = |s: String, usual: &str| if s.is_empty() { usual.to_string() } else { s };
        r.encryption = or(r.encryption, "AES");
        r.hash = or(r.hash, "sha512");
        r.filesystem = or(r.filesystem, "exFAT");
        veracrypt::can_format(&r.filesystem)?;
        let key = self.keyfile_for(&d, &r.name, source.as_ref(), r.keyfile_size)?;
        let made = || -> Result<()> {
            let keyfiles = TempKeyfiles::new(std::slice::from_ref(&key.data))?;
            let what = format!("Creating the vault of {}…", size_text(r.size_mb << 20));
            self.progress(&what);
            let _watch = self.watch_growth(path.clone(), r.size_mb, what);
            veracrypt::create(ctx, &info, &CreateOptions {
                path: r.path.clone(),
                size: format!("{}M", r.size_mb),
                password: r.password.clone(),
                pim: r.pim,
                encryption: r.encryption.clone(),
                hash: r.hash.clone(),
                filesystem: r.filesystem.clone(),
                quick: !r.full_format,
                dynamic: r.passing && !r.full_format && can_sparse(dir),
                keyfiles: keyfiles.paths.clone(),
            })
            .inspect_err(|e| {
                let _ = fs::remove_file(&path);
                log!(self, "error", "[Vault] Create failed: {}", text(e));
            })
        };
        if let Err(e) = made() {
            if source.is_none() {
                let _ = d.delete(key.id);
            }
            return Err(e);
        }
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
            has_password: !r.password.is_empty(),
            created: time::minute(util::unix_now()),
            device_serial: key.serial,
            ..Default::default()
        };
        self.put(&v)?;
        log!(self, "info", "[Vault] {:?} created at {} (keyfile {} on the espvault)", v.name, v.path, v.keyfile_fid);
        if r.passing { self.get(&v.id) } else { self.unlock(ctx, &v.id, &r.password) }
    }

    /// Tells how far VeraCrypt has written the new file. After the last write
    /// it still makes the file system, which nobody can count.
    fn watch_growth(&self, path: PathBuf, size_mb: i64, text: String) -> Watch {
        let hooks = self.hooks.clone();
        let mut last = -1;
        Watch::new(move || {
            let Some(mb) = written(&path).map(|n| n >> 20).filter(|n| *n != last) else { return true };
            last = mb;
            if mb >= size_mb - 1 {
                hooks.progress("Making the file system of the vault…");
                return false;
            }
            hooks.step(mb, size_mb, &text);
            true
        })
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
        let info = veracrypt::detect();
        if !info.installed {
            bail!("VeraCrypt is not installed yet");
        }
        if !Path::new(&v.path).exists() && !live(&v.path) {
            bail!("vault file not found: {}", v.path);
        }
        if v.next_keyfile_id != 0 && v.server.is_empty() {
            // Finish a new keyfile that was cut off. When this does not work,
            // the vault may still open below.
            match self.home_of(&v).map(|home| self.rekey(&v, &home, password, 0)) {
                Ok(Ok((n, _))) => v = n,
                Ok(Err(e)) => log!(self, "warn", "[Vault] The new keyfile of {:?} is not finished: {}", v.name, text(&e)),
                Err(_) => {}
            }
        }
        self.progress(&format!("Reading the keyfile of {}…", v.name));
        let keyfiles = TempKeyfiles::new(&[self.read_keyfile(&v)?])?;
        let at = |place: &str| {
            log!(self, "info", "[Vault] {:?} was already unlocked at {place}", v.name);
            let place = place.trim_end_matches(':').to_string();
            let _ = self.update(id, |x| *(if cfg!(windows) { &mut x.letter } else { &mut x.mount_dir }) = place.clone());
            self.get(id)
        };
        let ghosts = || {
            let n = veracrypt::reap_ghosts(ctx, &info, &v.path);
            if n > 0 {
                log!(self, "info", "[Vault] Cleaned up {n} leftover mount(s) of {:?}", v.name);
            }
            n > 0
        };
        if let Some(letter) = veracrypt::drive_of(&v.path, &v.letter) {
            return at(&format!("{letter}:"));
        }
        self.progress(&format!("Unlocking {}…", v.name));
        if let Some(point) = veracrypt::mounted_at(ctx, &info, &v.path) {
            return at(&point);
        }
        ghosts();
        let mut o = MountOptions {
            path: v.path.clone(),
            target: if cfg!(windows) { free_drive_letters().into_iter().next().unwrap_or_default() } else { free_mount_dir(&v.name) },
            password: password.to_string().into(),
            keyfiles: keyfiles.paths.clone(),
            hash: v.hash.clone(),
            pim: v.pim,
            read_only,
        };
        let mut out = veracrypt::mount(ctx, &info, &o);
        for _ in 0..3 {
            // Another program can have taken this letter in the meantime.
            let free = free_drive_letters();
            if out.is_ok() || !cfg!(windows) || o.target.is_empty() || free.is_empty() || free.contains(&o.target) {
                break;
            }
            o.target = free[0].clone();
            out = veracrypt::mount(ctx, &info, &o);
        }
        if !cfg!(windows) && out.as_ref().is_err_and(|e| text(e).to_lowercase().contains("already")) && ghosts() {
            out = veracrypt::mount(ctx, &info, &o);
        }
        if out.is_err() && v.next_keyfile_id != 0 {
            let n = Vault { keyfile_id: v.next_keyfile_id, keyfile_fid: v.next_keyfile_fid.clone(), ..v.clone() };
            if let Ok(more) = self.read_keyfile(&n).and_then(|k| TempKeyfiles::new(&[k])) {
                o.keyfiles = more.paths.clone();
                if veracrypt::mount(ctx, &info, &o).is_ok() {
                    out = self.update(id, |x| {
                        (x.keyfile_id, x.keyfile_fid) = (n.keyfile_id, n.keyfile_fid.clone());
                        (x.next_keyfile_id, x.next_keyfile_fid) = (0, String::new());
                    });
                }
            }
        }
        drop(keyfiles);
        let other = self.not_its_board(&v);
        if let Err(e) = out {
            log!(self, "error", "[Vault] Unlock of {:?} failed: {}", v.name, text(&e));
            if needs_password(&e) {
                return Err(e);
            }
            if v.has_password && text(&e).contains("Incorrect password") {
                bail!("could not unlock: wrong password?");
            }
            if other.is_some() {
                bail!("{DEVICE_MISMATCH}: {:?} belongs to {}; connect that espvault", v.name, chip_label(&v.device_serial));
            }
            return Err(e.context("could not unlock"));
        }
        if let Some(d) = other {
            self.move_to(&d, &v);
        }
        let _ = self.update(id, |x| *(if cfg!(windows) { &mut x.letter } else { &mut x.mount_dir }) = o.target.clone());
        let view = self.opened(id, &o.target)?;
        log!(self, "info", "[Vault] {:?} unlocked at {}", v.name, view.mount_point);
        Ok(view)
    }

    /// Describes a vault that was just mounted on target. Asking VeraCrypt and
    /// the espvault for everything again would only keep people waiting.
    fn opened(&self, id: &str, target: &str) -> Result<View> {
        let v = self.find(id)?;
        self.hooks.after_open(&v);
        if cfg!(windows) || !veracrypt::is_mount_point(target) {
            return self.get(id);
        }
        Ok(View {
            exists: true,
            mounted: true,
            mount_point: real_path(Path::new(target)).to_string_lossy().into(),
            keyfile_on_device: true,
            keyfile_checked: true,
            key_ready: true,
            own: true,
            board: chip_label(&v.device_serial),
            size: fs::metadata(&v.path).map_or(0, |m| m.len() as i64),
            other_board: false,
            vault: v,
        })
    }

    /// Closes a vault. With force also when something still has it open: what
    /// a program has not saved yet is lost, so only on the user's word.
    pub fn lock(&self, ctx: &Ctx, id: &str, force: bool) -> Result<()> {
        let v = self.get(id)?;
        if !v.mounted {
            return Ok(());
        }
        self.hooks.before_lock(ctx, id)?;
        let info = veracrypt::detect();
        let mut out = veracrypt::dismount(ctx, &info, &v.mount_point, force);
        for _ in 0..3 {
            if out.is_ok() {
                break;
            }
            util::sleep_ms(1000);
            out = veracrypt::dismount(ctx, &info, &v.mount_point, force);
        }
        if let Err(e) = out {
            if info.installed && !force {
                return Err(InUse(v.name.clone()).into());
            }
            return Err(e.context(format!("could not lock {}", v.name)));
        }
        if cfg!(unix) && Path::new(&v.mount_point).starts_with(mount_root()) {
            let _ = fs::remove_dir(&v.mount_point);
        }
        if !v.letter.is_empty() || !v.mount_dir.is_empty() {
            let _ = self.update(id, |x| (x.letter, x.mount_dir) = Default::default());
        }
        log!(self, "info", "[Vault] {:?} locked", v.name);
        self.hooks.after_lock(ctx, &v.vault)
    }

    /// Closes the open ones that which picks. Gives how many there were.
    fn lock_where(&self, ctx: &Ctx, which: impl Fn(&Vault) -> bool) -> (usize, Result<()>) {
        let open: Vec<View> = self.list().into_iter().filter(|v| v.mounted && which(v)).collect();
        let errs: Vec<String> = open.iter().filter_map(|v| self.lock(ctx, &v.id, false).err().map(|e| text(&e))).collect();
        (open.len(), if errs.is_empty() { Ok(()) } else { Err(anyhow!(errs.join("; "))) })
    }

    pub fn lock_all(&self, ctx: &Ctx) -> (usize, Result<()>) {
        self.lock_where(ctx, |_| true)
    }

    pub fn lock_for_device(&self, ctx: &Ctx, serial: &str) -> (usize, Result<()>) {
        self.lock_where(ctx, |v| v.uses_device(serial))
    }

    /// Closes the vaults of a board that is gone: its own, and those of its sync
    /// partner that were opened with it because the partner is not here.
    pub fn lock_for_lost(&self, ctx: &Ctx, serial: &str) -> (usize, Result<()>) {
        self.lock_where(ctx, |v| {
            let s = &v.device_serial;
            v.uses_device(serial)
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
        if fs::symlink_metadata(path).is_ok() {
            bail!("{} already exists", base(path));
        }
        fs::rename(&v.path, path)?;
        self.update(id, |x| x.path = path.into()).inspect_err(|_| drop(fs::rename(path, &v.path)))
    }

    pub fn forget(&self, id: &str) -> Result<()> {
        self.edit(|vs| vs.retain(|v| v.id != id))
    }

    /// Deletes a vault with its file and keyfile. Gives what was left behind.
    pub fn destroy(&self, ctx: &Ctx, id: &str) -> Result<Option<String>> {
        let v = self.find(id)?;
        self.lock(ctx, id, false)?;
        if let Err(e) = fs::remove_file(&v.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
        let left = self.drop_keyfile(&v);
        match &left {
            None => log!(self, "info", "[Vault] {:?} and its keyfile were deleted", v.name),
            Some(left) => log!(self, "info", "[Vault] {:?} was deleted; {left}", v.name),
        }
        self.forget(id)?;
        Ok(left)
    }

    // The password.

    /// Changes the password of a vault that is not mounted.
    pub fn change_on(&self, ctx: &Ctx, v: &Vault, old: &str, new: &str) -> Result<()> {
        match self.home_of(v).and_then(|home| self.change_header(v, &home, old, new)) {
            Err(e) if bad_header(&e) || !cfg!(windows) => {}
            other => return other,
        }
        if cfg!(windows) {
            return Err(other_cipher().context("wrong current password? Otherwise"));
        }
        let keyfiles = TempKeyfiles::new(&[self.read_keyfile(v)?])?;
        self.progress("Changing the vault password…");
        let o = ChangeOptions {
            path: &v.path,
            old_password: old,
            new_password: new,
            pim: v.pim,
            old_keyfiles: &keyfiles.paths,
            new_keyfiles: &keyfiles.paths,
        };
        veracrypt::change(ctx, &veracrypt::detect(), &o).context("could not change the password (wrong current password?)")?;
        log!(self, "info", "[Vault] Password of {:?} changed", v.name);
        Ok(())
    }

    pub fn change_password(&self, ctx: &Ctx, id: &str, old: &str, new: &str) -> Result<()> {
        let v = self.get(id)?;
        self.key_device(&v)?;
        self.lock(ctx, id, false)?;
        if let Err(e) = self.change_on(ctx, &v, old, new) {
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

    // Letting go.

    /// Makes VeraCrypt let go of a container file, mounted or not.
    pub fn release(&self, ctx: &Ctx, path: &str) -> Result<()> {
        let info = veracrypt::detect();
        if !info.installed || cfg!(windows) {
            return Ok(());
        }
        let ctx = ctx.within(Duration::from_secs(40));
        let plain = |p: &str| p.strip_prefix("/private").unwrap_or(p).to_string();
        let mut out = Ok(());
        for m in veracrypt::list(&ctx, &info)?.iter().filter(|m| same_path(&plain(&m.path), &plain(path))) {
            let target = Some(m.target.trim()).filter(|t| !t.is_empty() && *t != "-").unwrap_or(&m.path);
            if let Err(e) = veracrypt::dismount(&ctx, &info, target, true) {
                out = Err(e);
            }
        }
        out
    }

    /// Makes VeraCrypt let go of the drive a vault was mounted on.
    pub fn release_drive(&self, ctx: &Ctx, v: &Vault) -> Result<()> {
        let target = if cfg!(windows) { &v.letter } else { &v.mount_dir };
        if target.is_empty() {
            return Ok(());
        }
        let info = veracrypt::detect();
        if veracrypt::list(ctx, &info)?.iter().any(|m| m.target.trim_end_matches(':') == target) {
            veracrypt::dismount(ctx, &info, target, true)?;
        }
        Ok(())
    }

    // A file from somewhere.

    /// Opens a vault file. keyfile says which keyfile, when that is known.
    pub fn open_file(&self, ctx: &Ctx, path: &str, password: &str, keyfile: Option<i64>, has_password: bool) -> Result<Opened> {
        if !Path::new(path).exists() {
            bail!("file not found: {path}");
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

    /// Notes that the keyfile of the vault is on d now, after it opened with
    /// that one: a backup was restored on another espvault.
    fn move_to(&self, d: &Store, v: &Vault) {
        if !v.server.is_empty() {
            return;
        }
        let Some(o) = self.keyfile_id_on(d, v).ok().and_then(|id| object_at(d, id)) else { return };
        let serial = d.serial();
        if self.update(&v.id, |x| (x.device_serial, x.keyfile_id, x.keyfile_fid) = (serial.clone(), o.id, o.fid.clone())).is_ok() {
            log!(self, "info", "[Vault] {:?} now belongs to {}", v.name, chip_label(&serial));
        }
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
        let Some(o) = mine.iter().find(|o| o.id == v.keyfile_id).or(mine.iter().find(|o| o.id != v.next_keyfile_id)) else {
            return Some(format!("its keyfile was not found on {board}"));
        };
        d.delete(o.id).err().map(|_| format!("its keyfile could not be removed from {board}"))
    }

    pub fn log(&self, level: &str, text: String) {
        self.hooks.log(level, text);
    }
}

fn mount_point_of(v: &Vault, mounted: &[MountedVolume]) -> Option<String> {
    if cfg!(windows) {
        // Its own file, not just any drive: another vault can have this letter now.
        return veracrypt::drive_of(&v.path, &v.letter).map(|l| l + ":");
    }
    let real = real_path(Path::new(&v.path)).to_string_lossy().into_owned();
    let file = mounted.iter().find(|m| (m.path == real || m.path == v.path) && !veracrypt::is_ghost(m));
    let dir = || mounted.iter().find(|m| !v.mount_dir.is_empty() && m.path.is_empty() && m.target == v.mount_dir);
    file.or_else(dir).map(|m| m.target.clone())
}

/// A quick look whether the drive of an open vault is there, without asking
/// VeraCrypt. When it cannot tell, it says yes.
pub fn still_mounted(v: &Vault) -> bool {
    if cfg!(windows) {
        return veracrypt::drive_of(&v.path, &v.letter).is_some();
    }
    if v.mount_dir.is_empty() {
        return true;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = v.mount_dir.clone();
    std::thread::spawn(move || tx.send(veracrypt::is_mount_point(&dir)));
    rx.recv_timeout(Duration::from_secs(5)).unwrap_or(true)
}

fn maybe_keyfile(o: &DataObject) -> bool {
    o.private && !["TOTP", "APIKEY", SERVER_APP, FILES_APP, SEND_APP].contains(&o.app.as_str())
}

/// The keyfiles that fit a file by their name, and all that could.
fn keyfiles_for(boards: &[Store], path: &str) -> (Vec<(Store, i64)>, Vec<KeyfileChoice>) {
    static COPY: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)([ _-]*\(\d+\)|[ _-]+(copy|kopie)([ _-]*\(?\d+\)?)?|[ _-]+\d+)$").expect("a good pattern")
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
    real_path(&dirs::home_dir().unwrap_or_default()).join("Vaults")
}

fn free_mount_dir(name: &str) -> String {
    let root = mount_root();
    let _ = fs::create_dir_all(&root);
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

/// Says that this needs the header, which only AES vaults show here.
pub(super) fn is_bad_header<T>(r: &Result<T>) -> bool {
    r.as_ref().is_err_and(|e| e.is::<BadHeader>() || bad_header(e))
}

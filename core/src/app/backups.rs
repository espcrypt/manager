//! Backups of boards: by hand, every day by itself, and on a server; and putting
//! them back.
//!
//! Restoring goes in three steps. The file is picked, and only its outline is
//! shown. The passphrase that was in use when it was made opens it, here in the
//! app, and its entries are listed. Then the chosen ones go to the board, sealed
//! with the board's own passphrase, which it keeps.

use super::*;
use crate::backup::{self, Budget, DAILY_EVERY, DAILY_KEEP, File, Opened};
use crate::server::{BackupFile, Fail};
use crate::util::{base, files_like, unix_now};
use anyhow::{Context, bail};
use std::path::{Path, PathBuf};

/// After a failure the server is left alone for a while.
const SERVER_AGAIN: Duration = secs(15 * 60);
/// Without a new backup on the server for this long, the user hears of it.
const SERVER_LATE: i64 = 3 * 24 * 3600;

#[derive(Default)]
pub(super) struct Backups {
    /// One round at a time.
    round: Mutex<()>,
    open: Mutex<Option<Held>>,
    waiting: Mutex<HashMap<String, Waiting>>,
    server: Mutex<ServerState>,
}

/// The file that is being restored.
struct Held {
    name: String,
    file: File,
    sealed: Vec<u8>,
    opened: Option<Opened>,
}

/// What still goes on a board once it is unlocked.
#[derive(Default)]
struct Waiting {
    passkeys: String,
    slots: String,
    passwords: (String, usize),
}

#[derive(Default)]
struct ServerState {
    problem: String,
    tried: Option<Instant>,
    told: Option<Instant>,
}

#[derive(Clone, Debug, Default)]
pub struct Outline {
    pub name: String,
    pub created: String,
    pub chip: String,
    pub device_id: String,
    pub bytes: usize,
    pub passkeys: bool,
    pub slots: i64,
}

/// What of a backup goes to which board.
#[derive(Clone, Debug, Default)]
pub struct RestoreChoice {
    pub board: String,
    pub entries: Vec<usize>,
    pub passkeys: bool,
    pub slots: bool,
    /// The board's own passphrase, or a new one for a board without.
    pub passphrase: String,
}

#[derive(Clone, Debug, Default)]
pub struct DailyBackups {
    pub on: bool,
    pub folder: PathBuf,
    pub keep: usize,
    pub last: Option<i64>,
    pub next: Option<i64>,
    pub files: usize,
    /// The server that gets them too, by its id and name.
    pub server: Option<(String, String)>,
    pub server_last: Option<i64>,
    pub server_problem: String,
}

const CONNECT_BACKUP: &str = "connect the espvault you want to back up";
const CONNECT_RESTORE: &str = "connect the espvault you want to restore to";

fn backup_files(f: Files) -> Files {
    f.only("espvault backup (*.espcrypt, *.espvault)", "*.espcrypt;*.espvault")
}

fn now() -> String {
    time::rfc3339_local(unix_now())
}

impl App {
    fn note_backup(&self, e: &Entry) {
        self.remember(|s| drop(s.backups.insert(e.serial.to_uppercase(), now())));
    }

    /// Saves a board to a file, and gives where and what it leaves out.
    pub fn back_up(&self, id: &str) -> Result<String> {
        let e = self.entry(id).context(CONNECT_BACKUP)?;
        let m = backup::make(&e.device)?;
        let ask = Files::new("Save espvault backup").named(&m.name).only("espvault backup (*.espcrypt)", "*.espcrypt");
        let path = self.save_as(ask, &m.data)?;
        say!(self, "info", "[Backup] {} saved to {path}{}", e.label, m.note);
        self.note_backup(&e);
        Ok(path + &m.note)
    }

    // ---- Putting one back ----

    pub fn open_backup(&self) -> Result<Outline> {
        let path = self.pick(backup_files(Files::new("Restore espvault backup")))?;
        self.hold_backup(&path, &std::fs::read(&path)?)
    }

    fn hold_backup(&self, path: &str, raw: &[u8]) -> Result<Outline> {
        let (file, sealed) = backup::parse(raw)?;
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
        let out = Outline {
            name: name.clone(),
            created: file.created.clone(),
            chip: file.chip.clone(),
            device_id: file.device_id.clone(),
            bytes: sealed.len(),
            passkeys: !file.passkeys.is_empty(),
            slots: file.slot_count,
        };
        *self.backups.open.lock() = Some(Held { name, file, sealed, opened: None });
        Ok(out)
    }

    /// Forgets the opened backup.
    pub fn close_backup(&self) {
        *self.backups.open.lock() = None;
    }

    /// Opens the backup with its passphrase and lists what is in it. No
    /// passphrase opens that of a board that is used without one.
    pub fn decrypt_backup(&self, pass: &str) -> Result<Vec<backup::Entry>> {
        let mut open = self.backups.open.lock();
        let held = open.as_mut().context("choose the backup file first")?;
        let opened = backup::decrypt(held.file.clone(), &held.sealed, pass)?;
        let list = opened.list();
        held.opened = Some(opened);
        Ok(list)
    }

    /// How much of a backup a board can take.
    pub fn restore_budget(&self, id: &str) -> Result<Budget> {
        Ok(backup::budget(&self.entry(id).context(CONNECT_RESTORE)?.device.status()?))
    }

    pub fn restore(&self, c: &RestoreChoice) -> Result<String> {
        let e = self.entry(&c.board).context(CONNECT_RESTORE)?;
        let st = e.device.status()?;
        let mut open = self.backups.open.lock();
        let held = open.as_ref().and_then(|h| Some((h, h.opened.as_ref()?)));
        let (held, opened) = held.context("open the backup with its passphrase first")?;
        let part = backup::build(opened, &e.device, &st, &e.label, &c.entries, c.passkeys, c.slots, &c.passphrase)?;
        if !st.storage_ready {
            e.device.initialize_storage()?;
        }
        self.lock_vaults_of(&e.key())?;
        self.lock_all_vaults()?;
        e.device.import_container(&part.blob, part.rev)?;
        self.forget_pin(&e.serial);
        let (n, all) = (c.entries.len(), opened.list().len());
        say!(self, "info", "[Backup] {} from {} ({}), {n} of {all} entries, restored to {}", held.name, opened.file.created, opened.file.chip, e.label);
        *open = None;
        drop(open);

        let mut said = vec![format!("Restored {n} of {all} entries.")];
        if !st.no_passphrase {
            said.push(match self.unlock_board(&e.id, &c.passphrase, false, false) {
                Ok(()) => "The espvault keeps its own passphrase and is unlocked.",
                Err(_) => "Unlock the espvault with its passphrase to use them.",
            }.into());
        }
        for (there, what) in [(&part.passkeys, "passkeys"), (&part.slots, "slots"), (&part.passwords, "passwords")] {
            if !there.is_empty() {
                said.push(format!("The {what} are put back now."));
            }
        }
        let w = Waiting { passkeys: part.passkeys, slots: part.slots, passwords: (part.passwords, part.password_bytes) };
        self.backups.waiting.lock().insert(e.id.clone(), w);
        self.go(|a| a.restore_pending());
        self.emit(Event::Boards);
        Ok(said.join(" "))
    }

    /// Puts back what had to wait for a board to be unlocked.
    pub(super) fn restore_pending(&self) {
        let ids: Vec<String> = self.backups.waiting.lock().keys().cloned().collect();
        if ids.is_empty() {
            return;
        }
        let _one = self.mirror.lock();
        for id in ids {
            let Some(e) = self.entry(&id).filter(|e| e.device.status().is_ok_and(|s| s.unlocked)) else { continue };
            let Some(w) = self.backups.waiting.lock().remove(&id) else { continue };
            let done = |what: &str, r: Result<()>| match r {
                Ok(()) => say!(self, "info", "[Backup] {what} restored on {}", e.label),
                Err(x) => say!(self, "error", "[Backup] Restoring the {} on {} failed: {x:#}", what.to_lowercase(), e.label),
            };
            if !w.passkeys.is_empty() {
                done("Passkeys", e.device.import_passkeys(&w.passkeys));
            }
            if !w.slots.is_empty() {
                done("Slots", e.device.import_slots(&w.slots));
            }
            if !w.passwords.0.is_empty() {
                done("Passwords", e.device.import_passwords(&w.passwords.0, w.passwords.1));
            }
        }
    }

    // ---- Every day ----

    fn backup_folder(&self) -> (PathBuf, usize) {
        let s = self.settings();
        let folder = if s.backup_folder.is_empty() { backup::daily_folder() } else { s.backup_folder.into() };
        (folder, usize::try_from(s.backup_keep).ok().filter(|n| *n > 0).unwrap_or(DAILY_KEEP))
    }

    pub fn daily_backups(&self) -> DailyBackups {
        let s = self.settings();
        let (folder, keep) = self.backup_folder();
        let last = s.backups.values().filter_map(|t| time::from_rfc3339(t)).max();
        let there = s.server_backups.values().filter(|b| b.server == s.backup_server);
        DailyBackups {
            on: s.auto_backup,
            files: files_like(&folder, "", ".espcrypt").len(),
            folder,
            keep,
            last,
            next: last.filter(|_| s.auto_backup).map(|t| t + DAILY_EVERY.as_secs() as i64),
            server_last: there.filter_map(|b| time::from_rfc3339(&b.at)).max(),
            server: Some((s.backup_server, s.backup_server_name)).filter(|(id, _)| !id.is_empty()),
            server_problem: self.backups.server.lock().problem.clone(),
        }
    }

    pub fn set_daily_backups(&self, on: bool, folder: &str, keep: usize) -> Result<()> {
        let folder = folder.trim();
        let folder = if folder.is_empty() { backup::daily_folder().to_string_lossy().into_owned() } else { folder.into() };
        if on {
            std::fs::create_dir_all(&folder).context("this folder cannot be used")?;
        }
        let keep = if (1..=365).contains(&keep) { keep } else { DAILY_KEEP };
        self.change(|s| (s.auto_backup, s.backup_folder, s.backup_keep) = (on, folder, keep as i64))?;
        if on {
            self.go(|a| drop(a.back_up_all(false)));
        }
        Ok(())
    }

    pub fn choose_backup_folder(&self) -> Result<String> {
        self.pick_folder(Files::new("Choose where daily backups go").at(self.backup_folder().0.to_string_lossy()).later())
    }

    pub fn show_backup_folder(&self) -> Result<()> {
        let (folder, _) = self.backup_folder();
        std::fs::create_dir_all(&folder)?;
        self.open_path(&folder.to_string_lossy());
        Ok(())
    }

    pub fn back_up_now(&self) -> Result<String> {
        let n = self.back_up_all(true)?;
        if n == 0 {
            bail!("unlock an espvault first: a backup is only made while one is connected and unlocked");
        }
        let problem = self.backups.server.lock().problem.clone();
        if !problem.is_empty() {
            bail!("the backup is saved on this computer, but not on your server: {problem}");
        }
        Ok(format!("{n} backup{} saved", if n == 1 { "" } else { "s" }))
    }

    pub(super) fn watch_backups(&self) {
        self.ctx.sleep(secs(20));
        while !self.ctx.done() {
            if self.settings().auto_backup
                && !self.aside()
                && let Err(e) = self.back_up_all(false)
            {
                say!(self, "warn", "[Backup] The backup folder cannot be used: {e:#}");
            }
            self.ctx.sleep(secs(180));
        }
    }

    /// Makes the daily backup of every unlocked board that has none yet; force
    /// makes one anyway.
    fn back_up_all(&self, force: bool) -> Result<usize> {
        let _one = self.backups.round.lock();
        let (folder, keep) = self.backup_folder();
        std::fs::create_dir_all(&folder)?;
        let open: Vec<_> = self.entries().into_iter().filter(|e| !e.serial.is_empty() && e.device.pin_verified()).collect();
        let mut made = 0;
        for e in &open {
            let serial = e.serial.to_uppercase();
            let last = self.settings().backups.get(&serial).and_then(|t| time::from_rfc3339(t));
            if !force && last.is_some_and(|t| unix_now() - t < DAILY_EVERY.as_secs() as i64) {
                continue;
            }
            match backup::daily(&e.device, &serial, &folder, keep) {
                Err(x) => say!(self, "warn", "[Backup] Daily backup of {} failed: {x:#}", e.label),
                Ok((path, note)) => {
                    self.note_backup(e);
                    say!(self, "info", "[Backup] Daily backup of {} saved to {}{note}", e.label, path.display());
                    made += 1;
                }
            }
        }
        if self.send_backups(&open, &folder, keep, force) {
            made = made.max(1);
        }
        if made > 0 {
            self.emit(Event::Backup(made));
        }
        Ok(made)
    }

    // ---- On a server ----

    /// Chooses the server that gets the daily backups too, or none.
    pub fn set_backup_server(&self, id: Option<&str>) -> Result<()> {
        let id = id.unwrap_or_default();
        let name = match id {
            "" => String::new(),
            id => self.servers.list()?.into_iter().find(|s| s.id == id).context("this server is not on your espvault")?.name,
        };
        self.change(|s| (s.backup_server, s.backup_server_name) = (id.into(), name))?;
        *self.backups.server.lock() = ServerState::default();
        if !id.is_empty() {
            self.go(|a| drop(a.back_up_all(false)));
        }
        Ok(())
    }

    /// Puts the last daily backup of every unlocked board on the server, when it
    /// does not have that one yet.
    fn send_backups(&self, boards: &[Arc<Entry>], folder: &Path, keep: usize, force: bool) -> bool {
        let s = self.settings();
        let (id, mut name) = (s.backup_server, s.backup_server_name);
        let waits = {
            let s = self.backups.server.lock();
            !s.problem.is_empty() && s.tried.is_some_and(|t| t.elapsed() < SERVER_AGAIN)
        };
        if id.is_empty() || !force && waits {
            return false;
        }
        let (mut sent, mut problem) = (false, String::new());
        for e in boards {
            let serial = e.serial.to_uppercase();
            let Some((path, made)) = backup::newest(folder, &serial) else { continue };
            let file = base(&path.to_string_lossy()).to_string();
            let last = self.settings().server_backups.remove(&serial).unwrap_or_default();
            if last.server == id && last.file == file && last.made == made {
                continue;
            }
            match self.send_backup(&id, e, &path, &file, made, keep) {
                // The server is on another board than the ones here now.
                Err(x) if x.downcast_ref::<Fail>() == Some(&Fail::NoServer) => {}
                Err(x) => {
                    say!(self, "warn", "[Backup] The backup of {} is not on {name}: {x:#}", e.label);
                    problem = App::plain(&x);
                    self.late_on_server(&name, &last);
                }
                Ok(()) => {
                    if let Ok(r) = self.servers.record(&id) {
                        name = r.name.clone();
                    }
                    self.remember(|s| {
                        s.backup_server_name.clone_from(&name);
                        s.server_backups.insert(serial, ServerBackup { server: id.clone(), file, made, at: now() });
                    });
                    say!(self, "info", "[Backup] The backup of {} is on {name} too", e.label);
                    sent = true;
                }
            }
        }
        let failed = !problem.is_empty();
        {
            let mut s = self.backups.server.lock();
            (s.problem, s.tried) = (problem, Some(Instant::now()));
        }
        if failed {
            self.emit(Event::Backup(0));
        }
        sent
    }

    fn send_backup(&self, id: &str, e: &Entry, path: &Path, name: &str, made: i64, keep: usize) -> Result<()> {
        if e.device.status()?.no_passphrase {
            bail!("this espvault has no passphrase, so anybody on the server could open its backup; set a passphrase first");
        }
        let data = std::fs::read(path)?;
        self.servers.meet(id)?;
        self.servers.save_backup(&self.ctx.within(secs(120)), id, name, &data, made, keep)
    }

    /// Tells about a server that got no backup for days, once a day.
    fn late_on_server(&self, name: &str, last: &ServerBackup) {
        let Some(at) = time::from_rfc3339(&last.at).filter(|t| unix_now() - t > SERVER_LATE) else { return };
        let quiet = {
            let mut s = self.backups.server.lock();
            let quiet = s.told.is_some_and(|t| t.elapsed() < secs(24 * 3600));
            if !quiet {
                s.told = Some(Instant::now());
            }
            quiet
        };
        if !quiet {
            self.notify("Backup", &format!("{name} got no backup of your espvault since {}", time::date(at)), "mirror");
        }
    }

    /// The backups on a server, the newest first.
    pub fn backups_on(&self, id: &str) -> Result<Vec<BackupFile>> {
        self.own_server(id)?;
        self.servers.backups(&self.ctx.within(secs(40)), id)
    }

    /// As open_backup, for one on a server.
    pub fn open_backup_on(&self, id: &str, path: &str) -> Result<Outline> {
        self.own_server(id)?;
        let raw = self.servers.read_backup(&self.ctx.within(secs(60)), id, path)?;
        self.hold_backup(path, &raw)
    }
}

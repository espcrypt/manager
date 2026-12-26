//! Keyfiles, codes and other keys on the chosen board, and small things that
//! pages show.

use super::*;
use crate::board::{DataObject, MAX_KEYFILE};
use crate::slots::{ImportItem, Slot, Slots};
use crate::util::{safe_file_name, stem};
use crate::{health, slots, static_keys, veracrypt};
use anyhow::bail;
use zeroize::Zeroizing;

const KEYFILE: &str = "give the keyfile a name";
const VERACRYPT: &str = "VeraCrypt";

/// What a slot needs besides its secret.
#[derive(Clone, Debug, Default)]
pub struct SlotSetup {
    pub label: String,
    /// Presses Enter after it.
    pub enter: bool,
    pub boot_presses: i64,
    pub boot_hold_ms: i64,
}

impl App {
    // ---- Keyfiles ----

    pub fn data_objects(&self) -> Result<Vec<DataObject>> {
        self.key_store()?.list()
    }

    pub fn create_keyfile(&self, label: &str, size: usize) -> Result<i64> {
        if label.trim().is_empty() {
            bail!(KEYFILE);
        }
        let d = self.key_store()?;
        let size = if (32..=MAX_KEYFILE).contains(&size) { size } else { 64 };
        let data = Zeroizing::new(d.new_keyfile_bytes(size)?);
        let id = d.create(label, VERACRYPT, true, &data).inspect_err(|e| say!(self, "error", "Creating keyfile failed: {e:#}"))?;
        say!(self, "info", "VeraCrypt keyfile {label:?} created ({size} bytes)");
        Ok(id)
    }

    pub fn import_keyfile(&self, label: &str) -> Result<i64> {
        let d = self.key_store()?;
        let path = self.pick(Files::new("Choose VeraCrypt keyfile"))?;
        let data = Zeroizing::new(std::fs::read(&path)?);
        if data.is_empty() || data.len() > MAX_KEYFILE {
            bail!("keyfile must contain 1 to {MAX_KEYFILE} bytes");
        }
        let label = if label.trim().is_empty() { stem(&path) } else { label };
        let id = d.create(label, VERACRYPT, true, &data)?;
        say!(self, "info", "VeraCrypt keyfile {label:?} imported");
        Ok(id)
    }

    pub fn export_keyfile(&self, id: i64, name: &str) -> Result<String> {
        let data = Zeroizing::new(self.key_store()?.read(id)?);
        self.save_as(Files::new("Export VeraCrypt keyfile").named(safe_file_name(name) + ".key"), &data)
    }

    pub fn delete_object(&self, id: i64) -> Result<()> {
        self.key_store()?.delete(id)?;
        say!(self, "warn", "VeraCrypt keyfile {id} deleted");
        Ok(())
    }

    pub fn rename_object(&self, id: i64, label: &str) -> Result<()> {
        if label.trim().is_empty() {
            bail!(KEYFILE);
        }
        self.key_store()?.rename(id, label)
    }

    // ---- Codes, and passwords that the board types ----

    fn slot_store(&self) -> Result<Slots> {
        self.key_store()?;
        Slots::of(&self.chosen_board()?.device, &|level, text| Hooks(self.me.clone()).say(level, text))
    }

    pub fn slots(&self) -> Result<Vec<Slot>> {
        self.slot_store()?.list()
    }

    pub fn add_code(&self, s: &SlotSetup, code: &ImportItem) -> Result<()> {
        let label = self.slot_store()?.add_totp(&s.label, &code.secret, &code.algorithm, code.digits, code.period, s.boot_presses, s.boot_hold_ms)?;
        say!(self, "info", "TOTP slot {label:?} saved on the espvault");
        Ok(())
    }

    pub fn add_typed_password(&self, s: &SlotSetup, password: &str) -> Result<()> {
        let label = self.slot_store()?.add_password(&s.label, password, s.enter, s.boot_presses, s.boot_hold_ms)?;
        say!(self, "info", "Password slot {label:?} saved on the espvault");
        Ok(())
    }

    /// An empty password leaves it as it is.
    pub fn update_slot(&self, id: i64, s: &SlotSetup, password: &str) -> Result<()> {
        let label = self.slot_store()?.update(id, &s.label, password, s.enter, s.boot_presses, s.boot_hold_ms)?;
        say!(self, "info", "Slot {label:?} updated");
        Ok(())
    }

    pub fn copy_slot(&self, id: i64) -> Result<()> {
        self.copy_secret(&self.slot_store()?.value(id)?)
    }

    pub fn delete_slot(&self, id: i64) -> Result<()> {
        let d = self.slot_store()?;
        let e = d.find(id)?;
        d.remove(id)?;
        say!(self, "info", "Slot {:?} deleted", e.label);
        Ok(())
    }

    /// Reads the accounts of another app for codes from a file.
    pub fn pick_codes(&self) -> Result<Vec<ImportItem>> {
        let path = self.pick(Files::new("Import TOTP accounts"))?;
        let (items, skipped) = slots::parse_import(&Zeroizing::new(std::fs::read(&path)?))?;
        for s in skipped {
            say!(self, "warn", "TOTP import: skipped {s}");
        }
        say!(self, "info", "Read {} TOTP accounts from {path}", items.len());
        Ok(items)
    }

    // ---- API keys and such ----

    pub fn static_keys(&self) -> Result<Vec<static_keys::Key>> {
        static_keys::list_values(&self.key_store()?)
    }

    pub fn add_static_key(&self, label: &str, value: &str) -> Result<()> {
        let label = static_keys::add(&self.key_store()?, label, value)?;
        say!(self, "info", "Static key {label:?} saved on the espvault");
        Ok(())
    }

    pub fn copy_static_key(&self, id: i64) -> Result<()> {
        self.copy_secret(&static_keys::value(&self.key_store()?, id)?)
    }

    pub fn delete_static_key(&self, id: i64) -> Result<()> {
        let label = static_keys::delete(&self.key_store()?, id)?;
        say!(self, "info", "Static key {label:?} deleted");
        Ok(())
    }

    // ---- The chosen board as a whole ----

    pub fn health(&self) -> Result<health::Health> {
        let e = self.chosen_board()?;
        let st = e.device.last_status(secs(120)).map_or_else(|| e.device.status(), Ok)?;
        let s = self.settings();
        let mine = |id: &String| !id.is_empty() && (id.eq_ignore_ascii_case(&e.id) || id.eq_ignore_ascii_case(&e.serial));
        let sync = (mine(&s.mirror.main) || mine(&s.mirror.backup)).then_some(s.mirror.last_sync.as_str());
        let file = s.backups.get(&e.serial.to_uppercase()).map_or("", String::as_str);
        Ok(health::of(&e.label, &st, e.transport(), &e.device.link_quality(), health::last_backup(file, sync)))
    }

    // ---- This computer ----

    pub fn veracrypt(&self) -> veracrypt::Info {
        veracrypt::detect()
    }

    pub fn install_veracrypt(&self) -> Result<()> {
        say!(self, "info", "[VeraCrypt] Installation started");
        veracrypt::install(&self.ctx, &|step, done, total| self.progress("vcinstall", done as i64, total as i64, step))
            .inspect_err(|e| say!(self, "error", "[VeraCrypt] {e:#}"))?;
        say!(self, "info", "[VeraCrypt] Installed");
        Ok(())
    }

    /// Opens a file or folder in the program for it, or a page in the browser.
    pub fn open_path(&self, path: &str) {
        #[cfg(windows)]
        let cmd = {
            // The root of a drive, "V:".
            let path = if path.len() <= 3 { format!("{}:\\", &path[..1.min(path.len())]) } else { path.into() };
            let mut c = std::process::Command::new("explorer.exe");
            c.arg(path);
            c
        };
        #[cfg(not(windows))]
        let cmd = {
            let mut c = std::process::Command::new(if cfg!(target_os = "macos") { "open" } else { "xdg-open" });
            c.arg(path);
            c
        };
        self.launch(cmd);
    }

    /// Shows a file in the file manager.
    pub fn reveal(&self, path: &str) {
        #[cfg(windows)]
        let cmd = {
            use std::os::windows::process::CommandExt;
            let mut c = std::process::Command::new("explorer.exe");
            // One argument to it, whatever is in the path.
            c.raw_arg(format!("/select,\"{path}\""));
            c
        };
        #[cfg(target_os = "macos")]
        let cmd = {
            let mut c = std::process::Command::new("open");
            c.args(["-R", path]);
            c
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let cmd = {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(std::path::Path::new(path).parent().unwrap_or(path.as_ref()));
            c
        };
        self.launch(cmd);
    }

    fn launch(&self, mut c: std::process::Command) {
        match c.spawn() {
            // Without a wait it would stay behind as a dead process.
            Ok(mut child) => drop(std::thread::spawn(move || child.wait())),
            Err(e) => say!(self, "warn", "Could not start {}: {e}", c.get_program().display()),
        }
    }
}

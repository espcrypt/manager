//! What a board keeps: keyfiles and other data, codes, passwords, backups.

use super::*;
use crate::util::{b64, unb64};

/// Data on the board, such as a keyfile.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct DataObject {
    pub id: i64,
    pub fid: String,
    pub label: String,
    pub app: String,
    pub private: bool,
    pub size: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

/// One slot in the store outside the passphrase vault, which BOOT types
/// without unlocking.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct SlotEntry {
    pub id: i64,
    pub label: String,
    pub data: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Out {
    pub id: i64,
    pub data: String,
    pub count: i64,
    pub total: usize,
    pub rev: u32,
    pub slots: Vec<SlotEntry>,
}

const PART: usize = 6144;

impl Device {
    pub fn initialize_storage(&self) -> Result<()> {
        self.run(req("init_storage"))
    }

    pub fn setup_pin(&self, pin: &str) -> Result<()> {
        self.changes(|| self.run(Request { pin, ..req("setup_pin") }))
    }

    /// With a passphrase that is kept, or that is for more boards: it never
    /// counts as the wipe code.
    pub fn unlock(&self, pin: &str) -> Result<()> {
        self.open(pin, "")
    }

    /// With what somebody typed just now to open this board. When that is the
    /// wipe code the board says that it is wrong, and erases itself.
    pub fn unlock_typed(&self, pin: &str) -> Result<()> {
        self.open(pin, "typed")
    }

    fn open(&self, pin: &str, label: &str) -> Result<()> {
        self.run(Request { pin, label, ..req("unlock") })?;
        self.set_unlocked(true);
        Ok(())
    }

    /// Sets the code that has the board erase itself, or removes it. `pin` is
    /// the passphrase of the board.
    pub fn set_wipe_code(&self, pin: &str, code: Option<&str>) -> Result<()> {
        let label = if code.is_some() { "on" } else { "off" };
        self.changes(|| self.run(Request { label, pin, new_pin: code.unwrap_or_default(), ..req("wipe_code") }))
    }

    pub fn lock(&self) -> Result<()> {
        self.run(req("lock"))?;
        self.set_unlocked(false);
        Ok(())
    }

    pub fn change_pin(&self, pin: &str, new_pin: &str) -> Result<()> {
        self.run(Request { pin, new_pin, ..req("change_pin") })
    }

    /// Restarts the board into its recovery, which waits for an update.
    pub fn start_recovery(&self) -> Result<()> {
        self.run(req("recovery"))
    }

    /// `packed`: the board unpacks it itself. `begins` is called when the board
    /// takes it: it has room for it, and somebody said yes there.
    pub fn update_firmware(
        &self,
        image: &[u8],
        packed: bool,
        begins: impl FnOnce() -> Result<()>,
        mut progress: impl FnMut(usize, usize),
    ) -> Result<()> {
        if image.len() < 32 {
            bail!("firmware image is empty or invalid");
        }
        if image.len() > MAX_FIRMWARE {
            bail!("firmware image is too large");
        }
        let whole = image.len();
        let small = if packed { crate::packed::small(image)? } else { Vec::new() };
        let image = if packed { &small } else { image };
        self.run(Request { size: image.len() as i64, whole: if packed { whole as i64 } else { 0 }, ..req("ota_begin") })?;
        let send = || {
            begins()?;
            let mut done = 0;
            for part in image.chunks(4096) {
                self.run(Request { data: b64(part), ..req("ota_write") })?;
                done += part.len();
                progress(done, image.len());
            }
            Ok(())
        };
        if let Err(e) = send() {
            let _ = self.run(req("ota_abort"));
            return Err(e);
        }
        let Err(e) = self.run(req("ota_end")) else { return Ok(()) };
        let lost = ["reading ESP32 response", "sending command", "did not respond", "was lost", "opening ESP32", "in use", "board does not read"];
        if lost.iter().any(|t| crate::errors::says(&e, t)) {
            return Err(Known::NoUpdateReply.into());
        }
        let _ = self.run(req("ota_abort"));
        Err(e)
    }

    /// Random bytes made by the board.
    pub fn new_keyfile_bytes(&self, size: usize) -> Result<Vec<u8>> {
        unb64(&self.ask::<Out>(Request { size: size as i64, ..req("random") })?.data)
    }

    pub fn list_data_objects(&self) -> Result<Vec<DataObject>> {
        self.list_all("list", "objects")
    }

    pub fn create_data_object(&self, label: &str, app: &str, private: bool, content: &[u8]) -> Result<i64> {
        Ok(self.ask::<Out>(Request { label, app, private, data: b64(content), ..req("create") })?.id)
    }

    pub fn read_data_object(&self, id: i64) -> Result<Vec<u8>> {
        unb64(&self.ask::<Out>(Request { object: id, ..req("read") })?.data)
    }

    /// Reads data only to show it; the board does not count it as a use.
    pub fn peek_data_object(&self, id: i64) -> Result<Vec<u8>> {
        unb64(&self.ask::<Out>(Request { object: id, peek: true, ..req("read") })?.data)
    }

    pub fn delete_data_object(&self, id: i64) -> Result<()> {
        self.run(Request { object: id, ..req("delete") })
    }

    pub fn rename_data_object(&self, id: i64, label: &str) -> Result<()> {
        self.run(Request { object: id, label, ..req("rename") })
    }

    pub fn list_slots(&self) -> Result<Vec<SlotEntry>> {
        self.ask::<Out>(req("slot_list")).map(|o| o.slots).map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    /// Stores a slot; id 0 adds a new one, another id replaces that slot.
    pub fn write_slot(&self, id: i64, label: &str, content: &[u8]) -> Result<i64> {
        self.ask::<Out>(Request { object: id, label, data: b64(content), ..req("slot_write") })
            .map(|o| o.id)
            .map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    pub fn delete_slot(&self, id: i64) -> Result<()> {
        self.run(Request { object: id, ..req("slot_delete") }).map_err(|e| or_unknown(e, Known::NoSlotStore))
    }

    pub fn export_container(&self) -> Result<(Vec<u8>, u32)> {
        self.read_parts("backup_export", "invalid backup data from the espvault")
    }

    /// The board locks itself unless the imported data opens with the key it
    /// already had, and its passphrase state can change.
    pub fn import_container(&self, data: &[u8], rev: u32) -> Result<()> {
        self.changes(|| {
            self.run(Request { size: data.len() as i64, rev: rev.into(), ..req("backup_import_begin") })?;
            self.send_parts("backup_import_write", data, PART)?;
            self.run(req("backup_import_end"))
        })
    }

    pub fn export_passkeys(&self) -> Result<(String, u32)> {
        self.ask::<Out>(req("passkey_export")).map(|o| (o.data, o.rev))
    }

    pub fn import_passkeys(&self, data: &str) -> Result<()> {
        self.changes(|| self.run(Request { data: data.into(), ..req("passkey_import") }))
    }

    /// The codes, sealed by the board with the key of its passphrase
    /// container: only a board holding that container opens them.
    pub fn export_slots(&self) -> Result<(String, i64)> {
        self.ask::<Out>(req("slot_export")).map(|o| (o.data, o.count))
    }

    pub fn import_slots(&self, data: &str) -> Result<()> {
        self.run(Request { data: data.into(), ..req("slot_import") })
    }

    pub fn password_store_read(&self) -> Result<(Vec<u8>, u32)> {
        self.read_parts("pw_read", "invalid password data from the espvault").map_err(|e| or_unknown(e, Known::NoPasswordStore))
    }

    /// The board refuses it when they changed since that revision. 0 is any.
    fn password_begin(&self, size: usize, rev: u32) -> Result<()> {
        self.run(Request { size: size as i64, rev: rev.into(), ..req("pw_write_begin") }).map_err(|e| or_unknown(e, Known::NoPasswordStore))
    }

    /// `rev` is the revision that was read before this change. Gives the new one.
    pub fn password_store_write(&self, data: &[u8], rev: u32) -> Result<u32> {
        self.changes(|| {
            self.password_begin(data.len(), rev)?;
            self.send_parts("pw_write", data, PART)?;
            self.ask::<Out>(req("pw_write_end")).map(|o| o.rev)
        })
    }

    /// The passwords as the board seals them for a backup, and their size.
    pub fn export_passwords(&self) -> Result<(String, usize)> {
        let mut parts = Vec::new();
        loop {
            let at = parts.len() * PART;
            let p: Out = self
                .ask(Request { label: "wrap", offset: Some(at), ..req("pw_read") })
                .map_err(|e| or_unknown(e, Known::NoPasswordStore))?;
            if p.total == 0 {
                return Ok(Default::default());
            }
            parts.push(p.data);
            if at + PART >= p.total {
                return Ok((parts.join(","), p.total));
            }
        }
    }

    pub fn import_passwords(&self, joined: &str, total: usize) -> Result<()> {
        self.changes(|| {
            self.password_begin(total, 0)?;
            for (i, part) in joined.split(',').enumerate() {
                self.run(Request { label: "wrap", offset: Some(i * PART), data: part.into(), ..req("pw_write") })?;
            }
            self.run(req("pw_write_end"))
        })
    }
}

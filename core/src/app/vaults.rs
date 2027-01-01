//! The vaults, on this computer and on servers.

use super::*;
use crate::vault::{CreateRequest, Opened, View};
use std::path::Path;

/// Marks the error of a vault that a program still uses, so that the page can
/// offer to go on anyway.
pub(super) fn in_use<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| if vault::in_use(&e) { anyhow::anyhow!("VAULT_IN_USE: {e:#}") } else { e })
}

impl App {
    pub(super) fn reveal_open(&self, v: &View) {
        if self.settings().open_after_unlock && !v.mount_point.is_empty() {
            self.open_path(&v.mount_point);
        }
    }

    /// The vaults that are a drive on this computer now: the name and where it is.
    pub fn open_vaults(&self) -> Vec<(String, String)> {
        let open = self.vaults.list().into_iter().filter(|v| v.mounted && !v.mount_point.is_empty());
        open.map(|v| (v.vault.name, v.mount_point)).collect()
    }

    /// The vaults, without the drives of machines.
    pub fn list_vaults(&self) -> Vec<View> {
        let machines: HashSet<String> = self.machines.store.all().into_iter().map(|m| m.vault_id).collect();
        let mut out = self.vaults.list();
        out.retain(|v| !machines.contains(&v.id));
        for v in &mut out {
            v.own = v.keyfile_on_device || self.is_own(&v.device_serial);
        }
        out
    }

    /// The server and the item there of a vault that is on one.
    fn on_server(&self, id: &str) -> Option<(String, String)> {
        self.vaults.find(id).ok().filter(|v| !v.server.is_empty()).map(|v| (v.server, v.server_item))
    }

    pub fn create_vault(&self, server: Option<&str>, r: CreateRequest) -> Result<()> {
        if let Some(e) = self.active() {
            self.allowed_on(&e, "vault_create", &r.name)?;
        }
        self.make_vault(server, r)
    }

    /// Another vault is on a server now, or one is gone.
    fn changed_on(&self, server: &str) {
        self.emit(Event::Servers);
        self.look_again(server);
    }

    pub(super) fn make_vault(&self, server: Option<&str>, r: CreateRequest) -> Result<()> {
        let _busy = self.busy(screen::VAULT, "", &r.name, "open");
        match server {
            Some(s) => {
                self.drives_on(s)?.create(&self.ctx, s, r)?;
                self.changed_on(s);
            }
            None => self.reveal_open(&self.vaults.create(&self.ctx, r)?),
        }
        Ok(())
    }

    pub fn unlock_vault(&self, id: &str, password: &str) -> Result<View> {
        // Not when the page still has to ask for its password.
        let v = self.vaults.find(id)?;
        if !v.has_password || !password.is_empty() {
            self.vault_allowed("vault_open", &v)?;
        }
        self.open_vault(id, password)
    }

    pub(super) fn open_vault(&self, id: &str, password: &str) -> Result<View> {
        if let Some((s, item)) = self.on_server(id) {
            return self.open_server_vault(&s, &item, false, password);
        }
        let _busy = self.busy(screen::VAULT, id, &self.vault_name(id), "open");
        let v = self.vaults.unlock(&self.ctx, id, password)?;
        self.reveal_open(&v);
        Ok(v)
    }

    fn vault_name(&self, id: &str) -> String {
        self.vaults.find(id).map(|v| v.name).unwrap_or_default()
    }

    pub fn lock_vault(&self, id: &str, force: bool) -> Result<()> {
        let _busy = self.busy(screen::VAULT, id, &self.vault_name(id), "close");
        in_use(self.vaults.lock(&self.ctx, id, force))
    }

    pub fn lock_all_vaults(&self) -> Result<()> {
        self.vaults.lock_all(&self.ctx).1?;
        self.close_servers("", true);
        Ok(())
    }

    pub fn rename_vault(&self, id: &str, name: &str) -> Result<()> {
        match self.on_server(id) {
            Some((s, item)) => {
                let r = self.drives_on(&s)?.rename(&self.ctx, &s, &item, name);
                self.changed_on(&s);
                r
            }
            None => self.vaults.rename(id, name),
        }
    }

    /// Deletes a vault and its keyfile, and gives what was left behind. force
    /// goes on when a program still uses it.
    pub fn delete_vault(&self, id: &str, force: bool) -> Result<Option<String>> {
        self.vault_allowed("vault_delete", &self.vaults.find(id)?)?;
        self.remove_vault(id, force)
    }

    pub(super) fn remove_vault(&self, id: &str, force: bool) -> Result<Option<String>> {
        if let Some((s, item)) = self.on_server(id) {
            return self.delete_server_vault(&s, &item, force);
        }
        let _busy = self.busy(screen::VAULT, id, &self.vault_name(id), "delete");
        if force {
            self.vaults.lock(&self.ctx, id, true)?;
        }
        in_use(self.vaults.destroy(&self.ctx, id))
    }

    /// As delete_vault, for one that may not be known here. force also goes on
    /// when another computer has it open.
    pub fn delete_server_vault(&self, server: &str, item: &str, force: bool) -> Result<Option<String>> {
        let _busy = self.busy(screen::VAULT, &screen::far(server, item), "", "delete");
        self.make_way(server::CONTAINERS, server, item);
        let left = self.drives_on(server)?.delete(&self.ctx, server, item, force);
        self.changed_on(server);
        in_use(left)
    }

    pub fn change_vault_password(&self, id: &str, old: &str, new: &str) -> Result<()> {
        match self.on_server(id) {
            Some((s, item)) => self.change_server_vault_password(&s, &item, old, new),
            None => in_use(self.vaults.change_password(&self.ctx, id, old, new)),
        }
    }

    pub fn change_server_vault_password(&self, server: &str, item: &str, old: &str, new: &str) -> Result<()> {
        self.make_way(server::CONTAINERS, server, item);
        let r = self.drives_on(server)?.change_password(&self.ctx, server, item, old, new);
        self.emit(Event::Servers);
        in_use(r)
    }

    /// Gives a vault a new keyfile and deletes the old one. The files in it are not
    /// touched. Gives what was left behind.
    pub fn new_vault_keyfile(&self, id: &str, password: &str, size: usize) -> Result<Option<String>> {
        match self.on_server(id) {
            Some((s, item)) => self.new_server_vault_keyfile(&s, &item, password, size),
            None => in_use(self.vaults.new_keyfile(&self.ctx, id, password, size)),
        }
    }

    pub fn new_server_vault_keyfile(&self, server: &str, item: &str, password: &str, size: usize) -> Result<Option<String>> {
        self.make_way(server::CONTAINERS, server, item);
        let left = self.drives_on(server)?.new_keyfile(&self.ctx, server, item, password, size);
        self.emit(Event::Servers);
        in_use(left)
    }

    /// Gives a vault that others may be able to open another key for its data. An
    /// open vault is closed meanwhile, and opened again afterwards.
    pub fn renew_vault(&self, id: &str, password: &str) -> Result<()> {
        match self.on_server(id) {
            Some((s, item)) => self.renew_server_vault(&s, &item, password),
            None => in_use(self.vaults.renew(&self.ctx, id, password)),
        }
    }

    pub fn renew_server_vault(&self, server: &str, item: &str, password: &str) -> Result<()> {
        let _busy = self.busy(screen::VAULT, &screen::far(server, item), "", "open");
        self.make_way(server::CONTAINERS, server, item);
        let r = self.drives_on(server)?.renew(&self.ctx, server, item, password);
        self.changed_on(server);
        in_use(r)
    }

    /// An open vault is closed meanwhile, and opened again afterwards.
    pub fn expand_vault(&self, id: &str, password: &str, size_mb: i64) -> Result<()> {
        in_use(self.vaults.expand(&self.ctx, id, password, size_mb))
    }

    /// Makes a vault of the new version of an old one. An open vault is closed
    /// meanwhile, and opened again afterwards.
    pub fn transfer_vault(&self, id: &str, password: &str) -> Result<()> {
        let _busy = self.busy(screen::VAULT, id, &self.vault_name(id), "open");
        in_use(self.vaults.transfer(&self.ctx, id, password))
    }

    /// Makes one file of a vault, that VeraCrypt opens too.
    pub fn vault_to_file(&self, id: &str, password: &str) -> Result<()> {
        let _busy = self.busy(screen::VAULT, id, &self.vault_name(id), "open");
        in_use(self.vaults.to_file(&self.ctx, id, password))
    }

    pub fn move_vault_to_server(&self, id: &str, server: &str, keep_old: bool) -> Result<()> {
        let r = self.drives_on(server)?.move_to_server(&self.ctx, id, server, keep_old);
        self.changed_on(server);
        in_use(r).map(drop)
    }

    pub fn move_vault_here(&self, server: &str, item: &str, path: &str, keep_old: bool) -> Result<View> {
        self.make_way(server::CONTAINERS, server, item);
        let v = self.drives_on(server)?.move_to_computer(&self.ctx, server, item, path, keep_old);
        self.changed_on(server);
        in_use(v)
    }

    pub fn open_vault_file(&self, path: &str, password: &str, keyfile: Option<i64>, has_password: bool) -> Result<Opened> {
        let r = self.vaults.open_file(&self.ctx, path, password, keyfile, has_password)?;
        if let Opened::Vault(v) = &r {
            self.reveal_open(v);
        }
        Ok(r)
    }

    pub fn reveal_vault(&self, id: &str) -> Result<()> {
        self.reveal(&self.vaults.find(id)?.path);
        Ok(())
    }

    pub fn pick_vault(&self) -> Result<String> {
        self.pick(vault_files("Open a vault"))
    }

    /// Asks where a new vault goes.
    pub fn choose_vault_file(&self, name: &str) -> Result<String> {
        let name = vault::safe_name(name) + vault::EXT;
        let path = self.choose_new(vault_files("Where should the vault be stored?").named(name))?;
        let good = Path::new(&path).extension().is_some_and(|e| e.eq_ignore_ascii_case(&vault::EXT[1..]));
        Ok(if good { path } else { path + vault::EXT })
    }
}

fn vault_files(title: &str) -> Files {
    let dir = vault::default_dir();
    let _ = std::fs::create_dir_all(&dir);
    Files::new(title).at(dir.to_string_lossy()).in_place()
}

//! Where it starts: what there is, and what can be done next.

use super::super::{Model, Row};
use super::Page;
use espcrypt_core::util::size_text;
use std::rc::Rc;

impl Model {
    pub(super) fn home_rows(&self) -> Vec<Row> {
        let s = &self.snap;
        let mut out = Vec::new();
        let go = |name: &str, detail: String, page: Page| Row::new(name, detail).enter(move |m| m.go(page));
        if s.boards.is_empty() {
            let detail = if s.busy.is_empty() {
                "plug in an espvault over USB, or pair one for Wi-Fi or Bluetooth (Wireless)"
            } else {
                "the espcrypt app holds the board on USB: quit the app, or reach it over the air"
            };
            out.push(go("Connect a board", detail.into(), Page::Wireless));
        }
        for b in &s.boards {
            let id = b.id.clone();
            if b.is_new() {
                out.push(Row::new(format!("Set a passphrase on {}", b.label()), "the board is new").enter(move |m| m.set_up_board(&id)));
            } else if !b.st.unlocked {
                out.push(Row::new(format!("Unlock {}", b.label()), "enter its passphrase").enter(move |m| m.unlock_board(&id, |_| {})));
            }
        }
        for b in s.boards.iter().filter(|b| b.air.is_none()) {
            if let Some(v) = self.newer_firmware(b) {
                let (id, detail) = (b.id.clone(), format!("firmware {v} is available (this is {})", b.st.version));
                out.push(Row::new(format!("Update {}", b.label()), detail).enter(move |m| m.update_board(&id)));
            }
        }
        for v in s.vaults.iter().filter(|v| v.exists && !v.mounted) {
            let row = Row::new(format!("Open {}", v.name), size_text(v.size));
            out.push(row.with('\n', &Rc::new(v.clone()), |m, v| m.open_vault(v, "")));
        }
        out.push(go("Vaults", format!("{} vault(s), {} open", s.vaults.len(), s.open_vaults()), Page::Vaults));
        out.push(Row::new("Create a vault", "encrypted drive whose keyfile lives on your board").enter(Model::new_vault));
        out.push(go("Passwords", format!("{} login(s) on the unlocked boards", s.logins.len()), Page::Logins));
        out.push(go("Servers", format!("{} server(s)", s.servers.len()), Page::Servers));
        out.push(go("Machines", format!("{} virtual machine(s) on this computer", s.machines.len()), Page::Machines));
        out.push(go("Codes", format!("{} code(s) and password(s)", s.slots.len()), Page::Codes));
        out.push(go("Static keys", format!("{} key(s) on the unlocked boards", s.static_keys.len()), Page::Static));
        out.push(go("SSH keys", format!("{} key(s) on the unlocked boards", s.ssh.len()), Page::Ssh));
        out.push(go("Passkeys", format!("{} security key(s)", s.passkeys.len()), Page::Passkeys));
        out.push(go("Wireless", format!("{} paired board(s)", s.settings.wireless.len()), Page::Wireless));
        out.push(go("Mirror", "compare and sync the two mirrored boards".into(), Page::Mirror));
        out
    }
}

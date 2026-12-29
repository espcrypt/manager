//! What can be added, from the first page.

use super::{FilesSheet, ImportLogins, LoginSheet, NewKeyfile, NewStatic, NewVault, SlotSheet, SshNew};
use crate::desk::{Desk, Phase};
use crate::flows;
use crate::icon::{self, Icon};
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::t;

/// Runs this when the board is open, and else says what has to be done first.
pub fn need_open(d: &Desk, then: impl FnOnce(&Desk)) {
    match d.phase() {
        Phase::Unlocked => then(d),
        Phase::Locked => {
            d.close_sheet();
            d.set(|s| s.ask_unlock(t!("Unlock first to add something.").into(), None, None));
        }
        _ => d.go("security"),
    }
}

pub struct Add;

impl Pane for Add {
    fn title(&self) -> String {
        t!("Add").into()
    }

    fn has_foot(&self) -> bool {
        false
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        let (st, open, ssh) = d.see(|s| (s.status(), s.phase() == Phase::Unlocked, s.can_ssh()));
        fn line(g: &mut Group, mark: Icon, name: &str, about: &str) -> bool {
            g.line(Row::new(name).icon(mark).sub(about).press(true))
        }
        sheet_list(ui, "new", 480.0, |g| {
            if (!open || st.password_store) && line(g, icon::PASSWORD, t!("Account"), t!("Password, username and one-time code together")) {
                need_open(d, |d| d.open(LoginSheet::new()));
            }
            if !open || st.totp || st.screen {
                let (typed, code, pass) = if st.screen {
                    (t!("On the screen of the espvault, also without this computer"), t!("Code on its screen"), t!("Password on its screen"))
                } else {
                    (t!("Typed by the BOOT button on the board"), t!("BOOT code"), t!("BOOT password"))
                };
                if line(g, icon::CLOCK, code, typed) {
                    need_open(d, |d| d.open(SlotSheet::new(true)));
                }
                if line(g, icon::PASSWORD, pass, typed) {
                    need_open(d, |d| d.open(SlotSheet::new(false)));
                }
            }
            if line(g, icon::CODE, t!("Static key"), t!("API key or token")) {
                need_open(d, |d| d.open(NewStatic::default()));
            }
            if line(g, icon::DISK, t!("Vault"), t!("New encrypted drive")) {
                need_open(d, |d| d.open(NewVault::new("")));
            }
            if line(g, icon::FILE, t!("Encrypted file"), t!("Encrypt loose files, without a vault")) {
                need_open(d, |d| d.open(FilesSheet::new(true, Vec::new())));
            }
            if ssh && line(g, icon::TERMINAL, t!("SSH key"), t!("Made on the espvault")) {
                need_open(d, |d| d.open(SshNew::default()));
            }
        });
        hint(t!("Already have one?")).show(ui);
        sheet_list(ui, "old", 320.0, |g| {
            if (!open || st.password_store) && line(g, icon::DOWNLOAD, t!("Import passwords and codes"), t!("Proton Pass, iCloud, Chrome, Bitwarden, 1Password and more")) {
                need_open(d, |d| d.open(ImportLogins::default()));
            }
            if line(g, icon::FOLDER, t!("Open a vault file"), "") {
                d.close_sheet();
                flows::vaults::open_file(d);
            }
            if line(g, icon::FILE, t!("Keyfile"), t!("Generate or import a VeraCrypt keyfile")) {
                need_open(d, |d| d.open(NewKeyfile::default()));
            }
            if line(g, icon::UPLOAD, t!("Import keyfile from a file"), "") {
                need_open(d, |d| {
                    d.close_sheet();
                    flows::items::import_keyfile(d);
                });
            }
        });
    }
}

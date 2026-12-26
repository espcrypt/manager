//! Signing in to sudo, and the login screen of Linux, with the board.

use crate::desk::{Desk, Res, Work};
use crate::flows::copy;
use crate::icon;
use crate::kit::*;
use crate::pane::Pane;
use egui::Ui;
use espcrypt_core::i18n::tr;
use espcrypt_core::pam::{Status, TERMINAL_COMMAND};
use espcrypt_core::t;

#[derive(Default)]
pub struct PamSheet {
    pub now: Res<Status>,
    adding: Work<usize>,
    error: String,
}

impl Pane for PamSheet {
    fn title(&self) -> String {
        t!("Sign in to sudo with the espvault").into()
    }

    fn body(&mut self, ui: &mut Ui, d: &Desk) {
        roomy(ui);
        match self.adding.take() {
            Some(Ok(_)) => {
                self.error.clear();
                self.now.again();
            }
            Some(Err(e)) => self.error = e,
            None => {}
        }
        let busy = self.adding.busy();
        let Some(st) = self.now.see(d, 0, 0, |a| Ok(a.pam_status())).data else { return working(ui, t!("Looking…")) };
        if !st.supported {
            return note(ui, Tone::Plain, &tr(&st.note));
        }
        hint(if cfg!(target_os = "linux") {
            t!("With pam-u2f, sudo and the login screen accept a BOOT press on the espvault (plugged in over USB) instead of your password. Your password keeps working when the board is not there.")
        } else {
            t!("With pam-u2f, sudo accepts a BOOT press on the espvault (plugged in over USB) instead of your password. Your password keeps working when the board is not there.")
        })
        .show(ui);
        step(ui, 1, t!("Install pam-u2f"), st.tool.is_some());
        match &st.tool {
            Some(at) => {
                hint(t!("Installed ({0}).", at.display())).show(ui);
            }
            None => {
                if command(ui, &st.install) {
                    copy(d, st.install.clone());
                }
                hint(t!("Run it in a terminal, then check again.")).show(ui);
                if button(t!("Check again")).show(ui) {
                    self.now.again();
                }
            }
        }
        step(ui, 2, t!("Add this espvault"), st.registered > 0);
        let file = st.keys_file.display();
        let have = match st.registered {
            0 => t!("Saved in {0}, for {1}.", file, st.user),
            1 => t!("{0} has 1 key in {1}. Add another to have a spare.", st.user, file),
            n => t!("{0} has {1} keys in {2}.", st.user, n, file),
        };
        hint(format!("{have} {}", t!("Press BOOT when the board blinks."))).show(ui);
        let name = if busy {
            t!("Press BOOT…")
        } else if st.registered > 0 {
            t!("Add another key")
        } else {
            t!("Add the espvault")
        };
        if button(name).icon(icon::PLUS).spin(busy).on(!busy && st.tool.is_some()).show(ui) {
            self.adding.start(d, "", |a| a.pam_register());
        }
        if !self.error.is_empty() {
            note(ui, Tone::Warn, &capital(&tr(&self.error)));
            hint(t!("With a passkey PIN on the board, run this in a terminal instead (it asks the PIN):")).show(ui);
            if command(ui, TERMINAL_COMMAND) {
                copy(d, TERMINAL_COMMAND.into());
            }
        }
        step(ui, 3, t!("Turn it on (as root)"), false);
        hint(t!("Add this line to {0}:", st.pam_file)).show(ui);
        if command(ui, &st.pam_line) {
            copy(d, st.pam_line.clone());
        }
        hint(tr(&st.note)).show(ui);
        if !st.login_file.is_empty() {
            hint(t!("For the login screen: the same line in {0}.", st.login_file)).show(ui);
        }
        note(ui, Tone::Warn, t!("Keep a root terminal open while you try “sudo -k; sudo true”, so a typo in the PAM file cannot lock you out. The app never changes files in /etc itself."));
    }

    fn foot(&mut self, f: &mut Foot, d: &Desk) {
        if f.show(button(t!("Close")).on(!self.adding.busy())) {
            d.close_sheet();
        }
    }

    fn can_close(&self) -> bool {
        !self.adding.busy()
    }
}

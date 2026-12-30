//! Passkeys, also of security keys that are no espvault.

use super::super::input::{Confirm, Field, Form};
use super::super::snap::short;
use super::super::style::{dim, warn};
use super::super::{Model, Row};
use espcrypt_core::app::PasskeyBoard;
use espcrypt_core::firmware::display_name;
use espcrypt_core::passkey::Credential;
use espcrypt_core::time;
use std::rc::Rc;

fn name(b: &PasskeyBoard) -> String {
    if b.label == b.at { b.at.clone() } else { format!("Key {}", short(&b.label)) }
}

impl Model {
    pub(super) fn passkey_rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for (b, creds) in &self.snap.passkeys {
            out.push(key_row(b));
            out.extend(creds.iter().map(|c| credential_row(b, c)));
        }
        if out.is_empty() {
            out.push(Row::new("No security keys", "plug in a passkey board, or an espvault with passkeys").styled(dim()));
        }
        out
    }

    fn passkey_pin(&mut self, b: &PasskeyBoard) {
        let (at, old) = (b.at.clone(), b.status.pin_set);
        let mut fields = vec![Field::secret(if old { "New PIN" } else { "PIN" }, "4 to 63 characters"), Field::secret("Again", "")];
        if old {
            fields.insert(0, Field::secret("Current PIN", ""));
        }
        let title = if old { "Change the passkey PIN" } else { "Set a passkey PIN" };
        let form = Form::new(title, fields, move |m, v| {
            let [.., new, again] = &v[..] else { return };
            if new != again || new.len() < 4 {
                return m.fail(if old { "The new PINs differ or are shorter than 4" } else { "The PINs differ or are shorter than 4" });
            }
            let new = new.clone();
            m.run(if old { "Changing the PIN…" } else { "Setting the PIN…" }, move |a| {
                a.set_passkey_pin(&at, old.then_some(v[0].as_str()), &new)?;
                Ok(if old { "PIN changed" } else { "PIN set" }.into())
            });
        });
        self.open(if old { form } else { form.note("Sites ask for it when you sign in with the key.") });
    }
}

fn key_row(b: &PasskeyBoard) -> Row {
    let st = &b.status;
    if !b.error.is_empty() && st.firmware.is_empty() {
        return Row::new(name(b), "").part(&b.error, warn()).styled(warn());
    }
    let touch = st.touch == "button";
    let row = Row::action(name(b), format!("{} {} · {}/{} passkeys · ", if st.firmware == espcrypt_core::firmware::CYD { display_name(&st.firmware) } else { &st.firmware }, st.version, st.credentials, st.max_credentials), |_| {});
    let row = if st.pin_set { row.also(format!("PIN set ({} tries left)", st.pin_retries)) } else { row.part("no PIN", warn()) };
    let b = Rc::new(b.clone());
    row.also(if touch { " · BOOT press required" } else { " · no BOOT press" })
        .with('\n', &b, Model::passkey_pin)
        .with('p', &b, Model::passkey_pin)
        .with('t', &b, move |m, b| {
            let at = b.at.clone();
            m.run("Saving…", move |a| {
                a.set_passkey_touch(&at, if touch { "auto" } else { "button" })?;
                Ok(if touch { "Sign-ins no longer wait for BOOT" } else { "Sign-ins wait for a BOOT press" }.into())
            });
        })
        .with('w', &b, |m, b| {
            let at = b.at.clone();
            m.run("Blinking…", move |a| a.wink(&at).map(|()| format!("The key on {at} blinked")));
        })
        .with('R', &b, |m, b| {
            let at = b.at.clone();
            let ask = Confirm::new(
                format!("Erase all passkeys on {}", name(b)),
                "Every passkey and the PIN are erased. You can no longer sign in with them anywhere.",
                move |m| m.run("Erasing: confirm it on the key (BOOT, or its screen)…", move |a| a.reset_passkeys(&at).map(|()| "All passkeys erased".into())),
            );
            m.ask(ask.typed("ERASE"));
        })
}

fn credential_row(b: &PasskeyBoard, c: &Credential) -> Row {
    let who = match (c.display_name.as_str(), c.user_name.as_str()) {
        ("", user) => user.into(),
        (shown, user) if shown == user => user.into(),
        (shown, "") => shown.into(),
        (shown, user) => format!("{shown} ({user})"),
    };
    let made = if c.created > 0 { format!(" · {}", time::date(c.created)) } else { String::new() };
    let x = Rc::new((b.at.clone(), c.id.clone(), c.rp_id.clone(), who.clone()));
    Row::new(format!("  {}", c.rp_id), who + &made).with('x', &x, |m, (at, id, site, who)| {
        let (at, id) = (at.clone(), id.clone());
        let ask = Confirm::new(
            format!("Delete the passkey for {site}"),
            format!("You can no longer sign in to {site} as {who} with this key."),
            move |m| m.run("Deleting…", move |a| a.delete_passkey(&at, &id).map(|()| "Passkey deleted".into())),
        );
        m.ask(ask.typed("DELETE"));
    })
}

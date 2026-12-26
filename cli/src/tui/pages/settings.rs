//! Updates and the settings of the app.

use crate::common::whole_path;
use super::super::input::{Confirm, Field, Form};
use super::super::snap::Read;
use super::super::style::{dim, warn};
use super::super::{Model, Row};
use crate::common::on_word;
use crate::settings::{Raw, SETTINGS};
use anyhow::{Result, bail};
use espcrypt_core::app::Settings;
use espcrypt_core::release::VERSION;
use serde_json::Value;

fn raw(s: &Settings) -> Raw {
    match serde_json::to_value(s) {
        Ok(Value::Object(o)) => o,
        _ => Raw::new(),
    }
}

/// The settings with one of the switches the other way.
fn flipped(s: &Settings, key: &str) -> Result<Settings> {
    let mut all = raw(s);
    let now = all.get(key).and_then(Value::as_bool).unwrap_or_default();
    all.insert(key.into(), Value::Bool(!now));
    Ok(serde_json::from_value(Value::Object(all))?)
}

impl Model {
    pub(super) fn settings_rows(&self) -> Vec<Row> {
        let s = &self.snap.settings;
        let mut out = vec![
            Row::action("Update this command", format!("espcrypt {VERSION}: download the latest release and replace it"), |m| {
                m.run_words("self-update", vec!["self-update".into()]);
            }),
            Row::action("Update the app", "download the latest espcrypt app and install it (it restarts)", |m| {
                let text = "The app quits (it closes the vaults it opened), is replaced by the latest release and starts again.";
                m.ask(Confirm::new("Update the espcrypt app?", text, |m| m.run_words("app-update", vec!["app-update".into()])));
            }),
        ];
        let all = raw(s);
        for x in SETTINGS.iter() {
            out.push(Row::new(&x.label, on_word(x.is_on(&all))).enter(|m| m.change_setting(|s| flipped(s, x.key))));
        }
        let after = match s.lock_after_minutes {
            ..=0 => "never".into(),
            1 => "1 minute".into(),
            n => format!("{n} minutes"),
        };
        out.push(Row::new("Lock when nobody used the computer for", after).enter(|m| {
            let now = m.snap.settings.lock_after_minutes;
            let field = Field::text("Minutes", "never").with(&if now > 0 { now.to_string() } else { String::new() });
            m.setting_form("Lock when nobody used the computer", "Empty: never.", field, |s, v| {
                s.lock_after_minutes = match v.trim().to_lowercase().as_str() {
                    "" | "off" | "never" => 0,
                    v => match v.parse() {
                        Ok(n @ 0..=1440) => n,
                        _ => bail!("a number of minutes, or never"),
                    },
                };
                Ok(())
            });
        }));
        let daily = self.app.daily_backups();
        let folder = daily.folder.to_string_lossy().into_owned();
        out.push(Row::new("Where daily backups go", &folder).enter(move |m| {
            let field = Field::text("Folder for daily backups", "").with(&folder);
            m.setting_form("Folder for daily backups", "Empty: the default.", field, |s, v| {
                let path = if v.trim().is_empty() { String::new() } else { whole_path(v) };
                if !path.is_empty()
                    && let Err(e) = std::fs::create_dir_all(&path)
                {
                    bail!("this folder cannot be used: {e}");
                }
                s.backup_folder = path;
                Ok(())
            });
        }));
        out.push(Row::new("Daily backups of a board that stay", daily.keep.to_string()).enter(move |m| {
            const TITLE: &str = "Daily backups of a board that stay";
            let field = Field::text(TITLE, "").with(&daily.keep.to_string());
            m.setting_form(TITLE, "From 1 to 365; the oldest go.", field, |s, v| {
                match v.trim().parse() {
                    Ok(n @ 1..=365) => s.backup_keep = n,
                    _ => bail!("a number of backups, from 1 to 365"),
                }
                Ok(())
            });
        }));
        let server = super::or(&s.backup_server_name, "no");
        let detail = format!("{server} · change it with: espcrypt backup server <name>");
        out.push(Row::new("Daily backups on a server too", detail).styled(dim()));
        if self.snap.app_runs {
            out.push(Row::new("The espcrypt app is running", "quit it to change these settings here").styled(warn()));
        }
        out
    }

    fn change_setting(&mut self, new: impl FnOnce(&Settings) -> Result<Settings>) {
        if self.app_blocks() {
            return;
        }
        let before = self.app.settings();
        let done = new(&before).and_then(|s| {
            let forget = s.no_quick_unlock && !before.no_quick_unlock;
            self.app.change(|now| *now = s)?;
            if forget { self.app.forget_quick_unlock() } else { Ok(()) }
        });
        if self.check(done).is_some() {
            self.snap.settings = self.app.settings();
            self.refresh(Read::Look);
        }
    }

    fn setting_form(&mut self, title: &str, note: &str, field: Field, set: impl FnOnce(&mut Settings, &str) -> Result<()> + 'static) {
        if self.app_blocks() {
            return;
        }
        let form = Form::new(title, vec![field], move |m, v| {
            m.change_setting(|now| {
                let mut s = now.clone();
                set(&mut s, &v[0]).map(|()| s)
            });
            if m.toast.as_ref().is_none_or(|t| t.good) {
                m.notify("Saved");
            }
        });
        self.open(form.note(note));
    }
}

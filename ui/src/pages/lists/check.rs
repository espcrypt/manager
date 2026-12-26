//! Which passwords are weak, used twice, old or leaked.

use crate::desk::{Desk, Flag, Res};
use crate::icon;
use crate::kit::*;
use crate::sheets::LoginSheet;
use crate::theme::*;
use egui::Ui;
use espcrypt_core::i18n::tr;
use espcrypt_core::passwords::check::Row as Found;
use espcrypt_core::{t, util};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Kept while the app is open: only numbers of accounts, no passwords.
struct Leaks {
    serial: String,
    /// By the account and when it was changed last: a result says nothing any
    /// more once the account was changed.
    count: HashMap<(i64, i64), i64>,
    at: i64,
}

#[derive(Default)]
pub struct Check {
    report: Res<Vec<Found>>,
    leaks: Arc<Mutex<Option<Leaks>>>,
    busy: Flag,
}

fn times(n: i64) -> String {
    if n == 1 { t!("Seen once in stolen data").into() } else { t!("Seen {0} times in stolen data", thousands(n)) }
}

fn thousands(n: i64) -> String {
    let s = n.to_string();
    let dot = match espcrypt_core::i18n::language() {
        "nl" | "de" => '.',
        "fr" => '\u{202f}',
        _ => ',',
    };
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(dot);
        }
        out.push(c);
    }
    out
}

fn same(l: &[String]) -> String {
    let first = l.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if l.len() > 3 { t!("Same password as {0} and {1} more", first, l.len() - 3) } else { t!("Same password as {0}", first) }
}

impl Check {
    fn compare(&self, d: &Desk) {
        d.set(|s| s.checked = (0, 0));
        let leaks = self.leaks.clone();
        let serial = d.see(|s| s.serial());
        self.busy.flow(d, move |d, _| {
            if let Some(l) = d.run("", |a| a.leaked_passwords()) {
                let count = l.into_iter().map(|l| ((l.id, l.updated), l.count)).collect();
                *leaks.lock() = Some(Leaks { serial, count, at: util::unix_now() });
            }
        });
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        let serial = d.see(|s| s.serial());
        let report = self.report.see(d, &serial, d.turns(&[]), |a| a.check_passwords());
        if back_head(ui, t!("Password check"), report.loading && report.data.is_some(), |_| {}) {
            d.set(|s| s.screen = "");
        }
        body(ui, "check", |ui| {
            let Some(rows) = report.data else {
                if report.error.is_empty() {
                    busy(ui, t!("Reading from your espvault…"), 3);
                } else if failed(ui, &tr(&report.error)) {
                    self.report.again();
                }
                return;
            };
            let known = self.leaks.lock();
            let known = known.as_ref().filter(|l| l.serial == serial);
            let leaked = |r: &Found| known.and_then(|l| l.count.get(&(r.id, r.updated))).copied();
            let mut groups: Vec<(&str, &str, Vec<(&Found, String)>)> = Vec::new();
            let mut add = |name, why, l: Vec<(&'_ Found, String)>| {
                if !l.is_empty() {
                    groups.push((name, why, l.into_iter().map(|(r, s)| (rows.iter().find(|x| x.id == r.id).unwrap_or(&rows[0]), s)).collect()));
                }
            };
            add(t!("Leaked"), t!("Change these first: attackers try them everywhere."), rows.iter().filter_map(|r| Some((r, times(leaked(r)?)))).collect());
            let found = rows.iter().filter(|r| leaked(r).is_some()).count();
            add(t!("Reused"), t!("When one site is hacked, the others are open too."), rows.iter().filter(|r| !r.same.is_empty()).map(|r| (r, same(&r.same))).collect());
            add(t!("Weak"), t!("Easy to guess."), rows.iter().filter_map(|r| Some((r, capital(&tr(r.weak?))))).collect());
            add(t!("Old"), t!("The account was not changed for more than a year."), rows.iter().filter(|r| r.old).map(|r| (r, t!("Last changed {0}", ago(r.updated)))).collect());

            let bad = groups.iter().flat_map(|g| g.2.iter().map(|r| r.0.id)).collect::<HashSet<_>>().len();
            let going = self.busy.on();
            let text = if going {
                match d.see(|s| s.checked) {
                    (_, 0) => t!("Comparing…").into(),
                    (done, total) => t!("Comparing {0} of {1}…", done, total),
                }
            } else if let Some(l) = known {
                let first = if found > 0 { t!("{0} found", found) } else { t!("None found").into() };
                format!("{first} · {}", t!("checked {0}", ago(l.at)))
            } else {
                t!("Compares with Have I Been Pwned. Only the first 5 of the 40 characters of a hash leave your computer, never a password").into()
            };
            let (name, about) = if bad > 0 {
                (t!("{0} of {1} need attention", bad, rows.len()), t!("Click one to change it"))
            } else {
                (if rows.len() == 1 { t!("1 password checked").into() } else { t!("{0} passwords checked", rows.len()) }, t!("None is weak, reused or old"))
            };
            group(ui, |g| {
                g.line(Row::new(name).icon(icon::SHIELD).sub(about));
                g.row(Row::new(t!("Leaked passwords")).explain(text), |ui| {
                    let b = if known.is_some() { button(t!("Check again")) } else { primary(t!("Check")) };
                    if b.on(!going && !rows.is_empty()).spin(going).show(ui) {
                        self.compare(d);
                    }
                });
            });
            for (i, (name, why, list)) in groups.iter().enumerate() {
                head(ui, &format!("{name} · {}", list.len()));
                hint(*why).show(ui);
                gap(ui, 8.0);
                group(ui, |g| {
                    for (r, sub) in list {
                        let title = if r.username.is_empty() { r.title.clone() } else { format!("{} · {}", r.title, r.username) };
                        let tone = if i == 0 && found > 0 { WARN } else { MUTE };
                        if g.line(Row::new(title).icon(icon::PASSWORD).sub(sub).tone(tone).press(true)) {
                            d.open(LoginSheet::edit(r.id, &r.title));
                        }
                    }
                });
            }
            if groups.is_empty() && !rows.is_empty() {
                let text = if known.is_some() { t!("No weak, reused, old or leaked passwords.") } else { t!("No weak, reused or old passwords. Check for leaked ones above.") };
                empty(ui, icon::CHECK, t!("All good"), text, |_| {});
            }
        });
    }
}

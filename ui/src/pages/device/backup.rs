//! Backups of a board, every day by itself, on a server, and a second board that
//! stays the same.

use super::page;
use crate::desk::{Desk, Doing, OnBoard, Res, Topic, ask};
use crate::flows::{name_of, server_title};
use crate::frame::board_name;
use crate::kit::*;
use crate::sheets::Restore;
use crate::theme::*;
use egui::{Ui, vec2};
use espcrypt_core::app::{DailyBackups, MirrorState, MirrorStatus};
use espcrypt_core::i18n::tr;
use espcrypt_core::server::View as Server;
use espcrypt_core::slots::Side;
use espcrypt_core::t;
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
pub struct BackupPage {
    pub daily: Res<DailyBackups>,
    pub servers: Res<Vec<Server>>,
    pub mirror: Res<MirrorStatus>,
    /// The board that is saved, and the one that becomes the copy.
    board: String,
    second: String,
    /// Choosing the second board.
    choosing: bool,
    keep: String,
    doing: Doing,
}

/// A name, and something to set at the end of the line.
fn line(ui: &mut Ui, name: &str, width: f32, add: impl FnOnce(&mut Ui)) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 36.0), egui::Sense::hover());
    words(name).medium().color(INK).one().paint(ui, rect.with_max_x(rect.right() - width - 12.0));
    let mut c = ui.new_child(egui::UiBuilder::new().id_salt(name).max_rect(rect.with_min_x(rect.right() - width)));
    add(&mut c);
}

impl BackupPage {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if self.doing.done() == Some("start") {
            self.choosing = false;
        }
        let busy = self.doing.on();
        let boards: Vec<(String, String)> = d.see(|s| s.boards.iter().map(|b| (b.board.id.clone(), board_name(&b.board))).collect());
        let active = d.see(|s| s.board().map(|b| b.id.clone()).unwrap_or_default());
        if !boards.iter().any(|b| b.0 == self.board) {
            self.board = if active.is_empty() { boards.first().map(|b| b.0.clone()).unwrap_or_default() } else { active.clone() };
        }
        let servers = d.unlocked().then(|| self.servers.see(d, d.see(|s| s.serial()), d.turns(&[Topic::Servers]), |a| a.servers.list()).data).flatten();
        page(ui, d, t!("Backup and sync"), busy, |_| {}, |ui| {
            self.file(ui, d, &boards, servers.as_ref(), busy);
            self.every_day(ui, d, servers.as_ref(), busy);
            self.sync(ui, d, &boards, &active, busy);
        });
    }

    // ---- a file

    fn file(&mut self, ui: &mut Ui, d: &Desk, boards: &[(String, String)], servers: Option<&Arc<Vec<Server>>>, busy: bool) {
        head(ui, t!("Backup file"));
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 12.0;
            hint(if d.status().no_passphrase {
                t!("Without a passphrase on the espvault, anyone with this file can open it. Keep it somewhere safe.")
            } else {
                t!("Encrypted with your passphrase, exactly as stored.")
            })
            .show(ui);
            if boards.is_empty() {
                hint(t!("Connect your espvault first.")).show(ui);
            } else if boards.len() > 1 {
                ui.add_enabled_ui(!busy, |ui| select(ui, &mut self.board, boards));
            }
            let on = !boards.is_empty() && !busy;
            halves(ui, |[a, b]| {
                if primary(t!("Back up…")).spin(self.doing.is("file")).on(on).full(a).show(a) {
                    let id = self.board.clone();
                    self.doing.flow(d, "file", move |d| {
                        let made = d.run("Backup", |a| a.back_up(&id));
                        if let Some(path) = &made {
                            d.toast(&t!("Encrypted backup saved: {0}", name_of(path)));
                        }
                        made.is_some()
                    });
                }
                if button(t!("Restore…")).spin(self.doing.is("restore")).on(on).full(b).show(b) {
                    let name = boards.iter().find(|x| x.0 == self.board).map(|x| x.1.clone()).unwrap_or_default();
                    self.restore(d, name, servers.cloned());
                }
            });
        });
    }

    fn restore(&self, d: &Desk, name: String, servers: Option<Arc<Vec<Server>>>) {
        let board = self.board.clone();
        self.doing.flow(d, "restore", move |d| {
            let mut from = String::new();
            if let Some(l) = servers.filter(|l| !l.is_empty()) {
                let mut all = vec![(String::new(), t!("From a file on this computer").to_string())];
                all.extend(l.iter().map(|s| (s.id.clone(), t!("From {0}", server_title(s)))));
                match d.choose(t!("Restore a backup"), all, "", t!("Next")) {
                    Some(f) => from = f,
                    None => return false,
                }
            }
            let file = if from.is_empty() {
                d.run("", |a| a.open_backup())
            } else {
                let Some(list) = d.run("LookBackups", |a| a.backups_on(&from)) else { return false };
                if list.is_empty() {
                    d.warn(t!("There are no backups on this server yet"));
                    return false;
                }
                let short = |n: &str| n.trim_start_matches("espcrypt-backup-").trim_end_matches(".espcrypt").to_string();
                let all = list.iter().map(|b| (b.path.clone(), format!("{} · {}", short(&b.name), bytes(b.size)))).collect();
                let Some(path) = d.choose(t!("Which backup?"), all, t!("The newest is at the top. Each name has the chip, the date and the end of the ID of the espvault."), t!("Next")) else { return false };
                d.run("GetBackup", |a| a.open_backup_on(&from, &path))
            };
            let Some(file) = file else { return false };
            let budget = d.app.restore_budget(&board).ok();
            d.open(Restore::new(&board, &name, file, budget));
            true
        });
    }

    // ---- every day

    fn set_daily(&self, d: &Desk, on: bool, folder: String, keep: usize, said: &'static str) {
        let daily = self.daily.clone();
        d.flow(move |d| {
            d.run_say("", said, |a| a.set_daily_backups(on, &folder, keep));
            daily.again();
            d.wake();
        });
    }

    fn every_day(&mut self, ui: &mut Ui, d: &Desk, servers: Option<&Arc<Vec<Server>>>, busy: bool) {
        let Some(now) = self.daily.every(d, 0, (d.turns(&[Topic::Backup]), busy), Duration::from_secs(5), |a| Ok(a.daily_backups())).data else { return };
        let folder = now.folder.to_string_lossy().into_owned();
        head(ui, t!("Daily backup"));
        group(ui, |g| {
            let why = t!("While the app is open and the espvault is unlocked, a backup file is saved by itself.");
            if let Some(on) = g.toggle(now.on, t!("Back up every day"), why, !busy) {
                self.set_daily(d, on, folder.clone(), now.keep, if on { t!("Daily backup is on") } else { t!("Daily backup is off") });
            }
        });
        if !now.on {
            return;
        }
        gap(ui, 14.0);
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 12.0;
            field(ui, t!("Folder"), |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (show, other) = (button(t!("Show folder")).height(36.0), button(t!("Choose")).height(36.0));
                    let wide = ui.available_width() - show.size(ui).x - other.size(ui).x - 16.0;
                    let (rect, r) = ui.allocate_exact_size(vec2(wide, 36.0), egui::Sense::hover());
                    ui.painter().rect_filled(rect, 8.0, FIELD);
                    words(&folder).size(13.0).color(TEXT).one().paint(ui, rect.shrink2(vec2(12.0, 0.0)));
                    r.on_hover_text(&folder);
                    if other.on(!busy).show(ui) {
                        let (daily, keep) = (self.daily.clone(), now.keep);
                        d.flow(move |d| {
                            if let Some(f) = d.run("", |a| a.choose_backup_folder()) {
                                d.run_say("", t!("Saved"), |a| a.set_daily_backups(true, &f, keep));
                                daily.again();
                            }
                        });
                    }
                    if show.show(ui) {
                        d.flow(|d| {
                            d.run("", |a| a.show_backup_folder());
                        });
                    }
                });
            });
            line(ui, t!("Backups to keep"), 80.0, |ui| {
                let shown = now.keep.to_string();
                let id = ui.scope_id().with("keep");
                if !ui.memory(|m| m.has_focus(id)) {
                    self.keep = shown.clone();
                }
                let r = input(&mut self.keep).id(id).center().limit(3).show(ui);
                if r.lost_focus() && self.keep != shown && let Ok(n) = self.keep.trim().parse::<usize>() {
                    self.set_daily(d, true, folder.clone(), n.clamp(1, 365), t!("Saved"));
                }
            });
            self.on_server(ui, d, &now, servers, busy);
            let mut parts = vec![now.last.map_or(t!("No backup yet").to_string(), |t| t!("Last backup {0}", ago(t)))];
            parts.extend(now.next.map(|t| t!("next on {0}", date(t))));
            parts.push(if now.files == 1 { t!("1 file in the folder").into() } else { t!("{0} files in the folder", now.files) });
            hint(parts.join(" · ")).show(ui);
            if button(t!("Back up now")).spin(self.doing.is("now")).on(!busy).full(ui).show(ui) {
                let there = now.server.as_ref().map(|s| self.server_name(s, servers));
                self.doing.flow(d, "now", move |d| {
                    let said = there.map_or(t!("Backup saved").to_string(), |s| t!("Backup saved, also on {0}", s));
                    d.run_say("Backup", &said, |a| a.back_up_now()).is_some()
                });
            }
        });
    }

    fn server_name(&self, (id, name): &(String, String), servers: Option<&Arc<Vec<Server>>>) -> String {
        servers.and_then(|l| l.iter().find(|s| s.id == *id)).map_or(name.clone(), server_title)
    }

    fn on_server(&self, ui: &mut Ui, d: &Desk, now: &DailyBackups, servers: Option<&Arc<Vec<Server>>>, busy: bool) {
        let there = now.server.as_ref().map(|s| self.server_name(s, servers));
        match servers {
            // The servers are on the board, so they are only known while it is
            // unlocked.
            None => {
                if let Some(there) = &there {
                    hint(t!("Also goes to {0}. Unlock your espvault to change that.", there)).show(ui);
                }
            }
            Some(l) if l.is_empty() => {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    hint(t!("Do you have a server of your own? Backups can go there too.")).show(ui);
                    if link(ui, t!("Add it"), 12.5) {
                        d.go("servers");
                    }
                });
            }
            Some(l) => line(ui, t!("Also on a server"), 256.0, |ui| {
                let mut id = now.server.as_ref().map(|s| s.0.clone()).unwrap_or_default();
                let mut all = vec![(String::new(), t!("No").to_string())];
                all.extend(l.iter().map(|s| (s.id.clone(), server_title(s))));
                let picked = ui.add_enabled_ui(!busy, |ui| select(ui, &mut id, &all)).inner;
                if picked {
                    let name = all.iter().find(|a| a.0 == id).map(|a| a.1.clone()).unwrap_or_default();
                    let daily = self.daily.clone();
                    d.flow(move |d| {
                        let said = if id.is_empty() { t!("Backups stay on this computer").to_string() } else { t!("Backups go to {0} too", name) };
                        d.run_say("", &said, |a| a.set_backup_server((!id.is_empty()).then_some(&id)));
                        daily.again();
                        d.wake();
                    });
                }
            }),
        }
        let Some(there) = there else { return };
        if !now.server_problem.is_empty() {
            note(ui, Tone::Warn, &t!("Not on {0}: {1}. The app keeps trying.", there, tr(&now.server_problem)));
        } else if let Some(t) = now.server_last {
            hint(t!("Last one on {0}: {1}, in the folder “backups”. The server cannot open it.", there, ago(t))).show(ui);
        } else {
            hint(t!("{0} gets it with the next backup.", there)).show(ui);
        }
    }

    // ---- a second board

    fn sync(&mut self, ui: &mut Ui, d: &Desk, boards: &[(String, String)], active: &str, busy: bool) {
        head(ui, t!("Second espvault"));
        let stamp = (d.turns(&[Topic::Mirror]), busy);
        let Some(m) = self.mirror.every(d, 0, stamp, Duration::from_secs(3), |a| Ok(a.mirror())).data else { return crate::kit::busy(ui, t!("Reading sync status…"), 1) };
        let on = m.state != MirrorState::Off;
        if on && !self.choosing { self.synced(ui, d, &m, busy) } else { self.set_up(ui, d, boards, active, on, busy) }
    }

    fn synced(&mut self, ui: &mut Ui, d: &Desk, m: &MirrorStatus, busy: bool) {
        group(ui, |g| {
            let name = if m.state == MirrorState::Waiting { t!("Waiting for both espvaults").to_string() } else { tr(&m.message).into_owned() };
            let last = if m.last_sync.is_empty() { String::new() } else { t!("Last sync {0}", m.last_sync) };
            g.line(Row::new(name).sub(last).mark(match m.state {
                MirrorState::Busy => Mark::Busy,
                MirrorState::Same => Mark::Done,
                MirrorState::Failed | MirrorState::Conflict => Mark::Dot(WARN),
                _ => Mark::Dot(MUTE),
            }));
            for (role, b) in [(t!("Main: {0}", m.main.label), &m.main), (t!("Backup: {0}", m.backup.label), &m.backup)] {
                let state = match (&b.status, &b.board) {
                    (Some(st), Some(e)) => format!("{} · {}", if e.wifi() { "Wi-Fi" } else { "USB" }, if st.unlocked { t!("unlocked") } else { t!("locked") }),
                    _ => t!("Not connected").into(),
                };
                let locked = m.state == MirrorState::Unlock && b.status.as_ref().is_some_and(|s| !s.unlocked);
                g.row(Row::new(role).sub(state), |ui| {
                    if locked && button(t!("Unlock")).on(!d.is_unlocking(&b.id)).show(ui) {
                        let to = b.board.as_ref().map(|e| (e.id.clone(), e.label.clone()));
                        d.set(|s| s.ask_unlock(t!("Unlock to sync the passkeys and codes.").into(), to, None));
                    }
                });
            }
        });
        if m.state == MirrorState::Waiting {
            below(ui, &tr(&m.message));
        }
        if !m.note.is_empty() {
            below(ui, &tr(m.note));
        }
        let outside: Vec<String> = d.see(|s| s.boards.iter().filter(|b| b.role.is_none()).map(|b| board_name(&b.board)).collect());
        if !outside.is_empty() {
            gap(ui, 14.0);
            note_with(ui, Tone::Plain, None, &t!("Connected, but not part of this sync: {0}.", outside.join(", ")), |ui| {
                if button(t!("Sync other espvaults…")).small().on(!busy).show(ui) {
                    self.choosing = true;
                }
            });
        }
        if m.state == MirrorState::Conflict {
            gap(ui, 14.0);
            note(ui, Tone::Warn, t!("Both changed separately. Keep one; the other is overwritten."));
            gap(ui, 10.0);
            halves(ui, |[a, b]| {
                for (ui, side, name) in [(a, Side::Main, t!("Keep main")), (b, Side::Backup, t!("Keep backup"))] {
                    if button(name).on(!busy).full(ui).show(ui) {
                        self.settle(d, m, side, name);
                    }
                }
            });
        }
        gap(ui, 14.0);
        halves(ui, |[a, b]| {
            if button(t!("Sync now")).spin(self.doing.is("sync")).on(!busy && m.state != MirrorState::Waiting).full(a).show(a) {
                let now = self.mirror.clone();
                self.doing.flow(d, "sync", move |d| {
                    if let Some(m) = d.run("SyncNow", |a| Ok(a.sync_mirror_now())) {
                        now.put(m);
                    }
                    true
                });
            }
            if button(t!("Swap")).spin(self.doing.is("swap")).on(!busy).full(b).show(b) {
                self.doing.flow(d, "swap", |d| {
                    d.run_say("Swap", t!("Swapped"), |a| {
                        a.swap_mirror();
                        Ok(())
                    })
                    .is_some()
                });
            }
        });
        gap(ui, 8.0);
        if danger(t!("Stop syncing")).on(!busy).full(ui).show(ui) {
            let doing = self.doing.clone();
            d.flow(move |d| {
                let why = t!("Both espvaults keep their data, but changes are no longer copied between them.");
                if d.ask(ask(t!("Stop mirroring?"), why, t!("Stop mirroring"))) {
                    doing.flow(d, "stop", |d| {
                        d.run_say("", t!("Mirror mode stopped"), |a| {
                            a.stop_mirror();
                            Ok(())
                        })
                        .is_some()
                    });
                }
            });
        }
    }

    fn settle(&self, d: &Desk, m: &MirrorStatus, keep: Side, name: &'static str) {
        let (kept, lost) = if keep == Side::Main { (&m.main, &m.backup) } else { (&m.backup, &m.main) };
        let (kept, lost, doing) = (kept.label.clone(), lost.label.clone(), self.doing.clone());
        d.flow(move |d| {
            let why = t!("The changes made on {0} since the last sync are overwritten with the data of {1}.", lost, kept);
            if d.ask(ask(t!("Keep {0}?", kept), why, name).danger().board(OnBoard::Confirm)) {
                doing.flow(d, "settle", move |d| d.run_say("SyncNow", t!("Conflict resolved"), |a| a.resolve_mirror(keep)).is_some());
            }
        });
    }

    fn set_up(&mut self, ui: &mut Ui, d: &Desk, boards: &[(String, String)], active: &str, on: bool, busy: bool) {
        let others: Vec<_> = boards.iter().filter(|b| b.0 != active).cloned().collect();
        if !others.iter().any(|b| b.0 == self.second) {
            self.second = if let [one] = &others[..] { one.0.clone() } else { String::new() };
        }
        let name = |id: &str| boards.iter().find(|b| b.0 == id).map(|b| b.1.clone()).unwrap_or_default();
        card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 12.0;
            hint(t!("A second espvault becomes an exact copy and stays in sync.")).show(ui);
            if on {
                hint(t!("This replaces the sync you have now; those espvaults keep their data.")).show(ui);
            }
            if !self.choosing {
                if button(t!("Set up sync")).on(!active.is_empty()).full(ui).show(ui) {
                    self.choosing = true;
                }
                return;
            }
            if others.is_empty() {
                working(ui, t!("Waiting for the second espvault…"));
                hint(t!("Plug it in by USB. Over Wi-Fi it only shows here after you paired it with this computer once, on its Wireless page.")).show(ui);
            } else if others.len() > 1 {
                let mut all = vec![(String::new(), t!("Choose it").to_string())];
                all.extend(others.iter().cloned());
                ui.add_enabled_ui(!busy, |ui| select(ui, &mut self.second, &all));
            }
            if !self.second.is_empty() {
                words(t!("{0} is overwritten with the data of {1}.", name(&self.second), name(active))).size(12.5).color(WARN).show(ui);
            }
            halves(ui, |[a, b]| {
                if button(t!("Cancel")).on(!busy).full(a).show(a) {
                    self.choosing = false;
                }
                if primary(t!("Start")).spin(self.doing.is("start")).on(!self.second.is_empty() && !active.is_empty() && !busy).full(b).show(b) {
                    self.start(d, active, name(active), name(&self.second));
                }
            });
        });
    }

    fn start(&self, d: &Desk, main: &str, main_name: String, name: String) {
        let (main, second, doing) = (main.to_string(), self.second.clone(), self.doing.clone());
        d.flow(move |d| {
            let why = t!("Everything on {0} is replaced with the data of {1}: keyfiles, SSH keys, passkeys and codes. The backup then opens with the main espvault's passphrase. From then on, changes on either espvault are copied to the other one automatically whenever both are connected.", name, main_name);
            if d.ask(ask(t!("Make {0} a mirror?", name), why, t!("Overwrite backup and start")).danger().board(OnBoard::Confirm)) {
                doing.flow(d, "start", move |d| {
                    let done = d.run_say("Sync", t!("Mirror set up: the backup now holds the same data"), |a| a.start_mirror(&main, &second));
                    d.look();
                    done.is_some()
                });
            }
        });
    }
}

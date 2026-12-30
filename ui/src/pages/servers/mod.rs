//! The servers of the board, and what is on them. Also the SD cards in
//! espvaults with a screen, as their files are used in the same way.

pub mod browser;
pub mod transfers;
pub mod wizard;

use super::lists::{Copied, Cx, Line};
use super::remote::{Host, Remote};
use crate::desk::{Desk, Phase, Res, Topic};
use crate::flows::servers as flow;
use crate::flows::vaults::At;
use crate::flows::{server_address, server_addresses};
use crate::frame::board_name;
use crate::icon;
use crate::kit::*;
use crate::live::Meters;
use crate::sheets;
use crate::theme::*;
use crate::unlock::{Fields, locked, locked_line};
use browser::Browser;
use egui::{Rect, Sense, Ui, UiBuilder, Vec2, pos2, vec2};
use espcrypt_core::app::CardView;
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;
use transfers::Transfers;
use wizard::Wizard;

#[derive(Default)]
pub struct ServersPage {
    /// The board that all of this is about.
    serial: String,
    now: String,
    pub wizard: Option<Wizard>,
    /// The folder vault that is shown, with its server.
    browser: Option<(At, Browser)>,
    /// A vault that has to be opened before it can be shown.
    opened: Arc<Mutex<Option<(At, String, String)>>>,
    pub transfers: Transfers,
    pub cards: Res<Vec<CardView>>,
    copied: Copied,
    fields: Fields,
}

/// The name of the espvault that a card is in.
pub fn card_board(d: &Desk, c: &CardView) -> String {
    d.see(|s| s.boards.iter().find(|b| b.board.id == c.board).map(|b| board_name(&b.board))).unwrap_or_default()
}

impl ServersPage {
    /// For showing it without a server.
    pub fn put(&mut self, b: Browser) {
        self.browser = Some((At::default(), b));
    }

    /// Files were dropped on the window, or it does not take them.
    pub fn files(&mut self, d: &Desk, paths: Vec<String>) {
        if let Some((_, b)) = &mut self.browser {
            b.dropped(d, paths);
        }
    }

    fn browse(&self, d: &Desk, s: &At, folder: &str) {
        let (s, folder, opened) = (s.clone(), folder.to_string(), self.opened.clone());
        d.flow(move |d| {
            let _busy = d.busy(&folder);
            let Some(v) = d.open_and("", t!("Unlock your espvault to open this vault."), |a| {
                let known = a.servers.vaults(&a.ctx, &s.id)?.into_iter().find(|v| v.id == folder && v.open);
                match known {
                    Some(v) => Ok(v),
                    None => a.servers.open_vault(&a.ctx, &s.id, &folder),
                }
            }) else {
                return;
            };
            *opened.lock() = Some((s, v.place, v.name));
            d.turn(Topic::Servers);
        });
    }

    fn follow(&mut self, d: &Desk, remote: &Remote) {
        let serial = d.see(|s| if s.phase() == Phase::Unlocked { s.serial() } else { String::new() });
        if !serial.is_empty() && serial != self.serial {
            if !self.serial.is_empty() {
                if self.wizard.take().is_some() {
                    d.flow(|d| d.app.close_server_setup());
                }
                self.browser = None;
                self.now.clear();
            }
            self.serial = serial;
        }
        if self.wizard.is_none() && d.app.server_setup().is_some() {
            self.wizard = Some(Wizard::default());
        }
        if remote.listed {
            // Another page asked for a server, or for a shared vault on it.
            if let Some((server, folder)) = d.hold(|s| s.show_server.take()) {
                if let Some(h) = remote.host(&server) {
                    self.now.clone_from(&server);
                    self.browser = None;
                    if !folder.is_empty() {
                        self.browse(d, &At { id: server, name: h.s.name.clone() }, &folder);
                    }
                }
            }
        }
        if remote.host(&self.now).is_none() {
            self.now = remote.hosts.first().map(|h| h.s.id.clone()).unwrap_or_default();
        }
        if let Some((s, place, name)) = self.opened.lock().take() {
            self.browser = Some((s, Browser::new(&place, &name)));
        }
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, remote: &Remote) {
        self.follow(d, remote);
        let phase = d.phase();
        let open = phase == Phase::Unlocked;
        if let Some((_, b)) = &mut self.browser {
            if b.show(ui, d, &mut self.transfers) {
                self.browser = None;
                d.turn(Topic::Servers);
            }
            return;
        }
        if let Some(w) = &mut self.wizard {
            if let Some(id) = w.show(ui, d) {
                self.wizard = None;
                if !id.is_empty() {
                    flow::check(d, &id);
                    self.now = id;
                }
                d.turn(Topic::Servers);
            }
            return;
        }
        let any = !remote.hosts.is_empty();
        page_head(ui, t!("Servers"), t!("Vaults and machine disks on your own Linux server"), |ui| {
            if open && any && plus(t!("Add server")).show(ui) {
                self.wizard = Some(Wizard::default());
            }
        });
        if !open && !any {
            return body(ui, "servers", |ui| locked(ui, d, &mut self.fields, t!("It holds the keys and addresses of your servers.")));
        }
        body(ui, "servers", |ui| {
            if !open {
                locked_line(ui, d, t!("Unlock it to use your servers."));
                gap(ui, 16.0);
            }
            if !remote.listed {
                busy(ui, t!("Reading your servers…"), 2);
            } else if !any && !remote.error.is_empty() {
                if failed(ui, &t!("Could not read your servers: {0}", remote.error)) {
                    remote.again();
                }
            } else if !any {
                let text = t!("Keep vaults and virtual machine disks on a Linux computer at home, and reach them from every computer with espcrypt and this espvault. The server only ever sees encrypted data.");
                empty(ui, icon::SERVER, t!("No servers yet"), text, |ui| {
                    if primary(t!("Add your first server")).show(ui) {
                        self.wizard = Some(Wizard::default());
                    }
                });
            } else {
                if remote.hosts.len() > 1 {
                    let all: Vec<_> = remote.hosts.iter().map(|h| (h.s.id.clone(), h.s.name.clone())).collect();
                    seg(ui, &mut self.now, &all);
                    gap(ui, 14.0);
                }
                if let Some(h) = remote.host(&self.now) {
                    self.server(ui, d, m, h, open, remote);
                }
            }
            self.cards(ui, d);
            self.transfers.show(ui, d);
        });
    }

    /// The SD cards in the boards that are open.
    fn cards(&mut self, ui: &mut Ui, d: &Desk) {
        let boards: Vec<(String, String, bool)> = d.see(|s| s.boards.iter().map(|b| (b.board.id.clone(), b.board.port.clone(), b.unlocked)).collect());
        let cards = self.cards.every(d, 0, boards, Duration::from_secs(30), |a| Ok(a.cards())).data.unwrap_or_default();
        if cards.is_empty() {
            return;
        }
        head(ui, t!("SD cards"));
        group(ui, |g| {
            for c in cards.iter() {
                let title = t!("SD card in {0}", card_board(d, c));
                let sub = if c.error.is_empty() { t!("{0} free of {1} · {2}", bytes(c.space.free), bytes(c.space.total), c.way) } else { capital(&tr(&c.error)) };
                g.row(Row::new(&title).icon(icon::CARD).sub(sub).tone(if c.error.is_empty() || c.calm { MUTE } else { WARN }), |ui| {
                    if c.error.is_empty() && button(t!("Files")).icon(icon::FOLDER).show(ui) {
                        self.browser = Some((At::default(), Browser::new(&c.place, &title)));
                    }
                });
            }
        });
        if cards.iter().all(|c| !c.error.is_empty()) {
            return;
        }
        below(ui, t!("Files go through the espvault, which is slow: count on about a minute for 1 to 4 MB. For many photos or films, put the card in this computer."));
    }

    fn server(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, h: &Host, open: bool, remote: &Remote) {
        let s = &h.s;
        let checking = d.is_busy(&flow::check_key(&s.id)) || h.loading;
        let on = s.health.connected;
        let failure = if on || checking { String::new() } else { capital(&tr(if s.health.error.is_empty() { &h.error } else { &s.health.error })) };
        card(ui, |ui| {
            let (rect, over) = ui.allocate_exact_size(vec2(ui.available_width(), 44.0), Sense::hover());
            let mark = Rect::from_min_size(rect.min, Vec2::splat(44.0));
            ui.painter().rect_filled(mark, 11.0, if on { part(ACCENT, 15) } else { RAISED });
            icon::SERVER.paint(ui, Rect::from_center_size(mark.center(), Vec2::splat(20.0)), if on { ACCENT } else { MUTE });
            let mut child = ui.new_child(UiBuilder::new().id_salt("server").max_rect(rect).layout(egui::Layout::right_to_left(egui::Align::Center)));
            child.spacing_mut().item_spacing.x = 8.0;
            menu(&mut child, |m| {
                if m.item(icon::REFRESH, t!("Check again")) {
                    flow::check(d, &s.id);
                }
                if m.item(icon::BOLT, t!("Measure speed")) {
                    flow::measure(d, s);
                }
                if m.item(icon::VM, t!("Machines on this server")) {
                    d.go("machines");
                }
                if m.item(icon::EDIT, t!("Rename")) {
                    flow::rename(d, s);
                }
                if m.item(icon::WIFI, t!("Change addresses")) {
                    d.open(sheets::ServerAddress::new(s));
                }
                if m.danger(icon::TRASH, t!("Remove server")) {
                    d.open(sheets::RemoveServer::new(s));
                }
            });
            if !on && button(t!("Connect")).icon(icon::REFRESH).spin(checking).on(!checking && open).show(&mut child) {
                flow::check(d, &s.id);
            }
            let end = child.min_rect().left().min(rect.right()) - 12.0;
            let left = mark.right() + 12.0;
            words(&s.name).size(15.0).bold().color(INK).one().paint(ui, Rect::from_min_max(pos2(left, rect.top() + 1.0), pos2(end, rect.top() + 23.0)));
            let line = Rect::from_min_max(pos2(left, rect.top() + 24.0), pos2(end, rect.top() + 42.0));
            let dot = Rect::from_center_size(pos2(line.left() + 4.0, line.center().y), Vec2::splat(10.0));
            if checking {
                spin(ui, dot, MUTE);
            } else {
                ui.painter().circle_filled(dot.center(), 3.0, if on { FAST } else if failure.is_empty() { FAINT } else { WARN });
            }
            let text = line.with_min_x(line.left() + 14.0);
            if failure.is_empty() {
                let state = if on { t!("Connected") } else if checking { t!("Connecting…") } else { t!("Not connected") };
                let g = words(state).size(12.5).color(TEXT).one().paint(ui, text);
                words(server_address(s)).size(12.5).color(MUTE).one().paint(ui, text.with_min_x(text.left() + g.size().x + 8.0));
            } else {
                words(&failure).size(12.5).color(TEXT).one().paint(ui, text);
            }
            over.on_hover_ui(|ui| {
                ui.set_max_width(420.0);
                let mut lines = vec![failure.clone(), format!("{}@{}", s.user, server_address(s))];
                if let Some([inside, outside]) = server_addresses(s) {
                    lines.push(t!("Internal {0} · External {1}", inside, outside));
                }
                lines.push(t!("Folder {0}", s.folder));
                lines.push(t!("Signs in with a key on {0}", if s.board.is_empty() { t!("your espvault") } else { &s.board }));
                lines.push(t!("Host key {0}", s.fingerprint));
                words(lines.into_iter().filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n")).size(12.0).show(ui);
            });
            if s.health.total > 0 {
                let used = s.health.total - s.health.free;
                let part = (used as f32 / s.health.total as f32).clamp(0.0, 1.0);
                gap(ui, 14.0);
                let (row, _) = ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
                let g = words(bytes(used)).size(12.5).bold().color(INK).one().paint(ui, row);
                words(t!("of {0} used", bytes(s.health.total))).size(12.5).color(MUTE).one().paint(ui, row.with_min_x(row.left() + g.size().x + 5.0));
                let percent = if part > 0.0 && part < 0.01 { "<1%".into() } else { format!("{:.0}%", part * 100.0) };
                let w = words(percent).size(12.5).bold().color(if part > 0.95 { BAD } else if part > 0.85 { WARN } else { ACCENT }).one();
                w.paint(ui, row.with_min_x(row.right() - w.width(ui)));
                gap(ui, 6.0);
                meter(ui, Some(part), 8.0, ACCENT);
            }
        });
        if on {
            self.vaults(ui, d, m, h, open, remote);
        }
    }

    fn vaults(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, h: &Host, open: bool, remote: &Remote) {
        let at = At { id: h.s.id.clone(), name: h.s.name.clone() };
        head_with(ui, t!("Vaults"), |ui| {
            if plus(t!("New vault")).on(open).show(ui) {
                d.open(sheets::NewVault::new(&at.id));
            }
        });
        match &h.there {
            None if h.error.is_empty() => busy(ui, t!("Reading…"), 2),
            None => {
                if failed(ui, &capital(&h.error)) {
                    remote.again();
                }
            }
            Some(there) if there.drives.is_empty() && there.folders.is_empty() => {
                card(ui, |ui| {
                    hint(t!("None yet.")).show(ui);
                });
            }
            Some(there) => {
                let mut cx = Cx::new(d, &self.copied);
                cx.on_servers = true;
                group(ui, |g| {
                    for c in &there.drives {
                        Line::remote(&cx, &at, c, None).show(g, &cx, m, false, false);
                    }
                    for f in &there.folders {
                        Line::folder(&cx, &at, f, None).show(g, &cx, m, false, false);
                    }
                });
            }
        }
        below(ui, t!("Vaults stay on the server and open live here: only what you use is read, and every change is saved there right away. Everything is encrypted on this computer first."));
    }
}

//! The pages with lists: the first page, vaults, passwords, passkeys and keys.

mod check;
mod home;
mod line;
pub mod store;

pub use line::{Copied, Cx, Line};

pub use store::{Kind, Store};

use super::remote::{Host, Remote};
use crate::desk::{Desk, Phase, Tab, VaultTab};
use crate::flows::vaults::{self, At};
use crate::flows::copies::{self, InUse, Place};
use crate::flows::{files, items};
use crate::icon::{self, Icon};
use crate::kit::*;
use crate::live::Meters;
use crate::pane::Handed;
use crate::sheets::{self, need_open};
use crate::theme::*;
use crate::unlock::{self, Fields};
use check::Check;
use egui::{Align, Id, Key, Layout, Modifiers, Rect, Sense, Ui, UiBuilder, Vec2, pos2, vec2};
use espcrypt_core::passwords::View as Login;
use espcrypt_core::server::{CONTAINERS, VAULTS};
use espcrypt_core::t;
use line::{Asked, Thing};
use std::collections::HashSet;
use store::Data;

#[derive(Default)]
pub struct Lists {
    pub store: Store,
    query: String,
    /// The line that Enter presses.
    at: Option<usize>,
    /// It moved, so it has to be on the screen.
    moved: bool,
    focus: bool,
    copied: Copied,
    /// Passwords stay folded shut until asked for, so that a shared screen does
    /// not show them; leaving the page folds them again.
    unfolded: HashSet<Kind>,
    groups: Groups,
    others: bool,
    seen: Option<(Tab, VaultTab)>,
    fields: Fields,
    check: Check,
}

/// How the accounts are put together.
#[derive(Default)]
struct Groups {
    by: Option<By>,
    open: HashSet<String>,
    more: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Site,
    Tag,
    None,
}

const STEP: usize = 100;

struct Section<'a> {
    kind: Kind,
    lines: Vec<Line<'a>>,
    /// How many there are, when they are folded shut.
    folded: Option<usize>,
}

/// Accounts of one site or with one tag.
struct Bunch<'a, 'b> {
    name: String,
    lines: Vec<&'b Line<'a>>,
    open: bool,
}

fn name_of(kind: Kind, screen: bool) -> &'static str {
    match kind {
        Kind::Codes if screen => t!("Codes and passwords on its screen"),
        Kind::Vaults => t!("Vaults"),
        Kind::Accounts => t!("Passwords"),
        Kind::Codes => t!("BOOT codes and passwords"),
        Kind::Static => t!("Static keys"),
        Kind::Ssh => t!("SSH keys"),
        Kind::Keys => t!("Keys & certificates"),
        Kind::Passkeys => t!("Passkeys"),
        Kind::Files => t!("Encrypted files"),
        Kind::Keyfiles => t!("Keyfiles"),
    }
}

fn kinds(tab: Tab, sub: VaultTab) -> &'static [Kind] {
    match tab {
        Tab::Vaults if sub == VaultTab::Files => &[Kind::Files],
        Tab::Vaults if sub == VaultTab::Keyfiles => &[Kind::Keyfiles],
        Tab::Vaults => &[Kind::Vaults],
        Tab::Codes => &[Kind::Accounts, Kind::Codes],
        Tab::Keys => &[Kind::Static],
        Tab::Ssh => &[Kind::Ssh],
        Tab::Rsa => &[Kind::Keys],
        Tab::Passkeys => &[Kind::Passkeys],
        _ => &[Kind::Vaults, Kind::Accounts, Kind::Codes, Kind::Static, Kind::Ssh, Kind::Files],
    }
}

fn items_text(n: usize) -> String {
    if n == 1 { t!("1 item").into() } else { t!("{0} items", n) }
}

impl Lists {
    pub fn search(&mut self) {
        self.focus = true;
    }

    pub fn show(&mut self, ui: &mut Ui, d: &Desk, m: &mut Meters, remote: &Remote, tab: Tab) {
        let (phase, sub, screen) = d.see(|s| (s.phase(), s.vault_tab, s.screen));
        if self.seen != Some((tab, sub)) {
            self.seen = Some((tab, sub));
            self.query.clear();
            self.at = None;
            self.unfolded.clear();
            self.groups.open.clear();
            self.groups.more = STEP;
            self.others = false;
            self.fields = Fields::default();
        }
        let cx = Cx::new(d, &self.copied);
        if tab == Tab::Codes && screen == "check" && cx.unlocked && cx.st.password_store {
            return self.check.show(ui, d);
        }
        let can_ssh = d.see(|s| s.can_ssh());
        let wants: Vec<Kind> = kinds(tab, sub).iter().copied().filter(|k| Store::open(*k, phase, &cx.st, can_ssh)).collect();
        let data = self.store.look(d, &wants);
        // What is open here can be closed without a board.
        let open_here = data.vaults.data.as_ref().is_some_and(|l| l.iter().any(|v| v.mounted));
        let has_files = data.sealed.data.as_ref().is_some_and(|l| !l.is_empty());
        let still = tab == Tab::Vaults && (open_here || sub == VaultTab::Files && has_files);
        if matches!(phase, Phase::None | Phase::Searching) && !still {
            return unlock::offline(ui, d, phase == Phase::Searching);
        }

        let query = self.query.trim().to_lowercase();
        let all = self.sections(&cx, &data, remote, tab, &wants);
        let sections: Vec<Section> = all.into_iter().map(|(kind, lines)| {
            let mut lines: Vec<Line> = lines.into_iter().filter(|l| l.fits(&query)).collect();
            if tab == Tab::Home {
                // This page finds things, but never shows a code or a key.
                lines = lines.into_iter().map(Line::quiet).collect();
            }
            let fold = tab == Tab::Codes && !lines.is_empty() && query.is_empty() && !self.unfolded.contains(&kind);
            let folded = fold.then_some(lines.len());
            Section { kind, lines: if fold { Vec::new() } else { lines }, folded }
        })
        .collect();

        let loading = wants.iter().any(|k| data.pending(*k)) && phase != Phase::Boot;
        let failed = wants.iter().find(|k| !data.error(**k).is_empty()).map(|k| data.error(*k).to_string());
        let old = match tab {
            _ if !cx.unlocked => None,
            Tab::Codes if !cx.st.password_store => Some(t!("Update the firmware of this espvault to keep accounts on it.")),
            Tab::Rsa if !cx.st.rsa_keys => Some(t!("Update the firmware of this espvault to keep keys and certificates on it.")),
            _ => None,
        };
        let overview = tab == Tab::Home && (query.is_empty() || !cx.unlocked);
        let any = sections.iter().any(|s| !s.lines.is_empty());
        let gated = !overview && !cx.unlocked && !any;
        let count = sections.iter().map(|s| s.folded.unwrap_or_else(|| s.lines.iter().filter(|l| !l.note).count())).sum::<usize>();

        let about = if loading && matches!(phase, Phase::Locked | Phase::Unlocked) {
            t!("Reading…").to_string()
        } else if tab == Tab::Home {
            t!("Your espvault at a glance").into()
        } else if gated || !cx.unlocked && !matches!(tab, Tab::Vaults | Tab::Ssh) {
            if phase == Phase::Locked { t!("Locked") } else { t!("No espvault") }.into()
        } else if failed.is_some() && count == 0 {
            t!("Could not be read").into()
        } else if old.is_some() && count == 0 {
            t!("Needs newer firmware").into()
        } else {
            items_text(count)
        };
        self.head(ui, &cx, &data, tab, sub, gated, &about);

        let bunches = |lists: &Lists, s: &'_ Section| (s.kind == Kind::Accounts && tab == Tab::Codes && s.folded.is_none()).then(|| lists.groups.by(d));
        // The order of the lines on the screen, to walk through them.
        let mut flat = Vec::new();
        let mut layouts = Vec::new();
        for s in &sections {
            let layout = bunches(self, s).map(|by| self.groups.layout(&s.lines, by, !query.is_empty()));
            match &layout {
                Some((l, _)) => flat.extend(l.iter().filter(|b| b.open).flat_map(|b| b.lines.iter().copied())),
                None => flat.extend(&s.lines),
            }
            layouts.push(layout);
        }
        if !gated && (tab != Tab::Home || cx.unlocked) {
            self.search_field(ui, d, tab, &flat, &cx);
        }
        let chosen = self.at.and_then(|i| flat.get(i)).map(|l| l.id.clone());

        let mut again = false;
        body(ui, "list", |ui| {
            if overview {
                home::show(self, ui, &cx, m, &data, &sections);
                return;
            }
            if !cx.unlocked {
                let why = locked_text(tab, sub);
                if gated {
                    unlock::locked(ui, d, &mut self.fields, why);
                    return;
                }
                unlock::locked_line(ui, d, why);
                gap(ui, 16.0);
            }
            if let Some(old) = old {
                let mut text = old.to_string();
                if !cx.st.version.is_empty() {
                    text += " ";
                    text += &t!("It runs version {0} now.", cx.st.version);
                }
                text += " ";
                text += t!("Everything on it stays.");
                note_with(ui, Tone::Warn, None, &text, |ui| {
                    if primary(t!("Update firmware")).show(ui) {
                        d.go("esp32");
                    }
                });
                gap(ui, 16.0);
            }
            if let Some(e) = &failed {
                if crate::kit::failed(ui, e) {
                    again = true;
                }
                gap(ui, 16.0);
            }
            // A list is only called empty when it could be read.
            let shown: Vec<usize> = (0..sections.len()).filter(|i| {
                let s = &sections[*i];
                !s.lines.is_empty() || s.folded.is_some() || cx.unlocked && tab != Tab::Home && !data.pending(s.kind) && data.error(s.kind).is_empty()
            })
            .collect();
            for (n, i) in shown.iter().enumerate() {
                let s = &sections[*i];
                let first = n == 0;
                let (groups, more) = match &layouts[*i] {
                    Some((g, more)) => (Some(g), *more),
                    None => (None, 0),
                };
                self.section_head(ui, &cx, tab, s, first, shown.len(), groups.map(Vec::as_slice));
                if s.folded.is_some() {
                    continue;
                }
                if s.lines.is_empty() {
                    self.nothing(ui, &cx, tab, s.kind, first && !any);
                    continue;
                }
                let on = |l: &Line| chosen.as_ref() == Some(&l.id);
                let mut turn = None;
                group(ui, |g| {
                    let mut line = |g: &mut Group, l: &Line| {
                        let r = l.show(g, &cx, m, on(l), true);
                        if on(l) && self.moved {
                            r.scroll_to_me(None);
                        }
                    };
                    match groups {
                        None => s.lines.iter().for_each(|l| line(g, l)),
                        Some(all) => {
                            for b in all {
                                if !b.name.is_empty() && bunch_head(g, b) {
                                    turn = Some(b.name.clone());
                                }
                                if b.open {
                                    b.lines.iter().for_each(|l| line(g, l));
                                }
                            }
                        }
                    }
                });
                if let Some(name) = turn {
                    if !self.groups.open.remove(&name) {
                        self.groups.open.insert(name);
                    }
                }
                if more > 0 {
                    gap(ui, 12.0);
                    if button(t!("Show {0} more of {1}", more.min(STEP), more)).full(ui).show(ui) {
                        self.groups.more += STEP;
                    }
                }
            }
            if loading && cx.unlocked {
                busy(ui, t!("Reading from your espvault…"), 3);
            } else if tab == Tab::Home && !any {
                nothing_found(ui, &self.query);
            }
        });
        self.moved = false;
        if again {
            d.changed();
            remote.again();
        }
        match cx.asked.get() {
            Asked::Nothing => {}
            Asked::Others => self.others = !self.others,
            Asked::Servers => remote.again(),
        }
    }

    fn sections<'a>(&self, cx: &Cx, data: &'a Data, remote: &'a Remote, tab: Tab, wants: &[Kind]) -> Vec<(Kind, Vec<Line<'a>>)> {
        fn each<T>(l: &Option<std::sync::Arc<Vec<T>>>) -> &[T] {
            l.as_ref().map_or(&[], |l| l)
        }
        let by_tag = self.groups.by(cx.d) == By::Tag;
        wants.iter().map(|kind| {
            let lines: Vec<Line> = match kind {
                Kind::Vaults => self.vault_lines(cx, data, remote, tab),
                Kind::Accounts => data.accounts.data.iter().flat_map(|t| t.list.iter().map(|a| Line::login(t, a, by_tag))).collect(),
                Kind::Codes => data.slots.data.iter().flat_map(|t| t.list.iter().map(|s| Line::slot(t, s))).collect(),
                Kind::Static => each(&data.fixed.data).iter().map(|k| Line::fixed(cx, k)).collect(),
                Kind::Ssh => each(&data.ssh.data).iter().map(|k| Line::ssh(cx, k)).collect(),
                Kind::Keys => {
                    let all = each(&data.keys.data);
                    all.iter().map(|k| Line::key(cx, k, all)).collect()
                }
                Kind::Passkeys => data.passkeys.data.iter().flat_map(|p| p.1.iter().map(|c| Line::passkey(cx, &p.0, c))).collect(),
                Kind::Files => each(&data.sealed.data).iter().map(|f| Line::sealed(cx, f)).collect(),
                Kind::Keyfiles => {
                    let ours = each(&data.objects.data).iter().filter(|o| espcrypt_core::static_keys::is_keyfile(&o.app));
                    ours.map(|o| {
                        let machine = data.machines.data.as_ref().and_then(|m| m.get(&o.fid)).map(String::as_str);
                        let mut used: Vec<String> = each(&data.vaults.data).iter().filter(|v| v.keyfile_fid == o.fid).map(|v| v.name.clone()).collect();
                        let far = remote.hosts.iter().filter_map(|h| h.there.as_ref()).flat_map(|t| &t.drives);
                        for c in far.filter(|c| c.keyfile_fid == o.fid) {
                            if !used.contains(&c.item.name) {
                                used.push(c.item.name.clone());
                            }
                        }
                        Line::keyfile(cx, o, machine, used)
                    })
                    .collect()
                }
            };
            (*kind, lines)
        })
        .collect()
    }

    fn vault_lines<'a>(&self, cx: &Cx, data: &'a Data, remote: &'a Remote, tab: Tab) -> Vec<Line<'a>> {
        let all = data.vaults.data.as_ref().map_or(&[][..], |l| l);
        // One on a server that is not open here is shown from the list of the
        // server itself.
        let known = || all.iter().filter(|v| v.server.is_empty() || v.mounted || cx.d.is_busy(&v.id));
        let line = |v: &'a espcrypt_core::vault::View| {
            let at = (!v.server.is_empty()).then(|| {
                let name = remote.host(&v.server).map(|h| h.s.name.clone()).unwrap_or_default();
                (At { id: v.server.clone(), name }, remote.drive(&v.server, &v.server_item))
            });
            let last = each_used(data, &v.keyfile_fid);
            Line::vault(cx, v, at, last)
        };
        let mut out: Vec<Line> = known().filter(|v| v.own).map(line).collect();
        if cx.unlocked {
            self.server_lines(cx, remote, all, &mut out);
        }
        if tab != Tab::Vaults {
            return out;
        }
        let mut boards: Vec<&str> = known().filter(|v| !v.own).map(|v| v.board.as_str()).collect();
        boards.sort_unstable();
        boards.dedup();
        for b in boards {
            let of: Vec<_> = known().filter(|v| !v.own && v.board == b).collect();
            let open = of.iter().filter(|v| v.mounted).count();
            let here = cx.board(b).is_some();
            let mut sub = if of.len() == 1 { t!("1 vault").to_string() } else { t!("{0} vaults", of.len()) };
            if open > 0 {
                sub += &format!(" · {}", t!("{0} open", open));
            }
            if !here {
                sub += &format!(" · {}", t!("not connected"));
            }
            let name = if here { t!("Choose") } else if self.others { t!("Hide") } else { t!("Show") };
            let show = self.others && !here;
            let mut l = Line::note(format!("ob{b}"), icon::CHIP, b, sub, Thing::Other(of.clone()));
            l.button = Some(line::Do { name: name.into(), first: false, on: true });
            out.push(l);
            if show {
                out.extend(of.into_iter().map(line));
            }
        }
        out
    }

    fn server_lines<'a>(&self, cx: &Cx, remote: &'a Remote, local: &[espcrypt_core::vault::View], out: &mut Vec<Line<'a>>) {
        let retry = || Some(line::Do { name: t!("Retry").into(), first: false, on: true });
        let look = |id: String, name: &str, text: &str| Line { busy: true, ..Line::note(id, icon::SERVER, name, text.into(), Thing::Server) };
        let bad = |id: String, name: &str, text: String| Line { tone: WARN, button: retry(), ..Line::note(id, icon::SERVER, name, text, Thing::Server) };
        if !remote.listed {
            return out.push(look("sl".into(), t!("Servers"), t!("Looking for vaults on your servers…")));
        }
        if !remote.error.is_empty() && remote.hosts.is_empty() {
            return out.push(bad("se".into(), t!("Servers"), t!("Could not read your servers: {0}", remote.error)));
        }
        let twins = cx.d.app.twins();
        let open = |s: &str, c: &str| local.iter().any(|v| v.server == s && v.server_item == c && v.own && (v.mounted || cx.d.is_busy(&v.id)));
        let drive = |p: &Place| {
            if open(&p.at.id, &p.id) {
                return Some(InUse { here: true, away: false, well: true });
            }
            let (h, c) = (remote.host(&p.at.id)?, remote.drive(&p.at.id, &p.id)?);
            Some(InUse { here: c.mounted || vaults::server_busy(cx.d, &p.at, c), away: vaults::elsewhere(c), well: h.error.is_empty() && c.item.error.is_empty() })
        };
        let folder = |p: &Place| {
            let h = remote.host(&p.at.id)?;
            let f = h.there.as_ref()?.folders.iter().find(|f| f.id == p.id)?;
            Some(InUse { here: f.open, away: false, well: h.error.is_empty() && f.error.is_empty() })
        };
        for h in &remote.hosts {
            let Host { s, there, error, loading } = h;
            match there {
                Some(there) => {
                    let at = At { id: s.id.clone(), name: s.name.clone() };
                    for c in there.drives.iter().filter(|c| !open(&s.id, &c.item.id)) {
                        if let Some(p) = copies::shown(&twins, CONTAINERS, &s.id, &c.item.id, drive) {
                            out.push(Line::remote(cx, &at, c, p.as_ref()));
                        }
                    }
                    for f in &there.folders {
                        if let Some(p) = copies::shown(&twins, VAULTS, &s.id, &f.id, folder) {
                            out.push(Line::folder(cx, &at, f, p.as_ref()));
                        }
                    }
                }
                None if *loading || error.is_empty() => out.push(look(format!("sl{}", s.id), &s.name, t!("Fetching vaults from the server…"))),
                None => out.push(bad(format!("se{}", s.id), &s.name, t!("Could not get the vaults from this server: {0}", error))),
            }
        }
    }

    // ---- above the lists

    #[allow(clippy::too_many_arguments)]
    fn head(&mut self, ui: &mut Ui, cx: &Cx, data: &Data, tab: Tab, sub: VaultTab, gated: bool, about: &str) {
        let d = cx.d;
        let name = match (tab, sub) {
            (Tab::Vaults, VaultTab::Files) => t!("Files"),
            (Tab::Vaults, VaultTab::Keyfiles) => t!("Keyfiles"),
            (Tab::Vaults, _) => t!("Vaults"),
            (Tab::Codes, _) => t!("Passwords & 2FA"),
            (Tab::Keys, _) => t!("Static keys"),
            (Tab::Ssh, _) => t!("SSH keys"),
            (Tab::Rsa, _) => t!("Keys & certs"),
            (Tab::Passkeys, _) => t!("Passkeys"),
            _ => t!("Home"),
        };
        let add = |ui: &mut Ui, icon: Icon, name: &str| primary(name).icon(icon).show(ui);
        page_head(ui, name, about, |ui| match tab {
            Tab::Home => {
                if add(ui, icon::PLUS, t!("Add")) {
                    d.open(sheets::Add);
                }
            }
            Tab::Vaults => {
                match sub {
                    VaultTab::Keyfiles => {
                        if add(ui, icon::PLUS, t!("Generate")) {
                            need_open(d, |d| d.open(sheets::NewKeyfile::default()));
                        }
                        if button(t!("Import file")).icon(icon::UPLOAD).show(ui) {
                            need_open(d, items::import_keyfile);
                        }
                    }
                    VaultTab::Files => {
                        if add(ui, icon::LOCK, t!("Encrypt files")) {
                            need_open(d, |d| files::sheet(d, Handed::Encrypt, Vec::new()));
                        }
                        if button(t!("Open file")).icon(icon::FOLDER).on(cx.connected).show(ui) {
                            files::pick(d);
                        }
                    }
                    VaultTab::Vaults => {
                        if add(ui, icon::PLUS, t!("New vault")) {
                            need_open(d, |d| d.open(sheets::NewVault::new("")));
                        }
                        if button(t!("Open file")).icon(icon::FOLDER).on(cx.connected && !d.is_busy("open")).show(ui) {
                            vaults::open_file(d);
                        }
                    }
                }
                let mut now = sub;
                if seg_small(ui, &mut now, &[(VaultTab::Vaults, t!("Vaults").into()), (VaultTab::Files, t!("Files").into()), (VaultTab::Keyfiles, t!("Keyfiles").into())]) {
                    d.set(|s| s.vault_tab = now);
                }
            }
            _ if gated => {}
            Tab::Codes if cx.st.password_store => {
                if add(ui, icon::PLUS, t!("Account")) {
                    need_open(d, |d| d.open(sheets::LoginSheet::new()));
                }
                if button(t!("Import")).icon(icon::DOWNLOAD).show(ui) {
                    need_open(d, |d| d.open(sheets::ImportLogins::default()));
                }
                if cx.unlocked && data.accounts.data.as_ref().is_some_and(|l| !l.list.is_empty()) {
                    let tip = t!("Find weak, reused, old and leaked passwords");
                    if button(t!("Check")).icon(icon::SHIELD).tip(tip).show(ui) {
                        d.set(|s| s.screen = "check");
                    }
                }
            }
            Tab::Keys => {
                if add(ui, icon::PLUS, t!("New key")) {
                    need_open(d, |d| d.open(sheets::NewStatic::default()));
                }
            }
            Tab::Ssh => {
                if add(ui, icon::PLUS, t!("New SSH key")) {
                    need_open(d, |d| d.open(sheets::SshNew::default()));
                }
                if cx.unlocked && !cx.st.ssh_key_types.is_empty() && button(t!("Import")).icon(icon::UPLOAD).show(ui) {
                    d.open(sheets::ImportKey::ssh());
                }
                let on = d.app.agent_status().running;
                if button(if on { t!("Agent on") } else { t!("Agent off") }).icon(icon::TERMINAL).show(ui) {
                    d.go("agent");
                }
            }
            Tab::Rsa if cx.st.rsa_keys => {
                if add(ui, icon::PLUS, t!("Generate")) {
                    need_open(d, |d| d.open(sheets::NewKey::default()));
                }
                if button(t!("Import")).icon(icon::UPLOAD).show(ui) {
                    need_open(d, |d| d.open(sheets::ImportKey::default()));
                }
                if cx.st.certificates && button(t!("Check cert")).icon(icon::SHIELD).show(ui) {
                    need_open(d, |d| d.open(sheets::CertCheck::default()));
                }
                if button(t!("Verify message")).icon(icon::CHECK).show(ui) {
                    need_open(d, |d| d.open(sheets::PgpVerify::default()));
                }
            }
            _ => {}
        });
    }

    fn search_field(&mut self, ui: &mut Ui, d: &Desk, tab: Tab, flat: &[&Line], cx: &Cx) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 52.0), Sense::hover());
        let rect = Rect::from_min_max(rect.min + vec2(24.0, 0.0), rect.max - vec2(24.0, 16.0));
        let id = Id::unique(("input", "search"));
        if ui.memory(|m| m.has_focus(id)) {
            let key = |k: Key| ui.input_mut(|i| i.consume_key(Modifiers::NONE, k));
            let last = flat.len().saturating_sub(1);
            if key(Key::ArrowDown) {
                self.at = Some(self.at.map_or(0, |i| (i + 1).min(last)));
                self.moved = true;
            }
            if key(Key::ArrowUp) {
                self.at = Some(self.at.map_or(0, |i| i.saturating_sub(1)));
                self.moved = true;
            }
            if key(Key::Enter) {
                if let Some(l) = self.at.and_then(|i| flat.get(i)) {
                    l.press(cx);
                }
            }
            if key(Key::Escape) {
                if self.query.is_empty() {
                    d.app.hide_window();
                } else {
                    self.query.clear();
                    self.at = None;
                }
            }
        }
        let mut child = ui.new_child(UiBuilder::new().id_salt("search").max_rect(rect).layout(Layout::left_to_right(Align::Center)));
        let hint = if tab == Tab::Home { t!("Search everything") } else { t!("Search, then ↵ to copy or open") };
        let r = input(&mut self.query).id("search").start(icon::SEARCH).hint(hint).show(&mut child);
        if std::mem::take(&mut self.focus) {
            r.request_focus();
        }
        if r.changed() {
            self.at = (!self.query.is_empty()).then_some(0);
            self.groups.more = STEP;
        }
    }

    /// The name above a list, with what is for all of it.
    #[allow(clippy::too_many_arguments)]
    fn section_head(&mut self, ui: &mut Ui, cx: &Cx, tab: Tab, s: &Section, first: bool, shown: usize, groups: Option<&[Bunch]>) {
        let d = cx.d;
        let codes = tab == Tab::Codes;
        let tags = || s.lines.iter().any(|l| matches!(l.what, Thing::Login(a) if !a.folder.is_empty()));
        let tools = groups.is_some() && (s.lines.len() > 10 || tags());
        let open = match s.kind {
            Kind::Vaults => s.lines.iter().filter(|l| matches!(l.what, Thing::Vault(v, _) if v.mounted)).count(),
            Kind::Files => s.lines.iter().filter(|l| matches!(l.what, Thing::Sealed(f) if f.open.is_some())).count(),
            _ => 0,
        };
        let fold = codes && (s.folded.is_some() || !s.lines.is_empty());
        if shown < 2 && !tools && open < 2 && !(codes && (s.kind == Kind::Codes || fold)) {
            return;
        }
        gap(ui, if first { 0.0 } else { 24.0 });
        let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), if fold || open > 1 { 32.0 } else { 18.0 }), if fold { Sense::click() } else { Sense::hover() });
        let mut left = rect.left();
        if fold {
            let turn = u8::from(s.folded.is_none());
            icon::CHEVRON.turned(ui, Rect::from_center_size(pos2(left + 7.0, rect.center().y), Vec2::splat(14.0)), MUTE, turn);
            left += 22.0;
        }
        let name = if shown == 1 && open > 1 { t!("{0} open", open) } else { name_of(s.kind, cx.st.screen).into() };
        let w = words(name).bold().color(INK).one();
        let wide = w.width(ui).ceil();
        w.paint(ui, Rect::from_min_max(pos2(left, rect.top()), pos2(left + wide + 1.0, rect.bottom())));
        if fold {
            let n = s.folded.unwrap_or(s.lines.len()).to_string();
            words(n).size(12.0).color(MUTE).one().paint(ui, Rect::from_min_max(pos2(left + wide + 8.0, rect.top()), rect.max));
        }
        let mut child = ui.new_child(UiBuilder::new().id_salt(("tools", s.kind)).max_rect(rect).layout(Layout::right_to_left(Align::Center)));
        child.spacing_mut().item_spacing.x = 8.0;
        if open > 1 && s.kind == Kind::Vaults && button(t!("Lock all")).icon(icon::LOCK).show(&mut child) {
            vaults::lock_all(d);
        }
        if open > 1 && s.kind == Kind::Files && button(t!("Close all")).icon(icon::LOCK).show(&mut child) {
            files::close_all(d);
        }
        if let Some(groups) = groups.filter(|_| tools) {
            let by = self.groups.by(d);
            if by != By::None {
                let some = !self.groups.open.is_empty();
                if quiet(if some { t!("Collapse all") } else { t!("Expand all") }).show(&mut child) {
                    self.groups.open = if some { HashSet::new() } else { groups.iter().map(|b| b.name.clone()).collect() };
                }
            }
            let mut now = by;
            if seg_small(&mut child, &mut now, &[(By::Site, t!("Site").into()), (By::Tag, t!("Tag").into()), (By::None, t!("None").into())]) {
                self.groups.choose(d, now);
            }
        }
        if fold && r.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !self.unfolded.remove(&s.kind) {
            self.unfolded.insert(s.kind);
        }
        gap(ui, 8.0);
    }

    /// What is shown for a list without anything in it.
    fn nothing(&self, ui: &mut Ui, cx: &Cx, tab: Tab, kind: Kind, alone: bool) {
        let d = cx.d;
        if !self.query.is_empty() {
            if alone {
                nothing_found(ui, &self.query);
            }
            return;
        }
        if tab == Tab::Codes && kind == Kind::Codes {
            card(ui, |ui| {
                hint(if cx.st.screen { t!("A code or password that the espvault shows on its screen, also without this computer.") } else { t!("A code or password the board types for you when you press BOOT.") }).show(ui);
                gap(ui, 4.0);
                if link(ui, t!("Add a code"), 12.0) {
                    need_open(d, |d| d.open(sheets::SlotSheet::new(true)));
                }
            });
            return;
        }
        let (icon, title, text, name) = match kind {
            Kind::Vaults => (icon::DISK, t!("No vaults yet"), t!("An encrypted drive that only opens with your espvault."), t!("New vault")),
            Kind::Accounts => (icon::PASSWORD, t!("No accounts yet"), t!("Add one, or import an export from your password manager."), t!("Add account")),
            Kind::Codes if cx.st.screen => {
                let text = t!("A code or password that the espvault shows on its screen, also without this computer.");
                (icon::CLOCK, t!("No codes yet"), text, t!("Add a code"))
            }
            Kind::Codes => (icon::CLOCK, t!("No BOOT codes yet"), t!("A code or password the board types for you when you press BOOT."), t!("Add a code")),
            Kind::Static => (icon::CODE, t!("No static keys yet"), t!("Keep API keys and tokens on your espvault."), t!("New key")),
            Kind::Ssh => (icon::TERMINAL, t!("No SSH keys yet"), t!("The key is made on the espvault and never leaves it."), t!("New SSH key")),
            Kind::Keys => {
                let text = t!("Import a .pem or other key file, or generate an RSA, Ed25519 or ECDSA key on the espvault.");
                (icon::SHIELD, t!("No keys yet"), text, t!("Generate"))
            }
            Kind::Passkeys => (icon::KEY, t!("No passkeys yet"), t!("Create one on a website and choose security key."), ""),
            Kind::Files => {
                let text = t!("Encrypt a file or folder without a vault. Drop it here, or right-click it on your computer and choose “Encrypt with espcrypt”.");
                (icon::FILE, t!("No encrypted files yet"), text, t!("Encrypt files"))
            }
            Kind::Keyfiles => (icon::FILE, t!("No keyfiles yet"), t!("A small secret file that opens a VeraCrypt vault."), t!("Generate")),
        };
        empty(ui, icon, title, text, |ui| {
            if name.is_empty() || !primary(name).icon(icon::PLUS).show(ui) {
                return;
            }
            need_open(d, |d| match kind {
                Kind::Vaults => d.open(sheets::NewVault::new("")),
                Kind::Accounts => d.open(sheets::LoginSheet::new()),
                Kind::Codes => d.open(sheets::SlotSheet::new(true)),
                Kind::Static => d.open(sheets::NewStatic::default()),
                Kind::Ssh => d.open(sheets::SshNew::default()),
                Kind::Keys => d.open(sheets::NewKey::default()),
                Kind::Files => files::sheet(d, Handed::Encrypt, Vec::new()),
                Kind::Keyfiles => d.open(sheets::NewKeyfile::default()),
                Kind::Passkeys => {}
            });
        });
    }
}

/// When the keyfile of a vault was used last.
fn each_used(data: &Data, fid: &str) -> Option<i64> {
    let l = data.objects.data.as_ref()?;
    l.iter().find(|o| !fid.is_empty() && o.fid == fid).map(|o| o.usage.last_used).filter(|at| *at > 0)
}

fn nothing_found(ui: &mut Ui, query: &str) {
    if query.is_empty() {
        empty(ui, icon::GRID, t!("Nothing here yet"), t!("Add an account, key or vault."), |_| {});
    } else {
        empty(ui, icon::SEARCH, t!("Nothing found"), &t!("Nothing matches “{0}”.", query), |_| {});
    }
}

fn locked_text(tab: Tab, sub: VaultTab) -> &'static str {
    match (tab, sub) {
        (Tab::Vaults, VaultTab::Vaults) => t!("Unlock it to open your vaults and see the ones on your servers."),
        (Tab::Vaults, VaultTab::Keyfiles) => t!("It holds your keyfiles."),
        (Tab::Vaults, VaultTab::Files) => t!("Unlock it to encrypt and open files."),
        (Tab::Codes, _) => t!("It holds your passwords and codes."),
        (Tab::Keys, _) => t!("It holds your static keys."),
        (Tab::Ssh, _) => t!("Unlock it to use your SSH keys."),
        (Tab::Rsa, _) => t!("It holds your keys and certificates."),
        (Tab::Passkeys, _) => t!("Unlock it to manage your passkeys."),
        _ => "",
    }
}

// ---- accounts by site or tag

impl Groups {
    fn by(&self, d: &Desk) -> By {
        self.by.unwrap_or_else(|| match d.pref("accounts").as_str() {
            "tag" => By::Tag,
            "none" => By::None,
            _ => By::Site,
        })
    }

    fn choose(&mut self, d: &Desk, by: By) {
        self.by = Some(by);
        self.more = STEP;
        d.keep("accounts", match by {
            By::Site => "site",
            By::Tag => "tag",
            By::None => "none",
        });
    }

    /// The groups, and how many lines are left out. all: every group is open.
    fn layout<'a, 'b>(&self, lines: &'b [Line<'a>], by: By, all: bool) -> (Vec<Bunch<'a, 'b>>, usize) {
        let key = |a: &Login| match by {
            By::Site => a.urls.first().and_then(|u| icon::host(u)).map(|h| icon::registered(&h)).unwrap_or_default(),
            By::Tag => a.folder.clone(),
            By::None => String::new(),
        };
        let mut found: Vec<(String, Vec<&'b Line<'a>>)> = Vec::new();
        let mut at = std::collections::HashMap::new();
        for l in lines {
            let k = if let Thing::Login(a) = l.what { key(a) } else { String::new() };
            let i = *at.entry(k.clone()).or_insert_with(|| {
                found.push((k, Vec::new()));
                found.len() - 1
            });
            found[i].1.push(l);
        }
        found.sort_by_key(|(k, _)| (k.is_empty(), k.to_lowercase()));
        let (mut room, mut left) = (self.more.max(STEP), 0);
        let out = found.into_iter().map(|(k, mut lines)| {
            let name = match by {
                By::None => String::new(),
                By::Site if k.is_empty() => t!("No website").into(),
                By::Tag if k.is_empty() => t!("No tag").into(),
                _ => k,
            };
            let open = by == By::None || all || self.open.contains(&name);
            if open {
                left += lines.len().saturating_sub(room);
                lines.truncate(room);
                room -= lines.len();
            }
            Bunch { name, lines, open }
        });
        (out.collect(), left)
    }
}

/// The line above the accounts of one site. Gives whether it was pressed.
fn bunch_head(g: &mut Group, b: &Bunch) -> bool {
    g.bar(40.0, |ui, rect| {
        let turn = u8::from(b.open);
        let mid = rect.center().y;
        let mut left = rect.left();
        icon::CHEVRON.turned(ui, Rect::from_center_size(pos2(left + 7.0, mid), Vec2::splat(14.0)), MUTE, turn);
        left += 24.0;
        if let Some(brand) = icon::brand_for(std::slice::from_ref(&b.name), "") {
            icon::brand(ui, brand, Rect::from_center_size(pos2(left + 7.0, mid), Vec2::splat(14.0)));
            left += 24.0;
        }
        title(&b.name).paint(ui, Rect::from_min_max(pos2(left, rect.top()), rect.max - vec2(40.0, 0.0)));
        let n = words(b.lines.len().to_string()).size(12.0).color(MUTE).one();
        let wide = n.width(ui).ceil();
        n.paint(ui, Rect::from_min_max(pos2(rect.right() - wide, rect.top()), rect.max + vec2(1.0, 0.0)));
    })
}

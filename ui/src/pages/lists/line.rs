//! How everything in the lists looks, and what can be done with it.

use super::store::Timed;
use crate::desk::Desk;
use crate::flows::vaults::{self as vaults, At};
use crate::flows::{self, browse, change_url, copies, files, folder_of, items, servers, site_url};
use crate::icon::{self, Icon};
use crate::kit::*;
use crate::live::{self, Meters};
use crate::pane::Handed;
use crate::sheets;
use crate::theme::*;
use anyhow::Result;
use egui::{Color32, Rect, Sense, vec2};
use espcrypt_core::app::{App, SealedFile, SshItem};
use espcrypt_core::board::{DataObject, Key, Status, Usage};
use espcrypt_core::i18n::tr;
use espcrypt_core::passkey::Credential;
use espcrypt_core::passwords::View as Login;
use espcrypt_core::sealed::State as Open;
use espcrypt_core::server::{CONTAINERS, DriveView, VAULTS, VaultInfo, vault_on_card};
use espcrypt_core::slots::Slot;
use espcrypt_core::static_keys::Key as Static;
use espcrypt_core::vault::{Form, View as Vault};
use espcrypt_core::{keys::Alg, t};
use parking_lot::Mutex;
use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What was copied last, to say so for a moment.
#[derive(Clone, Default)]
pub struct Copied(Arc<Mutex<Option<(String, Instant)>>>);

const SHOWN: Duration = Duration::from_millis(1500);

impl Copied {
    fn copy(&self, d: &Desk, id: &str, f: impl FnOnce(&App) -> Result<()> + Send + 'static) {
        let (me, id) = (self.clone(), id.to_string());
        d.flow(move |d| {
            if d.run("", f).is_some() {
                *me.0.lock() = Some((id, Instant::now()));
                d.wake();
            }
        });
    }

    fn is(&self, ui: &egui::Ui, id: &str) -> bool {
        let Some(left) = self.0.lock().as_ref().filter(|(c, _)| c == id).and_then(|(_, at)| SHOWN.checked_sub(at.elapsed())) else { return false };
        ui.ctx().request_repaint_after(left);
        true
    }
}

/// What a line has to know of the rest.
pub struct Cx<'a> {
    pub d: &'a Desk,
    pub st: Status,
    pub connected: bool,
    pub unlocked: bool,
    /// The board is being unlocked now.
    pub unlocking: bool,
    /// How the board is connected.
    pub way: &'static str,
    /// The labels of the boards that are connected, with their id.
    pub boards: Vec<(String, String)>,
    pub copied: Copied,
    /// The Servers page: no need to say where something is.
    pub on_servers: bool,
    /// A row asked for what only the page can do.
    pub asked: Cell<Asked>,
}

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Asked {
    #[default]
    Nothing,
    /// Ask the servers again.
    Servers,
}

impl<'a> Cx<'a> {
    pub fn new(d: &'a Desk, copied: &Copied) -> Cx<'a> {
        d.see(|s| Cx {
            d,
            st: s.status(),
            connected: s.chosen.is_some(),
            unlocked: s.phase() == crate::desk::Phase::Unlocked,
            unlocking: s.is_unlocking(""),
            way: s.board().map_or("USB", |b| b.way()),
            boards: s.boards.iter().map(|b| (b.board.label.clone(), b.board.id.clone())).collect(),
            copied: copied.clone(),
            on_servers: false,
            asked: Cell::default(),
        })
    }

    pub fn board(&self, label: &str) -> Option<&str> {
        self.boards.iter().find(|b| b.0 == label).map(|b| b.1.as_str())
    }

    /// How often and when it was used, when the board counts that.
    fn usage(&self, u: &Usage) -> String {
        if !self.st.usage {
            return String::new();
        }
        if u.uses == 0 {
            return t!("never used").into();
        }
        let mut s = t!("used {0}×", u.uses);
        if u.last_used > 0 {
            s += &format!(" · {}", ago(u.last_used));
        }
        match u.last_via.as_str() {
            "" => s,
            v => s + " " + &t!("over {0}", espcrypt_core::i18n::tr(espcrypt_core::board::way(v))),
        }
    }
}

#[derive(Clone)]
pub enum Thing<'a> {
    /// A vault of this computer, and what its server says when it is on one.
    Vault(&'a Vault, Option<(At, Option<&'a DriveView>)>),
    Remote(At, &'a DriveView),
    Folder(At, &'a VaultInfo),
    /// Something to know about a server.
    Server,
    Login(&'a Login),
    Slot(&'a Slot),
    Static(&'a Static),
    Ssh(&'a SshItem),
    Key(&'a Key, &'a [Key]),
    Passkey(&'a str, &'a Credential),
    Sealed(&'a SealedFile),
    Keyfile(&'a DataObject, Vec<String>),
}

#[derive(Clone)]
pub struct Line<'a> {
    pub id: String,
    pub mark: Mark,
    pub title: String,
    pub sub: String,
    pub tone: Color32,
    pub value: Option<String>,
    pub code: Option<Code>,
    pub button: Option<Do>,
    pub press: bool,
    /// Pressing it copies something, and what is said then.
    pub copies: Option<&'static str>,
    pub busy: bool,
    /// Only something to know; it does not count.
    pub note: bool,
    /// The server and the id there, of what is open and has a speed.
    pub live: Option<(String, String)>,
    /// A vault that has to get another key.
    pub unsafe_key: bool,
    pub what: Thing<'a>,
}

/// A one-time code and how much of its time is left.
#[derive(Clone)]
pub struct Code {
    pub text: String,
    pub left: f32,
}

#[derive(Clone)]
pub struct Do {
    pub name: String,
    pub first: bool,
    pub on: bool,
}

fn button_of(name: impl Into<String>) -> Option<Do> {
    Some(Do { name: name.into(), first: false, on: true })
}

fn secret_copied() -> &'static str {
    t!("Copied, clears in 30 s")
}

fn join<S: AsRef<str>>(parts: impl IntoIterator<Item = S>) -> String {
    let mut out = String::new();
    for p in parts {
        let p = p.as_ref();
        if !p.is_empty() {
            if !out.is_empty() {
                out += " · ";
            }
            out += p;
        }
    }
    out
}

impl<'a> Line<'a> {
    pub fn new(id: String, mark: Mark, title: &str, what: Thing<'a>) -> Line<'a> {
        Line {
            id,
            mark,
            title: title.into(),
            sub: String::new(),
            tone: MUTE,
            value: None,
            code: None,
            button: None,
            press: false,
            copies: None,
            busy: false,
            note: false,
            live: None,
            unsafe_key: false,
            what,
        }
    }

    pub fn note(id: String, icon: Icon, title: &str, sub: String, what: Thing<'a>) -> Line<'a> {
        Line { sub, note: true, ..Line::new(id, Mark::Dim(icon), title, what) }
    }

    pub fn vault(cx: &Cx, v: &'a Vault, at: Option<(At, Option<&'a DriveView>)>, last: Option<i64>) -> Line<'a> {
        let busy = cx.d.is_busy(&v.id);
        let size = |n: i64| format!(" · {}", bytes(n));
        let sub = match &at {
            _ if busy && v.mounted => t!("Locking…").into(),
            _ if busy && cx.way != "USB" => t!("Fetching the keyfile over {0} and opening…", espcrypt_core::i18n::tr(cx.way)),
            _ if busy => t!("Fetching the keyfile and opening…").into(),
            Some((s, c)) => {
                let name = if s.name.is_empty() { t!("the server") } else { &s.name };
                let first = if v.mounted { t!("Live on {0}", name) } else { t!("On a server").into() };
                let (more, _) = copies::about(cx.d, CONTAINERS, &s.id, &v.server_item).unwrap_or_default();
                join([first + &c.map(|c| size(c.item.size)).unwrap_or_default(), more])
            }
            None if !v.exists => t!("File missing").into(),
            None if vault_on_card(&v.path).is_some() => {
                join([if v.mounted { t!("Unlocked") } else { "" }, t!("On an SD card"), if v.has_password { t!("password") } else { "" }])
            }
            None if v.mounted => t!("Unlocked").to_string() + &size(v.size),
            None => {
                let opened = last.filter(|_| cx.st.usage).map(|at| t!("opened {0}", ago(at))).unwrap_or_default();
                join([bytes(v.size).as_str(), if v.has_password { t!("password") } else { "" }, &opened])
            }
        };
        let again = v.exposed && !busy;
        let card = vault_on_card(&v.path).is_some();
        Line {
            sub: match again {
                true if card => join([t!("Not safe: make this vault again"), &sub]),
                true => join([t!("Not safe yet"), &sub]),
                false => sub,
            },
            unsafe_key: again && !card && v.exists | at.is_some() && cx.connected,
            busy,
            tone: if !v.exists || again { WARN } else if v.mounted { ACCENT } else { MUTE },
            button: if v.mounted {
                button_of(t!("Lock"))
            } else {
                Some(Do { name: t!("Unlock").into(), first: true, on: v.exists && cx.connected && !cx.unlocking })
            },
            press: v.mounted || v.exists && cx.connected,
            live: at.as_ref().filter(|_| v.mounted && !busy).map(|(s, _)| (s.id.clone(), v.server_item.clone())),
            ..Line::new(format!("v{}", v.id), if v.mounted { Mark::Icon(icon::UNLOCK) } else { Mark::Dim(icon::DISK) }, &v.name, Thing::Vault(v, at))
        }
    }

    /// all: the places that this line stands for, when it is mirrored.
    pub fn remote(cx: &Cx, s: &At, c: &'a DriveView, all: Option<&copies::Places>) -> Line<'a> {
        let busy = vaults::server_busy(cx.d, s, c);
        let elsewhere = vaults::elsewhere(c);
        let owner = if elsewhere { t!("open on {0}", vaults::owner(c)) } else { String::new() };
        let place = if cx.on_servers { String::new() } else { t!("On {0}", all.map_or(s.name.clone(), |p| p.names())) };
        let state = if c.mounted { t!("Unlocked") } else { "" };
        let again = if c.exposed { t!("Not safe yet") } else { "" };
        let name = if c.mounted { t!("Lock") } else if elsewhere { t!("Take over") } else { t!("Unlock") };
        let (more, wrong) = all.map(|p| p.stand(&s.id, &c.item.id)).or_else(|| copies::about(cx.d, CONTAINERS, &s.id, &c.item.id)).unwrap_or_default();
        Line {
            sub: if busy { t!("Working on the server…").into() } else { join([again.into(), place, state.into(), bytes(c.item.size), owner, tr(&c.item.error).into_owned(), more]) },
            busy,
            tone: if elsewhere || wrong || c.exposed || !c.item.error.is_empty() { WARN } else if c.mounted { ACCENT } else { MUTE },
            button: Some(Do { name: name.into(), first: !elsewhere && !c.mounted, on: c.mounted || cx.connected && !cx.unlocking }),
            press: (c.mounted || cx.connected) && !busy,
            unsafe_key: c.exposed && !busy && cx.connected,
            live: (c.mounted && !busy).then(|| (s.id.clone(), c.item.id.clone())),
            ..Line::new(format!("sv{}{}", s.id, c.item.id), if c.mounted { Mark::Icon(icon::UNLOCK) } else { Mark::Dim(icon::DISK) }, &c.item.name, Thing::Remote(s.clone(), c))
        }
    }

    pub fn folder(cx: &Cx, s: &At, f: &'a VaultInfo, all: Option<&copies::Places>) -> Line<'a> {
        let place = if cx.on_servers { t!("Shared folder vault").into() } else { t!("Shared folder vault on {0}", all.map_or(s.name.clone(), |p| p.names())) };
        let (more, wrong) = all.map(|p| p.stand(&s.id, &f.id)).or_else(|| copies::about(cx.d, VAULTS, &s.id, &f.id)).unwrap_or_default();
        Line {
            sub: if f.error.is_empty() { join([place.as_str(), if f.open { t!("open") } else { "" }, &more]) } else { capital(&tr(&f.error)) },
            tone: if f.error.is_empty() && !wrong { MUTE } else { WARN },
            busy: cx.d.is_busy(&f.id),
            button: button_of(t!("Browse")),
            press: true,
            ..Line::new(format!("sf{}{}", s.id, f.id), Mark::Dim(icon::FOLDER), &f.name, Thing::Folder(s.clone(), f))
        }
    }

    pub fn login(all: &Timed<Login>, a: &'a Login, by_tag: bool) -> Line<'a> {
        let left = if a.has_totp { all.left(a.remaining) } else { 0 };
        let tag = if a.folder.is_empty() || by_tag { String::new() } else { format!("#{}", a.folder) };
        let who = if a.username.is_empty() { &a.email } else { &a.username };
        let time = match a.has_totp {
            true if left > 0 => format!("{left} s"),
            true => t!("Updating…").into(),
            false => String::new(),
        };
        let mut sub = join([tag.as_str(), who, &time]);
        if sub.is_empty() && a.has_password {
            sub = t!("Password").into();
        }
        Line {
            sub,
            press: true,
            copies: Some(secret_copied()),
            code: a.has_totp.then(|| Code { text: a.code.clone(), left: left as f32 / a.period.max(1) as f32 }),
            ..Line::new(format!("a{}", a.id), Mark::Icon(icon::PASSWORD), &a.title, Thing::Login(a))
        }
    }

    pub fn slot(all: &Timed<Slot>, s: &'a Slot) -> Line<'a> {
        let totp = s.kind == "totp";
        let left = if totp { all.left(s.remaining) } else { 0 };
        Line {
            sub: match totp {
                true if left > 0 => format!("{left} s"),
                true => t!("Updating…").into(),
                false => t!("Password · {0} characters", s.length),
            },
            press: true,
            copies: Some(secret_copied()),
            code: totp.then(|| Code { text: s.code.clone(), left: left as f32 / s.period.max(1) as f32 }),
            ..Line::new(format!("s{}", s.id), Mark::Icon(if totp { icon::CLOCK } else { icon::PASSWORD }), &s.label, Thing::Slot(s))
        }
    }

    pub fn fixed(cx: &Cx, k: &'a Static) -> Line<'a> {
        Line {
            sub: join([t!("{0} characters", k.size), cx.usage(&k.usage)]),
            value: Some(k.value.clone()),
            press: true,
            copies: Some(secret_copied()),
            ..Line::new(format!("k{}", k.id), Mark::Icon(icon::CODE), &k.label, Thing::Static(k))
        }
    }

    pub fn ssh(cx: &Cx, k: &'a SshItem) -> Line<'a> {
        let kind = k.key.public.name();
        let rsa = k.key.key.as_ref().map_or(k.key.public.alg() == Alg::Rsa, |k| k.public.alg() == Alg::Rsa);
        Line {
            sub: join([kind.to_string(), if rsa { t!("RSA accelerator").into() } else { String::new() }, k.key.public.fingerprint(), cx.usage(&k.key.usage)]),
            press: true,
            copies: Some(t!("Copied")),
            ..Line::new(format!("h{}{}", k.board.id, k.key.id), Mark::Icon(icon::TERMINAL), &k.key.label, Thing::Ssh(k))
        }
    }

    pub fn key(cx: &Cx, k: &'a Key, all: &'a [Key]) -> Line<'a> {
        let cert = sheets::cert_view(k).map(|c| {
            let mut s = t!("cert {0}", if c.common_name.is_empty() { t!("attached") } else { &c.common_name });
            if c.is_ca {
                s += " (CA)";
            }
            if c.expired {
                s = join([s.as_str(), t!("EXPIRED")]);
            } else if c.days_left < 30 {
                s = join([s, t!("{0} days left", c.days_left)]);
            }
            s
        });
        let how = match (k.private, k.origin == "generated") {
            (true, true) => t!("made on the espvault"),
            (true, false) => t!("private key"),
            _ => t!("public key only"),
        };
        let used = if k.private { cx.usage(&k.usage) } else { String::new() };
        Line {
            sub: join([k.public.name().as_str(), how, &cert.unwrap_or_default(), if k.ssh { "SSH" } else { "" }, &used, &k.public.fingerprint()]),
            press: true,
            copies: Some(t!("Copied")),
            ..Line::new(format!("rsa{}", k.id), Mark::Icon(icon::SHIELD), &k.label, Thing::Key(k, all))
        }
    }

    pub fn passkey(cx: &Cx, at: &'a str, c: &'a Credential) -> Line<'a> {
        let (shown, user) = (c.display_name.as_str(), c.user_name.as_str());
        let who = match (shown, user) {
            ("", "") => t!("account").to_string(),
            ("", u) => u.into(),
            (s, u) if s == u => u.into(),
            (s, "") => format!("{s} ({})", t!("account")),
            (s, u) => format!("{s} ({u})"),
        };
        let protect = match c.protect {
            3 => t!("PIN only"),
            2 => t!("PIN to find"),
            _ => "",
        };
        Line {
            sub: join([who.as_str(), protect, &cx.usage(&Usage { last_via: String::new(), ..c.usage.clone() })]),
            ..Line::new(format!("p{}", c.id), Mark::Icon(icon::KEY), &c.rp_id, Thing::Passkey(at, c))
        }
    }

    pub fn sealed(cx: &Cx, f: &'a SealedFile) -> Line<'a> {
        let busy = cx.d.is_busy(&f.item.path);
        let folder = folder_of(&f.item.path);
        let (sub, tone) = match &f.open {
            Some(o) => {
                let state = match o.state {
                    Open::Saving => t!("Open · saving…"),
                    Open::Saved => t!("Open · changes are saved"),
                    Open::InUse => t!("A program still has it open; close it there"),
                    _ => t!("Open · changes are saved encrypted"),
                };
                let bad = matches!(o.state, Open::Failed | Open::InUse);
                (if o.message.is_empty() { state.into() } else { capital(&tr(&o.message)) }, if bad { WARN } else { ACCENT })
            }
            None if f.missing => (t!("Not found in {0}", folder), WARN),
            None => {
                let other = if f.board.is_empty() || cx.board(&f.board).is_some() { String::new() } else { t!("encrypted with {0}", f.board) };
                (join([bytes(f.item.size as i64), folder.to_string(), other]), MUTE)
            }
        };
        let icon = if f.open.is_some() { icon::UNLOCK } else if f.item.folder { icon::FOLDER } else { icon::FILE };
        let lift = if f.item.folder || cx.d.web { t!("Decrypt") } else { t!("Open") };
        Line {
            sub,
            tone,
            busy,
            button: if f.open.is_some() { button_of(t!("Close")) } else { Some(Do { name: lift.into(), first: true, on: !f.missing && cx.connected }) },
            press: !f.missing && !busy && f.open.is_none() && cx.connected,
            ..Line::new(format!("f{}", f.item.path), if f.open.is_some() { Mark::Icon(icon) } else { Mark::Dim(icon) }, &files::plain(&f.item.name), Thing::Sealed(f))
        }
    }

    /// used: the names of the vaults that it opens.
    pub fn keyfile(cx: &Cx, o: &'a DataObject, machine: Option<&'a str>, mut used: Vec<String>) -> Line<'a> {
        let what = match machine {
            Some(m) => t!("used by virtual machine {0}", m),
            None if used.is_empty() => String::new(),
            None => t!("opens {0}", used.join(", ")),
        };
        used.extend(machine.map(|m| t!("virtual machine {0}", m)));
        Line {
            sub: join([t!("{0} bytes", o.size), what, cx.usage(&o.usage)]),
            button: machine.and_then(|_| button_of(t!("Go to VMs"))),
            ..Line::new(format!("o{}", o.id), Mark::Icon(icon::FILE), &o.label, Thing::Keyfile(o, used))
        }
    }

    // ---- on the screen

    pub fn fits(&self, query: &str) -> bool {
        query.is_empty() || self.title.to_lowercase().contains(query) || self.sub.to_lowercase().contains(query)
    }

    /// Without what nobody else may see.
    pub fn quiet(self) -> Line<'a> {
        Line { value: None, code: None, ..self }
    }

    pub fn show(&self, g: &mut Group, cx: &Cx, m: &mut Meters, chosen: bool, brand: bool) -> egui::Response {
        let copied = self.copies.filter(|_| cx.copied.is(g.ui, &self.id));
        let site = match &self.what {
            Thing::Login(a) if brand => icon::brand_for(&a.urls, &a.title),
            _ => None,
        };
        let mark = match site {
            _ if self.busy => Mark::Busy,
            _ if copied.is_some() => Mark::Done,
            Some(b) => Mark::Brand(b),
            None => self.mark,
        };
        let mut row = Row::new(&self.title).mark(mark).press(self.press).plain().chosen(chosen);
        row = match copied {
            Some(said) => row.sub(said).tone(ACCENT),
            None => row.sub(&self.sub).tone(self.tone),
        };
        let (mut pushed, mut safer) = (false, false);
        let r = g.row(row, |ui| {
            menu(ui, |m| self.menu(m, cx));
            if let Some(b) = &self.button {
                let look = if b.first { Look::Primary } else { Look::Plain };
                let wide = button(&b.name).size(ui).x.max(84.0);
                pushed = button(&b.name).look(look).width(wide).on(b.on && !self.busy).show(ui);
            }
            // It is in the menu too.
            if self.unsafe_key && ui.available_width() > 320.0 {
                safer = button(t!("Make safe")).show(ui);
            }
            if let Some(c) = &self.code {
                let color = if c.left <= 0.0 { FAINT } else if c.left < 0.2 { WARN } else { INK };
                let half = c.text.len() / 2;
                let text = if c.text.len() == 6 { format!("{} {}", &c.text[..half], &c.text[half..]) } else { c.text.clone() };
                secret(text).color(color).one().show(ui);
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            if let Some(v) = &self.value {
                let w = secret(v).one();
                let wide = w.width(ui).ceil().min(ui.available_width() * 0.45);
                let (rect, _) = ui.allocate_exact_size(vec2(wide, 20.0), Sense::hover());
                w.paint(ui, Rect::from_min_size(rect.min, rect.size() + vec2(1.0, 0.0)));
            }
        });
        if let Some((server, id)) = &self.live {
            m.look(cx.d);
            if let Some(now) = m.now.get(&live::key("vault", server, id)) {
                g.under(44.0, |ui| now.show(ui));
            }
        }
        if safer {
            self.make_safe(cx.d);
        } else if pushed {
            self.push(cx);
        } else if r.clicked() {
            self.press(cx);
        }
        if self.copies.is_some() { r.on_hover_text(t!("Click to copy")) } else { r }
    }

    // ---- what it does

    pub fn press(&self, cx: &Cx) {
        let d = cx.d;
        match &self.what {
            _ if !self.press => {}
            Thing::Vault(v, _) if v.mounted => open_folder(d, &v.mount_point),
            Thing::Remote(_, c) if c.mounted => open_folder(d, &c.mount_point),
            Thing::Vault(..) | Thing::Remote(..) | Thing::Folder(..) | Thing::Sealed(_) => self.push(cx),
            Thing::Login(a) => {
                let field = if a.has_password { "password" } else if a.has_totp { "code" } else if a.username.is_empty() { "email" } else { "username" };
                self.copy_account(cx, a.id, field);
            }
            Thing::Slot(s) => {
                let id = s.id;
                cx.copied.copy(d, &self.id, move |a| a.copy_slot(id));
            }
            Thing::Static(k) => {
                let id = k.id;
                cx.copied.copy(d, &self.id, move |a| a.copy_static_key(id));
            }
            Thing::Ssh(k) => self.copy_text(cx, k.line.clone()),
            Thing::Key(k, _) => self.copy_text(cx, k.public.pem()),
            _ => {}
        }
    }

    fn make_safe(&self, d: &Desk) {
        match &self.what {
            Thing::Vault(_, Some((s, Some(c)))) | Thing::Remote(s, c) => d.open(sheets::Safer::on_server(s, c)),
            Thing::Vault(v, _) => d.open(sheets::Safer::new(v)),
            _ => {}
        }
    }

    /// The button at the end.
    fn push(&self, cx: &Cx) {
        let d = cx.d;
        match &self.what {
            Thing::Vault(v, _) if v.mounted => vaults::lock(d, v),
            Thing::Vault(v, _) => vaults::unlock(d, v),
            Thing::Remote(_, c) if c.mounted => vaults::lock_id(d, &c.vault_id, &c.item.name),
            Thing::Remote(s, c) => vaults::open_on_server(d, s, c),
            Thing::Folder(s, f) => show_server(d, &s.id, Some(&f.id)),
            Thing::Sealed(f) if f.open.is_some() => files::close(d, f),
            Thing::Sealed(f) if f.item.folder || d.web => files::sheet(d, Handed::Decrypt, vec![f.item.path.clone()]),
            Thing::Sealed(f) => files::open(d, &f.item.path),
            Thing::Keyfile(..) => d.go("machines"),
            Thing::Server => cx.asked.set(Asked::Servers),
            _ => {}
        }
    }

    fn copy_account(&self, cx: &Cx, id: i64, field: &'static str) {
        cx.copied.copy(cx.d, &self.id, move |a| a.copy_account(id, field));
    }

    fn copy_text(&self, cx: &Cx, text: String) {
        cx.copied.copy(cx.d, &self.id, move |a| a.copy(&text));
    }

    fn menu(&self, m: &mut Menu, cx: &Cx) {
        let d = cx.d;
        if self.unsafe_key && m.item(icon::SHIELD, t!("Make safe")) {
            self.make_safe(d);
        }
        match &self.what {
            Thing::Vault(v, None) => local_menu(m, cx, v),
            Thing::Vault(v, Some((s, c))) => {
                match c {
                    Some(c) => server_menu(m, d, s, c),
                    None if v.mounted => {
                        if m.item(icon::FOLDER, t!("Open folder")) {
                            open_folder(d, &v.mount_point);
                        }
                    }
                    None => {}
                }
                if m.item(icon::SERVER, t!("Show on Servers page")) {
                    show_server(d, &s.id, None);
                }
            }
            Thing::Remote(s, c) => {
                server_menu(m, d, s, c);
                if !cx.on_servers && m.item(icon::SERVER, t!("Show on Servers page")) {
                    show_server(d, &s.id, None);
                }
            }
            Thing::Folder(s, f) => {
                if !cx.on_servers && m.item(icon::SERVER, t!("Show on Servers page")) {
                    show_server(d, &s.id, None);
                }
                if f.open && m.item(icon::LOCK, t!("Close")) {
                    servers::close_folder(d, s, f);
                }
                if m.item(icon::EDIT, t!("Rename")) {
                    servers::rename_folder(d, s, f);
                }
                if m.item(icon::KEY, t!("Show key for gocryptfs")) {
                    servers::show_key(d, s, f);
                }
                if f.error.is_empty() {
                    copies::menu(m, d, &servers::copied(s, f));
                }
                if m.danger(icon::TRASH, t!("Delete")) {
                    servers::delete_folder(d, s, f);
                }
            }
            Thing::Server => {
                if m.item(icon::SERVER, t!("Show on Servers page")) {
                    d.go("servers");
                }
            }
            Thing::Login(a) => self.login_menu(m, cx, a),
            Thing::Slot(s) => {
                if m.item(icon::COPY, t!("Copy")) {
                    self.press(cx);
                }
                if m.item(icon::EDIT, t!("Edit")) {
                    d.open(sheets::SlotSheet::edit(s));
                }
                if m.danger(icon::TRASH, t!("Delete")) {
                    items::remove_slot(d, s);
                }
            }
            Thing::Static(k) => {
                if m.item(icon::COPY, t!("Copy")) {
                    self.press(cx);
                }
                if m.item(icon::EDIT, t!("Rename")) {
                    items::rename_object(d, k.id, &k.label, t!("Rename key"));
                }
                if m.danger(icon::TRASH, t!("Delete")) {
                    items::remove_static(d, k.id, &k.label);
                }
            }
            Thing::Ssh(k) => self.ssh_menu(m, cx, k),
            Thing::Key(k, all) => self.key_menu(m, cx, k, all),
            Thing::Passkey(at, c) => {
                let site = c.rp_id.rsplit_once('.').is_some_and(|(_, end)| end.len() > 1 && end.chars().all(|c| c.is_ascii_alphabetic()));
                if site && m.item(icon::EXTERNAL, t!("Open site")) {
                    browse(d, &format!("https://{}", c.rp_id));
                }
                if m.item(icon::COPY, t!("Copy site name")) {
                    flows::copy(d, c.rp_id.clone());
                }
                if cx.st.passkey_rename && m.item(icon::EDIT, t!("Rename")) {
                    items::rename_passkey(d, at, c);
                }
                if m.danger(icon::TRASH, t!("Delete")) {
                    items::remove_passkey(d, at, c);
                }
            }
            Thing::Sealed(f) => {
                let path = f.item.path.clone();
                if !f.missing {
                    if !f.item.folder && !d.web && m.item(icon::UNLOCK, t!("Decrypt")) {
                        files::sheet(d, Handed::Decrypt, vec![path.clone()]);
                    }
                    if !d.web && m.item(icon::FOLDER, t!("Show in folder")) {
                        let path = path.clone();
                        d.flow(move |d| d.app.reveal(&path));
                    }
                }
                if m.item(icon::X, t!("Remove from list")) {
                    d.flow(move |d| d.app.forget_sealed(&path));
                }
                if !f.missing && m.danger(icon::TRASH, t!("Delete")) {
                    files::delete(d, f);
                }
            }
            Thing::Keyfile(o, used) => {
                if m.item(icon::EDIT, t!("Rename")) {
                    items::rename_object(d, o.id, &o.label, t!("Rename keyfile"));
                }
                if m.item(icon::DOWNLOAD, t!("Export")) {
                    items::export_keyfile(d, o);
                }
                if m.danger(icon::TRASH, t!("Delete")) {
                    items::remove_keyfile(d, o, used.clone());
                }
            }
        }
    }

    fn login_menu(&self, m: &mut Menu, cx: &Cx, a: &Login) {
        let d = cx.d;
        let fields = [
            (a.has_password, t!("Copy password"), "password"),
            (!a.username.is_empty(), t!("Copy username"), "username"),
            (!a.email.is_empty(), t!("Copy email"), "email"),
            (a.has_totp, t!("Copy code"), "code"),
        ];
        for (_, name, field) in fields.into_iter().filter(|f| f.0) {
            if m.item(icon::COPY, name) {
                self.copy_account(cx, a.id, field);
            }
        }
        let site = a.urls.first().map(|u| site_url(u)).filter(|u| !u.is_empty());
        if let Some(url) = site {
            if m.item(icon::EXTERNAL, t!("Open site")) {
                browse(d, &url);
            }
        }
        if let Some(url) = change_url(a.id, &a.urls).filter(|_| a.has_password) {
            if m.item(icon::REFRESH, t!("Change password on the site…")) {
                browse(d, &url);
            }
        }
        if m.item(icon::EDIT, t!("Edit")) {
            d.open(sheets::LoginSheet::edit(a.id, &a.title));
        }
        if m.danger(icon::TRASH, t!("Delete")) {
            items::remove_account(d, a);
        }
    }

    fn ssh_menu(&self, m: &mut Menu, cx: &Cx, k: &SshItem) {
        let (d, id, label) = (cx.d, k.key.id, &k.key.label);
        if m.item(icon::COPY, t!("Copy public key")) {
            self.press(cx);
        }
        if m.item(icon::DOWNLOAD, t!("Export public key (.pub)")) {
            d.flow(move |d| {
                d.run_say("", t!("Exported"), |a| a.export_ssh_public(id));
            });
        }
        if m.item(icon::TERMINAL, t!("Add to a server…")) {
            sheets::need_open(d, |d| d.open(sheets::AddToServer::new(label, &k.line, None)));
        }
        if !cx.unlocked {
            return;
        }
        if m.item(icon::EDIT, t!("Sign Git commits with this key…")) {
            d.open(sheets::GitSign::new(k));
        }
        if m.item(icon::SHIELD, t!("Sign an SSH certificate (CA)…")) {
            d.open(sheets::SshCert::new(k));
        }
        let ours = k.key.key.is_some();
        if ours && cx.st.rsa_export && m.danger(icon::DOWNLOAD, t!("Export private key (OpenSSH)…")) {
            items::export_private(d, id, label, true);
        }
        if m.item(icon::EDIT, t!("Rename")) {
            items::rename_ssh(d, k);
        }
        if ours && m.item(icon::X, t!("Stop using for SSH")) {
            items::use_for_ssh(d, id, label, false);
        }
        if m.danger(icon::TRASH, t!("Delete")) {
            items::remove_ssh(d, k);
        }
    }

    fn key_menu(&self, m: &mut Menu, cx: &Cx, k: &Key, all: &[Key]) {
        use crate::sheets::Make;
        let (d, st, id) = (cx.d, &cx.st, k.id);
        let cert = sheets::cert_view(k);
        let line = k.public.openssh("");
        let export = |said: &'static str, f: fn(&App, i64) -> Result<()>| {
            d.flow(move |d| {
                d.run_say("", said, |a| f(a, id));
            });
        };
        if m.item(icon::COPY, t!("Copy public key (PEM)")) {
            self.press(cx);
        }
        if m.item(icon::COPY, t!("Copy public key (OpenSSH)")) {
            self.copy_text(cx, line.clone());
        }
        if !line.is_empty() && m.item(icon::TERMINAL, t!("Add to a server…")) {
            let first = (k.private && !k.ssh && !st.ssh_key_types.is_empty()).then_some(id);
            d.open(sheets::AddToServer::new(&k.label, &line, first));
        }
        if m.item(icon::DOWNLOAD, t!("Export public key (.pem)")) {
            export(t!("Exported"), |a, id| a.export_public(id, false).map(drop));
        }
        if m.item(icon::DOWNLOAD, t!("Export public key (.pub)")) {
            export(t!("Exported"), |a, id| a.export_public(id, true).map(drop));
        }
        if k.private {
            if m.item(icon::EDIT, t!("Sign a file…")) {
                export(t!("Signed; the signature is saved as .sig"), |a, id| a.sign_file(id).map(drop));
            }
            if k.public.alg() != Alg::Ed25519 {
                if m.item(icon::EDIT, t!("Sign a PGP message…")) {
                    d.open(sheets::PgpSign::new(id, &k.label));
                }
                if m.item(icon::COPY, t!("Copy PGP public key")) {
                    cx.copied.copy(d, &self.id, move |a| {
                        let text = a.pgp_key(id)?.armored;
                        a.copy(&text)
                    });
                }
                if m.item(icon::DOWNLOAD, t!("Export PGP public key (.asc)")) {
                    export(t!("Exported"), |a, id| a.export_pgp_key(id).map(drop));
                }
            }
        }
        if m.item(icon::CHECK, t!("Verify a file…")) {
            d.flow(move |d| {
                if let Some(said) = d.run("", |a| a.verify_file(id)) {
                    d.toast(&said);
                }
            });
        }
        if st.certificates {
            let is_ca = cert.as_ref().is_some_and(|c| c.is_ca);
            let has = cert.is_some();
            if let Some(c) = cert {
                if m.item(icon::SHIELD, t!("View certificate")) {
                    d.open(sheets::CertView::new(k, c));
                }
            }
            if has && k.private {
                if st.rsa_export && m.danger(icon::DOWNLOAD, t!("Export key + certificate (.p12)…")) {
                    d.open(sheets::P12::new(k));
                }
                if is_ca && m.item(icon::EDIT, t!("Sign a certificate request (CSR)…")) {
                    d.open(sheets::CertNew::new(k, Make::SignRequest, all));
                }
            }
            if k.private {
                for (make, name) in [
                    (Make::Request, t!("Make certificate request (CSR)…")),
                    (Make::SelfSigned, t!("Make self-signed certificate…")),
                    (Make::Ca, t!("Make CA certificate…")),
                ] {
                    if m.item(icon::PLUS, name) {
                        d.open(sheets::CertNew::new(k, make, all));
                    }
                }
            }
            let ca = |o: &Key| o.id != id && o.private && sheets::cert_view(o).is_some_and(|c| c.is_ca);
            if all.iter().any(ca) && m.item(icon::PLUS, t!("Get certificate from a CA here…")) {
                d.open(sheets::CertNew::new(k, Make::Issue, all));
            }
            if m.item(icon::UPLOAD, if has { t!("Replace certificate…") } else { t!("Import certificate…") }) {
                d.open(sheets::CertImport::new(k));
            }
            if has && m.danger(icon::TRASH, t!("Remove certificate")) {
                items::remove_certificate(d, k);
            }
        }
        if k.private && st.rsa_export {
            for (ssh, name) in [(false, t!("Export private key (.pem)…")), (true, t!("Export private key (OpenSSH)…"))] {
                if m.danger(icon::DOWNLOAD, name) {
                    items::export_private(d, id, &k.label, ssh);
                }
            }
        }
        if k.private && !st.ssh_key_types.is_empty() {
            let (icon, name) = if k.ssh { (icon::X, t!("Stop using for SSH")) } else { (icon::TERMINAL, t!("Use for SSH")) };
            if m.item(icon, name) {
                items::use_for_ssh(d, id, &k.label, !k.ssh);
            }
        }
        if m.item(icon::EDIT, t!("Rename")) {
            items::rename_key(d, k);
        }
        if m.danger(icon::TRASH, t!("Delete")) {
            items::remove_key(d, k);
        }
    }
}

fn open_folder(d: &Desk, at: &str) {
    let at = at.to_string();
    d.flow(move |d| d.app.open_path(&at));
}

/// The Servers page at this server, and at one of its vaults.
pub fn show_server(d: &Desk, server: &str, folder: Option<&str>) {
    d.go("servers");
    let at = (server.to_string(), folder.unwrap_or_default().to_string());
    d.set(|s| s.show_server = Some(at));
}

fn local_menu(m: &mut Menu, cx: &Cx, v: &Vault) {
    let d = cx.d;
    // Of one on an SD card the file stays as it is.
    let file = v.exists && vault_on_card(&v.path).is_none();
    if v.mounted && m.item(icon::FOLDER, t!("Open folder")) {
        open_folder(d, &v.mount_point);
    }
    if file && m.item(icon::FILE, t!("Show file")) {
        let id = v.id.clone();
        d.flow(move |d| {
            d.run("", |a| a.reveal_vault(&id));
        });
    }
    if m.item(icon::EDIT, t!("Rename")) {
        vaults::rename(d, v);
    }
    if file {
        if m.item(icon::PASSWORD, if v.has_password { t!("Change password") } else { t!("Add password") }) {
            vaults::change_password(d, v);
        }
        if m.item(icon::KEY, t!("New keyfile")) {
            d.open(sheets::Rekey::new(v));
        }
        if m.item(icon::DISK, t!("Expand vault")) {
            d.open(sheets::Expand::new(v));
        }
        if v.is_old() && m.item(icon::DISK, t!("Transfer to the new version…")) {
            d.open(sheets::Transfer::new(v));
        }
        if v.form != Form::File && m.item(icon::DISK, t!("Make it one file…")) {
            d.open(sheets::Transfer::to_file(v));
        }
        if cx.unlocked && m.item(icon::UPLOAD, t!("Put on a server")) {
            vaults::put_on_server(d, v);
        }
    }
    if !v.mounted && m.item(icon::X, t!("Remove from list")) {
        vaults::forget(d, v);
    }
    if v.exists && m.danger(icon::TRASH, t!("Delete")) {
        vaults::delete(d, v);
    }
}

pub fn server_menu(m: &mut Menu, d: &Desk, s: &At, c: &DriveView) {
    if c.mounted && m.item(icon::FOLDER, t!("Open folder")) {
        open_folder(d, &c.mount_point);
    }
    if m.item(icon::EDIT, t!("Rename")) {
        vaults::rename_on_server(d, s, c);
    }
    if m.item(icon::PASSWORD, if c.has_password { t!("Change password") } else { t!("Add password") }) {
        vaults::password_on_server(d, s, c);
    }
    if m.item(icon::KEY, t!("New keyfile")) {
        d.open(sheets::Rekey::on_server(s, c));
    }
    if m.item(icon::DOWNLOAD, t!("Bring to this computer")) {
        vaults::bring_here(d, s, c);
    }
    if c.item.error.is_empty() {
        copies::menu(m, d, &vaults::copied(s, c));
    }
    if m.danger(icon::TRASH, t!("Delete")) {
        vaults::delete_on_server(d, s, c);
    }
}

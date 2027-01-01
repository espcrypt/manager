//! The full page, in a tab of the browser.

use super::kit::{avatar, button, code, empty, gate, icon, icon_button, load_brands, new_version, over, restart, search, waits};
use super::parts::{Does, closed, detail, generator, key_found, key_row};
use super::{Desk, ask, forms, prefs, tell};
use crate::api;
use crate::site::host_of;
use crate::state::View;
use espcrypt_shared::passwords::{Account, first};
use leptos::html;
use leptos::prelude::*;
use serde_json::json;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

#[derive(Clone, Copy, PartialEq)]
pub enum Part {
    Logins,
    Codes,
    Passkeys,
    Generator,
    Settings,
}

const PARTS: [(Part, &str, &str); 5] = [
    (Part::Logins, "Logins", "key"),
    (Part::Codes, "Codes", "clock"),
    (Part::Passkeys, "Passkeys", "shield"),
    (Part::Generator, "Generator", "dice"),
    (Part::Settings, "Settings", "cog"),
];

/// The orders of the list: what is kept, and what it is called.
const ORDERS: [(&str, &str); 3] = [("name", "By name"), ("used", "Last used first"), ("changed", "Last changed first")];

#[derive(Clone, Copy)]
struct Full {
    desk: Desk,
    part: RwSignal<Part>,
    selected: RwSignal<i64>,
    /// The account in the form.
    form: RwSignal<Option<Account>>,
    /// What is in the form was saved; only the list still has to be read.
    kept: RwSignal<bool>,
    search: NodeRef<html::Input>,
    order: RwSignal<String>,
    /// Only the accounts with this tag. Empty: all of them.
    tag: RwSignal<String>,
    /// When each account was last used in this browser.
    used: RwSignal<HashMap<String, f64>>,
}

pub fn start() {
    spawn_local(async {
        let desk = Desk::new();
        let settings = location().hash().is_ok_and(|h| h == "#settings");
        let p = Full {
            desk,
            part: RwSignal::new(if settings { Part::Settings } else { Part::Logins }),
            selected: RwSignal::new(0),
            form: RwSignal::new(None),
            kept: RwSignal::new(false),
            search: NodeRef::new(),
            order: RwSignal::new(api::text(&api::kept("local", "order").await).into()),
            tag: RwSignal::default(),
            used: RwSignal::default(),
        };
        load_brands().await;
        leptos::mount::mount_to_body(move || p.view());
        p.keys();
        p.read_used();
        if let Err(e) = desk.look().await {
            desk.broken.set(api::says(&e));
        }
        desk.watch();
    });
}

impl Full {
    /// Something that was typed is not thrown away by a click next to it.
    fn leave(self, f: impl FnOnce() + 'static) {
        let desk = self.desk;
        spawn_local(async move {
            if desk.editing.get_untracked() {
                if !self.kept.get_untracked() && !desk.confirmed("Leave without saving?", "What you changed in this account is lost.", "Leave").await {
                    return;
                }
                self.close_form();
            }
            f();
        });
    }

    fn close_form(self) {
        self.desk.editing.set(false);
        self.kept.set(false);
        self.form.set(None);
        // It was kept for the form alone.
        if !self.desk.open() {
            self.desk.empty();
        }
    }

    fn go(self, part: Part) {
        self.leave(move || {
            self.desk.query.set(String::new());
            let _ = location().set_hash(if part == Part::Settings { "settings" } else { "" });
            self.part.set(part);
        });
    }

    fn view(self) -> impl IntoView {
        let desk = self.desk;
        let open = Memo::new(move |_| desk.open());
        let board = Memo::new(move |_| desk.state.with(|s| s.as_ref().map(|s| (s.board.clone(), s.open()))));
        Effect::new(move |old: Option<Option<(String, bool)>>| {
            let now = board.get();
            if old.is_some_and(|o| o != now) && !desk.editing.get_untracked() {
                self.selected.set(0);
            }
            now
        });
        let count = move |part: Part| {
            let n = match part {
                Part::Logins => desk.accounts.with(Vec::len),
                Part::Codes => desk.accounts.with(|a| a.iter().filter(|a| a.has_totp).count()),
                Part::Passkeys => desk.keys.with(|k| k.as_ref().map_or(0, Vec::len)),
                _ => 0,
            };
            (n > 0).then_some(n)
        };
        let nav = move |(part, text, ico): (Part, &'static str, &'static str)| view! {
            <button type="button" class="nav" title=text aria-current=move || (self.part.get() == part).then_some("page") on:click=move |_| self.go(part)>
                {icon(ico, 16)}{text}<span class="count">{move || count(part)}</span>
            </button>
        };
        let says = move || desk.state.with(|s| match s.as_ref().map_or("", |s| s.state.as_str()) {
            "unlocked" => "Unlocked",
            "locked" => "Locked",
            "approval" => "Not allowed yet",
            "setup" => "Not set up",
            "" => "Connecting…",
            _ => "Not connected",
        });
        let how = move || desk.state.with(|s| s.as_ref().map(|s| {
            let app = if s.mode == "manager" { "espcrypt app" } else { "Without the app" };
            if s.via.is_empty() { app.to_string() } else { format!("{app} · {}", s.via) }
        }));
        let lock = move || desk.act(async move {
            tell("lock", json!([])).await?;
            desk.look().await
        });
        let title = move || PARTS.iter().find(|p| p.0 == self.part.get()).map_or("", |p| p.1);
        let searched = move || open.get() && matches!(self.part.get(), Part::Logins | Part::Codes | Part::Passkeys);
        let add = move || self.leave(move || {
            self.part.set(Part::Logins);
            self.selected.set(0);
            self.edit(None);
        });
        view! {
            <div id="root">
                <nav class="rail">
                    <div class="brand"><img src="icons/128.png" alt="" />"espcrypt"</div>
                    {PARTS[..4].iter().map(|p| nav(*p)).collect_view()}
                    <div class="grow"></div>
                    {nav(PARTS[4])}
                    <div class="status">
                        <span class=move || format!("dot {}", desk.state.with(|s| s.as_ref().map(|s| s.state.clone()).unwrap_or_default()))></span>
                        <div class="grow"><span class="title">{says}</span><span class="sub">{how}</span></div>
                        <Show when=move || open.get()>{icon_button("lock", "Lock", "", lock)}</Show>
                    </div>
                </nav>
                <div class="main">
                    <header class="bar">
                        <h1>{title}</h1>
                        <div class="search" style="display:contents" hidden=move || !searched()>{search(desk, self.search, || {})}</div>
                        <Show when=searched>{icon_button("plus", "New account", "boxed main", add)}</Show>
                    </header>
                    {new_version(desk, move || self.leave(move || desk.act(restart())))}
                    {move || self.body(self.part.get())}
                </div>
            </div>
            {over(desk)}
        }
    }

    fn body(self, part: Part) -> AnyView {
        let desk = self.desk;
        if part == Part::Settings {
            return view! { <div class="body"><div class="pane">{prefs::view(desk)}</div></div> }.into_any();
        }
        // A form stays, also when the espvault was locked: saving asks for it.
        let there = Memo::new(move |_| desk.open() || desk.editing.get());
        (move || {
            if !there.get() {
                return view! { <div class="body"><div class="pane">{move || self.shut()}</div></div> }.into_any();
            }
            match part {
                Part::Logins => self.logins(),
                Part::Codes => view! { <div class="body"><div class="pane">{move || self.codes()}</div></div> }.into_any(),
                Part::Passkeys => view! { <div class="body"><div class="pane">{move || self.passkeys()}</div></div> }.into_any(),
                _ => view! { <div class="body"><div class="pane">{generator(desk)}</div></div> }.into_any(),
            }
        }).into_any()
    }

    fn shut(self) -> AnyView {
        let desk = self.desk;
        let broken = desk.broken.get();
        if !broken.is_empty() {
            return gate("alert", "Something went wrong", broken, button("Try again", "primary", "", || drop(location().reload())));
        }
        match desk.state.get() {
            None => gate("usb", "Connecting…", "The espcrypt app is started when it does not run yet.", waits("")),
            Some(st) => closed(desk, st, move || self.go(Part::Settings), 0, || {}),
        }
    }

    fn query(self) -> String {
        self.desk.query.with(|q| q.trim().to_lowercase())
    }

    fn nothing(self) -> AnyView {
        empty("search", "Nothing found", format!("There is nothing with “{}”.", self.desk.query.with(|q| q.trim().to_string())), ())
    }

    fn codes(self) -> AnyView {
        let (desk, q) = (self.desk, self.query());
        let list: Vec<View> = desk.accounts.with(|l| l.iter().filter(|a| a.has_totp && a.found(&q)).cloned().collect());
        if list.is_empty() {
            return if q.is_empty() { empty("clock", "No codes yet", "Add the one-time code secret of a site to its account.", ()) } else { self.nothing() };
        }
        let card = |a: View| {
            let id = a.id;
            view! {
                <button type="button" class="card" title="Copy code" on:click=move |_| desk.copy("Code", id, "code")>
                    <span>{avatar(&a.urls, &a.title, false, "")}<span class="grow"><span class="title">{a.title.clone()}</span><span class="sub">{a.who().to_string()}</span></span></span>
                    {code(desk, id)}
                </button>
            }
        };
        view! { <div class="cards wide">{list.into_iter().map(card).collect_view()}</div> }.into_any()
    }

    fn passkeys(self) -> AnyView {
        let q = self.query();
        self.desk.keys.with(|keys| {
            let Some(keys) = keys else { return waits("Reading the passkeys") };
            let rows: Vec<_> = keys.iter().filter(|c| key_found(c, &q)).map(|c| key_row(c, "")).collect();
            if !rows.is_empty() {
                return view! { <div class="group">{rows}</div> }.into_any();
            }
            if q.is_empty() { empty("shield", "No passkeys yet", "Make one on a website: espcrypt asks whether to keep it.", ()) } else { self.nothing() }
        })
    }

    // ---- the logins, with the chosen one next to them

    fn read_used(self) {
        spawn_local(async move {
            if let Ok(u) = ask("used", json!([])).await {
                self.used.set(u);
            }
        });
    }

    /// The accounts of the list, in the order that was chosen.
    fn listed(self, tag: &str, q: &str) -> Vec<View> {
        let mut all: Vec<View> = self.desk.accounts.with(|l| l.iter().filter(|a| (tag.is_empty() || a.folder == tag) && a.found(q)).cloned().collect());
        // They come by name already, and that stays for what is the same.
        match self.order.get().as_str() {
            "used" => self.used.with(|u| {
                let when = |a: &View| u.get(&a.id.to_string()).copied().unwrap_or(0.0);
                all.sort_by(|x, y| when(y).total_cmp(&when(x)));
            }),
            "changed" => all.sort_by_key(|a| std::cmp::Reverse(a.updated)),
            _ => {}
        }
        all
    }

    /// Above the list: its order, and the tag to show.
    fn tools(self, tag: Memo<String>) -> impl IntoView {
        let desk = self.desk;
        let tags = Memo::new(move |_| {
            desk.accounts.track();
            desk.tags()
        });
        let pick = move |e| {
            let to = event_target_value(&e);
            self.order.set(to.clone());
            if to == "used" {
                self.read_used();
            }
            spawn_local(async move { drop(api::keep("local", "order", to.into()).await) });
        };
        let option = move |t: String| {
            let (v, name) = (t.clone(), t.clone());
            view! { <option value=t selected=move || tag.get() == v>{name}</option> }
        };
        let orders = ORDERS.map(|(v, t)| view! { <option value=v selected=move || self.order.get() == v>{t}</option> }).collect_view();
        view! {
            <div class="tools">
                <Show when=move || tags.with(|t| !t.is_empty())>
                    <select class="input" aria-label="Tag" on:change=move |e| self.tag.set(event_target_value(&e))>
                        <option value="" selected=move || tag.with(String::is_empty)>"All tags"</option>
                        {move || tags.get().into_iter().map(option).collect_view()}
                    </select>
                </Show>
                <select class="input" aria-label="Order" on:change=pick>{orders}</select>
            </div>
        }
    }

    fn logins(self) -> AnyView {
        let desk = self.desk;
        // The last account with a tag can be gone; then it is all of them again.
        let tag = Memo::new(move |_| self.tag.get());
        Effect::new(move |_| {
            let there = desk.accounts.with(|l| l.is_empty() || self.tag.with(|t| t.is_empty() || l.iter().any(|a| a.folder == *t)));
            if !there {
                self.tag.set(String::new());
            }
        });
        let row = move |a: &View| {
            let id = a.id;
            let host = a.urls.first().map(|u| host_of(u)).unwrap_or_default();
            let (who, user, has_password, has_code) = (!a.who().is_empty(), if a.username.is_empty() { "Email" } else { "Username" }, a.has_password, a.has_totp);
            view! {
                <div class="item" class:on=move || self.selected.get() == id data-id=id>
                    <button type="button" class="open" on:click=move |_| self.leave(move || self.selected.set(id))>
                        {avatar(&a.urls, &a.title, false, "")}
                        <span class="grow"><span class="title">{a.title.clone()}</span><span class="sub">{first(a.who(), &host).to_string()}</span></span>
                        {has_code.then(|| view! { <span class="pill">"2FA"</span> })}
                    </button>
                    {who.then(|| icon_button("user", "Copy username", "on-hover", move || desk.copy(user, id, "username")))}
                    {has_password.then(|| icon_button("copy", "Copy password", "on-hover", move || desk.copy("Password", id, "password")))}
                    {has_code.then(|| icon_button("clock", "Copy code", "on-hover", move || desk.copy("Code", id, "code")))}
                </div>
            }
        };
        let list = move || {
            let q = self.query();
            let tag = tag.get();
            let rows: Vec<_> = self.listed(&tag, &q).iter().map(row).collect();
            // A passkey has no tag.
            let own: Vec<_> = desk.keys.with(|k| k.iter().flatten().filter(|c| tag.is_empty() && key_found(c, &q)).map(|c| key_row(c, "")).collect());
            if rows.is_empty() && own.is_empty() {
                return if q.is_empty() { empty("key", "No accounts yet", "Add one here, or import your passwords in the espcrypt app.", ()) } else { self.nothing() };
            }
            let n = own.len();
            view! {
                {(!rows.is_empty()).then(|| view! { <div class="group">{rows}</div> })}
                {(n > 0).then(|| view! { <div class="head">"Passkeys"<span>{n}</span></div><div class="group">{own}</div> })}
            }.into_any()
        };
        // Only drawn again when this account itself changed.
        let chosen = Memo::new(move |_| {
            let id = self.selected.get();
            desk.accounts.with(|l| l.iter().find(|a| a.id == id).cloned())
        });
        let some = Memo::new(move |_| desk.accounts.with(|a| !a.is_empty()));
        let pane = NodeRef::<html::Div>::new();
        Effect::new(move |_| {
            self.selected.track();
            if let Some(p) = pane.get() {
                p.set_scroll_top(0);
            }
        });
        let back = |text: &'static str, f: Rc<dyn Fn()>| view! { <div class="backbar">{icon_button("back", "Back", "", move || f())}{text}</div> };
        let show = move || {
            if let Some(a) = self.form.get() {
                let title = if a.id == 0 { "New account" } else { "Edit account" };
                let head = if a.id == 0 { "New account".into() } else { format!("Edit {}", a.title) };
                let mark = avatar(&a.urls, first(&a.title, "+"), true, if a.id == 0 { "plus" } else { "" });
                return view! {
                    {back(title, Rc::new(move || self.close_form()))}
                    <div>
                        <div class="dhead" style="margin-bottom:18px">{mark}<h2>{head}</h2></div>
                        {forms::account(desk, a, move |id| self.saved(id))}
                    </div>
                }.into_any();
            }
            let Some(a) = chosen.get() else {
                return if some.get() { empty("key", "Choose an account", "Its password, codes and notes are shown here.", ()) } else { ().into_any() };
            };
            let id = a.id;
            let does = Does {
                edit: Rc::new(move || self.edit(Some(id))),
                fill: None,
                changed: Rc::new(move || desk.act(async move { desk.read().await })),
            };
            view! { {back("Account", Rc::new(move || self.selected.set(0)))}{detail(desk, a, does)} }.into_any()
        };
        let wide = move || self.form.with(Option::is_some) || chosen.with(Option::is_some);
        view! {
            <div class="body" class:open=wide>
                <div class="col"><Show when=move || some.get()>{self.tools(tag)}</Show>{list}</div>
                <div class="pane" node_ref=pane>{show}</div>
            </div>
        }.into_any()
    }

    fn edit(self, id: Option<i64>) {
        let desk = self.desk;
        desk.act(async move {
            let a = match id {
                Some(id) => ask("reveal", json!([id])).await?,
                None => Account { folder: self.tag.get_untracked(), ..Default::default() },
            };
            desk.editing.set(true);
            self.form.set(Some(a));
            Ok(())
        });
    }

    /// The form is done. 0: nothing was saved.
    fn saved(self, id: i64) {
        let desk = self.desk;
        if id == 0 {
            return self.close_form();
        }
        desk.act(async move {
            desk.forget_codes();
            self.kept.set(true);
            // It can have been unlocked for this.
            let looked = desk.look().await;
            // Somebody went on to something else meanwhile.
            if !self.kept.get_untracked() {
                return looked;
            }
            self.kept.set(false);
            looked?;
            desk.query.set(String::new());
            if desk.account(id).is_some_and(|a| a.folder != self.tag.get_untracked()) {
                self.tag.set(String::new());
            }
            self.selected.set(id);
            self.close_form();
            request_animation_frame(|| {
                if let Ok(Some(e)) = document().query_selector(".item.on") {
                    let how = web_sys::ScrollIntoViewOptions::new();
                    how.set_block(web_sys::ScrollLogicalPosition::Nearest);
                    e.scroll_into_view_with_scroll_into_view_options(&how);
                }
            });
            Ok(())
        });
    }

    // ---- the keyboard

    fn keys(self) {
        let desk = self.desk;
        let leaving = window_event_listener(leptos::ev::beforeunload, move |e| {
            if desk.editing.get_untracked() && !self.kept.get_untracked() {
                e.prevent_default();
            }
        });
        std::mem::forget(leaving);
        let keys = window_event_listener(leptos::ev::keydown, move |e| {
            if desk.asks() || desk.editing.get_untracked() {
                return;
            }
            let at = document().active_element();
            let typing = at.as_ref().is_some_and(|a| a.matches("input, textarea, select").unwrap_or(false));
            let field = self.search.get_untracked();
            let in_search = at.as_ref().zip(field.as_ref()).is_some_and(|(a, s)| *a == ***s);
            let focus = || if let Some(f) = &field {
                let _ = f.focus();
            };
            match e.key().as_str() {
                "/" if !typing && desk.open() => {
                    e.prevent_default();
                    focus();
                }
                "Escape" if in_search => desk.query.set(String::new()),
                key @ ("ArrowDown" | "ArrowUp") if self.part.get_untracked() == Part::Logins => {
                    let Ok(found) = document().query_selector_all(".col button.open") else { return };
                    let all: Vec<web_sys::HtmlElement> = (0..found.length()).filter_map(|i| found.get(i)?.dyn_into().ok()).collect();
                    let n = at.as_ref().and_then(|a| all.iter().position(|b| ***b == **a));
                    let next = match n {
                        None if in_search => Some(0),
                        None => return,
                        Some(n) if key == "ArrowDown" => Some(n + 1),
                        Some(n) => n.checked_sub(1),
                    };
                    e.prevent_default();
                    match next.and_then(|n| all.get(n)) {
                        Some(b) => {
                            let _ = b.focus();
                            let id = b.closest("[data-id]").ok().flatten().and_then(|i| i.get_attribute("data-id")).and_then(|i| i.parse().ok());
                            if let Some(id) = id {
                                self.selected.set(id);
                            }
                        }
                        None if n == Some(0) => focus(),
                        None => {}
                    }
                }
                _ => {}
            }
        });
        std::mem::forget(keys);
    }
}

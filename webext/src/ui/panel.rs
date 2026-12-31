//! The panel under the button of the browser.

use super::kit::{avatar, button, code, empty, gate, icon_button, load_brands, new_version, over, restart, search, waits};
use super::parts::{Does, closed, connection, detail, generator, key_found, key_row};
use super::{Desk, ask, forms, open_full, tell};
use crate::api;
use crate::site::{host_of, is_web, matches, passkey_matches, site};
use crate::state::View;
use anyhow::bail;
use espcrypt_browser::wait::sleep;
use espcrypt_shared::passwords::{Account, first};
use leptos::html;
use leptos::prelude::*;
use serde_json::json;
use std::collections::HashMap;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Logins,
    Codes,
    Passkeys,
    Generator,
}

/// What is over the list.
#[derive(Clone, PartialEq)]
enum Sheet {
    None,
    Connection,
    Account(View),
    Edit(Account),
}

/// The page in the browser that this is for.
#[derive(Clone, Default)]
struct Page {
    id: i64,
    window: i64,
    url: String,
}

#[derive(Clone, Copy)]
struct Panel {
    desk: Desk,
    page: StoredValue<Page>,
    tab: RwSignal<Tab>,
    sheet: RwSignal<Sheet>,
    used: RwSignal<HashMap<String, f64>>,
    search: NodeRef<html::Input>,
    /// Some websites are not allowed yet.
    ask_sites: RwSignal<bool>,
}

pub fn start() {
    spawn_local(async {
        let desk = Desk::new();
        let asked = web_sys::UrlSearchParams::new_with_str(&location().search().unwrap_or_default()).ok().and_then(|q| q.get("tab"));
        let p = Panel {
            desk,
            page: StoredValue::new(Page::default()),
            tab: RwSignal::new(Tab::Logins),
            sheet: RwSignal::new(Sheet::None),
            used: RwSignal::default(),
            search: NodeRef::new(),
            ask_sites: RwSignal::new(false),
        };
        // A window of its own knows its page only from its address.
        let tab = match asked.as_ref().and_then(|t| t.parse::<i64>().ok()) {
            Some(id) => {
                let _ = document().body().map(|b| b.class_list().add_1("window"));
                api::ask("tabs.get", json!([id])).await.unwrap_or_default()
            }
            None => {
                fit();
                api::ask("tabs.query", json!([{ "active": true, "currentWindow": true }])).await.unwrap_or_default()[0].take()
            }
        };
        p.page.set_value(Page { id: tab["id"].as_i64().unwrap_or(0), window: tab["windowId"].as_i64().unwrap_or(0), url: api::text(&tab["url"]).into() });
        load_brands().await;
        leptos::mount::mount_to_body(move || p.view());
        p.keys();
        spawn_local(async move { p.ask_sites.set(!api::every_site().await) });
        p.used().await;
        if let Err(e) = desk.look().await {
            desk.broken.set(api::says(&e));
        }
        desk.watch();
    });
}

/// On a small screen the browser gives less room than 560 pixels, and a
/// scrollbar for the rest. The list scrolls by itself.
fn fit() {
    spawn_local(async {
        sleep(300).await;
        let high = window().inner_height().ok().and_then(|h| h.as_f64()).unwrap_or(0.0);
        if high > 200.0 && high < 560.0
            && let Some(e) = document().document_element().and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = e.style().set_property("height", &format!("{high}px"));
        }
    });
}

impl Panel {
    async fn used(self) {
        if let Ok(u) = ask::<HashMap<String, f64>>("used", json!([])).await {
            self.used.set(u);
        }
    }

    fn url(self) -> String {
        self.page.with_value(|p| p.url.clone())
    }

    fn home(self) {
        self.sheet.set(Sheet::None);
        self.focus();
    }

    fn focus(self) {
        request_animation_frame(move || {
            if let Some(f) = self.search.get_untracked() {
                let _ = f.focus();
            }
        });
    }

    fn view(self) -> impl IntoView {
        let desk = self.desk;
        let open = Memo::new(move |_| desk.open());
        // What was over the list goes away with the espvault.
        Effect::new(move |_| {
            if !open.get() {
                self.sheet.set(Sheet::None);
            } else {
                self.focus();
            }
        });
        let board = Memo::new(move |_| desk.state.with(|s| s.as_ref().map(|s| s.board.clone())));
        Effect::new(move |old: Option<Option<String>>| {
            let now = board.get();
            if old.is_some_and(|o| o != now) && self.sheet.with_untracked(|s| *s != Sheet::Connection) {
                self.sheet.set(Sheet::None);
            }
            now
        });
        let chip = move || desk.state.with(|s| match s {
            None => ("Connecting…".to_string(), ""),
            Some(s) => match s.state.as_str() {
                "unlocked" if s.via.is_empty() => ("Unlocked".into(), "unlocked"),
                "unlocked" => (format!("Unlocked · {}", s.via), "unlocked"),
                "locked" => ("Locked".into(), "locked"),
                "approval" => ("Not allowed yet".into(), "locked"),
                "setup" => ("Not set up".into(), ""),
                _ => ("Not connected".into(), ""),
            },
        });
        let flip = move |_| {
            if !open.get_untracked() {
            } else if self.sheet.with_untracked(|s| *s == Sheet::Connection) {
                self.home();
            } else {
                self.sheet.set(Sheet::Connection);
            }
        };
        let lock = move || desk.act(async move {
            tell("lock", json!([])).await?;
            desk.look().await
        });
        let allow = move || {
            let asked = api::ask_every_site();
            desk.act(async move {
                if api::done(asked?).await?.is_truthy() {
                    self.ask_sites.set(false);
                }
                Ok(())
            });
        };
        let listed = Memo::new(move |_| open.get() && self.sheet.with(|s| *s == Sheet::None));
        view! {
            <header>
                <img src="icons/48.png" alt="" /><b>"espcrypt"</b>
                <button id="state" type="button" title="What is connected" class=move || chip().1 on:click=flip>{move || chip().0}</button>
                <Show when=move || open.get()>{icon_button("lock", "Lock", "", lock)}</Show>
                {icon_button("expand", "Open the full page", "", || open_full(""))}
                {icon_button("cog", "Settings", "", || open_full("#settings"))}
            </header>
            {new_version(desk, move || desk.act(restart()))}
            <Show when=move || self.ask_sites.get()>
                <div class="strip"><span>"Not allowed on every website yet"</span>{button("Allow", "", "", allow)}</div>
            </Show>
            <div id="top" hidden=move || !listed.get()>{self.top()}</div>
            <main id="view">{move || self.body(open.get())}</main>
            {over(desk)}
        }
    }

    fn top(self) -> impl IntoView {
        let tab = move |t: Tab, text: &'static str| {
            let pick = move |_| {
                self.desk.query.set(String::new());
                self.tab.set(t);
            };
            view! { <button type="button" aria-pressed=move || (self.tab.get() == t).to_string() on:click=pick>{text}</button> }
        };
        let typed = move || if self.tab.get_untracked() == Tab::Generator {
            self.tab.set(Tab::Logins);
        };
        view! {
            <div class="line">{search(self.desk, self.search, typed)}{icon_button("plus", "New account", "boxed main", move || self.edit(None))}</div>
            <div class="seg">{tab(Tab::Logins, "Logins")}{tab(Tab::Codes, "Codes")}{tab(Tab::Passkeys, "Passkeys")}{tab(Tab::Generator, "Generator")}</div>
        }
    }

    fn body(self, open: bool) -> AnyView {
        let desk = self.desk;
        if !open {
            return (move || {
                let broken = desk.broken.get();
                if !broken.is_empty() {
                    return gate("alert", "Something went wrong", broken, button("Try again", "primary", "", || drop(location().reload())));
                }
                match desk.state.get() {
                    None => gate("usb", "Connecting…", "The espcrypt app is started when it does not run yet.", waits("")),
                    Some(st) if st.open() => ().into_any(),
                    Some(st) => closed(desk, st, || open_full("#settings"), self.page.with_value(|p| p.window), || drop(window().close())),
                }
            }).into_any();
        }
        let head = move |title: &'static str| view! { <div class="sheet">{icon_button("back", "Back", "", move || self.home())}{title}</div> };
        (move || match self.sheet.get() {
            Sheet::None => self.list(),
            Sheet::Connection => view! { {head("Connection")}{move || desk.state.with(|s| s.as_ref().map(|s| connection(desk, s)))} }.into_any(),
            Sheet::Account(a) => {
                let of_page = crate::site::same(&a.urls, &self.url());
                let (id, view) = (a.id, a.clone());
                let does = Does {
                    edit: Rc::new(move || self.edit(Some(id))),
                    fill: (of_page && (a.has_password || !a.who().is_empty())).then(|| Rc::new(move || self.fill(id)) as Rc<dyn Fn()>),
                    changed: Rc::new(move || desk.act(async move {
                        desk.read().await?;
                        self.home();
                        Ok(())
                    })),
                };
                view! { {head("Account")}{detail(desk, view, does)} }.into_any()
            }
            Sheet::Edit(a) => {
                let id = a.id;
                let title = if id == 0 { "New account" } else { "Edit account" };
                let done = move |saved: i64| {
                    desk.act(async move {
                        if saved != 0 {
                            desk.forget_codes();
                            desk.read().await?;
                        }
                        match desk.account(if saved != 0 { saved } else { id }) {
                            Some(a) => self.sheet.set(Sheet::Account(a)),
                            None => self.home(),
                        }
                        Ok(())
                    });
                };
                view! { {head(title)}{forms::account(desk, a, done)} }.into_any()
            }
        }).into_any()
    }

    fn edit(self, id: Option<i64>) {
        let desk = self.desk;
        desk.act(async move {
            let a = match id {
                Some(id) => ask("reveal", json!([id])).await?,
                None => {
                    // For the page that is open, unless it has one already.
                    let url = self.url();
                    let fresh = is_web(&url) && desk.accounts.with_untracked(|all| matches(all, &url).is_empty());
                    if fresh { Account { urls: vec![host_of(&url)], title: site(&url), ..Default::default() } } else { Account::default() }
                }
            };
            self.sheet.set(Sheet::Edit(a));
            Ok(())
        });
    }

    fn fill(self, id: i64) {
        self.desk.act(async move {
            let tab = self.page.with_value(|p| p.id);
            if tab == 0 {
                bail!("There is no page to fill");
            }
            tell("fill", json!([tab, id])).await?;
            let _ = window().close();
            Ok(())
        });
    }

    // ---- the list

    fn list(self) -> AnyView {
        let desk = self.desk;
        let all = move || desk.query.with(|q| q.trim().to_lowercase());
        let nothing = move || empty("search", "Nothing found", format!("There is nothing with “{}”.", desk.query.with(|q| q.trim().to_string())), ());
        (move || match self.tab.get() {
            Tab::Generator => generator(desk).into_any(),
            Tab::Codes => (move || {
                let q = all();
                let list: Vec<View> = desk.accounts.with(|l| l.iter().filter(|a| a.has_totp && a.found(&q)).cloned().collect());
                if !list.is_empty() {
                    let rows = list.into_iter().map(|a| self.code_row(a)).collect_view();
                    return view! { <div class="group">{rows}</div> }.into_any();
                }
                if q.is_empty() { empty("clock", "No codes yet", "Add the one-time code secret of a site to its account.", ()) } else { nothing() }
            }).into_any(),
            Tab::Passkeys => (move || desk.keys.with(|keys| {
                let Some(keys) = keys else { return waits("Reading the passkeys") };
                let q = all();
                let rows: Vec<_> = keys.iter().filter(|c| key_found(c, &q)).map(|c| key_row(c, "Passkey")).collect();
                if !rows.is_empty() {
                    return view! { <div class="group">{rows}</div> }.into_any();
                }
                if q.is_empty() { empty("shield", "No passkeys yet", "Make one on a website: espcrypt asks whether to keep it.", ()) } else { nothing() }
            })).into_any(),
            Tab::Logins => (move || {
                let q = all();
                desk.accounts.with(|l| desk.keys.with(|k| self.used.with(|used| {
                    let k = k.as_deref().unwrap_or(&[]);
                    if q.is_empty() { self.logins(l, k, used) } else { self.search_all(l, k, &q).unwrap_or_else(nothing) }
                })))
            }).into_any(),
        }).into_any()
    }

    /// What is of this page goes first, then a name that starts with it.
    fn search_all(self, all: &[View], keys: &[espcrypt_shared::passkey::Credential], q: &str) -> Option<AnyView> {
        let url = self.url();
        let here: Vec<i64> = matches(all, &url).iter().map(|a| a.id).collect();
        let mut list: Vec<&View> = all.iter().filter(|a| a.found(q)).collect();
        list.sort_by_key(|a| if here.contains(&a.id) { 0 } else if a.title.to_lowercase().starts_with(q) { 1 } else { 2 });
        let own: Vec<_> = keys.iter().filter(|c| key_found(c, q)).map(|c| key_row(c, "Passkey")).collect();
        if list.is_empty() && own.is_empty() {
            return None;
        }
        let rows = list.into_iter().map(|a| self.row(a.clone(), here.contains(&a.id))).collect_view();
        Some(view! { <div class="group">{rows}{own}</div> }.into_any())
    }

    fn logins(self, all: &[View], keys: &[espcrypt_shared::passkey::Credential], used: &HashMap<String, f64>) -> AnyView {
        let url = self.url();
        let when = |a: &View| used.get(&a.id.to_string()).copied().unwrap_or(0.0);
        let mut here = matches(all, &url);
        here.sort_by(|x, y| when(y).total_cmp(&when(x)));
        let mine: Vec<_> = passkey_matches(keys, &url).into_iter().map(|c| key_row(c, "Passkey")).collect();
        let top = (!here.is_empty() || !mine.is_empty()).then(|| {
            let rows = here.iter().map(|a| self.row((*a).clone(), true)).collect_view();
            let name = if is_web(&url) { site(&url) } else { String::new() };
            view! { <div class="head">{name}</div><div class="group">{rows}{mine}</div> }
        });
        let rest: Vec<&View> = all.iter().filter(|a| !here.iter().any(|h| h.id == a.id)).collect();
        let count = rest.len();
        let title = if top.is_some() { "Other accounts" } else { "All accounts" };
        let more = if count > 0 {
            let rows = rest.into_iter().map(|a| self.row(a.clone(), false)).collect_view();
            view! { <div class="head">{title}<span>{count}</span></div><div class="group">{rows}</div> }.into_any()
        } else if here.is_empty() {
            empty("key", "No accounts yet", "Add one here, or import your passwords in the espcrypt app.", button("New account", "primary", "plus", move || self.edit(None)))
        } else {
            ().into_any()
        };
        view! { {top}{more} }.into_any()
    }

    fn row(self, a: View, here: bool) -> impl IntoView {
        let desk = self.desk;
        let id = a.id;
        let can_fill = here && (a.has_password || !a.who().is_empty());
        let host = a.urls.first().map(|u| host_of(u)).unwrap_or_default();
        let sub = first(a.who(), if a.has_totp { "One-time code" } else { &host }).to_string();
        let mark = avatar(&a.urls, &a.title, false, "");
        let (title, who, user) = (a.title.clone(), !a.who().is_empty(), if a.username.is_empty() { "Email" } else { "Username" });
        let (has_code, has_password) = (a.has_totp, a.has_password);
        let show = StoredValue::new(a);
        let open = move || self.sheet.set(Sheet::Account(show.get_value()));
        view! {
            <div class="item">
                <button type="button" class="open" title=if can_fill { "Fill this page" } else { "" } on:click=move |_| if can_fill { self.fill(id) } else { open() }>
                    {mark}<span class="grow"><span class="title">{title.clone()}</span><span class="sub">{sub}</span></span>
                </button>
                {(here && has_code).then(|| view! { <button type="button" class="code" title="Copy code" on:click=move |_| desk.copy("Code", id, "code")>{code(desk, id)}</button> })}
                {(!here && who).then(|| icon_button("user", "Copy username", "on-hover", move || desk.copy(user, id, "username")))}
                {(!here && has_password).then(|| icon_button("copy", "Copy password", "on-hover", move || desk.copy("Password", id, "password")))}
                {can_fill.then(|| view! { <button type="button" class="btn primary" tabindex="-1" on:click=move |_| self.fill(id)><span>"Fill"</span></button> })}
                {icon_button("chevron", format!("Open {title}"), "chev", open)}
            </div>
        }
    }

    fn code_row(self, a: View) -> impl IntoView {
        let (desk, id) = (self.desk, a.id);
        view! {
            <div class="item">
                <button type="button" class="open" title="Copy code" on:click=move |_| desk.copy("Code", id, "code")>
                    {avatar(&a.urls, &a.title, false, "")}
                    <span class="grow"><span class="title">{a.title.clone()}</span><span class="sub">{a.who().to_string()}</span></span>
                    {code(desk, id)}
                </button>
            </div>
        }
    }

    // ---- the keyboard

    fn keys(self) {
        let desk = self.desk;
        let f = window_event_listener(leptos::ev::keydown, move |e| {
            if desk.asks() {
                return;
            }
            let at = document().active_element();
            let in_search = at.as_ref().zip(self.search.get_untracked()).is_some_and(|(a, s)| *a == **s);
            let sheet = self.sheet.with_untracked(|s| *s != Sheet::None);
            match e.key().as_str() {
                "Escape" if sheet => {
                    e.prevent_default();
                    self.home();
                }
                "Escape" if desk.query.with_untracked(|q| !q.is_empty()) => {
                    e.prevent_default();
                    desk.query.set(String::new());
                }
                "Enter" if in_search => {
                    if let Some(b) = rows().first() {
                        b.click();
                    }
                }
                key @ ("ArrowDown" | "ArrowUp") if !sheet => {
                    let down = key == "ArrowDown";
                    let all = rows();
                    let item = at.as_ref().and_then(|a| a.closest(".item").ok().flatten());
                    let next = match (in_search, item) {
                        (true, _) => if down { Some(0) } else { all.len().checked_sub(1) },
                        (false, Some(i)) => {
                            let n = all.iter().position(|b| i.contains(Some(b)));
                            n.and_then(|n| if down { Some(n + 1) } else { n.checked_sub(1) })
                        }
                        _ => return,
                    };
                    e.prevent_default();
                    match next.and_then(|n| all.get(n)) {
                        Some(b) => drop(b.focus()),
                        None => self.focus(),
                    }
                }
                _ => {}
            }
        });
        std::mem::forget(f);
    }
}

/// The lines of the list that can be opened.
fn rows() -> Vec<web_sys::HtmlElement> {
    let Ok(all) = document().query_selector_all("main button.open") else { return Vec::new() };
    (0..all.length()).filter_map(|i| all.get(i)?.dyn_into().ok()).collect()
}

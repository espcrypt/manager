//! One account, the generator, and what is shown when the espvault is not open.

use super::kit::{avatar, button, code, gate, icon, icon_button, pretty, secret, spinner, toggle, waits, work};
use super::{Desk, ask, link, tell};
use crate::api;
use crate::site::host_of;
use crate::state::{Made, State, View};
use crate::swap::has_site;
use anyhow::Result;
use espcrypt_browser::wait::sleep;
use espcrypt_shared::passkey::Credential;
use espcrypt_shared::passwords::{Account, first};
use leptos::ev;
use leptos::prelude::*;
use serde_json::{Value, json};
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

const DOTS: &str = "••••••••••••";

pub fn key_found(c: &Credential, query: &str) -> bool {
    format!("{} {} {}", c.rp_id, c.user_name, c.display_name).to_lowercase().contains(query)
}

pub fn key_row(c: &Credential, start: &'static str) -> impl IntoView + use<> {
    let name = first(&c.display_name, &c.user_name);
    let sub = match (start, name) {
        ("", "") => "Account".into(),
        ("", n) => n.to_string(),
        (s, "") => s.into(),
        (s, n) => format!("{s} · {n}"),
    };
    view! {
        <div class="item"><div class="open">
            {avatar(std::slice::from_ref(&c.rp_id), &c.rp_id, false, "shield")}
            <span class="grow"><span class="title">{c.rp_id.clone()}</span><span class="sub">{sub}</span></span>
        </div></div>
    }
}

// ---- one account

fn field(label: impl Into<String>, value: impl IntoView + 'static, tools: impl IntoView + 'static) -> impl IntoView {
    view! { <div class="field"><div class="grow"><span class="k">{label.into()}</span>{value}</div>{tools}</div> }
}

fn plain(text: impl Into<String>) -> impl IntoView {
    view! { <span class="v">{text.into()}</span> }
}

/// Copies what is on the screen already.
fn copier(desk: Desk, label: String, text: String) -> impl IntoView {
    let title = format!("Copy {}", label.to_lowercase());
    icon_button("copy", title, "", move || {
        let (label, text) = (label.clone(), text.clone());
        desk.act(async move { desk.copy_text(&label, &text).await });
    })
}

/// "3 July 2026"
fn day(at: i64) -> String {
    const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let d = js_sys::Date::new(&(at as f64 * 1000.0).into());
    format!("{} {} {}", d.get_date(), MONTHS[d.get_month() as usize % 12], d.get_full_year())
}

fn password_line(desk: Desk, id: i64) -> impl IntoView {
    let shown = RwSignal::new(None::<String>);
    let flip = move || desk.act(async move {
        let next = match shown.get_untracked() {
            Some(_) => None,
            None => Some(ask::<Account>("reveal", json!([id])).await?.password),
        };
        shown.try_set(next);
        Ok(())
    });
    let value = move || match shown.get() {
        Some(p) => pretty(&p).into_any(),
        None => DOTS.into_any(),
    };
    let eye = move || if shown.with(Option::is_some) { icon_button("eyeoff", "Hide", "", flip) } else { icon_button("eye", "Show", "", flip) };
    field("Password", view! { <span class="v mono">{value}</span> }, view! { {eye}{icon_button("copy", "Copy password", "", move || desk.copy("Password", id, "password"))} })
}

/// The notes and the fields with a name of their own: only shown when asked.
fn more_lines(desk: Desk, a: &View) -> impl IntoView + use<> {
    let (id, n) = (a.id, a.fields);
    let mut names = match (a.has_notes, n) {
        (true, 0) => "Notes".to_string(),
        (true, 1) => "Notes and 1 more field".into(),
        (true, n) => format!("Notes and {n} more fields"),
        (false, 1) => "1 more field".into(),
        (false, n) => format!("{n} more fields"),
    };
    names.make_ascii_lowercase();
    let names = names[..1].to_uppercase() + &names[1..];
    let full = RwSignal::new(None::<Account>);
    move || match full.get() {
        None => {
            let show = move || desk.act(async move {
                full.try_set(Some(ask("reveal", json!([id])).await?));
                Ok(())
            });
            field(names.clone(), plain(DOTS), icon_button("eye", "Show", "", show)).into_any()
        }
        Some(a) => {
            let notes = (!a.notes.is_empty()).then(|| ("Notes".to_string(), a.notes));
            let lines = notes.into_iter().chain(a.fields.into_iter().map(|f| (first(&f.name, "Field").to_string(), f.value)));
            lines.map(|(name, value)| field(name.clone(), view! { <span class="v pre">{value.clone()}</span> }, copier(desk, name, value))).collect_view().into_any()
        }
    }
}

/// What can be done with an account from where it is shown.
#[derive(Clone)]
pub struct Does {
    pub edit: Rc<dyn Fn()>,
    /// None when the page is of another site.
    pub fill: Option<Rc<dyn Fn()>>,
    /// It was changed here, or it is gone.
    pub changed: Rc<dyn Fn()>,
}

pub fn detail(desk: Desk, a: View, does: Does) -> impl IntoView {
    let id = a.id;
    let Does { edit, fill, changed } = does;
    let filled = fill.is_some();
    let mut rows = Vec::new();
    for (label, value, name) in [("Username", &a.username, "username"), ("Email", &a.email, "email")] {
        if !value.is_empty() {
            let tool = icon_button("copy", format!("Copy {name}"), "", move || desk.copy(label, id, name));
            rows.push(field(label, plain(value.clone()), tool).into_any());
        }
    }
    if a.has_password {
        rows.push(password_line(desk, id).into_any());
    }
    if a.has_totp {
        rows.push(field("One-time code", code(desk, id), icon_button("copy", "Copy code", "", move || desk.copy("Code", id, "code"))).into_any());
    }
    for url in a.urls.clone() {
        let host = host_of(&url);
        let to = link(&url);
        let open = move || {
            let to = to.clone();
            desk.act(async move { api::ask("tabs.create", json!([{ "url": to }])).await.map(drop) });
        };
        let name = first(&host, &url).to_string();
        rows.push(field("Website", plain(name.clone()), icon_button("expand", format!("Open {name}"), "", open)).into_any());
    }
    if !a.folder.is_empty() {
        rows.push(field("Tag", view! { <span class="v"><span class="pill">{a.folder.clone()}</span></span> }, ()).into_any());
    }
    if a.has_notes || a.fields > 0 {
        rows.push(more_lines(desk, &a).into_any());
    }
    let rows = if rows.is_empty() { view! { <div class="field"><span class="hint">"Nothing is filled in yet."</span></div> }.into_any() } else { rows.collect_view().into_any() };
    let title = StoredValue::new(a.title.clone());
    let gone = changed.clone();
    let delete = move || {
        let gone = gone.clone();
        desk.act(async move {
            let title = title.get_value();
            if desk.confirmed(format!("Delete {title}?"), "It is removed from your espvault. This cannot be undone.", "Delete").await {
                tell("remove", json!([id])).await?;
                desk.say(format!("{title} deleted"), false);
                gone();
            }
            Ok(())
        });
    };
    view! {
        <div class="detail">
            <div class="dhead">
                {avatar(&a.urls, &a.title, true, "")}
                <div class="grow"><h2 title=a.title.clone()>{a.title.clone()}</h2><p class="sub">{(a.updated > 0).then(|| format!("Changed {}", day(a.updated)))}</p></div>
            </div>
            <div class="actions">
                {fill.map(|f| button("Fill this page", "primary grow", "key", move || f()))}
                {button("Edit", if filled { "" } else { "grow" }, "edit", move || edit())}
                <button type="button" class="btn quiet danger" title="Delete" aria-label="Delete" on:click=move |_| delete()>{icon("trash", 16)}</button>
            </div>
            <div class="group">{rows}</div>
            {(a.has_password && has_site(&a.urls)).then(|| changer(desk, id, changed))}
        </div>
    }
}

/// A new password, made on the site and saved in one go.
fn changer(desk: Desk, id: i64, changed: Rc<dyn Fn()>) -> impl IntoView {
    let busy = RwSignal::new(false);
    let open = RwSignal::new(false);
    spawn_local(async move {
        let all: Value = ask("unfinished", json!([])).await.unwrap_or_default();
        if all[id.to_string()].is_object() {
            open.try_set(true);
        }
    });
    let start = move |_| {
        busy.set(true);
        desk.act(async move {
            let out = tell("change", json!([id])).await;
            busy.try_set(false);
            out
        });
    };
    let changed = StoredValue::new_local(changed);
    let settle = move |fresh: bool, text: &'static str| desk.act(async move {
        tell("settle", json!([id, fresh])).await?;
        desk.say(text, false);
        if let Some(f) = changed.try_get_value() {
            f();
        }
        Ok(())
    });
    move || if open.get() {
        view! {
            <div class="changer">
                <p class="title">"A password change was not finished"</p>
                <p class="hint">"Which password does the site take now? The new one is with the account, under “New password, not confirmed yet”."</p>
                <div class="actions">
                    {button("The new one", "primary grow", "", move || settle(true, "The new password is saved"))}
                    {button("The old one", "grow", "", move || settle(false, "The old password stays"))}
                </div>
            </div>
        }.into_any()
    } else {
        view! {
            <div class="changer">
                <div class="actions"><button type="button" class="btn grow" disabled=move || busy.get() on:click=start>{work(busy, "Change password", "Looking for the page…", "refresh")}</button></div>
                <p class="hint">"Opens the right page of the site, makes a strong password there and saves it here."</p>
            </div>
        }.into_any()
    }
}

// ---- the generator

pub fn generator(desk: Desk) -> impl IntoView {
    let length = RwSignal::new(24usize);
    let (numbers, symbols) = (RwSignal::new(true), RwSignal::new(true));
    let made = RwSignal::new(None::<Made>);
    let round = StoredValue::new(0u32);
    // The slider moves faster than the board answers.
    let make = move |wait: u32| {
        let mine = round.get_value().wrapping_add(1);
        round.set_value(mine);
        let what = json!([length.get_untracked(), numbers.get_untracked(), symbols.get_untracked()]);
        desk.act(async move {
            if wait > 0 {
                sleep(wait).await;
            }
            if round.try_get_value() != Some(mine) {
                return Ok(());
            }
            let m: Made = ask("generate", what).await?;
            if round.try_get_value() == Some(mine) {
                made.try_set(Some(m));
            }
            Ok(())
        });
    };
    make(0);
    let note = move || match made.with(|m| m.as_ref().map(|m| m.source == "chip")) {
        None => "\u{a0}",
        Some(true) => "Made with the random generator of your espvault.",
        Some(false) => "The espvault could not be reached: the browser made this one.",
    };
    let copy = move || if let Some(m) = made.get_untracked() {
        desk.act(async move { desk.copy_text("Password", &m.password).await });
    };
    let fill = move || format!("{:.1}%", (length.get() as f64 - 8.0) / 56.0 * 100.0);
    view! {
        <div class="generator">
            <div class="made mono" aria-live="polite">{move || made.with(|m| m.as_ref().map(|m| pretty(&m.password)))}</div>
            <div class="actions">
                {button("Copy", "primary grow", "copy", copy)}
                {button("Another", "grow", "refresh", move || make(0))}
            </div>
            <div class="group">
                <label class="field">
                    <span class="grow">"Length"</span>
                    <input type="range" min="8" max="64" prop:value=length.get_untracked().to_string() aria-label="Length" style=("--fill", fill)
                        on:input=move |e| { length.set(event_target_value(&e).parse().unwrap_or(24)); make(120) } />
                    <b>{move || length.get()}</b>
                </label>
                {toggle("Numbers", "", true, move |on| { numbers.set(on); make(0) })}
                {toggle("Symbols", "", true, move |on| { symbols.set(on); make(0) })}
            </div>
            <p class="hint">{note}</p>
        </div>
    }
}

// ---- what is connected, and what to do when it is not open

fn joined(a: &str, b: &str) -> String {
    [a, b].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ")
}

/// The app, the espvault and how, and the other ones.
pub fn connection(desk: Desk, st: &State) -> impl IntoView + use<> {
    let go = move |label: &'static str, op: &'static str, args: Value| {
        let off = RwSignal::new(false);
        let run = move |_| {
            off.set(true);
            let args = args.clone();
            desk.act(async move {
                let out = tell(op, args).await;
                off.try_set(false);
                out?;
                desk.look().await
            });
        };
        view! { <button type="button" class="btn small" disabled=move || off.get() on:click=run><span>{label}</span></button> }.into_any()
    };
    let line = |name: String, text: String, tool: Option<AnyView>| super::kit::line(name, text, tool);
    let app = if st.mode != "manager" {
        line("Without the espcrypt app".into(), "This browser is connected to the espvault itself".into(), None)
    } else if st.app.is_empty() {
        line("espcrypt app".into(), "Not running".into(), None)
    } else {
        line("espcrypt app".into(), format!("Running, version {}", st.app), Some(go("Open", "show", json!([]))))
    };
    let how = if st.open() { "Unlocked" } else if st.state == "setup" { "Not set up" } else { "Locked" };
    let own = if st.name.is_empty() {
        line("espvault".into(), if st.state == "approval" { "Allow this browser first" } else { "Not connected" }.into(), None)
    } else {
        line(st.name.clone(), joined(how, &st.via), st.open().then(|| go("Lock", "lock", json!([]))))
    };
    let others = st.others.iter().map(|o| line(o.name.clone(), joined(if o.open { "Unlocked" } else { "Locked" }, &o.via), Some(go("Use this one", "choose", json!([o.id]))))).collect_view();
    view! { <div class="group">{app}{own}{others}</div> }
}

/// What to show for a state in which nothing can be read.
/// connect: goes to where the connection is set up. window: of the browser, 0
/// when this is a page of its own. close: for after an unlock that a website
/// asked for.
pub fn closed(desk: Desk, st: State, connect: impl Fn() + 'static, window: i64, close: impl Fn() + Copy + 'static) -> AnyView {
    match st.state.as_str() {
        "setup" => gate("chip", "Set up your espvault", "It has no passphrase yet. The espcrypt app sets it up.", ()),
        "offline" if st.mode == "direct" => {
            let text = first(&st.error, "It was not found.").to_string();
            gate("usb", "Connect your espvault", text, view! {
                <div class="stack">{button("Set up the connection", "primary", "link", connect)}</div>
                <p class="hint">"With the espcrypt app on this computer nothing has to be set up."</p>
            })
        }
        "offline" => {
            let there = !st.app.is_empty() || st.error.to_lowercase().contains("connected");
            let text = if there { "The espcrypt app is running, but no espvault is connected. Plug it in, or wait until it is found over Wi-Fi or Bluetooth." } else { first(&st.error, "No espvault was found.") };
            gate("usb", if there { "Connect your espvault" } else { "No connection" }, text.to_string(), waits("This goes on by itself when it is there"))
        }
        _ if st.mode == "manager" && (st.state == "approval" || st.quick.is_none()) => by_app(desk, &st, window),
        _ => by_passphrase(desk, st, window, close),
    }
}

/// Lets the app do it, and shows what came of that.
fn approve(desk: Desk, busy: RwSignal<bool>, error: RwSignal<String>, window: i64) {
    error.set(String::new());
    busy.set(true);
    spawn_local(async move {
        let out: Result<()> = async {
            tell("approve", json!([window])).await?;
            desk.look().await
        }.await;
        busy.try_set(false);
        if let Err(e) = out {
            error.try_set(api::says(&e));
        }
    });
}

fn by_app(desk: Desk, st: &State, window: i64) -> AnyView {
    let locked = st.state == "locked";
    let (busy, error) = (RwSignal::new(st.asking), RwSignal::new(String::new()));
    let (label, ico) = if locked { ("Unlock in the espcrypt app", "lock") } else { ("Allow in the espcrypt app", "check") };
    let (title, text) = if locked {
        ("Locked", "The app asks for your fingerprint or passphrase. Nothing is kept in the browser.")
    } else {
        ("Allow this browser", "The app asks this once. After that the browser can always reach your espvault through the app.")
    };
    gate(if locked { "lock" } else { "shield" }, title, text, view! {
        <div class="stack">
            <button type="button" class="btn primary" disabled=move || busy.get() on:click=move |_| approve(desk, busy, error, window)>{work(busy, label, "Look at the espcrypt app…", ico)}</button>
            <p class="err" role="alert">{move || error.get()}</p>
        </div>
    })
}

fn by_passphrase(desk: Desk, st: State, window: i64, close: impl Fn() + Copy + 'static) -> AnyView {
    let (pass, shown) = (RwSignal::new(String::new()), RwSignal::new(false));
    let (busy, opening, error) = (RwSignal::new(false), RwSignal::new(false), RwSignal::new(String::new()));
    let board = StoredValue::new(st.board.clone());
    let form = NodeRef::<leptos::html::Form>::new();
    let field = move || {
        let f = form.get_untracked()?.query_selector(".secret input").ok()??;
        wasm_bindgen::JsCast::dyn_into::<web_sys::HtmlInputElement>(f).ok()
    };
    Effect::new(move |_| if form.get().is_some() && let Some(f) = field() {
        let _ = f.focus();
    });
    let send = move |e: ev::SubmitEvent| {
        e.prevent_default();
        let typed = pass.get_untracked();
        if typed.is_empty() || busy.get_untracked() || opening.get_untracked() {
            return;
        }
        error.set(String::new());
        opening.set(true);
        spawn_local(async move {
            match ask::<bool>("unlock", json!([typed, board.get_value()])).await {
                Ok(for_page) => {
                    pass.try_set(String::new());
                    if for_page {
                        close();
                    }
                    if let Err(e) = desk.look().await {
                        error.try_set(api::says(&e));
                    }
                }
                Err(e) => {
                    error.try_set(api::says(&e));
                    if let Some(f) = field() {
                        f.select();
                    }
                }
            }
            opening.try_set(false);
        });
    };
    let quick = st.quick.clone().filter(|q| !q.is_empty());
    let class = if quick.is_some() { "btn" } else { "btn primary" };
    let off = move || busy.get() || opening.get();
    let quick = quick.map(|q| view! {
        <button type="button" class="btn primary" disabled=off on:click=move |_| approve(desk, busy, error, window)>{icon("lock", 16)}<span>{format!("Unlock with {q}")}</span></button>
    });
    let others = st.others.iter().map(|o| {
        let id = o.id.clone();
        let choose = move |_| {
            let id = id.clone();
            spawn_local(async move {
                let out: Result<()> = async { tell("choose", json!([id])).await?; desk.look().await }.await;
                if let Err(e) = out {
                    error.try_set(api::says(&e));
                }
            });
        };
        view! { <button type="button" class="btn quiet" on:click=choose><span>{format!("Use {}", o.name)}</span></button> }
    }).collect_view();
    let text = if st.name.is_empty() { "Enter the passphrase of your espvault.".into() } else { joined(&st.name, &st.via) };
    gate("lock", "Locked", text, view! {
        <form node_ref=form class="stack" on:submit=send>
            {quick}
            {secret(pass, shown, "Passphrase", "Passphrase", "off")}
            <button type="submit" class=class disabled=off>{move || if opening.get() { view! { {spinner()}<span>"Unlocking…"</span> }.into_any() } else { view! { <span>"Unlock"</span> }.into_any() }}</button>
            <p class="err" role="alert">{move || error.get()}</p>
            {others}
        </form>
    })
}

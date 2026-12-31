//! The small parts of every page. Their looks are in ui.css.

use super::Desk;
use crate::api;
use anyhow::Result;
use espcrypt_shared::passwords::first;
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use serde_json::Value;
use std::cell::OnceCell;

/// The drawings of the app, 24 by 24.
fn path(name: &str) -> &'static str {
    match name {
        "key" => "M14 10a4 4 0 1 1-4-4 4 4 0 0 1 4 4zm-1 3l7 7m-3-3l2-2m-5-1l2-2",
        "clock" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zm0-13v4l3 2",
        "shield" => "M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z",
        "refresh" => "M4 12a8 8 0 0 1 14-5.3L20 9M20 4v5h-5M20 12a8 8 0 0 1-14 5.3L4 15M4 20v-5h5",
        "cog" => "M4 7h10m4 0h2M4 17h2m4 0h10M14 4v6M6 14v6",
        "lock" => "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z",
        "unlock" => "M7 11V8a5 5 0 0 1 9.5-2.2M5 11h14v9H5z",
        "plus" => "M12 5v14M5 12h14",
        "copy" => "M9 9h11v11H9zM5 15H4V4h11v1",
        "edit" => "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
        "trash" => "M4 7h16M10 11v6m4-6v6M6 7l1 13h10l1-13M9 7V4h6v3",
        "eyeoff" => "M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4M6.5 6.6C3.6 8.5 2 12 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5-1.400M9.9 9.9a3 3 0 0 0 4.2 4.2",
        "eye" => "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zm10 3a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
        "usb" => "M12 3v15m0 0a2 2 0 1 0 0 .01M9 6l3-3 3 3M7 10v3l5 3m5-8v5l-5 3",
        "wifi" => "M2 8.5a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0M8.5 15.5a5 5 0 0 1 7 0M12 19h.01",
        "chip" => "M7 7h10v10H7zM9 3v4m6-4v4M9 17v4m6-4v4M3 9h4m-4 6h4m10-6h4m-4 6h4",
        "link" => "M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1",
        "more" => "M5 12h.01M12 12h.01M19 12h.01",
        "chevron" => "M9 6l6 6-6 6",
        "back" => "M15 6l-6 6 6 6",
        "close" => "M6 6l12 12M18 6L6 18",
        "user" => "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 20c.8-3.600 4-5.500 8-5.500s7.200 1.900 8 5.500",
        "dice" => "M6 4h12a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM8.500 8.500h.01M15.500 8.500h.01M12 12h.01M8.500 15.500h.01M15.500 15.500h.01",
        "globe" => "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM3 12h18M12 3c2.500 2.600 3.800 5.600 3.800 9s-1.300 6.400-3.800 9c-2.500-2.600-3.800-5.600-3.800-9S9.500 5.600 12 3z",
        "alert" => "M12 8v5m0 3h.01M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z",
        "search" => "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zm5-2l4 4",
        "expand" => "M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7",
        "check" => "M5 12l5 5L20 7",
        "download" => "M12 4v11m0 0l-4-4m4 4l4-4M4 20h16",
        _ => "",
    }
}

pub fn icon(name: &'static str, size: u32) -> impl IntoView {
    view! {
        <svg viewBox="0 0 24 24" width=size height=size fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d=path(name) />
        </svg>
    }
}

// ---- the marks of sites

thread_local! { static BRANDS: OnceCell<Value> = const { OnceCell::new() } }

/// Before anything is drawn.
pub async fn load_brands() {
    let all = api::file("brands.json").await.unwrap_or_default();
    BRANDS.with(|b| drop(b.set(all)));
}

fn brand_for(all: &Value, urls: &[String], title: &str) -> Option<String> {
    let known = |table: &str, name: &str| all[table][name].as_str().map(str::to_string);
    let site = urls.iter().map(|u| crate::site::host_of(u)).find_map(|h| known("domains", &h).or_else(|| known("domains", &crate::site::registrable(&h))));
    let title = title.trim().to_lowercase();
    let word = title.split(|c: char| c.is_whitespace() || ":@(.-".contains(c)).next().unwrap_or("");
    site.or_else(|| known("names", &title)).or_else(|| known("names", word))
}

/// A colour that is too dark for this page is white.
fn colour(hex: &str) -> String {
    let n = u32::from_str_radix(hex, 16).unwrap_or(0xb4a0ff);
    let part = |shift: u32| f64::from(n >> shift & 255);
    let light = (0.2126 * part(16) + 0.7152 * part(8) + 0.0722 * part(0)) / 255.0;
    if light < 0.38 { "#e9e7f2".into() } else { format!("#{hex}") }
}

fn brand(urls: &[String], title: &str, size: u32) -> Option<AnyView> {
    BRANDS.with(|b| {
        let all = b.get()?;
        let mark = &all["brands"][brand_for(all, urls, title)?];
        if let Some(src) = mark["img"].as_str() {
            return Some(view! { <img src=src.to_string() width=size height=size alt="" style="object-fit:contain;border-radius:3px" /> }.into_any());
        }
        let (d, fill) = (mark["p"].as_str()?.to_string(), colour(mark["c"].as_str().unwrap_or("b4a0ff")));
        Some(view! { <svg viewBox="0 0 24 24" fill=fill width=size height=size aria-hidden="true"><path d=d /></svg> }.into_any())
    })
}

/// The mark in front of an account: of its site, a drawing, or its first letter.
pub fn avatar(urls: &[String], title: &str, big: bool, or: &'static str) -> impl IntoView + use<> {
    let mark = brand(urls, title, if big { 24 } else { 17 });
    let class = format!("mark{}{}", if big { " big" } else { "" }, if mark.is_some() { " dim" } else { "" });
    let letter = title.trim().chars().next().unwrap_or('?').to_uppercase().to_string();
    let inside = mark.unwrap_or_else(|| if or.is_empty() { letter.into_any() } else { icon(or, if big { 22 } else { 16 }).into_any() });
    view! { <span class=class>{inside}</span> }
}

// ---- buttons

pub fn button(label: &'static str, class: &'static str, ico: &'static str, f: impl Fn() + 'static) -> impl IntoView {
    view! {
        <button type="button" class=format!("btn {class}") on:click=move |_| f()>
            {(!ico.is_empty()).then(|| icon(ico, 16))}
            <span>{label}</span>
        </button>
    }
}

pub fn icon_button(ico: &'static str, title: impl Into<String>, class: &'static str, f: impl Fn() + 'static) -> impl IntoView {
    let title = title.into();
    view! { <button type="button" class=format!("icon {class}") title=title.clone() aria-label=title on:click=move |_| f()>{icon(ico, 16)}</button> }
}

pub fn spinner() -> impl IntoView {
    view! { <span class="spin" role="progressbar"></span> }
}

/// A button that does something which takes a while, and says so meanwhile.
pub fn work(busy: RwSignal<bool>, label: &'static str, at_work: &'static str, ico: &'static str) -> impl Fn() -> AnyView {
    move || {
        if busy.get() {
            return view! { {spinner()}<span>{at_work}</span> }.into_any();
        }
        view! { {(!ico.is_empty()).then(|| icon(ico, 16))}<span>{label}</span> }.into_any()
    }
}

pub fn empty(ico: &'static str, title: &'static str, text: impl Into<String>, more: impl IntoView + 'static) -> AnyView {
    view! {
        <div class="empty">
            <span class="mark big dim">{icon(ico, 22)}</span>
            <p class="title">{title}</p>
            <p class="hint">{text.into()}</p>
            {more}
        </div>
    }.into_any()
}

pub fn gate(ico: &'static str, title: impl Into<String>, text: impl Into<String>, more: impl IntoView + 'static) -> AnyView {
    view! {
        <div class="gate">
            <span class="mark huge">{icon(ico, 28)}</span>
            <h2>{title.into()}</h2>
            <p class="hint">{text.into()}</p>
            {more}
        </div>
    }.into_any()
}

pub fn waits(text: &'static str) -> AnyView {
    view! { <p class="hint wait">{spinner()}{text}</p> }.into_any()
}

/// A line in a group: what it is, more about it, and what can be done.
pub fn line(name: impl Into<String>, text: impl Into<String>, right: impl IntoView + 'static) -> impl IntoView {
    let text = text.into();
    view! {
        <div class="field">
            <div class="grow">
                <span class="title">{name.into()}</span>
                {(!text.is_empty()).then(|| view! { <span class="hint">{text}</span> })}
            </div>
            {right}
        </div>
    }
}

pub fn toggle(title: &'static str, text: &'static str, on: bool, f: impl Fn(bool) + 'static) -> impl IntoView {
    view! {
        <label class="field">
            <span class="grow">
                <span class="title">{title}</span>
                {(!text.is_empty()).then(|| view! { <span class="hint">{text}</span> })}
            </span>
            <input type="checkbox" role="switch" class="switch" prop:checked=on on:change=move |e| f(event_target_checked(&e)) />
        </label>
    }
}

// ---- fields

pub type Text = RwSignal<String>;

/// A field for a secret, with an eye to show or hide what is typed.
pub fn secret(value: Text, shown: RwSignal<bool>, hint: &'static str, label: &'static str, complete: &'static str) -> impl IntoView {
    let field = NodeRef::<html::Input>::new();
    let title = move || if shown.get() { "Hide" } else { "Show" };
    view! {
        <span class="secret">
            <input node_ref=field class="input" type=move || if shown.get() { "text" } else { "password" } autocomplete=complete spellcheck="false" placeholder=first(hint, " ").to_string()
                aria-label=(!label.is_empty()).then_some(label) bind:value=value />
            <button type="button" class="icon" tabindex="-1" title=title aria-label=title on:click=move |_| {
                shown.update(|s| *s = !*s);
                if let Some(f) = field.get_untracked() { let _ = f.focus(); }
            }>{move || icon(if shown.get() { "eyeoff" } else { "eye" }, 16)}</button>
        </span>
    }
}

/// The field to search with. enter: what the arrows and Enter do.
pub fn search(desk: Desk, at: NodeRef<html::Input>, typed: impl Fn() + 'static) -> impl IntoView {
    view! {
        <div class="search">
            {icon("search", 16)}
            <input node_ref=at class="input" placeholder="Search" aria-label="Search" autocomplete="off" spellcheck="false" prop:value=move || desk.query.get()
                on:input=move |e| { desk.query.set(event_target_value(&e)); typed() } />
        </div>
    }
}

/// A password with its numbers and other characters easy to tell apart.
pub fn pretty(text: &str) -> impl IntoView + use<> {
    let kind = |c: char| if c.is_ascii_digit() { "num" } else if c.is_ascii_alphabetic() { "" } else { "sym" };
    let mut parts: Vec<(&'static str, String)> = Vec::new();
    for c in text.chars() {
        match parts.last_mut() {
            Some((k, part)) if *k == kind(c) => part.push(c),
            _ => parts.push((kind(c), c.into())),
        }
    }
    parts.into_iter().map(|(k, part)| view! { <span class=k>{part}</span> }).collect_view()
}

/// A code, with a ring that runs empty.
pub fn code(desk: Desk, id: i64) -> impl IntoView {
    desk.show_code(id);
    let now = Memo::new(move |_| desk.code_now(id));
    let left = move || now.get().map_or(0.0, |c| c.2).to_string();
    view! {
        <span class="code" class:soon=move || now.get().is_some_and(|c| c.1 <= 5.0 && c.2 > 0.0)>
            <span class="ring" style=("--left", left)></span>
            <span data-code=id>{move || now.get().map_or_else(|| "••• •••".into(), |c| c.0)}</span>
        </span>
    }
}

// ---- over the page

/// Messages and questions.
pub fn over(desk: Desk) -> impl IntoView {
    let toast = move || desk.toast.get().map(|t| view! {
        <div class="toast" class:bad=t.bad role="status">{icon(if t.bad { "alert" } else { "check" }, 15)}<span>{t.text}</span></div>
    });
    let question = move || desk.question.get().map(|q| {
        let at = NodeRef::<html::Dialog>::new();
        Effect::new(move |_| {
            if let Some(d) = at.get() {
                let _ = d.show_modal();
            }
        });
        view! {
            <dialog node_ref=at class="dialog" on:cancel=move |e: ev::Event| { e.prevent_default(); desk.answer(false) }>
                <h2>{q.title}</h2>
                <p class="hint">{q.text}</p>
                <div class="actions">
                    {button("Cancel", "", "", move || desk.answer(false))}
                    {button(q.yes, "danger", "", move || desk.answer(true))}
                </div>
            </dialog>
        }
    });
    view! { {toast}{question} }
}

/// A new version waits until nobody has a page open.
pub fn new_version(desk: Desk, restart: impl Fn() + 'static + Clone + Send + Sync) -> impl IntoView {
    let there = Memo::new(move |_| desk.state.with(|s| s.as_ref().is_some_and(|s| s.update)));
    view! {
        <Show when=move || there.get()>
            <div class="strip"><span>"A new version is ready"</span>{button("Restart", "", "", restart.clone())}</div>
        </Show>
    }
}

pub async fn restart() -> Result<()> {
    super::tell("restart", serde_json::json!([])).await
}

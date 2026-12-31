//! Changes an account, or makes one.

use super::kit::{Text, button, icon_button, secret, work};
use super::{Desk, ask, tell};
use crate::api;
use crate::state::{Made, State};
use anyhow::{Result, bail};
use espcrypt_shared::link::Link;
use espcrypt_shared::passwords::{Account, Field, Totp};
use espcrypt_shared::util::unb32;
use leptos::ev;
use leptos::html;
use leptos::prelude::*;
use serde_json::json;
use std::rc::Rc;
use wasm_bindgen_futures::spawn_local;

fn text(s: &str) -> Text {
    RwSignal::new(s.into())
}

fn value(t: Text) -> String {
    t.with_untracked(|t| t.trim().into())
}

/// What a site gives for one-time codes: the key, or a whole otpauth link.
fn read_totp(typed: &str, old: Option<&Totp>) -> Result<Option<Totp>> {
    let typed = typed.trim();
    if typed.is_empty() {
        return Ok(None);
    }
    // What was there already stays as it is, also when it is unusual.
    if let Some(old) = old.filter(|o| o.secret == typed) {
        return Ok(Some(old.clone()));
    }
    let usual = Totp { algorithm: "SHA1".into(), digits: 6, period: 30, ..Default::default() };
    let mut t = Totp { secret: typed.into(), ..old.cloned().unwrap_or(usual) };
    let start = typed.to_ascii_lowercase();
    if start.starts_with("otpauth:") {
        if !start.starts_with("otpauth://totp/") {
            bail!("Only codes that change with the time work here");
        }
        let Some(l) = Link::parse(typed) else { bail!("This 2FA link is not valid") };
        let n = |name: &str, or: i64| l.get(name).parse().ok().filter(|n| *n > 0).unwrap_or(or);
        let algorithm = match l.get("algorithm") {
            "" => "SHA1".into(),
            a => a.to_uppercase().replace('-', ""),
        };
        t = Totp { secret: l.get("secret").into(), algorithm, digits: n("digits", 6), period: n("period", 30) };
    }
    t.secret.retain(|c| !c.is_whitespace() && c != '-');
    t.secret = t.secret.trim_end_matches('=').to_uppercase();
    match unb32(&t.secret) {
        None => bail!("This 2FA key is not valid"),
        Some(b) if b.len() < 5 => bail!("This 2FA key is too short"),
        Some(_) => Ok(Some(t)),
    }
}

/// The espvault can be locked meanwhile: what was typed is not lost for it.
async fn save(a: &Account) -> Result<i64> {
    let e = match ask("save", json!([a])).await {
        Ok(id) => return Ok(id),
        Err(e) => e,
    };
    let st: State = ask("state", json!([])).await?;
    if !st.locked() {
        return Err(e);
    }
    if !st.by_app() {
        bail!("Your espvault is locked. Unlock it in the espcrypt app and save again");
    }
    tell("approve", json!([])).await?;
    ask("save", json!([a])).await
}

fn labelled(label: &'static str, field: impl IntoView + 'static) -> impl IntoView {
    view! { <label class="lab"><span>{label}</span>{field}</label> }
}

fn input(value: Text, hint: &'static str) -> impl IntoView {
    view! { <input class="input" autocomplete="off" spellcheck="false" placeholder=hint bind:value=value /> }
}

/// A list that grows. Each line has a number of its own, so that the others stay
/// when one goes away.
#[derive(Clone, Copy)]
struct Lines {
    all: RwSignal<Vec<(u32, Text, Text)>>,
    next: StoredValue<u32>,
}

impl Lines {
    fn new(all: impl Iterator<Item = (String, String)>) -> Lines {
        let l = Lines { all: RwSignal::default(), next: StoredValue::new(0) };
        all.for_each(|(a, b)| l.add(&a, &b));
        l
    }

    fn add(self, a: &str, b: &str) {
        let n = self.next.get_value();
        self.next.set_value(n + 1);
        self.all.update(|l| l.push((n, text(a), text(b))));
    }

    fn remove(self, n: u32) {
        self.all.update(|l| l.retain(|(k, ..)| *k != n));
    }

    fn values(self) -> Vec<(String, String)> {
        self.all.with_untracked(|l| l.iter().map(|(_, a, b)| (value(*a), value(*b))).collect())
    }
}

/// done: gets the number of the account, 0 when nothing was saved.
pub fn account(desk: Desk, full: Account, done: impl Fn(i64) + 'static) -> impl IntoView {
    let (title, username, email, folder) = (text(&full.title), text(&full.username), text(&full.email), text(&full.folder));
    let (password, key, notes) = (text(&full.password), text(full.totp.as_ref().map_or("", |t| &t.secret)), text(&full.notes));
    let (shown, key_shown) = (RwSignal::new(false), RwSignal::new(false));
    let (busy, making, error) = (RwSignal::new(false), RwSignal::new(false), RwSignal::new(String::new()));
    let sites = Lines::new(full.urls.iter().map(|u| (u.clone(), String::new())));
    if full.urls.is_empty() {
        sites.add("", "");
    }
    let extra = Lines::new(full.fields.iter().map(|f| (f.name.clone(), f.value.clone())));
    let (title_at, name_at) = (NodeRef::<html::Input>::new(), NodeRef::<html::Input>::new());
    let named = !full.title.is_empty();
    Effect::new(move |_| {
        if let Some(f) = if named { name_at.get() } else { title_at.get() } {
            let _ = f.focus();
        }
    });
    // The first field of a line that somebody adds gets the focus.
    let fresh = move |e: &str| {
        let e = format!("{e} > :last-child input");
        request_animation_frame(move || {
            let f = document().query_selector(&e).ok().flatten().and_then(|f| wasm_bindgen::JsCast::dyn_into::<web_sys::HtmlElement>(f).ok());
            if let Some(f) = f {
                let _ = f.focus();
            }
        });
    };
    let make = move |_| {
        making.set(true);
        spawn_local(async move {
            match ask::<Made>("generate", json!([24, true, true])).await {
                Ok(m) => {
                    password.try_set(m.password);
                    shown.try_set(true);
                    desk.say(if m.source == "chip" { "Made by the chip of your espvault" } else { "Made by the browser" }, false);
                }
                Err(e) => drop(error.try_set(api::says(&e))),
            }
            making.try_set(false);
        });
    };
    let done = Rc::new(done);
    let cancel = done.clone();
    let id = full.id;
    let had_fields = !full.fields.is_empty();
    let full = StoredValue::new(full);
    let send = move |e: ev::SubmitEvent| {
        e.prevent_default();
        if busy.get_untracked() {
            return;
        }
        error.set(String::new());
        if value(title).is_empty() {
            error.set("Give the account a name".into());
            if let Some(f) = title_at.get_untracked() {
                let _ = f.focus();
            }
            return;
        }
        let full = full.get_value();
        let totp = match read_totp(&key.get_untracked(), full.totp.as_ref()) {
            Ok(t) => t,
            Err(e) => return error.set(api::says(&e)),
        };
        let a = Account {
            title: value(title),
            username: value(username),
            email: value(email),
            password: password.get_untracked(),
            notes: notes.get_untracked(),
            folder: value(folder),
            totp,
            urls: sites.values().into_iter().map(|(u, _)| u).filter(|u| !u.is_empty()).collect(),
            fields: extra.values().into_iter().filter(|(n, v)| !n.is_empty() || !v.is_empty()).map(|(name, value)| Field { name, value }).collect(),
            ..full
        };
        busy.set(true);
        let done = done.clone();
        spawn_local(async move {
            let out = save(&a).await;
            busy.try_set(false);
            match out {
                Ok(id) => {
                    desk.say(if a.id != 0 { "Saved" } else { "Account added" }, false);
                    done(id);
                }
                Err(e) => drop(error.try_set(api::says(&e))),
            }
        });
    };
    let site_line = move |(n, url, _): (u32, Text, Text)| {
        let remove = move || {
            sites.remove(n);
            if sites.all.with_untracked(Vec::is_empty) {
                sites.add("", "");
            }
        };
        view! {
            <div class="line">
                <input class="input" autocomplete="off" spellcheck="false" placeholder="github.com" aria-label="Website" bind:value=url />
                {icon_button("close", "Remove", "", remove)}
            </div>
        }
    };
    let extra_line = move |(n, name, value): (u32, Text, Text)| view! {
        <div class="line two">
            <input class="input" autocomplete="off" spellcheck="false" placeholder="Name" aria-label="Name of the field" bind:value=name />
            <input class="input" autocomplete="off" spellcheck="false" placeholder="Value" aria-label="Value of the field" bind:value=value />
            {icon_button("close", "Remove", "", move || extra.remove(n))}
        </div>
    };
    let tags = desk.tags().into_iter().map(|t| view! { <option value=t></option> }).collect_view();
    view! {
        <form class="form" autocomplete="off" on:submit=send>
            {labelled("Name", view! { <input node_ref=title_at class="input" maxlength="128" autocomplete="off" spellcheck="false" placeholder="e.g. GitHub" bind:value=title /> })}
            <div class="lab"><span>"Website"</span>
                <div class="list" id="sites"><For each=move || sites.all.get() key=|l| l.0 children=site_line /></div>
                {button("Another website", "quiet small", "", move || { sites.add("", ""); fresh("#sites") })}
            </div>
            <div class="pair">
                {labelled("Username", view! { <input node_ref=name_at class="input" autocomplete="off" spellcheck="false" bind:value=username /> })}
                {labelled("Email", input(email, ""))}
            </div>
            <div class="lab"><span>"Password"</span>
                <div class="line">
                    {secret(password, shown, "", "Password", "new-password")}
                    <button type="button" class="icon boxed" title="Make a strong password" aria-label="Make a strong password" disabled=move || making.get() on:click=make>{super::kit::icon("dice", 16)}</button>
                </div>
            </div>
            <div class="lab"><span>"One-time code secret"</span>{secret(key, key_shown, "Optional: the key behind the QR code", "One-time code secret", "off")}</div>
            {labelled("Tag", view! { <input class="input" list="tags" autocomplete="off" spellcheck="false" placeholder="Optional, e.g. Work" bind:value=folder /> })}
            <datalist id="tags">{tags}</datalist>
            {labelled("Notes", view! { <textarea class="input" rows="3" bind:value=notes></textarea> })}
            <div class="lab">
                {had_fields.then(|| view! { <span>"More fields"</span> })}
                <div class="list" id="extra"><For each=move || extra.all.get() key=|l| l.0 children=extra_line /></div>
                {button("Add a field", "quiet small", "", move || { extra.add("", ""); fresh("#extra") })}
            </div>
            <div class="foot">
                <p class="err" role="alert">{move || error.get()}</p>
                <div class="actions">
                    <button type="button" class="btn" disabled=move || busy.get() on:click=move |_| cancel(0)><span>"Cancel"</span></button>
                    <button type="submit" class="btn primary grow" disabled=move || busy.get()>{work(busy, if id != 0 { "Save" } else { "Add account" }, "Saving…", "")}</button>
                </div>
            </div>
        </form>
    }
}

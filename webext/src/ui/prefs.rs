//! The settings of the extension.

use super::kit::{button, icon_button, line, toggle, work};
use super::parts::connection;
use super::{Desk, choose};
use crate::api;
use crate::direct::Direct;
use crate::settings::Settings;
use crate::usb;
use anyhow::Result;
use leptos::prelude::*;
use serde_json::{Value, json};
use wasm_bindgen_futures::spawn_local;

/// What the settings show and is not a setting.
#[derive(Clone)]
struct About {
    s: Settings,
    keys: Vec<(String, String)>,
    everywhere: bool,
}

async fn read() -> About {
    let all = api::ask("commands.getAll", json!([])).await.unwrap_or_default();
    let key = |k: &Value| (api::text(&k["name"]).to_string(), api::text(&k["shortcut"]).to_string());
    About { s: Settings::read().await, keys: all.as_array().into_iter().flatten().map(key).collect(), everywhere: api::every_site().await }
}

fn head(text: &'static str) -> impl IntoView {
    view! { <div class="head">{text}</div> }
}

fn select<F: Fn(String) + 'static>(options: Vec<(&'static str, &'static str)>, now: &str, label: &'static str, f: F) -> impl IntoView + use<F> {
    let options = options.into_iter().map(|(v, t)| view! { <option value=v selected=v == now>{t}</option> }).collect_view();
    view! { <select class="input" aria-label=label on:change=move |e| f(event_target_value(&e))>{options}</select> }
}

/// The page of the browser where the keys are changed, when there is one.
fn change_keys() -> Option<impl Fn()> {
    let own = api::has("commands.openShortcutSettings");
    if api::safari() || (api::firefox() && !own) {
        return None;
    }
    let firefox = api::firefox();
    Some(move || {
        let _ = if firefox {
            api::begin("commands.openShortcutSettings", &[])
        } else {
            api::begin("tabs.create", &[api::js(&json!({ "url": "chrome://extensions/shortcuts" }))])
        };
    })
}

fn friendly(e: &anyhow::Error) -> String {
    let text = e.to_string().to_lowercase();
    if ["busy", "in use", "another program"].iter().any(|p| text.contains(p)) {
        return "The USB port is in use. Close the espcrypt app or the other program that has it, and try again.".into();
    }
    api::says(e)
}

pub fn view(desk: Desk) -> impl IntoView {
    let about = RwSignal::new(None::<About>);
    let again = move || spawn_local(async move {
        let a = read().await;
        about.try_set(Some(a));
    });
    again();
    let now = Memo::new(move |_| desk.state.get());
    let what = move || now.with(|s| s.as_ref().map(|s| connection(desk, s)));
    let m = api::manifest();
    let version = if m["version_name"].is_string() { &m["version_name"] } else { &m["version"] };
    let version = format!("espcrypt extension {}", api::text(version));
    view! {
        <div class="settings">
            {move || about.get().map(|a| websites(desk, a, again))}
            {head("Connection")}
            {what}
            {move || about.get().map(|a| connecting(desk, a.s, again))}
            <p class="hint" style="margin:14px 4px">{version}</p>
        </div>
    }
}

fn websites(desk: Desk, a: About, again: impl Fn() + Copy + 'static) -> impl IntoView {
    let set = move |f: Box<dyn FnOnce(&mut Settings)>| desk.act(async move {
        let out = choose(desk, false, f).await;
        again();
        out
    });
    let allow = move || {
        let asked = api::ask_every_site();
        desk.act(async move {
            api::done(asked?).await?;
            again();
            Ok(())
        });
    };
    let allow = (!a.everywhere).then(|| line("Not on every website yet", "The browser only lets espcrypt work where you allowed it", button("Allow everywhere", "primary", "", allow)));
    let never = a.s.never.iter().map(|site| {
        let name = site.clone();
        let remove = move || {
            let name = name.clone();
            set(Box::new(move |s| s.never.retain(|n| *n != name)));
        };
        line(site.clone(), "Never asked here", icon_button("close", format!("Ask again on {site}"), "", remove))
    }).collect_view();
    let key = |name: &str, text: &'static str| {
        let now = a.keys.iter().find(|(n, _)| n == name).map(|(_, k)| k.clone()).filter(|k| !k.is_empty());
        line(text, "", view! { <kbd>{now.unwrap_or_else(|| "Not set".into())}</kbd> })
    };
    view! {
        {head("On websites")}
        <div class="group">
            {allow}
            {toggle("Show logins in the page", "A menu under a login field, for the accounts of that site", a.s.menu, move |v| set(Box::new(move |s| s.menu = v)))}
            {toggle("Keep passkeys on your espvault", "When a website makes or asks for a passkey, espcrypt comes before the browser", a.s.passkeys, move |v| set(Box::new(move |s| s.passkeys = v)))}
            {toggle("Ask to save a login", "After you typed one that espcrypt does not know yet", a.s.ask, move |v| set(Box::new(move |s| s.ask = v)))}
            {never}
        </div>
        {head("Keyboard")}
        <div class="group">
            {key("_execute_action", "Open the panel")}
            {key("fill-login", "Fill the login of this page")}
            {change_keys().map(|f| line("Other keys", "The browser has its own page for this", button("Change", "", "", f)))}
        </div>
    }
}

fn connecting(desk: Desk, s: Settings, again: impl Fn() + Copy + 'static) -> AnyView {
    let set = move |f: Box<dyn FnOnce(&mut Settings)>| desk.act(async move {
        let out = choose(desk, true, f).await;
        again();
        out
    });
    if api::safari() {
        return view! { <div class="group">{line("With the espcrypt app", "The app has the espvault. Nothing is kept in the browser", ())}</div> }.into_any();
    }
    let text = match s.mode.as_str() {
        "auto" => "Without the app this browser connects by itself",
        "manager" => "Nothing is kept in the browser",
        _ => "The app cannot use the same USB port meanwhile",
    };
    let modes = vec![("auto", "With the app when it is there"), ("manager", "Only with the app"), ("direct", "Never with the app")];
    let mode = select(modes, &s.mode, "Reach the espvault", move |v| set(Box::new(move |s| s.mode = v)));
    view! {
        <div style="height:6px"></div>
        <div class="group">{line("Reach the espvault", text, mode)}</div>
        {(s.mode != "manager").then(|| without_app(desk, s, set, again))}
    }.into_any()
}

fn without_app(desk: Desk, s: Settings, set: impl Fn(Box<dyn FnOnce(&mut Settings)>) + Copy + 'static, again: impl Fn() + Copy + 'static) -> impl IntoView {
    let error = RwSignal::new(String::new());
    let pairing = RwSignal::new(false);
    let has_usb = espcrypt_browser::port::serial().is_some();
    let paired = s.pairing.is_some();
    // The list of USB devices only opens from a click in a full page.
    let run = move |f: std::pin::Pin<Box<dyn Future<Output = Result<()>>>>| {
        error.set(String::new());
        spawn_local(async move {
            if let Err(e) = f.await {
                error.try_set(friendly(&e));
            }
        });
    };
    let own = s.clone();
    let pair = move |_| {
        let own = Settings { link: "usb".into(), pairing: None, ..own.clone() };
        run(Box::pin(async move {
            if usb::known().await.is_empty() {
                usb::choose().await?;
            }
            pairing.try_set(true);
            let got = Direct::new(own).pair("Browser").await;
            pairing.try_set(false);
            let got = got?;
            choose(desk, true, |s| {
                s.link = "wifi".into();
                s.host = format!("espcrypt-{}.local", got.device_id.to_lowercase());
                s.pairing = Some(got);
            }).await?;
            desk.say("This browser is paired", false);
            again();
            Ok(())
        }));
    };
    let pick = move || run(Box::pin(async move {
        usb::choose().await?;
        choose(desk, true, |s| s.link = "usb".into()).await?;
        again();
        Ok(())
    }));
    let forget = move || spawn_local(async move {
        if desk.confirmed("Forget the pairing?", "To use Wi-Fi again you pair this browser over USB.", "Forget").await {
            set(Box::new(|s| {
                s.pairing = None;
                s.host = String::new();
            }));
        }
    });
    let mut over = vec![("wifi", "Wi-Fi")];
    if has_usb || s.link == "usb" {
        over.push(("usb", "USB"));
    }
    let usb = if has_usb {
        line("USB", "Choose the espvault once in the list of the browser", button("Choose", "", "usb", pick)).into_any()
    } else {
        line("USB", "This version of the browser cannot use it, and pairing for Wi-Fi goes over USB. With the espcrypt app you need neither", ()).into_any()
    };
    let wifi = view! {
        {paired.then(|| button("Forget", "quiet danger", "", forget))}
        {has_usb.then(|| view! { <button type="button" class="btn" disabled=move || pairing.get() on:click=pair>{work(pairing, if paired { "Pair again" } else { "Pair" }, "Pairing…", "wifi")}</button> })}
    };
    let text = if paired { "This browser is paired with your espvault" } else { "Paired once over USB; say yes on the espvault when it asks" };
    let host = view! {
        <input class="input" value=s.host.clone() placeholder="espcrypt-….local" aria-label="Wi-Fi address" spellcheck="false"
            on:change=move |e| { let v = event_target_value(&e).trim().to_string(); set(Box::new(move |s| s.host = v)) } />
    };
    let minutes = view! {
        <input class="input" type="number" min="1" max="120" value=s.auto_lock.to_string() aria-label="Minutes"
            on:change=move |e| { let v = event_target_value(&e).parse::<f64>().unwrap_or(5.0).clamp(1.0, 120.0) as u32; set(Box::new(move |s| s.auto_lock = v)) } />
    };
    view! {
        {head("Without the app")}
        <div class="group">
            {line("Over", "", select(over, &s.link, "Connect over", move |v| set(Box::new(move |s| s.link = v))))}
            {usb}
            {line("Wi-Fi", text, wifi)}
            {paired.then(|| line("Wi-Fi address", "A name or an IP address", host))}
            {line("Forget passwords after", "Minutes. They are only in memory, and also gone when the browser closes", minutes)}
        </div>
        <p class="err" role="alert">{move || error.get()}</p>
    }
}

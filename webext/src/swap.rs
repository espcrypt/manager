//! A new password for an account, made on the site and saved in one go.
//!
//! This knows how far it is, for each tab. The script in the page tells what is
//! on it and shows the next step in a card. Nothing goes to the page before
//! somebody clicks in that card, and only to a page of the site of the account.

use crate::api;
use crate::background::{account, bg};
use crate::once::Once;
use crate::site::{address, registrable, same, site};
use crate::state::View;
use crate::websites::{self, Frame};
use crate::words;
use anyhow::{Context, Result, bail};
use espcrypt_browser::wait::{now, secs, within};
use espcrypt_shared::passwords::{Account, Field};
use futures_util::future::{join, join_all};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

// The new password is on the espvault before the site gets it, so it cannot be
// lost; the old one stays there afterwards.
const PENDING: &str = "New password, not confirmed yet";
const TRIED: &str = "New password, tried before";
const PREVIOUS: &str = "Previous password";

fn value(a: &Account, name: &str) -> String {
    a.fields.iter().find(|f| f.name == name).map(|f| f.value.clone()).unwrap_or_default()
}

/// Takes these fields away and puts one at the end, when it holds something.
fn with(mut a: Account, without: &[&str], name: &str, value: String) -> Account {
    a.fields.retain(|f| !without.contains(&f.name.as_str()));
    if !value.is_empty() {
        a.fields.push(Field { name: name.into(), value });
    }
    a
}

/// One that was tried before stays too, until it is known which one it is.
fn begun(a: Account, fresh: &str) -> Account {
    let before = value(&a, PENDING);
    with(with(a, &[PENDING], TRIED, before), &[], PENDING, fresh.into())
}

fn finished(a: Account) -> Result<Account> {
    let fresh = value(&a, PENDING);
    if fresh.is_empty() {
        bail!("The new password is not on your espvault any more");
    }
    let old = a.password.clone();
    Ok(Account { password: fresh, ..with(a, &[PENDING, TRIED, PREVIOUS], PREVIOUS, old) })
}

fn dropped(a: Account) -> Account {
    with(a, &[PENDING, TRIED], "", String::new())
}

fn undone(a: Account) -> Result<Account> {
    let old = value(&a, PREVIOUS);
    if old.is_empty() {
        bail!("The previous password is not on your espvault any more");
    }
    let fresh = a.password.clone();
    Ok(Account { password: old, ..with(a, &[PENDING, TRIED, PREVIOUS], PENDING, fresh) })
}

// ---- where a password is changed

/// Sites that do not tell where it is, by /.well-known/change-password.
const KNOWN: [(&str, &str); 19] = [
    ("google.com", "https://myaccount.google.com/signinoptions/password"),
    ("live.com", "https://account.live.com/password/change"),
    ("apple.com", "https://account.apple.com/account/manage/section/security"),
    ("facebook.com", "https://accountscenter.facebook.com/password_and_security"),
    ("instagram.com", "https://accountscenter.instagram.com/password_and_security"),
    ("x.com", "https://x.com/settings/password"),
    ("linkedin.com", "https://www.linkedin.com/psettings/change-password"),
    ("netflix.com", "https://www.netflix.com/password"),
    ("spotify.com", "https://www.spotify.com/account/change-password/"),
    ("paypal.com", "https://www.paypal.com/myaccount/security/password/change"),
    ("dropbox.com", "https://www.dropbox.com/account/security"),
    ("github.com", "https://github.com/settings/security"),
    ("gitlab.com", "https://gitlab.com/-/user_settings/password/edit"),
    ("adobe.com", "https://account.adobe.com/security"),
    ("wordpress.com", "https://wordpress.com/me/security/password"),
    ("twitch.tv", "https://www.twitch.tv/settings/security"),
    ("reddit.com", "https://www.reddit.com/settings/account"),
    ("cloudflare.com", "https://dash.cloudflare.com/profile/authentication"),
    ("atlassian.com", "https://id.atlassian.com/manage-profile/security"),
];

/// Whether it is there, and where that ended.
async fn answers(url: String) -> Option<(bool, String)> {
    let stop = web_sys::AbortController::new().ok()?;
    let how = api::js(&json!({ "credentials": "omit", "redirect": "follow", "cache": "no-store" }));
    let _ = js_sys::Reflect::set(&how, &"signal".into(), &stop.signal());
    let out = within(secs(4), api::fetch(&url, &how)).await.and_then(Result::ok);
    let out = out.map(|r| (api::get(&r, "ok").is_truthy(), api::get(&r, "url").as_string().unwrap_or_default()));
    // What is on the page does not matter.
    stop.abort();
    out
}

/// Whether an account has a website where a password can be changed.
pub fn has_site(urls: &[String]) -> bool {
    urls.iter().filter_map(|u| address(u)).any(|u| matches!(u.protocol().as_str(), "http:" | "https:"))
}

/// Where the password of an account is changed. True: that is known, and not only
/// the first page of the site.
async fn password_page(a: &View) -> Result<(String, bool)> {
    let urls: Vec<_> = a.urls.iter().filter_map(|u| address(u)).filter(|u| matches!(u.protocol().as_str(), "http:" | "https:")).collect();
    let home = urls.iter().find(|u| u.protocol() == "https:").or(urls.first()).context("This account has no website")?;
    let own = site(&home.href());
    if let Some((_, url)) = KNOWN.iter().find(|(s, _)| *s == own) {
        return Ok(((*url).into(), true));
    }
    if home.protocol() == "https:" {
        // The login can be at an address of its own, that does not know it.
        let mut places = vec![home.origin()];
        if home.port().is_empty() && own.contains('.') {
            places.extend([format!("https://{own}"), format!("https://www.{own}")].into_iter().filter(|p| *p != home.origin()));
        }
        let known = join_all(places.iter().map(|p| {
            // A site that says yes to everything says nothing.
            let page = answers(format!("{p}/.well-known/change-password"));
            join(page, answers(format!("{p}/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200")))
        })).await;
        let is = |(page, nonsense): &(Option<(bool, String)>, Option<(bool, String)>)| {
            page.as_ref().is_some_and(|(ok, url)| *ok && registrable(&crate::site::host_of(url)) == own) && nonsense.as_ref().is_some_and(|n| !n.0)
        };
        if let Some(at) = known.iter().position(is) {
            return Ok((format!("{}/.well-known/change-password", places[at]), true));
        }
    }
    Ok((home.origin(), false))
}

// ---- how far it is

const FOR: f64 = 30.0 * 60_000.0;

/// A change that somebody is at, in a tab.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Change {
    id: i64,
    title: String,
    name: String,
    has_totp: bool,
    urls: Vec<String>,
    url: String,
    /// The page of it is known.
    sure: bool,
    /// "open", "start", "filled", "sent" or "done".
    phase: String,
    tries: usize,
    login: bool,
    /// The page said that all is well before anything was sent.
    good: bool,
    /// Since when the fields are gone.
    gone: f64,
    since: f64,
    at: f64,
}

fn name_of(tab: i64) -> String {
    format!("change-{tab}")
}

async fn changing(tab: i64) -> Option<Change> {
    let c: Change = serde_json::from_value(api::kept("session", &name_of(tab)).await).ok()?;
    (now() - c.at < FOR).then_some(c)
}

async fn keep(tab: i64, c: Change) -> Result<()> {
    api::keep("session", &name_of(tab), json!(Change { at: now(), ..c })).await
}

pub async fn end(tab: i64) {
    api::forget("session", &[&name_of(tab)]).await;
}

pub async fn any() -> bool {
    let all = api::ask("storage.session.get", json!([null])).await.unwrap_or_default();
    all.as_object().is_some_and(|all| all.iter().any(|(n, c)| n.starts_with("change-") && now() - c["at"].as_f64().unwrap_or(0.0) < FOR))
}

/// The new password of a change is on its way to the site.
pub async fn on_its_way(tab: i64) -> bool {
    changing(tab).await.is_some_and(|c| matches!(c.phase.as_str(), "sent" | "filled" | "done"))
}

/// Changes of which it is not known whether the site took them: names only.
pub async fn unfinished() -> Value {
    let v = api::kept("local", "unfinished").await;
    if v.is_object() { v } else { json!({}) }
}

async fn set_unfinished(id: i64, title: &str) -> Result<()> {
    let mut all = unfinished().await;
    if let Some(m) = all.as_object_mut() {
        if title.is_empty() {
            m.remove(&id.to_string());
        } else {
            m.insert(id.to_string(), json!({ "title": title, "at": now() }));
        }
    }
    api::keep("local", "unfinished", all).await
}

pub async fn start(id: i64, tab: Option<i64>) -> Result<()> {
    let a = account(id).await?;
    let (url, sure) = password_page(&a).await?;
    let c = Change { id, name: a.who().into(), title: a.title, has_totp: a.has_totp, urls: a.urls, url: url.clone(), sure, phase: "start".into(), ..Default::default() };
    match tab {
        Some(tab) => {
            keep(tab, c).await?;
            go(tab, &url).await
        }
        None => {
            let tab = api::ask("tabs.create", json!([{ "url": url }])).await?;
            keep(tab["id"].as_i64().unwrap_or(0), c).await
        }
    }
}

async fn go(tab: i64, url: &str) -> Result<()> {
    api::ask("tabs.update", json!([tab, { "url": url }])).await.map(drop)
}

/// The app opens the site with the number of the account behind it. Whoever makes
/// such a link gets no further than the question in the card.
pub async fn opened(tab: i64, url: &str) {
    let id = url.rsplit_once("#espcrypt-change=").and_then(|(_, n)| n.parse::<i64>().ok()).filter(|n| *n > 0);
    if let (Some(id), true, Some(u)) = (id, crate::site::is_web(url), api::parsed(url)) {
        let _ = keep(tab, Change { id, title: site(url), urls: vec![u.origin()], phase: "open".into(), ..Default::default() }).await;
    }
}

async fn frames(tab: i64, c: &Change) -> Vec<Frame> {
    let mut all = websites::look(tab, 1).await.unwrap_or_default();
    all.retain(|f| same(&c.urls, &f.url));
    all
}

/// What the card in the page shows.
pub async fn look(tab: &Value) -> Result<Value> {
    let id = tab["id"].as_i64().unwrap_or(0);
    let Some(mut c) = changing(id).await else { return Ok(json!({})) };
    let (title, name) = (c.title.clone(), c.name.clone());
    let card = |step: &str| Ok(json!({ "step": step, "title": title, "name": name }));
    if c.phase == "done" {
        if now() - c.at < 30_000.0 {
            return card("done");
        }
        end(id).await;
        return Ok(json!({}));
    }
    if c.phase == "open" {
        if !bg().current(true).await.open() {
            return card("locked");
        }
        if same(&account(c.id).await?.urls, api::text(&tab["url"])) {
            start(c.id, Some(id)).await?;
            return card("opening");
        }
        end(id).await;
        return Ok(json!({}));
    }
    let all = frames(id, &c).await;
    let form = all.iter().any(|f| f.form.is_some());
    if c.phase == "start" {
        if form {
            return card("form");
        }
        if c.has_totp && all.iter().any(|f| f.otp) {
            return card("code");
        }
        if all.iter().any(|f| f.login) {
            if !c.login {
                keep(id, Change { login: true, ..c }).await?;
            }
            return card("login");
        }
        if all.iter().any(|f| f.link.is_some()) {
            return card("link");
        }
        // Many sites go to their first page after the login.
        return card(if c.sure && c.login { "again" } else { "search" });
    }
    // Text that was there before says nothing.
    if !c.good && all.iter().any(|f| f.good) {
        if !bg().current(true).await.open() {
            return card("locked");
        }
        settle(c.id, true).await?;
        keep(id, Change { phase: "done".into(), ..c }).await?;
        return card("done");
    }
    if form == (c.gone > 0.0) {
        c.gone = if form { 0.0 } else { now() };
        keep(id, c.clone()).await?;
    }
    if c.gone > 0.0 {
        return card(if now() - c.gone > 2500.0 { "sure" } else { "sent" });
    }
    if c.phase == "filled" {
        return card("press");
    }
    card(if now() - c.since > 6000.0 { "refused" } else { "sent" })
}

thread_local! { static SETTLING: RefCell<HashMap<i64, Rc<Once<()>>>> = RefCell::default() }

/// The site took the new password, or it did not. A page that goes on meanwhile
/// asks for the same.
pub async fn settle(id: i64, fresh: bool) -> Result<()> {
    let once = SETTLING.with_borrow_mut(|s| s.entry(id).or_default().clone());
    once.run(async move {
        let b = bg().ready().await?;
        let full = b.reveal(id).await?;
        b.save(if fresh { finished(full)? } else { dropped(full) }).await?;
        set_unfinished(id, "").await
    }).await
}

async fn fill(tab: i64, c: Change) -> Result<()> {
    let all = frames(tab, &c).await;
    let frame = all.iter().find(|f| f.form.is_some()).context("There are no fields for a new password on this page")?;
    let form: words::Form = api::lenient(frame.form.clone().unwrap_or_default());
    let b = bg().ready().await?;
    let full = b.reveal(c.id).await?;
    let fresh = words::password_for(&b, &form, c.tries).await?;
    b.save(begun(full.clone(), &fresh)).await?;
    set_unfinished(c.id, &c.title).await?;
    let good = all.iter().any(|f| f.good);
    let next = Change { phase: "sent".into(), since: now(), good, gone: 0.0, tries: c.tries + 1, ..c.clone() };
    // Before the page can go on: the next one asks how far it is.
    keep(tab, next.clone()).await?;
    let done = frame.send(tab, json!({ "type": "change-fill", "current": full.password, "fresh": fresh })).await;
    let Some(done) = done else { return Ok(()) };
    if done["ok"] != true {
        // Nothing went to the site: as it was.
        b.save(full).await?;
        if c.phase == "start" {
            set_unfinished(c.id, "").await?;
        }
        keep(tab, Change { tries: c.tries + 1, ..c }).await?;
        bail!(if done["cut"] == true { "This site takes a shorter password; try again" } else { "The page changed; try again" });
    }
    if done["sent"] != true {
        keep(tab, Change { phase: "filled".into(), since: now(), ..next }).await?;
    }
    Ok(())
}

pub async fn step(tab: &Value, step: &str) -> Result<()> {
    let id = tab["id"].as_i64().unwrap_or(0);
    let c = changing(id).await.context("This took too long; start again")?;
    match step {
        "form" | "refused" | "press" => fill(id, c).await,
        "locked" => bg().open_for(tab).await.map(drop),
        "login" | "code" => {
            let gone = "There is no login on this page any more";
            let all = frames(id, &c).await;
            let frame = all.iter().find(|f| if step == "code" { f.otp } else { f.login }).context(gone)?;
            let message = if step == "code" {
                json!({ "type": "fill", "code": bg().ready().await?.code(c.id).await?.code })
            } else {
                json!({ "type": "fill", "secret": websites::secret(c.id, &frame.url).await? })
            };
            if !frame.send(id, message).await.is_some_and(|d| d["ok"] == true) {
                bail!(gone);
            }
            Ok(())
        }
        "link" => {
            let link = frames(id, &c).await.into_iter().find_map(|f| f.link).filter(|l| same(&c.urls, l)).context("That link is gone")?;
            go(id, &link).await
        }
        "again" => {
            let url = c.url.clone();
            keep(id, Change { login: false, ..c }).await?;
            go(id, &url).await
        }
        "yes" => {
            settle(c.id, true).await?;
            keep(id, Change { phase: "done".into(), ..c }).await
        }
        "no" => {
            settle(c.id, false).await?;
            end(id).await;
            Ok(())
        }
        "undo" => {
            let b = bg().ready().await?;
            b.save(undone(b.reveal(c.id).await?)?).await?;
            set_unfinished(c.id, &c.title).await?;
            keep(id, Change { phase: "filled".into(), good: true, gone: 1.0, ..c }).await
        }
        "stop" => {
            end(id).await;
            Ok(())
        }
        _ => bail!("Unknown request"),
    }
}

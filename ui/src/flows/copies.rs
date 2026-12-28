//! Copying, moving and mirroring to another server, for vaults and machines.

use super::server_title;
use super::vaults::At;
use crate::desk::{Desk, ask, starts};
use crate::icon;
use crate::kit::Menu;
use espcrypt_core::i18n::tr;
use espcrypt_core::server::{CONTAINERS, How, MACHINES, Stand, Twin, Way};
use espcrypt_core::t;

/// Something on a server.
#[derive(Clone)]
pub struct Item {
    pub kind: &'static str,
    pub at: At,
    pub id: String,
    pub name: String,
    /// What is busy meanwhile, see Desk::busy.
    pub busy: String,
}

fn is_copy(t: &Twin, server: &str, id: &str) -> bool {
    t.server == server && t.id == id
}

/// The mirrors that this is part of, as the copy or as the original.
fn twins(d: &Desk, kind: &str, server: &str, id: &str) -> Vec<Twin> {
    let mut list = d.app.twins();
    list.retain(|t| t.kind == kind && (is_copy(t, server, id) || t.note.server == server && t.note.item == id));
    list
}

fn stand(t: &Twin) -> String {
    match &t.stand {
        Stand::Same => t!("in sync").into(),
        Stand::Changed if t.note.auto => t!("syncs soon").into(),
        Stand::Changed => t!("changed since the last sync").into(),
        Stand::Open(_) if t.kind == MACHINES => t!("syncs after it is shut down").into(),
        Stand::Open(_) => t!("syncs after it is locked").into(),
        Stand::Syncing => t!("syncing…").into(),
        Stand::Conflict => t!("changed on both servers").into(),
        Stand::Gone => t!("the original is gone").into(),
        Stand::Failed(why) => tr(&crate::desk::clean_text(why)).into_owned(),
    }
}

/// What to say about the mirrors of this, and whether something is wrong.
pub fn about(d: &Desk, kind: &str, server: &str, id: &str) -> Option<(String, bool)> {
    let list = twins(d, kind, server, id);
    let one = |t: &Twin| {
        let what = if is_copy(t, server, id) { t!("mirror of the one on {0}", t.from_server) } else { t!("mirrored on {0}", t.server_name) };
        format!("{what}, {}", stand(t))
    };
    let wrong = list.iter().any(|t| matches!(t.stand, Stand::Conflict | Stand::Gone | Stand::Failed(_)));
    (!list.is_empty()).then(|| (list.iter().map(one).collect::<Vec<_>>().join(" · "), wrong))
}

/// What can be done with something when there are more servers.
pub fn menu(m: &mut Menu, d: &Desk, it: &Item) {
    let list = twins(d, it.kind, &it.at.id, &it.id);
    if !list.is_empty() {
        let auto = list.iter().all(|t| t.note.auto);
        if m.item(icon::SYNC, t!("Sync now")) {
            sync(d, it, list.clone());
        }
        if m.item(icon::CLOCK, if auto { t!("Only sync when I ask") } else { t!("Sync automatically") }) {
            set_auto(d, list.clone(), !auto);
        }
        if m.item(icon::X, t!("Stop the mirror")) {
            part(d, it, list.clone());
        }
    }
    if !d.app.many_servers() {
        return;
    }
    if m.item(icon::COPY, t!("Copy to another server")) {
        across(d, it, How::Copy);
    }
    if m.item(icon::SEND, t!("Move to another server")) {
        across(d, it, How::Move);
    }
    if list.is_empty() && m.item(icon::SYNC, t!("Mirror to another server")) {
        across(d, it, How::Mirror { auto: true });
    }
}

fn across(d: &Desk, it: &Item, how: How) {
    let it = it.clone();
    d.flow(move |d| {
        let mut servers = d.run("", |a| a.servers.list()).unwrap_or_default();
        servers.retain(|s| s.id != it.at.id);
        let to = match &servers[..] {
            [] => return d.toast(t!("Add another server first")),
            [one] => one.clone(),
            more => {
                let choices = more.iter().map(|s| (s.id.clone(), server_title(s))).collect();
                let Some(id) = d.choose(&t!("Which server for {0}?", it.name), choices, "", t!("Next")) else { return };
                let Some(s) = more.iter().find(|s| s.id == id) else { return };
                s.clone()
            }
        };
        let (name, from) = (&it.name, &it.at.name);
        let mut how = how;
        let said = match &mut how {
            How::Copy => {
                let why = t!("It goes there encrypted, through this computer, and is checked. The copy is one of its own: what changes in one does not change in the other.");
                if !d.ask(ask(t!("Copy {0} to {1}?", name, to.name), why, t!("Copy"))) {
                    return;
                }
                t!("{0} is on {1} too now", name, to.name)
            }
            How::Move => {
                let why = t!("It goes there encrypted, through this computer, and is checked. Only then it is deleted from {0}.", from);
                if !d.ask(ask(t!("Move {0} to {1}?", name, to.name), why, t!("Move"))) {
                    return;
                }
                t!("{0} is on {1} now", name, to.name)
            }
            How::Mirror { auto } => {
                let choices = vec![("auto".into(), t!("Automatic: while espcrypt runs and your espvault is unlocked").into()), ("hand".into(), t!("By hand: only when I choose Sync now").into())];
                let why = t!("There is a copy on both servers, and a change in one goes to the other. That happens while it is closed on every computer. Only what changed is sent, encrypted.");
                let Some(when) = d.choose(&t!("Mirror {0} to {1}", name, to.name), choices, why, t!("Start")) else { return };
                *auto = when == "auto";
                t!("{0} is mirrored on {1} now", name, to.name)
            }
        };
        let _busy = d.busy(&it.busy);
        if d.open_and("CopyAcrossServer", t!("Unlock your espvault to continue."), |a| a.copy_across(it.kind, &it.at.id, &it.id, &to.id, how)).is_some() {
            d.toast(&said);
        }
        d.changed();
    });
}

fn sync(d: &Desk, it: &Item, list: Vec<Twin>) {
    let it = it.clone();
    d.flow(move |d| {
        let _busy = d.busy(&it.busy);
        for t in &list {
            // One that is open here is locked first, when that is all right.
            if t.kind == CONTAINERS && t.stand == Stand::Open(String::new()) {
                if !d.ask(ask(t!("Lock {0} and sync it?", t.name), t!("A vault can only be synced while it is closed."), t!("Lock and sync"))) {
                    return;
                }
                let both = [(&t.server, &t.id), (&t.note.server, &t.note.item)];
                if d.run("LockVault", |a| both.iter().try_for_each(|(s, id)| a.drives.close(&a.ctx, s, id, false))).is_none() {
                    return;
                }
            }
            let mut keep = None;
            loop {
                match d.job("SyncServer", |a| a.sync_twin(t.kind, &t.server, &t.id, keep)) {
                    Ok(true) => d.toast(&t!("{0} is the same on both servers now", t.name)),
                    Ok(false) => d.toast(&t!("{0} was the same on both servers already", t.name)),
                    Err(e) if keep.is_none() && starts(&e, "MIRROR_CONFLICT") => match which(d, t) {
                        Some(Way::Same) => {
                            d.run_say("", t!("Both stay, and are no longer mirrored"), |a| a.part_twin(t.kind, &t.server, &t.id));
                        }
                        Some(way) => {
                            keep = Some(way);
                            continue;
                        }
                        None => {}
                    },
                    Err(e) => d.failed(&e),
                }
                break;
            }
        }
        d.changed();
    });
}

/// Which one wins when both were changed; Same is that both stay.
fn which(d: &Desk, t: &Twin) -> Option<Way> {
    let choices = vec![
        ("there".into(), t!("Keep the one on {0}", t.from_server)),
        ("back".into(), t!("Keep the one on {0}", t.server_name)),
        ("both".into(), t!("Keep both and stop mirroring").into()),
    ];
    let why = t!("It was changed on both servers since the last sync. The one you do not keep is replaced, and what was changed in it is lost.");
    match d.choose(&t!("{0} was changed on both servers", t.name), choices, why, t!("Continue"))?.as_str() {
        "there" => Some(Way::There),
        "back" => Some(Way::Back),
        _ => Some(Way::Same),
    }
}

fn set_auto(d: &Desk, list: Vec<Twin>, auto: bool) {
    let said = if auto { t!("It syncs automatically now") } else { t!("It only syncs when you ask now") };
    d.flow(move |d| {
        d.run_say("", said, |a| list.iter().try_for_each(|t| a.set_twin_auto(t.kind, &t.server, &t.id, auto)));
    });
}

fn part(d: &Desk, it: &Item, list: Vec<Twin>) {
    let name = it.name.clone();
    d.flow(move |d| {
        if d.ask(ask(t!("Stop mirroring {0}?", name), t!("Both stay on their server as they are. What changes in one no longer changes in the other."), t!("Stop the mirror"))) {
            d.run_say("", t!("Both stay, and are no longer mirrored"), |a| list.iter().try_for_each(|t| a.part_twin(t.kind, &t.server, &t.id)));
        }
    });
}

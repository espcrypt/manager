//! Copying, moving and mirroring to another server, for vaults and machines.
//! What is mirrored is one thing for the user: the lists show it once.

use super::server_title;
use super::vaults::At;
use crate::desk::{Desk, ask, starts};
use crate::icon;
use crate::kit::Menu;
use espcrypt_core::i18n::tr;
use espcrypt_core::server::{CONTAINERS, How, MACHINES, Stand, Twin, VAULTS, Way};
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

/// Where something is.
#[derive(Clone)]
pub struct Place {
    pub at: At,
    pub id: String,
}

impl PartialEq for Place {
    fn eq(&self, o: &Place) -> bool {
        self.at.id == o.at.id && self.id == o.id
    }
}

/// How a place of something looks from here.
#[derive(Default)]
pub struct InUse {
    /// It is open or busy on this computer.
    pub here: bool,
    /// Another computer has it open.
    pub away: bool,
    /// Its server answers and it can be read.
    pub well: bool,
}

/// All places of something that is mirrored.
#[derive(Clone)]
pub struct Places {
    /// The original first.
    pub all: Vec<Place>,
    list: Vec<Twin>,
}

fn copy_of(t: &Twin) -> Place {
    Place { at: At { id: t.server.clone(), name: t.server_name.clone() }, id: t.id.clone() }
}

fn first_of(t: &Twin) -> Place {
    Place { at: At { id: t.note.server.clone(), name: t.from_server.clone() }, id: t.note.item.clone() }
}

fn both(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => one.to_string(),
        [more @ .., last] => t!("{0} and {1}", more.join(", "), last),
    }
}

impl Places {
    pub fn of(all: &[Twin], kind: &str, server: &str, id: &str) -> Option<Places> {
        let mut places: Vec<Place> = Vec::new();
        let mut list: Vec<Twin> = Vec::new();
        let ours = |p: &Place, places: &[Place]| p.at.id == server && p.id == id || places.contains(p);
        while let Some(t) = all.iter().find(|t| t.kind == kind && t.stand != Stand::Gone && !list.contains(t) && [first_of(t), copy_of(t)].iter().any(|p| ours(p, &places))) {
            for p in [first_of(t), copy_of(t)] {
                if !places.contains(&p) {
                    places.push(p);
                }
            }
            list.push(t.clone());
        }
        places.sort_by_cached_key(|p| (list.iter().any(|t| copy_of(t) == *p), p.at.name.to_lowercase(), p.at.id.clone()));
        (!list.is_empty()).then_some(Places { all: places, list })
    }

    /// The servers, as "a and b".
    pub fn names(&self) -> String {
        both(&self.all.iter().map(|p| p.at.name.as_str()).collect::<Vec<_>>())
    }

    /// The same without one of them.
    fn names_but(&self, p: &Place) -> String {
        both(&self.all.iter().filter(|o| *o != p).map(|p| p.at.name.as_str()).collect::<Vec<_>>())
    }

    pub fn others(&self, server: &str, id: &str) -> Vec<Place> {
        self.all.iter().filter(|p| p.at.id != server || p.id != id).cloned().collect()
    }

    /// Whether this one has the newest, as far as is known.
    fn newest(&self, p: &Place) -> bool {
        self.list.iter().any(|t| match t.newer {
            Way::There => first_of(t) == *p,
            Way::Back => copy_of(t) == *p,
            _ => false,
        })
    }

    /// Whether they are the same, for the line of this one, and whether something
    /// is wrong.
    pub fn stand(&self, server: &str, id: &str) -> (String, bool) {
        let mut text = match &self.list[..] {
            [one] => stand(one),
            more => more.iter().map(|t| format!("{}: {}", t.server_name, stand(t))).collect::<Vec<_>>().join(" · "),
        };
        let away = self.list.iter().any(|t| matches!(t.stand, Stand::Failed(_)));
        if let Some(p) = self.others(server, id).iter().find(|p| away && self.newest(p)) {
            text += &format!(", {}", t!("the one on {0} is newer", p.at.name));
        }
        (text, self.list.iter().any(wrong))
    }

    /// Whether the line of this place is the one for all of them. That is the one
    /// that is in use here, or else that can be used now and has the newest.
    fn leads(&self, server: &str, id: &str, look: impl Fn(&Place) -> Option<InUse>) -> bool {
        let best = self.all.iter().enumerate().filter_map(|(n, p)| {
            let s = look(p)?;
            Some(((s.here, s.well, s.away, self.newest(p), std::cmp::Reverse(n)), p))
        });
        best.max_by_key(|b| b.0).is_none_or(|(_, p)| p.at.id == server && p.id == id)
    }

    /// Asks from which servers it is deleted.
    pub fn ask_delete(&self, d: &Desk, name: &str, server: &str, id: &str) -> Option<Vec<Place>> {
        let mut each = self.all.clone();
        each.sort_by_key(|p| p.at.id != server || p.id != id);
        let mut choices: Vec<(String, String)> = each.iter().enumerate().map(|(n, p)| (n.to_string(), t!("Only from {0}: it stays on {1}", p.at.name, self.names_but(p)))).collect();
        choices.push(("all".into(), t!("From {0}: everything inside is gone", self.names())));
        let why = t!("It is mirrored, so it is on {0}. What is deleted is deleted for every computer.", self.names());
        let how = d.choose(&t!("Delete {0}?", name), choices, &why, t!("Delete"))?;
        Some(match how.parse::<usize>().ok().and_then(|n| each.get(n)) {
            Some(p) => vec![p.clone()],
            // The original last: a copy without it says that something is wrong.
            None => self.all.iter().rev().cloned().collect(),
        })
    }

    /// Copies of which the original is deleted now stand on their own.
    pub fn deleted(&self, d: &Desk, gone: &[Place]) {
        for t in self.list.iter().filter(|t| gone.contains(&first_of(t)) && !gone.contains(&copy_of(t))) {
            d.run("", |a| a.part_twin(t.kind, &t.server, &t.id));
        }
        let _ = d.app.read_copies();
    }
}

/// How something on a server is shown between everything else: not at all when
/// the line of another place stands for it, and else with the places that its
/// line stands for.
pub fn shown(twins: &[Twin], kind: &str, server: &str, id: &str, look: impl Fn(&Place) -> Option<InUse>) -> Option<Option<Places>> {
    let Some(p) = Places::of(twins, kind, server, id) else { return Some(None) };
    // Two that are both in use are not one thing now. Any number of computers
    // can use a shared vault, so that says nothing there.
    let used = |p: &Place| kind != VAULTS && look(p).is_some_and(|s| s.here || s.away);
    let (this, others): (Vec<_>, Vec<_>) = p.all.iter().partition(|p| p.at.id == server && p.id == id);
    let apart = others.into_iter().any(used);
    match p.leads(server, id, &look) {
        true => Some((!apart).then_some(p)),
        false => this.into_iter().any(used).then_some(None),
    }
}

/// All places of something, when it is mirrored.
pub fn places(d: &Desk, kind: &str, server: &str, id: &str) -> Option<Places> {
    Places::of(&d.app.twins(), kind, server, id)
}

fn wrong(t: &Twin) -> bool {
    matches!(t.stand, Stand::Conflict | Stand::Gone | Stand::Failed(_))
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
    (!list.is_empty()).then(|| (list.iter().map(one).collect::<Vec<_>>().join(" · "), list.iter().any(wrong)))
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
    let servers = d.app.servers_known();
    if servers < 2 {
        return;
    }
    if m.item(icon::COPY, t!("Copy to another server")) {
        across(d, it, How::Copy);
    }
    // Not to one that has it already.
    let has = places(d, it.kind, &it.at.id, &it.id).map_or(1, |p| p.all.len());
    if servers > has && m.item(icon::SEND, t!("Move to another server")) {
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
        let has = places(d, it.kind, &it.at.id, &it.id).filter(|_| how != How::Copy).map_or(vec![], |p| p.all);
        servers.retain(|s| s.id != it.at.id && !has.iter().any(|p| p.at.id == s.id));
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

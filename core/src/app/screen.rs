//! Boards with a touch screen: they ask their own questions, and show the
//! vaults, machines and servers that they have the keys of. Somebody can open
//! and close those there.

use super::*;
use crate::vault::CreateRequest;
use crate::server::DriveView;
use anyhow::bail;
use serde::Deserialize;
use serde_json::{Value, json};

/// What the board waits for from this computer.
#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct Wish {
    id: u32,
    #[serde(rename = "do")]
    what: String,
    vault: String,
    machine: String,
    server: String,
    name: String,
    /// In megabytes.
    size: i64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Answer {
    actions: Vec<Wish>,
    /// After how many seconds it wants to hear more: 1 while somebody looks.
    again: u64,
    /// The same in thousandths, when it can wait less than that.
    ms: Option<u64>,
    /// 2 for a board that knows machines and servers too.
    v: u32,
    /// It does not have what was told before.
    all: bool,
    /// Whether it is unlocked; an older one only has v then.
    open: Option<bool>,
    /// Somebody locked it on its screen.
    #[serde(rename = "byHand")]
    by_hand: bool,
}

pub(super) const VAULT: &str = "vault";
pub(super) const MACHINE: &str = "machine";
pub(super) const SERVER: &str = "server";

/// Id, name, where it is, 0 for unknown, 1 for off and 2 for on, and what this
/// computer is doing with it.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct Thing(String, String, String, u8, &'static str);

/// What is on this computer and on the servers of a board.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
struct Things {
    vault: Vec<Thing>,
    machine: Vec<Thing>,
    server: Vec<Thing>,
}

/// The most of one sort, and of all of it in bytes: a question to the board
/// has room for 12 KB.
const MOST: usize = 40;
const ROOM: usize = 6000;

impl Things {
    fn name(&self, sort: &str, id: &str) -> Option<&str> {
        let all = match sort {
            VAULT => &self.vault,
            MACHINE => &self.machine,
            _ => &self.server,
        };
        all.iter().find(|t| !id.is_empty() && t.0 == id).map(|t| t.1.as_str())
    }

    fn has(&self, sort: &str, id: &str) -> bool {
        self.name(sort, id).is_some()
    }

    fn fit(&mut self) {
        for l in [&mut self.vault, &mut self.machine, &mut self.server] {
            l.truncate(MOST);
        }
        // Its quotes are written with a sign more.
        while serde_json::to_string(self).is_ok_and(|s| s.len() + s.matches('"').count() > ROOM) {
            let longest = [&mut self.vault, &mut self.machine, &mut self.server].into_iter().max_by_key(|l| l.len());
            longest.map(|l| l.pop());
        }
    }
}

/// What was last seen on a server.
#[derive(Default)]
struct Far {
    vaults: Vec<DriveView>,
    machines: Vec<machine::ServerMachine>,
    seen: Option<Instant>,
}

/// Something on a server, for the board: which server, and which one there.
pub(super) fn far(server: &str, item: &str) -> String {
    format!("{server}/{item}")
}

fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Why something did not work, without the word that the pages look for.
fn why(e: &anyhow::Error) -> String {
    let text = crate::errors::text(e);
    let plain = match text.split_once(": ") {
        Some((word, rest)) if word.contains('_') && word.chars().all(|c| c.is_ascii_uppercase() || c == '_') => rest,
        _ => &text,
    };
    short(&crate::i18n::tr(plain), 200)
}

/// What one board knows of this computer.
#[derive(Default)]
pub(super) struct Desk {
    busy: bool,
    next: Option<Instant>,
    /// Taken up, and not yet told to the board how it went.
    taken: HashSet<u32>,
    done: Vec<(u32, Result<(), String>)>,
    /// What the board said it knows, see Answer.
    v: u32,
    /// What it was told last. It can only ask something of these.
    told: Option<Things>,
    /// All of that, and not only the vaults of this computer.
    whole: bool,
    far: HashMap<String, Far>,
    looking: bool,
    /// There is something new to tell.
    soon: bool,
}

impl App {
    /// Asks on the screen of a board whether something may happen. A board
    /// without a screen has nothing to say about it.
    pub(super) fn allowed_on(&self, e: &Entry, what: &str, about: &str) -> Result<()> {
        if !e.device.last_status(secs(600)).is_some_and(|st| st.screen) {
            return Ok(());
        }
        say!(self, "info", "{} asks on its screen whether this may happen", e.label);
        e.device.tell("ask", what, about)
    }

    /// Asks it on the board that has the key of a vault.
    pub(super) fn vault_allowed(&self, what: &str, v: &vault::Vault) -> Result<()> {
        match self.entries().into_iter().find(|e| v.uses_device(&e.key())) {
            Some(e) => self.allowed_on(&e, what, &v.name),
            None => Ok(()),
        }
    }

    /// Tells the boards with a screen which vaults are here, and does what
    /// somebody chooses there.
    pub(super) fn watch_screens(&self) {
        while self.ctx.sleep(Duration::from_millis(150)) {
            if self.rom_busy() {
                continue;
            }
            for e in self.entries() {
                if !e.device.last_status(secs(60)).is_some_and(|st| st.screen) {
                    continue;
                }
                let mut desks = self.desks.lock();
                let d = desks.entry(e.id.clone()).or_default();
                if d.busy || d.next.is_some_and(|t| Instant::now() < t) {
                    continue;
                }
                (d.busy, d.soon) = (true, false);
                self.go(move |a| {
                    let begun = Instant::now();
                    let again = a.ask_screen(&e).unwrap_or(4000);
                    // A slow connection also has other things to do.
                    let again = again.max(begun.elapsed().as_millis() as u64).clamp(250, 20_000);
                    if let Some(d) = a.desks.lock().get_mut(&e.id) {
                        d.busy = false;
                        // Something can have changed since it was asked.
                        let wait = if std::mem::take(&mut d.soon) { 250 } else { again };
                        d.next = Some(Instant::now() + Duration::from_millis(wait));
                    }
                });
            }
        }
    }

    /// Tells a board that is open what is here. One that is locked only says
    /// whether it still is: somebody can open and lock it on its screen, and the
    /// pages show that at once.
    fn ask_screen(&self, e: &Arc<Entry>) -> Result<u64> {
        let was = e.device.last_status(secs(60)).is_some_and(|st| st.unlocked);
        if was {
            return self.tell_vaults(e);
        }
        if let Some(d) = self.desks.lock().get_mut(&e.id) {
            // It forgot this when it locked.
            let (busy, taken) = (d.busy, std::mem::take(&mut d.taken));
            *d = Desk { busy, taken, ..Default::default() };
        }
        let host = crate::util::computer_name();
        let data = json!({ "computer": short(host.trim_end_matches(".local"), 31), "same": true });
        let answer: Answer = e.device.command("remote_state", "", &data.to_string(), "", "")?;
        self.saw_lock(e, was, &answer);
        Ok(if answer.open.unwrap_or(answer.v > 0) { 250 } else { answer.again.clamp(1, 2) * 1000 })
    }

    /// Asks a board how it is when its answer does not fit with what is shown.
    fn saw_lock(&self, e: &Arc<Entry>, was: bool, answer: &Answer) {
        let open = answer.open.unwrap_or(answer.v > 0);
        if answer.by_hand && !open {
            self.hold(&e.serial);
        }
        if open {
            self.no_hold(&e.serial);
        }
        if open != was
            && let Ok(st) = e.device.status()
        {
            say!(self, "info", "{} was {} on its screen", e.label, if st.unlocked { "unlocked" } else { "locked" });
            self.show_lock(e, &st);
        }
    }

    /// The boards hear at once what changed.
    pub(super) fn tell_soon(&self) {
        for d in self.desks.lock().values_mut() {
            (d.soon, d.next) = (true, None);
        }
    }

    /// Something changed on a server, so the lists of the boards are old.
    pub(super) fn look_again(&self, server: &str) {
        for d in self.desks.lock().values_mut() {
            d.far.get_mut(server).into_iter().for_each(|f| f.seen = None);
            (d.soon, d.next) = (true, None);
        }
    }

    /// What this computer is busy with, as far as it is about things of this
    /// board.
    fn doing_for(&self, e: &Entry, now: &Things) -> Vec<Value> {
        let works = self.works.lock().list.clone();
        let mut out = vec![];
        for w in works {
            let wish = w.wish.as_ref().filter(|(board, _)| *board == e.id).map_or(0, |(_, id)| *id);
            // A vault of a server has another name once it is in the list here.
            let other = || {
                let mut all = self.vaults.registry().into_iter().filter(|v| !v.server.is_empty());
                all.find_map(|v| {
                    let there = far(&v.server, &v.server_item);
                    if there == w.thing { Some(v.id) } else { (v.id == w.thing).then_some(there) }
                })
            };
            let thing = match () {
                _ if w.thing.is_empty() || now.has(w.sort, &w.thing) => Some(w.thing.clone()),
                _ if w.sort == VAULT => other().filter(|id| now.has(w.sort, id)),
                _ => None,
            };
            // What is new gets its key on the chosen board.
            let Some(thing) = thing.filter(|t| wish != 0 || !t.is_empty() || self.is_active(&e.id)) else { continue };
            let name = now.name(w.sort, &thing).map_or(w.name, String::from);
            let step = crate::i18n::tr(w.step.trim_end_matches('…')).into_owned();
            let text = match w.part {
                Some(part) if step.is_empty() => format!("{part}%"),
                Some(part) => format!("{step} {part}%"),
                None => step,
            };
            out.push(json!({
                "wish": wish, "sort": w.sort, "id": thing, "name": short(&name, 48), "do": w.what,
                "secs": w.since.elapsed().as_secs(), "text": short(&text, 80),
            }));
        }
        out.truncate(8);
        out
    }

    /// What this board has the keys of.
    fn things_for(&self, e: &Entry) -> Things {
        let mut out = Things::default();
        let on = |x: bool| if x { 2 } else { 1 };
        let chosen = self.is_active(&e.id);
        let servers = if chosen { self.servers.list().unwrap_or_default() } else { vec![] };
        let named = |id: &str| servers.iter().find(|s| s.id == id).map(|s| short(&s.name, 48)).unwrap_or_default();
        // What stands here already, and whether it is open.
        let mut have = HashMap::new();
        for v in self.list_vaults() {
            if !v.server.is_empty() {
                *have.entry(far(&v.server, &v.server_item)).or_insert(false) |= v.mounted;
            }
            if !(v.uses_device(&e.key()) || v.keyfile_on_device && chosen) {
                continue;
            }
            let state = if v.exists || v.mounted || !v.server.is_empty() { on(v.mounted) } else { 0 };
            out.vault.push(Thing(v.id.clone(), short(&v.name, 48), named(&v.server), state, ""));
        }
        if chosen {
            for m in self.machines.list().iter().filter(|m| m.own && !m.other_board) {
                let busy = if m.stopping > 0 { "close" } else { "" };
                out.machine.push(Thing(m.vm.id.clone(), short(&m.vm.name, 48), String::new(), on(m.running), busy));
            }
        }
        let mut runs = HashSet::new();
        if !servers.is_empty() {
            runs.extend(machine::running().into_iter().map(|r| r.id));
        }
        let shown: HashSet<String> = out.vault.iter().map(|t| t.0.clone()).collect();
        let desks = self.desks.lock();
        for s in &servers {
            let state = match () {
                _ if s.health.connected => 2,
                _ if !s.health.error.is_empty() => 1,
                _ => 0,
            };
            out.server.push(Thing(s.id.clone(), short(&s.name, 48), short(&s.host, 48), state, ""));
            let Some(seen) = desks.get(&e.id).and_then(|d| d.far.get(&s.id)) else { continue };
            for v in seen.vaults.iter().filter(|v| v.own) {
                let id = far(&s.id, &v.item.id);
                // The same one, as it is in the list of this computer.
                if !shown.contains(&v.vault_id) {
                    let open = have.get(&id).copied().unwrap_or_default();
                    out.vault.push(Thing(id, short(&v.item.name, 48), short(&s.name, 48), on(open), ""));
                }
            }
            for m in &seen.machines {
                let busy = if m.stopping > 0 { "close" } else { "" };
                out.machine.push(Thing(far(&s.id, &m.vm.id), short(&m.vm.name, 48), short(&s.name, 48), on(m.running && runs.contains(&m.vm.id)), busy));
            }
        }
        drop(desks);
        out.fit();
        out
    }

    /// Looks on the servers that are connected already. Signing in to the
    /// others is for when somebody asks: a board can want a yes for that.
    fn look_far(&self, e: &Arc<Entry>, seen: bool) {
        let old = secs(if seen { 15 } else { 300 });
        let Ok(servers) = self.servers.list() else { return };
        let due: Vec<_> = {
            let mut desks = self.desks.lock();
            let Some(d) = desks.get_mut(&e.id).filter(|d| !d.looking) else { return };
            d.far.retain(|id, _| servers.iter().any(|s| s.id == *id));
            let late = |id: &str| d.far.get(id).and_then(|f| f.seen).is_none_or(|t| t.elapsed() > old);
            let due: Vec<_> = servers.iter().filter(|s| s.health.connected && late(&s.id)).map(|s| s.id.clone()).collect();
            d.looking = !due.is_empty();
            due
        };
        if due.is_empty() {
            return;
        }
        let e = e.clone();
        self.go(move |a| {
            due.iter().for_each(|s| a.look_at(&e.id, s));
            if let Some(d) = a.desks.lock().get_mut(&e.id) {
                (d.looking, d.soon, d.next) = (false, true, None);
            }
        });
    }

    fn look_at(&self, board: &str, server: &str) {
        let vaults = self.drives_on(server).and_then(|d| d.list(&self.ctx.within(secs(25)), server));
        let machines = self.list_server_machines(server);
        if let Some(d) = self.desks.lock().get_mut(board) {
            let f = d.far.entry(server.into()).or_default();
            // What was there stays when the server does not answer for a moment.
            f.vaults = vaults.unwrap_or_else(|_| std::mem::take(&mut f.vaults));
            f.machines = machines.unwrap_or_else(|_| std::mem::take(&mut f.machines));
            f.seen = Some(Instant::now());
        }
    }

    fn tell_vaults(&self, e: &Arc<Entry>) -> Result<u64> {
        let now = self.things_for(e);
        let (done, v, same) = {
            let desks = self.desks.lock();
            let Some(d) = desks.get(&e.id) else { return Ok(4000) };
            (d.done.clone(), d.v, d.v >= 2 && d.whole && d.told.as_ref() == Some(&now))
        };
        let told: Vec<Value> = done
            .iter()
            .map(|(id, r)| json!({ "id": id, "ok": r.is_ok(), "why": r.as_ref().err().map_or("", |w| w) }))
            .collect();
        let host = crate::util::computer_name();
        let mut data = json!({ "computer": short(host.trim_end_matches(".local"), 31), "make": true, "done": told });
        if same {
            data["same"] = true.into();
        } else if v >= 2 {
            data["things"] = json!(now);
            data["app"] = crate::release::VERSION.into();
            data["browsers"] = self.trusted_browsers().into();
            // A vault can also be made on a server, by this computer.
            data["spots"] = now.server.iter().take(12).map(|t| json!([t.0, t.1])).collect();
        } else {
            // An older one only knows the vaults that this computer opens.
            let old = now.vault.iter().map(|t| json!({ "id": t.0, "name": t.1, "open": t.3 == 2 }));
            data["vaults"] = old.collect::<Vec<_>>().into();
        }
        let doing = if v >= 2 { self.doing_for(e, &now) } else { vec![] };
        if !doing.is_empty() {
            data["doing"] = doing.into();
        }
        let answer: Answer = e.device.command("remote_state", "", &data.to_string(), "", "")?;
        if answer.open == Some(false) || answer.v == 0 && v > 0 {
            self.saw_lock(e, true, &answer);
            return Ok(1000);
        }
        let again = {
            let mut desks = self.desks.lock();
            let Some(d) = desks.get_mut(&e.id) else { return Ok(4000) };
            let more = answer.v > d.v || answer.all;
            d.v = answer.v;
            d.told = Some(now);
            // An older question told only of the vaults here.
            d.whole = v >= 2 && !answer.all;
            d.done.retain(|x| !done.contains(x));
            for (id, _) in &done {
                d.taken.remove(id);
            }
            for w in answer.actions {
                if !d.taken.insert(w.id) {
                    continue;
                }
                let e = e.clone();
                self.go(move |a| {
                    let done = a.do_wish(&e, &w);
                    if let Err(x) = &done {
                        say!(a, "warn", "[Vault] {} asked for something that did not work: {x:#}", e.label);
                    }
                    if let Some(d) = a.desks.lock().get_mut(&e.id) {
                        d.done.push((w.id, done.map_err(|x| why(&x))));
                        (d.soon, d.next) = (true, None);
                    }
                });
            }
            if more { 250 } else { answer.ms.unwrap_or(answer.again * 1000) }
        };
        if answer.v >= 2 && self.is_active(&e.id) {
            self.look_far(e, answer.again <= 1);
        }
        Ok(again)
    }

    /// Without a question: somebody just chose it on the board.
    fn do_wish(&self, e: &Entry, w: &Wish) -> Result<()> {
        if w.what == "create" {
            say!(self, "info", "[Vault] Making a vault, chosen on {}", e.label);
            // Its keyfile goes on the chosen board.
            if !self.is_active(&e.id) {
                self.choose(&e.id)?;
            }
            let _busy = self.busy_for(Some((e.id.clone(), w.id)), VAULT, "", &w.name, "open");
            let server = Some(w.server.as_str()).filter(|s| !s.is_empty());
            self.make_vault(server, CreateRequest { name: w.name.clone(), size_mb: w.size, ..Default::default() })?;
            // It is in the list of the board when that hears that it is made.
            if let Some(s) = server {
                self.look_at(&e.id, s);
            }
            return Ok(());
        }
        // It only shows the wizard: the rest is up to who sits here.
        if w.what == "tailnet" {
            if !self.is_active(&e.id) {
                self.choose(&e.id)?;
            }
            self.show("tailnet");
            return Ok(());
        }
        let (sort, id) = match () {
            _ if !w.vault.is_empty() => (VAULT, w.vault.as_str()),
            _ if !w.machine.is_empty() => (MACHINE, w.machine.as_str()),
            _ => (SERVER, w.server.as_str()),
        };
        // A board has nothing to say about what it has no key of.
        if !self.desks.lock().get(&e.id).and_then(|d| d.told.as_ref()).is_some_and(|t| t.has(sort, id)) {
            bail!("this is not on this computer any more");
        }
        say!(self, "info", "[Vault] {} a {sort}, chosen on {}", w.what, e.label);
        let what = ["open", "close", "delete", "check"].into_iter().find(|x| *x == w.what).unwrap_or("check");
        let _busy = self.busy_for(Some((e.id.clone(), w.id)), sort, id, "", what);
        let there = id.split_once('/');
        let r = match (sort, w.what.as_str(), there) {
            (VAULT, "open", None) => self.open_vault(id, "").map(drop),
            (VAULT, "open", Some((s, item))) => self.open_server_vault(s, item, false, "").map(drop),
            (VAULT, "close", None) => self.lock_vault(id, false),
            (VAULT, "close", Some((s, item))) => self.drives_on(s)?.close(&self.ctx, s, item, false),
            (VAULT, "delete", None) => self.remove_vault(id, false).map(drop),
            (VAULT, "delete", Some((s, item))) => self.delete_server_vault(s, item, false).map(drop),
            (MACHINE, "open", None) => self.start_machine(None, id, false),
            (MACHINE, "open", Some((s, item))) => self.start_machine(Some(s), item, false),
            (MACHINE, "close", None) => self.stop_machine(None, id, false),
            (MACHINE, "close", Some((s, item))) => self.stop_machine(Some(s), item, false),
            (SERVER, "check", _) => self.check_server(id).map(drop),
            (_, other, _) => Err(anyhow::anyhow!("this version of the app cannot do {other:?}")),
        };
        if let Some((s, item)) = there {
            // Known at once; a look on the server can take a while.
            if let Some(f) = self.desks.lock().get_mut(&e.id).and_then(|d| d.far.get_mut(s)).filter(|_| r.is_ok()) {
                match w.what.as_str() {
                    "delete" => f.vaults.retain(|v| v.item.id != item),
                    "open" => f.machines.iter_mut().filter(|m| m.status.vm.id == item).for_each(|m| m.status.running = true),
                    _ => {}
                }
            }
        }
        if let Some(s) = there.map(|t| t.0).or((sort == SERVER).then_some(id)) {
            let (a, board, s) = (self.me.upgrade(), e.id.clone(), s.to_string());
            if let Some(a) = a {
                a.go(move |a| a.look_at(&board, &s));
            }
            self.emit(Event::Servers);
        }
        self.emit(if sort == MACHINE { Event::Machines } else { Event::Vaults });
        r
    }
}

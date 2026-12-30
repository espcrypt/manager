//! Boards with a touch screen: they ask their own questions, and show the
//! vaults, machines and servers that they have the keys of. Somebody can open
//! and close those there.

use super::*;
use crate::vault::CreateRequest;
use crate::server::{DriveView, MACHINES};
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
    /// 2 for a board that knows machines and servers too.
    v: u32,
    /// It does not have what was told before.
    all: bool,
}

const VAULT: &str = "vault";
const MACHINE: &str = "machine";
const SERVER: &str = "server";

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
    fn has(&self, sort: &str, id: &str) -> bool {
        let all = match sort {
            VAULT => &self.vault,
            MACHINE => &self.machine,
            _ => &self.server,
        };
        !id.is_empty() && all.iter().any(|t| t.0 == id)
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
fn far(server: &str, item: &str) -> String {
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
    far: HashMap<String, Far>,
    looking: bool,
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
        while self.ctx.sleep(Duration::from_millis(500)) {
            if self.rom_busy() {
                continue;
            }
            for e in self.entries() {
                let open = e.device.last_status(secs(60)).is_some_and(|st| st.screen && st.unlocked);
                let mut desks = self.desks.lock();
                if !open {
                    // The board forgets it too when it locks.
                    if desks.get(&e.id).is_some_and(|d| !d.busy) {
                        desks.remove(&e.id);
                    }
                    continue;
                }
                let d = desks.entry(e.id.clone()).or_default();
                if d.busy || d.next.is_some_and(|t| Instant::now() < t) {
                    continue;
                }
                d.busy = true;
                self.go(move |a| {
                    let again = a.tell_vaults(&e).unwrap_or(4).clamp(1, 20);
                    if let Some(d) = a.desks.lock().get_mut(&e.id) {
                        (d.busy, d.next) = (false, Some(Instant::now() + secs(again)));
                    }
                });
            }
        }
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
            for v in &seen.vaults {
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
                d.looking = false;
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
            let Some(d) = desks.get(&e.id) else { return Ok(4) };
            (d.done.clone(), d.v, d.v >= 2 && d.told.as_ref() == Some(&now))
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
        } else {
            // An older one only knows the vaults that this computer opens.
            let old = now.vault.iter().map(|t| json!({ "id": t.0, "name": t.1, "open": t.3 == 2 }));
            data["vaults"] = old.collect::<Vec<_>>().into();
        }
        let answer: Answer = e.device.command("remote_state", "", &data.to_string(), "", "")?;
        let again = {
            let mut desks = self.desks.lock();
            let Some(d) = desks.get_mut(&e.id) else { return Ok(answer.again) };
            let more = answer.v > d.v || answer.all;
            d.v = answer.v;
            d.told = (!answer.all).then_some(now);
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
                        d.next = None;
                    }
                });
            }
            if more { 1 } else { answer.again }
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
            return self.make_vault(CreateRequest { name: w.name.clone(), size_mb: w.size, ..Default::default() });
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
        let there = id.split_once('/');
        let r = match (sort, w.what.as_str(), there) {
            (VAULT, "open", None) => self.open_vault(id, "").map(drop),
            (VAULT, "open", Some((s, item))) => self.open_server_vault(s, item, false, "").map(drop),
            (VAULT, "close", None) => self.lock_vault(id, false),
            (VAULT, "close", Some((s, item))) => self.drives_on(s)?.close(&self.ctx, s, item, false),
            (VAULT, "delete", None) => self.remove_vault(id, false).map(drop),
            (VAULT, "delete", Some((s, item))) => self.delete_server_vault(s, item, false).map(drop),
            (MACHINE, "open", None) => self.machines.start(&self.ctx, id),
            (MACHINE, "open", Some((s, item))) => {
                self.make_way(MACHINES, s, item);
                self.machines_on(s)?.start(&self.ctx, s, item, false)
            }
            (MACHINE, "close", None) => self.machines.stop(id, false),
            (MACHINE, "close", Some((_, item))) => self.remote.stop(item, false),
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

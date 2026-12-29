//! The vaults and machines that are kept the same on two servers, see
//! server/between.rs. They are read from the servers now and then, and the pages
//! show what was read last.

use super::*;
use crate::server::{CONTAINERS, How, MACHINES, Stand, Tell, Twin, VAULTS, Way, busy};
use crate::t;
use anyhow::bail;

const OFTEN: Duration = secs(60);
/// Nothing is copied by itself, and nobody looks at how it is.
const RARELY: Duration = secs(30 * 60);
/// After something went wrong.
const LATER: Duration = secs(5 * 60);

#[derive(Default)]
pub(super) struct Copies {
    list: Vec<Twin>,
    servers: Vec<String>,
    /// Something changed: look again right away.
    again: bool,
    /// What is copied now, under both of its places. The last is whether that
    /// was by itself.
    busy: HashMap<String, (Ctx, bool)>,
    /// Not by itself before this.
    rest: HashMap<String, Instant>,
    /// Why it did not work by itself, which is told once.
    wrong: HashMap<String, String>,
}

fn key(kind: &str, server: &str, id: &str) -> String {
    format!("{kind}/{server}/{id}")
}

fn keys(t: &Twin) -> [String; 2] {
    [key(t.kind, &t.server, &t.id), key(t.kind, &t.note.server, &t.note.item)]
}

impl App {
    /// What is kept the same on two servers, as it was when somebody last looked.
    pub fn twins(&self) -> Vec<Twin> {
        let c = self.copies.lock();
        let now = |t: &Twin| {
            let [mine, _] = keys(t);
            let stand = match (&t.stand, c.wrong.get(&mine)) {
                _ if c.busy.contains_key(&mine) => Stand::Syncing,
                (Stand::Changed, Some(why)) => Stand::Failed(why.clone()),
                (s, _) => s.clone(),
            };
            Twin { stand, ..t.clone() }
        };
        c.list.iter().map(now).collect()
    }

    /// How many servers there are to copy to and from.
    pub fn servers_known(&self) -> usize {
        self.copies.lock().servers.len()
    }

    /// Looks again soon, after something was locked or changed.
    pub(super) fn look_at_copies(&self) {
        self.copies.lock().again = true;
    }

    /// Looks at them now.
    pub fn read_copies(&self) -> Result<()> {
        let (mut list, away) = self.servers.twins(&self.ctx.within(secs(120)))?;
        let mut c = self.copies.lock();
        let gone = c.list.iter().filter(|t| away.contains(&t.server));
        list.extend(gone.map(|t| Twin { stand: Stand::Failed(format!("{} does not answer", t.server_name)), ..t.clone() }));
        let new = c.list != list;
        c.list = list;
        drop(c);
        if new {
            self.emit(Event::Copies);
        }
        Ok(())
    }

    pub(super) fn watch_copies(&self) {
        let mut last: Option<(Instant, Duration)> = None;
        // Until they are known, a vault and its mirror look like two vaults.
        while self.ctx.sleep(secs(if last.is_some() { 5 } else { 1 })) {
            let servers: Vec<String> = self.servers.list().unwrap_or_default().into_iter().map(|s| s.id).collect();
            let now = {
                let mut c = self.copies.lock();
                let other = c.servers != servers;
                c.servers = servers;
                if c.servers.len() < 2 {
                    let had = !std::mem::take(&mut c.list).is_empty();
                    drop(c);
                    last = None;
                    if had {
                        self.emit(Event::Copies);
                    }
                    continue;
                }
                std::mem::take(&mut c.again) || other
            };
            let seen = self.front.in_view();
            let often = self.copies.lock().list.iter().any(|t| t.note.auto || seen);
            if !now && last.is_some_and(|(at, took)| at.elapsed() < if often { OFTEN.max(took * 20) } else { RARELY }) {
                continue;
            }
            let began = Instant::now();
            if let Err(e) = self.read_copies() {
                say!(self, "debug", "[Server] Looking for copies that are kept the same: {e:#}");
            }
            let took = began.elapsed();
            last = Some((Instant::now(), took));
            if !self.aside() {
                self.sync_by_itself();
            }
        }
    }

    fn sync_by_itself(&self) {
        let mut done = false;
        let list = self.copies.lock().list.clone();
        for t in list.iter().filter(|t| t.note.auto) {
            let [mine, _] = keys(t);
            let rests = self.copies.lock().rest.get(&mine).is_some_and(|r| Instant::now() < *r);
            let text = match &t.stand {
                Stand::Conflict => t!("{0} was changed on both servers. Choose which one to keep.", t.name),
                Stand::Changed if !rests => {
                    let began = Instant::now();
                    let r = self.sync_held(t.kind, &t.server, &t.id, None, true, &|_, _, _| {});
                    done |= r.is_ok();
                    let failed = r.err().filter(|e| busy(e).is_none() && !crate::errors::text(e).contains("cancelled"));
                    let rest = (began.elapsed() * 5).max(if failed.is_some() { LATER } else { Duration::ZERO });
                    self.copies.lock().rest.insert(mine.clone(), Instant::now() + rest);
                    match failed {
                        Some(e) => t!("{0} could not be made the same on both servers: {1}", t.name, crate::errors::text(&e)),
                        None => String::new(),
                    }
                }
                Stand::Changed => continue,
                _ => String::new(),
            };
            self.tell_wrong(t, mine, text);
        }
        if done {
            let _ = self.read_copies();
        }
    }

    /// Says what is wrong with a copy, once. Nothing is wrong without a text.
    fn tell_wrong(&self, t: &Twin, mine: String, text: String) {
        let mut c = self.copies.lock();
        if text.is_empty() {
            c.wrong.remove(&mine);
            return;
        }
        if c.wrong.insert(mine, text.clone()).as_ref() == Some(&text) {
            return;
        }
        drop(c);
        say!(self, "warn", "[Server] {text}");
        self.notify("A copy on another server", &text, if t.kind == MACHINES { "machines" } else { "vaults" });
        self.emit(Event::Copies);
    }

    fn sync_held(&self, kind: &str, server: &str, id: &str, keep: Option<Way>, alone: bool, tell: Tell) -> Result<bool> {
        let ctx = self.ctx.child();
        let mine = key(kind, server, id);
        let held = {
            let mut c = self.copies.lock();
            let both = c.list.iter().map(keys).find(|k| k[0] == mine).map_or(vec![mine.clone()], Vec::from);
            if both.iter().any(|k| c.busy.contains_key(k)) {
                bail!("this is being copied already");
            }
            c.busy.extend(both.iter().map(|k| (k.clone(), (ctx.clone(), alone))));
            both
        };
        self.emit(Event::Copies);
        let r = self.servers.sync_twin(&ctx, kind, server, id, keep, tell);
        self.copies.lock().busy.retain(|k, _| !held.contains(k));
        self.emit(Event::Copies);
        if let Ok(true) = r {
            self.emit(if kind == MACHINES { Event::Machines } else { Event::Servers });
        }
        r
    }

    /// Makes a copy and its original the same now. keep says which one wins when
    /// both were changed. False when they were the same already.
    pub fn sync_twin(&self, kind: &str, server: &str, id: &str, keep: Option<Way>) -> Result<bool> {
        self.own_server(server)?;
        self.make_way(kind, server, id);
        let r = self.sync_held(kind, server, id, keep, false, &|text, done, total| self.progress("server", done, total, text));
        let mut c = self.copies.lock();
        c.wrong.remove(&key(kind, server, id));
        c.rest.remove(&key(kind, server, id));
        drop(c);
        let _ = self.read_copies();
        r
    }

    /// Whether a copy is made the same by itself from now on.
    pub fn set_twin_auto(&self, kind: &str, server: &str, id: &str, auto: bool) -> Result<()> {
        self.servers_on(server)?.set_twin_auto(&self.ctx, kind, server, id, auto)?;
        self.look_at_copies();
        self.read_copies()
    }

    /// Both stay, and are no longer kept the same.
    pub fn part_twin(&self, kind: &str, server: &str, id: &str) -> Result<()> {
        self.make_way(kind, server, id);
        self.servers_on(server)?.part_twin(&self.ctx, kind, server, id)?;
        self.read_copies()
    }

    /// Copies or moves a vault or machine to another server. Gives its name there.
    pub fn copy_across(&self, kind: &str, server: &str, id: &str, to: &str, how: How) -> Result<String> {
        self.own_server(to)?;
        self.make_way(kind, server, id);
        let made = match kind {
            MACHINES => self.machines_on(server)?.to_other(&self.ctx, server, id, to, how),
            CONTAINERS => vaults::in_use(self.drives_on(server)?.to_other(&self.ctx, server, id, to, how)),
            VAULTS => self.servers_on(server)?.vault_across(&self.ctx, server, id, to, how),
            _ => bail!("this cannot be copied to another server"),
        };
        self.emit(if kind == MACHINES { Event::Machines } else { Event::Servers });
        let _ = self.read_copies();
        made.map(|m| m.1)
    }

    /// Ends copying this by itself, because the user needs it now. It is done
    /// again later. This one may have the newest from now on.
    pub fn make_way(&self, kind: &str, server: &str, id: &str) {
        let k = key(kind, server, id);
        for t in self.copies.lock().list.iter_mut().filter(|t| t.newer == Way::Same) {
            match keys(t) {
                [copy, _] if copy == k => t.newer = Way::Back,
                [_, first] if first == k => t.newer = Way::There,
                _ => {}
            }
        }
        let on = || self.copies.lock().busy.get(&k).filter(|b| b.1).map(|b| b.0.clone());
        for _ in 0..200 {
            let Some(ctx) = on() else { return };
            ctx.cancel();
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ends all copying that goes by itself.
    pub(super) fn stop_copies(&self) {
        self.copies.lock().busy.values().filter(|b| b.1).for_each(|b| b.0.cancel());
    }
}

//! Boards with a touch screen: they ask their own questions, and the vaults on
//! this computer can be opened, closed and made from there.

use super::*;
use crate::vault::{CreateRequest, View};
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
    name: String,
    /// In megabytes.
    size: i64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Answer {
    actions: Vec<Wish>,
    /// After how many seconds it wants to hear more.
    again: u64,
}

/// What one board knows of this computer.
#[derive(Default)]
pub(super) struct Desk {
    busy: bool,
    next: Option<Instant>,
    /// Taken up, and not yet told to the board how it went.
    taken: HashSet<u32>,
    done: Vec<(u32, bool)>,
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

    fn tell_vaults(&self, e: &Arc<Entry>) -> Result<u64> {
        let short = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        let mine = |v: &View| v.uses_device(&e.key()) || v.keyfile_on_device && self.is_active(&e.id);
        let vaults: Vec<Value> = self
            .list_vaults()
            .iter()
            .filter(|v| mine(v))
            .take(40)
            .map(|v| json!({ "id": v.id, "name": short(&v.name, 48), "open": v.mounted }))
            .collect();
        let done = self.desks.lock().get(&e.id).map(|d| d.done.clone()).unwrap_or_default();
        let told: Vec<Value> = done.iter().map(|(id, ok)| json!({ "id": id, "ok": ok })).collect();
        let host = crate::util::computer_name();
        let data = json!({ "computer": short(host.trim_end_matches(".local"), 31), "vaults": vaults, "make": true, "done": told });
        let answer: Answer = e.device.command("remote_state", "", &data.to_string(), "", "")?;
        let mut desks = self.desks.lock();
        let Some(d) = desks.get_mut(&e.id) else { return Ok(answer.again) };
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
                    d.done.push((w.id, done.is_ok()));
                    d.next = None;
                }
            });
        }
        Ok(answer.again)
    }

    /// Without a question: somebody just chose it on the board.
    fn do_wish(&self, e: &Entry, w: &Wish) -> Result<()> {
        match w.what.as_str() {
            "open" => {
                say!(self, "info", "[Vault] Opening a vault, chosen on {}", e.label);
                self.open_vault(&w.vault, "").map(drop)
            }
            "close" => {
                say!(self, "info", "[Vault] Closing a vault, chosen on {}", e.label);
                self.lock_vault(&w.vault, false)
            }
            "create" => {
                say!(self, "info", "[Vault] Making a vault, chosen on {}", e.label);
                // Its keyfile goes on the chosen board.
                if !self.is_active(&e.id) {
                    self.choose(&e.id)?;
                }
                self.make_vault(CreateRequest { name: w.name.clone(), size_mb: w.size, ..Default::default() })
            }
            other => bail!("this version of the app cannot do {other:?}"),
        }
    }
}

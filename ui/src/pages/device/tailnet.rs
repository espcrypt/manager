//! A board that is somewhere else, through the Tailscale network of its owner.

use super::{connect_first, nothing, page};
use crate::desk::{Desk, Doing, Res};
use crate::icon;
use crate::kit::*;
use crate::theme::{ACCENT, MUTE};
use egui::Ui;
use espcrypt_core::app::{Far, MOST_FAR, Reached, TailnetChoice, TailnetView};
use espcrypt_core::i18n::tr;
use espcrypt_core::t;
use espcrypt_core::tailscale::{Machine, State};
use std::time::Duration;

const DOWNLOAD: &str = "https://tailscale.com/download";

#[derive(Default)]
pub struct TailnetPage {
    now: Res<TailnetView>,
    /// Which step of the wizard, when it is open: this computer, the server,
    /// the machines.
    step: Option<usize>,
    server: String,
    /// The machines that were chosen, by their address, with the port.
    chosen: Vec<(String, String)>,
    /// For which board the choices were filled in.
    filled: String,
    doing: Doing,
}

/// A computer that runs Windows has no SSH as a rule, but can be shown.
fn usual_port(m: &Machine) -> &'static str {
    if m.os == "windows" { "3389" } else { "22" }
}

fn system(os: &str) -> &str {
    match os {
        "linux" => "Linux",
        "windows" => "Windows",
        "macOS" => "macOS",
        "iOS" | "ios" => "iOS",
        "android" => "Android",
        other => other,
    }
}

fn wrong(state: &str) -> Option<&'static str> {
    Some(match state {
        "gone" => t!("The server does not answer. The espvault keeps trying."),
        "other" => t!("Another server answers there than the one that was set up. If that is right, set it up again."),
        "key" => t!("The server does not let the espvault in any more. Set it up again."),
        "memory" => t!("The espvault has too little memory for this now. It tries again by itself."),
        "wifi" => t!("The espvault is not on Wi-Fi."),
        _ => return None,
    })
}

impl TailnetPage {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        if self.doing.done() == Some("set") {
            self.step = None;
        }
        let busy = self.doing.on();
        let board = d.see(|s| s.board().cloned());
        page(ui, d, "Tailnet", busy, |_| {}, |ui| {
            let Some(b) = board else { return connect_first(ui) };
            let st = d.status();
            if !st.tailnet {
                return nothing(ui, t!("This espvault cannot do this. It needs a touch screen and the newest firmware."));
            }
            if !st.unlocked {
                nothing(ui, t!("Unlock your espvault to continue."));
                gap(ui, 12.0);
                ui.vertical_centered(|ui| {
                    if button(t!("Unlock")).look(Look::Primary).show(ui) {
                        d.ask_unlock();
                    }
                });
                return;
            }
            let id = b.id.clone();
            let every = if busy { Duration::from_secs(3600) } else { Duration::from_secs(4) };
            let seen = self.now.every(d, &b.id, st.unlocked, every, move |a| a.tailnet(&id, true));
            let Some(v) = seen.data else {
                if seen.error.is_empty() {
                    crate::kit::busy(ui, t!("Reading the settings…"), 2);
                } else if failed(ui, &tr(&seen.error)) {
                    self.now.again();
                }
                return;
            };
            if self.filled != b.id {
                self.fill(&b.id, &v);
            }
            match self.step {
                Some(step) => self.wizard(ui, d, &b.id, &v, step, busy),
                None => self.all(ui, d, &b.id, &v, busy),
            }
        });
    }

    fn fill(&mut self, id: &str, v: &TailnetView) {
        self.filled = id.into();
        self.step = (!v.is_set()).then_some(0);
        self.chosen = v.board.peers.iter().filter(|p| !p.3).map(|p| (p.1.clone(), p.2.to_string())).collect();
        let same = |name: &str| v.servers.iter().find(|s| s.name == name).map(|s| s.id.clone());
        let best = || v.servers.iter().find(|s| s.outside).or(v.servers.first()).map(|s| s.id.clone());
        self.server = v.board.door.as_ref().and_then(|door| same(&door.name)).or_else(best).unwrap_or_default();
    }

    // ---- how it is

    fn all(&mut self, ui: &mut Ui, d: &Desk, id: &str, v: &TailnetView, busy: bool) {
        let b = &v.board;
        let door = b.door.as_ref().map(|d| d.name.as_str()).unwrap_or_default();
        let state = match b.state.as_str() {
            _ if !b.on => t!("Off").to_string(),
            "open" => t!("Through {0} · {1} ms", door, b.ms),
            "calling" => t!("Calling {0}…", door),
            _ => t!("Not connected").into(),
        };
        group(ui, |g| {
            if let Some(on) = g.toggle(b.on, t!("Reach it from everywhere"), &state, !busy) {
                self.switch(d, id, on);
            }
        });
        if let Some(why) = wrong(&b.state).filter(|_| b.on) {
            gap(ui, 14.0);
            note(ui, Tone::Warn, why);
        }
        if !v.calls_here() {
            gap(ui, 14.0);
            note_with(ui, Tone::Plain, None, t!("This computer is not one of those that the espvault calls."), |ui| {
                if button(t!("Add it")).small().on(!busy).show(ui) {
                    self.step = Some(0);
                }
            });
        } else if !v.hears || v.scale.state != State::On {
            gap(ui, 14.0);
            let off = v.scale.state != State::On;
            let why = if off { t!("Tailscale is off on this computer, so the espvault cannot reach it.") } else { t!("This app does not let the espvault in.") };
            note_with(ui, Tone::Warn, None, why, |ui| {
                if !off && button(t!("Turn on")).small().spin(self.doing.is("hear")).on(!busy).show(ui) {
                    let now = self.now.clone();
                    self.doing.flow(d, "hear", move |d| {
                        let done = d.run("Tailnet", |a| a.hear_boards(true)).is_some();
                        now.again();
                        done
                    });
                }
            });
        }
        head(ui, t!("What it reaches"));
        group(ui, |g| {
            for (i, p) in b.peers.iter().enumerate() {
                let (ms, used) = b.there.get(i).copied().unwrap_or_default();
                let sub = match ms {
                    _ if !b.on || b.state != "open" => format!("{}:{}", p.1, p.2),
                    None => t!("Looking…").into(),
                    Some(-1) => t!("No answer").into(),
                    Some(-2) => t!("The server may not go there").into(),
                    Some(_) if used => t!("Uses the espvault now").into(),
                    Some(_) => t!("There").into(),
                };
                let here = p.3 && p.1 == v.scale.own.ip;
                let value = ms.filter(|ms| *ms >= 0 && b.state == "open").map_or(String::new(), |ms| format!("{ms} ms"));
                let row = Row::new(&p.0).icon(if p.3 { icon::VM } else { icon::TERMINAL }).sub(sub).value(value).dim(ms == Some(-1));
                g.line(if here { row.tag(t!("This computer"), MUTE) } else { row });
            }
        });
        gap(ui, 10.0);
        if button(t!("Change")).on(!busy).full(ui).show(ui) {
            self.filled.clear();
            self.fill(id, v);
            self.step = Some(1);
        }
        below(ui, t!("Of your computers, only paired ones can use the espvault. The server passes it on and cannot read it."));
    }

    fn switch(&self, d: &Desk, id: &str, on: bool) {
        let (id, now) = (id.to_string(), self.now.clone());
        self.doing.flow(d, "switch", move |d| {
            let done = d.run("Tailnet", |a| a.switch_tailnet(&id, on)).is_some();
            now.again();
            done
        });
    }

    // ---- the wizard

    fn wizard(&mut self, ui: &mut Ui, d: &Desk, id: &str, v: &TailnetView, step: usize, busy: bool) {
        sub(t!("Step {0} of {1}", step + 1, 3)).show(ui);
        gap(ui, 4.0);
        let good = match step {
            0 => self.this_computer(ui, d, v),
            1 => self.which_server(ui, d, v, busy),
            _ => self.machines(ui, v, busy),
        };
        gap(ui, 18.0);
        let setting = self.doing.is("set");
        if setting {
            hint(t!("Answer on the screen of the espvault when it asks.")).center().show(ui);
            gap(ui, 8.0);
        }
        let name = match step {
            _ if setting => t!("Setting it up…"),
            2 => t!("Set it up"),
            _ => t!("Next"),
        };
        if primary(name).spin(setting).on(good && !busy).full(ui).show(ui) {
            if step < 2 {
                self.step = Some(step + 1);
            } else {
                self.set(d, id, v);
            }
        }
        gap(ui, 8.0);
        let first = step == 0 && !v.is_set();
        if !first && button(if step == 0 { t!("Cancel") } else { t!("Back") }).on(!busy).full(ui).show(ui) {
            self.step = step.checked_sub(1);
        }
    }

    fn this_computer(&self, ui: &mut Ui, d: &Desk, v: &TailnetView) -> bool {
        title(t!("Tailscale on this computer")).show(ui);
        gap(ui, 6.0);
        hint(t!("With Tailscale your computers and servers are on one private network, wherever they are. The espvault gets on it through one of your servers. Then it works here when it is somewhere else, also on the hotspot of your phone.")).show(ui);
        gap(ui, 14.0);
        let own = &v.scale.own;
        let (row, get) = match v.scale.state {
            State::Missing => (Row::new(t!("Tailscale is not installed")).explain(t!("Install it, sign in, and come back here.")), true),
            State::Off => (Row::new(t!("Tailscale is off")).explain(t!("Turn it on and sign in, and come back here.")), false),
            State::On => (Row::new(&own.name).sub(&own.ip).tag(t!("On"), ACCENT), false),
        };
        group(ui, |g| {
            g.row(row.icon(icon::VM), |ui| {
                if get && button(t!("Get Tailscale")).show(ui) {
                    d.open_url(DOWNLOAD);
                }
            });
        });
        v.scale.state == State::On
    }

    fn which_server(&mut self, ui: &mut Ui, d: &Desk, v: &TailnetView, busy: bool) -> bool {
        title(t!("The server it goes through")).show(ui);
        gap(ui, 6.0);
        hint(t!("The espvault signs in there with a key of its own, which can do nothing else than go on to the machines you choose. Tailscale has to be on that server too.")).show(ui);
        gap(ui, 14.0);
        if v.servers.is_empty() {
            note_with(ui, Tone::Plain, None, t!("There is no server in this app yet."), |ui| {
                if button(t!("Add a server")).small().show(ui) {
                    d.go("servers");
                }
            });
            return false;
        }
        group(ui, |g| {
            for s in &v.servers {
                let sub = if s.outside { t!("Works from everywhere") } else { t!("Works only on its own network") };
                if g.line(Row::new(&s.name).icon(icon::TERMINAL).sub(sub).press(!busy).plain().chosen(s.id == self.server)) {
                    self.server = s.id.clone();
                }
            }
        });
        let chosen = v.servers.iter().find(|s| s.id == self.server);
        if chosen.is_some_and(|s| !s.outside) {
            gap(ui, 12.0);
            note(ui, Tone::Warn, t!("The espvault only finds this server on the same network. Give it an address for outside in its settings, or choose another one."));
        }
        chosen.is_some()
    }

    fn machines(&mut self, ui: &mut Ui, v: &TailnetView, busy: bool) -> bool {
        title(t!("What it should reach")).show(ui);
        gap(ui, 6.0);
        hint(t!("This computer is always one of them. Of the others the espvault shows on its screen whether they answer and how fast, at the port you give.")).show(ui);
        gap(ui, 14.0);
        let known = |ip: &str| v.scale.others.iter().any(|m| m.ip == ip);
        // Those that are not on the tailnet any more can still be taken out.
        let gone = v.board.peers.iter().filter(|p| !p.3 && !known(&p.1)).map(|p| Machine { name: p.0.clone(), ip: p.1.clone(), ..Default::default() });
        let all: Vec<Machine> = v.scale.others.iter().cloned().chain(gone).collect();
        let apps = v.board.peers.iter().filter(|p| p.3 && p.1 != v.scale.own.ip).count();
        let room = MOST_FAR - 1 - apps;
        group(ui, |g| {
            g.line(Row::new(&v.scale.own.name).tag(t!("This computer"), MUTE).tick(true).on(false));
            for m in &all {
                let at = self.chosen.iter().position(|c| c.0 == m.ip);
                let sub = if m.online { system(&m.os).to_string() } else { [system(&m.os), t!("not there now")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ") };
                let can = !busy && (at.is_some() || self.chosen.len() < room);
                let row = Row::new(&m.name).sub(sub).tick(at.is_some()).press(can).plain().on(can);
                let r = g.row(row, |ui| {
                    if let Some(c) = at.and_then(|i| self.chosen.get_mut(i)) {
                        input(&mut c.1).id(("port", &m.ip)).width(64.0).limit(5).hint(t!("Port")).show(ui);
                        c.1.retain(|x| x.is_ascii_digit());
                    }
                });
                if r.clicked() {
                    match at {
                        Some(i) => drop(self.chosen.remove(i)),
                        None => self.chosen.push((m.ip.clone(), usual_port(m).into())),
                    }
                }
            }
        });
        if all.is_empty() {
            below(ui, t!("There is nothing else on your tailnet yet."));
        }
        self.chosen.iter().all(|c| c.1.parse::<u16>().is_ok_and(|p| p > 0))
    }

    fn set(&self, d: &Desk, id: &str, v: &TailnetView) {
        let before: &Reached = &v.board;
        let machine = |(ip, port): &(String, String)| {
            let name = v.scale.others.iter().find(|m| m.ip == *ip).map(|m| m.name.clone());
            let name = name.or_else(|| before.peers.iter().find(|p| p.1 == *ip).map(|p| p.0.clone()))?;
            Some(Far(name, ip.clone(), port.parse().ok()?, false))
        };
        let choice = TailnetChoice { server: self.server.clone(), machines: self.chosen.iter().filter_map(machine).collect() };
        let (id, now) = (id.to_string(), self.now.clone());
        self.doing.flow(d, "set", move |d| {
            let done = d.run("Tailnet", |a| a.set_tailnet(&id, choice)).is_some();
            now.again();
            done
        });
    }
}

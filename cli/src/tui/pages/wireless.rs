//! Boards over Wi-Fi and Bluetooth.

use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Board, Read, short};
use super::super::style::{dim, warn};
use super::super::{Model, Row};
use super::serial;
use anyhow::Context;
use espcrypt_core::app::{App, Network, WirelessChange, WirelessPairing};
use espcrypt_core::board::{BLUETOOTH, Radio, WIFI, discover, search_ble};
use std::rc::Rc;
use std::time::Duration;

/// The choices, and what the board calls them.
const MODES: [(&str, &str); 3] = [("Off", ""), ("Wi-Fi", WIFI), ("Bluetooth", BLUETOOTH)];

impl Model {
    fn pairing(&self, id: &str) -> Option<&WirelessPairing> {
        self.snap.settings.wireless.get(&serial(id).to_uppercase())
    }

    pub(super) fn wireless_rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for b in &self.snap.boards {
            out.push(self.wireless_row(b));
            if let Some(Ok(r)) = self.radio.get(&b.id).filter(|_| b.air.is_none()) {
                out.extend(self.radio_rows(b, r));
            }
        }
        for (id, p) in &self.snap.settings.wireless {
            if self.snap.boards.iter().any(|b| b.serial.eq_ignore_ascii_case(id)) {
                continue;
            }
            let last = match () {
                _ if p.ble => "last over Bluetooth".into(),
                _ if p.last_ip.is_empty() => "no address yet".into(),
                _ => format!("last at {}", p.last_ip),
            };
            let row = Row::new(format!("{} (not reached)", short(id)), format!("paired · {} · {last}", p.pairing.name));
            out.push(row.styled(dim()).with('x', &Rc::new(id.clone()), |m, id| m.unpair_board(id)));
        }
        let scan = "every board on this network or near this computer, paired or not";
        out.push(Row::action("Scan the air", scan, Model::scan_air));
        out.push(Row::action("Search again", "look for the paired boards over the air now", |m| {
            m.notify("Looking for boards over the air…");
            m.refresh(Read::Changed);
        }));
        out
    }

    fn wireless_row(&self, b: &Board) -> Row {
        let mut row = Row::new(b.name(), match b.air {
            None => "USB",
            Some("Wi-Fi") => &b.port,
            Some(way) => way,
        });
        if self.pairing(&b.id).is_some() {
            row = row.also(" · paired");
        }
        row = match (self.radio.get(&b.id), &b.st.radio) {
            (Some(Err(e)), _) => row.also(" · ").part(e, warn()),
            (Some(Ok(r)), _) | (None, Some(r)) => {
                row.also(format!(" · {}", crate::board::radio_line(r)))
            }
            (None, None) => row.also(" · enter reads its settings"),
        };
        let b = Rc::new(b.clone());
        row.with('\n', &b, |m, b| m.read_radio(&b.id))
            .with('m', &b, Model::wireless_mode)
            .with('p', &b, Model::pair_board)
            .with('x', &b, |m, b| m.unpair_board(&b.id))
            .with('N', &b, |m, b| {
                if b.air.is_some() {
                    return m.fail("Wireless settings change over USB only");
                }
                let id = b.id.clone();
                m.ask(Confirm::new(
                    format!("Give {} a new radio name?", b.label()),
                    "It restarts; paired computers keep working. Confirm it on the board (BOOT when it blinks, or its screen).",
                    move |m| m.set_radio(&id, WirelessChange { new_name: true, ..Default::default() }),
                ));
            })
    }

    /// What can be done with the settings that were read.
    fn radio_rows(&self, b: &Board, r: &Radio) -> Vec<Row> {
        let mut out = Vec::new();
        if r.safe_mode {
            let (id, features) = (b.id.clone(), r.features.clone());
            out.push(Row::new("  Turn wireless back on", "it is off after repeated crashes").styled(warn()).enter(move |m| {
                m.set_radio(&id, WirelessChange { features: features.clone(), ..Default::default() });
            }));
        }
        let own = self.pairing(&b.id).map(|p| p.pairing.key_id.as_str());
        for c in &r.clients {
            let who = if own == Some(&c.key_id) { "this computer" } else { "paired computer" };
            let x = Rc::new((b.clone(), c.clone()));
            out.push(Row::new(format!("  {}", c.label), who).with('x', &x, |m, (b, c)| {
                let (id, key, label) = (b.id.clone(), c.key_id.clone(), c.label.clone());
                let text = format!("That computer can then no longer reach {} over the air.", b.label());
                m.ask(Confirm::new(format!("Remove {label}?"), text, move |m| {
                    m.radio.remove(&id);
                    m.run("Removing…", move |a| a.unpair_wireless(&id, Some(&key)).map(|()| format!("{label} removed")));
                }));
            }));
        }
        out
    }

    fn scan_air(&mut self) {
        let paired: Vec<String> = self.snap.settings.wireless.keys().cloned().collect();
        let look = |_: &_| {
            let near = std::thread::spawn(|| search_ble(Duration::from_secs(5), |_| false));
            let list = discover(Duration::from_secs(2));
            // Without Bluetooth on this computer the rest still counts.
            Ok((list, near.join().ok().and_then(|n| n.ok()).unwrap_or_default()))
        };
        self.work("Listening for boards…", look, move |m, (mut list, mut near)| {
            list.sort_by(|a, b| a.id.cmp(&b.id));
            near.sort_by(|a, b| a.id.cmp(&b.id));
            let n = list.len() + near.len();
            m.notify(if n == 0 { "No board answers on this network or over Bluetooth".into() } else { format!("{n} board(s) answer") });
            let known = |id: &str| if paired.contains(&id.to_uppercase()) { "paired" } else { "not paired" };
            let on = list.iter().map(|w| [short(&w.id), &w.name, &w.chip, &w.ip, &w.host, known(&w.id)].join("  "));
            m.nearby = on.chain(near.iter().map(|b| [short(&b.id), &b.name, "Bluetooth", known(&b.id)].join("  "))).collect();
        });
    }

    fn read_radio(&mut self, id: &str) {
        let (on, id) = (id.to_string(), id.to_string());
        let read = move |a: &std::sync::Arc<App>| {
            let w = a.wireless(&on).and_then(|w| w.radio.context("this firmware has no wireless"));
            Ok(w.map_err(|e| App::plain(&e)))
        };
        self.work("Reading the wireless settings…", read, move |m, r| drop(m.radio.insert(id, r)));
    }

    fn set_radio(&mut self, id: &str, change: WirelessChange) {
        self.radio.remove(id);
        let id = id.to_string();
        self.run("Saving on the board: press BOOT when it blinks twice, or answer on its screen…", move |a| {
            let label = a.board(&id)?.label.clone();
            a.set_wireless(&id, change).map(|()| format!("{label} saved its wireless settings and restarts"))
        });
    }

    fn wireless_mode(&mut self, b: &Board) {
        if b.air.is_some() {
            return self.fail("Wireless settings change over USB only: plug the board in");
        }
        let now = self.radio.get(&b.id).and_then(|r| r.as_ref().ok()).or(b.st.radio.as_ref()).cloned().unwrap_or_default();
        let modes = MODES.iter().filter(|m| m.1 != BLUETOOTH || now.has_bluetooth());
        let is = MODES.iter().find(|m| m.1 == now.mode()).map_or("Off", |m| m.0);
        let on = |f: &Form| f.is(0, "Wi-Fi");
        let knows = now.spare.is_some();
        let second = move |f: &Form| knows && f.is(0, "Wi-Fi");
        let more = if now.button { " On a charger one click on BOOT changes it too." } else { "" };
        let fields = vec![
            Field::choice("Mode", modes.map(|m| m.0)).at(is),
            Field::text("Network (SSID)", "your Wi-Fi name").with(&now.ssid).when(on),
            Field::secret("Wi-Fi password", "empty = keep the saved one").when(on),
            Field::text("Spare network", "for when that one is not there; empty = none").with(now.spare.as_deref().unwrap_or_default()).when(second),
            Field::secret("Its password", "empty = keep the saved one").when(second),
        ];
        let id = b.id.clone();
        let form = Form::new(format!("Wireless for {}", b.label()), fields, move |m, v| {
            let on = v[0] == "Wi-Fi";
            let ssid = v[1].trim();
            if on && ssid.is_empty() {
                return m.fail("Enter the network name");
            }
            let spare = Network { ssid: v[3].trim().into(), password: v[4].clone() };
            let other = now.spare.as_ref().is_some_and(|was| *was != spare.ssid || !was.is_empty() && !spare.password.is_empty());
            let change = WirelessChange {
                features: now.only(MODES.iter().find(|m| m.0 == v[0]).map_or("", |m| m.1)),
                ssid: on.then(|| ssid.into()),
                password: (on && !v[2].is_empty()).then(|| v[2].clone()),
                spare: (on && other).then_some(spare),
                new_name: false,
            };
            m.set_radio(&id, change);
        });
        self.open(form.note(format!("One at a time. Bluetooth keeps the board cooler and needs no network, but it is slower and only works near the computer.{more}")));
    }

    fn pair_board(&mut self, b: &Board) {
        if b.air.is_some() {
            return self.fail("Pairing goes over USB: plug the board in");
        }
        let (id, label) = (b.id.clone(), b.label());
        let how = if b.st.screen { "Answer on the screen of" } else { "Press BOOT (the LED blinks white) on" };
        self.run(format!("{how} {} to confirm (30 s)…", short(&id)), move |a| {
            a.pair_wireless(&id).map(|()| format!("Paired with {label}"))
        });
    }

    /// Ends the pairing with a board, by its ID or its serial number.
    fn unpair_board(&mut self, id: &str) {
        let serial = serial(id).to_uppercase();
        if self.pairing(&serial).is_none() {
            return self.fail(format!("This computer is not paired with {}", short(id)));
        }
        let title = format!("Unpair {}?", short(id));
        self.ask(Confirm::new(title, "This computer can then only reach it over USB.", move |m| {
            m.run("Unpairing…", move |a| {
                let said = format!("Removed the pairing with {}", short(&serial));
                let here = a.entries().into_iter().find(|e| e.serial.eq_ignore_ascii_case(&serial));
                if let Some(e) = &here {
                    a.unpair_wireless(&e.id, None)?;
                } else {
                    a.change(|s| drop(s.wireless.remove(&serial)))?;
                }
                let gone = here.is_some_and(|e| !e.remote());
                Ok(if gone { said } else { said + "; the board still lists it until you remove it over USB" })
            });
        }));
    }
}

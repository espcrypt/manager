//! Boards over Wi-Fi.

use super::super::input::{Confirm, Field, Form};
use super::super::snap::{Board, Read, short};
use super::super::style::{dim, warn};
use super::super::{Model, Row};
use super::serial;
use anyhow::Context;
use espcrypt_core::app::{App, WirelessChange, WirelessPairing};
use espcrypt_core::board::{Radio, discover};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

fn wifi(r: &Radio) -> bool {
    r.features.get("wifiMirror").copied().unwrap_or_default()
}

fn radio_text(r: &Radio) -> String {
    let mut out = match wifi(r) {
        true if r.wifi_connected => format!("Wi-Fi on {} ({})", r.ssid, r.ip),
        true => "Wi-Fi on, not on the network".into(),
        false => "wireless off".into(),
    };
    if !r.name.is_empty() {
        out += &format!(" · name {}", r.name);
    }
    if !r.clients.is_empty() {
        out += &format!(" · {} paired computer(s)", r.clients.len());
    }
    out
}

impl Model {
    fn pairing(&self, id: &str) -> Option<&WirelessPairing> {
        self.snap.settings.wireless.get(&serial(id).to_uppercase())
    }

    pub(super) fn wireless_rows(&self) -> Vec<Row> {
        let mut out = Vec::new();
        for b in &self.snap.boards {
            out.push(self.wireless_row(b));
            if let Some(Ok(r)) = self.radio.get(&b.id).filter(|_| !b.wifi) {
                out.extend(self.radio_rows(b, r));
            }
        }
        for (id, p) in &self.snap.settings.wireless {
            if self.snap.boards.iter().any(|b| b.serial.eq_ignore_ascii_case(id)) {
                continue;
            }
            let last = if p.last_ip.is_empty() { "no address yet" } else { &p.last_ip };
            let row = Row::new(format!("{} (not reached)", short(id)), format!("paired · {} · last at {last}", p.pairing.name));
            out.push(row.styled(dim()).with('x', &Rc::new(id.clone()), |m, id| m.unpair_board(id)));
        }
        let scan = "every board that answers on this Wi-Fi network, paired or not";
        out.push(Row::action("Scan the network", scan, Model::scan_network));
        out.push(Row::action("Search again", "look for the paired boards over the air now", |m| {
            m.notify("Looking for boards over the air…");
            m.refresh(Read::Changed);
        }));
        out
    }

    fn wireless_row(&self, b: &Board) -> Row {
        let mut row = Row::new(b.name(), if b.wifi { &b.port } else { "USB" });
        if self.pairing(&b.id).is_some() {
            row = row.also(" · paired");
        }
        row = match (self.radio.get(&b.id), &b.st.radio) {
            (Some(Err(e)), _) => row.also(" · ").part(e, warn()),
            (Some(Ok(r)), _) | (None, Some(r)) => {
                let row = row.also(format!(" · {}", radio_text(r)));
                if r.safe_mode { row.also(" · ").part("safe mode", warn()) } else { row }
            }
            (None, None) => row.also(" · enter reads its settings"),
        };
        let b = Rc::new(b.clone());
        row.with('\n', &b, |m, b| m.read_radio(&b.id))
            .with('m', &b, Model::wireless_mode)
            .with('p', &b, Model::pair_board)
            .with('x', &b, |m, b| m.unpair_board(&b.id))
            .with('N', &b, |m, b| {
                if b.wifi {
                    return m.fail("Wireless settings change over USB only");
                }
                let id = b.id.clone();
                m.ask(Confirm::new(
                    format!("Give {} a new radio name?", b.label()),
                    "It restarts; paired computers keep working. Press BOOT on the board when it blinks.",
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
                let text = format!("That computer can then no longer reach {} over Wi-Fi.", b.label());
                m.ask(Confirm::new(format!("Remove {label}?"), text, move |m| {
                    m.radio.remove(&id);
                    m.run("Removing…", move |a| a.unpair_wireless(&id, Some(&key)).map(|()| format!("{label} removed")));
                }));
            }));
        }
        out
    }

    fn scan_network(&mut self) {
        let paired: Vec<String> = self.snap.settings.wireless.keys().cloned().collect();
        self.work("Scanning the network…", |_| Ok(discover(Duration::from_secs(2))), move |m, mut list| {
            list.sort_by(|a, b| a.id.cmp(&b.id));
            m.notify(if list.is_empty() { "No board answers on this network".into() } else { format!("{} board(s) on this network", list.len()) });
            let line = |w: espcrypt_core::board::WifiBoard| {
                let known = if paired.contains(&w.id.to_uppercase()) { "paired" } else { "not paired" };
                [short(&w.id), &w.name, &w.chip, &w.ip, &w.host, known].join("  ")
            };
            m.nearby = list.into_iter().map(line).collect();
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
        self.run("Saving on the board: press BOOT when it blinks twice…", move |a| {
            let label = a.board(&id)?.label.clone();
            a.set_wireless(&id, change).map(|()| format!("{label} saved its wireless settings and restarts"))
        });
    }

    fn wireless_mode(&mut self, b: &Board) {
        if b.wifi {
            return self.fail("Wireless settings change over USB only: plug the board in");
        }
        let now = self.radio.get(&b.id).and_then(|r| r.as_ref().ok()).or(b.st.radio.as_ref());
        let on = |f: &Form| f.is(0, "Wi-Fi");
        let fields = vec![
            Field::choice("Mode", ["Off", "Wi-Fi"]).at(if now.is_some_and(wifi) { "Wi-Fi" } else { "Off" }),
            Field::text("Network (SSID)", "your Wi-Fi name").with(now.map_or("", |r| &r.ssid)).when(on),
            Field::secret("Wi-Fi password", "empty = keep the saved one").when(on),
        ];
        let id = b.id.clone();
        let form = Form::new(format!("Wireless for {}", b.label()), fields, move |m, v| {
            let on = v[0] == "Wi-Fi";
            let ssid = v[1].trim();
            if on && ssid.is_empty() {
                return m.fail("Enter the network name");
            }
            let change = WirelessChange {
                features: BTreeMap::from([("wifiMirror".into(), on)]),
                ssid: on.then(|| ssid.into()),
                password: (on && !v[2].is_empty()).then(|| v[2].clone()),
                new_name: false,
            };
            m.set_radio(&id, change);
        });
        self.open(form.note("Wi-Fi: mirror sync and vaults on your network."));
    }

    fn pair_board(&mut self, b: &Board) {
        if b.wifi {
            return self.fail("Pairing goes over USB: plug the board in");
        }
        let (id, label) = (b.id.clone(), b.label());
        self.run(format!("Press BOOT on {} to confirm (the LED blinks white, 30 s)…", short(&id)), move |a| {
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
                let gone = here.is_some_and(|e| !e.wifi());
                Ok(if gone { said } else { said + "; the board still lists it until you remove it over USB" })
            });
        }));
    }
}

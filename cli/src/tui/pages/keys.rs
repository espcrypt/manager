//! SSH keys with their agent, and keys for certificates and signing.

use super::super::command::quoted;
use super::super::input::{Confirm, Field, Form};
use super::super::snap::{On, short};
use super::super::style::dim;
use super::super::{Model, Row};
use super::at;
use crate::ssh::kind;
use espcrypt_core::board::{Key, SshKey};
use std::rc::Rc;

impl Model {
    pub(super) fn ssh_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.ssh.iter().map(|k| self.ssh_row(k)).collect();
        if out.is_empty() {
            let why = if self.snap.unlocked().is_empty() { "unlock a board to see its keys" } else { "no SSH keys yet" };
            out.push(Row::new("No keys", why).styled(dim()));
        }
        out.push(Row::action("+ New SSH key", "generated on the board", Model::new_ssh_key));
        out.extend(self.agent_rows());
        out
    }

    fn ssh_row(&self, k: &On<SshKey>) -> Row {
        let x = &k.it;
        let kind = x.public.name();
        let add = format!("{}ssh add {} |", self.board_flag(&k.board), quoted(&x.label));
        let row = Row::new(&x.label, format!("{kind} · board {} · slot {}", short(&k.board), x.id));
        let k = Rc::new(k.clone());
        row.with('\n', &k, |m, k| m.info(format!("Public key: {}   (c = copy)", k.it.label), &k.it.authorized()))
            .with('c', &k, |m, k| match m.app.copy(&k.it.authorized()) {
                Ok(()) => m.notify("Public key copied"),
                Err(e) => m.fail(format!("Could not copy: {e:#}")),
            })
            .key('a', move |m| m.ask_line(&add))
            .with('r', &k, |m, k| {
                let (id, key) = (k.board.clone(), k.it.id);
                m.open(Form::new("Rename SSH key", vec![Field::text("Name", &k.it.label).with(&k.it.label)], move |m, v| {
                    m.run("Renaming…", move |a| at(a, &id)?.rename_ssh_key(key, v[0].trim()).map(|()| "Renamed".into()));
                }));
            })
            .with('x', &k, |m, k| {
                let (id, key) = (k.board.clone(), k.it.id);
                let ask = Confirm::new(
                    format!("Delete SSH key {}", k.it.label),
                    "The private key is erased from the board for ever. Servers that only accept this key lock you out.",
                    move |m| m.run("Deleting key…", move |a| at(a, &id)?.delete_ssh_key(key).map(|()| "Key deleted".into())),
                );
                m.ask(ask.typed("DELETE"));
            })
    }

    pub(super) fn new_ssh_key(&mut self) {
        // Older firmware makes only this one.
        let new = self.snap.unlocked().iter().all(|b| !b.st.ssh_key_types.is_empty());
        let kinds = if new { &["ed25519", "p256", "p384", "rsa3072", "rsa4096"][..] } else { &["p256"] };
        let fields = vec![Field::text("Name", "e.g. github"), Field::choice("Type", kinds.iter().copied())];
        self.on_a_board("New SSH key", "", fields, |a, id, v| {
            let label = v[0].trim();
            anyhow::ensure!(!label.is_empty(), "Give the key a name");
            let (alg, bits) = kind(&v[1])?;
            let k = at(a, id)?.new_ssh_key(label, alg, bits)?;
            a.copy(&k.key.authorized())?;
            Ok(format!("Key {} created; public key copied", k.key.label))
        });
    }

    fn agent_rows(&self) -> [Row; 2] {
        let s = &self.snap;
        let socket = &s.agent.socket;
        let agent = if s.agent.running {
            Row::action("Stop SSH agent", format!("running on {socket}"), |m| {
                m.run("Stopping the SSH agent…", |a| {
                    a.stop_agent();
                    Ok("SSH agent stopped".into())
                });
            })
        } else if s.agent_elsewhere {
            Row::action("SSH agent", format!("the espcrypt app's agent runs on {socket}"), |m| {
                m.fail(format!("an SSH agent already runs on {} (the espcrypt app's): use that one", m.snap.agent.socket));
            })
        } else {
            Row::action("Start SSH agent", "ssh signs with the board's keys while this window is open", |m| {
                m.run("Starting the SSH agent…", |a| a.start_agent().map(|()| "SSH agent running; it stops when you quit".into()));
            })
        };
        let config = if s.agent.in_config {
            Row::action("Remove the agent from ~/.ssh/config", "ssh uses the espcrypt agent now", |m| {
                m.run("Updating ~/.ssh/config…", |a| a.set_ssh_config(false).map(|()| "Removed the agent from ~/.ssh/config".into()));
            })
        } else {
            Row::action("Use the agent in ~/.ssh/config", format!("IdentityAgent {socket} for all hosts"), |m| {
                m.run("Updating ~/.ssh/config…", |a| {
                    a.set_ssh_config(true).map(|()| "ssh now uses the espcrypt agent (backup: config.espcrypt.bak)".into())
                });
            })
        };
        [agent, config]
    }

    // ---- For certificates and signing ----

    pub(super) fn key_rows(&self) -> Vec<Row> {
        let mut out: Vec<Row> = self.snap.keys.iter().map(|k| self.key_row(k)).collect();
        if out.is_empty() {
            out.push(self.nothing("No keys", "for certificates, signing files and programs, and PGP"));
        }
        out.push(Row::action("+ Key", "RSA, Ed25519 or ECDSA, made on the board", Model::new_key));
        out.push(Row::action("↗ Import a key", "a .pem, .key or .p12 file", |m| m.ask_line("rsa import \"|\"")));
        out
    }

    fn key_row(&self, k: &On<Key>) -> Row {
        let (at, name) = (self.board_flag(&k.board), quoted(&k.it.label));
        let mut detail = k.it.public.name();
        if k.it.cert.as_ref().is_some_and(|c| !c.is_empty()) {
            detail += " · has a certificate";
        }
        if k.it.ssh {
            detail += " · used for SSH";
        }
        Row::new(&k.it.label, detail)
            .line('\n', format!("{at}rsa public {name}"))
            .line('c', format!("{at}cert show {name}"))
            .ask('g', format!("{at}cert csr {name} --cn |"))
            .ask('f', format!("{at}cert self-sign {name} --cn |"))
            .ask('s', format!("{at}rsa sign {name} \"|\""))
            .ask('w', format!("{at}codesign {name} \"|\""))
            .line('h', format!("{at}ssh {} {name}", if k.it.ssh { "unuse" } else { "use" }))
            .ask('a', format!("{at}ssh add {name} |"))
            .ask('r', format!("{at}rsa rename {name} |"))
            .line('x', format!("{at}rsa delete {name}"))
    }

    pub(super) fn new_key(&mut self) {
        self.ask_line("rsa generate |name --type ed25519");
    }
}

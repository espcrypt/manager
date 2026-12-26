//! Signing in with SSH through the board.

use super::page;
use crate::desk::{Desk, Doing, Res};
use crate::flows::copy;
use crate::kit::*;
use crate::pages::settings::set;
use egui::Ui;
use espcrypt_core::app::AgentStatus;
use espcrypt_core::t;
use std::time::Duration;

#[derive(Default)]
pub struct Agent {
    pub now: Res<AgentStatus>,
    doing: Doing,
}

impl Agent {
    pub fn show(&mut self, ui: &mut Ui, d: &Desk) {
        let now = self.now.every(d, 0, self.doing.on(), Duration::from_secs(3), |a| Ok(a.agent_status())).data.unwrap_or_default();
        let (s, busy) = (d.app.settings(), self.doing.on());
        let ready = now.running && now.in_config;
        page(ui, d, t!("SSH agent"), busy, |_| {}, |ui| {
            group(ui, |g| {
                let how = if ready {
                    t!("ssh, git and VS Code use it")
                } else if now.running {
                    t!("Running, but ssh does not use it yet")
                } else {
                    t!("Off")
                };
                if let Some(on) = g.toggle(ready, t!("Sign in with the espvault"), how, !busy) {
                    self.turn(d, on, now.in_config);
                }
                if let Some(v) = g.toggle(s.confirm_sign, t!("Ask before every sign-in"), "", true) {
                    set(d, move |s| s.confirm_sign = v);
                }
                if let Some(v) = g.toggle(s.agent_autostart, t!("Start with espcrypt"), "", true) {
                    set(d, move |s| s.agent_autostart = v);
                }
            });
            head(ui, t!("Use it in one terminal"));
            let line = if cfg!(windows) { format!("$env:SSH_AUTH_SOCK = \"{}\"", now.socket) } else { format!("export SSH_AUTH_SOCK=\"{}\"", now.socket) };
            if command(ui, &line) {
                copy(d, line);
            }
            below(ui, t!("To sign Git commits: on the SSH keys page, open the menu of a key and choose “Sign Git commits with this key…”."));
        });
    }

    fn turn(&self, d: &Desk, on: bool, in_config: bool) {
        self.doing.flow(d, "turn", move |d| {
            let said = if on { t!("SSH now uses your espvault") } else { t!("SSH agent is off") };
            let done = d.run_say("", said, |a| {
                if on {
                    a.start_agent()?;
                    if !in_config {
                        a.set_ssh_config(true)?;
                    }
                } else {
                    a.stop_agent();
                    a.set_ssh_config(false)?;
                }
                a.set(|s| s.agent_autostart = on)
            });
            d.look();
            done.is_some()
        });
    }
}

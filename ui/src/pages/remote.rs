//! What is on the servers of the board: drives with their own keyfile, and
//! folders that are a vault.

use crate::desk::{Desk, Res, Topic, clean_text};
use espcrypt_core::server::{DriveView, VaultInfo, View as Server};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[derive(Default)]
pub struct There {
    pub drives: Vec<DriveView>,
    pub folders: Vec<VaultInfo>,
}

/// One server and what is known of its contents.
#[derive(Clone)]
pub struct Host {
    pub s: Server,
    pub there: Option<Arc<There>>,
    pub error: String,
    pub loading: bool,
}

#[derive(Default)]
pub struct Remote {
    list: Res<Vec<Server>>,
    each: HashMap<String, Res<There>>,
    pub hosts: Vec<Host>,
    pub listed: bool,
    pub error: String,
}

impl Remote {
    /// Reads them in the background, also while another page is open: vaults on
    /// a server belong between the other ones right away.
    pub fn look(&mut self, d: &Desk) {
        if d.still() {
            return;
        }
        if !d.unlocked() {
            if self.listed || !self.hosts.is_empty() {
                *self = Remote::default();
            }
            return;
        }
        let who = d.see(|s| s.serial());
        let list = self.list.see(d, &who, d.turns(&[Topic::Servers]), |a| {
            let mut tries = 0;
            loop {
                match a.servers.list() {
                    Err(_) if tries < 4 => std::thread::sleep(Duration::from_secs(1)),
                    r => return r,
                }
                tries += 1;
            }
        });
        self.listed = !list.pending();
        self.error = clean_text(&list.error);
        let Some(servers) = list.data else { return };
        self.each.retain(|id, _| servers.iter().any(|s| s.id == *id));
        let turn = d.turns(&[Topic::Servers, Topic::Vaults]);
        self.hosts = servers.iter().map(|s| {
            let id = s.id.clone();
            let seen = self.each.entry(id.clone()).or_default().see(d, &who, turn, move |a| {
                if !a.check_server(&id)?.health.connected {
                    // It says itself why.
                    anyhow::ensure!(a.servers.list()?.iter().any(|s| s.id == id), "the server is gone");
                }
                Ok(There { drives: a.drives_on(&id)?.list(&a.ctx, &id)?, folders: a.servers.vaults(&a.ctx, &id)? })
            });
            Host { s: s.clone(), error: clean_text(&seen.error), loading: seen.loading, there: seen.data }
        })
        .collect();
    }

    /// Reads all of it again.
    pub fn again(&self) {
        self.list.again();
        self.each.values().for_each(Res::again);
    }

    pub fn host(&self, id: &str) -> Option<&Host> {
        self.hosts.iter().find(|h| h.s.id == id)
    }

    /// The drive with this id on a server.
    pub fn drive(&self, server: &str, id: &str) -> Option<&DriveView> {
        self.host(server)?.there.as_ref()?.drives.iter().find(|c| c.item.id == id)
    }

    /// For showing pages without a board.
    pub fn put(&mut self, s: Server, there: There) {
        self.listed = true;
        self.hosts.push(Host { s, there: Some(Arc::new(there)), error: String::new(), loading: false });
    }
}

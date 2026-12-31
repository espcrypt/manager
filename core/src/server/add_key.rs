//! Putting a public key on a server, so that it lets that key in.

use super::fail::{Fail, is};
use super::record::{Kept, Record, key_from_line, line_of};
use super::setup::{ADD_KEY, SetupRequest, clean_comment, clean_request, with_args};
use super::ssh::{Auth, Client};
use super::{Conn, Servers, conn};
use crate::proc::Ctx;
use anyhow::{Result, anyhow, bail};
use std::sync::Arc;
use std::time::Duration;

/// server_id is a server of espcrypt, which signs in with its own key; without
/// it setup tells where the server is and how to sign in this once.
#[derive(Clone, Default)]
pub struct AddKeyRequest {
    pub key: String,
    pub name: String,
    pub server_id: String,
    pub setup: SetupRequest,
}

/// already: the server knew the key. works: a sign-in with it succeeded.
/// Without its private part on an unlocked espvault that is not tried, and
/// neither is it when note says why.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AddedKey {
    pub server: String,
    pub already: bool,
    pub works: bool,
    pub note: String,
}

impl Servers {
    pub fn add_key(&self, ctx: &Ctx, mut q: AddKeyRequest) -> Result<AddedKey> {
        let wire = key_from_line(&q.key).ok().filter(|k| russh::keys::PublicKey::from_bytes(k).is_ok());
        let line = line_of(&wire.ok_or_else(|| anyhow!("this is not an SSH public key"))?);
        let mut out = AddedKey::default();
        let (client, target): (Arc<Client>, _) = if !q.server_id.is_empty() {
            let (r, conn) = self.open(&q.server_id)?;
            out.server = r.name.clone();
            (conn.client(ctx)?, r.target())
        } else {
            clean_request(&mut q.setup)?;
            if q.setup.host_key.is_empty() {
                bail!("check the fingerprint of the server first");
            }
            out.server = format!("{}@{}", q.setup.user, q.setup.host);
            let target = q.setup.target();
            (Arc::new(Conn::try_sign_in(ctx, &target, &q.setup.auth(self)?)?), target)
        };
        let comment = format!("{}@espcrypt", clean_comment(&q.name).trim().replace(' ', "-"));
        let (said, r) = conn::run(ctx, &client, &with_args(ADD_KEY, &[&line, &comment]), None);
        r.map_err(|e| e.context("the key could not be added to ~/.ssh/authorized_keys"))?;
        out.already = said.trim() == "already";
        self.log("info", format!("[Server] The SSH key {:?} is on {} now", q.name, out.server));

        let Some(auth) = self.auth_for(&line) else { return Ok(out) };
        match Conn::try_sign_in(&ctx.within(Duration::from_secs(40)), &target, &auth) {
            Ok(_) => out.works = true,
            Err(e) if is(&e, Fail::Auth) => {
                out.note = "The key is in ~/.ssh/authorized_keys, but the server does not let it in. Its SSH settings (sshd_config) may turn off PubkeyAuthentication or use another AuthorizedKeysFile.".into();
            }
            Err(e) => out.note = format!("The key is on the server, but signing in with it could not be tried: {e:#}"),
        }
        Ok(out)
    }

    /// Signs with the SSH key of line, when an unlocked espvault has it.
    fn auth_for(&self, line: &str) -> Option<Auth> {
        let boards = self.records.unlocked().ok()?;
        boards.into_iter().find_map(|b| Record::of(Kept { key: line.into(), ..Default::default() }, b).auth().ok())
    }
}

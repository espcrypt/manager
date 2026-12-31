//! Changing a server that is on the espvault: its name, where it is, and taking
//! it out.

use super::hold::wrong;
use super::pipe::Way;
use super::server::{Server, objects};
use super::ssh::{Client, host_key};
use crate::board::Board;
use crate::shared::SERVER_APP;
use crate::shared::server::scripts::{DELETE_ALL, DROP_KEY, with_args};
use crate::shared::server::typed::Address;
use crate::shared::server::{CONTAINERS, MACHINES, Record, VAULTS, clean_label, fingerprint, key_from_line};
use anyhow::{Context, Result, bail};
use futures_util::future::join_all;
use std::rc::Rc;

async fn find(b: &Board, id: &str) -> Result<(i64, Record)> {
    objects(b).await?.into_iter().find(|(_, r)| r.id == id).context("this server is no longer on your espvault")
}

/// Puts a server on the espvault. The one it was before goes away after that.
pub(super) async fn save(b: &Board, r: &mut Record) -> Result<()> {
    let old = objects(b).await?.into_iter().find(|(_, o)| o.id == r.id);
    let data = r.next()?;
    b.create(&r.name, SERVER_APP, true, &data).await.context("saving the server on your espvault failed")?;
    if let Some((id, _)) = old {
        b.delete(id).await.context("the old copy of this server stays on your espvault")?;
    }
    Ok(())
}

pub async fn save_name(b: &Board, id: &str, name: &str) -> Result<()> {
    let name = clean_label(name);
    if name.is_empty() {
        bail!("give the server a name");
    }
    b.rename(find(b, id).await?.0, &name).await
}

/// The addresses of a server: the one inside its own network, and the one for
/// everywhere else. A server with one has it where it belongs.
pub fn addresses(r: &Record) -> (Address, Address) {
    let (first, second) = (Address::new(&r.host, r.port), Address::new(&r.outside, r.outside_port));
    if r.outside.is_empty() && !first.inside() { (second, first) } else { (first, second) }
}

/// Changes where a server is. One of the two has to be this server right now,
/// which its host key proves. Gives what there is to say about the other one.
pub async fn set_addresses(url: &str, b: &Board, id: &str, inside: Address, outside: Address) -> Result<Option<String>> {
    let (_, mut r) = find(b, id).await?;
    let mut all = Vec::new();
    for mut a in [inside, outside] {
        if !a.host.trim().is_empty() {
            a.clean()?;
            all.push(a);
        }
    }
    all.dedup_by(|a, b| a.same(b));
    let way = Way { url: url.into(), known: vec![r.clone()] };
    let got = join_all(all.iter().map(|a| host_key(&way, &a.host, a.port as u16))).await;
    if !got.iter().any(|g| g.as_ref().is_ok_and(|k| k.line == r.host_key)) {
        if let Some((a, k)) = all.iter().zip(&got).find_map(|(a, g)| Some((a, g.as_ref().ok()?))) {
            bail!("the server at {a} has another host key ({}), so it is not the same server", fingerprint(&k.line));
        }
        return Err(got.into_iter().find_map(Result::err).context("type the address of the server: a name or an IP address")?);
    }
    let mut note = None;
    for (a, g) in all.iter().zip(&got) {
        match g {
            Err(_) => note = Some(format!("This page cannot get to {a}, which is often normal for an address in your own network. The app keeps trying it by itself.")),
            Ok(k) if k.line != r.host_key => note = Some(format!("Another computer answers at {a} from this network, often the router. espcrypt skips it, and keeps trying by itself.")),
            _ => {}
        }
    }
    let mut all = all.into_iter();
    let first = all.next().unwrap_or_default();
    let second = all.next().unwrap_or_default();
    (r.host, r.port, r.outside, r.outside_port) = (first.host, first.port, second.host, second.port);
    save(b, &mut r).await?;
    Ok(note)
}

/// What is on a server.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Contents {
    pub vaults: usize,
    pub machines: usize,
    /// Whether a computer has something of it open.
    pub busy: bool,
}

/// What goes along with a server that is taken out.
#[derive(Clone, Copy, Default)]
pub struct Gone {
    /// The line in authorized_keys on the server.
    pub server_key: bool,
    /// The SSH key on the espvault.
    pub board_key: bool,
    /// Everything that espcrypt has on the server.
    pub data: bool,
}

pub(super) async fn drop_line(c: &Client, line: &str) -> Result<()> {
    let (code, _, said) = c.run(&with_args(DROP_KEY, &[line])).await?;
    if code != 0 {
        bail!("the key could not be taken off the server: {}", said.trim());
    }
    Ok(())
}

impl Server {
    pub async fn contents(&self) -> Result<Contents> {
        let mut out = Contents::default();
        for kind in [MACHINES, CONTAINERS] {
            let (code, said) = self.helper(&["list", kind]).await?;
            if code != 0 {
                bail!("{}", wrong(&said));
            }
            let n = said.lines().filter(|l| l.starts_with("item ")).count();
            *(if kind == MACHINES { &mut out.machines } else { &mut out.vaults }) += n;
            // The last word is for how long nothing was heard of who has it.
            let quiet = said.lines().filter(|l| l.starts_with("lock ")).filter_map(|l| l.rsplit(' ').next()?.parse::<i64>().ok());
            out.busy |= quiet.into_iter().any(|q| q <= super::hold::QUIET);
        }
        out.vaults += self.files().await?.list(&self.record.path(&[VAULTS])).await.map_or(0, |l| l.len());
        Ok(out)
    }

    /// Takes this server out of the espvault. When something of that fails, what
    /// comes after it is left as it is.
    pub async fn remove(self: &Rc<Self>, o: Gone) -> Result<()> {
        let (b, r) = (&self.board, &self.record);
        if o.data || o.server_key {
            let c = self.client().await?;
            if o.data {
                if self.contents().await?.busy {
                    bail!("something on this server is still in use on a computer; close it first");
                }
                let (code, _, said) = c.run(&with_args(DELETE_ALL, &[&r.folder])).await?;
                if code != 0 {
                    bail!("the files on the server could not be deleted: {}", said.trim());
                }
            }
            if o.server_key {
                drop_line(&c, &r.key).await?;
            }
        }
        self.close().await;
        let all = objects(b).await?;
        if o.board_key && !all.iter().any(|(_, x)| x.id != r.id && x.key == r.key) {
            let want = key_from_line(&r.key)?;
            if let Some(k) = b.ssh_keys().await?.into_iter().find(|k| k.public.ssh_wire() == want) {
                b.delete(k.id).await?;
            }
        }
        // A board that keeps everything in one place counts again after that.
        b.delete(find(b, &r.id).await?.0).await
    }
}

//! Getting a server ready, with the same steps as the app: signing in once,
//! putting a key on it that never leaves the espvault, and installing what is
//! missing.

use super::known::{drop_line, save};
use super::pipe::Way;
use super::server::{Server, objects};
use super::sftp::Files;
use super::ssh::{Auth, Client, Target, no_entry};
use crate::board::Board;
use crate::shared::board::SshKey;
use crate::shared::keys::Alg;
use crate::shared::server::scripts::{ADD_KEY, ALLOW_FORWARDING, ENABLE_SFTP, LOOK, Marker, System, TOOLS, clean_comment, install_script, is_full, marker_path, package_names, quote, with_args};
use crate::shared::server::typed::{Address, check_folder, check_user};
use crate::shared::server::{DEFAULT_FOLDER, Record, SECRET, clean_label, line_of, new_id, path};
use crate::shared::util::{b64, from_json, random};
use crate::wait::sleep;
use anyhow::{Context, Result, anyhow, bail};
use std::rc::Rc;
use zeroize::Zeroizing;

/// How somebody signs in this once.
#[derive(Clone)]
pub enum How {
    Password(Zeroizing<String>),
    /// An SSH key that is on the espvault. The server is used with it from then
    /// on.
    Key(SshKey),
}

/// The server that somebody wants to add.
#[derive(Clone)]
pub struct Wish {
    pub name: String,
    /// The user can be in front of it, with an @.
    pub address: Address,
    pub outside: Address,
    pub user: String,
    /// Empty for the usual one.
    pub folder: String,
    /// Of the server that was approved.
    pub host_key: String,
    pub how: How,
    /// Empty when it is the password with which somebody signs in.
    pub sudo: Zeroizing<String>,
}

impl Wish {
    /// Checks what was typed, and fills in what can be known from it.
    pub fn clean(&mut self) -> Result<()> {
        let user = self.address.clean()?;
        if self.user.trim().is_empty() {
            self.user = user;
        }
        if self.outside.host.trim().is_empty() {
            self.outside = Address::default();
        } else {
            self.outside.clean()?;
        }
        if self.outside.same(&self.address) {
            self.outside = Address::default();
        }
        (self.user, self.folder, self.name) = (self.user.trim().into(), self.folder.trim().into(), clean_label(&self.name));
        check_user(&self.user)?;
        check_folder(&self.folder)?;
        if self.name.is_empty() {
            self.name = self.address.host.clone();
        }
        if matches!(&self.how, How::Password(p) if p.is_empty()) {
            bail!("type the password of {} on this server", self.user);
        }
        Ok(())
    }

    fn target(&self) -> Target {
        Target { host: self.address.host.clone(), port: self.address.port as u16, user: self.user.clone(), host_key: self.host_key.clone() }
    }
}

/// What ran, and what it complained about when that failed.
async fn run(c: &Client, line: &str, input: &[u8]) -> Result<String> {
    let (code, out, err) = c.run_with(line, input).await?;
    if code == 0 {
        return Ok(out);
    }
    let said: Vec<&str> = err.lines().chain(out.lines()).map(str::trim).filter(|l| !l.is_empty()).collect();
    match said[said.len().saturating_sub(3)..].join("\n") {
        s if s.is_empty() => bail!("the command on the server ended with code {code}"),
        s => bail!("{s}"),
    }
}

async fn sh(c: &Client, script: &str) -> Result<String> {
    run(c, &format!("sh -c {}", quote(script)), &[]).await
}

/// Tries what the app needs for a disk: a program that gives one, and a
/// connection to it.
const TRY: &str = r#"PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin
D=$(mktemp -d /tmp/espcrypt.XXXXXXXX) || exit 1
truncate -s 1M "$D/t.img" && qemu-nbd --fork --shared=1 --format=raw --socket="$D/s" --pid-file="$D/pid" "$D/t.img" < /dev/null > /dev/null 2>&1 || { rm -rf "$D"; exit 1; }
echo "$D""#;
const TRIED: &str = r#"case "$1" in /tmp/espcrypt.*) kill "$(cat "$1/pid")" 2>/dev/null; rm -rf "$1" ;; esac; true"#;

struct Work<'a> {
    q: &'a Wish,
    way: Way,
    board: Rc<Board>,
    told: &'a dyn Fn(&'static str),
    sys: System,
}

/// Does all of it, and gives the server, with what there still is to say about
/// it. told hears what it is doing. Nothing on the server or on the espvault is
/// lost when it fails, and it can be done again.
pub async fn set_up(url: &str, board: &Rc<Board>, q: &Wish, told: &dyn Fn(&'static str)) -> Result<(Record, Option<String>)> {
    let known: Vec<Record> = objects(board).await?.into_iter().map(|(_, r)| r).collect();
    let way = Way { url: url.into(), known: known.clone() };
    let mut w = Work { q, way, board: board.clone(), told, sys: System::default() };
    told("Sign in");
    let auth = match &q.how {
        How::Password(p) => Auth::Password(p.clone()),
        How::Key(k) => Auth::Board(board.clone(), k.clone()),
    };
    let first = Client::open(&w.way, &q.target(), &auth).await.map_err(|e| match &q.how {
        _ if !no_entry(&e) => e,
        How::Password(_) => anyhow!("the server refused this user name or password. Some servers do not let {} sign in with a password: use an existing key then", q.user),
        How::Key(_) => anyhow!("the server refused this key for {}", q.user),
    })?;
    told("Look at the system");
    let said = sh(&first, LOOK).await.with_context(|| format!("the server does not run commands for {}", q.user))?;
    w.sys = System::read(&said)?;
    let mut r = w.whose(&first, &known).await?;
    let new_key = w.key(&mut r).await?;
    let done = w.with_key(&first, &mut r).await;
    // A key that was made for nothing does not stay.
    if done.is_err()
        && let Some(id) = new_key
        && !objects(board).await.is_ok_and(|l| l.iter().any(|(_, x)| x.key == r.key))
    {
        let _ = drop_line(&first, &r.key).await;
        let _ = board.delete(id).await;
    }
    done.map(|note| (r, note))
}

impl Work<'_> {
    async fn marker(&self, c: &Client, folder: &str) -> Result<Option<Marker>> {
        let out = sh(c, &format!("cat {} 2>/dev/null || true", quote(&marker_path(folder)))).await?;
        if out.trim().is_empty() {
            return Ok(None);
        }
        let m = from_json::<Marker>(out.as_bytes()).ok().filter(|m| m.format == "espcrypt-server");
        m.map(Some).with_context(|| format!("the file {} is damaged", marker_path(folder)))
    }

    /// Goes on with a server that the espvault knows.
    fn again(&self, r: &Record, folder: &str) -> Record {
        let q = self.q;
        let mut r = Record { user: q.user.clone(), host_key: q.host_key.clone(), name: q.name.clone(), folder: folder.into(), ..r.clone() };
        let (first, second) = (Address::new(&r.host, r.port), Address::new(&r.outside, r.outside_port));
        // Only one was typed, and it is there with another one.
        if q.outside.host.is_empty() && !r.outside.is_empty() && (first.same(&q.address) || second.same(&q.address)) {
            return r;
        }
        (r.host, r.port, r.outside, r.outside_port) = (q.address.host.clone(), q.address.port, q.outside.host.clone(), q.outside.port);
        r
    }

    /// Finds out whose the folder is.
    async fn whose(&self, c: &Client, known: &[Record]) -> Result<Record> {
        let q = self.q;
        let folder = self.sys.folder(&q.folder);
        if let Some(m) = self.marker(c, &folder).await? {
            return match known.iter().find(|r| r.id == m.id) {
                Some(r) if r.mark() == m.mark => Ok(self.again(r, &folder)),
                Some(_) => bail!("the folder {folder} belongs to another key than the one on your espvault. Choose another folder"),
                None => bail!("the folder {folder} was made with another espvault, and only that one opens what is in it. Connect that espvault, or choose another folder"),
            };
        }
        if let Some(r) = known.iter().find(|r| r.user == q.user && r.host_key == q.host_key) {
            if r.folder != folder && self.marker(c, &r.folder).await?.is_some_and(|m| m.id == r.id) {
                if !q.folder.is_empty() {
                    bail!("this server is on your espvault already, with the folder {}. Leave the folder empty to use that one", r.folder);
                }
                return Ok(self.again(r, &r.folder));
            }
            return Ok(self.again(r, &folder));
        }
        let mut secret = Zeroizing::new(random::<SECRET>());
        if let Ok(extra) = self.board.random(SECRET).await {
            secret.iter_mut().zip(extra.iter()).for_each(|(a, b)| *a ^= b);
        }
        Ok(Record {
            id: new_id(),
            name: q.name.clone(),
            host: q.address.host.clone(),
            port: q.address.port,
            outside: q.outside.host.clone(),
            outside_port: q.outside.port,
            user: q.user.clone(),
            folder,
            host_key: q.host_key.clone(),
            secret: b64(&secret[..]),
            ..Default::default()
        })
    }

    /// Sees to it that there is an SSH key. Gives its number when it is new.
    async fn key(&self, r: &mut Record) -> Result<Option<i64>> {
        let line = |k: &SshKey| line_of(&k.public.ssh_wire());
        let all = self.board.ssh_keys().await?;
        if !r.key.is_empty() && all.iter().any(|k| line(k) == r.key) {
            return Ok(None);
        }
        if let How::Key(k) = &self.q.how {
            r.key = line(k);
            return Ok(None);
        }
        (self.told)("Your espvault makes the key; its private part never leaves it");
        let label = clean_label(&r.title());
        let alg = if self.board.last().ssh_key_types.is_empty() { Alg::P256 } else { Alg::Ed25519 };
        self.board.new_ssh_key(&label, alg, 0).await.context("your espvault could not make the key")?;
        let new = self.board.ssh_keys().await?.into_iter().find(|k| !all.iter().any(|o| line(o) == line(k)));
        let new = new.context("your espvault could not make the key")?;
        r.key = line(&new);
        Ok(Some(new.id))
    }

    async fn with_key(&mut self, first: &Rc<Client>, r: &mut Record) -> Result<Option<String>> {
        (self.told)("Put the key on the server");
        let comment = format!("{}@espcrypt", clean_comment(&r.name).replace(' ', "-"));
        run(first, &with_args(ADD_KEY, &[&r.key, &comment]), &[]).await.context("the key could not be added to ~/.ssh/authorized_keys")?;
        (self.told)("Sign in with only that key");
        let key = self.board.ssh_keys().await?.into_iter().find(|k| line_of(&k.public.ssh_wire()) == r.key).context("the espvault is gone")?;
        let auth = Auth::Board(self.board.clone(), key);
        let enter = async || Client::open(&self.way, &self.q.target(), &auth).await;
        let mut c = enter().await.map_err(|e| match no_entry(&e) {
            true => anyhow!("the server does not accept the new key. Its SSH settings (sshd_config) may turn off PubkeyAuthentication or use another AuthorizedKeysFile"),
            false => e,
        })?;
        (self.told)("Install what is missing");
        for (what, name) in [("nbd", "qemu-nbd"), ("flock", "flock"), ("sftp", "the SFTP server")] {
            if !missing(&c, what).await? {
                continue;
            }
            let options = package_names(&self.sys.manager, what);
            if options.is_empty() {
                bail!("espcrypt does not know how to install programs on {}. Install {name} yourself and try again", self.sys.name);
            }
            let mut wrong = None;
            for names in options {
                wrong = self.root(&c, &install_script(&self.sys.manager, names)).await.err();
                if !missing(&c, what).await? {
                    break;
                }
            }
            if what == "sftp" && missing(&c, what).await? {
                wrong = self.root(&c, ENABLE_SFTP).await.err();
                sleep(1000).await;
                c = enter().await?;
            }
            if missing(&c, what).await? {
                let e = wrong.unwrap_or_else(|| anyhow!("the package is installed, but the program is still missing"));
                return Err(e.context(format!("installing {name} failed")));
            }
        }
        (self.told)("Make the storage folder");
        self.folder(&c, r).await?;
        (self.told)("Save the server on your espvault");
        save(&self.board, r).await?;
        (self.told)("Test files and disks");
        let s = Server::new(r.clone(), self.way.url.clone(), self.board.clone());
        let mark = Marker { format: "espcrypt-server".into(), version: 1, id: r.id.clone(), mark: r.mark() };
        // This also puts the program there that knows who has what open.
        s.free().await?;
        s.files().await?.write(&r.path(&[".espcrypt", "tmp", &new_id()]), &marker_path(&r.folder), &serde_json::to_vec(&mark)?, 0o600).await?;
        if disks(&c).await {
            return Ok(None);
        }
        let allowed = self.root(&c, &format!("U={}\n{ALLOW_FORWARDING}", quote(&r.user))).await.is_ok_and(|o| o.contains("changed"));
        if allowed {
            sleep(1000).await;
            if disks(&*enter().await?).await {
                return Ok(None);
            }
        }
        Ok(Some("The server is ready for this page. The app cannot open its vaults as a drive yet, because the SSH server does not forward the disk connection; AllowTcpForwarding or AllowStreamLocalForwarding is off there.".into()))
    }

    async fn folder(&self, c: &Client, r: &mut Record) -> Result<()> {
        if self.marker(c, &r.folder).await?.is_none() && sh(c, &is_full(&r.folder)).await?.contains("full") {
            r.folder = path::join(&[&r.folder, DEFAULT_FOLDER]);
            if self.marker(c, &r.folder).await?.is_some_and(|m| m.id != r.id) {
                bail!("the folder {} was made with another espvault. Choose another folder", r.folder);
            }
        }
        let f = quote(&r.folder);
        let Err(e) = sh(c, &format!("mkdir -p {f} && chmod 700 {f} && [ -w {f} ]")).await else { return Ok(()) };
        let failed = format!("the folder {} could not be made", r.folder);
        if self.sys.root {
            return Err(e.context(failed));
        }
        self.root(c, &format!("mkdir -p {f} && chown {} {f} && chmod 700 {f}", quote(&r.user))).await.context(failed)?;
        if sh(c, &format!("[ -w {f} ]")).await.is_err() {
            bail!("{} may not write in {}. Choose another folder", r.user, r.folder);
        }
        Ok(())
    }

    /// Runs something as the administrator of the server.
    async fn root(&self, c: &Client, script: &str) -> Result<String> {
        let (script, q) = (quote(&format!("PATH=$PATH:/usr/sbin:/sbin; export PATH LC_ALL=C; {script}")), self.q);
        if self.sys.root {
            return run(c, &format!("sh -c {script}"), &[]).await;
        }
        if !self.sys.sudo {
            bail!("{} may not install programs on this server: there is no sudo. Sign in as root, or install these yourself: qemu-nbd (package qemu-utils or qemu-img), flock (util-linux) and an SFTP server", q.user);
        }
        if !self.sys.sudo_asks {
            return run(c, &format!("sudo -n sh -c {script}"), &[]).await;
        }
        let password = match &q.how {
            _ if !q.sudo.is_empty() => &q.sudo,
            How::Password(p) => p,
            How::Key(_) => bail!("sudo on this server asks for a password; type it"),
        };
        let line = Zeroizing::new(format!("{}\n", password.as_str()));
        if run(c, "sudo -k -S -p '' true", line.as_bytes()).await.is_err() {
            bail!("sudo on this server did not accept the password, or {} may not use sudo", q.user);
        }
        run(c, &format!("sudo -S -p '' sh -c {script}"), line.as_bytes()).await
    }
}

async fn missing(c: &Rc<Client>, what: &str) -> Result<bool> {
    if what == "sftp" {
        return Ok(Files::over(c).await.is_err() && !c.gone());
    }
    let out = sh(c, TOOLS).await?;
    Ok(!out.contains(if what == "nbd" { "qemu-nbd" } else { "flock" }))
}

async fn disks(c: &Client) -> bool {
    let Ok(out) = sh(c, TRY).await else { return false };
    let folder = out.trim();
    let fine = c.reaches(&format!("{folder}/s")).await;
    let _ = c.run(&with_args(TRIED, &[folder])).await;
    fine
}

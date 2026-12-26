//! The keys for SSH and Git, and the agent that gives them to other programs.

use super::*;
use crate::board::{SSH_ALGS, SshKey, SshKeyRecord};
use crate::errors::{says, text};
use crate::keys::{Alg, PublicKey};
use crate::sign::git;
use crate::ssh::{agent, cert, config};
use crate::util::safe_file_name;
use crate::vault::VAULT_LOCKED;
use anyhow::{Context, bail};

/// An SSH key on the page.
#[derive(Clone)]
pub struct SshItem {
    pub key: SshKey,
    pub board: Arc<Entry>,
    /// The line for authorized_keys.
    pub line: String,
}

/// A kind of SSH key that a board makes.
#[derive(Clone, Debug)]
pub struct SshKind {
    pub alg: Alg,
    pub bits: i64,
    pub name: String,
    pub note: &'static str,
    /// The firmware on the board makes it.
    pub here: bool,
}

#[derive(Clone, Debug, Default)]
pub struct AgentStatus {
    pub running: bool,
    pub socket: String,
    /// ~/.ssh/config sends programs to it.
    pub in_config: bool,
}

/// A certificate that was signed, and how others trust it.
#[derive(Clone, Debug)]
pub struct SshCertificate {
    pub line: String,
    pub summary: String,
    pub on_server: String,
    pub on_client: String,
}

pub(super) fn comment(label: &str) -> String {
    label.trim().replace(' ', "-") + "@espcrypt"
}

const NAME: &str = "give the SSH key a name";

struct Backend(Weak<App>);

impl agent::Backend for Backend {
    fn keys(&self) -> Result<Vec<agent::Key>> {
        let Some(a) = self.0.upgrade() else { return Ok(vec![]) };
        let Some(e) = a.active() else { return Ok(vec![]) };
        let keys = a.ssh_keys_of(&e).unwrap_or_default();
        Ok(keys.iter().map(|k| agent::Key { comment: comment(&k.label), signer: e.device.ssh_signer(k) }).collect())
    }

    fn approve(&self, name: &str, key: &PublicKey) -> Result<()> {
        let a = self.0.upgrade().context("the app is closing")?;
        let e = a.chosen_board()?;
        a.wait_unlocked(&e, name)?;
        if a.settings().confirm_sign {
            a.front.show();
            let print = key.fingerprint();
            if !a.sure("SSH sign-in", &format!("An application wants to sign in with SSH key\n{name}\n({print})\n\nAllow?")) {
                say!(a, "warn", "SSH signature with {name} denied");
                bail!("denied by user");
            }
        }
        Ok(())
    }

    fn signed(&self, name: &str) {
        if let Some(a) = self.0.upgrade() {
            say!(a, "info", "SSH signature made with {name}");
        }
    }
}

impl App {
    fn wait_unlocked(&self, e: &Entry, name: &str) -> Result<()> {
        let status = || e.device.status().with_context(|| format!("{} is not connected", e.label));
        if status()?.unlocked {
            return Ok(());
        }
        say!(self, "warn", "SSH wants to use {name}; waiting for {} to be unlocked", e.label);
        self.emit(Event::Unlock { board: e.id.clone(), why: format!("SSH wants to use {name}") });
        self.front.show();
        let end = Instant::now() + secs(90);
        while Instant::now() < end && self.ctx.sleep(secs(1)) {
            if status()?.unlocked {
                return Ok(());
            }
        }
        bail!("{} stayed locked", e.label)
    }

    pub fn agent_status(&self) -> AgentStatus {
        AgentStatus { running: self.agent.lock().is_some(), socket: agent::socket_path(), in_config: config::installed() }
    }

    pub fn start_agent(&self) -> Result<()> {
        let mut now = self.agent.lock();
        if now.is_none() {
            let a = agent::Agent::start(Arc::new(Backend(self.me.clone())))?;
            say!(self, "info", "SSH agent running on {}", a.path);
            *now = Some(a);
        }
        Ok(())
    }

    pub fn stop_agent(&self) {
        if self.agent.lock().take().is_some() {
            say!(self, "info", "SSH agent stopped");
        }
    }

    /// Has ssh ask the agent for its keys, or no longer.
    pub fn set_ssh_config(&self, on: bool) -> Result<()> {
        config::set(on)?;
        if on {
            say!(self, "info", "~/.ssh/config now uses the espcrypt SSH agent (backup: config.espcrypt.bak)");
        } else {
            say!(self, "info", "espcrypt agent removed from ~/.ssh/config");
        }
        Ok(())
    }

    /// The SSH keys of a board. Without their private part they are also known
    /// while it is locked, so that ssh can offer them.
    fn ssh_keys_of(&self, e: &Entry) -> Result<Vec<SshKey>> {
        match e.device.list_ssh_keys() {
            Err(x) if says(&x, VAULT_LOCKED) => {
                let s = self.settings.lock();
                Ok(s.ssh_keys.get(&e.id).into_iter().flatten().filter_map(SshKeyRecord::key).collect())
            }
            Err(x) => Err(x),
            Ok(keys) => {
                let now: Vec<SshKeyRecord> = keys.iter().map(Into::into).collect();
                if self.settings.lock().ssh_keys.get(&e.id) != Some(&now) {
                    self.remember(|s| drop(s.ssh_keys.insert(e.id.clone(), now)));
                }
                Ok(keys)
            }
        }
    }

    fn ssh_item(&self, board: &Arc<Entry>, key: SshKey) -> SshItem {
        SshItem { line: key.public.openssh(&comment(&key.label)), board: board.clone(), key }
    }

    pub fn ssh_keys(&self) -> Result<Vec<SshItem>> {
        let e = self.chosen_board()?;
        Ok(self.ssh_keys_of(&e)?.into_iter().map(|k| self.ssh_item(&e, k)).collect())
    }

    fn ssh_key(&self, id: i64) -> Result<SshItem> {
        self.ssh_keys()?.into_iter().find(|k| k.key.id == id).context("that SSH key is no longer on the espvault")
    }

    /// The kinds of keys that new_ssh_key can make.
    pub fn ssh_kinds(&self) -> Vec<SshKind> {
        let all = self.active().and_then(|e| e.status(60).ok()).is_some_and(|s| !s.ssh_key_types.is_empty());
        let kind = |(alg, bits): (Alg, i64)| SshKind {
            alg,
            bits,
            name: alg.name(bits),
            here: all || alg == Alg::P256,
            note: match alg {
                Alg::Ed25519 => "Modern and short; works with GitHub, GitLab and OpenSSH 6.5+",
                Alg::P256 => "Works almost everywhere",
                Alg::P384 => "Stronger ECDSA",
                Alg::Rsa if bits == 4096 => "Takes up to a few minutes to make on the board",
                Alg::Rsa => "Made and used with the chip's RSA accelerator; for older servers",
            },
        };
        SSH_ALGS.into_iter().map(kind).collect()
    }

    pub fn new_ssh_key(&self, label: &str, alg: Alg, bits: i64) -> Result<SshItem> {
        let label = label.trim();
        if label.is_empty() {
            bail!(NAME);
        }
        let e = self.chosen_board()?;
        let k = e.device.new_ssh_key(label, Some(alg), bits).map_err(|x| {
            say!(self, "error", "SSH key generation failed: {x:#}");
            keys::old_firmware(x)
        })?;
        let _ = self.ssh_keys_of(&e);
        say!(self, "info", "{} SSH key {label:?} made on {}", k.public.name(), e.label);
        Ok(self.ssh_item(&e, k))
    }

    pub fn rename_ssh_key(&self, id: i64, label: &str) -> Result<()> {
        if label.trim().is_empty() {
            bail!(NAME);
        }
        let k = self.ssh_key(id)?;
        k.board.device.rename_data_object(id, label.trim())?;
        let _ = self.ssh_keys_of(&k.board);
        Ok(())
    }

    pub fn delete_ssh_key(&self, id: i64) -> Result<()> {
        let k = self.ssh_key(id)?;
        k.board.device.delete_data_object(id)?;
        let _ = self.ssh_keys_of(&k.board);
        say!(self, "warn", "SSH key {:?} deleted from {}", k.key.label, k.board.label);
        Ok(())
    }

    /// Has the agent offer a key from Keys & certificates, or no longer; the key
    /// itself stays.
    pub fn use_for_ssh(&self, id: i64, on: bool) -> Result<()> {
        let (e, k) = self.find_key(id)?;
        if on && !k.private {
            bail!("only a key with its private key can sign in");
        }
        e.device.set_key_ssh(id, on).map_err(keys::old_firmware)?;
        let _ = self.ssh_keys_of(&e);
        let how = if on { "now an SSH key" } else { "no longer offered for SSH" };
        say!(self, "info", "{:?} is {how}", k.label);
        Ok(())
    }

    /// Saves the authorized_keys line as a .pub file.
    pub fn export_ssh_public(&self, id: i64) -> Result<String> {
        let k = self.ssh_key(id)?;
        self.save_as(Files::new("Export SSH public key").named(safe_file_name(&k.key.label) + ".pub"), format!("{}\n", k.line).as_bytes())
    }

    /// Makes an OpenSSH certificate, with a key on the board as the authority.
    pub fn sign_ssh_certificate(&self, id: i64, req: &cert::Request) -> Result<SshCertificate> {
        let ca = self.ssh_key(id)?;
        let c = cert::sign(&*ca.board.device.ssh_signer(&ca.key), req)?;
        let (kind, who) = (if req.host { "host" } else { "user" }, c.principals.join(", "));
        let (line, label) = (&ca.line, &ca.key.label);
        let (on_server, on_client) = if req.host {
            let of = |n| c.line.starts_with(n);
            let name = if of("ssh-ed25519") || of("sk-ssh-ed25519") { "ed25519" } else if of("ssh-rsa") { "rsa" } else { "ecdsa" };
            (
                format!("In the server's /etc/ssh/sshd_config:\nHostCertificate /etc/ssh/ssh_host_{name}_key-cert.pub"),
                format!("In ~/.ssh/known_hosts on every computer:\n@cert-authority *.example.com {line}"),
            )
        } else {
            (
                format!("On the server, save the CA key as /etc/ssh/espvault_ca.pub:\n{line}\nand add to /etc/ssh/sshd_config:\nTrustedUserCAKeys /etc/ssh/espvault_ca.pub"),
                "Save the certificate next to the key as <key>-cert.pub; ssh sends it along by itself.".into(),
            )
        };
        say!(self, "info", "SSH {kind} certificate signed with {label:?} for {who}");
        let summary = format!("{kind} certificate for {who}, valid until {}, signed by {label:?}", time::date(c.before));
        Ok(SshCertificate { line: c.line, summary, on_server, on_client })
    }

    pub fn save_ssh_certificate(&self, line: &str) -> Result<String> {
        if !line.contains("-cert-v01@openssh.com ") {
            bail!("not an SSH certificate");
        }
        self.save_as(Files::new("Save SSH certificate").named("id-cert.pub"), format!("{}\n", line.trim()).as_bytes())
    }

    // ---- Git ----

    pub fn git_signing(&self) -> git::Status {
        git::status()
    }

    /// Has Git sign commits and tags with an SSH key, through the agent.
    pub fn set_up_git(&self, id: i64, email: &str) -> Result<()> {
        let k = self.ssh_key(id)?;
        git::setup(&k.line, email)?;
        say!(self, "info", "Git now signs commits with SSH key {:?} ({})", k.key.label, email.trim());
        Ok(())
    }

    pub fn stop_git(&self) -> Result<()> {
        git::stop()?;
        say!(self, "info", "Git no longer signs commits");
        Ok(())
    }

    pub fn set_agent_environment(&self) -> Result<()> {
        git::set_agent_environment()?;
        say!(self, "info", "SSH_AUTH_SOCK set to the espcrypt agent (new programs see it)");
        Ok(())
    }

    /// Why something failed, without the code in front that pages look at.
    pub fn plain(e: &anyhow::Error) -> String {
        let t = text(e);
        match t.split_once(": ") {
            Some((code, rest)) if code.contains('_') && !code.chars().any(|c| c.is_lowercase()) => rest.into(),
            _ => t,
        }
    }
}

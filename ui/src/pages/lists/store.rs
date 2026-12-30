//! What the lists show, read in the background.

use crate::desk::{Desk, Phase, Res, Seen, Topic};
use espcrypt_core::app::{SealedFile, SshItem};
use espcrypt_core::board::{DataObject, Key, Status};
use espcrypt_core::health::Health;
use espcrypt_core::passkey::Credential;
use espcrypt_core::passwords::View as Login;
use espcrypt_core::slots::Slot;
use espcrypt_core::static_keys::Key as Static;
use espcrypt_core::vault::View as Vault;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    Vaults,
    Accounts,
    Codes,
    Static,
    Ssh,
    Keys,
    Passkeys,
    Files,
    Keyfiles,
}

/// Things with a code that changes, and when they were read.
pub struct Timed<T> {
    pub at: Instant,
    pub list: Vec<T>,
}

impl<T> Timed<T> {
    pub fn now(list: Vec<T>) -> Timed<T> {
        Timed { at: Instant::now(), list }
    }

    /// The seconds that are left of a code.
    pub fn left(&self, remaining: i64) -> i64 {
        (remaining - self.at.elapsed().as_secs() as i64).max(0)
    }
}

#[derive(Default)]
pub struct Store {
    pub vaults: Res<Vec<Vault>>,
    pub accounts: Res<Timed<Login>>,
    pub slots: Res<Timed<Slot>>,
    pub fixed: Res<Vec<Static>>,
    pub ssh: Res<Vec<SshItem>>,
    pub keys: Res<Vec<Key>>,
    pub passkeys: Res<(String, Vec<Credential>)>,
    pub sealed: Res<Vec<SealedFile>>,
    pub objects: Res<Vec<DataObject>>,
    /// The keyfiles that belong to a machine, with its name.
    pub machines: Res<HashMap<String, String>>,
    pub health: Res<Health>,
}

/// How it all is in this frame.
pub struct Data {
    pub vaults: Seen<Vec<Vault>>,
    pub accounts: Seen<Timed<Login>>,
    pub slots: Seen<Timed<Slot>>,
    pub fixed: Seen<Vec<Static>>,
    pub ssh: Seen<Vec<SshItem>>,
    pub keys: Seen<Vec<Key>>,
    pub passkeys: Seen<(String, Vec<Credential>)>,
    pub sealed: Seen<Vec<SealedFile>>,
    pub objects: Seen<Vec<DataObject>>,
    pub machines: Seen<HashMap<String, String>>,
}

fn none<T>() -> Seen<T> {
    Seen { data: None, error: String::new(), loading: false }
}

impl Store {
    /// Whether a list can be read now.
    pub fn open(kind: Kind, phase: Phase, st: &Status, can_ssh: bool) -> bool {
        let unlocked = phase == Phase::Unlocked;
        let there = unlocked || phase == Phase::Locked;
        match kind {
            Kind::Vaults | Kind::Files => true,
            Kind::Accounts => unlocked && st.password_store,
            // With a screen they are in its vault, and it shows them itself.
            Kind::Codes => unlocked && (st.totp || st.screen),
            Kind::Static | Kind::Keyfiles => unlocked,
            Kind::Ssh => there && can_ssh,
            Kind::Keys => unlocked && st.rsa_keys,
            Kind::Passkeys => there,
        }
    }

    pub fn look(&self, d: &Desk, wants: &[Kind]) -> Data {
        let (phase, st, serial, can_ssh, boards) = d.see(|s| {
            let boards: Vec<_> = s.boards.iter().map(|b| (b.board.id.clone(), b.unlocked)).collect();
            (s.phase(), s.status(), s.serial(), s.can_ssh(), boards)
        });
        let who = (&serial, phase == Phase::Unlocked);
        let turn = (d.turns(&[]), st.rev, st.slot_rev, st.passkey_rev);
        let want = |k: Kind| wants.contains(&k) && Store::open(k, phase, &st, can_ssh);
        macro_rules! see {
            ($kind:expr, $res:ident, $who:expr, $stamp:expr, $get:expr) => {
                if want($kind) { self.$res.see(d, $who, $stamp, $get) } else { none() }
            };
        }
        let vaults = if wants.contains(&Kind::Vaults) || wants.contains(&Kind::Keyfiles) {
            self.vaults.every(d, &serial, (phase, &boards, turn, d.turns(&[Topic::Vaults])), Duration::from_secs(60), |a| Ok(a.list_vaults()))
        } else {
            none()
        };
        let data = Data {
            vaults,
            accounts: see!(Kind::Accounts, accounts, who, turn, |a| Ok(Timed::now(a.accounts()?))),
            slots: see!(Kind::Codes, slots, who, turn, |a| Ok(Timed::now(a.slots()?))),
            fixed: see!(Kind::Static, fixed, who, turn, |a| a.static_keys()),
            ssh: see!(Kind::Ssh, ssh, &serial, (phase, turn), |a| a.ssh_keys()),
            keys: see!(Kind::Keys, keys, who, turn, |a| a.keys()),
            passkeys: see!(Kind::Passkeys, passkeys, &serial, (phase, turn), |a| {
                let all = a.passkey_boards();
                let port = a.active().map(|e| e.port.clone());
                // One without a label is not known as a board, so it can be this one.
                let maybe = || all.iter().find(|b| port.is_none() || b.label == b.at);
                let Some(b) = all.iter().find(|b| Some(&b.at) == port.as_ref()).or_else(maybe) else { return Ok(Default::default()) };
                anyhow::ensure!(b.error.is_empty(), "{}", b.error);
                Ok((b.at.clone(), a.passkeys(&b.at)?))
            }),
            sealed: see!(Kind::Files, sealed, &serial, d.turns(&[Topic::Files]), |a| Ok(a.sealed_files())),
            // The vaults show when their keyfile was used last.
            objects: if phase == Phase::Unlocked && (want(Kind::Keyfiles) || want(Kind::Vaults)) { self.objects.see(d, who, turn, |a| a.data_objects()) } else { none() },
            machines: see!(Kind::Keyfiles, machines, who, turn, |a| Ok(a.machine_keyfiles())),
        };
        if let Some(t) = &data.accounts.data {
            if !data.accounts.loading && t.list.iter().any(|a| a.has_totp && t.left(a.remaining) == 0) {
                self.accounts.again();
            }
        }
        if let Some(t) = &data.slots.data {
            if !data.slots.loading && t.list.iter().any(|s| s.kind == "totp" && t.left(s.remaining) == 0) {
                self.slots.again();
            }
        }
        data
    }
}

impl Data {
    pub fn pending(&self, k: Kind) -> bool {
        self.how(k).0
    }

    pub fn error(&self, k: Kind) -> &str {
        self.how(k).1
    }

    /// Whether it is still being read for the first time, and what went wrong.
    fn how(&self, k: Kind) -> (bool, &str) {
        fn of<T>(s: &Seen<T>) -> (bool, &str) {
            (s.pending(), &s.error)
        }
        match k {
            Kind::Vaults => of(&self.vaults),
            Kind::Accounts => of(&self.accounts),
            Kind::Codes => of(&self.slots),
            Kind::Static => of(&self.fixed),
            Kind::Ssh => of(&self.ssh),
            Kind::Keys => of(&self.keys),
            Kind::Passkeys => of(&self.passkeys),
            Kind::Files => of(&self.sealed),
            Kind::Keyfiles => of(&self.objects),
        }
    }
}

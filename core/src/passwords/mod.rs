//! The logins on an espvault: keeping, showing, importing and checking them.

pub mod check;
mod codec;
pub mod import;
pub mod leaks;
mod list;

pub use list::*;

use crate::board::Device;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

const MAX_TEXT: usize = 4096;
const ALGORITHMS: [&str; 3] = ["SHA1", "SHA256", "SHA512"];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Totp {
    pub secret: String,
    pub algorithm: String,
    pub digits: i64,
    pub period: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Field {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub id: i64,
    pub title: String,
    pub username: String,
    pub email: String,
    pub password: String,
    pub notes: String,
    pub folder: String,
    pub urls: Vec<String>,
    pub totp: Option<Totp>,
    pub fields: Vec<Field>,
    pub updated: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Passwords {
    pub next_id: i64,
    pub accounts: Vec<Account>,
    /// Which revision of those on the board this was read from; 0 for none.
    pub rev: u32,
}

/// What adding an account that may be there already did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merged {
    Added,
    Merged,
    Duplicate,
}

fn clean(s: &mut String) {
    if s.contains('\0') {
        *s = s.replace('\0', " ");
    }
    s.truncate(s.floor_char_boundary(MAX_TEXT));
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

pub(crate) fn first<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() { b } else { a }
}

impl Account {
    fn normalize(&mut self) {
        for s in [&mut self.title, &mut self.username, &mut self.email, &mut self.password, &mut self.notes, &mut self.folder] {
            clean(s);
        }
        for u in &mut self.urls {
            *u = u.trim().into();
            clean(u);
        }
        self.urls.retain(|u| !u.is_empty());
        for f in &mut self.fields {
            clean(&mut f.name);
            clean(&mut f.value);
        }
        self.fields.retain(|f| !f.name.is_empty() || !f.value.is_empty());
        if let Some(t) = &mut self.totp {
            t.secret = t.secret.trim().to_uppercase().replace(' ', "");
            clean(&mut t.secret);
            t.algorithm = t.algorithm.to_uppercase();
            if !ALGORITHMS.contains(&t.algorithm.as_str()) {
                t.algorithm = "SHA1".into();
            }
            if !(6..=8).contains(&t.digits) {
                t.digits = 6;
            }
            if !(1..=3600).contains(&t.period) {
                t.period = 30;
            }
        }
        if self.totp.as_ref().is_some_and(|t| t.secret.is_empty()) {
            self.totp = None;
        }
    }

    /// Who signs in.
    pub fn login(&self) -> &str {
        first(&self.username, &self.email)
    }

    fn same_login(&self, o: &Account) -> bool {
        same(&self.title, &o.title) && same(self.login(), o.login())
    }
}

impl Passwords {
    pub fn load(d: &Device) -> Result<Passwords> {
        let (data, rev) = d.password_store_read()?;
        Ok(Passwords { rev, ..Passwords::decode(&data)? })
    }

    pub fn save(&mut self, d: &Device) -> Result<()> {
        self.rev = d.password_store_write(&self.encode()?, self.rev)?;
        Ok(())
    }

    pub fn add(&mut self, mut a: Account, now: i64) -> i64 {
        a.normalize();
        self.next_id += 1;
        (a.id, a.updated) = (self.next_id, now);
        self.accounts.push(a);
        self.next_id
    }

    pub fn find(&self, id: i64) -> Result<&Account> {
        match self.accounts.iter().find(|a| a.id == id) {
            Some(a) => Ok(a),
            None => bail!("account not found"),
        }
    }

    pub fn update(&mut self, mut a: Account, now: i64) -> Result<()> {
        self.find(a.id)?;
        a.normalize();
        a.updated = now;
        if let Some(cur) = self.accounts.iter_mut().find(|x| x.id == a.id) {
            *cur = a;
        }
        Ok(())
    }

    pub fn delete(&mut self, id: i64) -> Result<()> {
        self.find(id)?;
        self.accounts.retain(|a| a.id != id);
        Ok(())
    }

    /// The account that is the same login.
    pub fn matching(&self, a: &Account) -> Option<&Account> {
        self.accounts.iter().find(|x| x.same_login(a))
    }

    /// Adds an account, or what an account that is there does not have yet.
    pub fn merge(&mut self, mut a: Account, now: i64) -> Merged {
        a.normalize();
        let Some(cur) = self.accounts.iter_mut().find(|x| x.same_login(&a)) else {
            self.add(a, now);
            return Merged::Added;
        };
        let was = cur.clone();
        for (mine, new) in [
            (&mut cur.password, a.password),
            (&mut cur.email, a.email),
            (&mut cur.username, a.username),
            (&mut cur.notes, a.notes),
        ] {
            if mine.is_empty() {
                *mine = new;
            }
        }
        cur.totp = cur.totp.take().or(a.totp);
        for u in a.urls {
            if !cur.urls.contains(&u) {
                cur.urls.push(u);
            }
        }
        if *cur == was {
            return Merged::Duplicate;
        }
        cur.updated = now;
        Merged::Merged
    }

    /// Whether both hold the same, in any order.
    pub fn same_as(&self, o: &Passwords) -> bool {
        let sorted = |p: &Passwords| {
            let mut v: Vec<Account> = p.accounts.iter().map(|a| Account { id: 0, updated: 0, ..a.clone() }).collect();
            v.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
            v
        };
        self.accounts.len() == o.accounts.len() && sorted(self) == sorted(o)
    }
}

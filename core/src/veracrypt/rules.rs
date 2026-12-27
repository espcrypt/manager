//! What VeraCrypt asks of a password and a PIM, word for word the same rule:
//! CheckPasswordLength in its Common/Password.c.

use anyhow::{Result, bail};

/// A password with fewer bytes than this is short.
const SHORT: usize = 20;
/// The most bytes of a password that count.
const LONGEST: usize = 128;
/// More takes minutes, and opening a vault never uses more.
const MOST_PIM: i64 = 100_000;

/// The PIM that 0 stands for.
pub fn usual_pim(hash: &str) -> i64 {
    if hash.eq_ignore_ascii_case("argon2") { 12 } else { 485 }
}

fn small(pim: i64, hash: &str) -> bool {
    pim != 0 && pim < usual_pim(hash)
}

/// Whether a vault may get this password with this PIM. Without a password only
/// the keyfile counts, and that is long enough for any PIM.
pub fn allowed(password: &str, pim: i64, hash: &str) -> Result<()> {
    if !(0..=MOST_PIM).contains(&pim) {
        bail!("the PIM can be 100000 at most");
    }
    if password.len() > LONGEST {
        bail!("the password is too long: VeraCrypt takes 128 bytes at most");
    }
    if !password.is_empty() && password.len() < SHORT && small(pim, hash) {
        bail!("the password needs 20 characters or more for this PIM; a shorter one needs a PIM of {} or more", usual_pim(hash));
    }
    Ok(())
}

/// What VeraCrypt asks to be sure of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Doubt {
    Short,
    SmallPim,
}

pub fn doubt(password: &str, pim: i64, hash: &str) -> Option<Doubt> {
    match password.len() {
        0 => None,
        n if n < SHORT => Some(Doubt::Short),
        _ => small(pim, hash).then_some(Doubt::SmallPim),
    }
}

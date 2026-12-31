//! The logins on an espvault. What they are and how they are kept is shared
//! with the browser; here are the board and the list of stolen passwords.

pub mod leaks;

pub use espcrypt_shared::passwords::*;

use crate::board::Device;
use anyhow::Result;

pub fn load(d: &Device) -> Result<Passwords> {
    let (data, rev) = d.password_store_read()?;
    Ok(Passwords { rev, ..Passwords::decode(&data)? })
}

pub fn save(db: &mut Passwords, d: &Device) -> Result<()> {
    db.rev = d.password_store_write(&db.encode()?, db.rev)?;
    Ok(())
}

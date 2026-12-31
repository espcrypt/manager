//! What opens a VeraCrypt vault: its headers, and what its password and keyfile
//! have to be.

mod header;
mod kdf;
mod rules;

pub use header::{BadHeader, Bare, Disk, Header, ROOM, Raw, SIZE, SMALLEST, Secret, Try, bad_header, places};
pub use kdf::crc;
pub use rules::{Doubt, allowed, doubt, usual_pim};

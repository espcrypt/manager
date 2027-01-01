//! What opens a VeraCrypt vault: its headers, and what its password and keyfile
//! have to be.

pub mod exfat;
mod header;
mod kdf;
pub mod parts;
mod rules;

pub use header::{BadHeader, Bare, Disk, Header, ROOM, Raw, SALT, SIZE, SMALLEST, Secret, Try, bad_header, places};
pub use kdf::crc;
pub use rules::{Doubt, allowed, doubt, usual_pim};

//! The work that somebody waits for: ciphers that gigabytes go through, and
//! hashes that take a second on purpose. It is apart from the rest because this
//! is built to be fast, and the rest to be small.

mod gcm;
mod kdf;
mod twofish;
mod xts;

pub use gcm::{Gcm, LongGcm, Wrong};
pub use kdf::{HASHES, header_key, pbkdf2_sha256, rounds};
pub use xts::{ENCRYPTIONS, KEY, UNIT, Xts, key_size};

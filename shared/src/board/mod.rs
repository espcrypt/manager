//! What a board says and is asked, for USB and for a browser.

pub mod cable;
pub mod card;
mod items;
pub mod keys;
mod more;
pub mod status;
mod wire;

pub use card::{CardError, CardFile, CardSpace, card_refused};
pub use items::*;
pub use keys::{Key, SSH_ALGS, SshKey, SshKeyRecord};
pub use more::*;
pub use status::*;
pub use wire::*;

use std::time::Duration;

#[derive(Clone, Copy, Default, Debug)]
pub struct LinkQuality {
    pub average: Duration,
    pub worst: Duration,
    pub fails: usize,
    pub calls: usize,
}

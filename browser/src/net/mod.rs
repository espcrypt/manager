//! Servers from a browser. A browser only opens WebSockets, so a small proxy
//! passes the bytes on to the SSH server. What it sees of them is SSH, which is
//! encrypted between here and that server.

mod folder;
mod hold;
mod known;
mod pipe;
mod server;
mod setup;
mod sftp;
mod ssh;
mod vaults;

pub use folder::{Folder, InFolder};
pub use hold::{Busy, Live, OnServer, busy};
pub use known::{Contents, Gone, addresses, save_name, set_addresses};
pub use pipe::{Refused, Way, refused};
pub use server::{Address, Found, Kind, Server, servers};
pub use setup::{How, Wish, set_up};
pub use sftp::{Files, Meta, OpenFile, not_there};
pub use vaults::Keyfile;
pub use ssh::{Auth, Client, HostKey, Said, Shell, Target, host_key, other_host_key};

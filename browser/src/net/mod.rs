//! Servers from a browser. A browser only opens WebSockets, so a small proxy
//! passes the bytes on to the SSH server. What it sees of them is SSH, which is
//! encrypted between here and that server.

mod folder;
mod hold;
mod pipe;
mod server;
mod sftp;
mod ssh;

pub use folder::{Folder, InFolder};
pub use hold::{Busy, Live, OnServer, busy};
pub use pipe::{Refused, refused};
pub use server::{Address, Found, Kind, Server, servers};
pub use sftp::{Files, Meta, OpenFile, not_there};
pub use ssh::{Auth, Client, HostKey, Said, Shell, Target, host_key, other_host_key};

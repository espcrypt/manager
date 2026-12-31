//! SSH with the keys of an espvault, for other programs.

pub mod agent;
pub mod config;

pub use espcrypt_shared::ssh_cert as cert;

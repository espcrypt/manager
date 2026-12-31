//! What a page or extension in a browser needs to use an espvault: the USB
//! connection, its commands, files and texts. The rules are in the shared
//! package, the same as those of the app.

pub mod board;
pub mod cable;
pub mod files;
pub mod firmware;
pub mod loader;
pub mod port;
pub mod texts;
pub mod wait;

pub use espcrypt_shared as shared;

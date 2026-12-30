//! What can go wrong with a server and that other code does something with.

use std::fmt;
use std::sync::Arc;

macro_rules! fails {
    ($($name:ident = $text:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Fail { $($name),* }

        impl Fail {
            pub fn text(self) -> &'static str {
                match self { $(Fail::$name => $text),* }
            }
        }
    };
}

fails! {
    HostKey = "SERVER_KEY_CHANGED: this server shows another host key than the one you approved. Someone may be in between, or the server was installed again",
    Auth = "the server refused the sign-in",
    Offline = "the server does not answer",
    Gone = "connection lost",
    Closed = "the connection to the server is closed",
    NoHelper = "the helper is missing on the server",
    NoForward = "the SSH server does not forward the disk connection",
    OtherRoute = "the other address answered first",
    Exists = "something with this name is there already",
    Changed = "the file was changed on another computer",
    Protected = "espcrypt keeps your server vaults and machines here; change them on their own pages",
    NotThere = "file does not exist",
    Denied = "permission denied",
    Lost = "SERVER_TAKEN_OVER: another computer took this over",
    Restarted = "the server restarted while this was in use",
    Locked = "VAULT_LOCKED: unlock your espvault with its passphrase",
    NoBoard = "VAULT_DEVICE_MISSING: connect your espvault to use your servers",
    NoServer = "this server is not on your espvault",
    Other = "this server belongs to another espvault; choose that espvault first",
    BusyVault = "something else is still being done with this vault; try again in a moment",
    ClosingVault = "this vault is still being closed on the server; try again in a moment",
    SlowServer = "the server did not tell about this vault in time; check your connection and try again",
    OldImage = "the disk on the server is not the way espcrypt made it. It is damaged, or someone changed it",
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for Fail {}

/// One of them, with more behind it.
#[derive(Debug)]
pub struct Said {
    pub kind: Fail,
    /// The server closed the connection in the first moments, as a busy one
    /// does: worth another try.
    pub hasty: bool,
    text: String,
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for Said {}

impl Fail {
    pub fn with(self, more: impl fmt::Display) -> anyhow::Error {
        Said { kind: self, hasty: false, text: format!("{self}{more}") }.into()
    }

    /// The same, in words of its own.
    pub fn says(self, text: impl fmt::Display) -> anyhow::Error {
        Said { kind: self, hasty: false, text: text.to_string() }.into()
    }

    pub fn hasty(self, more: impl fmt::Display) -> anyhow::Error {
        Said { kind: self, hasty: true, text: format!("{self}{more}") }.into()
    }
}

/// An error that more than one waits for.
#[derive(Debug, Clone)]
pub struct Common(Arc<anyhow::Error>);

impl Common {
    pub fn new(e: anyhow::Error) -> Common {
        e.downcast_ref::<Common>().cloned().unwrap_or_else(|| Common(Arc::new(e)))
    }
}

impl fmt::Display for Common {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Common {}

pub(super) fn inner(e: &anyhow::Error) -> &anyhow::Error {
    e.downcast_ref::<Common>().map_or(e, |c| &c.0)
}

pub fn is(e: &anyhow::Error, what: Fail) -> bool {
    use std::io::ErrorKind::*;
    inner(e).chain().any(|c| {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            return match what {
                Fail::NotThere => io.kind() == NotFound,
                Fail::Denied => io.kind() == PermissionDenied,
                Fail::Exists => io.kind() == AlreadyExists,
                _ => false,
            };
        }
        c.downcast_ref::<Fail>() == Some(&what) || c.downcast_ref::<Said>().is_some_and(|s| s.kind == what)
    })
}

pub fn hasty(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<Said>().is_some_and(|s| s.hasty))
}

/// The server cannot be reached at the moment; trying again helps.
pub fn offline(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind::*;
    is(e, Fail::Offline)
        || is(e, Fail::Gone)
        || inner(e).chain().filter_map(|c| c.downcast_ref::<std::io::Error>()).any(|io| {
            matches!(io.kind(), BrokenPipe | ConnectionReset | ConnectionAborted | ConnectionRefused | NotConnected | UnexpectedEof | TimedOut | HostUnreachable | NetworkUnreachable)
        })
}

/// How the person at the screen reads it.
pub fn plain(e: &anyhow::Error) -> String {
    let full = e.chain().any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::StorageFull));
    match () {
        _ if is(e, Fail::Denied) => "you have no permission for this".into(),
        _ if is(e, Fail::NotThere) => "it is no longer there".into(),
        _ if full => "the disk is full".into(),
        _ => crate::errors::text(e),
    }
}

/// A command on the server that ended with something else than 0.
#[derive(Debug)]
pub struct Exit {
    pub code: i64,
    pub said: String,
}

impl fmt::Display for Exit {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.said.is_empty() { write!(f, "the command on the server ended with code {}", self.code) } else { f.write_str(&self.said) }
    }
}

impl std::error::Error for Exit {}

pub fn exit_code(e: &anyhow::Error) -> i64 {
    e.chain().find_map(|c| c.downcast_ref::<Exit>()).map_or(-1, |x| x.code)
}

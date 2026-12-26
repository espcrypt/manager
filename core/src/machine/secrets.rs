//! Gives keys to QEMU without anybody seeing them: a command line can be read
//! by every program.

use super::qemu::in_option;
use anyhow::Result;
use std::process::Command;

/// Name and key.
pub type Key<'a> = (&'a str, &'a str);

/// Lives until QEMU has read them.
pub struct Secrets {
    names: Vec<String>,
    files: Vec<os::File>,
}

impl Secrets {
    pub fn new(keys: &[Key]) -> Result<Secrets> {
        let names = keys.iter().map(|k| k.0.to_string()).collect();
        Ok(Secrets { names, files: keys.iter().map(|k| os::File::new(k.1)).collect::<Result<_>>()? })
    }

    /// The objects that hold them, for the command line.
    pub fn objects(&self) -> impl Iterator<Item = String> {
        self.names.iter().zip(&self.files).map(|(n, f)| format!("secret,id={n},file={}", in_option(f.path())))
    }

    /// Lets this program have them.
    pub fn give(&self, cmd: &mut Command) {
        os::give(cmd, &self.files);
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::io::{Seek, Write};
    use std::path::PathBuf;

    /// QEMU for Windows only reads them from a file; it is wiped right after.
    pub struct File(tempfile::NamedTempFile, usize);

    impl File {
        pub fn new(key: &str) -> Result<File> {
            let mut f = tempfile::Builder::new().prefix("ec").tempfile()?;
            f.write_all(key.as_bytes())?;
            Ok(File(f, key.len()))
        }

        pub fn path(&self) -> PathBuf {
            self.0.path().into()
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let f = self.0.as_file_mut();
            let _ = f.rewind().and_then(|()| f.write_all(&vec![0; self.1])).and_then(|()| f.sync_data());
        }
    }

    pub fn give(_: &mut Command, _: &[File]) {}
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::io::Write;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::path::PathBuf;

    /// The end of a pipe that has the key in it.
    pub struct File(OwnedFd);

    impl File {
        pub fn new(key: &str) -> Result<File> {
            let (from, mut to) = std::io::pipe()?;
            to.write_all(key.as_bytes())?;
            Ok(File(from.into()))
        }

        pub fn path(&self) -> PathBuf {
            format!("/dev/fd/{}", self.0.as_raw_fd()).into()
        }
    }

    pub fn give(cmd: &mut Command, files: &[File]) {
        let all: Vec<i32> = files.iter().map(|f| f.0.as_raw_fd()).collect();
        // SAFETY: fcntl may be called between fork and exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(cmd, move || {
                for f in &all {
                    if libc::fcntl(*f, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
    }
}

//! A place on this computer where programs of the same user talk to each
//! other: a named pipe on Windows, a socket file elsewhere.

pub use sys::{Conn, Listener, connect};

#[cfg(unix)]
mod sys {
    use anyhow::Result;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    pub type Conn = UnixStream;

    pub struct Listener {
        inner: UnixListener,
        path: String,
        closed: AtomicBool,
    }

    impl Listener {
        pub fn bind(path: &str) -> Result<Listener> {
            if let Some(dir) = Path::new(path).parent() {
                let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
            }
            let _ = std::fs::remove_file(path);
            let inner = UnixListener::bind(path)?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            Ok(Listener { inner, path: path.into(), closed: AtomicBool::new(false) })
        }

        /// The next one that connects, or None after close.
        pub fn accept(&self) -> Option<Conn> {
            let (c, _) = self.inner.accept().ok()?;
            (!self.closed.load(Ordering::SeqCst)).then_some(c)
        }

        pub fn close(&self) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                // Wakes accept up.
                let _ = UnixStream::connect(&self.path);
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub fn connect(path: &str, _timeout: Duration) -> Result<Conn> {
        Ok(UnixStream::connect(path)?)
    }
}

#[cfg(windows)]
mod sys {
    use crate::util::wide;
    use anyhow::{Result, bail};
    use parking_lot::Mutex;
    use std::io::{Error, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    fn owned(h: HANDLE) -> std::io::Result<OwnedHandle> {
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    }

    fn event() -> std::io::Result<OwnedHandle> {
        owned(unsafe { CreateEventW(null(), 1, 0, null()) })
    }

    /// One connection. A copy of it can read while another writes.
    #[derive(Clone)]
    pub struct Conn(Arc<OwnedHandle>);

    impl Conn {
        pub fn try_clone(&self) -> std::io::Result<Conn> {
            Ok(self.clone())
        }

        /// Starts something and waits for it.
        fn wait(&self, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> std::io::Result<usize> {
            let done = event()?;
            let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
            o.hEvent = done.as_raw_handle();
            let h = self.0.as_raw_handle();
            let mut n = 0;
            unsafe {
                if start(h, &mut o) == 0 && GetLastError() != ERROR_IO_PENDING {
                    return Err(Error::last_os_error());
                }
                if GetOverlappedResult(h, &o, &mut n, 1) == 0 {
                    return Err(Error::last_os_error());
                }
            }
            Ok(n as usize)
        }
    }

    impl Read for Conn {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let r = self.wait(|h, o| unsafe { ReadFile(h, b.as_mut_ptr(), b.len() as u32, null_mut(), o) });
            match r {
                Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
                r => r,
            }
        }
    }

    impl Write for Conn {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.wait(|h, o| unsafe { WriteFile(h, b.as_ptr(), b.len() as u32, null_mut(), o) })
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Who runs this program, as text.
    fn user() -> Option<String> {
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let _token = owned(token).ok()?;
            let mut buf = [0u64; 32];
            let mut n = 0;
            if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), 256, &mut n) == 0 {
                return None;
            }
            let mut text = null_mut();
            if ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) == 0 {
                return None;
            }
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            Some(out)
        }
    }

    pub struct Listener {
        path: Vec<u16>,
        stop: OwnedHandle,
        next: Mutex<Option<Conn>>,
    }

    fn instance(path: &[u16], first: bool) -> Result<Conn> {
        // Only this user and the system get in, and not over the network.
        let own = user().map(|u| format!("(A;;GA;;;{u})")).unwrap_or_default();
        let rights = wide(format!("D:P(A;;GA;;;SY){own}"));
        unsafe {
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                bail!(Error::last_os_error());
            }
            let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
            let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
            let mode = PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS;
            let h = owned(CreateNamedPipeW(path.as_ptr(), open, mode, PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa));
            LocalFree(sd);
            Ok(Conn(Arc::new(h?)))
        }
    }

    impl Listener {
        pub fn bind(path: &str) -> Result<Listener> {
            let path = wide(path);
            Ok(Listener { stop: event()?, next: Mutex::new(Some(instance(&path, true)?)), path })
        }

        /// The next one that connects, or None after close.
        pub fn accept(&self) -> Option<Conn> {
            loop {
                let c = self.next.lock().take().or_else(|| instance(&self.path, false).ok())?;
                let done = event().ok()?;
                let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
                o.hEvent = done.as_raw_handle();
                let h = c.0.as_raw_handle();
                unsafe {
                    let ok = ConnectNamedPipe(h, &mut o) != 0;
                    let why = GetLastError();
                    let mut there = ok || why == ERROR_PIPE_CONNECTED;
                    if why == ERROR_IO_PENDING && !ok {
                        let all = [o.hEvent, self.stop.as_raw_handle()];
                        let which = WaitForMultipleObjects(2, all.as_ptr(), 0, INFINITE);
                        let mut n = 0;
                        if which != WAIT_OBJECT_0 {
                            CancelIoEx(h, &o);
                            GetOverlappedResult(h, &o, &mut n, 1);
                            return None;
                        }
                        there = GetOverlappedResult(h, &o, &mut n, 1) != 0;
                    }
                    if WaitForSingleObject(self.stop.as_raw_handle(), 0) == WAIT_OBJECT_0 {
                        return None;
                    }
                    // So that somebody can connect while this one is served.
                    *self.next.lock() = instance(&self.path, false).ok();
                    if there {
                        return Some(c);
                    }
                }
            }
        }

        pub fn close(&self) {
            unsafe { SetEvent(self.stop.as_raw_handle()) };
        }
    }

    pub fn connect(path: &str, timeout: Duration) -> Result<Conn> {
        let (path, until) = (wide(path), Instant::now() + timeout);
        loop {
            let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
            let h = unsafe { CreateFileW(path.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, flags, null_mut()) };
            match owned(h) {
                Ok(h) => return Ok(Conn(Arc::new(h))),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < until => {
                    unsafe { WaitNamedPipeW(path.as_ptr(), 100) };
                }
                Err(e) => bail!(e),
            }
        }
    }
}

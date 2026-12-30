//! A vault file that is read and written at many places at the same time.
//! Windows does one thing at a time with a file that is opened in the normal
//! way, so everything that uses the vault would wait for each other.

use crate::veracrypt::Disk;
use anyhow::Result;
use std::cell::OnceCell;
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;

/// The file was opened with FILE_FLAG_OVERLAPPED.
pub struct Many(pub Arc<File>);

/// No more than this in one go; Windows counts in 32 bits.
const MOST: usize = 1 << 30;

thread_local! {
    /// Tells this thread that what it asked for is done.
    static DONE: OnceCell<OwnedHandle> = const { OnceCell::new() };
}

impl Many {
    /// Starts something at a place in the file and waits for just that. Gives
    /// how many bytes it did.
    fn wait(&self, at: u64, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> std::io::Result<usize> {
        DONE.with(|done| {
            if done.get().is_none() {
                // SAFETY: a new event without a name, which this owns.
                let new = unsafe { CreateEventW(null(), 1, 0, null()) };
                if new.is_null() {
                    return Err(Error::last_os_error());
                }
                let _ = done.set(unsafe { OwnedHandle::from_raw_handle(new) });
            }
            let h = self.0.as_raw_handle();
            let mut n = 0;
            // SAFETY: o stays here until Windows is done with it: when it was
            // started, GetOverlappedResult waits for the end.
            unsafe {
                let mut o: OVERLAPPED = std::mem::zeroed();
                o.hEvent = done.get().map_or(null_mut(), |d| d.as_raw_handle());
                (o.Anonymous.Anonymous.Offset, o.Anonymous.Anonymous.OffsetHigh) = (at as u32, (at >> 32) as u32);
                if start(h, &mut o) == 0 && GetLastError() != ERROR_IO_PENDING {
                    return Err(Error::last_os_error());
                }
                if GetOverlappedResult(h, &o, &mut n, 1) == 0 {
                    return Err(Error::last_os_error());
                }
            }
            Ok(n as usize)
        })
    }
}

impl Disk for Many {
    fn read_at(&self, mut buf: &mut [u8], mut at: u64) -> Result<()> {
        while !buf.is_empty() {
            let len = buf.len().min(MOST) as u32;
            // SAFETY: buf has room for len bytes, and stays until this is done.
            let n = self.wait(at, |h, o| unsafe { ReadFile(h, buf.as_mut_ptr(), len, null_mut(), o) })?;
            if n == 0 {
                return Err(Error::from(ErrorKind::UnexpectedEof).into());
            }
            buf = &mut buf[n..];
            at += n as u64;
        }
        Ok(())
    }

    fn write_at(&self, mut buf: &[u8], mut at: u64) -> Result<()> {
        while !buf.is_empty() {
            let len = buf.len().min(MOST) as u32;
            // SAFETY: buf has len bytes, and stays until this is done.
            let n = self.wait(at, |h, o| unsafe { WriteFile(h, buf.as_ptr(), len, null_mut(), o) })?;
            if n == 0 {
                return Err(Error::from(ErrorKind::WriteZero).into());
            }
            buf = &buf[n..];
            at += n as u64;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(self.0.sync_all()?)
    }
}

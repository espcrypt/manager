//! Letting Windows open something, or start a program with the rights of an
//! administrator. Windows asks for that.

use crate::util::wide;
use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError};
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

pub struct Running(usize);

/// A file, a folder, a drive or a page, in the program for it.
pub fn open(path: &str) -> Result<()> {
    // The root of a drive, "V:".
    let path = if path.len() == 2 && path.ends_with(':') { format!("{path}\\") } else { path.into() };
    let file = wide(&path);
    let mut i = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpFile: file.as_ptr(),
        nShow: 1,
        ..Default::default()
    };
    // SAFETY: the string lives until after the call and ends with a zero.
    if unsafe { ShellExecuteExW(&mut i) } == 0 {
        bail!("{}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// None when it was refused. The arguments have no quotes in them.
pub fn start(program: &str, args: &[&str]) -> Result<Option<Running>> {
    let line = args.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(" ");
    let (verb, file, line) = (wide("runas"), wide(program), wide(line));
    let mut i = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        // Then the question of Windows comes in front.
        hwnd: unsafe { GetForegroundWindow() },
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: line.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    // SAFETY: the strings live until after the call and end with a zero.
    if unsafe { ShellExecuteExW(&mut i) } != 0 {
        return Ok(Some(Running(i.hProcess as usize)));
    }
    match unsafe { GetLastError() } {
        ERROR_CANCELLED => Ok(None),
        n => bail!("{}", std::io::Error::from_raw_os_error(n as i32)),
    }
}

impl Running {
    /// With what it ended, or None while it runs.
    pub fn code(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: the handle is ours until drop.
        let known = self.0 != 0 && unsafe { GetExitCodeProcess(self.0 as _, &mut code) } != 0;
        (known && code != 259).then_some(code)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: the handle is ours.
            unsafe { CloseHandle(self.0 as _) };
        }
    }
}

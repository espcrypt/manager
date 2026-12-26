//! Parts of espcrypt that run in a process of their own, because they go on
//! when espcrypt itself stops, or because they have other rights than it.

use crate::server::runtime;
use crate::{drive, machine, server, vault};
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::File;
use std::io::Write;
use std::process::{ChildStdout, Command, Stdio};
use zeroize::Zeroizing;

/// Starts another part and ends at once. Windows can end all children of a
/// program together with it; a grandchild is not one of them.
const START: &str = "--espcrypt-start";

/// Does the work of such a part when this process was started for one. A
/// program calls this first, and ends with this code when there is one.
pub fn run(args: &[String]) -> Option<i32> {
    Some(match args.first()?.as_str() {
        START => i32::from(again(&args[1..]).is_err()),
        server::KEEPER => server::run_keeper(),
        vault::HOLDER => vault::run_holder(),
        machine::RUNNER => machine::run_runner(),
        #[cfg(windows)]
        machine::USB_ARG => machine::run_usb(&args[1..]),
        _ if drive::is_helper(args) => drive::run_helper(args),
        _ => return None,
    })
}

fn again(args: &[String]) -> std::io::Result<()> {
    on_its_own(Command::new(std::env::current_exe()?).args(args)).current_dir(std::env::temp_dir()).spawn().map(drop)
}

/// Keeps Ctrl-C and the end of espcrypt away from a process. On Linux it stays
/// in the same session, because sudo remembers a password for the terminal.
fn on_its_own(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(target_os = "linux")]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    #[cfg(target_os = "macos")]
    // SAFETY: setsid may be called between fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(cmd, || {
            libc::setsid();
            Ok(())
        });
    }
    cmd
}

/// Starts a part and gives it its job, as one line. What it is told next goes
/// to the first, and what it says comes from the second.
pub fn start(part: &str, job: &impl Serialize) -> Result<(File, ChildStdout)> {
    let line = Zeroizing::new(serde_json::to_string(job)? + "\n");
    let mut cmd = Command::new(std::env::current_exe()?);
    if cfg!(windows) {
        cmd.arg(START);
    }
    cmd.arg(part).current_dir(std::env::temp_dir());
    let mut child = on_its_own(&mut cmd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let (to, from) = (child.stdin.take().context("no way in")?, child.stdout.take().context("no way out")?);
    std::thread::spawn(move || child.wait());
    #[cfg(windows)]
    let mut to = File::from(std::os::windows::io::OwnedHandle::from(to));
    #[cfg(unix)]
    let mut to = File::from(std::os::fd::OwnedFd::from(to));
    to.write_all(line.as_bytes())?;
    Ok((to, from))
}

/// Calls f when the user or the system wants this process to end.
pub fn on_stop(f: impl Fn() + Clone + Send + 'static) {
    #[cfg(windows)]
    {
        let f = f.clone();
        std::thread::spawn(move || end_of_session(Box::new(f)));
    }
    std::thread::spawn(move || {
        runtime().block_on(asked());
        f();
    });
}

#[cfg(unix)]
async fn asked() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut a), Ok(mut b), Ok(mut c)) =
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup()))
    else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = a.recv() => {}
        _ = b.recv() => {}
        _ = c.recv() => {}
    }
}

#[cfg(windows)]
async fn asked() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    let (Ok(mut a), Ok(mut b), Ok(mut c)) = (ctrl_c(), ctrl_break(), ctrl_close()) else { return std::future::pending().await };
    tokio::select! {
        _ = a.recv() => {}
        _ = b.recv() => {}
        _ = c.recv() => {}
    }
}

/// Windows tells only programs with a window that it shuts down, and then waits
/// for them. So this makes one that nobody sees.
#[cfg(windows)]
fn end_of_session(f: Box<dyn Fn() + Send>) {
    use std::cell::RefCell;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Shutdown::{ShutdownBlockReasonCreate, ShutdownBlockReasonDestroy};
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    thread_local!(static CALL: RefCell<Option<Box<dyn Fn() + Send>>> = const { RefCell::new(None) });

    unsafe extern "system" fn told(h: HWND, what: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match what {
            WM_QUERYENDSESSION => {
                // SAFETY: h is the window that this is called for.
                unsafe { ShutdownBlockReasonCreate(h, crate::util::wide("espcrypt is locking your vaults").as_ptr()) };
                1
            }
            WM_ENDSESSION if w != 0 => {
                CALL.with_borrow(|f| f.iter().for_each(|f| f()));
                // Windows ends this process as soon as this returns; it ends by
                // itself when everything is saved.
                loop {
                    std::thread::park();
                }
            }
            WM_ENDSESSION => {
                // SAFETY: the same.
                unsafe { ShutdownBlockReasonDestroy(h) };
                0
            }
            // SAFETY: the same.
            _ => unsafe { DefWindowProcW(h, what, w, l) },
        }
    }

    CALL.with_borrow_mut(|c| *c = Some(f));
    // SAFETY: the window is made, changed and used on this thread only.
    unsafe {
        // After the programs that may still save something in a vault.
        SetProcessShutdownParameters(0x100, 0);
        let (class, name) = (crate::util::wide("STATIC"), crate::util::wide("espcrypt"));
        let h = CreateWindowExW(0, class.as_ptr(), name.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, null_mut(), null_mut(), null_mut(), null());
        if h.is_null() {
            return;
        }
        SetWindowLongPtrW(h, GWLP_WNDPROC, told as *const () as isize);
        let mut m = MSG::default();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            DispatchMessageW(&m);
        }
    }
}

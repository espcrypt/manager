//! Programs that run on after espcrypt, and finding them back.

use std::process::Command;

/// Keeps Ctrl+C in a terminal away from a machine: that would cut its power,
/// while espcrypt shuts it down.
pub fn own_group(cmd: &mut Command) -> &mut Command {
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    cmd
}

/// Lets a program run on when espcrypt ends.
pub fn detached(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(cmd, 0x0800_0000 | 0x200);
    #[cfg(unix)]
    // SAFETY: setsid may be called between fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(cmd, || {
            libc::setsid();
            Ok(())
        });
    }
    cmd
}

#[cfg(windows)]
mod os {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::*;

    struct Process(HANDLE);

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: the handle was opened here, and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn open(pid: u32, rights: u32) -> Option<Process> {
        // SAFETY: only numbers go in.
        let h = unsafe { OpenProcess(rights, 0, pid) };
        (!h.is_null()).then_some(Process(h))
    }

    /// The program of a process that runs.
    fn image(pid: u32) -> Option<String> {
        let p = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
        let (mut code, mut buf, mut n) = (0, [0u16; 1024], 1024);
        // SAFETY: the handle is open, and the sizes are those of the locals.
        unsafe {
            if GetExitCodeProcess(p.0, &mut code) == 0 || code != STILL_ACTIVE as u32 {
                return None;
            }
            if QueryFullProcessImageNameW(p.0, 0, buf.as_mut_ptr(), &mut n) == 0 {
                return Some("?".into());
            }
        }
        Some(String::from_utf16_lossy(&buf[..n as usize]))
    }

    pub fn alive(pid: u32) -> bool {
        pid > 1 && image(pid).is_some()
    }

    pub fn is_qemu(pid: u32) -> bool {
        pid > 1 && image(pid).is_some_and(|i| i.to_lowercase().contains("qemu-system-"))
    }

    pub fn kill(pid: u32) {
        if let Some(p) = open(pid, PROCESS_TERMINATE) {
            // SAFETY: the handle is open.
            unsafe { TerminateProcess(p.0, 1) };
        }
    }

    pub fn began(pid: u32) -> String {
        let Some(p) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else { return String::new() };
        let mut t = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
        let at = |i: usize, t: &mut [FILETIME; 4]| t.get_mut(i).map_or(null_mut(), |f| &raw mut *f);
        // SAFETY: four places for four times.
        let ok = unsafe { GetProcessTimes(p.0, at(0, &mut t), at(1, &mut t), at(2, &mut t), at(3, &mut t)) };
        if ok == 0 {
            return String::new();
        }
        // In nanoseconds since 1970, as older versions wrote it down.
        let ticks = i64::from(t[0].dwHighDateTime) << 32 | i64::from(t[0].dwLowDateTime);
        ((ticks - 116_444_736_000_000_000) * 100).to_string()
    }
}

#[cfg(unix)]
mod os {
    use std::process::Command;

    fn ps(pid: u32, what: &str) -> String {
        let out = Command::new("ps").args(["-o", what, "-p", &pid.to_string()]).env("LC_ALL", "C").env("TZ", "UTC").output();
        out.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
    }

    pub fn alive(pid: u32) -> bool {
        // SAFETY: signal 0 only asks.
        pid > 1 && unsafe { libc::kill(pid as i32, 0) } == 0
    }

    pub fn is_qemu(pid: u32) -> bool {
        alive(pid) && ps(pid, "command=").contains("qemu-system-")
    }

    pub fn kill(pid: u32) {
        // SAFETY: the caller knows whose number this is.
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }

    pub fn began(pid: u32) -> String {
        ps(pid, "lstart=").split_whitespace().collect::<Vec<_>>().join(" ")
    }
}

/// began tells a process apart from another one that gets its number later.
pub use os::{alive, began, is_qemu, kill};

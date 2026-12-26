//! The screen of a machine and its guest agent go through socket files in a
//! folder that only this user can open. A network port would be reachable by
//! the machine itself.

use super::qemu::{Launch, in_option};
use super::{Vm, socket};
use crate::proc::{self, Ctx};
use crate::util::hidden;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

#[derive(Clone, Debug, Default)]
pub struct Sockets {
    pub dir: String,
    /// Commands for QEMU from another espcrypt.
    pub control: String,
    pub screen: String,
    pub agent: String,
}

impl Sockets {
    pub fn close(&self) {
        if !self.dir.is_empty() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn private_folder() -> Option<PathBuf> {
    let dir = tempfile::Builder::new().prefix("ecs").rand_bytes(8).tempdir().ok()?;
    #[cfg(unix)]
    std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).ok()?;
    let try_it = dir.path().join("t");
    socket::listen(&try_it).ok()?;
    let _ = std::fs::remove_file(try_it);
    Some(dir.keep())
}

impl Launch {
    /// Connects a machine that is about to start. The answer is empty when this
    /// computer cannot make socket files; the machine then has a window of QEMU
    /// itself and no agent.
    pub fn sockets(&mut self, vm: &Vm, in_app: bool) -> Sockets {
        let Some(dir) = private_folder() else { return Sockets::default() };
        let at = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let mut s = Sockets { dir: dir.to_string_lossy().into_owned(), control: at("c"), ..Default::default() };
        let door = |id: &str, path: &str| ["-chardev".to_string(), format!("socket,id={id},server=on,wait=off,path={}", in_option(path))];
        let args = &mut self.args;
        args.extend(door("eccontrol", &s.control));
        args.extend(["-mon", "chardev=eccontrol,mode=control"].map(Into::into));
        if vm.linux() {
            s.agent = at("a");
            args.extend(["-device", "virtio-serial-pci,id=ecserial"].map(Into::into));
            args.extend(door("ecagent", &s.agent));
            args.extend(["-device", "virtserialport,bus=ecserial.0,chardev=ecagent,name=org.qemu.guest_agent.0"].map(Into::into));
        }
        // Some screens need a window of QEMU itself: 3D graphics on a Mac.
        let Some(show) = args.iter().position(|a| a == "-display").map(|i| i + 1).filter(|i| in_app && *i < args.len() && args[*i] != "none") else {
            return s;
        };
        let gl = args[show].contains("gl=");
        if gl && !cfg!(target_os = "linux") {
            return s;
        }
        s.screen = at("s");
        args[show] = "none".into();
        if gl {
            args[show] = "egl-headless".into();
        } else if gives_picture(&self.binary) {
            args[show] = "dbus,p2p=on".into();
            args.extend(door("ecpicture", &at("p")));
            args.extend(["-mon", "chardev=ecpicture,mode=control"].map(Into::into));
        }
        args.splice(show + 1..show + 1, ["-vnc".into(), format!("unix:{}", in_option(&s.screen))]);
        s
    }
}

/// The socket for the picture itself, next to the one of the screen. The VNC
/// server of QEMU sends 33 pictures a second at most. On Windows it can also
/// share the memory with the picture, and then there is no such limit.
pub fn picture_of(screen: &str) -> Option<PathBuf> {
    Some(Path::new(screen).parent()?.join("p")).filter(|p| std::fs::symlink_metadata(p).is_ok())
}

fn gives_picture(bin: &Path) -> bool {
    static KNOWN: LazyLock<Mutex<HashMap<PathBuf, bool>>> = LazyLock::new(Mutex::default);
    if !cfg!(windows) {
        return false;
    }
    *KNOWN.lock().entry(bin.into()).or_insert_with(|| {
        let out = proc::run(&Ctx::new().within(Duration::from_secs(20)), hidden(bin).args(["-display", "help"]), None);
        out.is_ok_and(|o| o.both().split_whitespace().any(|w| w == "dbus"))
    })
}

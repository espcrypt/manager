//! Virtual machines, each on an encrypted drive of its own or on a server.

mod bundle;
mod catalog;
mod expert;
mod file;
mod fit;
mod guest;
mod images;
mod install;
mod gate;
mod manager;
mod monitor;
mod process;
mod qemu;
mod remote;
mod runner;
mod running;
mod screen;
mod secrets;
mod seed;
pub mod socket;
mod stick;
mod typing;
mod uefi;
mod usb;

pub use catalog::{DISTROS, Distro, Source, resolve};
pub use fit::{iso_arch, memory_mb};
pub use guest::{KEY, KEY_PREFIX, OFF, OPEN, PASSWORD, SshSetup, key_name, public_key};
pub use images::ONLY_PART;
pub use manager::{Hooks, Manager, Opened, Status, free_gb, share_key};
pub use install::{install, install_hint};
pub use qemu::{Info, PciDevice, detect, list_pci, locate};
pub use remote::{Remote, ServerMachine};
pub use runner::{ARG as RUNNER, RunState, RunStatus, any_running, run_runner, running, runs_here, stop_running};
pub use screen::picture_of;
pub use usb::{UsbDevice, list_usb, share_usb};
#[cfg(windows)]
pub use usb::{ARG as USB_ARG, run as run_usb};

use crate::proc::{self, Ctx};
use crate::util::hidden;
use crate::{config, util};
use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use std::path::{MAIN_SEPARATOR_STR, Path, PathBuf};
use std::sync::LazyLock;

/// The end of the name of a file with a machine in it.
pub const EXT: &str = ".vm32";

fn re(p: &str) -> Regex {
    Regex::new(p).expect("a good pattern")
}

static ID: LazyLock<Regex> = LazyLock::new(|| re("^[0-9a-f]{6,32}$"));
static CONTROL: LazyLock<Regex> = LazyLock::new(|| re(r"[\x00-\x1f\x7f]+"));
static NOT_IN_NAME: LazyLock<Regex> = LazyLock::new(|| re("[^A-Za-z0-9 ._-]+"));
static NOT_IN_WORD: LazyLock<Regex> = LazyLock::new(|| re("[^A-Za-z0-9]+"));

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Vm {
    pub id: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub vault_id: String,
    pub disk_gb: i64,
    pub memory_mb: i64,
    pub cpus: i64,
    pub network: String,
    pub bridge: String,
    pub gpu: String,
    pub pci: Vec<String>,
    pub iso: String,
    pub distro: String,
    pub auto: bool,
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    pub desktop: bool,
    /// Somebody really chose the desktop. The form of older versions had it
    /// ticked already, so without this it does not count for a new system.
    pub desktop_set: bool,
    pub ssh_port: i64,
    /// How espcrypt set SSH up in the machine, and the public key that signs in.
    /// Empty in machines from before that.
    pub ssh: String,
    pub ssh_key: String,
    pub seeded: bool,
    /// On a server: its disk has nothing but a system that was never ready, so
    /// that can be made again.
    #[serde(skip_serializing_if = "util::no")]
    pub fresh: bool,
    pub created: String,
    pub lock_after: bool,
    pub win11: bool,
    pub bypass: bool,
    pub storage: String,
    pub cipher: String,
    pub boot_disc: bool,
    /// USB devices of this computer, "vendor:product".
    pub usb: Vec<String>,
    /// Ports of this computer that lead into the machine, "tcp:8080:80".
    pub forwards: Vec<String>,
    /// The -cpu of QEMU; empty for what is best on this computer.
    pub cpu_model: String,
    /// Per core: 1 or 2.
    pub threads: i64,
    /// The address of the network card; empty lets QEMU choose.
    pub mac: String,
    /// More arguments for QEMU, as typed.
    pub extra: String,
    /// Vaults this machine may use while they are open, by share_key. Only this
    /// computer decides that, so it is never read from a drive or a server.
    pub shares: Vec<String>,
    /// How the disks on a server are made; 0 for a machine of this computer.
    pub layout: i64,
    pub rev: i64,
    pub changed: i64,
}

impl Vm {
    pub fn windows(&self) -> bool {
        self.os == "windows"
    }

    pub fn linux(&self) -> bool {
        self.os == "linux"
    }

    pub fn arm(&self) -> bool {
        self.arch == "aarch64"
    }
}

/// What somebody wants a new machine to be.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Request {
    pub name: String,
    pub os: String,
    pub distro: String,
    pub iso: String,
    pub auto: bool,
    pub user: String,
    pub password: String,
    pub ssh: String,
    pub ssh_key: String,
    pub desktop: bool,
    pub disk_gb: i64,
    pub memory_mb: i64,
    pub cpus: i64,
    pub network: String,
    pub bridge: String,
    pub gpu: String,
    pub pci: Vec<String>,
    pub arch: String,
    pub win11: bool,
    pub bypass: bool,
    pub storage: String,
    pub cipher: String,
    pub folder: String,
}

/// An open vault that a machine sees as a folder.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Share {
    #[serde(rename = "Tag")]
    pub tag: String,
    #[serde(rename = "Path")]
    pub path: String,
}

/// The machines of this computer, in machines.json.
pub struct Store(Mutex<PathBuf>);

impl Store {
    pub fn new() -> Store {
        Store(Mutex::new(config::dir().join("machines.json")))
    }

    fn load(path: &Path) -> Vec<Vm> {
        let mut list: Vec<Vm> = std::fs::read(path).ok().and_then(|b| util::from_json(&b).ok()).unwrap_or_default();
        list.iter_mut().for_each(|v| v.desktop &= v.seeded || v.desktop_set);
        list.sort_by(|a, b| a.created.cmp(&b.created));
        list
    }

    pub fn all(&self) -> Vec<Vm> {
        Self::load(&self.0.lock())
    }

    pub fn get(&self, id: &str) -> Result<Vm> {
        self.all().into_iter().find(|v| v.id == id || v.name == id).context("no such virtual machine")
    }

    pub fn save(&self, vm: &Vm) -> Result<()> {
        self.change(|list| match list.iter_mut().find(|v| v.id == vm.id) {
            Some(v) => *v = vm.clone(),
            None => list.push(vm.clone()),
        })
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.change(|list| list.retain(|v| v.id != id))
    }

    fn change(&self, f: impl FnOnce(&mut Vec<Vm>)) -> Result<()> {
        let path = self.0.lock();
        let mut list = Self::load(&path);
        f(&mut list);
        util::write_file(&path, &serde_json::to_vec_pretty(&list)?)
    }
}

impl Default for Store {
    fn default() -> Store {
        Store::new()
    }
}

fn folder(name: &str) -> PathBuf {
    let d = config::dir().join(name);
    let _ = crate::util::private_folder(&d);
    d
}

/// Where downloads and what is made for a start are.
pub fn cache_dir() -> PathBuf {
    folder("vm-cache")
}

fn new_id() -> String {
    hex::encode(util::random::<5>())
}

fn in_drive(mount: &str, name: &str) -> PathBuf {
    if mount.ends_with(':') { PathBuf::from(format!("{mount}{MAIN_SEPARATOR_STR}{name}")) } else { Path::new(mount).join(name) }
}

/// The last part of a path of any system.
fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn clean_name(s: &str) -> String {
    NOT_IN_NAME.replace_all(s, "").trim().into()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Runs a program of QEMU that ends by itself.
fn run_tool(ctx: &Ctx, tool: &str, args: &[&str]) -> Result<String> {
    let bin = locate(tool).with_context(|| format!("{tool} is not installed"))?;
    let r = proc::run(ctx, hidden(bin).args(args), None)?;
    if !r.ok() {
        bail!("{tool}: {}", r.both());
    }
    Ok(r.out)
}

//! The settings of a machine as its drive or its server has them, so that it
//! works on every computer.

use super::guest::{KEY, OFF, OPEN, PASSWORD, public_key};
use super::{CONTROL, Vm, base_name, cache_dir, clean_name, in_drive, re};
use crate::util;
use anyhow::{Context, Result, bail};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::LazyLock;

pub const DISK: &str = "disk.qcow2";
const CONFIG: &str = "machine.json";
pub const FORMAT: &str = "vm32";
const VERSION: i64 = 1;

static DISTRO: LazyLock<Regex> = LazyLock::new(|| re("^[a-z0-9-]{0,24}$"));

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    pub id: String,
    pub name: String,
    pub os: String,
    pub distro: String,
    pub arch: String,
    pub disk_gb: i64,
    pub memory_mb: i64,
    pub cpus: i64,
    pub network: String,
    pub gpu: String,
    pub ssh_port: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssh: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ssh_key: String,
    /// The name of the installer disc, without its folder.
    pub disc: String,
    pub auto: bool,
    pub user: String,
    pub password: String,
    pub desktop: bool,
    #[serde(skip_serializing_if = "util::no")]
    pub desktop_set: bool,
    pub seeded: bool,
    #[serde(skip_serializing_if = "util::no")]
    pub fresh: bool,
    pub lock_after: bool,
    pub win11: bool,
    pub bypass: bool,
    pub storage: String,
    pub cipher: String,
    pub created: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub format: String,
    pub version: i64,
    pub rev: i64,
    pub changed: i64,
    pub machine: Config,
}

/// v when it is allowed, and else the first one that is.
pub fn one_of<'a>(v: &'a str, allowed: &[&'a str]) -> &'a str {
    allowed.iter().copied().find(|a| *a == v).unwrap_or(allowed.first().copied().unwrap_or_default())
}

impl Vm {
    fn config(&self) -> Config {
        let v = self.clone();
        Config {
            disc: base_name(&v.iso).into(),
            id: v.id,
            name: v.name,
            os: v.os,
            distro: v.distro,
            arch: v.arch,
            disk_gb: v.disk_gb,
            memory_mb: v.memory_mb,
            cpus: v.cpus,
            network: v.network,
            gpu: v.gpu,
            ssh_port: v.ssh_port,
            ssh: v.ssh,
            ssh_key: v.ssh_key,
            auto: v.auto,
            user: v.user,
            password: v.password,
            desktop: v.desktop,
            desktop_set: v.desktop_set,
            seeded: v.seeded,
            fresh: v.fresh,
            lock_after: v.lock_after,
            win11: v.win11,
            bypass: v.bypass,
            storage: v.storage,
            cipher: v.cipher,
            created: v.created,
        }
    }

    pub(super) fn saved(&self, version: i64) -> Saved {
        Saved { format: FORMAT.into(), version, rev: self.rev, changed: self.changed, machine: self.config() }
    }
}

impl Config {
    /// These settings on top of vm. They come from elsewhere, so nothing in them
    /// is trusted. near is the file of the machine; its disc can be next to it.
    pub fn apply(self, mut vm: Vm, near: &str) -> Vm {
        match clean_name(&self.name) {
            n if !n.is_empty() => vm.name = n,
            _ if vm.name.is_empty() => vm.name = "Machine".into(),
            _ => {}
        }
        vm.os = one_of(&self.os, &["other", "linux", "windows"]).into();
        vm.arch = one_of(&self.arch, &["x86_64", "aarch64"]).into();
        vm.distro = if DISTRO.is_match(&self.distro) { self.distro } else { String::new() };
        vm.disk_gb = self.disk_gb.clamp(1, 65536);
        vm.memory_mb = self.memory_mb.clamp(512, 1 << 20);
        vm.cpus = self.cpus.clamp(1, 256);
        vm.network = one_of(&self.network, &["nat", "bridged", "hostonly", "none"]).into();
        vm.gpu = one_of(&self.gpu, &["std", "virtio", "virtio-gl", "vga", "passthrough", "none"]).into();
        if vm.ssh_port == 0 && (1024..=65535).contains(&self.ssh_port) {
            vm.ssh_port = self.ssh_port;
        }
        vm.ssh = one_of(&self.ssh, &["", OFF, PASSWORD, OPEN, KEY]).into();
        vm.ssh_key = if public_key(&self.ssh_key).as_ref() == Some(&self.ssh_key) { self.ssh_key } else { String::new() };
        vm.iso = find_disc(base_name(&self.disc), &vm.iso, near);
        vm.auto = self.auto && vm.linux();
        vm.user = CONTROL.replace_all(&self.user, "").into();
        vm.password = CONTROL.replace_all(&self.password, "").into();
        vm.desktop = self.desktop && (self.seeded || self.desktop_set);
        (vm.desktop_set, vm.seeded, vm.lock_after) = (self.desktop_set, self.seeded, self.lock_after);
        (vm.win11, vm.bypass) = (self.win11, self.bypass);
        vm.storage = one_of(&self.storage, &["any", "local"]).into();
        vm.cipher = one_of(&self.cipher, &["fast", "max"]).into();
        if vm.created.is_empty() {
            vm.created = CONTROL.replace_all(&self.created, "").into();
        }
        vm
    }
}

fn find_disc(name: &str, current: &str, near: &str) -> String {
    if ["", ".", ".."].contains(&name) {
        return String::new();
    }
    let mut places = vec![cache_dir().join(name)];
    if base_name(current) == name {
        places.insert(0, current.into());
    }
    places.extend(Path::new(near).parent().filter(|p| !p.as_os_str().is_empty()).map(|p| p.join(name)));
    places.into_iter().find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

/// The settings on a drive; None when it has none.
pub fn read(mount: &str) -> Result<Option<Saved>> {
    let f = match std::fs::File::open(in_drive(mount, CONFIG)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        f => f?,
    };
    let mut data = Vec::new();
    f.take(1 << 20).read_to_end(&mut data)?;
    let s: Saved = util::from_json(&data).ok().filter(|s: &Saved| s.format == FORMAT).context("the machine settings in this file are damaged")?;
    if s.version > VERSION {
        bail!("this machine was saved by a newer espcrypt; update espcrypt to open it");
    }
    Ok(Some(s))
}

pub fn write(mount: &str, vm: &Vm) -> Result<()> {
    let path = in_drive(mount, CONFIG);
    let tmp = in_drive(mount, &format!("{CONFIG}.tmp"));
    let put = || -> Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(&vm.saved(VERSION))?)?;
        f.sync_all()?;
        drop(f);
        Ok(std::fs::rename(&tmp, &path)?)
    };
    put().inspect_err(|_| drop(std::fs::remove_file(&tmp)))
}

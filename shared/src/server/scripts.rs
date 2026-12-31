//! What is run on a server to get it ready for espcrypt, and to take espcrypt off
//! it again. All of it is for sh, and $1 and so on are what comes after it.

use super::{DEFAULT_FOLDER, path};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub const LOOK: &str = r##"[ ! -r /etc/os-release ] || . /etc/os-release
echo "kernel $(uname -s)"
echo "id $ID"
echo "like $ID_LIKE"
echo "name $PRETTY_NAME"
echo "uid $(id -u)"
echo "home $HOME"
PATH=$PATH:/usr/sbin:/sbin:/usr/local/bin
for m in apt-get dnf yum pacman apk zypper; do command -v $m >/dev/null 2>&1 && { echo "manager $m"; break; }; done
if command -v sudo >/dev/null 2>&1; then if sudo -n true >/dev/null 2>&1; then echo "sudo free"; else echo "sudo asks"; fi; fi"##;

pub const ADD_KEY: &str = r##"umask 077
K=$HOME/.ssh/authorized_keys
mkdir -p "$HOME/.ssh" || exit 1
[ -L "$K" ] && K=$(readlink -f "$K")
[ -e "$K" ] || : > "$K"
if grep -qF -- "$1" "$K"; then echo already; else
  if [ -s "$K" ] && [ "$(tail -c 1 "$K" | od -An -tx1 | tr -d ' ')" != 0a ]; then echo >> "$K"; fi
  echo "$1 $2" >> "$K" || exit 1
fi
chmod go-w "$HOME" "$HOME/.ssh" "$K" 2>/dev/null
command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" >/dev/null 2>&1
grep -qF -- "$1" "$K""##;

pub const DROP_KEY: &str = r##"K=$HOME/.ssh/authorized_keys
[ -L "$K" ] && K=$(readlink -f "$K")
[ -f "$K" ] || exit 0
cp -p "$K" "$K.espcrypt" || exit 1
grep -vF -- "$1" "$K" > "$K.espcrypt"
[ $? -le 1 ] || exit 1
mv -f "$K.espcrypt" "$K""##;

pub const ENABLE_SFTP: &str = r##"C=/etc/ssh/sshd_config
[ -f "$C" ] || exit 1
grep -Eiq '^[[:space:]]*Subsystem[[:space:]]+sftp' "$C" /etc/ssh/sshd_config.d/*.conf 2>/dev/null && exit 1
cp -p "$C" "$C.espcrypt" && { echo 'Subsystem sftp internal-sftp'; cat "$C.espcrypt"; } > "$C"
if ! sshd -t; then mv -f "$C.espcrypt" "$C"; exit 1; fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload"##;

/// Comes after a line that sets U to the user.
pub const ALLOW_FORWARDING: &str = r##"C=/etc/ssh/sshd_config
D=/etc/ssh/sshd_config.d
F=$D/espcrypt.conf
grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' "$C" || exit 1
mkdir -p "$D"
printf 'Match User %s\n\tAllowTcpForwarding local\n\tAllowStreamLocalForwarding local\n\tDisableForwarding no\n' "$U" > "$F.new" && mv -f "$F.new" "$F" && chmod 644 "$F"
if ! sshd -t; then rm -f "$F"; exit 1; fi
sshd -T -C "user=$U,host=espcrypt,addr=127.0.0.1" | grep -Eiq '^(allowtcpforwarding (no|remote)|allowstreamlocalforwarding (no|remote)|disableforwarding yes)' && { rm -f "$F"; exit 1; }
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || rc-service sshd reload 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload
echo changed"##;

/// Everything that espcrypt has in its folder, when it is one of espcrypt.
pub const DELETE_ALL: &str = r#"[ -f "$1/.espcrypt/server.json" ] || exit 1; rm -rf "$1/machines" "$1/containers" "$1/vaults" "$1/.espcrypt"; rmdir "$1" 2>/dev/null; true"#;

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The line that runs a script with these arguments.
pub fn with_args(script: &str, args: &[&str]) -> String {
    let args: String = args.iter().map(|a| format!(" {}", quote(a))).collect();
    format!("sh -c {} sh{args}", quote(script))
}

/// Goes behind a key in authorized_keys.
pub fn clean_comment(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || " -.".contains(*c)).collect()
}

/// Which of the programs that espcrypt needs are there.
pub const TOOLS: &str = r#"PATH=$PATH:/usr/local/bin:/usr/sbin:/sbin; for t in qemu-nbd flock; do command -v $t >/dev/null 2>&1 && echo "$t"; done; true"#;

/// Says "full" when somebody has other things in this folder. Backups may be
/// there before the vaults are.
pub fn is_full(folder: &str) -> String {
    let (f, own) = (quote(folder), quote(&path::join(&[folder, ".espcrypt"])));
    format!(r#"[ -d {f} ] && [ -n "$(ls -A {f} 2>/dev/null | grep -vx backups)" ] && [ ! -d {own} ] && echo full; true"#)
}

/// What LOOK says about a server.
#[derive(Default)]
pub struct System {
    pub name: String,
    pub root: bool,
    pub sudo: bool,
    pub sudo_asks: bool,
    pub manager: String,
    pub home: String,
}

impl System {
    pub fn read(out: &str) -> Result<System> {
        let (mut sys, mut kernel) = (System::default(), "");
        for l in out.lines() {
            let (k, v) = l.trim().split_once(' ').unwrap_or((l.trim(), ""));
            match k {
                "kernel" => kernel = v,
                "name" => sys.name = v.into(),
                "uid" => sys.root = v == "0",
                "home" => sys.home = v.into(),
                "manager" => sys.manager = v.into(),
                "sudo" => (sys.sudo, sys.sudo_asks) = (true, v == "asks"),
                _ => {}
            }
        }
        if kernel != "Linux" {
            bail!("this is {kernel}; espcrypt needs a Linux server");
        }
        if !sys.home.starts_with('/') {
            bail!("this user has no home folder on the server");
        }
        if sys.name.is_empty() {
            sys.name = "Linux".into();
        }
        Ok(sys)
    }

    /// The whole path of the folder that somebody typed, which may be nothing.
    pub fn folder(&self, typed: &str) -> String {
        let home = path::clean(&self.home);
        let folder = match typed {
            "" | "~" => path::join(&[&home, DEFAULT_FOLDER]),
            f if f.starts_with('/') => path::clean(f),
            f => path::join(&[&home, f.strip_prefix("~/").unwrap_or(f)]),
        };
        if folder == "/" || folder == home || folder == "/tmp" || folder.starts_with("/tmp/") {
            return path::join(&[&folder, DEFAULT_FOLDER]);
        }
        folder
    }

    /// What this user may do there.
    pub fn rights(&self) -> &'static str {
        match self {
            s if s.root => "administrator",
            s if s.sudo_asks => "sudo with a password",
            s if s.sudo => "sudo",
            _ => "no sudo",
        }
    }
}

/// What proves, in the folder on the server, which espvault it belongs to.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Marker {
    pub format: String,
    pub version: i64,
    pub id: String,
    pub mark: String,
}

pub fn marker_path(folder: &str) -> String {
    path::join(&[folder, ".espcrypt", "server.json"])
}

/// The packages with a program, the likeliest first.
pub fn package_names(manager: &str, what: &str) -> &'static [&'static str] {
    match (manager, what) {
        ("apt-get", "nbd") => &["qemu-utils"],
        ("dnf" | "yum" | "apk", "nbd") => &["qemu-img"],
        ("pacman", "nbd") => &["qemu-img", "qemu-base"],
        ("zypper", "nbd") => &["qemu-img", "qemu-tools"],
        ("apk", "flock") => &["flock", "util-linux"],
        ("apt-get" | "dnf" | "yum" | "pacman" | "zypper", "flock") => &["util-linux"],
        ("apt-get" | "apk", "sftp") => &["openssh-sftp-server"],
        ("dnf" | "yum", "sftp") => &["openssh-server"],
        ("pacman", "sftp") => &["openssh"],
        ("zypper", "sftp") => &["openssh-server", "openssh"],
        _ => &[],
    }
}

pub fn install_script(manager: &str, names: &str) -> String {
    match manager {
        "apt-get" => format!(
            "export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=300 update -q; apt-get -o DPkg::Lock::Timeout=300 install -y -q --no-install-recommends {names}"
        ),
        "pacman" => format!("pacman -S --noconfirm --needed {names} || pacman -Sy --noconfirm --needed {names}"),
        "apk" => format!("apk add {names} || {{ apk update; apk add {names}; }}"),
        "zypper" => format!("zypper --non-interactive install --no-recommends {names}"),
        m => format!("{m} install -y {names}"),
    }
}

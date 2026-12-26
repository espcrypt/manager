//! What a new system asks on the network to set itself up.

use super::guest::{self, SshSetup, ssh_script};
use super::running::Setup;
use super::{NOT_IN_WORD, Vm, shell_quote};
use crate::httpd::{self, Served};
use crate::util::{b64, cut, unix_now};
use anyhow::Result;
use std::fmt::Write;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

const SHARE_SCRIPT: &str = r#"#!/bin/sh
for f in /sys/bus/virtio/drivers/9pnet_virtio/virtio*/mount_tag; do
  [ -r "$f" ] || continue
  tag=$(cat "$f" | tr -d '[:cntrl:]')
  dir=/mnt/vault/${tag#vault-}
  mkdir -p "$dir"
  mountpoint -q "$dir" || mount -t 9p -o trans=virtio,version=9p2000.L,msize=524288 "$tag" "$dir"
done"#;

const SHARE_UNIT: &str = "[Unit]
Description=Open vaults from espcrypt
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/sbin/modprobe 9pnet_virtio
ExecStart=/usr/local/bin/espvault-shares
[Install]
WantedBy=multi-user.target";

fn hostname(name: &str) -> String {
    let h = NOT_IN_WORD.replace_all(name, "-").to_lowercase();
    match h.trim_matches('-') {
        "" => "espvault-vm".into(),
        h => cut(h, 40).into(),
    }
}

/// Answers the new system. Only this computer can ask: the page holds the
/// password of the system. The machine reaches it through its own network, at
/// 10.0.2.2.
pub fn serve(vm: &Vm, port: u16, setup: Arc<Setup>) -> Result<Served> {
    let l = TcpListener::bind(("127.0.0.1", port))?;
    let user_data = user_data(vm, l.local_addr()?.port());
    // The same during one start: the system asks for it more than once.
    let meta = format!("instance-id: {}-{}\nlocal-hostname: {}\n", vm.id, unix_now(), hostname(&vm.name));
    httpd::serve(l, 64 << 10, move |q| match q.path.as_str() {
        "/user-data" => {
            setup.fetched.store(true, SeqCst);
            user_data.clone().into()
        }
        "/done" => {
            setup.ready.store(true, SeqCst);
            200.into()
        }
        "/meta-data" => meta.clone().into(),
        "/vendor-data" => 200.into(),
        _ => 404.into(),
    })
}

fn yaml(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The commands that write a file, a line at a time.
fn write_file(text: &'static str, to: &'static str) -> impl Iterator<Item = String> {
    text.lines().enumerate().map(move |(i, line)| format!("echo {} {} {to}", shell_quote(line), if i == 0 { ">" } else { ">>" }))
}

pub fn user_data(vm: &Vm, port: u16) -> String {
    let mut run = Vec::new();
    let mut cmd = |c: String| run.push(c);
    cmd("systemctl enable --now qemu-guest-agent || true".into());
    if !vm.ssh.is_empty() {
        let s = SshSetup { mode: vm.ssh.clone(), user: vm.user.clone(), key: vm.ssh_key.clone(), ..Default::default() };
        cmd(format!("echo {} | base64 -d | sh", b64(ssh_script(&s, ""))));
    }
    if vm.distro == "debian" {
        // Machines of before have the small kernel, see resolve.
        cmd("case $(uname -r) in *cloud*) export DEBIAN_FRONTEND=noninteractive; apt-get install -y linux-image-$(dpkg --print-architecture) && apt-get purge -y 'linux-image-*cloud*';; esac || true".into());
    }
    if vm.linux() {
        write_file(SHARE_SCRIPT, "/usr/local/bin/espvault-shares").for_each(&mut cmd);
        cmd("chmod +x /usr/local/bin/espvault-shares".into());
        write_file(SHARE_UNIT, "/etc/systemd/system/espvault-shares.service").for_each(&mut cmd);
        cmd("systemctl daemon-reload && systemctl enable --now espvault-shares.service || true".into());
    }
    if vm.desktop {
        let (pkg, dm) = if vm.distro == "debian" { ("task-gnome-desktop", "gdm3") } else { ("ubuntu-desktop-minimal", "gdm3") };
        // The window shows the first console (tty1), so the progress goes there
        // too: otherwise it looks as if the machine hung.
        cmd("echo 'espvault - installing the desktop, about 10 to 20 minutes. The machine restarts by itself when it is done.' | tee /dev/tty1 > /dev/console || true".into());
        let get = format!("DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Progress-Fancy=0 install -y {pkg}");
        cmd(format!("({get} || (sleep 20; apt-get update; {get})) 2>&1 | tee -a /var/log/espvault-desktop.log /dev/tty1 > /dev/console || true"));
        cmd(format!("systemctl enable {dm} || true"));
        cmd("systemctl set-default graphical.target".into());
    } else {
        // Also when it is set up again after a desktop was installed.
        cmd("systemctl set-default multi-user.target".into());
    }
    let mut b = format!(
        "#cloud-config\nhostname: {}\nssh_pwauth: {}\nusers:\n  - name: {}\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    lock_passwd: false\n",
        hostname(&vm.name),
        ["", guest::PASSWORD, guest::OPEN].contains(&vm.ssh.as_str()),
        yaml(&vm.user)
    );
    if !vm.password.is_empty() {
        let _ = writeln!(b, "    plain_text_passwd: {}", yaml(&vm.password));
    }
    b += "package_update: true\npackages:\n  - qemu-guest-agent\nruncmd:\n";
    for c in run {
        let _ = writeln!(b, "  - {}", yaml(&c));
    }
    let _ = write!(b, "phone_home:\n  url: http://10.0.2.2:{port}/done\n  post: [instance_id]\n  tries: 10\n");
    b
}

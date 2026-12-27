#!/usr/bin/env bash
# setup.sh: makes a WSL distribution of its own into the PC that builds for
# espcrypt/manager and espcrypt/firmware, both at the same time. Run it as root
# in a new Ubuntu 24.04, restart that distribution, and then run register.sh.
#
# What keeps the rest of the PC safe, because both repositories are public:
# - the distribution sees no Windows drives and cannot start Windows programs;
# - each repository has a user of its own without any rights, and a service that
#   may write only in the home of that user and cannot reach the home network;
# - before a job starts, `guard` looks where it comes from: only a push or a
#   start by hand in the repository itself. Anything else is killed at once.
set -euo pipefail
IDF=v5.4.2
RUNNER=2.339.1
RUNNER_SHA256=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f

cat > /etc/wsl.conf <<'EOF'
[boot]
systemd=true
[automount]
enabled=false
mountFsTab=false
[interop]
enabled=false
appendWindowsPath=false
[network]
generateResolvConf=false
[user]
default=root
EOF
# The file that WSL makes for this is in /mnt, which is closed to the runners.
rm -f /etc/resolv.conf
echo "nameserver 10.255.255.254" > /etc/resolv.conf

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy --no-install-recommends build-essential ca-certificates ccache cmake curl git jq \
  libffi-dev libssl-dev libusb-1.0-0 ninja-build pkg-config python3 python3-pip python3-venv unattended-upgrades unzip xz-utils zip \
  flex bison gperf libicu74

# ESP-IDF, where the container of Espressif has it as well.
if [ ! -e /opt/esp/idf/.ready ]; then
  rm -rf /opt/esp/idf
  git clone -q --depth 1 --recurse-submodules --shallow-submodules -b "$IDF" https://github.com/espressif/esp-idf.git /opt/esp/idf
  IDF_TOOLS_PATH=/opt/esp /opt/esp/idf/install.sh esp32c3,esp32c6,esp32s3
  rm -rf /opt/esp/dist
  touch /opt/esp/idf/.ready
fi
git config --system --replace-all safe.directory /opt/esp/idf

# ---- who may start something here

install -d /opt/espcrypt/bin
# The runner finds this as `bash`. With -p, bash does nothing with BASH_ENV,
# which the workflow of a stranger could fill in to be ahead of the hook.
cat > /opt/espcrypt/bin/bash <<'EOF'
#!/bin/bash -p
[[ ${*: -1} != /opt/espcrypt/started.sh ]] || /opt/espcrypt/guard || exit 1
exec /bin/bash "$@"
EOF
cat > /opt/espcrypt/guard <<'EOF'
#!/bin/bash -p
PATH=/usr/bin:/bin
me=$(id -un)
if [[ $GITHUB_REPOSITORY == "espcrypt/$me" && $GITHUB_EVENT_NAME =~ ^(push|workflow_dispatch)$ && $GITHUB_REF == refs/heads/* ]]; then
  exit 0
fi
echo "Refused: $GITHUB_EVENT_NAME of $GITHUB_REPOSITORY, $GITHUB_REF"
# Only to fail is not enough: a step with `if: always()` would still run.
sleep 1
pkill -KILL -u "$me" -x Runner.Worker
exit 1
EOF
# Nothing of one job is left for the next one, except the tools in the home.
cat > /opt/espcrypt/clean.sh <<'EOF'
for d in "/home/$(/usr/bin/id -un)/runner/_work"/*/*; do
  [ -d "$d" ] || continue
  case $d in */_work/_*) ;; *) /usr/bin/find "$d" -mindepth 1 -delete ;; esac
done
EOF
cp /opt/espcrypt/clean.sh /opt/espcrypt/started.sh
chmod 755 /opt/espcrypt/bin/bash /opt/espcrypt/guard /opt/espcrypt/*.sh

# ---- the two runners

tar=/opt/espcrypt/runner-$RUNNER.tar.gz
if [ ! -e "$tar" ]; then
  curl -fsSL --retry 5 -o "$tar.new" "https://github.com/actions/runner/releases/download/v$RUNNER/actions-runner-linux-x64-$RUNNER.tar.gz"
  echo "$RUNNER_SHA256  $tar.new" | sha256sum -c --quiet
  mv "$tar.new" "$tar"
fi
for me in manager firmware; do
  id "$me" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$me"
  chmod 700 "/home/$me"
  if [ ! -d "/home/$me/runner" ]; then
    install -d -o "$me" -g "$me" "/home/$me/runner"
    runuser -u "$me" -- tar -xzf "$tar" -C "/home/$me/runner"
  fi
  [ -e "/home/$me/.cargo/bin/rustup" ] ||
    runuser -u "$me" -- env HOME="/home/$me" sh -c 'curl --proto =https -fsSL --retry 5 https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path'
done

# For both together. Two threads stay free for Windows.
cat > /etc/systemd/system/espcrypt.slice <<'EOF'
[Slice]
AllowedCPUs=0-13
MemoryMax=32G
EOF
cat > /etc/systemd/system/espcrypt@.service <<'EOF'
[Unit]
Description=GitHub runner of espcrypt/%i
Wants=network-online.target
After=network-online.target
ConditionPathExists=/home/%i/runner/.runner

[Service]
User=%i
Slice=espcrypt.slice
WorkingDirectory=/home/%i/runner
Environment=PATH=/opt/espcrypt/bin:/home/%i/.cargo/bin:/usr/local/bin:/usr/bin:/bin
Environment=IDF_PATH=/opt/esp/idf IDF_TOOLS_PATH=/opt/esp
Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/espcrypt/started.sh
Environment=ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/opt/espcrypt/clean.sh
ExecStart=/home/%i/runner/run.sh
Restart=always
RestartSec=10
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/%i
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
InaccessiblePaths=/mnt -/run/WSL
# The internet, but not the home network, not Windows and not what runs in other
# distributions: those share their network with this one, Tailscale as well.
# 10.255.255.254 is where WSL answers questions about names.
IPAddressDeny=127.0.0.0/8 ::1/128 10.0.0.0/8 100.64.0.0/10 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10 224.0.0.0/4 ff00::/8
IPAddressAllow=10.255.255.254

[Install]
WantedBy=multi-user.target
EOF
cat > /opt/espcrypt/register.sh <<'EOF'
#!/bin/bash
# register.sh: asks for the token of GitHub (Settings, Actions, Runners, New
# self-hosted runner) of both repositories. It is not shown and not kept.
set -euo pipefail
for me in manager firmware; do
  [ ! -e "/home/$me/runner/.runner" ] || { echo "$me: staat al klaar"; continue; }
  read -rsp "Plak de token (of de hele config.sh-regel) voor $me en druk op Enter: " token; echo
  token=${token##*--token }; token=${token//[[:space:]]/}
  (cd "/home/$me/runner" && ACTIONS_RUNNER_INPUT_TOKEN=$token runuser -u "$me" -- env HOME="/home/$me" ./config.sh \
    --unattended --replace --url "https://github.com/espcrypt/$me" --name pc --labels espcrypt-pc --no-default-labels)
  systemctl enable --now "espcrypt@$me"
done
EOF
chmod 700 /opt/espcrypt/register.sh
echo klaar

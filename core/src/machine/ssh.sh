fail() { echo "espcrypt-error: $1"; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }
PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin
[ "$(id -u)" = 0 ] || fail "this must run as root, so with sudo"
[ -n "$U" ] || U=${SUDO_USER:-}
[ "$U" != root ] || [ -n "$ASKED" ] || U=
[ -n "$U" ] || U=$(awk -F: '$3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ { print $1; exit }' /etc/passwd)
[ -n "$U" ] || fail "there is no normal user in this machine; fill in the user name"
id "$U" >/dev/null 2>&1 || fail "there is no user $U in this machine"
HOME_DIR=$(awk -F: -v u="$U" '$1 == u { print $6 }' /etc/passwd)
units() {
  for n in ssh sshd; do
    [ "$(systemctl show -p LoadState --value "$n.$1" 2>/dev/null)" = loaded ] && echo "$n.$1"
  done | head -n 1
}

if [ "$MODE" = off ]; then
  if has systemctl; then
    for n in $(units socket) $(units service); do systemctl disable --now "$n" >/dev/null 2>&1; done
  elif has rc-service; then
    rc-service sshd stop >/dev/null 2>&1; rc-update del sshd >/dev/null 2>&1
  fi
  echo "espcrypt-ok: $U"
  exit 0
fi

if ! has sshd; then
  if has apt-get; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y openssh-server >/dev/null 2>&1 || { apt-get update >/dev/null 2>&1; apt-get install -y openssh-server >/dev/null 2>&1; }
  elif has dnf; then dnf install -y openssh-server >/dev/null 2>&1
  elif has zypper; then zypper -n install openssh >/dev/null 2>&1
  elif has pacman; then pacman -Sy --noconfirm openssh >/dev/null 2>&1
  elif has apk; then apk add openssh >/dev/null 2>&1
  fi
  has sshd || fail "the SSH server could not be installed; does the machine have internet?"
fi

case "$MODE" in
  password)
    if [ -n "$PW" ]; then
      printf '%s:%s\n' "$U" "$(echo "$PW" | base64 -d)" | chpasswd >/dev/null 2>&1 || fail "the machine did not accept this password"
    elif [ -z "$(awk -F: -v u="$U" '$1 == u { print $2 }' /etc/shadow | tr -d '!*')" ]; then
      fail "$U has no password yet; choose one"
    fi ;;
  open)
    passwd -d "$U" >/dev/null 2>&1 || fail "the password of $U could not be removed" ;;
esac

KEYS=$HOME_DIR/.ssh/authorized_keys
if [ -f "$KEYS" ]; then
  grep -v ' espcrypt-machine$' "$KEYS" > "$KEYS.new"; cat "$KEYS.new" > "$KEYS"; rm -f "$KEYS.new"
fi
if [ "$MODE" = key ]; then
  mkdir -p "$HOME_DIR/.ssh"
  [ -z "$(tail -c 1 "$KEYS" 2>/dev/null)" ] || echo >> "$KEYS"
  echo "$KEY espcrypt-machine" >> "$KEYS"
  chmod 700 "$HOME_DIR/.ssh"; chmod 600 "$KEYS"
  chown "$U:$(id -g "$U")" "$HOME_DIR/.ssh" "$KEYS"
  has restorecon && restorecon -R "$HOME_DIR/.ssh" >/dev/null 2>&1
fi

MAIN=/etc/ssh/sshd_config
[ -f "$MAIN" ] || { [ -f /usr/etc/ssh/sshd_config ] && cp /usr/etc/ssh/sshd_config "$MAIN"; }
[ -f "$MAIN" ] || fail "the settings of the SSH server were not found"
settings() {
  case "$MODE" in
    key) printf 'PubkeyAuthentication yes\nPasswordAuthentication no\nChallengeResponseAuthentication no\nPermitEmptyPasswords no\n' ;;
    password) printf 'PubkeyAuthentication yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\n' ;;
    open) printf 'PubkeyAuthentication yes\nPasswordAuthentication yes\nMatch User %s Address 10.0.2.2\n  PermitEmptyPasswords yes\nMatch all\n' "$U" ;;
  esac
}
cp "$MAIN" "$MAIN.espcrypt-old"
sed -i '/^# espcrypt begin$/,/^# espcrypt end$/d' "$MAIN"
DROP=/etc/ssh/sshd_config.d/00-espcrypt.conf
rm -f "$DROP"
if grep -qi '^[[:space:]]*Include[[:space:]].*/etc/ssh/sshd_config\.d/' "$MAIN"; then
  mkdir -p /etc/ssh/sshd_config.d
  settings > "$DROP"; chmod 600 "$DROP"
else
  { echo '# espcrypt begin'; settings; echo '# espcrypt end'; cat "$MAIN"; } > "$MAIN.new" && cat "$MAIN.new" > "$MAIN"; rm -f "$MAIN.new"
fi
mkdir -p /run/sshd
ssh-keygen -A >/dev/null 2>&1
if ! WHY=$(sshd -t 2>&1); then
  rm -f "$DROP"; cat "$MAIN.espcrypt-old" > "$MAIN"
  fail "the SSH server refused its settings: $(echo "$WHY" | head -n 1)"
fi
rm -f "$MAIN.espcrypt-old"

if has systemctl; then
  s=$(units socket); n=$(units service)
  if [ "$s" = ssh.socket ] && systemctl is-enabled ssh.socket >/dev/null 2>&1; then
    systemctl start ssh.socket >/dev/null 2>&1; systemctl try-restart "$n" >/dev/null 2>&1
  else
    systemctl enable "$n" >/dev/null 2>&1; systemctl restart "$n" >/dev/null 2>&1 || fail "the SSH server did not start"
  fi
elif has rc-service; then
  rc-update add sshd default >/dev/null 2>&1; rc-service sshd restart >/dev/null 2>&1 || fail "the SSH server did not start"
else
  fail "espcrypt does not know how to start the SSH server of this system"
fi
has ufw && ufw status 2>/dev/null | grep -q 'Status: active' && ufw allow 22/tcp >/dev/null 2>&1
has firewall-cmd && firewall-cmd --state >/dev/null 2>&1 && { firewall-cmd --permanent --add-service=ssh; firewall-cmd --reload; } >/dev/null 2>&1
echo "espcrypt-ok: $U"

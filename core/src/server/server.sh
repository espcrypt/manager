#!/bin/sh
PATH=$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
umask 077
F=$(cd "$(dirname "$0")/.." && pwd) || exit 9
T=$F/.espcrypt
S=$T/$(basename "$0")
fail() { echo "error $*"; exit 1; }
good() { case "$1" in '' | *[!0-9a-f]*) fail "bad id" ;; esac; }
kind() { case "$1" in machines | containers | vaults) ;; *) fail "bad kind" ;; esac; }
now() { date +%s; }
boot() { cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown; }
line() { sed -n "$2p" "$1" 2>/dev/null; }
keysfile() {
  K=$HOME/.ssh/authorized_keys
  if [ -L "$K" ]; then K=$(readlink -f "$K"); fi
}
key_drop() {
  keysfile
  [ -f "$K" ] || return 0
  grep -q "espcrypt-session:$1" "$K" || return 0
  cp -p "$K" "$K.espcrypt" && { grep -v "espcrypt-session:$1" "$K" > "$K.espcrypt" || true; } && mv -f "$K.espcrypt" "$K"
}
key_add() {
  keysfile
  mkdir -p "$HOME/.ssh"
  [ -f "$K" ] || : > "$K"
  cp -p "$K" "$K.espcrypt" || return 1
  if [ -s "$K" ] && [ "$(tail -c 1 "$K" | od -An -tx1 | tr -d ' ')" != 0a ]; then echo >> "$K.espcrypt"; fi
  printf 'restrict,port-forwarding,command="sh %s session %s %s %s" %s espcrypt-session:%s:%s\n' "'$S'" "$1" "$2" "$3" "$4" "$2" "$3" >> "$K.espcrypt" || return 1
  mv -f "$K.espcrypt" "$K"
}
stop_one() {
  p=$(cat "$1" 2>/dev/null)
  case "$p" in '' | *[!0-9]*) rm -f "$1"; return 0 ;; esac
  if grep -q qemu-nbd "/proc/$p/comm" 2>/dev/null; then
    kill "$p" 2>/dev/null
    n=0
    while [ -d "/proc/$p" ] && [ $n -lt 120 ]; do
      # It mostly ends at once.
      if [ $n -lt 20 ]; then sleep 0.01; else sleep 0.1; fi
      n=$((n + 1))
      if [ $n -eq 100 ]; then kill -9 "$p" 2>/dev/null; fi
    done
    if grep -q qemu-nbd "/proc/$p/comm" 2>/dev/null; then return 1; fi
  fi
  rm -f "$1"
}
stop_all() {
  r=0
  for f in "$D"/*.pid; do
    [ -e "$f" ] || continue
    stop_one "$f" || r=1
  done
  s=$(cat "$D/sockets" 2>/dev/null)
  case "$s" in /tmp/espcrypt.*) rm -rf "$s"; rm -f "$D/sockets" ;; esac
  return $r
}
serve_one() {
  qemu-nbd --fork --persistent --shared=1 --cache=writeback --discard=unmap --format=raw --socket="$2" --export-name="$3" --pid-file="$D/$1.pid" "$D/$1.img" < /dev/null > "$D/$1.log" 2>&1
}
owner() {
  n=$(now)
  b=$(stat -c %Y "$D/beat" 2>/dev/null || echo 0)
  echo "lock $(line "$D/lock" 1) $(line "$D/lock" 2) $(line "$D/lock" 3) $((n - b))"
}
ver() {
  if [ ! -e "$1" ] && [ ! -L "$1" ]; then echo none; return; fi
  if [ -d "$1" ]; then echo "dir:$(stat -c %i "$1")"; return; fi
  echo "$(stat -c '%s:%Y:%i' "$1"):$(head -c 18 "$1" | od -An -v -tx1 | tr -d ' \n')"
}
place() {
  kind "$1"
  good "$2"
  D=$F/$1/$2
}
guard() {
  case "$1" in '' | / | "$F" | "$F/" | "$HOME" | "$HOME/" | "$T" | "$T"/ | "$F/machines" | "$F/containers" | "$F/vaults") fail "this folder is needed" ;; esac
}
locked() {
  exec 9> "$T/$1.flock" || fail "the server folder is not writable"
  w=0
  until flock -n 9; do
    w=$((w + 1))
    [ $w -lt 300 ] || fail "the server is busy"
    sleep 0.2
  done
}
mine() {
  if [ "$(line "$D/lock" 1)" != "$1" ]; then echo lost; owner; exit 4; fi
}
c=$1
[ $# -gt 0 ] && shift
if [ "$c" = session ]; then
  sk=$1 sm=$2 ss=$3
  set -f
  set -- $SSH_ORIGINAL_COMMAND
  c=$1
  case "$c" in
    serve | release) set -- "$sk" "$sm" "$ss" $2 $3 ;;
    beat) set -- "$sk" "$sm" "$ss" ;;
    config) set -- "$sk" "$sm" "$ss" ;;
    *) fail "not allowed" ;;
  esac
  set +f
fi
case "$c" in
  check)
    echo "qemu-nbd $(command -v qemu-nbd || echo missing)"
    echo "flock $(command -v flock || echo missing)"
    echo "boot $(boot)"
    echo "free $(df -Pk "$F" | awk 'NR==2 {print $4 * 1024, $2 * 1024}')"
    ;;
  acquire)
    place "$1" "$2"
    good "$3"
    [ -d "$D" ] || { echo gone; exit 5; }
    locked "$2"
    have=$(line "$D/lock" 1)
    if [ -n "$have" ] && [ "$have" != "$3" ]; then
      if [ "$6" != take ]; then echo busy; owner; exit 3; fi
      stop_all || fail "the old connection to this disk does not stop"
      key_old=$2
      (locked keys; key_drop "$key_old:") || exit 1
    fi
    printf '%s\n%s\n%s\n%s\n' "$3" "$4" "$(now)" "$(boot)" > "$D/lock.new" && mv -f "$D/lock.new" "$D/lock" || fail "the lock could not be written"
    : > "$D/beat"
    if [ "$5" != - ]; then
      k=$(printf %s "$5" | tr _ ' ')
      (locked keys; key_drop "$2:"; key_add "$1" "$2" "$3" "$k") || fail "the session key could not be added"
    fi
    echo ok
    ;;
  serve)
    place "$1" "$2"
    locked "$2"
    mine "$3"
    if [ "$(line "$D/lock" 4)" != "$(boot)" ] && [ "$4" = again ]; then echo restarted; exit 6; fi
    stop_all || fail "the old connection to this disk does not stop"
    : > "$D/beat"
    s=$(mktemp -d /tmp/espcrypt.XXXXXXXX) || fail "no temporary folder"
    echo "$s" > "$D/sockets"
    for i in "$D"/*.img; do
      [ -e "$i" ] || continue
      n=$(basename "$i" .img)
      if ! serve_one "$n" "$s/$n.sock" "$3" 9>&-; then
        m=$(tr '\n' ' ' < "$D/$n.log")
        stop_all
        fail "qemu-nbd: $m"
      fi
      echo "disk $n $s/$n.sock"
    done
    ;;
  beat)
    place "$1" "$2"
    mine "$3"
    : > "$D/beat"
    echo ok
    ;;
  release)
    place "$1" "$2"
    locked "$2"
    if [ "$(line "$D/lock" 1)" != "$3" ]; then echo lost; exit 0; fi
    stop_all || fail "the connection to this disk does not stop"
    sync "$D"/*.img 2>/dev/null || sync
    rm -f "$D/lock" "$D/beat"
    (locked keys; key_drop "$2:")
    echo ok
    ;;
  config)
    place "$1" "$2"
    locked "$2"
    if [ -e "$D/lock" ]; then mine "$3"; fi
    cat > "$D/config.new" && [ -s "$D/config.new" ] || fail "no settings received"
    sync "$D/config.new" 2>/dev/null
    mv -f "$D/config.new" "$D/config.enc"
    echo "ok $(ver "$D/config.enc")"
    ;;
  image)
    place "$1" "$2"
    case "$3" in disk | vars | disk2 | vars2) ;; *) fail "bad name" ;; esac
    case "$4" in '' | *[!0-9]*) fail "bad size" ;; esac
    mkdir -p "$D"
    rm -f "$D/$3.img"
    truncate -s "$4" "$D/$3.img" || fail "the disk could not be made"
    echo ok
    ;;
  prune)
    place "$1" "$2"
    locked "$2"
    mine "$3"
    [ -s "$D/disk2.img" ] && [ -s "$D/vars2.img" ] && [ -s "$D/disk.img" ] || fail "there is one disk only"
    case "$4" in
      old) rm -f "$D/disk.img" "$D/vars.img" "$D/disk.log" "$D/vars.log" || fail "it could not be deleted" ;;
      new) rm -f "$D/disk2.img" "$D/vars2.img" "$D/disk2.log" "$D/vars2.log" || fail "it could not be deleted" ;;
      *) fail "bad name" ;;
    esac
    echo ok
    ;;
  swap)
    place "$1" "$2"
    locked "$2"
    mine "$3"
    case "$4" in "$T"/tmp/*) ;; *) fail "bad file" ;; esac
    case "${5:-disk}" in disk | disk2 | vars2) ;; *) fail "bad name" ;; esac
    mv -f -- "$4" "$D/${5:-disk}.img" || fail "the file could not be saved"
    echo ok
    ;;
  drop)
    place "$1" "$2"
    locked "$2"
    if [ -e "$D/lock" ] && [ "$(line "$D/lock" 1)" != "$3" ]; then echo busy; owner; exit 3; fi
    [ -d "$D" ] && { stop_all; rm -rf "$D"; }
    (locked keys; key_drop "$2:")
    rm -f "$T/$2.flock"
    echo ok
    ;;
  list)
    kind "$1"
    for D in "$F/$1"/*/; do
      [ -d "$D" ] || continue
      D=${D%/}
      n=$(basename "$D")
      case "$n" in *[!0-9a-f]*) continue ;; esac
      u=0
      if [ "$1" != vaults ]; then u=$(du -sk "$D" | awk '{print $1 * 1024}'); fi
      echo "item $n $(ver "$D/config.enc") $u"
      if [ -s "$D/lock" ]; then owner; fi
      for i in "$D"/*.img; do
        [ ! -e "$i" ] || echo "image $(basename "$i" .img) $(stat -c '%s %Y' "$i")"
      done
      [ ! -s "$D/mirror.enc" ] || echo mirror
    done
    ;;
  sums)
    # The checksum of every block: file, first block, number of blocks, size of one.
    case "$2$3$4" in '' | *[!0-9]*) fail "bad number" ;; esac
    SHELL=/bin/sh
    export SHELL
    dd if="$1" bs="$4" skip="$2" count="$3" 2>/dev/null | split -b "$4" --filter=sha256sum - || fail "no checksums"
    ;;
  tree)
    cd "$1" || fail "this is no longer on the server"
    # What goes away meanwhile is not in it.
    find . -mindepth 1 -exec stat -c '%F|%s|%Y|%n' {} + 2>/dev/null
    echo end
    ;;
  ver)
    ver "$1"
    ;;
  commit)
    guard "$2"
    locked commit
    v=$(ver "$2")
    if [ "$3" != any ] && [ "$v" != "$3" ]; then echo "conflict $v"; exit 3; fi
    [ -d "$2" ] && { echo "conflict $v"; exit 3; }
    mv -f -- "$1" "$2" || fail "the file could not be saved"
    echo "ok $(ver "$2")"
    ;;
  copy)
    guard "$2"
    [ -e "$2" ] && { echo "conflict $(ver "$2")"; exit 3; }
    cp -Rp --reflink=auto -- "$1" "$2" 2>/dev/null || { rm -rf -- "$2"; cp -Rp -- "$1" "$2"; } || fail "the copy failed"
    echo ok
    ;;
  rm)
    guard "$1"
    rm -rf -- "$1" || fail "it could not be deleted"
    echo ok
    ;;
  tidy)
    find "$T/tmp" -mindepth 1 -maxdepth 1 -mmin +2880 -exec rm -rf {} + 2>/dev/null
    echo ok
    ;;
  *)
    fail "unknown command"
    ;;
esac

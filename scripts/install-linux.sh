#!/usr/bin/env bash
# The espcrypt command for Linux (x64, arm64 or armv7).
#
#   curl -fsSL https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-linux.sh | bash
#
# ESPCRYPT_VERSION=0.0.40 installs that version; ESPCRYPT_BIN_DIR picks where
# it goes (default /usr/local/bin); ESPCRYPT_NO_DEPS=1 skips "espcrypt setup".
set -euo pipefail

REPO="espcrypt/manager"
BIN_DIR="${ESPCRYPT_BIN_DIR:-/usr/local/bin}"

bold=$'\033[1m'; dim=$'\033[2m'; green=$'\033[32m'; red=$'\033[31m'; reset=$'\033[0m'
say()  { printf '%s==>%s %s\n' "$bold" "$reset" "$*"; }
ok()   { printf '%s✓%s %s\n' "$green" "$reset" "$*"; }
die()  { printf '%s✗ %s%s\n' "$red" "$*" "$reset" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this installer is for Linux (use install-macos.sh on macOS)"
case "$(uname -m)" in
  x86_64|amd64) arch=x64 ;;
  aarch64|arm64) arch=arm64 ;;
  armv7l|armv7*|armhf) arch=armv7 ;;
  *) die "unsupported CPU $(uname -m) (x64, arm64 and armv7 are supported)" ;;
esac

sudo=""
[ "$(id -u)" -eq 0 ] || sudo="sudo"

if ! { ldconfig -p 2>/dev/null || /sbin/ldconfig -p 2>/dev/null || true; } | grep libpcsclite.so.1 >/dev/null; then
  say "Installing the PC/SC library"
  if command -v apt-get >/dev/null 2>&1; then
    $sudo apt-get update -qq && $sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libpcsclite1 curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    $sudo dnf install -y -q pcsc-lite-libs curl
  elif command -v pacman >/dev/null 2>&1; then
    $sudo pacman -Sy --needed --noconfirm pcsclite curl
  elif command -v zypper >/dev/null 2>&1; then
    $sudo zypper --non-interactive install libpcsclite1 curl
  elif command -v apk >/dev/null 2>&1; then
    $sudo apk add pcsc-lite-libs curl
  else
    die "unknown package manager: install the PC/SC library (libpcsclite) yourself"
  fi
fi

if [ -n "${ESPCRYPT_VERSION:-}" ]; then
  base="https://github.com/$REPO/releases/download/v${ESPCRYPT_VERSION#v}"
else
  base="https://github.com/$REPO/releases/latest/download"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
say "Downloading espcrypt ($arch)"
curl -fL --progress-bar -o "$tmp/cli.tar.gz" "$base/espcrypt-linux-$arch.tar.gz" || die "could not download espcrypt-linux-$arch.tar.gz"
tar -xzf "$tmp/cli.tar.gz" -C "$tmp"

if mkdir -p "$BIN_DIR" 2>/dev/null && [ -w "$BIN_DIR" ]; then
  rm -f "$BIN_DIR/espcrypt"
  install -m 755 "$tmp/espcrypt" "$BIN_DIR/espcrypt"
else
  $sudo mkdir -p "$BIN_DIR"
  $sudo rm -f "$BIN_DIR/espcrypt"
  $sudo install -m 755 "$tmp/espcrypt" "$BIN_DIR/espcrypt"
fi
ok "espcrypt installed in $BIN_DIR"
"$BIN_DIR/espcrypt" filetypes on >/dev/null 2>&1 || true

if [ "${ESPCRYPT_NO_DEPS:-0}" != "1" ]; then
  say "Setting up the smart card service, serial access and VeraCrypt"
  if (exec </dev/tty) 2>/dev/null; then
    "$BIN_DIR/espcrypt" setup </dev/tty || printf '%sSetup did not finish; run "espcrypt setup" later.%s\n' "$dim" "$reset"
  else
    "$BIN_DIR/espcrypt" setup || printf '%sSetup did not finish; run "espcrypt setup" later.%s\n' "$dim" "$reset"
  fi
fi

case ":$PATH:" in *":$BIN_DIR:"*) ;; *) printf '%sAdd %s to your PATH to use espcrypt.%s\n' "$dim" "$BIN_DIR" "$reset" ;; esac
printf '\n%sDone.%s Run %sespcrypt%s to get started.\n' "$bold" "$reset" "$bold" "$reset"

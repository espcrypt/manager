#!/usr/bin/env bash
# espcrypt for macOS: the app (Apple Silicon or Intel, whichever this Mac is)
# and the espcrypt command.
#
#   curl -fsSL https://raw.githubusercontent.com/espcrypt/manager/main/scripts/install-macos.sh | bash
#
# ESPCRYPT_VERSION=0.0.40 installs that version; ESPCRYPT_CLI_ONLY=1 skips the
# app; ESPCRYPT_BIN_DIR picks where the command goes (default /usr/local/bin).
set -euo pipefail

REPO="espcrypt/manager"
BIN_DIR="${ESPCRYPT_BIN_DIR:-/usr/local/bin}"

bold=$'\033[1m'; dim=$'\033[2m'; green=$'\033[32m'; red=$'\033[31m'; reset=$'\033[0m'
say()  { printf '%s==>%s %s\n' "$bold" "$reset" "$*"; }
ok()   { printf '%s✓%s %s\n' "$green" "$reset" "$*"; }
die()  { printf '%s✗ %s%s\n' "$red" "$*" "$reset" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "this installer is for macOS (use install-linux.sh on Linux)"

if [ -n "${ESPCRYPT_VERSION:-}" ]; then
  base="https://github.com/$REPO/releases/download/v${ESPCRYPT_VERSION#v}"
else
  base="https://github.com/$REPO/releases/latest/download"
fi

# A shell under Rosetta says x86_64 on Apple Silicon too; the hardware flag does not.
if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
  app_zip="espcrypt-mac-apple-silicon.zip"; kind="Apple Silicon"
else
  app_zip="espcrypt-mac-intel.zip"; kind="Intel"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
download() { curl -fL --progress-bar -o "$2" "$base/$1" || die "could not download $1"; }

say "Downloading the espcrypt command"
download espcrypt-macos.tar.gz "$tmp/cli.tar.gz"
tar -xzf "$tmp/cli.tar.gz" -C "$tmp"
xattr -c "$tmp/espcrypt" 2>/dev/null || true
chmod 755 "$tmp/espcrypt"

sudo=""
if ! mkdir -p "$BIN_DIR" 2>/dev/null || [ ! -w "$BIN_DIR" ]; then
  say "Installing to $BIN_DIR needs your password"
  sudo="sudo"
  $sudo mkdir -p "$BIN_DIR"
fi
$sudo rm -f "$BIN_DIR/espcrypt"
$sudo install -m 755 "$tmp/espcrypt" "$BIN_DIR/espcrypt"
ok "espcrypt installed in $BIN_DIR"

if [ "${ESPCRYPT_CLI_ONLY:-0}" != "1" ]; then
  say "Downloading the espcrypt app ($kind)"
  # Up to version 0.0.102 the file had another name.
  curl -fL --progress-bar -o "$tmp/app.zip" "$base/$app_zip" 2>/dev/null \
    || download "${app_zip/#espcrypt/ESP-Crypt}" "$tmp/app.zip"
  ditto -x -k "$tmp/app.zip" "$tmp/app"
  app="$(find "$tmp/app" -maxdepth 1 -name '*.app' | head -1)"
  [ -n "$app" ] || die "the app archive is empty"
  pkill -f "/espcrypt.app/Contents/MacOS/" 2>/dev/null || true
  pkill -f "/ESP Crypt.app/Contents/MacOS/" 2>/dev/null || true
  dest="/Applications"
  if [ ! -w "$dest" ]; then dest="$HOME/Applications"; mkdir -p "$dest"; fi
  rm -rf "$dest/ESP Crypt.app" "$dest/espcrypt.app"
  ditto "$app" "$dest/espcrypt.app"
  xattr -dr com.apple.quarantine "$dest/espcrypt.app" 2>/dev/null || true
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$dest/espcrypt.app" >/dev/null 2>&1 || true
  ok "espcrypt.app installed in $dest"
  open "$dest/espcrypt.app" 2>/dev/null || true
fi

case ":$PATH:" in *":$BIN_DIR:"*) ;; *) printf '%sAdd %s to your PATH to use espcrypt.%s\n' "$dim" "$BIN_DIR" "$reset" ;; esac
printf '\n%sDone.%s Open espcrypt from Applications, or run %sespcrypt%s.\n' "$bold" "$reset" "$bold" "$reset"

#!/bin/sh
# sign-macos.sh <app> <identity> [options of codesign]
# From the inside out. Not with --deep: that takes the rights of the part for
# Safari away, and without its sandbox Safari does not load it.
set -e
app=$1
identity=$2
shift 2
root=$(cd "$(dirname "$0")/.." && pwd)
part="$app/Contents/PlugIns/espcrypt-safari.appex"
codesign --force "$@" --sign "$identity" "$app/Contents/MacOS/espcrypt"
[ -d "$part" ] && codesign --force "$@" --entitlements "$root/native/safari/entitlements.plist" --sign "$identity" "$part"
codesign --force "$@" --sign "$identity" "$app"
codesign --verify --strict "$app"

#!/bin/sh
# safari-test.sh <app>: looks whether Safari can take the extension in the app,
# and whether it can ask the app something.
set -ex
app=$(cd "$1" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
part="$app/Contents/PlugIns/espcrypt-safari.appex"
work=$(mktemp -d)
codesign --verify --strict --deep "$app"
codesign -d --entitlements - --xml "$part" 2>/dev/null | plutil -convert json -o - - | grep -q app-sandbox
lipo -info "$part/Contents/MacOS/espcrypt-safari"
plutil -lint "$part/Contents/Info.plist"
grep -q '"scripts"' "$part/Contents/Resources/manifest.json"

swiftc -parse-as-library -o "$work/check" "$root/native/safari/Bridge.swift" "$root/native/safari/check.swift"
"$work/check" "$part/Contents/Resources"

# The system knows it as an extension of Safari.
pluginkit -a "$part"
i=0
until pluginkit -m -p com.apple.Safari.web-extension | grep com.wails.esp-crypt.safari; do
  i=$((i + 1))
  [ $i -lt 20 ] || { echo "macOS does not take it as an extension of Safari"; exit 1; }
  sleep 1
done
pluginkit -r "$part"
rm -rf "$work"

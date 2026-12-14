#!/bin/sh
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
swiftc -O -target arm64-apple-macos11.0 -o "$work/arm64" "$root/native/touchid.swift"
swiftc -O -target x86_64-apple-macos13.0 -o "$work/x86_64" "$root/native/touchid.swift"
for app in "$root/build/bin/"*.app; do
  lipo -create -output "$app/Contents/MacOS/espcrypt" "$work/arm64" "$work/x86_64"
  codesign --force --sign - "$app/Contents/MacOS/espcrypt"
done
rm -rf "$work"

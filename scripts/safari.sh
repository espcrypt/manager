#!/bin/sh
# Puts the extension for Safari in the app: Safari only takes one that is inside
# an app. Needs the tools of Xcode; the build of the app calls it.
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
for arch in arm64 x86_64; do
  xcrun swiftc -O -parse-as-library -application-extension -module-name EspcryptExtension -target $arch-apple-macos13.0 \
    -framework SafariServices -framework AppKit -Xlinker -e -Xlinker _NSExtensionMain \
    -o "$work/$arch" "$root/native/safari/Bridge.swift" "$root/native/safari/Handler.swift"
done
for app in "$root/build/bin/"*.app; do
  version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$app/Contents/Info.plist")
  part="$app/Contents/PlugIns/espcrypt-safari.appex"
  rm -rf "$part"
  mkdir -p "$part/Contents/MacOS"
  lipo -create -output "$part/Contents/MacOS/espcrypt-safari" "$work/arm64" "$work/x86_64"
  cp "$root/native/safari/Info.plist" "$part/Contents/Info.plist"
  /usr/libexec/PlistBuddy -c "Set CFBundleShortVersionString $version" -c "Set CFBundleVersion $version" "$part/Contents/Info.plist"
  (cd "$root" && go run ./scripts/extension safari "$part/Contents/Resources" "$version")
  sh "$root/scripts/sign-macos.sh" "$app" -
done
rm -rf "$work"

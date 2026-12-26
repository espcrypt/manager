#!/bin/sh
# build-macos.sh <version>: makes out/espcrypt.app and out/espcrypt, the command.
# Both run on Apple Silicon and on Intel. With --compiled after the version it
# takes the programs that compile-macos.sh made before.
#
# Needs Xcode, and Rust with the targets aarch64-apple-darwin and
# x86_64-apple-darwin.
set -e
cd "$(dirname "$0")/.."
version=$1
export ESPCRYPT_VERSION="$version" MACOSX_DEPLOYMENT_TARGET=11.0
app=out/espcrypt.app
work=$(mktemp -d)
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

[ "$2" = --compiled ] || sh scripts/compile-macos.sh "$version" aarch64-apple-darwin x86_64-apple-darwin
both() { # <program> <where>
  lipo -create -output "$2" "target/aarch64-apple-darwin/release/$1" "target/x86_64-apple-darwin/release/$1"
}
both espcrypt out/espcrypt
both espcrypt-app "$app/Contents/MacOS/espcrypt-app"

cp build/darwin/Info.plist "$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set CFBundleShortVersionString $version" -c "Set CFBundleVersion $version" "$app/Contents/Info.plist"

icon() { # <picture> <name>
  mkdir "$work/$2.iconset"
  for size in 16 32 128 256 512; do
    sips -z $size $size "$1" --out "$work/$2.iconset/icon_${size}x$size.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$1" --out "$work/$2.iconset/icon_${size}x$size@2x.png" >/dev/null
  done
  iconutil -c icns -o "$app/Contents/Resources/$2.icns" "$work/$2.iconset"
}
icon build/appicon.png iconfile
for name in vaulticon vmicon fileicon; do icon build/$name.png $name; done

# The question for Touch ID.
swiftc -O -target arm64-apple-macos11.0 -o "$work/arm64" native/touchid.swift
swiftc -O -target x86_64-apple-macos13.0 -o "$work/x86_64" native/touchid.swift
lipo -create -output "$app/Contents/MacOS/espcrypt" "$work/arm64" "$work/x86_64"

# The extension for Safari, which only takes one that is inside an app.
part="$app/Contents/PlugIns/espcrypt-safari.appex"
mkdir -p "$part/Contents/MacOS"
for arch in arm64 x86_64; do
  xcrun swiftc -O -parse-as-library -application-extension -module-name EspcryptExtension -target $arch-apple-macos13.0 \
    -framework SafariServices -framework AppKit -Xlinker -e -Xlinker _NSExtensionMain \
    -o "$work/safari-$arch" native/safari/Bridge.swift native/safari/Handler.swift
done
lipo -create -output "$part/Contents/MacOS/espcrypt-safari" "$work/safari-arm64" "$work/safari-x86_64"
cp native/safari/Info.plist "$part/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set CFBundleShortVersionString $version" -c "Set CFBundleVersion $version" "$part/Contents/Info.plist"
out/espcrypt extension safari "$part/Contents/Resources"

codesign --force --sign - out/espcrypt
sh scripts/sign-macos.sh "$app" -
rm -rf "$work"

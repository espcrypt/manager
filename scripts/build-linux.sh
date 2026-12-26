#!/usr/bin/env bash
# build-linux.sh <version>: makes the command for Linux in out/, for x64, arm64
# and armv7. The programs need nothing of the system, so they run everywhere.
#
# Needs Rust with these three targets, and cargo-zigbuild with zig.
set -euo pipefail
cd "$(dirname "$0")/.."
export ESPCRYPT_VERSION=$1
mkdir -p out
for t in x86_64-unknown-linux-musl:x64 aarch64-unknown-linux-musl:arm64 armv7-unknown-linux-musleabihf:armv7; do
  target=${t%%:*}
  cargo zigbuild --release --locked --target "$target" -p espcrypt
  tar -czf "out/espcrypt-cli-$1-linux-${t##*:}.tar.gz" -C "target/$target/release" espcrypt
done

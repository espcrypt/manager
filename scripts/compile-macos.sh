#!/bin/sh
# compile-macos.sh <version> <target>...: only the programs, for Apple Silicon
# (aarch64-apple-darwin), for Intel (x86_64-apple-darwin) or for both.
# GitHub does each on a computer of its own; build-macos.sh makes one of them.
set -e
cd "$(dirname "$0")/.."
export ESPCRYPT_VERSION="$1" MACOSX_DEPLOYMENT_TARGET=11.0
shift
for target; do
  cargo build --release --locked --target "$target" -p espcrypt -p espcrypt-app
done

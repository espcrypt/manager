#!/bin/sh
# compile-macos.sh <version> <target>...: only the programs, for Apple Silicon
# (aarch64-apple-darwin), for Intel (x86_64-apple-darwin) or for both.
# GitHub does each on a computer of its own; build-macos.sh makes one of them.
set -e
cd "$(dirname "$0")/.."
export ESPCRYPT_VERSION="$1" MACOSX_DEPLOYMENT_TARGET=11.0
shift
# An error names the file it was in. Without the folder of the packages in front
# of every name the programs are smaller, and say nothing about this computer.
packages=${CARGO_HOME:-$HOME/.cargo}/registry/src/index.crates.io-1949cf8c6b5b557f/
for target; do
  cargo build --release --locked --target "$target" -p espcrypt -p espcrypt-app \
    --config "target.$target.rustflags=['--remap-path-prefix', '$packages=']"
done

#!/usr/bin/env bash
# build-extension.sh: makes the program of the browser extension, from webext, in
# extension/pkg. The app and the command take the whole folder extension along,
# so this goes first.
#
# Needs Rust with the target wasm32-unknown-unknown.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf extension/pkg
cargo run --release --locked --manifest-path browser/pack/Cargo.toml -- webext extension/pkg

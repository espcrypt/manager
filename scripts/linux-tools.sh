#!/usr/bin/env bash
# What build-linux.sh needs, on a runner of GitHub.
set -euo pipefail
rustup toolchain install stable --profile minimal --no-self-update \
  --target x86_64-unknown-linux-musl,aarch64-unknown-linux-musl,armv7-unknown-linux-musleabihf
rustup default stable
python3 -m venv "$RUNNER_TEMP/zig"
"$RUNNER_TEMP/zig/bin/pip" install --quiet cargo-zigbuild==0.25.1 ziglang==0.17.1
echo "$RUNNER_TEMP/zig/bin" >> "$GITHUB_PATH"

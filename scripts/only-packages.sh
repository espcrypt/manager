#!/bin/sh
# only-packages.sh <target>...: takes what is of espcrypt itself out of target/.
# What is left are the packages of others, which GitHub keeps for the next time.
set -e
cd "$(dirname "$0")/.."
for target; do
  cargo clean --workspace --release --target "$target"
done

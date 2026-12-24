#!/bin/sh
# What goes in the app for macOS after Wails built it.
set -e
here=$(cd "$(dirname "$0")" && pwd)
sh "$here/touchid.sh"
sh "$here/safari.sh"

#!/bin/sh
# Made by espcrypt filetypes on
set -- ESPCRYPT encrypt --pause "$@"
for t in xdg-terminal-exec x-terminal-emulator gnome-terminal konsole xfce4-terminal kitty foot alacritty xterm; do
  command -v "$t" >/dev/null 2>&1 || continue
  case "$t" in
    gnome-terminal) exec "$t" -- "$@" ;;
    xdg-terminal-exec|kitty|foot) exec "$t" "$@" ;;
    xfce4-terminal) exec "$t" -x "$@" ;;
    *) exec "$t" -e "$@" ;;
  esac
done

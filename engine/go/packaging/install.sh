#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
if [ "$#" -gt 1 ]; then
  printf '%s\n' "Usage: ./install.sh [absolute-prefix]" >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  PREFIX="$1"
else
  PREFIX="$HOME/.local"
fi

case "$PREFIX" in
  /*) ;;
  *) printf '%s\n' "Install prefix must be an absolute path: $PREFIX" >&2; exit 2 ;;
esac

SOURCE="$SCRIPT_DIR/spectrascan-engine"
DESTINATION="$PREFIX/bin/spectrascan-engine"
if [ ! -f "$SOURCE" ]; then
  printf '%s\n' "Package executable not found: $SOURCE" >&2
  exit 1
fi

mkdir -p "$PREFIX/bin"
cp "$SOURCE" "$DESTINATION"
chmod 0755 "$DESTINATION"
printf 'Installed SpectraScan Go Engine to %s\n' "$DESTINATION"
printf '%s\n' "Ensure $PREFIX/bin is on PATH before invoking spectrascan-engine."

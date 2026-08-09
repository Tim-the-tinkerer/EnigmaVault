#!/bin/bash
# Convenience wrapper — build the macOS DMG installer from the repo root.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
# Use bash so a missing execute bit on macos/make-installer.sh is not fatal.
exec bash "$ROOT/macos/make-installer.sh" "$@"

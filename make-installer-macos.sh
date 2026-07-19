#!/bin/bash
# Convenience wrapper — build the macOS DMG installer from the repo root.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/macos/make-installer.sh" "$@"
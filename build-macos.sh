#!/bin/bash
# Convenience wrapper — run the macOS build from the repo root.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
# Use bash so a missing execute bit on macos/build.sh is not fatal.
exec bash "$ROOT/macos/build.sh" "$@"

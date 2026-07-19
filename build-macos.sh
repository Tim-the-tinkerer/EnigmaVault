#!/bin/bash
# Convenience wrapper — run the macOS build from the repo root.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
exec "$ROOT/macos/build.sh" "$@"
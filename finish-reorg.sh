#!/bin/bash
# Restore deleted files from git, finish macos/ layout, and verify the build.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

chmod +x reorganize-repo.sh build-macos.sh make-installer-macos.sh macos/build.sh macos/make-installer.sh

echo "=== Step 1: restore tracked sources from git ==="
if [[ -d .git ]] && command -v git >/dev/null; then
    git checkout HEAD -- \
        Sources Resources vendor \
        test_codec.swift scan_archive.swift recover_archive.swift \
        installer build.sh make-installer.sh
fi

echo "=== Step 2: reorganize into macos/ ==="
./reorganize-repo.sh

echo "=== Step 3: build + test ==="
./build-macos.sh

echo "=== Done ==="
ls -la macos/EnigmaVault.app
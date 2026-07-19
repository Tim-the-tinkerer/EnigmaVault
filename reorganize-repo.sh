#!/bin/bash
# Repo layout: macOS under macos/, Windows under windows/, docs at root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

mkdir -p macos

# Restore any tracked files deleted during a partial move.
if [[ -d .git ]] && command -v git >/dev/null; then
    echo "Restoring tracked files from git (if missing)..."
    git checkout HEAD -- \
        Sources Resources vendor \
        test_codec.swift scan_archive.swift recover_archive.swift \
        installer build.sh make-installer.sh 2>/dev/null || true
fi

merge_into_macos() {
    local item="$1"
    if [[ ! -e "$ROOT/$item" ]]; then
        return 0
    fi
    if [[ -e "$ROOT/macos/$item" ]]; then
        echo "Merging $item -> macos/$item"
        mkdir -p "$ROOT/macos/$item"
        cp -R "$ROOT/$item"/. "$ROOT/macos/$item"/
        rm -rf "$ROOT/$item"
    else
        echo "Moving $item -> macos/"
        mv "$ROOT/$item" "$ROOT/macos/"
    fi
}

MOVE=(
    Sources
    Resources
    vendor
    build.sh
    make-installer.sh
    test_codec.swift
    scan_archive.swift
    recover_archive.swift
    installer
    EnigmaVault.app
    build
)

moved=0
for item in "${MOVE[@]}"; do
    if [[ ! -e "$ROOT/$item" && ! -e "$ROOT/macos/$item" ]]; then
        continue
    fi
    if [[ -e "$ROOT/$item" ]]; then
        merge_into_macos "$item"
        moved=$((moved + 1))
    elif [[ -e "$ROOT/macos/$item" ]]; then
        echo "Already in macos/: $item"
    fi
done

chmod +x "$ROOT/build-macos.sh" "$ROOT/make-installer-macos.sh" 2>/dev/null || true
chmod +x "$ROOT/macos/build.sh" "$ROOT/macos/make-installer.sh" 2>/dev/null || true

# Sanity check: required macOS sources present
required=(
    macos/Sources/EnigmaStreamCodec.swift
    macos/Sources/EnigmaStreamContainerCodec.swift
    macos/Sources/EnigmaSecureStreamContainerCodec.swift
    macos/test_codec.swift
    macos/vendor/lzma/c/LzmaEnc.c
)
missing=0
for f in "${required[@]}"; do
    if [[ ! -f "$ROOT/$f" ]]; then
        echo "MISSING: $f" >&2
        missing=$((missing + 1))
    fi
done
if [[ $missing -gt 0 ]]; then
    echo "Reorganization incomplete — $missing required file(s) still missing." >&2
    echo "Try: git checkout HEAD -- Sources Resources vendor" >&2
    exit 1
fi

if [[ $moved -eq 0 ]]; then
    echo "Nothing to move (already reorganized)."
else
    echo "Processed $moved item(s)."
fi

echo "Reorganization complete."
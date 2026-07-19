#!/bin/bash
# Build EnigmaVault macOS drag-to-Applications DMG installer.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="EnigmaVault"
APP_BUNDLE="$ROOT/$APP_NAME.app"
INSTALLER_DIR="$ROOT/installer"
OUTPUT_DIR="$INSTALLER_DIR/output"
APP_INFO="$ROOT/Sources/AppInfo.swift"
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: ./make-installer.sh [--skip-build]

  --skip-build   Package the existing EnigmaVault.app without running build.sh

Output: installer/output/EnigmaVault-<version>-mac.dmg
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ ! -f "$APP_INFO" ]]; then
    echo "AppInfo.swift not found: $APP_INFO" >&2
    exit 1
fi

VERSION="$(grep 'static let version' "$APP_INFO" | sed -E 's/.*"([^"]+)".*/\1/')"
OUTPUT_DMG="$OUTPUT_DIR/${APP_NAME}-${VERSION}-mac.dmg"
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/enigmavault-dmg.XXXXXX")"
cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    echo "Building $APP_NAME..."
    "$ROOT/build.sh"
elif [[ ! -d "$APP_BUNDLE" ]]; then
    echo "EnigmaVault.app not found. Run ./build.sh first or omit --skip-build." >&2
    exit 1
fi

if [[ ! -d "$APP_BUNDLE" ]]; then
    echo "App bundle missing after build: $APP_BUNDLE" >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
rm -f "$OUTPUT_DMG"

echo "Staging installer contents..."
ditto "$APP_BUNDLE" "$STAGING/$APP_NAME.app"
ln -s /Applications "$STAGING/Applications"

echo "Creating disk image..."
hdiutil create \
    -volname "$APP_NAME $VERSION" \
    -srcfolder "$STAGING" \
    -ov \
    -format UDZO \
    "$OUTPUT_DMG" >/dev/null

echo "Done: $OUTPUT_DMG"
ls -lh "$OUTPUT_DMG"
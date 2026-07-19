#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="EnigmaVault"
BUILD_DIR="$ROOT/build"
APP_BUNDLE="$ROOT/$APP_NAME.app"
LZMA_DIR="$ROOT/vendor/lzma/c"

# --- toolchain / tree checks (clear errors instead of opaque swiftc failures) ---
if ! command -v swiftc >/dev/null 2>&1; then
  echo "error: swiftc not found." >&2
  echo "Install Xcode Command Line Tools, then retry:" >&2
  echo "  xcode-select --install" >&2
  exit 1
fi

if ! xcode-select -p >/dev/null 2>&1; then
  echo "error: no developer tools path (xcode-select)." >&2
  echo "  sudo xcode-select --switch /Library/Developer/CommandLineTools" >&2
  echo "  # or: sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer" >&2
  exit 1
fi

if [[ ! -d "$ROOT/Sources" ]]; then
  echo "error: Sources/ missing under $ROOT" >&2
  echo "Run this script from the repo's macos/ folder (or use ./build-macos.sh from the repo root)." >&2
  exit 1
fi

if [[ ! -f "$LZMA_DIR/LzmaLib.c" || ! -f "$LZMA_DIR/enigma_lzma_bridge.c" ]]; then
  echo "error: vendored LZMA sources missing under $LZMA_DIR" >&2
  echo "The tree looks incomplete (common after a partial unzip). Re-extract the full project." >&2
  exit 1
fi

shopt -s nullglob
SWIFT_SOURCES=("$ROOT"/Sources/*.swift)
shopt -u nullglob
if [[ ${#SWIFT_SOURCES[@]} -eq 0 ]]; then
  echo "error: no .swift files in Sources/" >&2
  exit 1
fi

LZMA_SOURCES=(
  "$LZMA_DIR/Alloc.c"
  "$LZMA_DIR/CpuArch.c"
  "$LZMA_DIR/LzFind.c"
  "$LZMA_DIR/LzFindMt.c"
  "$LZMA_DIR/LzFindOpt.c"
  "$LZMA_DIR/LzmaDec.c"
  "$LZMA_DIR/LzmaEnc.c"
  "$LZMA_DIR/LzmaLib.c"
  "$LZMA_DIR/Threads.c"
  "$LZMA_DIR/enigma_lzma_bridge.c"
)

mkdir -p "$BUILD_DIR"

# --- Argon2id backend (secure mode, 2.6.0) ---
CARGON2_DIR="$ROOT/Sources/CArgon2"
CARGON2_INC="$CARGON2_DIR/include"
CARGON2_OBJ="$BUILD_DIR/argon2.o"
if [[ ! -f "$CARGON2_DIR/argon2.c" ]]; then
  echo "error: Argon2 backend missing under $CARGON2_DIR" >&2
  echo "The tree looks incomplete (common after a partial unzip). Re-extract the full project." >&2
  exit 1
fi
echo "Compiling Argon2id backend..."
clang -O2 -fno-strict-aliasing -c "$CARGON2_DIR/argon2.c" -I "$CARGON2_INC" -o "$CARGON2_OBJ"

echo "Compiling $APP_NAME..."
echo "  swiftc: $(command -v swiftc)"
echo "  sources: ${#SWIFT_SOURCES[@]} Swift files"
swiftc -O \
  -lz -lpthread \
  -I "$LZMA_DIR" \
  -I "$CARGON2_INC" \
  -import-objc-header "$ROOT/Sources/EnigmaLzma-Bridging-Header.h" \
  "${LZMA_SOURCES[@]}" \
  "$CARGON2_OBJ" \
  -framework AppKit \
  -framework Foundation \
  -framework UniformTypeIdentifiers \
  "${SWIFT_SOURCES[@]}" \
  -o "$BUILD_DIR/$APP_NAME"

echo "Building app bundle..."
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS"
mkdir -p "$APP_BUNDLE/Contents/Resources"

cp "$BUILD_DIR/$APP_NAME" "$APP_BUNDLE/Contents/MacOS/$APP_NAME"

VERSION="$(grep 'static let version' "$ROOT/Sources/AppInfo.swift" | sed -E 's/.*"([^"]+)".*/\1/')"
BUILD_NUM="$(grep 'static let build' "$ROOT/Sources/AppInfo.swift" | sed -E 's/.*"([^"]+)".*/\1/')"
PLIST="$BUILD_DIR/Info.plist"
cp "$ROOT/Resources/Info.plist" "$PLIST"
if command -v /usr/libexec/PlistBuddy >/dev/null; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $VERSION" "$PLIST"
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion $BUILD_NUM" "$PLIST"
fi
cp "$PLIST" "$APP_BUNDLE/Contents/Info.plist"
chmod +x "$APP_BUNDLE/Contents/MacOS/$APP_NAME"

if command -v codesign >/dev/null; then
  codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null
fi

if command -v sips >/dev/null && command -v iconutil >/dev/null && [ -f "$ROOT/Resources/AppIcon.png" ]; then
  ICONSET="$BUILD_DIR/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"

  for size in 16 32 128 256 512; do
    sips -z $size $size "$ROOT/Resources/AppIcon.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z $double $double "$ROOT/Resources/AppIcon.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
  done

  iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

echo "Running tests..."
# All app sources except main.swift (its top-level code conflicts with the
# test runner's @main). New files under Sources/ are picked up automatically.
TEST_SOURCES=()
for f in "$ROOT"/Sources/*.swift; do
  [ "$(basename "$f")" = "main.swift" ] && continue
  TEST_SOURCES+=("$f")
done
swiftc -O \
  -lz -lpthread \
  -I "$LZMA_DIR" \
  -I "$CARGON2_INC" \
  -import-objc-header "$ROOT/Sources/EnigmaLzma-Bridging-Header.h" \
  "${LZMA_SOURCES[@]}" \
  "$CARGON2_OBJ" \
  -framework AppKit \
  -framework Foundation \
  -framework UniformTypeIdentifiers \
  "${TEST_SOURCES[@]}" \
  "$ROOT/test_codec.swift" \
  -o "$BUILD_DIR/test_codec"
"$BUILD_DIR/test_codec"

echo "Done: $APP_BUNDLE"
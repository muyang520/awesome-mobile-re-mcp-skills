#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
APP_DIR="${BUILD_DIR}/IosScrcpy.app"
BIN_DIR="${APP_DIR}/Contents/MacOS"
RES_DIR="${APP_DIR}/Contents/Resources"
BIN_PATH="${BIN_DIR}/IosScrcpy"

mkdir -p "${BIN_DIR}" "${RES_DIR}"
cp "${SCRIPT_DIR}/Info.plist" "${APP_DIR}/Contents/Info.plist"
if [ -f "${SCRIPT_DIR}/../assets/AppIcon.icns" ]; then
  cp "${SCRIPT_DIR}/../assets/AppIcon.icns" "${RES_DIR}/AppIcon.icns"
fi

COMMON_FLAGS=(
  -fobjc-arc
  -O2
  -Wall
  -Wno-deprecated-declarations
  -framework Foundation
  -framework AppKit
  -framework AVFoundation
  -framework CoreMediaIO
  -framework CoreMedia
  -framework CoreVideo
  -framework CoreImage
  -framework CoreGraphics
  -framework ImageIO
  -framework QuartzCore
)

# Prefer macOS Universal Binary (arm64 + x86_64) so the 60 FPS mirror runs natively on both Apple Silicon and Intel Macs.
if ! /usr/bin/clang -arch arm64 -arch x86_64 "${COMMON_FLAGS[@]}" "${SCRIPT_DIR}/IosScrcpy.m" -o "${BIN_PATH}" 2>/dev/null; then
  /usr/bin/clang "${COMMON_FLAGS[@]}" "${SCRIPT_DIR}/IosScrcpy.m" -o "${BIN_PATH}"
fi

# Ad-hoc sign with a stable bundle identifier so macOS TCC tracks Camera access cleanly.
if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - --identifier com.muyang.iosscrcpy "${APP_DIR}" >/dev/null 2>&1 || true
fi

echo "Built: ${APP_DIR}"

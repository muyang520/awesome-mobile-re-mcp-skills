#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$DIR/build"

cmake -S "$DIR" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR" --config Release -j

BIN="$BUILD_DIR/ios-scrcpy"
if [ -f "$BUILD_DIR/Release/ios-scrcpy" ]; then
  BIN="$BUILD_DIR/Release/ios-scrcpy"
fi
echo "[OK] Built native cross-platform binary -> $BIN"

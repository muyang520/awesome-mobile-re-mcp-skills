#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

export THEOS="${THEOS:-/opt/theos}"
if [ ! -d "$THEOS" ]; then
  echo "[ERROR] THEOS not found at $THEOS. Install Theos or set THEOS=/path/to/theos." >&2
  exit 1
fi

DIST_DIR="$SCRIPT_DIR/dist"
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

build_scheme() {
  local label="$1"
  local scheme="$2"
  echo "=== Building IosReAgent ($label) ==="
  rm -rf "$SCRIPT_DIR/.theos" "$SCRIPT_DIR/packages"
  if [ -n "$scheme" ]; then
    THEOS_PACKAGE_SCHEME="$scheme" make package FINALPACKAGE=1
  else
    THEOS_PACKAGE_SCHEME="" make package FINALPACKAGE=1
  fi
  local deb
  deb="$(ls -t "$SCRIPT_DIR"/packages/*.deb | head -n 1)"
  local base
  base="$(basename "$deb")"
  base="${base/com.muyang.muiosagent/mu_ios_agent}"
  cp "$deb" "$DIST_DIR/${label}-${base}"
  echo "[OK] Built -> $DIST_DIR/${label}-${base}"
}

build_scheme "roothide" "roothide"
build_scheme "rootless" "rootless"
build_scheme "rootful"  ""

rm -rf "$SCRIPT_DIR/.theos" "$SCRIPT_DIR/packages"
echo ""
echo "=== All 3 Jailbreak Packages Ready ==="
ls -lh "$DIST_DIR"/*.deb

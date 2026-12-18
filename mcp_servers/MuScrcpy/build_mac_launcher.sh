#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="${SCRIPT_DIR}/build/Mobile RE Scrcpy.app"
BIN_DIR="${APP_DIR}/Contents/MacOS"
RES_DIR="${APP_DIR}/Contents/Resources"
PY_BIN="$(command -v python3 || echo /usr/bin/python3)"

rm -rf "${APP_DIR}"
mkdir -p "${BIN_DIR}" "${RES_DIR}"

if [ -f "${SCRIPT_DIR}/assets/AppIcon.icns" ]; then
  cp "${SCRIPT_DIR}/assets/AppIcon.icns" "${RES_DIR}/AppIcon.icns"
fi

cat > "${APP_DIR}/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Mobile RE Scrcpy</string>
  <key>CFBundleExecutable</key>
  <string>MobileREScrcpy</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.muyang.mobilere.scrcpy</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Mobile RE Scrcpy</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.3.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

cat > "${BIN_DIR}/MobileREScrcpy" << EOF
#!/usr/bin/env bash
export PATH="\$HOME/.pyenv/shims:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:\${PATH:-}"
exec "${PY_BIN}" "${SCRIPT_DIR}/mobile_scrcpy_gui.py" "\$@"
EOF
chmod +x "${BIN_DIR}/MobileREScrcpy"

if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - --identifier com.muyang.mobilere.scrcpy "${APP_DIR}" >/dev/null 2>&1 || true
fi

# Refresh Finder / LaunchServices icon cache for the new .app bundle
touch "${APP_DIR}"
echo "Built: ${APP_DIR}"

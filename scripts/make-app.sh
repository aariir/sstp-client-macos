#!/bin/bash
# Builds the menu bar app with SwiftPM and assembles "SSTP Client.app" (no Xcode project, no entitlements).
# usage: scripts/make-app.sh [--debug] [--sign] [--out DIR]
#   --sign   ad-hoc codesign the bundle (codesign -s -); optional, SwiftPM already ad-hoc signs the binaries
set -euo pipefail
cd "$(dirname "$0")/.."
CONFIG=release; SIGN=0; OUT=dist
while [ $# -gt 0 ]; do
  case "$1" in
    --debug) CONFIG=debug ;;
    --sign) SIGN=1 ;;
    --out) OUT="$2"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

swift build -c "$CONFIG" --product sstp-menu
swift build -c "$CONFIG" --product sstp-cli
BIN="$(swift build -c "$CONFIG" --show-bin-path)"

APP="$OUT/SSTP Client.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/sstp-menu" "$APP/Contents/MacOS/sstp-menu"
# The privileged helper is the CLI binary run as `sstp-helper --helper-connect <socket> <uid>`.
cp "$BIN/sstp-cli" "$APP/Contents/Resources/sstp-helper"
chmod 755 "$APP/Contents/MacOS/sstp-menu" "$APP/Contents/Resources/sstp-helper"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SSTP Client</string>
  <key>CFBundleDisplayName</key><string>SSTP Client</string>
  <key>CFBundleIdentifier</key><string>org.example.sstpclient.menu</string>
  <key>CFBundleExecutable</key><string>sstp-menu</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

if [ "$SIGN" = 1 ]; then
  codesign --force --sign - "$APP/Contents/Resources/sstp-helper"
  codesign --force --sign - "$APP"
  echo "ad-hoc signed"
fi
echo "Built: $APP"
echo "Run:   open \"$APP\"   (menu bar icon appears at the top right)"

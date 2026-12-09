#!/bin/bash
# Builds the menu bar app with SwiftPM and assembles "SSTP Client.app" (no Xcode project, no entitlements).
# usage: scripts/make-app.sh [--debug] [--sign] [--out DIR]
#   --sign [ID]  codesign with hardened runtime; ID defaults to "-" (ad-hoc). Use a "Developer ID Application: ..." identity for distribution.
# Output is deterministic for a given source tree/toolchain (fixed mtimes from SOURCE_DATE_EPOCH, stripped binaries).
set -euo pipefail
cd "$(dirname "$0")/.."
CONFIG=release; SIGN=0; IDENTITY=-; OUT=dist
while [ $# -gt 0 ]; do
  case "$1" in
    --debug) CONFIG=debug ;;
    --sign) SIGN=1; if [ $# -gt 1 ] && [[ "$2" != --* ]]; then IDENTITY="$2"; shift; fi ;;
    --out) OUT="$2"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

swift build -c "$CONFIG" --product sstp-menu
swift build -c "$CONFIG" --product sstp-cli
BIN="$(swift build -c "$CONFIG" --show-bin-path)"
VERSION="$(sed -n 's/.*version = "\(.*\)".*/\1/p' Sources/SSTPKit/Diagnostics.swift | head -1)"
[ -n "$VERSION" ] || { echo "cannot determine version" >&2; exit 1; }
SDE="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"

APP="$OUT/SSTP Client.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/sstp-menu" "$APP/Contents/MacOS/sstp-menu"
# The privileged helper is the CLI binary run as `sstp-helper --helper-connect <socket> <uid>`.
cp "$BIN/sstp-cli" "$APP/Contents/Resources/sstp-helper"
[ "$CONFIG" = release ] && strip -x "$APP/Contents/MacOS/sstp-menu" "$APP/Contents/Resources/sstp-helper"
chmod 755 "$APP/Contents/MacOS/sstp-menu" "$APP/Contents/Resources/sstp-helper"
cp LICENSE "$APP/Contents/Resources/LICENSE"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>SSTP Client</string>
  <key>CFBundleDisplayName</key><string>SSTP Client</string>
  <key>CFBundleIdentifier</key><string>org.example.sstpclient.menu</string>
  <key>CFBundleExecutable</key><string>sstp-menu</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST

find "$APP" -exec touch -h -t "$(date -u -r "$SDE" +%Y%m%d%H%M.%S)" {} +
if [ "$SIGN" = 1 ]; then
  # Hardened runtime; no entitlements are needed or requested.
  codesign --force --timestamp=none --options runtime --sign "$IDENTITY" "$APP/Contents/Resources/sstp-helper"
  codesign --force --options runtime --sign "$IDENTITY" "$APP"
  codesign --verify --strict "$APP" && echo "signed (identity: $IDENTITY, hardened runtime)"
fi
echo "Built: $APP (version $VERSION)"
echo "Run:   open \"$APP\"   (menu bar icon appears at the top right)"

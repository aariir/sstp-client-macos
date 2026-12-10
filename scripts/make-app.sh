#!/bin/bash
# Builds the menu bar app with SwiftPM and assembles "SSTP Client.app" (no Xcode project, no entitlements).
# usage: scripts/make-app.sh [--debug] [--sign] [--out DIR] [--install]
#   --install    install to /Applications with root:wheel ownership (requires sudo)
#   --sign [ID]  codesign with hardened runtime; ID defaults to "-" (ad-hoc). Use a "Developer ID Application: ..." identity for distribution.
# Output is deterministic for a given source tree/toolchain (fixed mtimes from SOURCE_DATE_EPOCH, stripped binaries).
set -euo pipefail
cd "$(dirname "$0")/.."
CONFIG=release; SIGN=0; IDENTITY=-; OUT=dist; INSTALL=0;
while [ $# -gt 0 ]; do
  case "$1" in
    --debug) CONFIG=debug ;;
    --install) INSTALL=1 ;;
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

# Deterministic: avoid timestamps, AppleDouble files, and git metadata in the bundle
# (those change on each build and randomly break reproducibility)
export COPYFILE_DISABLE=1
APP="$OUT/SSTP Client.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# ditto preserves bundle structure and metadata; cp would not.
ditto "$BIN/sstp-menu" "$APP/Contents/MacOS/sstp-menu"
# The privileged helper is the CLI binary run as `sstp-helper --helper-connect <socket> <uid>`.
ditto "$BIN/sstp-cli" "$APP/Contents/Resources/sstp-helper"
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
if [ "$INSTALL" = 1 ]; then
  # Install to /Applications with root:wheel ownership so user-level processes cannot replace the helper.
  echo "Installing to /Applications (requires sudo)..."
  [ -d /Applications ] || { echo "error: /Applications does not exist" >&2; exit 1; }

  DEST="/Applications/SSTP Client.app"
  if [ -e "$DEST" ]; then
    echo "removing existing $DEST"
    sudo rm -rf "$DEST"
  fi
  # ditto preserves bundle structure and metadata; chown ensures root ownership for the privileged helper.
  sudo ditto "$APP" "$DEST"
  sudo chown -R root:wheel "$DEST"

  # Verify the installed helper is executable and root-owned (suppresses the uid-504 warning).
  HELPER="$DEST/Contents/Resources/sstp-helper"
  if [ ! -x "$HELPER" ]; then
    echo "error: helper is not executable at $HELPER" >&2
    exit 1
  fi
  OWNER="$(stat -f '%Su' "$HELPER" 2>/dev/null || echo unknown)"
  if [ "$OWNER" != "root" ]; then
    echo "error: helper is owned by $OWNER, not root" >&2
    echo "       expected owner 'root' after 'sudo chown -R root:wheel'" >&2
    exit 1
  fi
  echo "Done. You can launch from $DEST"
else
  # Warn when the build location is group/world-writable: a non-root process owning the
  # helper can replace it before the next elevation. The only fully safe location is
  # /Applications (root:wheel), which is what --install produces.
  #
  # $APP is the .app bundle, so the directory that actually *contains* the helper
  # is its parent. Resolve the absolute path first (handles relative --out paths and
  # symlinks) before reading the mode bits, and check the parent directory rather than
  # the bundle itself.
  OUT_DIR=""
  if [ -n "$APP" ]; then
    OUT_PARENT="$(dirname "$APP")"
    # cd resolves relative paths (e.g. --out dist) and symlinks to a real directory.
    OUT_DIR="$(cd "$OUT_PARENT" 2>/dev/null && pwd || echo "")"
  fi
  if [ -n "$OUT_DIR" ] && [ "$OUT_DIR" != "/Applications" ]; then
    # A group- or other-writable directory means a non-root process could swap the
    # helper out before the next elevation (see the TOCTOU caveat in OPERATIONS.md).
    OUT_MODE="$(stat -f '%Lp' "$OUT_DIR" 2>/dev/null || echo "")"
    # Second digit = group bits, third = other bits; 2, 3, 6, 7 all mean "writable".
    GRP="${OUT_MODE:1:1}"; OTH="${OUT_MODE:2:1}"
    case "$GRP$OTH" in
      [2367]?|?[2367])  # group- or other-writable directory: helper could be swapped out
        echo "warning: the directory containing '$OUT_DIR' is group- or world-writable;" >&2
        echo "         a non-root process could replace the helper before the next elevation." >&2
        echo "         For production deployment, install to a root-owned location:" >&2
        echo "           scripts/make-app.sh --install   (or: sudo ditto '$APP' '/Applications/SSTP Client.app')" >&2
        echo "           sudo chown -R root:wheel '/Applications/SSTP Client.app'" >&2 ;;
    esac
  fi
  # Note: the directory containing the helper must not be writable by a non-root
  # process, or the helper could be replaced before the next elevation.
  echo "Run:   open \"$APP\"   (menu bar icon appears at the top right)"
fi

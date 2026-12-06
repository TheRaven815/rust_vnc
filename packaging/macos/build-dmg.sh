#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
APP_NAME="RustVNC Viewer"
BUNDLE="dist/${APP_NAME}.app"
DMG="dist/rustvnc-${VERSION}-universal.dmg"

rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release -p rfb-app --target aarch64-apple-darwin
cargo build --release -p rfb-app --target x86_64-apple-darwin

rm -rf "${BUNDLE}" "${DMG}"
mkdir -p "${BUNDLE}/Contents/MacOS" "${BUNDLE}/Contents/Resources"

lipo -create \
  target/aarch64-apple-darwin/release/rustvnc \
  target/x86_64-apple-darwin/release/rustvnc \
  -output "${BUNDLE}/Contents/MacOS/rustvnc"

sed "s|<string>0.1.0</string>|<string>${VERSION}</string>|g" \
  packaging/macos/Info.plist > "${BUNDLE}/Contents/Info.plist"

if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  codesign --force --options runtime --timestamp \
    --sign "${APPLE_SIGNING_IDENTITY}" \
    "${BUNDLE}"
fi

hdiutil create -volname "${APP_NAME}" -srcfolder "${BUNDLE}" -ov -format UDZO "${DMG}"

if [[ -n "${APPLE_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
  xcrun notarytool submit "${DMG}" --keychain-profile "${APPLE_NOTARY_KEYCHAIN_PROFILE}" --wait
  xcrun stapler staple "${DMG}"
fi

echo "Created ${DMG}"

#!/usr/bin/env bash
# Builds dist/RustVNC.AppDir and, if appimagetool is installed, the AppImage.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

VERSION="$(./packaging/version.sh)"
export ARCH="${ARCH:-x86_64}" # also read by appimagetool
APP_ID="io.github.rustvnc.Viewer"
APPDIR="dist/RustVNC.AppDir"
SHARE="${APPDIR}/usr/share"

cargo build --release --locked -p rfb-app

rm -rf "${APPDIR}"
install -Dm755 target/release/rustvnc "${APPDIR}/usr/bin/rustvnc"
install -Dm644 "packaging/linux/${APP_ID}.desktop" "${SHARE}/applications/${APP_ID}.desktop"
install -Dm644 packaging/linux/rustvnc-mime.xml "${SHARE}/mime/packages/rustvnc.xml"
install -Dm644 "packaging/linux/${APP_ID}.metainfo.xml" "${SHARE}/metainfo/${APP_ID}.metainfo.xml"
install -Dm644 packaging/assets/rustvnc.png "${SHARE}/icons/hicolor/512x512/apps/${APP_ID}.png"

# appimagetool looks for the desktop file and its icon at the top level.
ln -s "usr/share/applications/${APP_ID}.desktop" "${APPDIR}/${APP_ID}.desktop"
ln -s "usr/share/icons/hicolor/512x512/apps/${APP_ID}.png" "${APPDIR}/${APP_ID}.png"
ln -s "${APP_ID}.png" "${APPDIR}/.DirIcon"

cat > "${APPDIR}/AppRun" <<'APPRUN'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "${HERE}/usr/bin/rustvnc" "$@"
APPRUN
chmod +x "${APPDIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  appimagetool "${APPDIR}" "dist/rustvnc-${VERSION}-${ARCH}.AppImage"
else
  echo "AppDir prepared at ${APPDIR} (install appimagetool to pack final .AppImage)."
fi

#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${ARCH:-x86_64}"
APPDIR="dist/RustVNC.AppDir"

cargo build --release -p rfb-app

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" \
         "${APPDIR}/usr/share/applications" \
         "${APPDIR}/usr/share/mime/packages" \
         "${APPDIR}/usr/share/metainfo"

cp target/release/rustvnc "${APPDIR}/usr/bin/rustvnc"
cp packaging/linux/rustvnc.desktop "${APPDIR}/usr/share/applications/rustvnc.desktop"
cp packaging/linux/rustvnc.desktop "${APPDIR}/rustvnc.desktop"
cp packaging/linux/rustvnc-mime.xml "${APPDIR}/usr/share/mime/packages/rustvnc.xml"
cp packaging/linux/io.github.rustvnc.Viewer.metainfo.xml "${APPDIR}/usr/share/metainfo/io.github.rustvnc.Viewer.metainfo.xml"

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "${HERE}/usr/bin/rustvnc" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  mkdir -p dist
  ARCH="${ARCH}" appimagetool "${APPDIR}" "dist/rustvnc-${VERSION}-${ARCH}.AppImage"
else
  echo "AppDir prepared at ${APPDIR} (install appimagetool to pack final .AppImage)."
fi

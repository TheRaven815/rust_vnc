# Packaging, Code Signing & Signed Auto-Update Guide (`P7.4` / `P7.5`)

## Platform Packages

### Windows (`x86_64-pc-windows-msvc`)
- **Application Manifest (`packaging/windows/rustvnc.exe.manifest`):** Automatically embedded into `rustvnc.exe` via `crates/rfb-app/build.rs` (`/MANIFEST:EMBED`). Configures `PerMonitorV2` HiDPI awareness, `asInvoker` UAC privilege level, Windows 10/11 compatibility, `longPathAware`, and UTF-8 `activeCodePage`.
- **WiX v4 MSI Installer (`packaging/windows/main.wxs`):**
  ```powershell
  cargo build --release -p rfb-app
  wix build packaging/windows/main.wxs `
    -d Version=0.1.0 `
    -d BinaryPath=target/release/rustvnc.exe `
    -o dist/rustvnc-0.1.0-x64.msi
  ```
  Installs `rustvnc.exe`, Start Menu shortcut, `.vnc` file association, and `rustvnc://` protocol handler.
- **Authenticode Code Signing:**
  ```powershell
  signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
    /f cert.pfx /p "$env:WIN_CERT_PASSWORD" dist/rustvnc-0.1.0-x64.msi
  ```

### Linux (`x86_64-unknown-linux-gnu`)
- **Desktop Integration Files:**
  - `packaging/linux/rustvnc.desktop`
  - `packaging/linux/rustvnc-mime.xml`
  - `packaging/linux/io.github.rustvnc.Viewer.metainfo.xml`
- **Debian (`.deb`):** Configured in `crates/rfb-app/Cargo.toml` under `[package.metadata.deb]`:
  ```bash
  cargo deb -p rfb-app
  ```
- **RPM (`.rpm`):** Configured under `[package.metadata.generate-rpm]`:
  ```bash
  cargo build --release -p rfb-app
  cargo generate-rpm -p crates/rfb-app
  ```
- **AppImage:**
  ```bash
  ./packaging/linux/build-appimage.sh 0.1.0
  ```
- **Flatpak:**
  ```bash
  flatpak-builder --force-clean build-dir packaging/linux/io.github.rustvnc.Viewer.yml
  ```

### macOS (Universal ARM64 + x86_64 `.app` & `.dmg`)
- Uses `packaging/macos/Info.plist` and `packaging/macos/build-dmg.sh`:
  ```bash
  export APPLE_SIGNING_IDENTITY="Developer ID Application: Example Org (TEAMID)"
  export APPLE_NOTARY_KEYCHAIN_PROFILE="rustvnc-notary"
  ./packaging/macos/build-dmg.sh 0.1.0
  ```
  Produces a Universal Binary via `lipo`, signs with Hardened Runtime (`--options runtime --timestamp`), packages a `.dmg`, submits via `xcrun notarytool`, and staples the notarization ticket.

## Ed25519 Signed Update Manifest (`P7.5`)

Optional and not used by official releases: the built-in updater checks packages against `SHA256SUMS.txt`, and the published `update-manifest.json` is unsigned. Anyone who distributes their own builds can sign a manifest with `rfb_config::SignedUpdateManifest` and check it with `verify-update`:

- **Domain Separator:** `RUSTVNC-UPDATE-MANIFEST-V1\n` + `format_version (u32 BE)` + canonical `manifest_json`
- **Security Invariants Enforced by Verifier:**
  1. Valid Ed25519 signature under the pinned release `VerifyingKey`
  2. Non-expired `expires_unix` timestamp (replay protection)
  3. Valid SemVer (`major.minor.patch`) for anti-downgrade comparison
  4. Strict `https://` URL policy on all artifact entries
  5. Exact streaming SHA-256 digest and byte-length verification before launching an installer

### Verify an Update Manifest & Installer via CLI
```bash
rustvnc verify-update \
  --manifest update-manifest.json \
  --pubkey-hex <64-hex-char-ed25519-verifying-key> \
  --artifact dist/rustvnc-0.2.0-x64.msi
```

## CI/CD Release Automation

Tagging `vX.Y.Z` triggers `.github/workflows/release.yml`, which builds Windows x64 MSI, Linux x64 tarball, and macOS Universal `.dmg` along with per-platform `SHA256SUMS-*.txt` files and optional Authenticode / Apple Notarization signing hooks.

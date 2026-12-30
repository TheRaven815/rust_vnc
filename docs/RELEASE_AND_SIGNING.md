# Packaging, Code Signing & Signed Auto-Update Guide (`P7.4` / `P7.5`)

## Platform Packages

### Windows (`x86_64-pc-windows-msvc`)
- **Application Manifest (`packaging/windows/rustvnc.exe.manifest`):** Automatically embedded into `rustvnc.exe` via `crates/rfb-app/build.rs` (`/MANIFEST:EMBED`). Configures `PerMonitorV2` HiDPI awareness, `asInvoker` UAC privilege level, Windows 10/11 compatibility, `longPathAware`, and UTF-8 `activeCodePage`.
- **WiX v5 MSI Installer (`packaging/windows/main.wxs`):**
  ```powershell
  cargo build --release --locked -p rfb-app -p rfb-server
  wix build packaging/windows/main.wxs -arch x64 `
    -d Version=0.2.0 `
    -d BinaryPath=target/release/rustvnc.exe `
    -d ServerBinaryPath=target/release/rustvnc-server.exe `
    -d IconPath=packaging/windows/rustvnc.ico `
    -o dist/rustvnc-v0.2.0-x64.msi
  ```
  Installs `rustvnc.exe`, `rustvnc-server.exe`, Start Menu shortcut, `.vnc` file association, and `rustvnc://` protocol handler.
- **Authenticode Code Signing (`packaging/windows/sign.ps1`):**
  ```powershell
  # WIN_CERT_PFX_B64: the .pfx file as Base64, WIN_CERT_PASSWORD: its password
  ./packaging/windows/sign.ps1 dist/rustvnc-v0.2.0-x64.msi
  ```
  The release workflow signs both programs and the MSI when these two repository secrets exist. Without them it shows a warning and the files stay unsigned.

### Linux (`x86_64-unknown-linux-gnu`)
- **Desktop Integration Files:**
  - `packaging/linux/io.github.rustvnc.Viewer.desktop`
  - `packaging/linux/rustvnc-mime.xml`
  - `packaging/linux/io.github.rustvnc.Viewer.metainfo.xml`
  - `packaging/assets/rustvnc.png`, installed as the icon `io.github.rustvnc.Viewer`
- **Debian (`.deb`):** Configured in `crates/rfb-app/Cargo.toml` under `[package.metadata.deb]`:
  ```bash
  cargo deb -p rfb-app
  ```
- **RPM (`.rpm`):** Configured under `[package.metadata.generate-rpm]`:
  ```bash
  cargo build --release --locked -p rfb-app
  cargo generate-rpm -p crates/rfb-app
  ```
- **AppImage:**
  ```bash
  ./packaging/linux/build-appimage.sh
  ```
- **Flatpak:**
  ```bash
  ./packaging/linux/build-flatpak.sh --user --install
  ```
  Downloads the crates from `Cargo.lock` first, because the Flatpak build itself runs without network access. Needs a current `flatpak-builder` (1.4 works; the 1.2 in Debian 12 is too old) and the Flathub remote.

### macOS (Universal ARM64 + x86_64 `.app` & `.dmg`)
- Not part of official releases; build it on a Mac.
- Uses `packaging/macos/Info.plist` and `packaging/macos/build-dmg.sh`:
  ```bash
  export APPLE_SIGNING_IDENTITY="Developer ID Application: Example Org (TEAMID)"
  export APPLE_NOTARY_KEYCHAIN_PROFILE="rustvnc-notary"
  ./packaging/macos/build-dmg.sh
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

## Publishing a Release

1. Set the new `version` in `Cargo.toml`. Every package and the Windows file details take the version from there.
2. Run `cargo check` so `Cargo.lock` gets the new version.
3. Add the version and its date to the top of `<releases>` in `packaging/linux/io.github.rustvnc.Viewer.metainfo.xml`. A test fails if this is missing.
4. Commit, then push the tag `vX.Y.Z`. The workflow stops if the tag does not match `Cargo.toml`.

`.github/workflows/release.yml` then:

- builds the packages straight away, but publishes them only when the **Linux** and **Windows** jobs of `ci.yml` have passed for the same commit
- builds the Windows x64 `.exe`, portable `.zip` and `.msi`, and the Linux x64 tarball
- builds the Linux programs in a Debian 12 container, so they need glibc 2.36 or newer (Debian 12, Ubuntu 24.04 and later)
- adds a CycloneDX SBOM, `SHA256SUMS.txt` and `update-manifest.json`
- creates signed GitHub attestations for the files, then publishes the release

To build the packages without publishing, start the workflow by hand and leave **Publish GitHub Release** off.

### Check a downloaded file
```bash
gh attestation verify rustvnc-v0.2.0-x64.msi --repo TheRaven815/rust_vnc
```
This confirms that the release workflow of this repository built the file. Releases up to `v0.1.4` have no attestations.

<div align="center">

<img src="packaging/assets/rustvnc.png" alt="RustVNC Logo" width="96" height="96" />

# RustVNC

**VNC viewer and server in one Rust desktop app**

[![English](https://img.shields.io/badge/Language-English-2F6FED?style=for-the-badge)](README.md)
[![Türkçe](https://img.shields.io/badge/Dil-T%C3%BCrk%C3%A7e-E0823D?style=for-the-badge)](README.tr.md)

<br />

[![CI](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml/badge.svg)](https://github.com/TheRaven815/rust_vnc/actions/workflows/ci.yml)
[![Rust 1.95+](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-orange?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-10B981.svg)](LICENSE-MIT)
[![Unsafe Code](https://img.shields.io/badge/Core-forbid(unsafe__code)-0EA5E9)](Cargo.toml)
[![Downloads](https://img.shields.io/badge/Downloads-Windows%20%7C%20Linux-475569)](https://github.com/TheRaven815/rust_vnc/releases/latest)

<br />

<img src="docs/assets/hero-banner.jpg" alt="RustVNC Remote Desktop Showcase" width="960" />

</div>

---

## Overview

**RustVNC** lets you connect to remote desktops and share your own screen from the same app (`rustvnc`). You can manage multiple sessions in tabs or separate windows. The optional `rustvnc-server` executable runs the server independently of the desktop app.

## Download

All [Windows and Linux x64 releases](https://github.com/TheRaven815/rust_vnc/releases/latest) include **both viewer and server**, even the single Windows EXE.

| Package | How to start | Standalone `rustvnc-server` |
| :--- | :--- | :---: |
| Windows `.exe` | Run the downloaded file directly. | No |
| Windows portable `.zip` | Extract the archive and run `rustvnc.exe`. | Yes |
| Windows `.msi` | Install and open **RustVNC Viewer** from the Start menu. | Yes |
| Linux `.tar.gz` | Extract the archive and run `./rustvnc` in the extracted folder. | Yes |

Both Linux executables link to `libpipewire-0.3.so.0`, including when running on X11. Install your distribution’s PipeWire runtime if the loader reports that file is missing.

**Connect:** Open **Connections** and enter the remote computer's address, for example `192.168.1.20:5900`.

**Share your screen:** Open **This device**, set an **Access Password**, keep connection approval enabled, then select **Start server**. The default bind address `0.0.0.0:5900` listens on all IPv4 interfaces. Give the viewer your computer's LAN address, not `0.0.0.0`.

> Leaving the password blank allows connections without a password and offers unencrypted `None` authentication. Local approval is a separate setting.

---

## Key Features

### Desktop Viewer (`rustvnc`)
- **Modern Multi-Session UI:** Address Book with favorites, tags, search, live mDNS/Bonjour LAN discovery and optional server announcement (`_rfb._tcp.local.`), cached SQLite desktop thumbnails, hybrid tab bar + detachable OS windows (`MultiSurface`), and full **English / Turkish** localization with dark & light themes.
- **Pixel encodings:** `Tight` + JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `CopyRect`, and `Raw`. On Windows also `Open H.264`, decoded by the graphics hardware.
- **Low-Latency Frame Pacing:** Dedicated CPU decode worker thread, `Fence` RTT estimation, `ContinuousUpdates`, `ExtendedDesktopSize`, `ClientRedirect (-311)` confirmation, and fast-path `BGRA`/`RGBA`/`RGB565` pixel blitting.
- **Rich Remote Productivity:**
  - **Clipboard Sync:** Bidirectional `ExtendedClipboard` + legacy Latin-1/UTF-8 with echo suppression.
  - **Live Audio Output:** QEMU Audio (`-259`) with lock-safe ring buffer, linear resampler, and live speaker playback: `cpal` on Windows & macOS, `pw-cat`, `paplay` or `aplay` on Linux.
  - **Screen Recording:** RIFF/AVI recorder supporting **MJPEG** (with adaptive bitrate quality steering) and **Raw BGR24**.
  - **Collaboration & Tools:** File Manager for files and whole folders in both directions, live Chat panel, on-screen Annotations, XVP power controls, system tray on Windows and Linux, and single-instance `rustvnc://` URI / `.vnc` file handling.
- **Flexible Networking:** Direct TCP, HTTP `CONNECT`, SOCKS5, **Windows WinHTTP** automatic system proxy (WPAD/PAC & IE settings), and Reverse VNC in both roles: the viewer waits (`rustvnc listen`) and the server connects to it.

### Server (built-in or standalone)
- **Windows:** DXGI Desktop Duplication with GDI fallback for capture and `SendInput` for keyboard and mouse control. The server shares the primary monitor, another one or all of them together.
- **Linux / Wayland:** Share one monitor through the desktop’s `ScreenCast` portal and PipeWire. With `RemoteDesktop` permission, viewers can use the keyboard, move the pointer, click, drag and scroll.
- **Linux / X11:** Capture and input talk to the X server directly (`XShm`/`GetImage` and `XTest`). No other programs are needed. It shares the whole screen or a single monitor.
- **macOS:** The capture adapter uses `screencapture`. The current release workflow does not publish a macOS package.
- **Authentication:** `VeNCrypt` over TLS 1.3 supports `X509Plain`, `X509Vnc`, or `X509None` depending on the configured credentials. When `--username` is set, only account login (`X509Plain` and `RA256` with username) is enabled by default; `--allow-x509-vnc` opts in to `X509Vnc` and `--allow-vnc-auth` opts in to legacy unencrypted `VncAuth` (neither enables password-only `RA2`/`RA256`). Password-only setups keep `X509Vnc` and `RA256` enabled and warn at startup if the password is longer than 8 bytes, since DES-based `X509Vnc`/`VncAuth` only use the first 8 bytes.
- **Connection & Brute-Force Protection:** The server enforces handshake timeouts (10 s for the initial version exchange, 120 s overall before authentication finishes, excluding local approval dialogs), caps simultaneous unauthenticated connections globally and per client IP/IPv6 `/64`, and temporarily blocks an address after 5 consecutive failed logins with exponential backoff.
- **Access Control & Privacy Mode:** Role-Based Access Control (`Admin`, `Standard`, `ViewOnly`, `InputOnly`), interactive `AllowConnection` approval dialog, and a Windows-only Privacy Curtain (`WDA_EXCLUDEFROMCAPTURE`) supporting **custom JPEG curtain images**.
- **Idle Timeout & History:** Viewers that do nothing for a chosen time can be disconnected. The app keeps a local history of finished connections in both directions, which you can clear or turn off.
- **Stored Password:** The server password is kept only if you ask for it, and only as an Argon2id hash. `VncAuth` and `X509Vnc` need the password itself, so they are not available with a hash.
- **Clipboard:** Text copied on the host while a viewer is connected is shared with viewers, and text they send is placed on the host clipboard, if their role allows clipboard use.
- **Hardware H.264 (Windows):** The part of the screen that shows a video is sent as H.264 to viewers that support it, compressed by the graphics hardware, and sent again with sharp pixels when it stops. Without such hardware, or on Linux, the other encodings are used.
- **Shared Files:** Viewers whose role allows it can transfer files. You can limit them to one folder or switch file transfer off (`--files`).
- **Standalone mode:** `rustvnc-server run` starts a user-mode server. It refuses to start without a password unless you pass `--allow-none`. The Windows service reads its password from the file given with `--password-file`; `rustvnc-server info` prints the setup commands. The Windows service is **experimental**: it runs outside the user's desktop session and cannot share that desktop yet, so use `rustvnc-server run` or the built-in server instead. The MSI does not install or start it.

#### Sharing a Wayland desktop

Start the server from the logged-in graphical session and select a monitor in the system dialog. The desktop needs PipeWire, `xdg-desktop-portal` and a compatible portal backend. If only `ScreenCast` is available, select **ViewOnly** (`--role viewonly` in the CLI) before starting. This mode requests no keyboard or mouse access.

The server starts listening only after approval and the first video frame. Denying access cancels startup. Ending the share from the desktop stops the server and disconnects viewers. Restarting requires a new sharing session.

---

## Security & Hardening

<div align="center">
  <img src="docs/assets/security-stack.svg" alt="RustVNC Defense-in-Depth Security Stack" width="960" />
</div>

- **Host verification:** The viewer displays a SHA-256 fingerprint and a six-word mnemonic for RSA/X.509 identities. If a saved identity changes, or if a known server switches between X.509 and RSA identity types, the viewer shows a strong warning asking you to reject or explicitly trust it. If a host previously used encryption and later negotiates an unencrypted connection, a strong downgrade warning appears that cannot be permanently remembered. Manage or remove stored identities and unencrypted approvals under **Settings -> Known servers**.
- **Server identity:** The built-in and standalone servers create their certificate and RSA key once and keep them in `server-identity.pem` in the application's data folder (the Windows service: next to the password file). Keep this file private. Deleting it creates a new identity.
- **Saved passwords & redirects:** Saved passwords default to the operating system's credential store and are keyed by server address, port, and username so accounts on the same server never overwrite each other. Under **Settings -> Passwords**, you can optionally switch to an encrypted local Master Password Vault (`Argon2id` + `AES-256-GCM`) with idle auto-lock, password change, wipe, and verified password transfer between backends. CLI commands (`rustvnc connect`, `rustvnc listen`, `rustvnc-server run`) accept `--password-stdin` as well as environment variables so passwords do not appear in process lists (`-p` still works with a warning); in-memory secrets are cleared on a best-effort basis. Server-initiated redirects (`ClientRedirect`) never forward the current session's password and ask for credentials again if needed.
- **Process hardening:** `rfb-hardening` attempts platform-specific protections at startup. The GUI allows dynamic code for GPU drivers. The Linux filesystem sandbox (Landlock) is off by default; see the [User Guide](docs/USER_GUIDE.md).
- **Downloads:** Compare the package's SHA-256 digest with `SHA256SUMS.txt` in the same release. The built-in updater does this automatically and refuses to install a package without a matching digest. The published `update-manifest.json` is unsigned. The separate `verify-update` command requires an Ed25519-signed manifest. Files from releases after `v0.1.4` also have signed GitHub attestations: `gh attestation verify <file> --repo TheRaven815/rust_vnc` confirms that this repository built them.

---

## Server Compatibility

| Server | RFB Version | Security Types | Pixel Encodings |
| :--- | :---: | :--- | :--- |
| **RealVNC Server** | `3.8` *(clean downgrade from 5.x/6.x)* | `RA256`, `RA2`, `VeNCrypt` | `Tight`, `ZRLE`, `TRLE`, `Hextile`, `CopyRect`, `Raw` |
| **WayVNC** *(wlroots / Raspberry Pi)* | `3.8` | `VeNCrypt` TLS, `RA256`, `VncAuth`, `None` | `Tight` + JPEG, `ZRLE`, `Hextile`, `Raw` |
| **TigerVNC** *(`Xvnc` / `x0vncserver`)* | `3.8` | `VeNCrypt` (`X509*`, not `TLS*`), `RA2`/`RA256`, `VncAuth` | `Tight`, `ZRLE`, `Hextile`, `CopyRect`, `Raw` |
| **TightVNC** | `3.8` | `VncAuth`, `None` | `Tight` + JPEG, `Hextile`, `CopyRect`, `RRE`, `Raw` |
| **x11vnc** | `3.8` | `VeNCrypt`, `VncAuth`, `None` | `Tight`, `ZRLE`, `Zlib`, `Hextile`, `CopyRect`, `Raw` |
| **QEMU VNC** | `3.8` | `VeNCrypt` with X.509, `VncAuth`, `None` | `Tight`, `ZRLE`, `Hextile`, `Raw` + QEMU Audio/Keys/LED |
| **Apple Screen Sharing** | `3.8` | `ARD / DH (30)`, `VncAuth` | `ZRLE`, `Zlib`, `Hextile`, `Raw` |

> See the full feature matrix in [`docs/COMPATIBILITY_MATRIX.md`](docs/COMPATIBILITY_MATRIX.md) and wire-level protocol notes in [`docs/RA2_RA256_PROTOCOL.md`](docs/RA2_RA256_PROTOCOL.md).

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="RustVNC modular architecture" width="960" />
</div>

<details>
<summary><strong>Explore all 12 workspace crates</strong></summary>

| Crate | Unsafe Policy | Responsibility |
| :--- | :---: | :--- |
| `rfb-core` | `forbid` | RFB 3.3–3.8 wire types, security/encoding IDs, `PixelFormat`, errors, branding |
| `rfb-transport` | `forbid` | Async TCP framing, HTTP `CONNECT` & SOCKS5 proxies, Reverse VNC listener, mDNS discovery and announcement |
| `rfb-crypto` | `forbid` | `VeNCrypt` TLS/X.509 (`rustls`), `RA2`/`RA256` (RSA + AES-EAX), Apple `ARD`, `VncAuth`, `SecVerifier` |
| `rfb-decode` | `forbid` | Pixel decoders (`Tight`/JPEG, `ZRLE`, `TRLE`, `Zlib`, `ZlibHex`, `Hextile`, `CoRRE`, `RRE`, `Open H.264` with a decoder of the system) and the framing of their data |
| `rfb-framebuffer` | `forbid` | Dirty-region RGBA framebuffer, fast pixel format conversion, overlap-safe `CopyRect` |
| `rfb-config` | `forbid` | Priority config registry, SQLite store, `.vnc` parser, OS Keyring, Argon2id vault, Ed25519 updater, diagnostics ZIP |
| `rfb-ipc` | `forbid` | Single-instance loopback IPC, `rustvnc://` URI parser, ring-buffer structured logging and rotating log files |
| `rfb-client` | `forbid` | Async session runner, flow control (`Fence`, `ContinuousUpdates`), cursor & clipboard managers |
| `rfb-app` | `forbid` | Desktop GUI (`winit` + `wgpu` + `egui`), CLI, audio, MJPEG recorder, tray, inbound UI |
| `rfb-hardening` | `deny` *(isolated FFI)* | Windows Process Mitigations, Linux Landlock/seccomp-bpf, Windows WinHTTP proxy resolver |
| `rfb-platform` | `deny` *(isolated FFI)* | Keyboard shortcut grab (Windows, Wayland, X11), link and `.vnc` file association, terminal output of the Windows GUI program, and H.264 through Media Foundation |
| `rfb-server` | `deny` *(isolated FFI)* | Inbound VNC host (`rustvnc-server`), OS screen capture & input injection, RBAC, Privacy Mode, experimental Win32 Service |

</details>

---

## Quick Start

### Build prerequisites
- **Rust `1.95+`** (Edition 2024) — install via [rustup.rs](https://rustup.rs/)
- A native C compiler and linker for your platform. The pixel decoders and cryptography need no CMake, NASM or OpenSSL. SQLite is compiled from its C source, and the Linux server uses the system library `libpipewire`. On Ubuntu, install the development packages used by the [release workflow](.github/workflows/release.yml):

```bash
sudo apt-get update
sudo apt-get install build-essential pkg-config libdbus-1-dev libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libclang-dev libpipewire-0.3-dev
```

### Build & run the desktop app (`rustvnc`)

Run the examples individually. Replace `192.0.2.10` with the remote computer's address.

```bash
# Clone the repository
git clone https://github.com/TheRaven815/rust_vnc.git
cd rust_vnc

# Launch the viewer and built-in server UI
cargo run --release -p rfb-app

# Connect directly to a VNC server
cargo run --release -p rfb-app -- connect 192.0.2.10:5900 --encryption always-maximum

# Open a rustvnc:// URI or a .vnc profile
cargo run --release -p rfb-app -- open "rustvnc://192.0.2.10:5900?encryption=PreferOn"
cargo run --release -p rfb-app -- open "example.vnc"

# Listen for an incoming Reverse VNC server connection
cargo run --release -p rfb-app -- listen --bind 0.0.0.0:5500

# Discover VNC servers on your LAN via mDNS / Bonjour
cargo run --release -p rfb-app -- discover --timeout-secs 3

# Export a secret-redacted diagnostics ZIP bundle
cargo run --release -p rfb-app -- diagnostics
```

### Run the Standalone Inbound Server (`rustvnc-server`)

For a local test, run this in Bash. It prompts for a password without echoing it and listens only on `127.0.0.1:5900`.

```bash
(
  read -rsp 'Server password: ' RUSTVNC_SERVER_PASSWORD || exit 1
  echo
  [[ -n "$RUSTVNC_SERVER_PASSWORD" ]] || exit 1
  export RUSTVNC_SERVER_PASSWORD
  cargo run --release -p rfb-server -- run --bind 127.0.0.1:5900 --username admin
)
```

For interactive approval on Windows or Linux, use **This device** in the desktop app. The standalone `--require-approval` option opens a Windows dialog; on other platforms it rejects every request.

### Quality Gates & Testing

The last command requires `cargo-deny`.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

---

## Documentation

| Guide | Description |
| :--- | :--- |
| [User Guide](docs/USER_GUIDE.md) | Desktop UI walkthrough, shortcuts, CLI usage, `.vnc` files, and URI handling |
| [Compatibility Matrix](docs/COMPATIBILITY_MATRIX.md) | Supported VNC servers, security types, pixel encodings, and RFB extensions |
| [RA2 / RA256 Wire Protocol](docs/RA2_RA256_PROTOCOL.md) | Technical specification of RSA-AES (`RA2`/`RA256`) and `VeNCrypt 0.2` handshakes |
| [Developer Guide](docs/DEVELOPER_GUIDE.md) | Workspace conventions, adversarial fuzz testing (`cargo-fuzz`), and live interop tests |
| [Performance Benchmarks](docs/PERFORMANCE_BENCHMARKS.md) | Criterion benchmark suites and decoder throughput profiling |
| [Release & Signing](docs/RELEASE_AND_SIGNING.md) | MSI / `.deb` / `.rpm` / AppImage / Flatpak / `.dmg` packaging and Ed25519 updates |
| [Interface Design](docs/DESIGN.md) | How the desktop interface looks and behaves |
| [Implementation Roadmap](docs/RUST_VNC_PLAN.md) | Architecture decisions and milestone checklist (Turkish) |

---

## Contributing & License

Contributions, bug reports, and pull requests are welcome! Please ensure `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass before submitting changes.

Dual-licensed under either:
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
